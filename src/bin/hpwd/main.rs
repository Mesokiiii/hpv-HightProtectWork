//! Ultra-low-RAM standalone headless background daemon (`hpwd`).
//!
//! Imports strictly headless modules (zero GUI/windowing/tray/GDI references), enforces
//! exact sibling binary allowlists, atomic `session.key` handoff, bounded concurrent
//! burst RPC workers (<= 4), liveness watchdog, and automatic OS working-set trimming.

mod args;
#[cfg(test)]
mod tests;
mod watchdog;

use std::process::ExitCode;
#[cfg(any(windows, target_os = "linux"))]
use {
    core::sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    new_hpw::ipc::IpcError,
    new_hpw::os::net::resilience::signals::is_shutdown_signaled,
    std::io::{self, Read, Write},
    std::path::Path,
    std::sync::{Arc, Mutex},
};

use new_hpw::app::daemon::controller::DaemonController;
use new_hpw::app::daemon::service::DaemonService;
use new_hpw::os::net::resilience::signals::install_signal_handlers;
use new_hpw::os::win32::memory::working_set::{set_below_normal_priority, trim_working_set};

use crate::args::{help_text, parse_args, version_text, DaemonConfig, HpwdAction};

fn main() -> ExitCode {
    match parse_args(std::env::args().skip(1)) {
        Ok(HpwdAction::Help) => { print!("{}", help_text()); ExitCode::SUCCESS }
        Ok(HpwdAction::Version) => { println!("{}", version_text()); ExitCode::SUCCESS }
        Ok(HpwdAction::Run(cfg)) => run_daemon(cfg),
        Err(msg) => { eprintln!("[hpwd] error: {msg}\n{}", help_text()); ExitCode::from(2) }
    }
}

fn run_daemon(cfg: DaemonConfig) -> ExitCode {
    let _ = install_signal_handlers();
    if cfg.below_normal { let _ = set_below_normal_priority(); }
    let DaemonConfig { session_id, data_dir, key_dir, dry_run, .. } = cfg;
    let ctrl = match DaemonController::open(&data_dir, dry_run) {
        Ok(c) => c, Err(e) => { eprintln!("[hpwd] startup failed: {e}"); return ExitCode::FAILURE; }
    };
    drop(data_dir);
    let svc = match DaemonService::new(ctrl, session_id) {
        Ok(s) => s, Err(e) => { eprintln!("[hpwd] CSPRNG init failed: {e}"); return ExitCode::FAILURE; }
    };
    #[cfg(windows)] let res = run_headless_pipe_loop(svc, &key_dir, dry_run);
    #[cfg(target_os = "linux")] let res = run_headless_unix_loop(svc, &key_dir, dry_run);
    #[cfg(all(not(windows), not(target_os = "linux")))]
    let res: Result<(), String> = {
        let _ = (svc, key_dir, dry_run);
        let _ = trim_working_set();
        Err("authenticated IPC transport requires Windows or Linux".into())
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => { eprintln!("[hpwd] stopped with error: {e}"); ExitCode::FAILURE }
    }
}

#[cfg(windows)]
fn run_headless_pipe_loop(svc: DaemonService, key_dir: &Path, dry_run: bool) -> Result<(), String> {
    use new_hpw::app::daemon::service::MAX_IPC_WORKERS;
    use new_hpw::ipc::pipe::path_policy::DEFAULT_WIN_PEERS;
    use new_hpw::ipc::pipe::{AllowedPeerPolicy, IpcClient, NamedPipeServer, PipeServerConfig};
    use new_hpw::ipc::wire::IpcAuthToken;
    let sid = svc.session_id().to_owned();
    let policy = AllowedPeerPolicy::exact_siblings(DEFAULT_WIN_PEERS).map_err(|e| format!("peer path policy init failed: {e}"))?;
    let mut cfg = PipeServerConfig::new(sid.clone(), policy);
    cfg.max_instances = MAX_IPC_WORKERS as u32;
    cfg.in_buffer_bytes = 16_384;
    cfg.out_buffer_bytes = 16_384;
    let mut server = NamedPipeServer::bind(cfg).map_err(|e| format!("named pipe bind failed: {e}"))?;
    let _key_file = svc.write_session_key(key_dir).map_err(|e| format!("session key write failed: {e}"))?;
    println!("[hpwd] listening on {} (dry_run={}, KMAC256+exact-peer)", server.pipe_name(), dry_run);
    let _ = io::stdout().flush();
    run_accept_loop(
        svc,
        move || server.accept_verified().map(|(s, p)| (s, p.pid)),
        move || { let _ = IpcClient::connect_named_pipe(&sid, IpcAuthToken::new([0u8; 32])); },
    )
}

#[cfg(target_os = "linux")]
fn run_headless_unix_loop(svc: DaemonService, key_dir: &Path, dry_run: bool) -> Result<(), String> {
    use std::os::unix::net::UnixStream;
    use new_hpw::ipc::unix::peer_cred::DEFAULT_LINUX_PEERS;
    use new_hpw::ipc::unix::{UnixIpcConfig, UnixIpcServer, UnixPeerPolicy};
    use new_hpw::os::linux::disable_core_dumps;
    use new_hpw::os::net::linux::{sd_notify_ready, sd_notify_stopping};
    let policy = UnixPeerPolicy::exact_siblings(DEFAULT_LINUX_PEERS).map_err(|e| format!("unix peer policy init failed: {e}"))?;
    let cfg = UnixIpcConfig::new(svc.session_id(), policy).map_err(|e| format!("unix ipc config failed: {e}"))?;
    let server = UnixIpcServer::bind(cfg).map_err(|e| format!("unix socket bind failed: {e}"))?;
    let _key_file = svc.write_session_key(key_dir).map_err(|e| format!("session key write failed: {e}"))?;
    let sock = server.socket_path().to_path_buf();
    let _ = disable_core_dumps();
    println!("[hpwd] listening on {} (dry_run={}, KMAC256+SO_PEERCRED exact-peer)", sock.display(), dry_run);
    let _ = io::stdout().flush();
    let _ = sd_notify_ready();
    let res = run_accept_loop(
        svc,
        move || server.accept_verified().map(|(s, p)| (s, p.pid)),
        move || { let _ = UnixStream::connect(&sock); },
    );
    let _ = sd_notify_stopping();
    res
}

#[cfg(any(windows, target_os = "linux"))]
fn run_accept_loop<S: Read + Write + Send + 'static, A: FnMut() -> Result<(S, u32), IpcError>, W: Fn() + Send + Sync + 'static>(
    svc: DaemonService, mut accept: A, wake: W,
) -> Result<(), String> {
    let token = svc.auth_token().clone();
    let (shared, active, shutdown, wake) = (
        Arc::new(Mutex::new(svc)), Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(false)), Arc::new(wake),
    );
    let _watchdog = crate::watchdog::WatchdogGuard::spawn_with_wake(
        Arc::clone(&shared), Arc::clone(&shutdown), Arc::clone(&wake) as Arc<dyn Fn() + Send + Sync>,
    );
    let _ = trim_working_set();
    while !shutdown.load(Ordering::Acquire) && !is_shutdown_signaled() {
        match accept() {
            Ok((stream, pid)) => {
                if shutdown.load(Ordering::Acquire) { break; }
                println!("[hpwd] verified peer pid={pid}");
                let _ = io::stdout().flush();
                let w = Arc::clone(&wake);
                if !DaemonService::spawn_burst_client(
                    Arc::clone(&shared), token.clone(), Arc::clone(&active), Arc::clone(&shutdown), stream, move || w(),
                ) {
                    eprintln!("[hpwd] ipc worker pool saturated; dropped peer pid={pid}");
                }
            }
            Err(IpcError::PeerRejected(_)) if shutdown.load(Ordering::Acquire) => break,
            Err(IpcError::PeerRejected(r)) => {
                eprintln!("[hpwd] rejected unauthorized peer: {r}");
                if active.load(Ordering::Acquire) == 0 { let _ = trim_working_set(); }
            }
            Err(_) if shutdown.load(Ordering::Acquire) || is_shutdown_signaled() => break,
            Err(err) => { DaemonService::drain_workers(&active); return Err(format!("ipc accept failed: {err}")); }
        }
    }
    DaemonService::drain_workers(&active);
    Ok(())
}
