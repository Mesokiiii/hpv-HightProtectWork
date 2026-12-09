//! Automatic hidden startup & UAC elevation of sibling `hpwd` daemon when UI connects.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use new_hpw::ipc::wire::session_key::read_session_key;
use new_hpw::ipc::wire::IpcAuthToken;

use crate::ipc_client::{DaemonClient, IpcEndpointConfig};

/// Serializes auto-spawn & elevation attempts so burst UI requests never spawn duplicates.
static SPAWN_LOCK: Mutex<Option<Instant>> = Mutex::new(None);

/// Ensures sibling `hpwd` is running and its `session.key` is ready.
pub fn ensure_hpwd_running(
    cfg: &IpcEndpointConfig,
    stale_key: Option<[u8; 32]>,
) -> Result<IpcAuthToken, String> {
    if stale_key.is_none() {
        if let Ok(tok) = read_session_key(&cfg.key_dir, &cfg.session_id) {
            return Ok(tok);
        }
    }
    let mut guard = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if guard.map_or(true, |last| last.elapsed() >= Duration::from_secs(3)) {
        let bin = find_sibling_hpwd()
            .ok_or_else(|| "Служба подключения не найдена рядом с приложением".to_owned())?;
        spawn_detached(&bin, &cfg.session_id)?;
        *guard = Some(Instant::now());
    }
    let deadline = Instant::now() + Duration::from_millis(2000);
    while Instant::now() < deadline {
        if let Ok(tok) = read_session_key(&cfg.key_dir, &cfg.session_id) {
            if stale_key.map_or(true, |old| old != tok.0) {
                return Ok(tok);
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    Err("Служба подключения запускается — попробуйте ещё раз через секунду".to_owned())
}

fn find_sibling_hpwd() -> Option<PathBuf> {
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let name = if cfg!(windows) { "hpwd.exe" } else { "hpwd" };
    let direct = exe_dir.join(name);
    if direct.is_file() { return Some(direct); }
    let dev = exe_dir.join("../../../../target/release").join(name);
    dev.is_file().then_some(dev)
}

fn spawn_detached(bin: &PathBuf, session_id: &str) -> Result<(), String> {
    let mut cmd = Command::new(bin);
    cmd.args(["--session", session_id, "--below-normal"])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000 | 0x0000_0008); // CREATE_NO_WINDOW | DETACHED_PROCESS
    }
    cmd.spawn().map(|_| ()).map_err(|e| format!("Не удалось запустить службу подключения: {e}"))
}

/// Atomically restarts `hpwd` with administrator privileges (Windows UAC) under `SPAWN_LOCK`.
pub fn elevate_daemon_locked(cfg: &IpcEndpointConfig, ipc: &DaemonClient) -> Result<(), String> {
    #[cfg(not(windows))]
    {
        let _ = (cfg, ipc);
        Err("Для режима TUN запустите службу подключения с правами администратора (root / CAP_NET_ADMIN)".to_owned())
    }
    #[cfg(windows)]
    {
        use new_hpw::ipc::commands::IpcCommand;
        use new_hpw::ipc::wire::session_key::format_session_key_path;

        let mut guard = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let bin = find_sibling_hpwd()
            .ok_or_else(|| "Служба подключения не найдена рядом с приложением".to_owned())?;
        let key_path = format_session_key_path(&cfg.key_dir, &cfg.session_id)
            .map_err(|e| format!("Некорректный идентификатор сессии: {e}"))?;
        let old_key = read_session_key(&cfg.key_dir, &cfg.session_id).ok().map(|t| t.0);
        let _ = ipc.send_once_no_spawn(&IpcCommand::Shutdown);

        let wait_stop = Instant::now() + Duration::from_millis(1200);
        while key_path.exists() && Instant::now() < wait_stop {
            std::thread::sleep(Duration::from_millis(40));
        }
        let _ = std::fs::remove_file(&key_path);

        if let Err(err) = shell_execute_runas(&bin, &cfg.session_id) {
            let _ = spawn_detached(&bin, &cfg.session_id);
            *guard = Some(Instant::now());
            return Err(err);
        }
        *guard = Some(Instant::now());

        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            if let Ok(tok) = read_session_key(&cfg.key_dir, &cfg.session_id) {
                if old_key.map_or(true, |old| old != tok.0) {
                    *guard = Some(Instant::now());
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(60));
        }
        Err("Не удалось дождаться запуска службы с правами администратора".to_owned())
    }
}

#[cfg(windows)]
fn shell_execute_runas(exe: &std::path::Path, session_id: &str) -> Result<(), String> {
    use core::ffi::c_void;
    use new_hpw::os::win32::ffi::types::to_wide_null;

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void, lp_op: *const u16, lp_file: *const u16,
            lp_params: *const u16, lp_dir: *const u16, show: i32,
        ) -> isize;
    }

    let params = format!("--session {session_id} --below-normal");
    let (op, file, args) = (
        to_wide_null("runas"),
        to_wide_null(&exe.to_string_lossy()),
        to_wide_null(&params),
    );
    let dir_wide = exe.parent().map(|p| to_wide_null(&p.to_string_lossy()));
    let lp_dir = dir_wide.as_ref().map_or(core::ptr::null(), |v| v.as_ptr());
    // SAFETY: all wide pointers are NUL-terminated UTF-16 buffers valid for the call duration.
    let rc = unsafe {
        ShellExecuteW(core::ptr::null_mut(), op.as_ptr(), file.as_ptr(), args.as_ptr(), lp_dir, 0)
    };
    if rc <= 32 {
        return Err("Не получены права администратора — режим TUN не включён".to_owned());
    }
    Ok(())
}
