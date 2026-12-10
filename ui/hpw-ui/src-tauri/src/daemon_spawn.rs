//! Automatic hidden startup & UAC elevation of sibling `hpwd` daemon when UI connects.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use new_hpw::app::daemon::service::default_data_dir;
use new_hpw::ipc::wire::session_key::read_session_key;
use new_hpw::ipc::wire::IpcAuthToken;

use crate::ipc_client::{DaemonClient, IpcEndpointConfig};

/// Serializes auto-spawn & elevation attempts so burst UI requests never spawn duplicates.
static SPAWN_LOCK: Mutex<Option<Instant>> = Mutex::new(None);

/// Ensures sibling `hpwd` is running and its `session.key` is ready.
pub fn ensure_hpwd_running(
    cfg: &IpcEndpointConfig, stale_key: Option<[u8; 32]>,
) -> Result<IpcAuthToken, String> {
    if stale_key.is_none() {
        if let Ok(tok) = read_session_key(&cfg.key_dir, &cfg.session_id) { return Ok(tok); }
    }
    let mut guard = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if guard.map_or(true, |last| last.elapsed() >= Duration::from_secs(3)) {
        let bin = find_sibling_hpwd()
            .ok_or_else(|| "Служба подключения не найдена рядом с приложением".to_owned())?;
        spawn_detached(&bin, &cfg.session_id, &default_data_dir())?;
        *guard = Some(Instant::now());
    }
    wait_for_fresh_key(&cfg.key_dir, &cfg.session_id, stale_key, Duration::from_millis(2000), 40)
        .ok_or_else(|| "Служба подключения запускается — попробуйте ещё раз через секунду".to_owned())
}

fn wait_for_fresh_key(
    key_dir: &Path, session_id: &str, stale_key: Option<[u8; 32]>, timeout: Duration, poll_ms: u64,
) -> Option<IpcAuthToken> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(tok) = read_session_key(key_dir, session_id) {
            if stale_key.map_or(true, |old| old != tok.0) { return Some(tok); }
        }
        std::thread::sleep(Duration::from_millis(poll_ms));
    }
    None
}

fn find_sibling_hpwd() -> Option<PathBuf> {
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let name = if cfg!(windows) { "hpwd.exe" } else { "hpwd" };
    let direct = exe_dir.join(name);
    if direct.is_file() { return Some(direct); }
    let dev = exe_dir.join("../../../../target/release").join(name);
    dev.is_file().then_some(dev)
}

fn spawn_detached(bin: &Path, session_id: &str, data_dir: &Path) -> Result<(), String> {
    let mut cmd = Command::new(bin);
    cmd.arg("--session").arg(session_id).arg("--data-dir").arg(data_dir).arg("--below-normal")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000 | 0x0000_0008); // CREATE_NO_WINDOW | DETACHED_PROCESS
    }
    cmd.spawn().map(|_| ()).map_err(|e| format!("Не удалось запустить службу подключения: {e}"))
}

/// Atomically restarts `hpwd` with administrator privileges (Windows UAC) under `SPAWN_LOCK`.
pub fn elevate_daemon_locked(
    cfg: &IpcEndpointConfig, ipc: &DaemonClient, data_dir: &Path,
) -> Result<(), String> {
    #[cfg(not(windows))]
    {
        let _ = (cfg, ipc, data_dir);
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

        if let Err(err) = shell_execute_runas(&bin, &cfg.session_id, data_dir) {
            let _ = spawn_detached(&bin, &cfg.session_id, data_dir);
            let _ = wait_for_fresh_key(&cfg.key_dir, &cfg.session_id, old_key, Duration::from_millis(1500), 40);
            *guard = Some(Instant::now());
            return Err(err);
        }
        *guard = Some(Instant::now());

        if wait_for_fresh_key(&cfg.key_dir, &cfg.session_id, old_key, Duration::from_secs(12), 60).is_some() {
            *guard = Some(Instant::now());
            return Ok(());
        }
        let _ = spawn_detached(&bin, &cfg.session_id, data_dir);
        Err("Не удалось дождаться запуска службы с правами администратора".to_owned())
    }
}

#[cfg(windows)]
fn quote_win_arg(raw: &str) -> String {
    let (mut out, mut bs) = (String::with_capacity(raw.len() + 2), 0usize);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => { bs += 1; out.push('\\'); }
            '"' => { out.push_str(&"\\".repeat(bs + 1)); out.push('"'); bs = 0; }
            _ => { bs = 0; out.push(ch); }
        }
    }
    if bs > 0 { out.push_str(&"\\".repeat(bs)); }
    out.push('"');
    out
}

#[cfg(windows)]
fn shell_execute_runas(exe: &Path, session_id: &str, data_dir: &Path) -> Result<(), String> {
    use core::ffi::c_void;
    use new_hpw::os::win32::ffi::types::to_wide_null;
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(hwnd: *mut c_void, op: *const u16, file: *const u16, params: *const u16, dir: *const u16, show: i32) -> isize;
    }
    let params = format!("--session {session_id} --data-dir {} --below-normal", quote_win_arg(&data_dir.to_string_lossy()));
    let (op, file, args) = (to_wide_null("runas"), to_wide_null(&exe.to_string_lossy()), to_wide_null(&params));
    let dir_wide = exe.parent().map(|p| to_wide_null(&p.to_string_lossy()));
    let lp_dir = dir_wide.as_ref().map_or(core::ptr::null(), |v| v.as_ptr());
    // SAFETY: all wide pointers are NUL-terminated UTF-16 buffers valid for the call duration.
    if unsafe { ShellExecuteW(core::ptr::null_mut(), op.as_ptr(), file.as_ptr(), args.as_ptr(), lp_dir, 0) } <= 32 {
        return Err("UAC отменён — для режима TUN требуются права администратора".to_owned());
    }
    Ok(())
}
