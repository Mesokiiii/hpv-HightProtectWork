//! Windows process/service teardown, legacy SCM cleanup, UI relaunch, and error dialog.

use std::path::Path;
use std::process::Command;
#[cfg(windows)]
use std::thread;
#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
use super::{sys32, CREATE_NO_WINDOW};

#[cfg(windows)]
const DETACHED_FLAGS: u32 = 0x0000_0008 | 0x0000_0200;

pub fn wait_for_pid(pid: u32) {
    #[cfg(windows)]
    unsafe {
        let h = OpenProcess(0x0010_0000, 0, pid);
        if !h.is_null() {
            WaitForSingleObject(h, 8_000);
            CloseHandle(h);
        }
    }
    #[cfg(not(windows))]
    let _ = pid;
}

/// Best-effort stops/deletes any legacy `new_hpw_daemon` service and kills running binaries.
pub fn stop_running_processes() {
    #[cfg(windows)]
    {
        cleanup_legacy_service();
        let _ = Command::new(sys32("taskkill.exe"))
            .args(["/F", "/IM", "hpwd.exe", "/IM", "hpw-tray.exe", "/IM", "xray.exe"])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(windows)]
fn cleanup_legacy_service() {
    let sc = sys32("sc.exe");
    let _ = Command::new(&sc)
        .args(["stop", "new_hpw_daemon"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    let _ = Command::new(&sc)
        .args(["delete", "new_hpw_daemon"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

pub fn relaunch_ui(target_dir: &Path) -> Result<(), String> {
    let ui_exe = target_dir.join("hpw-ui.exe");
    if !ui_exe.exists() {
        return Ok(());
    }
    let mut cmd = Command::new(&ui_exe);
    cmd.current_dir(target_dir);
    #[cfg(windows)]
    cmd.creation_flags(DETACHED_FLAGS);
    cmd.spawn()
        .map_err(|e| format!("failed to launch {}: {e}", ui_exe.display()))?;
    Ok(())
}

pub fn show_error_dialog(msg: &str) {
    #[cfg(windows)]
    unsafe {
        let title: Vec<u16> = "HPW Installer Error\0".encode_utf16().collect();
        let body: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
        MessageBoxW(std::ptr::null_mut(), body.as_ptr(), title.as_ptr(), 0x10);
    }
    #[cfg(not(windows))]
    eprintln!("[hpw-setup] {msg}");
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
    fn WaitForSingleObject(handle: *mut std::ffi::c_void, ms: u32) -> u32;
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
}

#[cfg(windows)]
#[link(name = "user32")]
extern "system" {
    fn MessageBoxW(hwnd: *mut std::ffi::c_void, text: *const u16, cap: *const u16, utype: u32) -> i32;
}
