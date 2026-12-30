//! Scoped Windows process/service teardown, UI relaunch, and error dialog.

use std::path::Path;
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use super::{sys32, CREATE_NO_WINDOW};

#[cfg(windows)]
const DETACHED_FLAGS: u32 = 0x0000_0008 | 0x0000_0200;
#[cfg(windows)]
const TARGET_BINARIES: &[&str] = &["hpwd.exe", "hpw-tray.exe", "xray.exe"];

pub fn wait_for_pid(pid: u32) {
    #[cfg(windows)]
    unsafe {
        let h = OpenProcess(0x0010_0000, 0, pid);
        if !h.is_null() { WaitForSingleObject(h, 8_000); CloseHandle(h); }
    }
    #[cfg(not(windows))] let _ = pid;
}

/// Stops legacy `new_hpw_daemon` service and terminates ONLY target binaries inside `target_dir`.
pub fn stop_running_processes(target_dir: &Path) {
    #[cfg(windows)]
    {
        cleanup_legacy_service();
        terminate_in_dir(target_dir);
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    #[cfg(not(windows))]
    let _ = target_dir;
}

#[cfg(windows)]
fn terminate_in_dir(target_dir: &Path) {
    use core::mem::{size_of, zeroed};
    use new_hpw::os::win32::ffi::constants::PROCESS_QUERY_LIMITED_INFORMATION;
    use new_hpw::os::win32::ffi::handle::query_process_image_path;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const PROCESS_TERMINATE: u32 = 0x0001;

    let norm_dir = normalize_win_path(&target_dir.to_string_lossy());
    let dir_path = Path::new(&norm_dir);
    let self_pid = std::process::id();
    let snap = unsafe { CreateToolhelp32Snapshot(0x0000_0002, 0) };
    if snap.is_null() || snap == (-1isize as *mut std::ffi::c_void) { return; }
    let mut entry: ProcessEntry32W = unsafe { zeroed() };
    entry.dw_size = size_of::<ProcessEntry32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let pid = entry.th32_process_id;
        if pid != 0 && pid != self_pid {
            let name_len = entry.sz_exe_file.iter().position(|&c| c == 0).unwrap_or(entry.sz_exe_file.len());
            let name = String::from_utf16_lossy(&entry.sz_exe_file[..name_len]);
            if TARGET_BINARIES.iter().any(|t| name.eq_ignore_ascii_case(t)) {
                if let Ok(img) = query_process_image_path(pid) {
                    let norm_img = normalize_win_path(&img);
                    if Path::new(&norm_img).starts_with(dir_path) {
                        unsafe {
                            let h = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
                            if !h.is_null() {
                                let _ = TerminateProcess(h, 1);
                                let _ = WaitForSingleObject(h, 3_000);
                                CloseHandle(h);
                            }
                        }
                    }
                }
            }
        }
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe { CloseHandle(snap); }
}

#[cfg(windows)]
fn normalize_win_path(raw: &str) -> String {
    raw.strip_prefix("\\\\?\\").unwrap_or(raw).replace('/', "\\").to_ascii_lowercase()
}

#[cfg(windows)]
fn cleanup_legacy_service() {
    let sc = sys32("sc.exe");
    let _ = Command::new(&sc).args(["stop", "new_hpw_daemon"]).creation_flags(CREATE_NO_WINDOW).status();
    let _ = Command::new(&sc).args(["delete", "new_hpw_daemon"]).creation_flags(CREATE_NO_WINDOW).status();
}

pub fn relaunch_ui(target_dir: &Path) -> Result<(), String> {
    #[cfg(windows)]
    let dir = super::display_win_path(target_dir);
    #[cfg(not(windows))]
    let dir = target_dir.to_path_buf();
    let ui_exe = dir.join("hpw-ui.exe");
    if !ui_exe.exists() { return Ok(()); }
    let mut cmd = Command::new(&ui_exe);
    cmd.current_dir(&dir);
    #[cfg(windows)]
    cmd.creation_flags(DETACHED_FLAGS);
    cmd.spawn().map_err(|e| format!("failed to launch {}: {e}", ui_exe.display()))?;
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
#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32, cnt_usage: u32, th32_process_id: u32, th32_default_heap_id: usize,
    th32_module_id: u32, cnt_threads: u32, th32_parent_process_id: u32,
    pc_pri_class_base: i32, dw_flags: u32, sz_exe_file: [u16; 260],
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
    fn TerminateProcess(handle: *mut std::ffi::c_void, exit_code: u32) -> i32;
    fn WaitForSingleObject(handle: *mut std::ffi::c_void, ms: u32) -> u32;
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut std::ffi::c_void;
    fn Process32FirstW(snap: *mut std::ffi::c_void, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snap: *mut std::ffi::c_void, entry: *mut ProcessEntry32W) -> i32;
}

#[cfg(windows)]
#[link(name = "user32")]
extern "system" {
    fn MessageBoxW(hwnd: *mut std::ffi::c_void, text: *const u16, cap: *const u16, utype: u32) -> i32;
}
