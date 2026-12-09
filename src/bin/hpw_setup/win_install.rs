//! Atomic SFX extraction, Windows process lifecycle, protocol & shortcut registration.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use crate::sfx_zip::SfxEntry;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const DETACHED_FLAGS: u32 = 0x0000_0008 | 0x0000_0200;

pub fn extract_all_atomic(target_dir: &Path, entries: &[SfxEntry<'_>]) -> Result<(), String> {
    fs::create_dir_all(target_dir).map_err(|e| format!("mkdir {}: {e}", target_dir.display()))?;
    for e in entries { atomic_replace_file(target_dir, e.name, e.data)?; }
    Ok(())
}

fn atomic_replace_file(dir: &Path, name: &str, data: &[u8]) -> Result<(), String> {
    let (dst, tmp, old) =
        (dir.join(name), dir.join(format!("{name}.upd.tmp")), dir.join(format!("{name}.old")));
    let mut f = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(data).and_then(|()| f.sync_all()).map_err(|e| format!("write/sync {}: {e}", tmp.display()))?;
    drop(f);
    let mut last_err = String::new();
    for attempt in 0..15 {
        let res = if dst.exists() {
            let _ = fs::remove_file(&old);
            fs::rename(&dst, &old).and_then(|()| match fs::rename(&tmp, &dst) {
                Ok(()) => { let _ = fs::remove_file(&old); Ok(()) }
                Err(e) => { let _ = fs::rename(&old, &dst); Err(e) }
            })
        } else { fs::rename(&tmp, &dst) };
        if res.is_ok() { return Ok(()); }
        last_err = res.unwrap_err().to_string();
        if attempt < 14 { thread::sleep(Duration::from_millis(250)); }
    }
    let _ = fs::remove_file(&tmp);
    Err(format!("failed to replace {} after 15 attempts: {last_err}", dst.display()))
}

pub fn wait_for_pid(pid: u32) {
    #[cfg(windows)]
    unsafe {
        let h = OpenProcess(0x0010_0000, 0, pid);
        if !h.is_null() { WaitForSingleObject(h, 8_000); CloseHandle(h); }
    }
    #[cfg(not(windows))]
    let _ = pid;
}

pub fn stop_running_processes() {
    #[cfg(windows)]
    {
        let _ = Command::new(sys32("taskkill.exe"))
            .args(["/F", "/IM", "hpwd.exe", "/IM", "hpw-tray.exe", "/IM", "xray.exe"])
            .creation_flags(CREATE_NO_WINDOW).status();
        thread::sleep(Duration::from_millis(200));
    }
}

pub fn register_protocol_and_shortcuts(target_dir: &Path, is_silent: bool) {
    #[cfg(windows)]
    {
        let ui_exe = target_dir.join("hpw-ui.exe");
        register_protocol(&ui_exe);
        create_shortcuts(&ui_exe, target_dir, is_silent);
    }
    #[cfg(not(windows))]
    let _ = (target_dir, is_silent);
}

pub fn relaunch_ui(target_dir: &Path) -> Result<(), String> {
    let ui_exe = target_dir.join("hpw-ui.exe");
    if !ui_exe.exists() { return Ok(()); }
    let mut cmd = Command::new(&ui_exe);
    cmd.current_dir(target_dir);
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
fn register_protocol(ui_exe: &Path) {
    let reg = sys32("reg.exe");
    let cmd_val = format!("\"{}\" \"%1\"", ui_exe.display());
    for root in ["HKLM\\SOFTWARE\\Classes\\newhpw", "HKCU\\SOFTWARE\\Classes\\newhpw"] {
        if Command::new(&reg).args(["add", root, "/ve", "/t", "REG_SZ", "/d", "URL:HPW Protocol", "/f"])
            .creation_flags(CREATE_NO_WINDOW).status().is_ok_and(|s| s.success())
        {
            let _ = Command::new(&reg).args(["add", root, "/v", "URL Protocol", "/t", "REG_SZ", "/d", "", "/f"])
                .creation_flags(CREATE_NO_WINDOW).status();
            let key = format!("{root}\\shell\\open\\command");
            let _ = Command::new(&reg).args(["add", &key, "/ve", "/t", "REG_SZ", "/d", &cmd_val, "/f"])
                .creation_flags(CREATE_NO_WINDOW).status();
            break;
        }
    }
}

#[cfg(windows)]
fn create_shortcuts(ui_exe: &Path, work_dir: &Path, is_silent: bool) {
    let ps = sys32("WindowsPowerShell\\v1.0\\powershell.exe");
    let script = r#"$w=New-Object -ComObject WScript.Shell;$t=$env:HPW_EXE;$d=$env:HPW_DIR;$s=$env:HPW_SILENT -eq '1';foreach($p in @(@('CommonDesktopDirectory','Desktop'),@('CommonPrograms','Programs'))){foreach($k in $p){$f=[Environment]::GetFolderPath($k);if(-not $f -or -not (Test-Path $f)){continue};$l=Join-Path $f 'HPW.lnk';if($s -and -not (Test-Path $l)){break};try{$c=$w.CreateShortcut($l);$c.TargetPath=$t;$c.WorkingDirectory=$d;$c.IconLocation="$t,0";$c.Save();break}catch{}}}"#;
    let _ = Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .env("HPW_EXE", ui_exe).env("HPW_DIR", work_dir).env("HPW_SILENT", if is_silent { "1" } else { "0" })
        .creation_flags(CREATE_NO_WINDOW).status();
}

#[cfg(windows)]
fn sys32(sub: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    std::path::PathBuf::from(root).join("System32").join(sub)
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
