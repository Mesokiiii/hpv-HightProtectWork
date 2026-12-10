//! Atomic SFX extraction, protocol registration, shortcuts, and Windows process lifecycle.

mod process;

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::thread;
use std::time::Duration;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::process::Command;

use crate::sfx_zip::SfxEntry;

pub use process::{relaunch_ui, show_error_dialog, stop_running_processes, wait_for_pid};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn extract_all_atomic(target_dir: &Path, entries: &[SfxEntry<'_>]) -> Result<(), String> {
    fs::create_dir_all(target_dir).map_err(|e| format!("mkdir {}: {e}", target_dir.display()))?;
    for e in entries {
        atomic_replace_file(target_dir, e.name, e.data)?;
    }
    Ok(())
}

fn atomic_replace_file(dir: &Path, name: &str, data: &[u8]) -> Result<(), String> {
    let (dst, tmp, old) =
        (dir.join(name), dir.join(format!("{name}.upd.tmp")), dir.join(format!("{name}.old")));
    let mut f = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(data)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write/sync {}: {e}", tmp.display()))?;
    drop(f);
    let mut last_err = String::new();
    for attempt in 0..15 {
        let res = if dst.exists() {
            let _ = fs::remove_file(&old);
            fs::rename(&dst, &old).and_then(|()| match fs::rename(&tmp, &dst) {
                Ok(()) => { let _ = fs::remove_file(&old); Ok(()) }
                Err(e) => { let _ = fs::rename(&old, &dst); Err(e) }
            })
        } else {
            fs::rename(&tmp, &dst)
        };
        if res.is_ok() { return Ok(()); }
        last_err = res.unwrap_err().to_string();
        if attempt < 14 { thread::sleep(Duration::from_millis(250)); }
    }
    let _ = fs::remove_file(&tmp);
    Err(format!("failed to replace {} after 15 attempts: {last_err}", dst.display()))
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

#[cfg(windows)]
fn register_protocol(ui_exe: &Path) {
    let reg = sys32("reg.exe");
    let cmd_val = format!("\"{}\" \"%1\"", ui_exe.display());
    for root in ["HKLM\\SOFTWARE\\Classes\\newhpw", "HKCU\\SOFTWARE\\Classes\\newhpw"] {
        if Command::new(&reg)
            .args(["add", root, "/ve", "/t", "REG_SZ", "/d", "URL:HPW Protocol", "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .is_ok_and(|s| s.success())
        {
            let _ = Command::new(&reg)
                .args(["add", root, "/v", "URL Protocol", "/t", "REG_SZ", "/d", "", "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let key = format!("{root}\\shell\\open\\command");
            let _ = Command::new(&reg)
                .args(["add", &key, "/ve", "/t", "REG_SZ", "/d", &cmd_val, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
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
        .env("HPW_EXE", ui_exe)
        .env("HPW_DIR", work_dir)
        .env("HPW_SILENT", if is_silent { "1" } else { "0" })
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

#[cfg(windows)]
fn sys32(sub: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    std::path::PathBuf::from(root).join("System32").join(sub)
}
