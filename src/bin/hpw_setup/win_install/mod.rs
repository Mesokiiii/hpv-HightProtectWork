//! Atomic SFX extraction, protocol registration, shortcuts, and Windows process lifecycle.

mod atomic;
mod process;

use std::path::Path;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::process::Command;

pub use atomic::{extract_all_atomic, validate_update_dir};
pub use process::{relaunch_ui, show_error_dialog, stop_running_processes, wait_for_pid};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn register_protocol_and_shortcuts(target_dir: &Path, is_silent: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        let clean_dir = display_win_path(target_dir);
        let ui_exe = clean_dir.join("hpw-ui.exe");
        register_protocol(&ui_exe)?;
        create_shortcuts(&ui_exe, &clean_dir, is_silent);
    }
    #[cfg(not(windows))]
    let _ = (target_dir, is_silent);
    Ok(())
}

#[cfg(windows)]
pub(super) fn display_win_path(p: &Path) -> std::path::PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix("\\\\?\\") {
        Some(rest) if !rest.starts_with("UNC\\") => std::path::PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

#[cfg(windows)]
fn register_protocol(ui_exe: &Path) -> Result<(), String> {
    let reg = sys32("reg.exe");
    let cmd_val = format!("\"{}\" \"%1\"", ui_exe.display());
    let mut last_err = String::new();
    for root in ["HKLM\\SOFTWARE\\Classes\\newhpw", "HKCU\\SOFTWARE\\Classes\\newhpw"] {
        let key = format!("{root}\\shell\\open\\command");
        let steps = [
            vec!["add", root, "/ve", "/t", "REG_SZ", "/d", "URL:HPW Protocol", "/f"],
            vec!["add", root, "/v", "URL Protocol", "/t", "REG_SZ", "/d", "", "/f"],
            vec!["add", &key, "/ve", "/t", "REG_SZ", "/d", &cmd_val, "/f"],
        ];
        let mut ok = true;
        for args in &steps {
            match Command::new(&reg).args(args).creation_flags(CREATE_NO_WINDOW).status() {
                Ok(s) if s.success() => {}
                Ok(s) => { last_err = format!("reg add {root} exited {s}"); ok = false; break; }
                Err(e) => { last_err = format!("reg add {root} failed: {e}"); ok = false; break; }
            }
        }
        if ok { return Ok(()); }
    }
    Err(format!("failed to register newhpw:// protocol handler: {last_err}"))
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
