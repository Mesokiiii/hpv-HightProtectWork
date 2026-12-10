//! Atomic config writing, per-slot log redirection, and graceful child shutdown.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use crate::storage::StorageError;

const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_millis(400);
const GRACEFUL_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Atomically writes `data` to `dest` via a `.tmp` sibling, `sync_all`, and rename.
pub(super) fn write_config_atomic(dest: &Path, data: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut tmp_name = dest.as_os_str().to_os_string();
    tmp_name.push(".tmp");
    let tmp_path = PathBuf::from(tmp_name);
    {
        let mut f = OpenOptions::new().create(true).write(true).truncate(true).open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, dest)?;
    Ok(())
}

/// Derives a slot-isolated log path from `config_path` stem to avoid A/B log lock contention.
pub(super) fn resolve_log_path(config_path: &Path) -> Option<PathBuf> {
    let parent = config_path.parent().filter(|p| !p.as_os_str().is_empty())?;
    let logs_dir = parent.join("logs");
    fs::create_dir_all(&logs_dir).ok()?;
    let log_name = match config_path.file_stem().and_then(|s| s.to_str()) {
        Some(stem) if !stem.is_empty() => {
            let clean = stem.strip_prefix("active_").unwrap_or(stem);
            let safe = !clean.is_empty()
                && clean.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if safe { format!("{clean}.log") } else { "xray.log".to_owned() }
        }
        _ => "xray.log".to_owned(),
    };
    Some(logs_dir.join(log_name))
}

/// Opens a truncated stdout/stderr pair for the supervised core process.
pub(super) fn open_log_stdio(log_path: &Option<PathBuf>) -> (Stdio, Stdio) {
    let Some(path) = log_path else {
        return (Stdio::null(), Stdio::null());
    };
    let Ok(out_file) = OpenOptions::new().create(true).write(true).truncate(true).open(path) else {
        return (Stdio::null(), Stdio::null());
    };
    match out_file.try_clone() {
        Ok(err_file) => (Stdio::from(out_file), Stdio::from(err_file)),
        Err(_) => (Stdio::null(), Stdio::from(out_file)),
    }
}

/// Attempts graceful termination (`CTRL_BREAK_EVENT` on Windows / `SIGTERM` on Unix) for up to
/// 400 ms so Xray `WindowsTun.Close()` can restore `WeakHostSend` & routes before `kill()`.
pub(super) fn graceful_stop_child(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    let pid = child.id();
    if pid != 0 && send_graceful_signal(pid) {
        let deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT;
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(GRACEFUL_POLL_INTERVAL);
        }
    }
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.kill();
    }
    let _ = child.wait();
}

#[cfg(windows)]
fn send_graceful_signal(pid: u32) -> bool {
    use core::mem;
    use crate::os::win32::ffi::kernel32::{GetModuleHandleW, GetProcAddress};
    use crate::os::win32::ffi::types::{to_wide_null, BOOL, DWORD};

    const CTRL_BREAK_EVENT: DWORD = 1;
    type GenCtrlEventFn = unsafe extern "system" fn(DWORD, DWORD) -> BOOL;

    let k32_w = to_wide_null("kernel32.dll");
    // SAFETY: `kernel32.dll` is always mapped in every Win32 process; `pid` is non-zero.
    let module = unsafe { GetModuleHandleW(k32_w.as_ptr()) };
    if module.is_null() {
        return false;
    }
    let sym = unsafe { GetProcAddress(module, b"GenerateConsoleCtrlEvent\0".as_ptr()) };
    if sym.is_null() {
        return false;
    }
    let func: GenCtrlEventFn = unsafe { mem::transmute_copy(&sym) };
    unsafe { func(CTRL_BREAK_EVENT, pid) != 0 }
}

#[cfg(unix)]
fn send_graceful_signal(pid: u32) -> bool {
    const SIGTERM: i32 = 15;
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let Ok(p) = i32::try_from(pid) else { return false; };
    if p <= 0 {
        return false;
    }
    // SAFETY: Positive PID targeting our direct supervised child process.
    unsafe { kill(p, SIGTERM) == 0 }
}

#[cfg(not(any(windows, unix)))]
fn send_graceful_signal(_pid: u32) -> bool {
    false
}
