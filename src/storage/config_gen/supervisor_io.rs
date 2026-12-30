//! Atomic config writing, secure wipe/removal, log redirection, and graceful shutdown.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::storage::StorageError;

const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_millis(400);
const GRACEFUL_POLL_INTERVAL: Duration = Duration::from_millis(20);
const MAX_WIPE_BYTES: u64 = 16 * 1024 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(any(target_os = "linux", target_os = "android"))]
const O_NOFOLLOW: i32 = 0x0002_0000;
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))))]
const O_NOFOLLOW: i32 = 0;

fn apply_unix_open_flags(opts: &mut OpenOptions, create_mode: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW);
        if create_mode { opts.mode(0o600); }
    }
    #[cfg(not(unix))]
    let _ = (opts, create_mode);
}

/// Atomically writes `data` to `dest` via unique `.tmp` (`0o600` + `O_NOFOLLOW` + dir `fsync` on Unix).
pub(super) fn write_config_atomic(dest: &Path, data: &[u8]) -> Result<(), StorageError> {
    if fs::symlink_metadata(dest).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(StorageError::SecurityViolation("config path must not be a symlink".into()));
    }
    let parent = dest.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(p) = parent { fs::create_dir_all(p)?; }
    let mut tmp_name = dest.as_os_str().to_os_string();
    tmp_name.push(format!(".{}.{}.tmp", std::process::id(), TMP_SEQ.fetch_add(1, Ordering::Relaxed)));
    let tmp_path = PathBuf::from(tmp_name);
    let write_res = (|| -> Result<(), StorageError> {
        let mut opts = OpenOptions::new(); opts.write(true).create_new(true); apply_unix_open_flags(&mut opts, true);
        let mut f = opts.open(&tmp_path)?; f.write_all(data)?; f.sync_all()?; drop(f); fs::rename(&tmp_path, dest)?; Ok(())
    })();
    if write_res.is_err() { let _ = fs::remove_file(&tmp_path); return write_res; }
    #[cfg(unix)]
    if let Some(p) = parent { if let Ok(dir) = fs::File::open(p) { let _ = dir.sync_all(); } }
    Ok(())
}
/// Best-effort overwrites a regular non-symlink file with zeros and deletes it.
pub(super) fn wipe_and_remove_file(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else { return; };
    if meta.file_type().is_symlink() || !meta.is_file() { return; }
    let mut opts = OpenOptions::new(); opts.write(true); apply_unix_open_flags(&mut opts, false);
    if let Ok(mut f) = opts.open(path) {
        let (zeros, mut rem) = ([0u8; 4096], meta.len().min(MAX_WIPE_BYTES));
        while rem > 0 { let n = (rem as usize).min(4096); if f.write_all(&zeros[..n]).is_err() { break; } rem -= n as u64; }
        let _ = f.sync_all();
    }
    let _ = fs::remove_file(path);
}

#[inline]
pub(super) fn is_windows_reserved_name(s: &str) -> bool {
    let base = s.split('.').next().unwrap_or(s).to_ascii_uppercase();
    matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4"
        | "COM5" | "COM6" | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2" | "LPT3" | "LPT4"
        | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9")
}

/// Derives a slot-isolated log path from `config_path` stem; rejects Windows reserved device names.
pub(super) fn resolve_log_path(config_path: &Path) -> Option<PathBuf> {
    let parent = config_path.parent().filter(|p| !p.as_os_str().is_empty())?;
    let log_name = match config_path.file_stem().and_then(|s| s.to_str()) {
        Some(stem) if !stem.is_empty() => {
            let clean = stem.strip_prefix("active_").unwrap_or(stem);
            if is_windows_reserved_name(clean) || is_windows_reserved_name(stem) { return None; }
            let safe = !clean.is_empty() && clean.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if safe { format!("{clean}.log") } else { "xray.log".to_owned() }
        }
        _ => "xray.log".to_owned(),
    };
    let logs_dir = parent.join("logs");
    fs::create_dir_all(&logs_dir).ok()?;
    Some(logs_dir.join(log_name))
}

/// Opens a truncated stdout/stderr pair for the supervised core process (rejects symlinks).
pub(super) fn open_log_stdio(log_path: &Option<PathBuf>) -> (Stdio, Stdio) {
    let Some(path) = log_path else { return (Stdio::null(), Stdio::null()); };
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink() || !m.is_file()) {
        return (Stdio::null(), Stdio::null());
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    apply_unix_open_flags(&mut opts, true);
    let Ok(out_file) = opts.open(path) else { return (Stdio::null(), Stdio::null()); };
    match out_file.try_clone() {
        Ok(err_file) => (Stdio::from(out_file), Stdio::from(err_file)),
        Err(_) => (Stdio::null(), Stdio::from(out_file)),
    }
}

/// Attempts graceful termination (`CTRL_BREAK_EVENT` / `SIGTERM`) for 400 ms before `kill()`.
pub(super) fn graceful_stop_child(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) { return; }
    let pid = child.id();
    if pid != 0 && send_graceful_signal(pid) {
        let deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT;
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) { return; }
            std::thread::sleep(GRACEFUL_POLL_INTERVAL);
        }
    }
    if !matches!(child.try_wait(), Ok(Some(_))) { let _ = child.kill(); }
    let _ = child.wait();
}

#[cfg(windows)]
fn send_graceful_signal(pid: u32) -> bool {
    use core::mem;
    use crate::os::win32::ffi::{kernel32::{GetModuleHandleW, GetProcAddress}, types::{to_wide_null, BOOL, DWORD}};
    type GenCtrlEventFn = unsafe extern "system" fn(DWORD, DWORD) -> BOOL;
    let module = unsafe { GetModuleHandleW(to_wide_null("kernel32.dll").as_ptr()) };
    if module.is_null() { return false; }
    let sym = unsafe { GetProcAddress(module, b"GenerateConsoleCtrlEvent\0".as_ptr()) };
    if sym.is_null() { return false; }
    let func: GenCtrlEventFn = unsafe { mem::transmute_copy(&sym) };
    unsafe { func(1, pid) != 0 } // CTRL_BREAK_EVENT = 1
}

#[cfg(unix)]
fn send_graceful_signal(pid: u32) -> bool {
    extern "C" { fn kill(pid: i32, sig: i32) -> i32; }
    i32::try_from(pid).is_ok_and(|p| p > 0 && unsafe { kill(p, 15) == 0 })
}

#[cfg(not(any(windows, unix)))]
fn send_graceful_signal(_pid: u32) -> bool { false }
