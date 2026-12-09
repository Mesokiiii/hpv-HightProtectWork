//! Atomic config file writing and per-slot log file management for `CoreSupervisor`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::storage::StorageError;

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
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, dest)?;
    Ok(())
}

/// Derives a slot-isolated log path from `config_path` stem to avoid A/B log lock contention.
///
/// Examples: `active_xray_a.json` -> `logs/xray_a.log`, `active_xray_b.json` -> `logs/xray_b.log`,
/// fallback -> `logs/xray.log`.
pub(super) fn resolve_log_path(config_path: &Path) -> Option<PathBuf> {
    let parent = config_path.parent().filter(|p| !p.as_os_str().is_empty())?;
    let logs_dir = parent.join("logs");
    fs::create_dir_all(&logs_dir).ok()?;
    let log_name = match config_path.file_stem().and_then(|s| s.to_str()) {
        Some(stem) if !stem.is_empty() => {
            let clean = stem.strip_prefix("active_").unwrap_or(stem);
            let safe = !clean.is_empty()
                && clean
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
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
