//! Strict executable allowlist and streaming SHA3-512 verification for external cores.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::crypto::hash::Sha3_512;
use crate::lowlevel::ct::ct_eq_slice;
use crate::storage::StorageError;

/// Default allowed external core executable basenames (case-insensitive).
pub const DEFAULT_ALLOWED_BINARIES: &[&str] = &["xray.exe", "xray"];

/// Streams a file in 32 KiB chunks and computes its SHA3-512 digest.
pub fn compute_file_sha3_512(path: &Path) -> Result<[u8; 64], StorageError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha3_512::new();
    let mut chunk = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    Ok(hasher.finalize())
}

/// Validates that `exe_path` is a regular file whose canonical path sits inside one of
/// `allowed_dirs` and whose filename matches `allowed_names`.
pub fn verify_executable_path(
    exe_path: &Path,
    allowed_dirs: &[PathBuf],
    allowed_names: &[&str],
) -> Result<PathBuf, StorageError> {
    if allowed_dirs.is_empty() || allowed_names.is_empty() {
        return Err(StorageError::SecurityViolation(
            "executable allowlist must not be empty".into(),
        ));
    }

    let canon_exe = fs::canonicalize(exe_path).map_err(|e| {
        StorageError::SecurityViolation(format!("cannot resolve core executable: {e}"))
    })?;
    let meta = fs::metadata(&canon_exe)?;
    if !meta.is_file() {
        return Err(StorageError::SecurityViolation(
            "core executable path is not a regular file".into(),
        ));
    }

    let file_name = canon_exe
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| StorageError::SecurityViolation("non-UTF8 executable name".into()))?;
    if file_name.contains(':') || super::supervisor_io::is_windows_reserved_name(file_name) {
        return Err(StorageError::SecurityViolation("invalid executable filename".into()));
    }
    if !allowed_names
        .iter()
        .any(|allowed| file_name.eq_ignore_ascii_case(allowed))
    {
        return Err(StorageError::SecurityViolation(format!(
            "executable name '{file_name}' is not in allowlist"
        )));
    }

    let in_allowed_dir = allowed_dirs.iter().any(|dir| {
        fs::canonicalize(dir)
            .map(|canon_dir| canon_exe.starts_with(&canon_dir))
            .unwrap_or(false)
    });
    if !in_allowed_dir {
        return Err(StorageError::SecurityViolation(
            "executable path is outside allowed core directories".into(),
        ));
    }

    Ok(canon_exe)
}

/// Verifies both path allowlist and constant-time SHA3-512 hash of an external core binary.
pub fn verify_core_binary(
    exe_path: &Path,
    expected_sha3_512: &[u8; 64],
    allowed_dirs: &[PathBuf],
) -> Result<PathBuf, StorageError> {
    let verified = verify_executable_path(exe_path, allowed_dirs, DEFAULT_ALLOWED_BINARIES)?;
    let actual = compute_file_sha3_512(&verified)?;
    if !ct_eq_slice(&actual, expected_sha3_512) {
        return Err(StorageError::SecurityViolation(
            "external core SHA3-512 digest mismatch".into(),
        ));
    }
    Ok(verified)
}
