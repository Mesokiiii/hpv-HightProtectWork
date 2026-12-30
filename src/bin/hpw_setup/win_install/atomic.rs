//! Path validation, atomic temp-file replacement, and multi-file rollback helpers.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;
use new_hpw::os::win32::random_array;
use crate::sfx_zip::{validate_entry_name, SfxEntry};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
struct Replaced { dst: PathBuf, backup: Option<PathBuf> }

/// Validates `--update-dir` / install target: absolute, canonical, no symlink/reparse point.
pub fn validate_update_dir(dir: &Path) -> Result<PathBuf, String> {
    let raw = dir.to_str().ok_or_else(|| "target directory is not valid UTF-8".to_string())?;
    if raw.is_empty() || raw.contains('\0') || !dir.is_absolute() {
        return Err(format!("target directory must be a valid absolute path: {}", dir.display()));
    }
    for comp in dir.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!("target directory must not contain '..': {}", dir.display()));
        }
    }
    let mut existing = dir;
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            return Err(format!("cannot resolve existing root for {}", dir.display()));
        };
        tail.push(name.to_owned());
        existing = existing.parent().ok_or_else(|| format!("no parent for {}", dir.display()))?;
    }
    check_ancestors_safe(existing)?;
    let canon_existing = fs::canonicalize(existing)
        .map_err(|e| format!("canonicalize {}: {e}", existing.display()))?;
    let mut target = canon_existing;
    for part in tail.into_iter().rev() { target.push(part); }
    fs::create_dir_all(&target).map_err(|e| format!("mkdir {}: {e}", target.display()))?;
    check_ancestors_safe(&target)?;
    fs::canonicalize(&target).map_err(|e| format!("canonicalize {}: {e}", target.display()))
}

fn check_ancestors_safe(path: &Path) -> Result<(), String> {
    let mut cur = path;
    loop {
        ensure_not_symlink_or_reparse(cur)?;
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    Ok(())
}

fn ensure_not_symlink_or_reparse(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("symlink_metadata {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink path: {}", path.display()));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & 0x0400) != 0 { return Err(format!("refusing reparse point path: {}", path.display())); }
    }
    Ok(())
}

pub fn extract_all_atomic(target_dir: &Path, entries: &[SfxEntry<'_>]) -> Result<(), String> {
    let dir = validate_update_dir(target_dir)?;
    let mut replaced: Vec<Replaced> = Vec::with_capacity(entries.len());
    for e in entries {
        if let Err(err) = validate_entry_name(e.name).and_then(|()| replace_one(&dir, e.name, e.data, &mut replaced)) {
            rollback_all(replaced);
            return Err(err);
        }
    }
    for r in replaced {
        if let Some(old) = r.backup { let _ = fs::remove_file(old); }
    }
    Ok(())
}

fn unique_sibling_path(dir: &Path, name: &str, suffix: &str) -> Result<PathBuf, String> {
    let rnd: [u8; 8] = random_array().map_err(|e| format!("CSPRNG failed: {e}"))?;
    let mut hex = String::with_capacity(16);
    for b in rnd { use core::fmt::Write; let _ = write!(hex, "{b:02x}"); }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(dir.join(format!("{name}.{}.{seq}.{hex}.{suffix}", std::process::id())))
}

fn create_unique_temp(dir: &Path, name: &str, data: &[u8]) -> Result<PathBuf, String> {
    for _ in 0..8 {
        let tmp = unique_sibling_path(dir, name, "upd.tmp")?;
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(data).and_then(|()| f.sync_all()) {
                    drop(f);
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("write/sync {}: {e}", tmp.display()));
                }
                return Ok(tmp);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create_new {}: {e}", tmp.display())),
        }
    }
    Err(format!("failed to allocate unique temp file for {name}"))
}

fn replace_one(dir: &Path, name: &str, data: &[u8], replaced: &mut Vec<Replaced>) -> Result<(), String> {
    let dst = dir.join(name);
    if dst.exists() { ensure_not_symlink_or_reparse(&dst)?; }
    let tmp = create_unique_temp(dir, name, data)?;
    let mut last_err = String::new();
    for attempt in 0..15 {
        let res = if dst.exists() {
            let old = unique_sibling_path(dir, name, "old")?;
            fs::rename(&dst, &old).and_then(|()| match fs::rename(&tmp, &dst) {
                Ok(()) => Ok(Some(old)),
                Err(e) => { let _ = fs::rename(&old, &dst); Err(e) }
            })
        } else {
            fs::rename(&tmp, &dst).map(|()| None)
        };
        match res {
            Ok(backup) => { replaced.push(Replaced { dst, backup }); return Ok(()); }
            Err(e) => { last_err = e.to_string(); if attempt < 14 { thread::sleep(Duration::from_millis(250)); } }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(format!("failed to replace {} after 15 attempts: {last_err}", dst.display()))
}

fn rollback_all(replaced: Vec<Replaced>) {
    for r in replaced.into_iter().rev() {
        match r.backup {
            Some(old) => { let _ = fs::remove_file(&r.dst); let _ = fs::rename(old, r.dst); }
            None => { let _ = fs::remove_file(r.dst); }
        }
    }
}
