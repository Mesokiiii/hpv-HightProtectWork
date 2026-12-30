//! Strict byte-level hex parsing, symlink-safe bounded I/O, atomic writes, and ANSI stripping.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::os::win32::entropy::random_u64;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86", target_arch = "arm", target_arch = "riscv64")))]
pub(super) const UNIX_O_NOFOLLOW: i32 = 0x0002_0000;
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos", target_os = "watchos", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly"))]
pub(super) const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(unix, not(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86", target_arch = "arm", target_arch = "riscv64")),
    target_os = "macos", target_os = "ios", target_os = "tvos", target_os = "watchos",
    target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly",
))))]
pub(super) const UNIX_O_NOFOLLOW: i32 = 0;

/// Strict byte-level hex decoder accepting optional `0x`/`0X` prefix (no UTF-8 panics, no `+`).
pub(super) fn parse_hex_exact<const N: usize>(raw: &str, label: &str) -> Result<[u8; N], String> {
    let t = raw.trim();
    let bytes = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t).as_bytes();
    if bytes.len() != N * 2 {
        return Err(format!("{label} must be {} hex chars ({N} bytes), got {}", N * 2, bytes.len()));
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = decode_nibble(bytes[i * 2]).ok_or_else(|| format!("invalid hex character in {label}"))?;
        let lo = decode_nibble(bytes[i * 2 + 1]).ok_or_else(|| format!("invalid hex character in {label}"))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

#[inline]
fn decode_nibble(b: u8) -> Option<u8> {
    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
}

/// Opens a regular file refusing symlinks (`O_NOFOLLOW` on Unix) and enforcing `max_bytes`.
pub(super) fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("symlink or non-regular file rejected: {}", path.display()));
    }
    if meta.len() > max_bytes as u64 { return Err(format!("file exceeds {max_bytes} bytes: {}", path.display())); }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)] if UNIX_O_NOFOLLOW != 0 {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let fmeta = file.metadata().map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !fmeta.is_file() || fmeta.len() > max_bytes as u64 {
        return Err(format!("non-regular or oversized file rejected: {}", path.display()));
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() > max_bytes { return Err(format!("file exceeds {max_bytes} bytes: {}", path.display())); }
    Ok(buf)
}

/// Writes `data` atomically via CSPRNG temp file + `sync_all` + `rename` + `fsync(parent_dir)`.
pub(super) fn write_file_atomic(path: &Path, data: &[u8], secret: bool) -> Result<(), String> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!("refusing to overwrite symlink: {}", path.display()));
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    let fname = path.file_name().and_then(|n| n.to_str()).ok_or("invalid destination filename")?;
    let tmp = parent.join(format!(".{fname}.{:016x}.tmp", random_u64().map_err(|e| format!("CSPRNG error: {e}"))?));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)] {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if secret { 0o600 } else { 0o644 });
        if UNIX_O_NOFOLLOW != 0 { opts.custom_flags(UNIX_O_NOFOLLOW); }
    }
    let _ = secret;
    let res = opts.open(&tmp).and_then(|mut f| { f.write_all(data)?; f.sync_all() }).and_then(|()| fs::rename(&tmp, path));
    if let Err(e) = res { let _ = fs::remove_file(&tmp); return Err(format!("atomic write {}: {e}", path.display())); }
    sync_dir(parent)
}

/// Flushes directory metadata durability on Unix (`fsync(dir)`).
pub(super) fn sync_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)] fs::File::open(dir).and_then(|f| f.sync_all()).map_err(|e| format!("fsync dir {}: {e}", dir.display()))?;
    let _ = dir;
    Ok(())
}

/// Strips ANSI escape sequences (CSI/OSC/ESC), control chars, and Unicode BiDi controls.
pub(super) fn strip_ansi_ctrl(s: &str) -> String {
    let (mut out, mut chars) = (String::with_capacity(s.len()), s.chars().peekable());
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => { chars.next(); while let Some(nc) = chars.next() { if ('\x40'..='\x7e').contains(&nc) { break; } } }
                Some(']') => {
                    chars.next();
                    let mut esc = false;
                    while let Some(nc) = chars.next() { if nc == '\x07' || (esc && nc == '\\') { break; } esc = nc == '\x1b'; }
                }
                Some(_) => { chars.next(); }
                None => {}
            }
            continue;
        }
        if c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}') {
            continue;
        }
        out.push(c);
    }
    out
}
