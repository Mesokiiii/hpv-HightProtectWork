//! Symlink-safe, bounded log tail reader and hardened external URL / OS target launcher.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MAX_URL_BYTES: usize = 512;
const MAX_LOG_FILES: usize = 16;
const MAX_LOG_TAIL_BYTES: usize = 16_384;
const MAX_LOG_TOTAL_BYTES: usize = 128 * 1024;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Strictly validates external `https://` or `tg://` URLs (zero shell chars, zero `@` userinfo).
pub fn validate_external_url(raw: &str) -> Result<&str, String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > MAX_URL_BYTES {
        return Err(format!("URL length must be 1..={MAX_URL_BYTES} bytes"));
    }
    let rest = t.strip_prefix("https://").or_else(|| t.strip_prefix("tg://"))
        .ok_or_else(|| "only https:// and tg:// URLs are permitted".to_owned())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("URL authority cannot be empty or contain userinfo (@)".into());
    }
    if t.bytes().any(|b| !(0x21..=0x7E).contains(&b) || b"&|;`$<>\"'\\".contains(&b)) {
        return Err("URL contains forbidden whitespace or shell character".into());
    }
    Ok(t)
}

/// Opens a validated URL or directory using explicit `System32` binaries on Windows.
pub(super) fn spawn_os_target(target: &str, is_dir: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        let mut c = if is_dir {
            std::process::Command::new(crate::win_sys::system32_exe("explorer.exe")?)
        } else {
            let mut x = std::process::Command::new(crate::win_sys::system32_exe("rundll32.exe")?);
            x.arg("url.dll,FileProtocolHandler");
            x
        };
        c.arg(target).spawn().map_err(|e| format!("launch failed: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = is_dir;
        std::process::Command::new("xdg-open").arg(target).spawn().map_err(|e| format!("launch failed: {e}"))?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (target, is_dir);
        Err("unsupported OS".into())
    }
}

/// Reads bounded tails from up to 16 regular `.log` files (`<= 128 KiB` total output).
pub(super) fn read_recent_logs_bounded(data_dir: &Path) -> String {
    let (mut out, mut seen_files) = (String::new(), 0usize);
    for dir in [data_dir.join("logs"), data_dir.to_path_buf()] {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            if seen_files >= MAX_LOG_FILES || out.len() >= MAX_LOG_TOTAL_BYTES { break; }
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("log") { continue; }
            let Ok(meta) = fs::symlink_metadata(&path) else { continue };
            if !meta.file_type().is_file() || meta.file_type().is_symlink() || is_reparse(&meta) { continue; }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("app.log");
            let header = format!("=== {name} ===\n");
            let remaining = MAX_LOG_TOTAL_BYTES.saturating_sub(out.len());
            if remaining <= header.len() { break; }
            let read_cap = (remaining - header.len()).min(MAX_LOG_TAIL_BYTES);
            let Some(tail) = read_file_tail(&path, meta.len(), read_cap) else { continue };
            seen_files += 1;
            out.push_str(&header);
            let text = String::from_utf8_lossy(&tail);
            let allowed = MAX_LOG_TOTAL_BYTES.saturating_sub(out.len());
            out.push_str(truncate_utf8(&text, allowed));
            if !out.ends_with('\n') && out.len() < MAX_LOG_TOTAL_BYTES { out.push('\n'); }
        }
    }
    if out.is_empty() { "Журнал пока пуст".into() } else { out }
}

fn read_file_tail(path: &Path, file_len: u64, max_bytes: usize) -> Option<Vec<u8>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    { use std::os::unix::fs::OpenOptionsExt; opts.custom_flags(0x20000); }
    let mut file: File = opts.open(path).ok()?;
    let _ = file.seek(SeekFrom::Start(file_len.saturating_sub(max_bytes as u64)));
    let mut buf = Vec::with_capacity(max_bytes.min(file_len as usize));
    let _ = file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes { return s; }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) { end -= 1; }
    &s[..end]
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    { use std::os::windows::fs::MetadataExt; (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 }
    #[cfg(not(windows))]
    { let _ = meta; false }
}
