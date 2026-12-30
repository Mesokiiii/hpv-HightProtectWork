//! Geodata asset directory resolution (`XRAY_LOCATION_ASSET`) and `.dat` capability probing.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use super::geoip::list_geoip_codes;
use super::geosite::list_geosite_codes;

/// Hard read cap per `.dat` file (64 MiB) preventing unbounded memory allocation on corrupt files.
const MAX_GEODATA_BYTES: u64 = 64 * 1024 * 1024;

/// Verified capabilities of the resolved `geoip.dat` / `geosite.dat` asset directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeodataCaps {
    pub asset_dir: Option<PathBuf>,
    pub has_geoip_ru: bool,
    pub has_geoip_telegram: bool,
    pub has_geoip_blacklist_ru: bool,
    pub has_geosite_category_ru: bool,
    pub has_geosite_telegram: bool,
    pub has_geosite_blocked_ru: bool,
}

impl GeodataCaps {
    /// Returns `true` iff both `geoip:ru` and `geosite:category-ru` are verified present.
    #[inline]
    pub const fn supports_ru_direct(&self) -> bool {
        self.has_geoip_ru && self.has_geosite_category_ru
    }

    /// Returns `true` iff at least one RU blocklist category is verified present.
    #[inline]
    pub const fn supports_blocked_ru(&self) -> bool {
        self.has_geoip_blacklist_ru || self.has_geosite_blocked_ru
    }
}

/// Builds deduplicated candidate directories in priority order:
/// `xray_exe.parent()` -> `current_exe().parent()` -> `data_dir/{geodata,core,.}` -> `Program Files\HPW`.
pub fn candidate_asset_dirs(xray_exe: Option<&Path>, data_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(6);
    if let Some(p) = xray_exe.and_then(Path::parent).filter(|p| !p.as_os_str().is_empty()) {
        push_unique(&mut dirs, p.to_path_buf());
    }
    if let Some(p) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        push_unique(&mut dirs, p);
    }
    if let Some(d) = data_dir.filter(|p| !p.as_os_str().is_empty()) {
        push_unique(&mut dirs, d.join("geodata"));
        push_unique(&mut dirs, d.join("core"));
        push_unique(&mut dirs, d.to_path_buf());
    }
    #[cfg(windows)]
    {
        if let Ok(pf) = std::env::var("ProgramFiles") {
            if !pf.trim().is_empty() { push_unique(&mut dirs, PathBuf::from(pf).join("HPW")); }
        }
        push_unique(&mut dirs, PathBuf::from(r"C:\Program Files\HPW"));
    }
    dirs
}

/// Resolves the best `XRAY_LOCATION_ASSET` directory (prefers dir containing both `.dat` files,
/// then either `.dat` file, falling back to `xray_exe.parent()`).
pub fn resolve_xray_asset_dir(xray_exe: Option<&Path>, data_dir: Option<&Path>) -> Option<PathBuf> {
    let candidates = candidate_asset_dirs(xray_exe, data_dir);
    if let Some(both) = candidates.iter().find(|d| d.join("geoip.dat").is_file() && d.join("geosite.dat").is_file()) {
        return Some(both.clone());
    }
    if let Some(any) = candidates.iter().find(|d| d.join("geoip.dat").is_file() || d.join("geosite.dat").is_file()) {
        return Some(any.clone());
    }
    xray_exe.and_then(Path::parent).filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf)
}

/// Inspects `geoip.dat` and `geosite.dat` inside `dir` using zero-copy Protobuf scanners.
pub fn probe_geodata_dir(dir: &Path) -> GeodataCaps {
    let mut caps = GeodataCaps::default();
    let mut found_any = false;

    if let Some(buf) = read_bounded_file(&dir.join("geoip.dat")) {
        found_any = true;
        if let Ok(codes) = list_geoip_codes(&buf) {
            for c in codes {
                if c.eq_ignore_ascii_case("RU") { caps.has_geoip_ru = true; }
                else if c.eq_ignore_ascii_case("TELEGRAM") { caps.has_geoip_telegram = true; }
                else if c.eq_ignore_ascii_case("BLACKLIST-RU") { caps.has_geoip_blacklist_ru = true; }
            }
        }
    }
    if let Some(buf) = read_bounded_file(&dir.join("geosite.dat")) {
        found_any = true;
        if let Ok(codes) = list_geosite_codes(&buf) {
            for c in codes {
                if c.eq_ignore_ascii_case("CATEGORY-RU") { caps.has_geosite_category_ru = true; }
                else if c.eq_ignore_ascii_case("TELEGRAM") { caps.has_geosite_telegram = true; }
                else if c.eq_ignore_ascii_case("BLOCKED-IN-RU") { caps.has_geosite_blocked_ru = true; }
            }
        }
    }
    if found_any {
        caps.asset_dir = Some(dir.to_path_buf());
    }
    caps
}

/// Resolves the best geodata asset directory across candidates and probes its actual `.dat` codes.
pub fn detect_geodata_caps(xray_exe: Option<&Path>, data_dir: Option<&Path>) -> GeodataCaps {
    let Some(dir) = resolve_xray_asset_dir(xray_exe, data_dir) else {
        return GeodataCaps::default();
    };
    let mut caps = probe_geodata_dir(&dir);
    if caps.asset_dir.is_none() {
        caps.asset_dir = Some(dir);
    }
    caps
}

fn read_bounded_file(path: &Path) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() { return None; }
    let len = meta.len();
    if len == 0 || len > MAX_GEODATA_BYTES { return None; }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(MAX_GEODATA_BYTES).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn push_unique(dirs: &mut Vec<PathBuf>, cand: PathBuf) {
    if !dirs.iter().any(|existing| existing == &cand) {
        dirs.push(cand);
    }
}
