//! `ThemeStore`: atomic validated installs,
//! symlink-proof serving, strict CSP headers, and `hpw-theme://` URI resolution.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::asset_sandbox::AssetKind;
use super::builtins::{is_builtin, resolve_builtin, BUILTIN_THEMES};
use super::css_sandbox::sanitize_theme_css;
use super::quota::{
    validate_theme_id, ThemeError, MAX_ASSETS_PER_THEME, MAX_ASSET_BYTES, MAX_CSS_BYTES,
};
use super::store_fs::{
    canonical_confined_read, list_installed_dirs, remove_confined_theme, resolve_confined_target,
};
use super::store_io::enforce_global_quota;
use super::store_stage::{
    atomic_stage_install, read_active_file, validate_bundle_assets, write_active_file,
};
use super::store_uri::parse_rel_path;

pub use super::store_uri::parse_theme_uri;

/// Strict sandboxed Content-Security-Policy applied to every served theme asset.
pub const CSP_ASSET: &str = "default-src 'none'; sandbox";

const ACTIVE_FILE: &str = "active.txt";

/// Immutable asset payload served by [`ThemeStore::resolve_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedThemeAsset {
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
    pub csp: &'static str,
}

/// Sandboxed theme repository rooted at `<data_dir>/themes` (or in-memory built-ins only).
#[derive(Debug, Clone)]
pub struct ThemeStore {
    root_dir: Option<PathBuf>,
}

impl ThemeStore {
    /// Opens a disk-backed theme store rooted at `<data_dir>/themes`.
    pub fn open(data_dir: &Path) -> Self { Self { root_dir: Some(data_dir.join("themes")) } }

    /// Creates a zero-disk fallback store serving only embedded built-in themes.
    pub fn in_memory() -> Self { Self { root_dir: None } }

    /// Returns the `<data_dir>/themes` root path if disk-backed.
    #[inline]
    pub fn root_dir(&self) -> Option<&Path> { self.root_dir.as_deref() }

    /// Lists all available theme IDs (always includes `"default"` and `"obsidian-pq"`).
    pub fn list_themes(&self) -> Vec<String> {
        let mut set: BTreeSet<String> = BUILTIN_THEMES.iter().map(|&s| s.to_owned()).collect();
        if let Some(root) = self.root_dir.as_deref() {
            set.extend(list_installed_dirs(root));
        }
        set.into_iter().collect()
    }

    /// Returns `true` if `theme_id` is valid and exists as a built-in or installed theme.
    pub fn has_theme(&self, theme_id: &str) -> bool {
        if validate_theme_id(theme_id).is_err() {
            return false;
        }
        is_builtin(theme_id)
            || self.root_dir.as_deref().is_some_and(|r| resolve_confined_target(r, theme_id, None).is_ok())
    }

    /// Returns the persisted active theme ID, falling back to `"default"`.
    pub fn active_theme(&self) -> String {
        let Some(root) = self.root_dir.as_deref() else { return "default".to_owned() };
        match read_active_file(root, ACTIVE_FILE) {
            Some(id) if self.has_theme(&id) => id,
            _ => "default".to_owned(),
        }
    }

    /// Validates `theme_id` exists and persists it as the active theme if disk-backed.
    pub fn set_active_theme(&self, theme_id: &str) -> Result<(), ThemeError> {
        let theme_id = validate_theme_id(theme_id)?;
        if !self.has_theme(theme_id) {
            return Err(ThemeError::NotFound);
        }
        if let Some(root) = self.root_dir.as_deref() {
            write_active_file(root, ACTIVE_FILE, theme_id)?;
        }
        Ok(())
    }

    /// Validates CSS and all assets, then installs the theme atomically.
    pub fn install_theme(
        &self,
        theme_id: &str,
        raw_css: &[u8],
        assets: &[(&str, &[u8])],
    ) -> Result<usize, ThemeError> {
        let theme_id = validate_theme_id(theme_id)?;
        if is_builtin(theme_id) {
            return Err(ThemeError::InvalidId("cannot overwrite built-in theme"));
        }
        let root = self
            .root_dir
            .as_deref()
            .ok_or_else(|| ThemeError::Io("in-memory theme store is read-only".into()))?;
        if assets.len() > MAX_ASSETS_PER_THEME {
            return Err(ThemeError::QuotaExceeded("exceeds 32 assets per theme"));
        }
        let clean_css = sanitize_theme_css(theme_id, raw_css)?;
        let (checked, total) = validate_bundle_assets(clean_css.len(), assets)?;
        enforce_global_quota(root, theme_id, total)?;
        atomic_stage_install(root, theme_id, &clean_css, &checked)?;
        Ok(total)
    }

    /// Deletes a user-installed theme directory; refuses removing built-ins or symlinks.
    pub fn remove_theme(&self, theme_id: &str) -> Result<(), ThemeError> {
        let theme_id = validate_theme_id(theme_id)?;
        if is_builtin(theme_id) {
            return Err(ThemeError::InvalidId("cannot remove built-in theme"));
        }
        let root = self
            .root_dir
            .as_deref()
            .ok_or_else(|| ThemeError::Io("in-memory theme store is read-only".into()))?;
        remove_confined_theme(root, theme_id)
    }

    /// Serves `"theme.css"`, `"<asset>"`, or `"assets/<asset>"` with symlink & jail checks.
    pub fn resolve_request(&self, theme_id: &str, rel_path: &str) -> Result<ServedThemeAsset, ThemeError> {
        let theme_id = validate_theme_id(theme_id)?;
        let (kind, asset_name) = parse_rel_path(rel_path)?;
        if is_builtin(theme_id) {
            let bytes = resolve_builtin(theme_id, asset_name).ok_or(ThemeError::NotFound)?;
            return Ok(ServedThemeAsset { content_type: kind.content_type(), bytes: bytes.to_vec(), csp: CSP_ASSET });
        }
        let root = self.root_dir.as_deref().ok_or(ThemeError::NotFound)?;
        let cap = if kind == AssetKind::Css { MAX_CSS_BYTES } else { MAX_ASSET_BYTES };
        let bytes = canonical_confined_read(root, theme_id, asset_name, cap)?;
        Ok(ServedThemeAsset { content_type: kind.content_type(), bytes, csp: CSP_ASSET })
    }

    /// Resolves a full `hpw-theme://` or `http(s)://hpw-theme.localhost/` URI.
    pub fn resolve_uri(&self, uri: &str) -> Result<ServedThemeAsset, ThemeError> {
        let (theme_id, rel) = parse_theme_uri(uri)?;
        self.resolve_request(theme_id, rel)
    }
}
