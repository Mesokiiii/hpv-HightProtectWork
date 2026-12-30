//! Subscription theme and asset sandbox.
//!
//! Enforces strict ID/filename validation, hard resource quotas, O(N) ReDoS-proof
//! CSS sanitization, binary magic & SVG XSS/XXE/SSRF filtering, atomic installs,
//! symlink-proof filesystem jailing, and isolated `hpw-theme://` serving with CSP.

pub mod asset_sandbox;
mod bin_validate;
pub mod builtins;
pub mod bundle;
mod css_image_set;
pub mod css_sandbox;
mod css_selectors;
mod css_url;
pub mod quota;
pub mod store;
mod store_fs;
mod store_io;
mod store_stage;
mod store_uri;
mod svg_attrs;
mod svg_sandbox;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_store;

pub use asset_sandbox::{validate_asset_bytes, AssetKind};
pub use builtins::{is_builtin, resolve_builtin, BUILTIN_THEMES};
pub use bundle::{pack_signed_theme, unpack_and_verify_theme, ThemeBundle};
pub use css_sandbox::{rewrite_css_scheme, sanitize_theme_css, PROTECTED_SELECTORS};
pub use quota::{
    is_windows_reserved_stem, theme_id_for_subscription, validate_asset_name, validate_theme_id,
    ThemeError, MAX_ASSETS_PER_THEME, MAX_ASSET_BYTES, MAX_ASSET_NAME_LEN, MAX_CSS_BYTES,
    MAX_GLOBAL_THEME_BYTES, MAX_INSTALLED_THEMES, MAX_THEME_ID_LEN, MAX_THEME_TOTAL_BYTES,
};
pub use store::{parse_theme_uri, ServedThemeAsset, ThemeStore, CSP_ASSET};
