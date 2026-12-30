//! Integration & red-team tests for Layers 5-7 (`ThemeStore`, quotas, symlinks,
//! built-ins, URI parsing, subscription jail isolation, and `SubscriptionMeta::theme_url`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::protocol::SubscriptionMeta;

use super::asset_sandbox::{validate_asset_bytes, AssetKind};
use super::builtins::{DEFAULT_CSS, OBSIDIAN_PQ_CSS, OBSIDIAN_PQ_SHIELD_SVG};
use super::bundle::pack_signed_theme;
use super::css_sandbox::sanitize_theme_css;
use super::quota::{
    theme_id_for_subscription, validate_theme_id, ThemeError, MAX_ASSETS_PER_THEME,
    MAX_ASSET_BYTES, MAX_CSS_BYTES, MAX_INSTALLED_THEMES,
};
use super::store::{parse_theme_uri, ThemeStore, CSP_ASSET};
use super::tests::make_valid_png;
use crate::crypto::signatures::ed25519::Ed25519Secret;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let n = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("hpw-theme-{tag}-{}-{n}", std::process::id()));
        fs::create_dir_all(&d).expect("mkdir");
        Self(d)
    }
}
impl Drop for TempDir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
fn png_with_pad(pad: usize) -> Vec<u8> { make_valid_png(16, 16, &vec![b'x'; pad]) }

#[test]
fn builtins_pass_own_sandbox_and_serve_in_memory() {
    assert!(sanitize_theme_css("default", DEFAULT_CSS).is_ok());
    assert!(sanitize_theme_css("obsidian-pq", OBSIDIAN_PQ_CSS).is_ok());
    assert!(validate_asset_bytes(AssetKind::Svg, OBSIDIAN_PQ_SHIELD_SVG).is_ok());

    let mem = ThemeStore::in_memory();
    assert_eq!(mem.list_themes(), vec!["default".to_owned(), "obsidian-pq".to_owned()]);
    assert_eq!(mem.active_theme(), "default");
    let css = mem.resolve_request("obsidian-pq", "theme.css").expect("obsidian css");
    assert_eq!((css.content_type, css.csp), ("text/css; charset=utf-8", CSP_ASSET));
    let svg = mem.resolve_uri("http://hpw-theme.localhost/obsidian-pq/shield.svg").expect("shield");
    assert_eq!(svg.content_type, "image/svg+xml");
    assert_eq!(mem.resolve_request("default", "shield.svg"), Err(ThemeError::NotFound));
    assert!(mem.remove_theme("default").is_err());
    assert!(mem.install_theme("obsidian-pq", b":root{}", &[]).is_err());
}

#[test]
fn store_install_serve_active_and_quota_bombs() {
    let tmp = TempDir::new("store");
    let store = ThemeStore::open(&tmp.0);
    let png = png_with_pad(0);
    let css = b":root { --hpw-hero-bg: url(assets/bg.png); }";
    let written = store.install_theme("neon-1", css, &[("bg.png", &png)]).expect("install");
    assert!(written > png.len() && store.has_theme("neon-1"));
    assert!(store.list_themes().contains(&"neon-1".to_owned()));

    store.set_active_theme("neon-1").expect("set active");
    assert_eq!(store.active_theme(), "neon-1");
    let served = store.resolve_uri("hpw-theme://localhost/neon-1/theme.css").expect("css");
    assert!(core::str::from_utf8(&served.bytes).unwrap().contains("hpw-theme://neon-1/bg.png"));
    let img = store.resolve_request("neon-1", "assets/bg.png").expect("png");
    assert_eq!((img.bytes.as_slice(), img.content_type, img.csp), (png.as_slice(), "image/png", CSP_ASSET));
    assert!(store.resolve_request("neon-1", "../obsidian-pq/theme.css").is_err());
    assert!(store.resolve_request("neon-1", "assets/../../secret.png").is_err());

    let huge_css = vec![b' '; MAX_CSS_BYTES + 1];
    assert!(matches!(store.install_theme("bomb1", &huge_css, &[]), Err(ThemeError::QuotaExceeded(_))));
    let big_png = png_with_pad(MAX_ASSET_BYTES);
    assert!(matches!(store.install_theme("bomb2", b":root{}", &[("a.png", &big_png)]), Err(ThemeError::QuotaExceeded(_))));
    let half = png_with_pad(MAX_ASSET_BYTES - 32);
    let over_2m = [("a.png", &half[..]), ("b.png", &half[..]), ("c.png", &half[..]), ("d.png", &half[..]), ("e.png", &half[..])];
    assert!(matches!(store.install_theme("bomb3", b":root{}", &over_2m), Err(ThemeError::QuotaExceeded(_))));
    assert!(!store.has_theme("bomb3"));

    let names: Vec<String> = (0..=MAX_ASSETS_PER_THEME).map(|i| format!("a{i}.png")).collect();
    let refs: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), png.as_slice())).collect();
    assert!(matches!(store.install_theme("bomb4", b":root{}", &refs), Err(ThemeError::QuotaExceeded(_))));

    store.remove_theme("neon-1").expect("remove");
    assert!(!store.has_theme("neon-1") && store.active_theme() == "default");
}

#[test]
fn symlink_escape_is_rejected_and_subscription_jails_are_isolated() {
    let tmp = TempDir::new("sym");
    let store = ThemeStore::open(&tmp.0);
    let sub_a = theme_id_for_subscription("https://provider-a.example/sub/1");
    let sub_b = theme_id_for_subscription("https://provider-b.example/sub/2");
    assert!(sub_a.starts_with("sub-") && sub_a.len() == 20 && validate_theme_id(&sub_a).is_ok());
    assert_ne!(sub_a, sub_b);
    let cross = format!(":root {{ --x: url(\"hpw-theme://{sub_b}/logo.png\"); }}");
    assert!(matches!(store.install_theme(&sub_a, cross.as_bytes(), &[]), Err(ThemeError::UnsafeCss(_))));

    let secret = tmp.0.join("secret.txt");
    fs::write(&secret, b"TOP_SECRET").unwrap();
    store.install_theme(&sub_a, b":root{}", &[("logo.png", &png_with_pad(0))]).unwrap();
    let link = store.root_dir().unwrap().join(&sub_a).join("assets").join("leak.png");
    #[cfg(unix)] {
        std::os::unix::fs::symlink(&secret, &link).expect("create unix symlink");
        assert_eq!(store.resolve_request(&sub_a, "leak.png"), Err(ThemeError::SymlinkRejected));
    }
    #[cfg(windows)]
    if std::os::windows::fs::symlink_file(&secret, &link).is_ok() {
        assert_eq!(store.resolve_request(&sub_a, "leak.png"), Err(ThemeError::SymlinkRejected));
    }
}

#[test]
fn uri_parser_and_subscription_theme_url_header_sanitization() {
    assert_eq!(parse_theme_uri("hpw-theme://obsidian-pq/shield.svg"), Ok(("obsidian-pq", "shield.svg")));
    assert_eq!(parse_theme_uri("hpw-theme://localhost/default/theme.css"), Ok(("default", "theme.css")));
    assert_eq!(parse_theme_uri("http://hpw-theme.localhost/sub-0123456789abcdef/a.png"), Ok(("sub-0123456789abcdef", "a.png")));
    assert_eq!(parse_theme_uri("https://hpw-theme.localhost/default/theme.css"), Ok(("default", "theme.css")));
    assert!(parse_theme_uri("https://evil.example/default/theme.css").is_err());
    assert!(parse_theme_uri("hpw-theme://default/theme.css?x=1").is_err());
    assert!(parse_theme_uri("hpw-theme://default/../secret.txt").is_err());
    assert!(parse_theme_uri("hpw-theme://default/evil.exe").is_err());
    let sk = Ed25519Secret::from_seed(&[0x11; 32]);
    assert!(matches!(pack_signed_theme("default", ":root{}", &[], &sk), Err(ThemeError::InvalidId(_))));
    assert!(matches!(pack_signed_theme("obsidian-pq", ":root{}", &[], &sk), Err(ThemeError::InvalidId(_))));

    let tmp = TempDir::new("gquota");
    let store = ThemeStore::open(&tmp.0);
    for i in 0..MAX_INSTALLED_THEMES { store.install_theme(&format!("t-{i}"), b":root{}", &[]).expect("install"); }
    assert!(matches!(store.install_theme("t-overflow", b":root{}", &[]), Err(ThemeError::QuotaExceeded(_))));

    let ok = SubscriptionMeta::parse_from_headers([("Profile-Theme-Url", "HTTPS://cdn.example.org/t.json")]);
    assert_eq!(ok.theme_url.as_deref(), Some("https://cdn.example.org/t.json"));
    let x_ok = SubscriptionMeta::parse_from_headers([("X-Theme-Url", "https://cdn.example.org/x.json")]);
    assert_eq!(x_ok.theme_url.as_deref(), Some("https://cdn.example.org/x.json"));

    let too_long = format!("https://cdn.example.org/{}", "a".repeat(500));
    for bad in ["http://insecure.example/t.json", "javascript:alert(1)", "https://evil.example/t\r\nX: 1", "https://evil.example/t\0", "https://user:pass@evil.example/t.json", "€€€€€€€€€", too_long.as_str()] {
        assert_eq!(SubscriptionMeta::parse_from_headers([("Profile-Theme-Url", bad)]).theme_url, None);
    }
}
