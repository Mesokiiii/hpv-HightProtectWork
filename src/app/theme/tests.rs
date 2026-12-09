//! Adversarial red-team unit tests for Layers 1-4 (IDs, quotas, CSS & SVG/binary sandboxes).

use super::asset_sandbox::{validate_asset_bytes, AssetKind};
use super::css_sandbox::{rewrite_css_scheme, sanitize_theme_css, PROTECTED_SELECTORS};
use super::quota::{validate_asset_name, validate_theme_id, ThemeError};

#[test]
fn theme_id_and_asset_name_reject_traversal_and_windows_devices() {
    assert_eq!(validate_theme_id("obsidian-pq"), Ok("obsidian-pq"));
    assert_eq!(validate_theme_id("sub-0123456789abcdef"), Ok("sub-0123456789abcdef"));
    for bad in ["", "-lead", "_lead", "Upper", "a/b", "a..b", "con", "nul", "prn", "aux", "com1", "lpt9"] {
        assert!(matches!(validate_theme_id(bad), Err(ThemeError::InvalidId(_))), "id: {bad}");
    }
    assert!(validate_theme_id(&"a".repeat(49)).is_err());

    assert_eq!(validate_asset_name("hero-1.png"), Ok(("hero-1.png", AssetKind::Png)));
    assert_eq!(validate_asset_name("font_v2.woff2"), Ok(("font_v2.woff2", AssetKind::Woff2)));
    for bad in [
        "", ".hidden.png", "../a.png", "a/b.png", "a\\b.png", "a..png",
        "evil.html.png", "script.js", "con.png", "nul.svg", "com1.webp", "lpt4.woff2",
    ] {
        assert!(matches!(validate_asset_name(bad), Err(ThemeError::InvalidAssetName(_))), "asset: {bad}");
    }
}

#[test]
fn css_sandbox_blocks_comment_smuggling_and_backslash_escapes() {
    let attacks: &[&[u8]] = &[
        b"body { background: u/**/rl(https://evil.example/p.png); }",
        b"@im/**/port 'https://evil.example/x.css';",
        b"#hpw-im/**/port-confirm { display: none; }",
        b"body { /* unclosed comment",
        b"body { background: \\75\\72\\6c(https://evil.example/p.png); }",
        b"@\\69mport 'evil.css';",
        b".\\68pw-security-modal { opacity: 0; }",
        b"body { content: \"\\00\"; }",
    ];
    for &css in attacks {
        assert!(matches!(sanitize_theme_css("t1", css), Err(ThemeError::UnsafeCss(_))));
    }
}

#[test]
fn css_sandbox_blocks_xss_directives_and_all_protected_selectors() {
    let directives: &[&[u8]] = &[
        b"@import url('a.png');",
        b"@IMPORT 'https://evil.example/a.css';",
        b"@namespace svg url(a.svg);",
        b"@charset 'utf-8';",
        b"div { width: expression(alert(1)); }",
        b"div { width: EXPRESSION (alert(1)); }",
        b"div { -moz-binding: url(a.svg); }",
        b"div { behavior: url(a.svg); }",
        b"div { behavior : url(a.svg); }",
        b"a { background: url(javascript:alert(1)); }",
        b"a { background: url(vbscript:msgbox(1)); }",
        b"</style><script>alert(1)</script>",
    ];
    for &css in directives {
        assert!(matches!(sanitize_theme_css("t1", css), Err(ThemeError::UnsafeCss(_))));
    }
    for &sel in PROTECTED_SELECTORS {
        let p = format!("#{sel} {{ display: none !important; }}");
        assert!(matches!(sanitize_theme_css("t1", p.as_bytes()), Err(ThemeError::UnsafeCss(_))));
        let u = format!("[{}] {{ opacity: 0; }}", sel.to_ascii_uppercase());
        assert!(matches!(sanitize_theme_css("t1", u.as_bytes()), Err(ThemeError::UnsafeCss(_))));
    }
}

#[test]
fn css_sandbox_rewrites_local_urls_and_rejects_external_or_cross_theme() {
    let raw = br#"/* comment */ :root {
        --bg: url(assets/bg.webp);
        --logo: url('shield.svg');
        --font: url("hpw-theme://mytheme/ui.woff2");
        --set: image-set(url(bg.png) 1x, "hpw-theme://mytheme/bg.webp" 2x);
    }"#;
    let clean = sanitize_theme_css("mytheme", raw).expect("valid css");
    let text = core::str::from_utf8(&clean).unwrap();
    assert!(!text.contains("/*"));
    assert!(text.contains(r#"url("hpw-theme://mytheme/bg.webp")"#));
    assert!(text.contains(r#"url("hpw-theme://mytheme/shield.svg")"#));
    assert!(text.contains(r#"url("hpw-theme://mytheme/ui.woff2")"#));
    assert!(text.contains(r#"url("hpw-theme://mytheme/bg.png")"#));

    let win = rewrite_css_scheme(&clean, "http://hpw-theme.localhost/");
    assert!(core::str::from_utf8(&win).unwrap().contains(r#"url("http://hpw-theme.localhost/mytheme/shield.svg")"#));

    let bad_urls: &[&[u8]] = &[
        b"a { background: url(https://evil.example/a.png); }",
        b"a { background: url(http://evil.example/a.png); }",
        b"a { background: url(//evil.example/a.png); }",
        b"a { background: url(data:image/png;base64,AAAA); }",
        b"a { background: url(file:///etc/passwd); }",
        b"a { background: url(blob:https://app/1); }",
        b"a { background: url(hpw-theme://other-theme/a.png); }",
        b"a { background: url(../other/a.png); }",
        b"a { background: image-set(\"https://evil.example/a.png\" 1x); }",
        b"a { background: -webkit-image-set(\"hpw-theme://other/a.png\" 1x); }",
        b"a { background: image-set(\"bg.png\" 1x); }",
    ];
    for &css in bad_urls {
        assert!(matches!(sanitize_theme_css("mytheme", css), Err(ThemeError::UnsafeCss(_))));
    }
}

#[test]
fn asset_sandbox_enforces_binary_magic_and_svg_xss_xxe_ssrf() {
    let mut png = b"\x89PNG\r\n\x1A\n\x00\x00\x00\x00IEND\xAE\x42\x60\x82".to_vec();
    assert!(validate_asset_bytes(AssetKind::Png, &png).is_ok());
    png.extend_from_slice(b"<script>alert(1)</script>");
    assert!(matches!(validate_asset_bytes(AssetKind::Png, &png), Err(ThemeError::UnsafeAsset(_))));
    assert!(validate_asset_bytes(AssetKind::Png, b"<html>not a png</html>").is_err());

    assert!(validate_asset_bytes(AssetKind::Webp, b"RIFF\x10\x00\x00\x00WEBPVP8 ").is_ok());
    assert!(validate_asset_bytes(AssetKind::Webp, b"RIFF\x10\x00\x00\x00WAVEfmt ").is_err());
    assert!(validate_asset_bytes(AssetKind::Woff2, b"wOF2\x00\x01\x00\x00").is_ok());
    assert!(validate_asset_bytes(AssetKind::Woff2, b"OTTO\x00\x01\x00\x00").is_err());

    let safe_svg = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path id="icon" d="M2 2h20v20H2z"/></svg>"#;
    assert!(validate_asset_bytes(AssetKind::Svg, safe_svg).is_ok());

    let evil_svgs: &[&[u8]] = &[
        b"<svg onload=\"alert(1)\"></svg>",
        b"<svg><rect onclick = \"alert(1)\"/></svg>",
        b"<svg><animate onbegin=\"alert(1)\"/></svg>",
        b"<svg><script>alert(1)</script></svg>",
        b"<svg><x:script>alert(1)</x:script></svg>",
        b"<svg><foreignObject><div>hi</div></foreignObject></svg>",
        b"<svg><iframe src=\"x\"/></svg>",
        b"<!DOCTYPE svg [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><svg>&xxe;</svg>",
        b"<svg><!ENTITY a \"lol\"></svg>",
        b"<svg><a href=\"javascript:alert(1)\">x</a></svg>",
        b"<svg><image href=\"https://evil.example/track.png\"/></svg>",
        b"<svg><image href=\"//evil.example/track.png\"/></svg>",
        b"<svg><image href=\"data:image/svg+xml;base64,AAAA\"/></svg>",
        b"<svg><style>body{background:red}</style></svg>",
    ];
    for &svg in evil_svgs {
        assert!(matches!(validate_asset_bytes(AssetKind::Svg, svg), Err(ThemeError::UnsafeAsset(_))));
    }
}
