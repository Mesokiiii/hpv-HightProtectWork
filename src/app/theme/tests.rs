//! Adversarial red-team unit tests for Layers 1-4 (IDs, quotas, CSS & SVG/binary sandboxes).

use super::asset_sandbox::{validate_asset_bytes, AssetKind};
use super::css_sandbox::{rewrite_css_scheme, sanitize_theme_css, PROTECTED_SELECTORS};
use super::quota::{validate_asset_name, validate_theme_id, ThemeError};

pub(super) fn make_valid_png(w: u32, h: u32, extra_text: &[u8]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 { c = if (c & 1) != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 }; }
        }
        !c
    }
    fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], body: &[u8]) {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        let s = out.len();
        out.extend_from_slice(tag);
        out.extend_from_slice(body);
        out.extend_from_slice(&crc32(&out[s..]).to_be_bytes());
    }
    let mut out = b"\x89PNG\r\n\x1A\n".to_vec();
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&w.to_be_bytes());
    ihdr[4..8].copy_from_slice(&h.to_be_bytes());
    ihdr[8] = 8; ihdr[9] = 2;
    push_chunk(&mut out, b"IHDR", &ihdr);
    if !extra_text.is_empty() { push_chunk(&mut out, b"tEXt", extra_text); }
    push_chunk(&mut out, b"IEND", &[]);
    out
}

fn make_vp8l_webp(w: u32, h: u32) -> Vec<u8> {
    let bits = ((w - 1) & 0x3FFF) | (((h - 1) & 0x3FFF) << 14);
    let mut chunk = vec![0x2F];
    chunk.extend_from_slice(&bits.to_le_bytes());
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&((12 + chunk.len()) as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(b"VP8L");
    out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
    out.extend_from_slice(&chunk);
    out
}

fn make_woff2(declared_len: u32, total_sfnt: u32) -> Vec<u8> {
    let mut b = vec![0u8; 48];
    b[0..4].copy_from_slice(b"wOF2");
    b[8..12].copy_from_slice(&declared_len.to_be_bytes());
    b[12..14].copy_from_slice(&1u16.to_be_bytes());
    b[16..20].copy_from_slice(&total_sfnt.to_be_bytes());
    b
}

#[test]
fn theme_id_and_asset_name_reject_traversal_and_windows_devices() {
    assert_eq!(validate_theme_id("obsidian-pq"), Ok("obsidian-pq"));
    for bad in ["", "-lead", "_lead", "Upper", "a/b", "a..b", "con", "nul", "prn", "aux", "com1", "lpt9"] {
        assert!(matches!(validate_theme_id(bad), Err(ThemeError::InvalidId(_))), "id: {bad}");
    }
    assert_eq!(validate_asset_name("hero-1.png"), Ok(("hero-1.png", AssetKind::Png)));
    for bad in ["", ".hidden.png", "../a.png", "a/b.png", "a\\b.png", "evil.html.png", "script.js", "con.png", "nul.svg"] {
        assert!(matches!(validate_asset_name(bad), Err(ThemeError::InvalidAssetName(_))), "asset: {bad}");
    }
}

#[test]
fn css_sandbox_blocks_smuggling_bidi_dialogs_content_and_image_var() {
    let attacks: &[&[u8]] = &[
        b"body { background: u/**/rl(https://evil.example/p.png); }",
        b"@im/**/port 'https://evil.example/x.css';",
        b"body { /* unclosed comment",
        b"body { background: \\75\\72\\6c(https://evil.example/p.png); }",
        b"@import url('a.png');",
        b"div { width: expression(alert(1)); }",
        b"</style><script>alert(1)</script>",
        b"dialog { display: none; }",
        b"[role=\"dialog\"] { opacity: 0; }",
        b"[aria-modal] { opacity: 0; }",
        b"[hidden] { display: block; }",
        b"[disabled] { pointer-events: auto; }",
        b"input[value^=\"a\"] { background: url(a.png); }",
        b"button::before { color: red; }",
        b"button { content: \"fake\"; }",
        "body { color: \u{202E}red; }".as_bytes(), b"a { --x: \"https://evil.example/leak\"; }",
        b"a { background: image-set(var(--x) 1x); }", b"a { background: -webkit-image-set(var(--x) 1x); }",
        b"a { background: image(var(--x)); }", b"a { background: src(var(--x)); }",
        b"a { background: cross-fade(var(--x), url(a.png)); }",
        b"a { background: -webkit-cross-fade(\"https://evil.example/x.png\", url(a.png)); }",
        b"a { background: cross-fade(\"other.png\" 50%, url(a.png)); }",
    ];
    for &css in attacks {
        assert!(matches!(sanitize_theme_css("t1", css), Err(ThemeError::UnsafeCss(_))), "css allowed: {:?}", core::str::from_utf8(css));
    }
    for &sel in PROTECTED_SELECTORS {
        assert!(matches!(sanitize_theme_css("t1", format!("#{sel} {{ display: none; }}").as_bytes()), Err(ThemeError::UnsafeCss(_))));
    }
}

#[test]
fn css_sandbox_rewrites_case_insensitive_scheme_and_respects_quoted_comment_marker() {
    let raw = br#":root { --k: "a/*b*/c"; --logo: url('shield.svg'); --set: image-set(url(bg.png) 1x, "HPW-THEME://mytheme/bg.webp" 2x); }"#;
    let clean = sanitize_theme_css("mytheme", raw).expect("valid css");
    let win = rewrite_css_scheme(br#"url("HPW-THEME://mytheme/shield.svg")"#, "http://hpw-theme.localhost/");
    assert_eq!(win, br#"url("http://hpw-theme.localhost/mytheme/shield.svg")"#);
    assert!(core::str::from_utf8(&clean).unwrap().contains(r#""a/*b*/c""#));
    assert!(sanitize_theme_css("mytheme", b"a { background: url(hpw-theme://other/a.png); }").is_err());
}

#[test]
fn asset_sandbox_enforces_strict_png_webp_woff2_and_svg_rules() {
    let mut png = make_valid_png(16, 16, &[]);
    assert!(validate_asset_bytes(AssetKind::Png, &png).is_ok());
    assert!(validate_asset_bytes(AssetKind::Png, &make_valid_png(4097, 1, &[])).is_err());
    assert!(validate_asset_bytes(AssetKind::Png, &make_valid_png(4096, 4096, &[])).is_err());
    let mut bad_crc = png.clone(); bad_crc[20] ^= 0xFF;
    assert!(validate_asset_bytes(AssetKind::Png, &bad_crc).is_err());
    png.extend_from_slice(b"junk");
    assert!(validate_asset_bytes(AssetKind::Png, &png).is_err());

    assert!(validate_asset_bytes(AssetKind::Webp, &make_vp8l_webp(32, 32)).is_ok());
    assert!(validate_asset_bytes(AssetKind::Webp, &make_vp8l_webp(4097, 32)).is_err());
    let mut bad_riff = make_vp8l_webp(16, 16); bad_riff[4] ^= 1;
    assert!(validate_asset_bytes(AssetKind::Webp, &bad_riff).is_err());

    assert!(validate_asset_bytes(AssetKind::Woff2, &make_woff2(48, 1024)).is_ok());
    assert!(validate_asset_bytes(AssetKind::Woff2, &make_woff2(49, 1024)).is_err());
    assert!(validate_asset_bytes(AssetKind::Woff2, &make_woff2(48, 5 * 1024 * 1024)).is_err());

    let safe_svg = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="url(#g1)" d="M2 2h20v20H2z"/></svg>"#;
    assert!(validate_asset_bytes(AssetKind::Svg, safe_svg).is_ok());
    let err_svgs = [
        b"<svg onload=\"alert(1)\"></svg>".as_slice(), b"<svg><svg></svg></svg>",
        b"<svg xml:base=\"https://evil.example/\"></svg>", b"<svg><path fill=\"url(https://evil.example/x)\"/></svg>",
        b"<svg><path fill=\"url(hpw-theme://other/a.png)\"/></svg>", b"<svg><textPath href=\"#a\"/></svg>",
        b"<svg><feGaussianBlur stdDeviation=\"99\"/></svg>", b"<svg><iframe src=\"x\"/></svg>",
        b"<svg><path d=\"ws://evil.example\"/></svg>", b"<svg><path d=\"http:/evil.example\"/></svg>",
    ];
    for svg in err_svgs { assert!(matches!(validate_asset_bytes(AssetKind::Svg, svg), Err(ThemeError::UnsafeAsset(_)))); }
}
