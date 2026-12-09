//! Unit tests for Linux GPU guard, WebView navigation lockdown, and `hpw-theme://` sandbox.

use new_hpw::app::theme::{ThemeStore, CSP_ASSET};
use tauri::http::{Method, Request, StatusCode};
use tauri::Url;

use crate::linux_gpu::should_disable_dmabuf;
use crate::nav_guard::is_allowed_navigation;
use crate::theme_proto::{handle_theme_request, parse_protocol_uri, stylesheet_url_for_theme};

#[test]
fn wayland_nvidia_guard_truth_table() {
    assert!(should_disable_dmabuf(true, true, false));
    assert!(!should_disable_dmabuf(true, true, true));
    assert!(!should_disable_dmabuf(true, false, false));
    assert!(!should_disable_dmabuf(false, true, false));
}

#[test]
fn nav_guard_allows_only_bundled_app_origins() {
    let allowed = [
        "about:blank",
        "tauri://localhost/index.html",
        "http://tauri.localhost/index.html",
        "https://tauri.localhost/index.html",
    ];
    for raw in allowed {
        let u = Url::parse(raw).expect("valid url");
        assert!(is_allowed_navigation(&u), "should allow {raw}");
    }

    let blocked = [
        "https://example.com/",
        "http://127.0.0.1:8080/",
        "http://tauri.localhost:9999/",
        "file:///C:/Windows/System32/cmd.exe",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
    ];
    for raw in blocked {
        let u = Url::parse(raw).expect("valid url");
        assert!(!is_allowed_navigation(&u), "should block {raw}");
    }
}

#[test]
fn theme_proto_parses_all_platform_uri_forms() {
    assert_eq!(
        parse_protocol_uri("http://hpw-theme.localhost/obsidian-pq/theme.css?v=2"),
        Some(("obsidian-pq", "theme.css"))
    );
    assert_eq!(
        parse_protocol_uri("https://hpw-theme.localhost/obsidian-pq/assets/logo.svg#top"),
        Some(("obsidian-pq", "assets/logo.svg"))
    );
    assert_eq!(
        parse_protocol_uri("hpw-theme://localhost/obsidian-pq/theme.css"),
        Some(("obsidian-pq", "theme.css"))
    );
    assert_eq!(
        parse_protocol_uri("hpw-theme://obsidian-pq/theme.css"),
        Some(("obsidian-pq", "theme.css"))
    );
    assert_eq!(parse_protocol_uri("https://evil.com/obsidian-pq/theme.css"), None);
    assert_eq!(parse_protocol_uri("hpw-theme://obsidian-pq\\..\\etc"), None);
    assert_eq!(parse_protocol_uri("hpw-theme://obsidian-pq/"), None);
}

#[test]
fn theme_proto_serves_builtin_with_hardened_headers() {
    let store = ThemeStore::in_memory();
    let req = Request::builder()
        .method(Method::GET)
        .uri("http://hpw-theme.localhost/obsidian-pq/theme.css")
        .body(Vec::new())
        .expect("request");
    let resp = handle_theme_request(&store, req);
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("content-type").and_then(|v| v.to_str().ok()),
        Some("text/css; charset=utf-8")
    );
    assert_eq!(
        resp.headers().get("x-content-type-options").and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers().get("content-security-policy").and_then(|v| v.to_str().ok()),
        Some(CSP_ASSET)
    );
    assert_eq!(
        resp.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(!resp.body().is_empty());
}

#[test]
fn theme_proto_rejects_post_traversal_and_missing_assets() {
    let store = ThemeStore::in_memory();

    let post_req = Request::builder()
        .method(Method::POST)
        .uri("http://hpw-theme.localhost/obsidian-pq/theme.css")
        .body(Vec::new())
        .expect("post req");
    assert_eq!(handle_theme_request(&store, post_req).status(), StatusCode::FORBIDDEN);

    let trav_req = Request::builder()
        .method(Method::GET)
        .uri("http://hpw-theme.localhost/obsidian-pq/../../etc/passwd")
        .body(Vec::new())
        .expect("trav req");
    assert_eq!(handle_theme_request(&store, trav_req).status(), StatusCode::FORBIDDEN);

    let miss_req = Request::builder()
        .method(Method::GET)
        .uri("http://hpw-theme.localhost/no-such-theme/theme.css")
        .body(Vec::new())
        .expect("miss req");
    assert_eq!(handle_theme_request(&store, miss_req).status(), StatusCode::NOT_FOUND);
}

#[test]
fn stylesheet_url_clears_for_default_theme() {
    assert_eq!(stylesheet_url_for_theme(""), "");
    assert_eq!(stylesheet_url_for_theme("default"), "");
    assert!(stylesheet_url_for_theme("obsidian-pq").ends_with("/obsidian-pq/theme.css"));
}
