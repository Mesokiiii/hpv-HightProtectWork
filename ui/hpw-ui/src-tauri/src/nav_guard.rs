//! WebView navigation lockdown plugin.
//!
//! Strictly denies any navigation away from the bundled Tauri app origin,
//! blocking external `http://`, `https://`, `file://`, `javascript:`, and `data:` URLs.

use tauri::{
    plugin::{Builder as PluginBuilder, TauriPlugin},
    Runtime, Url,
};

/// Returns `true` ONLY for the bundled Tauri local application origin or `about:blank`.
pub fn is_allowed_navigation(url: &Url) -> bool {
    match url.scheme() {
        "about" => url.as_str() == "about:blank",
        "tauri" => url.host_str() == Some("localhost"),
        "http" | "https" => {
            matches!(url.host_str(), Some("tauri.localhost")) && url.port().is_none()
        }
        _ => false,
    }
}

/// Builds the built-in navigation lockdown plugin registered on `tauri::Builder`.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
    PluginBuilder::new("hpw-nav-lockdown")
        .on_navigation(|_webview, url| is_allowed_navigation(url))
        .build()
}
