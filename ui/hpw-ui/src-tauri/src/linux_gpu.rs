//! Pre-GTK Linux Wayland + NVIDIA DMABUF renderer guard.
//!
//! WebKitGTK can render blank or crash under NVIDIA proprietary drivers on Wayland
//! when DMABUF compositing is active. This guard MUST execute before `tauri::Builder`
//! initializes GTK or spawns background threads.

/// Pure predicate deciding whether to disable WebKitGTK DMABUF rendering.
#[inline]
pub const fn should_disable_dmabuf(
    has_nvidia_module: bool,
    wayland_display_present: bool,
    user_overrode_dmabuf: bool,
) -> bool {
    has_nvidia_module && wayland_display_present && !user_overrode_dmabuf
}

/// Applies the Wayland + NVIDIA WebKitGTK workaround prior to GTK initialization.
///
/// Honors any explicit user value in `WEBKIT_DISABLE_DMABUF_RENDERER`.
pub fn apply_wayland_nvidia_guard() {
    #[cfg(target_os = "linux")]
    {
        use std::env;
        use std::path::Path;

        let has_nvidia = Path::new("/sys/module/nvidia").exists();
        let has_wayland = env::var_os("WAYLAND_DISPLAY")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        let user_override = env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_some();

        if should_disable_dmabuf(has_nvidia, has_wayland, user_override) {
            env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
        }
    }
}
