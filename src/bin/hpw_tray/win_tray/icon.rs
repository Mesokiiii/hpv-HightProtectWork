//! Win32 single-instance tray check and sibling `hpw-ui.exe` icon loader.

use core::ptr;

use new_hpw::os::win32::ffi::types::{to_wide_null, HICON, HWND, LPCWSTR, UINT};
use new_hpw::os::win32::ffi::user32::{LoadIconW, IDI_SHIELD};

use crate::spawn_ui::resolve_sibling_ui_binary;

#[link(name = "user32")]
extern "system" {
    fn FindWindowW(lp_class_name: LPCWSTR, lp_window_name: LPCWSTR) -> HWND;
    fn DestroyIcon(h_icon: HICON) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn ExtractIconExW(
        lpsz_file: LPCWSTR,
        n_icon_index: i32,
        phicon_large: *mut HICON,
        phicon_small: *mut HICON,
        n_icons: UINT,
    ) -> UINT;
}

/// RAII wrapper around a tray `HICON`, calling `DestroyIcon` if extracted from disk.
pub(super) struct TrayAppIcon {
    pub(super) handle: HICON,
    owned: bool,
}

impl Drop for TrayAppIcon {
    fn drop(&mut self) {
        if self.owned && !self.handle.is_null() {
            // SAFETY: `self.handle` was allocated by `ExtractIconExW` and not yet destroyed.
            unsafe {
                let _ = DestroyIcon(self.handle);
            }
        }
    }
}

/// Returns `true` if another `hpw-tray` helper window already owns the notification icon.
pub(super) fn tray_already_running(class_name: &[u16]) -> bool {
    // SAFETY: `class_name` is a valid NUL-terminated UTF-16 string; `FindWindowW` is read-only.
    unsafe { !FindWindowW(class_name.as_ptr(), ptr::null()).is_null() }
}

/// Extracts the crisp 16x16 HPW icon from sibling `hpw-ui.exe`, falling back to `IDI_SHIELD`.
pub(super) fn load_tray_icon() -> TrayAppIcon {
    if let Ok(target) = resolve_sibling_ui_binary() {
        if let Some(path_str) = target.exe_path.to_str() {
            let wide = to_wide_null(path_str);
            let mut small: HICON = ptr::null_mut();
            // SAFETY: `wide` is NUL-terminated UTF-16 and `small` receives a valid `HICON`.
            let count = unsafe {
                ExtractIconExW(wide.as_ptr(), 0, ptr::null_mut(), &mut small, 1)
            };
            if count > 0 && !small.is_null() {
                return TrayAppIcon { handle: small, owned: true };
            }
        }
    }
    // SAFETY: Built-in stock system icon does not require `DestroyIcon`.
    let fallback = unsafe { LoadIconW(ptr::null_mut(), IDI_SHIELD) };
    TrayAppIcon { handle: fallback, owned: false }
}
