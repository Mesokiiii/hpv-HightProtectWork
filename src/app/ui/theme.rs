//! Dark-mode color palette constants, Win32 control IDs, and GDI/DWM helpers.

use crate::os::win32::ffi::types::{rgb, COLORREF, DWORD, UINT};

#[cfg(windows)]
use crate::os::win32::ffi::types::{to_wide_null, HBRUSH, HDC, HFONT, HWND};
#[cfg(windows)]
use crate::os::win32::ffi::user32::{
    set_dark_title_bar, CreateFontW, CreateSolidBrush, DeleteObject, GetStockObject, SetBkColor,
    SetBkMode, SetTextColor, DEFAULT_GUI_FONT, OPAQUE, TRANSPARENT, WM_APP,
};

// Dark-Mode Color Palette (RGB -> Win32 COLORREF 0x00BBGGRR)
pub const COLOR_BG: COLORREF = rgb(0x11, 0x15, 0x1E);
pub const COLOR_SURFACE: COLORREF = rgb(0x1B, 0x22, 0x30);
pub const COLOR_INPUT_BG: COLORREF = rgb(0x16, 0x1B, 0x26);
pub const COLOR_TEXT_PRIMARY: COLORREF = rgb(0xE8, 0xEE, 0xF7);
pub const COLOR_TEXT_MUTED: COLORREF = rgb(0x94, 0xA3, 0xB8);
pub const COLOR_ACCENT_OK: COLORREF = rgb(0x34, 0xD3, 0x99);
pub const COLOR_ACCENT_WARN: COLORREF = rgb(0xFB, 0xBF, 0x24);

// Window Geometry & Control Identifiers
pub const WINDOW_WIDTH: i32 = 580;
pub const WINDOW_HEIGHT: i32 = 430;
pub const TIMER_REFRESH_ID: usize = 1;
pub const TIMER_REFRESH_MS: UINT = 1000;

pub const ID_LBL_BANNER: usize = 101;
pub const ID_LBL_DETAILS: usize = 102;
pub const ID_BTN_CONNECT: usize = 103;
pub const ID_EDIT_URI: usize = 104;
pub const ID_BTN_IMPORT: usize = 105;
pub const ID_LBL_STATUS: usize = 106;

pub const ID_TRAY_SHOW: usize = 201;
pub const ID_TRAY_TOGGLE: usize = 202;
pub const ID_TRAY_QUIT: usize = 203;

// Additional Standard Win32 Control Constants
pub const WM_GETTEXT: UINT = 0x000D;
pub const WM_GETTEXTLENGTH: UINT = 0x000E;
pub const WM_CTLCOLOREDIT: UINT = 0x0133;
pub const WS_BORDER: DWORD = 0x0080_0000;
pub const WS_TABSTOP: DWORD = 0x0001_0000;
pub const ES_AUTOHSCROLL: DWORD = 0x0080;

#[cfg(windows)]
pub const WM_TRAY_ICON: UINT = WM_APP + 1;
#[cfg(not(windows))]
pub const WM_TRAY_ICON: UINT = 0x8001;

/// RAII owner for Win32 dark-mode GDI brushes and UI fonts.
#[cfg(windows)]
pub struct ThemeResources {
    pub bg_brush: HBRUSH,
    pub surface_brush: HBRUSH,
    pub input_brush: HBRUSH,
    pub ui_font: HFONT,
    pub title_font: HFONT,
    owns_ui_font: bool,
    owns_title_font: bool,
}

#[cfg(windows)]
impl ThemeResources {
    /// Allocates GDI brushes and Segoe UI ClearType fonts for the dark dashboard.
    pub fn create() -> Result<Self, String> {
        let face = to_wide_null("Segoe UI");
        // SAFETY: Valid Win32 GDI creation calls with NUL-terminated UTF-16 typeface.
        unsafe {
            let bg_brush = CreateSolidBrush(COLOR_BG);
            let surface_brush = CreateSolidBrush(COLOR_SURFACE);
            let input_brush = CreateSolidBrush(COLOR_INPUT_BG);
            if bg_brush.is_null() || surface_brush.is_null() || input_brush.is_null() {
                if !bg_brush.is_null() { let _ = DeleteObject(bg_brush); }
                if !surface_brush.is_null() { let _ = DeleteObject(surface_brush); }
                if !input_brush.is_null() { let _ = DeleteObject(input_brush); }
                return Err("CreateSolidBrush failed".to_string());
            }
            let raw_ui = CreateFontW(-15, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, face.as_ptr());
            let raw_title = CreateFontW(-19, 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, face.as_ptr());
            let fallback = GetStockObject(DEFAULT_GUI_FONT);
            Ok(Self {
                bg_brush,
                surface_brush,
                input_brush,
                ui_font: if raw_ui.is_null() { fallback } else { raw_ui },
                title_font: if raw_title.is_null() { fallback } else { raw_title },
                owns_ui_font: !raw_ui.is_null(),
                owns_title_font: !raw_title.is_null(),
            })
        }
    }

    /// Styles static text controls (`WM_CTLCOLORSTATIC`) in dark mode.
    ///
    /// # Safety
    /// `hdc` must be a valid Win32 device context handle supplied by `WM_CTLCOLORSTATIC`.
    pub unsafe fn style_static(&self, hdc: HDC, is_banner: bool) -> HBRUSH {
        // SAFETY: `hdc` is a valid Win32 device context supplied by `WM_CTLCOLORSTATIC`.
        unsafe {
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, if is_banner { COLOR_ACCENT_OK } else { COLOR_TEXT_PRIMARY });
            SetBkColor(hdc, COLOR_BG);
        }
        self.bg_brush
    }

    /// Styles single-line text input controls (`WM_CTLCOLOREDIT`) in dark mode.
    ///
    /// # Safety
    /// `hdc` must be a valid Win32 device context handle supplied by `WM_CTLCOLOREDIT`.
    pub unsafe fn style_edit(&self, hdc: HDC) -> HBRUSH {
        // SAFETY: `hdc` is supplied by `WM_CTLCOLOREDIT`.
        unsafe {
            SetBkMode(hdc, OPAQUE);
            SetTextColor(hdc, COLOR_TEXT_PRIMARY);
            SetBkColor(hdc, COLOR_INPUT_BG);
        }
        self.input_brush
    }
}

#[cfg(windows)]
impl Drop for ThemeResources {
    fn drop(&mut self) {
        // SAFETY: Releases owned GDI objects created in `ThemeResources::create`.
        unsafe {
            if !self.bg_brush.is_null() { let _ = DeleteObject(self.bg_brush); }
            if !self.surface_brush.is_null() { let _ = DeleteObject(self.surface_brush); }
            if !self.input_brush.is_null() { let _ = DeleteObject(self.input_brush); }
            if self.owns_ui_font { let _ = DeleteObject(self.ui_font); }
            if self.owns_title_font { let _ = DeleteObject(self.title_font); }
        }
    }
}

/// Applies Windows 10/11 immersive dark titlebar attribute (best-effort on older Windows).
///
/// # Safety
/// `hwnd` must be a valid Win32 window handle owned by the calling process.
#[cfg(windows)]
pub unsafe fn apply_dark_chrome(hwnd: HWND) {
    let _ = unsafe { set_dark_title_bar(hwnd, true) };
}
