//! Native Win32 child control builders, font binding, and sanitized text synchronization.

#[cfg(windows)] use core::ptr;
use crate::app::ui::dashboard::sanitize_ui_line;
#[cfg(windows)] use crate::app::ui::dashboard::{ConnectionPhase, DashboardState};
#[cfg(windows)] use crate::app::ui::theme::{
    ThemeResources, ES_AUTOHSCROLL, ID_BTN_CONNECT, ID_BTN_IMPORT, ID_EDIT_URI, ID_LBL_BANNER,
    ID_LBL_DETAILS, ID_LBL_STATUS, WM_GETTEXT, WM_GETTEXTLENGTH, WS_BORDER, WS_TABSTOP,
};
#[cfg(windows)] use crate::os::win32::ffi::types::{to_wide_null, HFONT, HINSTANCE, HMENU, HWND};
#[cfg(windows)] use crate::os::win32::ffi::user32::{
    CreateWindowExW, InvalidateRect, SendMessageW, SetWindowTextW, BS_PUSHBUTTON, SS_LEFT,
    WM_SETFONT, WS_CHILD, WS_VISIBLE,
};

#[cfg(windows)] const MAX_URI_UTF16: usize = 4096;

/// Handles to child Win32 controls embedded inside the main dashboard window.
#[cfg(windows)]
#[derive(Clone, Copy)]
pub struct DashboardControls {
    pub lbl_banner: HWND,
    pub lbl_details: HWND,
    pub btn_connect: HWND,
    pub edit_uri: HWND,
    pub btn_import: HWND,
    pub lbl_status: HWND,
}

#[cfg(windows)]
impl DashboardControls {
    /// Creates all dashboard child controls (failing cleanly on NULL HWND) and binds fonts.
    pub fn create(parent: HWND, hinst: HINSTANCE, theme: &ThemeResources) -> Result<Self, String> {
        let base_static = WS_CHILD | WS_VISIBLE | SS_LEFT;
        let base_btn = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON;
        let base_edit = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL;
        let lbl_banner = make_ctrl(parent, hinst, "STATIC", "new_hpw — Post-Quantum VPN Engine", base_static, 20, 16, 524, 30, ID_LBL_BANNER)?;
        let lbl_details = make_ctrl(parent, hinst, "STATIC", "Initializing telemetry...", base_static, 20, 56, 524, 154, ID_LBL_DETAILS)?;
        let btn_connect = make_ctrl(parent, hinst, "BUTTON", "Connect PQ Tunnel", base_btn, 20, 224, 210, 38, ID_BTN_CONNECT)?;
        let edit_uri = make_ctrl(parent, hinst, "EDIT", "vless://uuid@example.com:443?security=reality#PQ-Node", base_edit, 20, 282, 412, 30, ID_EDIT_URI)?;
        let btn_import = make_ctrl(parent, hinst, "BUTTON", "Import URI", base_btn, 442, 282, 102, 30, ID_BTN_IMPORT)?;
        let lbl_status = make_ctrl(parent, hinst, "STATIC", "Ready — Zero-Dependency Pure Rust PQ Core", base_static, 20, 328, 524, 44, ID_LBL_STATUS)?;
        apply_font(lbl_banner, theme.title_font);
        for ctrl in [lbl_details, btn_connect, edit_uri, btn_import, lbl_status] { apply_font(ctrl, theme.ui_font); }
        Ok(Self { lbl_banner, lbl_details, btn_connect, edit_uri, btn_import, lbl_status })
    }

    /// Synchronizes all displayed Win32 labels and button captions from `state`.
    /// # Safety
    /// `parent` must be a valid Win32 window handle owned by the calling thread.
    pub unsafe fn sync(&self, parent: HWND, state: &DashboardState) {
        set_text(self.lbl_banner, &state.banner_line());
        set_multiline(self.lbl_details, &state.format_multiline());
        let lbl = if state.phase == ConnectionPhase::Connected { "Disconnect PQ Tunnel" } else { "Connect PQ Tunnel" };
        set_text(self.btn_connect, lbl);
        set_text(self.lbl_status, &state.last_message);
        unsafe { let _ = InvalidateRect(parent, ptr::null(), 1); }
    }

    /// Reads the current UTF-8 text from the subscription/URI input box.
    pub fn read_uri_input(&self) -> String { read_text(self.edit_uri) }

    /// Updates the bottom status notice line directly (strips `\0`/`\r`/`\n`).
    pub fn set_notice(&self, msg: &str) { set_text(self.lbl_status, msg); }
}

/// Decodes a UTF-16 buffer up to NUL, dropping a lone trailing high surrogate cut by truncation.
pub(crate) fn decode_utf16_no_split_surrogate(units: &[u16]) -> String {
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let mut slice = &units[..end];
    if slice.last().is_some_and(|&u| (0xD800..=0xDBFF).contains(&u)) { slice = &slice[..slice.len() - 1]; }
    String::from_utf16_lossy(slice)
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn make_ctrl(
    parent: HWND, hinst: HINSTANCE, class: &str, title: &str,
    style: u32, x: i32, y: i32, w: i32, h: i32, id: usize,
) -> Result<HWND, String> {
    let (cls_w, txt_w) = (to_wide_null(class), to_wide_null(&sanitize_ui_line(title)));
    let hwnd = unsafe {
        CreateWindowExW(0, cls_w.as_ptr(), txt_w.as_ptr(), style, x, y, w, h, parent, id as HMENU, hinst, ptr::null_mut())
    };
    if hwnd.is_null() { Err(format!("CreateWindowExW failed for child control {class} (id={id})")) } else { Ok(hwnd) }
}

#[cfg(windows)]
fn apply_font(hwnd: HWND, font: HFONT) { unsafe { let _ = SendMessageW(hwnd, WM_SETFONT, font as usize, 1); } }

#[cfg(windows)]
fn set_text(hwnd: HWND, text: &str) {
    let wide = to_wide_null(&sanitize_ui_line(text));
    unsafe { let _ = SetWindowTextW(hwnd, wide.as_ptr()); }
}

#[cfg(windows)]
fn set_multiline(hwnd: HWND, text: &str) {
    let clean: String = text.chars().filter(|&c| !matches!(c, '\0' | '\r')).collect();
    let wide = to_wide_null(&clean);
    unsafe { let _ = SetWindowTextW(hwnd, wide.as_ptr()); }
}

#[cfg(windows)]
fn read_text(hwnd: HWND) -> String {
    unsafe {
        let raw_len = SendMessageW(hwnd, WM_GETTEXTLENGTH, 0, 0);
        if raw_len <= 0 { return String::new(); }
        let cap = (raw_len as usize).min(MAX_URI_UTF16);
        let mut buf = vec![0u16; cap + 1];
        let copied = SendMessageW(hwnd, WM_GETTEXT, buf.len(), buf.as_mut_ptr() as isize).max(0) as usize;
        decode_utf16_no_split_surrogate(&buf[..copied.min(cap)])
    }
}
