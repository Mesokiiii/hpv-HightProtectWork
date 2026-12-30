//! Native Win32 system tray icon (`Shell_NotifyIconW`) and right-click context menu.

#[cfg(windows)]
use core::ptr;

#[cfg(windows)]
use crate::app::ui::theme::{ID_TRAY_QUIT, ID_TRAY_SHOW, ID_TRAY_TOGGLE, WM_TRAY_ICON};
#[cfg(windows)]
use crate::os::win32::ffi::types::{to_wide_null, HICON, HWND, UINT};
#[cfg(windows)]
use crate::os::win32::ffi::user32::{
    AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, PostMessageW, SetForegroundWindow,
    Shell_NotifyIconW, TrackPopupMenu, MF_SEPARATOR, MF_STRING, NIF_ICON, NIF_MESSAGE, NIF_TIP,
    NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, POINT, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
    TPM_RETURNCMD, TPM_RIGHTBUTTON,
};

#[cfg(windows)]
const WM_NULL: UINT = 0x0000;

/// Action selected by the user from the system tray context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    None,
    ShowWindow,
    ToggleConnect,
    Quit,
}

/// RAII controller for the Windows taskbar notification area icon.
#[cfg(windows)]
pub struct TrayIcon {
    hwnd: HWND,
    icon_id: u32,
    icon: HICON,
    installed: bool,
}

#[cfg(windows)]
impl TrayIcon {
    /// Installs a tray icon bound to `hwnd` using `Shell_NotifyIconW(NIM_ADD)`.
    pub fn add(hwnd: HWND, icon_id: u32, icon: HICON, tooltip: &str) -> Result<Self, String> {
        let mut nid = NOTIFYICONDATAW::zeroed();
        nid.hWnd = hwnd;
        nid.uID = icon_id;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = icon;
        nid.set_tip(tooltip);

        // SAFETY: `nid` is validly initialized with `cbSize = size_of::<NOTIFYICONDATAW>()`.
        let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
        if ok == 0 {
            return Err("Shell_NotifyIconW(NIM_ADD) failed".to_string());
        }
        Ok(Self { hwnd, icon_id, icon, installed: true })
    }

    /// Updates the live hover tooltip text for the tray icon.
    pub fn set_tooltip(&mut self, tooltip: &str) {
        if !self.installed {
            return;
        }
        let mut nid = NOTIFYICONDATAW::zeroed();
        nid.hWnd = self.hwnd;
        nid.uID = self.icon_id;
        nid.uFlags = NIF_TIP | NIF_ICON;
        nid.hIcon = self.icon;
        nid.set_tip(tooltip);
        // SAFETY: `nid` points to stack-allocated valid `NOTIFYICONDATAW`.
        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    /// Displays the dark-friendly native Win32 tray popup menu at the cursor location.
    pub fn show_context_menu(&self, connected: bool) -> TrayAction {
        show_tray_context_menu(self.hwnd, connected)
    }

    /// Explicitly removes the tray icon from the taskbar notification area.
    pub fn remove(&mut self) {
        if !self.installed {
            return;
        }
        let mut nid = NOTIFYICONDATAW::zeroed();
        nid.hWnd = self.hwnd;
        nid.uID = self.icon_id;
        // SAFETY: Valid `NIM_DELETE` call for previously registered `(hWnd, uID)`.
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        self.installed = false;
    }
}

#[cfg(windows)]
impl Drop for TrayIcon {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Standalone tray popup menu helper avoiding any `&TrayIcon` borrow across `TrackPopupMenu`.
#[cfg(windows)]
pub(crate) fn show_tray_context_menu(hwnd: HWND, connected: bool) -> TrayAction {
    // SAFETY: Standard Win32 popup menu creation, display, and destruction sequence.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return TrayAction::None;
        }
        let lbl_show = to_wide_null("Open new_hpw Dashboard");
        let lbl_toggle = to_wide_null(if connected {
            "Disconnect PQ Tunnel"
        } else {
            "Connect PQ Tunnel"
        });
        let lbl_quit = to_wide_null("Exit new_hpw");
        let _ = AppendMenuW(menu, MF_STRING, ID_TRAY_SHOW, lbl_show.as_ptr());
        let _ = AppendMenuW(menu, MF_STRING, ID_TRAY_TOGGLE, lbl_toggle.as_ptr());
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
        let _ = AppendMenuW(menu, MF_STRING, ID_TRAY_QUIT, lbl_quit.as_ptr());
        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let flags = TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD;
        let cmd = TrackPopupMenu(menu, flags, pt.x, pt.y, 0, hwnd, ptr::null()) as usize;
        // Per Win32 KB Q135788, force a task switch message so popup dismisses reliably.
        let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
        let _ = DestroyMenu(menu);
        match cmd {
            ID_TRAY_SHOW => TrayAction::ShowWindow,
            ID_TRAY_TOGGLE => TrayAction::ToggleConnect,
            ID_TRAY_QUIT => TrayAction::Quit,
            _ => TrayAction::None,
        }
    }
}
