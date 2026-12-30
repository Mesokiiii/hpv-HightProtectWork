//! Win32 window procedure (panic-guarded, reentrancy-safe via `Rc<RefCell<WindowState>>`).

#[cfg(windows)] use core::cell::RefCell;
#[cfg(windows)] use std::rc::Rc;

#[cfg(windows)] use crate::app::daemon::controller::DaemonController;
#[cfg(windows)] use crate::app::ui::theme::{ThemeResources, TIMER_REFRESH_ID, WM_CTLCOLOREDIT, WM_TRAY_ICON};
#[cfg(windows)] use crate::app::ui::tray::TrayIcon;
#[cfg(windows)] use crate::app::ui::win32_controls::DashboardControls;
#[cfg(windows)] use crate::app::ui::win32_dispatch::{handle_command, handle_tray_msg, refresh_ui};
#[cfg(windows)] use crate::os::win32::ffi::types::{HDC, HWND, LPARAM, LRESULT, UINT, WPARAM};
#[cfg(windows)] use crate::os::win32::ffi::user32::{
    DefWindowProcW, DestroyWindow, FillRect, GetClientRect, GetWindowLongPtrW, KillTimer,
    PostQuitMessage, SetWindowLongPtrW, ShowWindow, GWLP_USERDATA, RECT, SW_HIDE, WM_APP,
    WM_CLOSE, WM_COMMAND, WM_CTLCOLORBTN, WM_CTLCOLORDLG, WM_CTLCOLORSTATIC, WM_DESTROY,
    WM_ERASEBKGND, WM_TIMER,
};

#[cfg(windows)] const WM_NCDESTROY: UINT = 0x0082;
#[cfg(windows)] pub(super) const WM_APP_QUIT: UINT = WM_APP + 2;
#[cfg(windows)] const BN_CLICKED: usize = 0;

#[cfg(windows)]
pub(super) struct WindowState {
    pub(super) controller: DaemonController,
    pub(super) theme: ThemeResources,
    pub(super) controls: DashboardControls,
    pub(super) tray: Option<TrayIcon>,
    pub(super) ui_notice: Option<String>,
    pub(super) menu_open: bool,
}

#[cfg(windows)]
pub(super) type SharedWindowState = Rc<RefCell<WindowState>>;

#[cfg(windows)]
pub(super) unsafe extern "system" fn wnd_proc(
    hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM,
) -> LRESULT {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wnd_proc_inner(hwnd, msg, wparam, lparam)
    }))
    .unwrap_or(0)
}

#[cfg(windows)]
unsafe fn clone_state(hwnd: HWND) -> Option<SharedWindowState> {
    let raw = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const SharedWindowState;
    if raw.is_null() { None } else { Some(Rc::clone(&*raw)) }
}

#[cfg(windows)]
unsafe fn wnd_proc_inner(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_NCDESTROY {
        let raw = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut SharedWindowState;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        if !raw.is_null() { drop(Box::from_raw(raw)); }
        return 0;
    }
    let Some(shared) = clone_state(hwnd) else { return DefWindowProcW(hwnd, msg, wparam, lparam); };
    match msg {
        WM_COMMAND => {
            if ((wparam >> 16) & 0xFFFF) == BN_CLICKED { handle_command(hwnd, &shared, wparam & 0xFFFF); }
            0
        }
        WM_TIMER => { refresh_ui(hwnd, &shared); 0 }
        WM_TRAY_ICON => { handle_tray_msg(hwnd, &shared, (lparam as u32) & 0xFFFF); 0 }
        WM_ERASEBKGND => {
            let brush = shared.borrow().theme.bg_brush;
            let mut rc = RECT::default();
            if GetClientRect(hwnd, &mut rc) != 0 { let _ = FillRect(wparam as HDC, &rc, brush); }
            1
        }
        WM_CTLCOLORSTATIC => {
            let s = shared.borrow();
            s.theme.style_static(wparam as HDC, lparam as HWND == s.controls.lbl_banner) as LRESULT
        }
        WM_CTLCOLOREDIT => shared.borrow().theme.style_edit(wparam as HDC) as LRESULT,
        WM_CTLCOLORBTN | WM_CTLCOLORDLG => shared.borrow().theme.bg_brush as LRESULT,
        WM_APP_QUIT => { let _ = DestroyWindow(hwnd); 0 }
        WM_CLOSE => {
            let has_tray = shared.borrow().tray.is_some();
            if has_tray { let _ = ShowWindow(hwnd, SW_HIDE); } else { let _ = DestroyWindow(hwnd); }
            0
        }
        WM_DESTROY => {
            let _ = KillTimer(hwnd, TIMER_REFRESH_ID);
            let tray = shared.borrow_mut().tray.take();
            drop(tray);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Returns `true` strictly for `https://` subscription URLs (rejects plaintext `http://`).
pub(crate) fn is_https_subscription_url(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://")
}
