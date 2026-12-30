//! Win32 tray window procedure and tray icon mouse/context-menu event handlers.

use core::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use new_hpw::app::ui::theme::WM_TRAY_ICON;
use new_hpw::os::win32::ffi::types::{HWND, LPARAM, LRESULT, UINT, WPARAM};
use new_hpw::os::win32::ffi::user32::{
    DefWindowProcW, DestroyWindow, GetWindowLongPtrW, PostQuitMessage, SetWindowLongPtrW,
    GWLP_USERDATA, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_RBUTTONUP,
};
use new_hpw::os::win32::memory::working_set::trim_working_set;

use crate::spawn_ui::launch_ui_for_config;

use super::menu::{execute_menu_action, readd_tray_icon, refresh_status, show_context_menu, MENU_QUIT};
use super::{TrayState, WM_TASKBAR_CREATED};

const WM_QUERYENDSESSION: UINT = 0x0011;
const WM_ENDSESSION: UINT = 0x0016;
const WM_LBUTTONUP: u32 = 0x0202;
const OPEN_DEBOUNCE: Duration = Duration::from_millis(600);

pub(super) unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM,
) -> LRESULT {
    let tb_msg = WM_TASKBAR_CREATED.load(Ordering::Relaxed);
    if tb_msg != 0 && msg == tb_msg {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayState;
        if !ptr.is_null() { readd_tray_icon(&mut *ptr, hwnd); }
        return 0;
    }
    match msg {
        WM_TRAY_ICON => handle_tray_msg(hwnd, (lparam as u32) & 0xFFFF),
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wparam != 0 && GetWindowLongPtrW(hwnd, GWLP_USERDATA) != 0 { let _ = DestroyWindow(hwnd); }
            0
        }
        WM_CLOSE => { let _ = DestroyWindow(hwnd); 0 }
        WM_DESTROY => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayState;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if !ptr.is_null() { Box::from_raw(ptr).tray.remove(); }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn handle_tray_msg(hwnd: HWND, event: u32) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayState;
    if ptr.is_null() { return 0; }
    if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
        if (*ptr).last_open.is_none_or(|t| t.elapsed() >= OPEN_DEBOUNCE) {
            (*ptr).last_open = Some(Instant::now());
            let cfg = (*ptr).cfg.clone();
            if let Err(e) = launch_ui_for_config(&cfg, None) { eprintln!("[hpw-tray] open UI failed: {e}"); }
            let _ = trim_working_set();
        }
        return 0;
    }
    if (event != WM_RBUTTONUP && event != WM_CONTEXTMENU) || (*ptr).menu_open { return 0; }
    (*ptr).menu_open = true;
    let (connected, lockdown) = refresh_status(&mut *ptr);
    let cmd = show_context_menu(hwnd, connected, lockdown);
    let ptr_after = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayState;
    if ptr_after.is_null() { return 0; }
    (*ptr_after).menu_open = false;
    if cmd == MENU_QUIT {
        let _ = DestroyWindow(hwnd);
    } else {
        execute_menu_action(&mut *ptr_after, cmd);
        let _ = trim_working_set();
    }
    0
}
