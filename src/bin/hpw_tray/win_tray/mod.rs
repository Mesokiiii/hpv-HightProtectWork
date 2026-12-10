//! Zero-crate Win32 micro-tray window, `TrayIcon` host, and idle `GetMessageW` loop.
//!
//! Creates a zero-paint, zero-size hidden helper window (`WS_POPUP | WS_EX_TOOLWINDOW`)
//! with zero GDI brushes/fonts and trims the process working set right before idle wait.

mod menu;

use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use new_hpw::app::ui::theme::WM_TRAY_ICON;
use new_hpw::app::ui::tray::TrayIcon;
use new_hpw::os::net::resilience::signals::is_shutdown_signaled;
use new_hpw::os::win32::ffi::kernel32::GetModuleHandleW;
use new_hpw::os::win32::ffi::types::{
    to_wide_null, DWORD, HICON, HWND, LPARAM, LPCWSTR, LRESULT, UINT, WPARAM,
};
use new_hpw::os::win32::ffi::user32::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetWindowLongPtrW, LoadIconW, PostQuitMessage, RegisterClassExW, SetWindowLongPtrW,
    TranslateMessage, GWLP_USERDATA, IDI_SHIELD, MSG, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY,
    WM_LBUTTONDBLCLK, WM_RBUTTONUP, WNDCLASSEXW,
};
use new_hpw::os::win32::memory::working_set::trim_working_set;

use crate::args::TrayConfig;
use crate::spawn_ui::launch_ui_for_config;

use self::menu::{
    execute_menu_action, readd_tray_icon, refresh_status, show_context_menu, MENU_QUIT,
};

const WS_POPUP: DWORD = 0x8000_0000;
const WS_EX_TOOLWINDOW: DWORD = 0x0000_0080;
const WM_QUERYENDSESSION: UINT = 0x0011;
const WM_ENDSESSION: UINT = 0x0016;
pub(super) const TRAY_ICON_ID: u32 = 1;

static WM_TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

#[link(name = "user32")]
extern "system" {
    fn RegisterWindowMessageW(lp_string: LPCWSTR) -> UINT;
}

pub(super) struct TrayState {
    pub(super) cfg: TrayConfig,
    pub(super) tray: TrayIcon,
    pub(super) connected: bool,
    pub(super) icon: HICON,
    menu_open: bool,
}

/// Hosts the persistent Win32 system tray icon and enters the zero-CPU `GetMessageW` loop.
pub fn run_windows_tray(cfg: TrayConfig) -> Result<(), String> {
    let class_name = to_wide_null("HpwMicroTrayWindowClass");
    let title = to_wide_null("hpw-tray");
    let tb_name = to_wide_null("TaskbarCreated");

    // SAFETY: Standard Win32 hidden helper window creation and modal message pump.
    unsafe {
        WM_TASKBAR_CREATED.store(RegisterWindowMessageW(tb_name.as_ptr()), Ordering::Relaxed);
        let hinst = GetModuleHandleW(ptr::null());
        let icon = LoadIconW(ptr::null_mut(), IDI_SHIELD);
        let mut wc = WNDCLASSEXW::zeroed();
        wc.lpfnWndProc = Some(tray_wnd_proc);
        wc.hInstance = hinst;
        wc.hIcon = icon;
        wc.hIconSm = icon;
        wc.lpszClassName = class_name.as_ptr();
        let _ = RegisterClassExW(&wc);

        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW, class_name.as_ptr(), title.as_ptr(), WS_POPUP,
            0, 0, 0, 0, ptr::null_mut(), ptr::null_mut(), hinst, ptr::null_mut(),
        );
        if hwnd.is_null() {
            return Err("CreateWindowExW failed for hidden tray window".to_string());
        }
        let tray = match TrayIcon::add(hwnd, TRAY_ICON_ID, icon, "new_hpw — PQ-VPN") {
            Ok(t) => t,
            Err(e) => { let _ = DestroyWindow(hwnd); return Err(e); }
        };
        let state = Box::new(TrayState { cfg, tray, connected: false, icon, menu_open: false });
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);
        let _ = trim_working_set();

        let mut msg = MSG::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
            if is_shutdown_signaled() && GetWindowLongPtrW(hwnd, GWLP_USERDATA) != 0 {
                let _ = DestroyWindow(hwnd);
            }
        }
    }
    Ok(())
}

unsafe extern "system" fn tray_wnd_proc(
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
    if event == WM_LBUTTONDBLCLK {
        let cfg = (*ptr).cfg.clone();
        if let Err(e) = launch_ui_for_config(&cfg, None) { eprintln!("[hpw-tray] open UI failed: {e}"); }
        let _ = trim_working_set();
        return 0;
    }
    if (event != WM_RBUTTONUP && event != WM_CONTEXTMENU) || (*ptr).menu_open { return 0; }
    (*ptr).menu_open = true;
    let connected = refresh_status(&mut *ptr);
    // Drop `&mut TrayState` borrow before entering Win32 modal `TrackPopupMenu` loop.
    let cmd = show_context_menu(hwnd, connected);
    let ptr_after = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayState;
    if ptr_after.is_null() { return 0; }
    (*ptr_after).menu_open = false;
    if cmd == MENU_QUIT { let _ = DestroyWindow(hwnd); } else {
        execute_menu_action(&mut *ptr_after, cmd);
        let _ = trim_working_set();
    }
    0
}
