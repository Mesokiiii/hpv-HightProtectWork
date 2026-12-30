//! Native zero-dependency Win32 dark-mode GUI window and message pump.

#[cfg(windows)]
use core::{cell::RefCell, ptr};
#[cfg(windows)]
use std::rc::Rc;

#[cfg(windows)]
use crate::app::daemon::controller::DaemonController;
#[cfg(windows)]
use crate::app::daemon::service::default_data_dir;
#[cfg(windows)]
use crate::app::ui::theme::{
    apply_dark_chrome, ThemeResources, TIMER_REFRESH_ID, TIMER_REFRESH_MS, WINDOW_HEIGHT,
    WINDOW_WIDTH,
};
#[cfg(windows)]
use crate::app::ui::tray::TrayIcon;
#[cfg(windows)]
use crate::app::ui::win32_controls::DashboardControls;
#[cfg(windows)]
use crate::app::ui::win32_events::{wnd_proc, SharedWindowState, WindowState};
#[cfg(windows)]
use crate::os::win32::ffi::kernel32::{GetLastError, GetModuleHandleW};
#[cfg(windows)]
use crate::os::win32::ffi::types::to_wide_null;
#[cfg(windows)]
use crate::os::win32::ffi::user32::{
    CreateWindowExW, DestroyWindow, DispatchMessageW, GetMessageW, GetWindowLongPtrW, LoadCursorW,
    LoadIconW, RegisterClassExW, SetTimer, SetWindowLongPtrW, ShowWindow, TranslateMessage,
    UpdateWindow, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, GWLP_USERDATA, IDC_ARROW, IDI_SHIELD,
    MSG, SW_SHOW, WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
};

#[cfg(windows)]
const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn SetLastError(dw_err_code: u32);
}

/// Launches the native Win32 dark-mode dashboard window with system tray integration.
#[cfg(windows)]
pub fn launch_gui() -> Result<(), String> {
    let controller = DaemonController::open(&default_data_dir(), false)?;
    let class_name = to_wide_null("NewHpwMainWindowClass");
    let title = to_wide_null("new_hpw — Post-Quantum VPN");

    // SAFETY: Standard Win32 class registration, window creation, and modal message loop.
    unsafe {
        let hinst = GetModuleHandleW(ptr::null());
        let theme = ThemeResources::create()?;
        let icon = LoadIconW(ptr::null_mut(), IDI_SHIELD);

        let mut wc = WNDCLASSEXW::zeroed();
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = Some(wnd_proc);
        wc.hInstance = hinst;
        wc.hIcon = icon;
        wc.hIconSm = icon;
        wc.hCursor = LoadCursorW(ptr::null_mut(), IDC_ARROW);
        wc.hbrBackground = ptr::null_mut(); // Painted via WM_ERASEBKGND (no dangling brush).
        wc.lpszClassName = class_name.as_ptr();
        if RegisterClassExW(&wc) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
            return Err("RegisterClassExW failed".to_string());
        }

        let hwnd = CreateWindowExW(
            0, class_name.as_ptr(), title.as_ptr(), WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT, CW_USEDEFAULT, WINDOW_WIDTH, WINDOW_HEIGHT,
            ptr::null_mut(), ptr::null_mut(), hinst, ptr::null_mut(),
        );
        if hwnd.is_null() {
            return Err("CreateWindowExW failed".to_string());
        }

        apply_dark_chrome(hwnd);
        let controls = match DashboardControls::create(hwnd, hinst, &theme) {
            Ok(c) => c,
            Err(e) => { let _ = DestroyWindow(hwnd); return Err(e); }
        };
        let tray = TrayIcon::add(hwnd, 1, icon, "new_hpw — Post-Quantum VPN").ok();
        let snap = controller.dashboard_snapshot();
        controls.sync(hwnd, &snap);

        let state: SharedWindowState = Rc::new(RefCell::new(WindowState {
            controller, theme, controls, tray, ui_notice: None, menu_open: false,
        }));
        let raw_state = Box::into_raw(Box::new(state));
        SetLastError(0);
        if SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_state as isize) == 0 && GetLastError() != 0 {
            drop(Box::from_raw(raw_state));
            let _ = DestroyWindow(hwnd);
            return Err("SetWindowLongPtrW failed".to_string());
        }
        if SetTimer(hwnd, TIMER_REFRESH_ID, TIMER_REFRESH_MS, ptr::null()) == 0 {
            let _ = DestroyWindow(hwnd);
            return Err("SetTimer failed".to_string());
        }
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);

        let mut msg = MSG::zeroed();
        loop {
            let ret = GetMessageW(&mut msg, ptr::null_mut(), 0, 0);
            if ret == 0 { break; }
            if ret == -1 {
                if GetWindowLongPtrW(hwnd, GWLP_USERDATA) != 0 {
                    let _ = DestroyWindow(hwnd);
                }
                return Err("GetMessageW failed".to_string());
            }
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
    }
    Ok(())
}

/// Non-Windows fallback returning an explicit unsupported-platform diagnostic.
#[cfg(not(windows))]
pub fn launch_gui() -> Result<(), String> {
    Err("native Win32 GUI is only supported on Windows".to_string())
}
