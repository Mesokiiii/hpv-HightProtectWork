//! Native zero-dependency Win32 dark-mode GUI window and message pump.

#[cfg(windows)]
use core::ptr;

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
use crate::app::ui::win32_events::{wnd_proc, WindowState};
#[cfg(windows)]
use crate::os::win32::ffi::kernel32::GetModuleHandleW;
#[cfg(windows)]
use crate::os::win32::ffi::types::to_wide_null;
#[cfg(windows)]
use crate::os::win32::ffi::user32::{
    CreateWindowExW, DispatchMessageW, GetMessageW, LoadCursorW, LoadIconW, RegisterClassExW,
    SetTimer, SetWindowLongPtrW, ShowWindow, TranslateMessage, UpdateWindow, CS_HREDRAW,
    CS_VREDRAW, CW_USEDEFAULT, GWLP_USERDATA, IDC_ARROW, IDI_SHIELD, MSG, SW_SHOW, WNDCLASSEXW,
    WS_OVERLAPPEDWINDOW,
};

/// Launches the native Win32 dark-mode dashboard window with system tray integration.
#[cfg(windows)]
pub fn launch_gui() -> Result<(), String> {
    let controller = DaemonController::open(&default_data_dir(), false)?;
    let class_name = to_wide_null("NewHpwMainWindowClass");
    let title = to_wide_null("new_hpw — Post-Quantum VPN");

    // SAFETY: Standard Win32 class registration, window creation, and modal message loop.
    unsafe {
        let hinst = GetModuleHandleW(ptr::null());
        let theme = ThemeResources::create();
        let icon = LoadIconW(ptr::null_mut(), IDI_SHIELD);

        let mut wc = WNDCLASSEXW::zeroed();
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = Some(wnd_proc);
        wc.hInstance = hinst;
        wc.hIcon = icon;
        wc.hIconSm = icon;
        wc.hCursor = LoadCursorW(ptr::null_mut(), IDC_ARROW);
        wc.hbrBackground = theme.bg_brush;
        wc.lpszClassName = class_name.as_ptr();
        let _ = RegisterClassExW(&wc);

        let hwnd = CreateWindowExW(
            0, class_name.as_ptr(), title.as_ptr(), WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT, CW_USEDEFAULT, WINDOW_WIDTH, WINDOW_HEIGHT,
            ptr::null_mut(), ptr::null_mut(), hinst, ptr::null_mut(),
        );
        if hwnd.is_null() {
            return Err("CreateWindowExW failed".to_string());
        }

        apply_dark_chrome(hwnd);
        let controls = DashboardControls::create(hwnd, hinst, &theme);
        let tray = TrayIcon::add(hwnd, 1, icon, "new_hpw — Post-Quantum VPN").ok();
        let state = Box::new(WindowState { controller, theme, controls, tray });
        let snap = state.controller.dashboard_snapshot();
        state.controls.sync(hwnd, &snap);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);

        let _ = SetTimer(hwnd, TIMER_REFRESH_ID, TIMER_REFRESH_MS, ptr::null());
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);

        let mut msg = MSG::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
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
