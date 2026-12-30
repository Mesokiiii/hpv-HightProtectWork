//! Zero-crate Win32 micro-tray window host and idle `GetMessageW` loop.
//!
//! Creates a zero-paint, zero-size hidden helper window (`WS_POPUP | WS_EX_TOOLWINDOW`)
//! with zero GDI brushes/fonts and trims the process working set right before idle wait.

mod icon;
mod menu;
mod wnd_proc;

use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use new_hpw::app::ui::tray::TrayIcon;
use new_hpw::os::net::resilience::signals::is_shutdown_signaled;
use new_hpw::os::win32::ffi::kernel32::GetModuleHandleW;
use new_hpw::os::win32::ffi::types::{to_wide_null, DWORD, LPCWSTR, UINT};
use new_hpw::os::win32::ffi::user32::{
    CreateWindowExW, DestroyWindow, DispatchMessageW, GetMessageW, GetWindowLongPtrW,
    RegisterClassExW, SetWindowLongPtrW, TranslateMessage, GWLP_USERDATA, MSG, WNDCLASSEXW,
};
use new_hpw::os::win32::memory::working_set::trim_working_set;

use crate::args::TrayConfig;

use self::icon::{load_tray_icon, tray_already_running, TrayAppIcon};
use self::menu::refresh_status;
use self::wnd_proc::tray_wnd_proc;

const WS_POPUP: DWORD = 0x8000_0000;
const WS_EX_TOOLWINDOW: DWORD = 0x0000_0080;
const ERROR_CLASS_ALREADY_EXISTS: i32 = 1410;
pub(super) const TRAY_ICON_ID: u32 = 1;

pub(super) static WM_TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

#[link(name = "user32")]
extern "system" {
    fn RegisterWindowMessageW(lp_string: LPCWSTR) -> UINT;
}

pub(super) struct TrayState {
    pub(super) cfg: TrayConfig,
    pub(super) tray: TrayIcon,
    pub(super) connected: bool,
    pub(super) lockdown: bool,
    pub(super) icon: TrayAppIcon,
    pub(super) menu_open: bool,
    pub(super) last_open: Option<Instant>,
}

/// Hosts the persistent Win32 system tray icon and enters the zero-CPU `GetMessageW` loop.
pub fn run_windows_tray(cfg: TrayConfig) -> Result<(), String> {
    let class_name = to_wide_null("HpwMicroTrayWindowClass");
    if tray_already_running(&class_name) {
        return Ok(());
    }
    let title = to_wide_null("hpw-tray");
    let tb_name = to_wide_null("TaskbarCreated");

    // SAFETY: Standard Win32 hidden helper window creation and modal message pump.
    unsafe {
        WM_TASKBAR_CREATED.store(RegisterWindowMessageW(tb_name.as_ptr()), Ordering::Relaxed);
        let hinst = GetModuleHandleW(ptr::null());
        let app_icon = load_tray_icon();
        let mut wc = WNDCLASSEXW::zeroed();
        wc.lpfnWndProc = Some(tray_wnd_proc);
        wc.hInstance = hinst;
        wc.hIcon = app_icon.handle;
        wc.hIconSm = app_icon.handle;
        wc.lpszClassName = class_name.as_ptr();
        if RegisterClassExW(&wc) == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_CLASS_ALREADY_EXISTS) {
                return Err(format!("RegisterClassExW failed: {err}"));
            }
        }

        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW, class_name.as_ptr(), title.as_ptr(), WS_POPUP,
            0, 0, 0, 0, ptr::null_mut(), ptr::null_mut(), hinst, ptr::null_mut(),
        );
        if hwnd.is_null() {
            return Err("CreateWindowExW failed for hidden tray window".to_string());
        }
        let tray = match TrayIcon::add(hwnd, TRAY_ICON_ID, app_icon.handle, "HPW — VPN") {
            Ok(t) => t,
            Err(e) => { let _ = DestroyWindow(hwnd); return Err(e); }
        };
        let mut state = Box::new(TrayState {
            cfg, tray, connected: false, lockdown: false,
            icon: app_icon, menu_open: false, last_open: None,
        });
        let _ = refresh_status(&mut state);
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
