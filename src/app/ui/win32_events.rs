//! Win32 window procedure, button command routing, and system tray event dispatch.

#[cfg(windows)]
use crate::app::daemon::controller::DaemonController;
#[cfg(windows)]
use crate::app::ui::dashboard::ConnectionPhase;
#[cfg(windows)]
use crate::app::ui::theme::{
    ThemeResources, ID_BTN_CONNECT, ID_BTN_IMPORT, TIMER_REFRESH_ID, WM_CTLCOLOREDIT, WM_TRAY_ICON,
};
#[cfg(windows)]
use crate::app::ui::tray::{TrayAction, TrayIcon};
#[cfg(windows)]
use crate::app::ui::win32_controls::DashboardControls;
#[cfg(windows)]
use crate::os::win32::ffi::types::{HDC, HWND, LPARAM, LRESULT, UINT, WPARAM};
#[cfg(windows)]
use crate::os::win32::ffi::user32::{
    DefWindowProcW, DestroyWindow, GetWindowLongPtrW, KillTimer, PostQuitMessage,
    SetWindowLongPtrW, ShowWindow, GWLP_USERDATA, SW_HIDE, SW_RESTORE, WM_CLOSE, WM_COMMAND,
    WM_CTLCOLORBTN, WM_CTLCOLORDLG, WM_CTLCOLORSTATIC, WM_DESTROY, WM_LBUTTONDBLCLK,
    WM_RBUTTONUP, WM_TIMER,
};

#[cfg(windows)]
pub(super) struct WindowState {
    pub(super) controller: DaemonController,
    pub(super) theme: ThemeResources,
    pub(super) controls: DashboardControls,
    pub(super) tray: Option<TrayIcon>,
}

#[cfg(windows)]
pub(super) unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: UINT,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr_state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowState;
    if ptr_state.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let state = &mut *ptr_state;

    match msg {
        WM_COMMAND => handle_command(hwnd, state, wparam & 0xFFFF),
        WM_TIMER => {
            refresh_ui(hwnd, state);
            0
        }
        WM_TRAY_ICON => handle_tray_msg(hwnd, state, (lparam as u32) & 0xFFFF),
        WM_CTLCOLORSTATIC => {
            let is_banner = lparam as HWND == state.controls.lbl_banner;
            state.theme.style_static(wparam as HDC, is_banner) as LRESULT
        }
        WM_CTLCOLOREDIT => state.theme.style_edit(wparam as HDC) as LRESULT,
        WM_CTLCOLORBTN | WM_CTLCOLORDLG => state.theme.bg_brush as LRESULT,
        WM_CLOSE => {
            if state.tray.is_some() {
                let _ = ShowWindow(hwnd, SW_HIDE);
            } else {
                let _ = DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            let _ = KillTimer(hwnd, TIMER_REFRESH_ID);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            drop(Box::from_raw(ptr_state));
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

#[cfg(windows)]
fn handle_command(hwnd: HWND, state: &mut WindowState, id: usize) -> LRESULT {
    match id {
        ID_BTN_CONNECT => {
            if let Err(err) = state.controller.toggle_connect() {
                state.controls.set_notice(&format!("Toggle error: {err}"));
            }
            refresh_ui(hwnd, state);
        }
        ID_BTN_IMPORT => {
            let raw = state.controls.read_uri_input();
            let input = raw.trim();
            if is_http_subscription_url(input) {
                match state.controller.import_subscription_url(input) {
                    Ok((_, summary)) => state.controls.set_notice(&summary),
                    Err(e) => state.controls.set_notice(&format!("Sub error: {e}")),
                }
            } else {
                match state.controller.import_uri(input) {
                    Ok(p) => state.controls.set_notice(&format!("Imported {} ({}:{})", p.name, p.host, p.port)),
                    Err(e) => state.controls.set_notice(&format!("Import error: {e}")),
                }
            }
            refresh_ui(hwnd, state);
        }
        _ => {}
    }
    0
}

#[cfg(windows)]
fn is_http_subscription_url(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://"))
        || (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://"))
}

#[cfg(windows)]
fn handle_tray_msg(hwnd: HWND, state: &mut WindowState, event: u32) -> LRESULT {
    if event == WM_LBUTTONDBLCLK {
        unsafe { let _ = ShowWindow(hwnd, SW_RESTORE); }
        return 0;
    }
    if event == WM_RBUTTONUP {
        let connected = state.controller.dashboard_snapshot().phase == ConnectionPhase::Connected;
        let action = state
            .tray
            .as_ref()
            .map_or(TrayAction::None, |t| t.show_context_menu(connected));
        match action {
            TrayAction::ShowWindow => unsafe { let _ = ShowWindow(hwnd, SW_RESTORE); },
            TrayAction::ToggleConnect => {
                let _ = state.controller.toggle_connect();
                refresh_ui(hwnd, state);
            }
            TrayAction::Quit => unsafe { let _ = DestroyWindow(hwnd); },
            TrayAction::None => {}
        }
    }
    0
}

#[cfg(windows)]
pub(super) fn refresh_ui(hwnd: HWND, state: &mut WindowState) {
    let snap = state.controller.dashboard_snapshot();
    // SAFETY: `hwnd` is the live main window handle received by `wnd_proc`.
    unsafe { state.controls.sync(hwnd, &snap); }
    if let Some(tray) = state.tray.as_mut() {
        tray.set_tooltip(&format!("new_hpw — {}", snap.phase.as_str()));
    }
}
