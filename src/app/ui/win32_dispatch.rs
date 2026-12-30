//! Win32 command dispatch, tray menu event handling, and UI refresh helpers.

#![cfg(windows)]

use crate::app::ui::dashboard::ConnectionPhase;
use crate::app::ui::theme::{ID_BTN_CONNECT, ID_BTN_IMPORT};
use crate::app::ui::tray::{show_tray_context_menu, TrayAction};
use crate::app::ui::win32_events::{is_https_subscription_url, SharedWindowState, WM_APP_QUIT};
use crate::os::win32::ffi::types::HWND;
use crate::os::win32::ffi::user32::{PostMessageW, ShowWindow, SW_RESTORE, WM_LBUTTONDBLCLK, WM_RBUTTONUP};

/// Dispatches `BN_CLICKED` commands without holding `RefCell` borrows across Win32 calls.
pub(super) fn handle_command(hwnd: HWND, shared: &SharedWindowState, id: usize) {
    match id {
        ID_BTN_CONNECT => {
            let notice = match shared.borrow_mut().controller.toggle_connect() {
                Ok(msg) => Some(msg),
                Err(err) => Some(format!("Toggle error: {err}")),
            };
            shared.borrow_mut().ui_notice = notice;
            refresh_ui(hwnd, shared);
        }
        ID_BTN_IMPORT => {
            let controls = shared.borrow().controls;
            let raw = controls.read_uri_input();
            let input = raw.trim();
            let notice = {
                let mut s = shared.borrow_mut();
                if is_https_subscription_url(input) {
                    match s.controller.import_subscription_url(input) {
                        Ok((_, summary)) => summary,
                        Err(e) => format!("Sub error: {e}"),
                    }
                } else {
                    match s.controller.import_uri(input) {
                        Ok(p) => format!("Imported {} ({}:{})", p.name, p.host, p.port),
                        Err(e) => format!("Import error: {e}"),
                    }
                }
            };
            shared.borrow_mut().ui_notice = Some(notice);
            refresh_ui(hwnd, shared);
        }
        _ => {}
    }
}

/// Dispatches tray icon mouse messages with zero `RefCell` borrows held across `TrackPopupMenu`.
pub(super) fn handle_tray_msg(hwnd: HWND, shared: &SharedWindowState, event: u32) {
    if event == WM_LBUTTONDBLCLK {
        unsafe { let _ = ShowWindow(hwnd, SW_RESTORE); }
        return;
    }
    if event != WM_RBUTTONUP { return; }
    let (has_tray, connected) = {
        let mut s = shared.borrow_mut();
        if s.menu_open { return; }
        s.menu_open = true;
        (s.tray.is_some(), s.controller.dashboard_snapshot().phase == ConnectionPhase::Connected)
    };
    let action = if has_tray { show_tray_context_menu(hwnd, connected) } else { TrayAction::None };
    shared.borrow_mut().menu_open = false;
    match action {
        TrayAction::ShowWindow => unsafe { let _ = ShowWindow(hwnd, SW_RESTORE); },
        TrayAction::ToggleConnect => {
            let notice = shared.borrow_mut().controller.toggle_connect().err().map(|e| format!("Toggle error: {e}"));
            if notice.is_some() { shared.borrow_mut().ui_notice = notice; }
            refresh_ui(hwnd, shared);
        }
        TrayAction::Quit => unsafe { let _ = PostMessageW(hwnd, WM_APP_QUIT, 0, 0); },
        TrayAction::None => {}
    }
}

/// Refreshes dashboard labels and tray tooltip while preserving `ui_notice`.
pub(super) fn refresh_ui(hwnd: HWND, shared: &SharedWindowState) {
    let (controls, mut snap) = {
        let s = shared.borrow();
        (s.controls, s.controller.dashboard_snapshot())
    };
    if let Some(notice) = shared.borrow().ui_notice.clone() {
        snap.last_message = notice;
    }
    // SAFETY: No `RefCell` borrow is held across `SetWindowTextW` / `InvalidateRect`.
    unsafe { controls.sync(hwnd, &snap); }
    let mut tray_opt = shared.borrow_mut().tray.take();
    if let Some(tray) = tray_opt.as_mut() {
        tray.set_tooltip(&format!("new_hpw — {}", snap.phase.as_str()));
    }
    let mut s = shared.borrow_mut();
    if s.tray.is_none() { s.tray = tray_opt; }
}
