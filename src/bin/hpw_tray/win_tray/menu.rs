//! Win32 system tray context menu construction and burst IPC action dispatch.

use core::ptr;

use new_hpw::app::ui::tray::TrayIcon;
use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::os::win32::ffi::types::{to_wide_null, HWND, UINT};
use new_hpw::os::win32::ffi::user32::{
    AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, PostMessageW, SetForegroundWindow,
    TrackPopupMenu, MF_SEPARATOR, MF_STRING, POINT, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD,
    TPM_RIGHTBUTTON,
};
use new_hpw::os::win32::memory::working_set::trim_working_set;

use crate::ipc_bridge::{
    format_response_message, format_status_summary, send_ipc_command, toggle_connection,
};
use crate::spawn_ui::launch_ui_for_config;

use super::{TrayState, TRAY_ICON_ID};

const WM_NULL: UINT = 0x0000;
pub(super) const MENU_OPEN_UI: usize = 1001;
pub(super) const MENU_TOGGLE: usize = 1002;
pub(super) const MENU_NET_HEAL: usize = 1003;
pub(super) const MENU_QUIT: usize = 1004;

/// Polls `hpwd` via a single burst `Status` command to sync tray label & tooltip.
pub(super) fn refresh_status(state: &mut TrayState) -> bool {
    match send_ipc_command(&state.cfg, &IpcCommand::Status) {
        Ok(resp) => {
            if let IpcResponse::Status { connected, kill_switch_lockdown, .. } = &resp {
                state.connected = *connected || *kill_switch_lockdown;
            }
            state.tray.set_tooltip(&format!("new_hpw — {}", format_status_summary(&resp)));
        }
        Err(_) => {
            state.connected = false;
            state.tray.set_tooltip("new_hpw — Daemon Offline");
        }
    }
    state.connected
}

/// Re-adds the notification area icon after `explorer.exe` restarts (`TaskbarCreated`).
pub(super) fn readd_tray_icon(state: &mut TrayState, hwnd: HWND) {
    state.tray.remove();
    if let Ok(t) = TrayIcon::add(hwnd, TRAY_ICON_ID, state.icon, "new_hpw — PQ-VPN") {
        state.tray = t;
        let _ = refresh_status(state);
    }
    let _ = trim_working_set();
}

/// Dispatches a non-quit tray context menu selection via burst IPC or sibling UI spawn.
pub(super) fn execute_menu_action(state: &mut TrayState, cmd: usize) {
    match cmd {
        MENU_OPEN_UI => match launch_ui_for_config(&state.cfg, None) {
            Ok(_) => state.tray.set_tooltip("new_hpw — Dashboard Launched"),
            Err(e) => eprintln!("[hpw-tray] open UI failed: {e}"),
        },
        MENU_TOGGLE => match toggle_connection(&state.cfg) {
            Ok(out) => {
                state.connected = out.connected;
                let lbl = if out.connected { "Connected" } else { "Disconnected" };
                state.tray.set_tooltip(&format!("new_hpw — {lbl}"));
            }
            Err(e) if e.contains("TUN_NEEDS_ADMIN") => {
                eprintln!("[hpw-tray] toggle needs admin for TUN: {e}");
                state.tray.set_tooltip("HPW — Нужны права Админа для TUN");
                if let Err(ui_err) = launch_ui_for_config(&state.cfg, None) {
                    eprintln!("[hpw-tray] open UI failed: {ui_err}");
                }
            }
            Err(e) => {
                eprintln!("[hpw-tray] toggle failed: {e}");
                let tip = if e.starts_with("daemon error") {
                    "new_hpw — Toggle Failed"
                } else {
                    "new_hpw — Daemon Offline"
                };
                state.tray.set_tooltip(tip);
            }
        },
        MENU_NET_HEAL => {
            let req = IpcCommand::NetHeal { dry_run: state.cfg.dry_run };
            match send_ipc_command(&state.cfg, &req).and_then(|r| format_response_message(&r)) {
                Ok(msg) => state.tray.set_tooltip(&format!("new_hpw — {msg}")),
                Err(e) => {
                    eprintln!("[hpw-tray] net-heal failed: {e}");
                    state.tray.set_tooltip("new_hpw — NetHeal Failed");
                }
            }
        }
        _ => {}
    }
}

/// Displays the 4-item native Win32 tray popup menu at the current cursor position.
pub(super) unsafe fn show_context_menu(hwnd: HWND, connected: bool) -> usize {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return 0;
    }
    let lbl_open = to_wide_null("Open Dashboard (hpw-ui)");
    let lbl_toggle = to_wide_null(if connected {
        "Quick Toggle: Disconnect"
    } else {
        "Quick Toggle: Connect"
    });
    let lbl_heal = to_wide_null("Heal Network (Fix Internet)");
    let lbl_quit = to_wide_null("Quit Tray");

    let _ = AppendMenuW(menu, MF_STRING, MENU_OPEN_UI, lbl_open.as_ptr());
    let _ = AppendMenuW(menu, MF_STRING, MENU_TOGGLE, lbl_toggle.as_ptr());
    let _ = AppendMenuW(menu, MF_STRING, MENU_NET_HEAL, lbl_heal.as_ptr());
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
    let _ = AppendMenuW(menu, MF_STRING, MENU_QUIT, lbl_quit.as_ptr());

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let flags = TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD;
    let cmd = TrackPopupMenu(menu, flags, pt.x, pt.y, 0, hwnd, ptr::null()) as usize;
    let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
    let _ = DestroyMenu(menu);
    cmd
}
