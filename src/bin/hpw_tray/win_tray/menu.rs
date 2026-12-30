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

use crate::ipc_bridge::{format_response_message, send_ipc_command, toggle_connection};
use crate::spawn_ui::launch_ui_for_config;

use super::{TrayState, TRAY_ICON_ID};

const WM_NULL: UINT = 0x0000;
pub(super) const MENU_OPEN_UI: usize = 1001;
pub(super) const MENU_TOGGLE: usize = 1002;
pub(super) const MENU_NET_HEAL: usize = 1003;
pub(super) const MENU_QUIT: usize = 1004;

/// Polls `hpwd` via a single burst `Status` command to sync tray label & tooltip.
pub(super) fn refresh_status(state: &mut TrayState) -> (bool, bool) {
    match send_ipc_command(&state.cfg, &IpcCommand::Status) {
        Ok(resp) => {
            if let IpcResponse::Status { connected, kill_switch_lockdown, .. } = &resp {
                state.connected = *connected;
                state.lockdown = *kill_switch_lockdown;
            }
            state.tray.set_tooltip(&format_tooltip_ru(&resp));
        }
        Err(_) => {
            state.connected = false;
            state.lockdown = false;
            state.tray.set_tooltip("HPW — Демон не в сети");
        }
    }
    (state.connected, state.lockdown)
}

fn format_tooltip_ru(resp: &IpcResponse) -> String {
    match resp {
        IpcResponse::Status {
            connected, active_profile, tun_mode,
            kill_switch, kill_switch_desired, kill_switch_lockdown, ..
        } => {
            if *kill_switch_lockdown {
                return "HPW — Lockdown (трафик заблокирован)".to_string();
            }
            let st = if *connected { "Подключено" } else { "Отключено" };
            let prof = active_profile.as_deref().unwrap_or("нет");
            let mode = if *tun_mode { "TUN" } else { "Прокси" };
            let ks = if *kill_switch { "KS:ВКЛ" } else if *kill_switch_desired { "KS:ОЖИД" } else { "KS:ВЫКЛ" };
            format!("HPW — {st} | {prof} | {mode} | {ks}")
        }
        IpcResponse::Error { code, .. } => format!("HPW — Ошибка ({code})"),
        _ => "HPW — Неизвестный статус".to_string(),
    }
}

/// Re-adds the notification area icon after `explorer.exe` restarts (`TaskbarCreated`).
pub(super) fn readd_tray_icon(state: &mut TrayState, hwnd: HWND) {
    state.tray.remove();
    if let Ok(t) = TrayIcon::add(hwnd, TRAY_ICON_ID, state.icon.handle, "HPW — VPN") {
        state.tray = t;
        let _ = refresh_status(state);
    }
    let _ = trim_working_set();
}

/// Dispatches a non-quit tray context menu selection via burst IPC or sibling UI spawn.
pub(super) fn execute_menu_action(state: &mut TrayState, cmd: usize) {
    match cmd {
        MENU_OPEN_UI => match launch_ui_for_config(&state.cfg, None) {
            Ok(_) => state.tray.set_tooltip("HPW — Окно открыто"),
            Err(e) => { eprintln!("[hpw-tray] open UI failed: {e}"); state.tray.set_tooltip("HPW — Не удалось открыть окно"); }
        },
        MENU_TOGGLE if state.lockdown => {
            match send_ipc_command(&state.cfg, &IpcCommand::Disconnect).and_then(|r| format_response_message(&r)) {
                Ok(_) => { (state.connected, state.lockdown) = (false, false); state.tray.set_tooltip("HPW — Lockdown снят"); }
                Err(e) => {
                    eprintln!("[hpw-tray] clear lockdown failed: {e}");
                    state.tray.set_tooltip(if e.starts_with("daemon error") { "HPW — Ошибка снятия Lockdown" } else { "HPW — Демон не в сети" });
                }
            }
        }
        MENU_TOGGLE => match toggle_connection(&state.cfg) {
            Ok(out) => {
                (state.connected, state.lockdown) = (out.connected, false);
                state.tray.set_tooltip(if out.connected { "HPW — Подключено" } else { "HPW — Отключено" });
            }
            Err(e) if e.contains("TUN_NEEDS_ADMIN") => {
                eprintln!("[hpw-tray] toggle needs admin for TUN: {e}");
                state.tray.set_tooltip("HPW — Нужны права администратора для TUN");
                if let Err(ui_err) = launch_ui_for_config(&state.cfg, None) { eprintln!("[hpw-tray] open UI failed: {ui_err}"); }
            }
            Err(e) => {
                eprintln!("[hpw-tray] toggle failed: {e}");
                state.tray.set_tooltip(if e.starts_with("daemon error") { "HPW — Ошибка переключения" } else { "HPW — Демон не в сети" });
            }
        },
        MENU_NET_HEAL => match send_ipc_command(&state.cfg, &IpcCommand::NetHeal { dry_run: state.cfg.dry_run }).and_then(|r| format_response_message(&r)) {
            Ok(msg) => state.tray.set_tooltip(&format!("HPW — Сеть восстановлена: {msg}")),
            Err(e) => { eprintln!("[hpw-tray] net-heal failed: {e}"); state.tray.set_tooltip("HPW — Ошибка восстановления сети"); }
        },
        _ => {}
    }
}

/// Displays the 4-item native Win32 tray popup menu at the current cursor position.
pub(super) unsafe fn show_context_menu(hwnd: HWND, connected: bool, lockdown: bool) -> usize {
    let menu = CreatePopupMenu();
    if menu.is_null() { return 0; }
    let lbl_open = to_wide_null("Открыть HPW");
    let lbl_toggle = to_wide_null(if lockdown { "Снять Lockdown" } else if connected { "Отключить VPN" } else { "Подключить VPN" });
    let lbl_heal = to_wide_null("Починить сеть (NetHeal)");
    let lbl_quit = to_wide_null("Убрать из трея");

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
