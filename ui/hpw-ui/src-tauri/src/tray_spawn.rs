//! Sibling `hpw-tray` launcher for minimize-to-tray on ephemeral UI close.
//!
//! Spawns `hpw-tray.exe` detached (zero console window flash, zero `PATH` lookup)
//! whenever `trayOnClose` is enabled in `ui_settings.json` (default `true`).
//! `hpw-tray` itself enforces a Win32 single-instance check so closing `hpw-ui`
//! repeatedly never creates duplicate tray icons.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use crate::commands::settings_dto::UiSettingsDto;
use crate::state::AppBackendState;

#[cfg(windows)]
const TRAY_BIN_NAME: &str = "hpw-tray.exe";
#[cfg(not(windows))]
const TRAY_BIN_NAME: &str = "hpw-tray";

#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Ensures `hpw-tray` is running in the system tray if `trayOnClose` is enabled.
pub fn ensure_tray_on_close(state: &AppBackendState) {
    if !should_minimize_to_tray(&state.data_dir) {
        return;
    }
    let Some(tray_exe) = resolve_sibling_tray_exe() else {
        return;
    };
    let cfg = state.ipc.config();
    let mut cmd = Command::new(&tray_exe);
    cmd.arg("--session")
        .arg(&cfg.session_id)
        .arg("--key-dir")
        .arg(&cfg.key_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);

    if let Ok(child) = cmd.spawn() {
        drop(child);
    }
}

/// Reads `trayOnClose` from `ui_settings.json`, defaulting to `true` when absent.
pub fn should_minimize_to_tray(data_dir: &Path) -> bool {
    let path = data_dir.join("ui_settings.json");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<UiSettingsDto>(&raw).ok())
        .map_or(true, |dto| dto.tray_on_close)
}

fn resolve_sibling_tray_exe() -> Option<PathBuf> {
    let cur = std::env::current_exe().ok()?;
    let dir = std::fs::canonicalize(cur.parent()?).ok()?;
    let candidate = dir.join(TRAY_BIN_NAME);
    if !candidate.is_file() {
        return None;
    }
    let canon = std::fs::canonicalize(&candidate).ok()?;
    (canon.parent() == Some(dir.as_path()) && canon.is_file()).then_some(canon)
}
