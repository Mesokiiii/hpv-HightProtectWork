//! Secure sibling-directory launcher for the ephemeral `hpw-ui` dashboard.
//!
//! Resolves `hpw-ui.exe` (Windows) or `hpw-ui` (Linux) strictly relative to the
//! current executable's directory — ZERO `PATH` lookup and ZERO shell invocation.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use new_hpw::ipc::wire::session_key::default_ipc_key_dir;
use new_hpw::os::win32::memory::working_set::trim_working_set;

use crate::args::{TrayConfig, DEFAULT_SESSION_ID};
use crate::ipc_bridge::resolve_key_dir;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Expected sibling UI binary filename on the current target OS.
#[cfg(windows)]
pub const UI_BIN_NAME: &str = "hpw-ui.exe";
/// Expected sibling UI binary filename on the current target OS.
#[cfg(not(windows))]
pub const UI_BIN_NAME: &str = "hpw-ui";

/// Windows fallback native Win32 GUI binary filename when `hpw-ui.exe` is absent.
#[cfg(windows)]
pub const FALLBACK_GUI_BIN_NAME: &str = "new_hpw.exe";

#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// Resolved sibling binary target for launching the ephemeral UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiLaunchTarget {
    pub exe_path: PathBuf,
    pub is_fallback_gui: bool,
}

/// Resolves the sibling `hpw-ui` binary strictly inside `exe_dir`.
///
/// On Windows, falls back to sibling `new_hpw.exe` (`--gui`) if `hpw-ui.exe` is missing.
/// Rejects symlinks escaping `exe_dir` and never consults `PATH`.
pub fn resolve_ui_binary_in_dir(exe_dir: &Path) -> Result<UiLaunchTarget, String> {
    let canon_dir = std::fs::canonicalize(exe_dir)
        .map_err(|e| format!("failed to canonicalize exe dir '{}': {e}", exe_dir.display()))?;

    if let Some(ui_path) = verified_sibling_file(&canon_dir, UI_BIN_NAME)? {
        return Ok(UiLaunchTarget { exe_path: ui_path, is_fallback_gui: false });
    }

    #[cfg(windows)]
    if let Some(fallback) = verified_sibling_file(&canon_dir, FALLBACK_GUI_BIN_NAME)? {
        return Ok(UiLaunchTarget { exe_path: fallback, is_fallback_gui: true });
    }

    Err(format!("sibling UI binary '{UI_BIN_NAME}' not found in '{}'", canon_dir.display()))
}

/// Resolves the sibling UI binary next to `std::env::current_exe()`.
pub fn resolve_sibling_ui_binary() -> Result<UiLaunchTarget, String> {
    let current = std::env::current_exe()
        .map_err(|e| format!("failed to resolve current_exe: {e}"))?;
    let dir = current
        .parent()
        .ok_or_else(|| "current_exe has no parent directory".to_string())?;
    resolve_ui_binary_in_dir(dir)
}

/// Spawns the ephemeral sibling `hpw-ui` process detached (argv-only, zero shell).
pub fn spawn_ephemeral_ui(deep_link: Option<&str>) -> Result<u32, String> {
    let key_dir = default_ipc_key_dir();
    spawn_ui_inner(DEFAULT_SESSION_ID, &key_dir, deep_link)
}

/// Spawns the ephemeral sibling `hpw-ui` using session and key-dir context from `cfg`.
pub fn launch_ui_for_config(cfg: &TrayConfig, deep_link: Option<&str>) -> Result<u32, String> {
    if cfg.session_id == DEFAULT_SESSION_ID && cfg.key_dir.is_none() {
        return spawn_ephemeral_ui(deep_link);
    }
    let key_dir = resolve_key_dir(cfg);
    spawn_ui_inner(&cfg.session_id, &key_dir, deep_link)
}

fn spawn_ui_inner(session_id: &str, key_dir: &Path, deep_link: Option<&str>) -> Result<u32, String> {
    let target = resolve_sibling_ui_binary()?;
    let mut cmd = Command::new(&target.exe_path);

    if target.is_fallback_gui {
        cmd.arg("--gui");
    }
    cmd.arg("--session").arg(session_id);
    cmd.arg("--key-dir").arg(key_dir);
    if let Some(uri) = deep_link {
        validate_deep_link_arg(uri)?;
        cmd.arg("--deep-link").arg(uri);
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);

    let child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn '{}': {e}", target.exe_path.display()))?;
    let pid = child.id();
    drop(child);
    let _ = trim_working_set();
    Ok(pid)
}

fn verified_sibling_file(canon_dir: &Path, filename: &str) -> Result<Option<PathBuf>, String> {
    let candidate = canon_dir.join(filename);
    if !candidate.exists() {
        return Ok(None);
    }
    let canon_file = std::fs::canonicalize(&candidate)
        .map_err(|e| format!("failed to canonicalize '{}': {e}", candidate.display()))?;
    if !canon_file.is_file() {
        return Ok(None);
    }
    if canon_file.parent() != Some(canon_dir) {
        return Err(format!(
            "refusing symlink escape for '{}' outside '{}'",
            filename,
            canon_dir.display()
        ));
    }
    Ok(Some(canon_file))
}

fn validate_deep_link_arg(uri: &str) -> Result<(), String> {
    if uri.is_empty() || uri.starts_with('-') || uri.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err("invalid deep-link URI (empty, leading '-', or control character)".to_string());
    }
    Ok(())
}
