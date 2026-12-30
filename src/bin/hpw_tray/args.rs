//! Zero-dependency CLI argument parser for the ultra-low-RAM `hpw-tray` launcher.

use std::path::PathBuf;

use new_hpw::ipc::pipe::format_pipe_name;

/// Default IPC session identifier shared with `hpwd` and `hpw-ui`.
pub const DEFAULT_SESSION_ID: &str = "hpwd";

/// Execution mode selected via CLI flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayMode {
    Daemon,
    Toggle,
    OpenUi { deep_link: Option<String> },
    NetHeal,
    Status,
}

/// Validated runtime configuration for `hpw-tray`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayConfig {
    pub session_id: String,
    pub key_dir: Option<PathBuf>,
    pub dry_run: bool,
    pub mode: TrayMode,
}

/// Top-level action returned by [`parse_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAction {
    Run(TrayConfig),
    Help,
    Version,
}

/// Parses `hpw-tray` command-line arguments (excluding `argv[0]`).
pub fn parse_args<I, S>(iter: I) -> Result<TrayAction, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut session_id: Option<String> = None;
    let mut key_dir: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut one_shot: Option<&'static str> = None;
    let mut deep_link: Option<String> = None;

    let mut args = iter.into_iter().map(Into::into);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(TrayAction::Help),
            "--version" | "-V" => return Ok(TrayAction::Version),
            "--dry-run" => dry_run = true,
            "--toggle" => set_mode(&mut one_shot, "toggle")?,
            "--open-ui" => set_mode(&mut one_shot, "open-ui")?,
            "--net-heal" => set_mode(&mut one_shot, "net-heal")?,
            "--status" => set_mode(&mut one_shot, "status")?,
            "--session" | "--session-id" | "-s" => session_id = Some(req_val(&mut args, "--session")?),
            "--key-dir" | "-k" => key_dir = Some(parse_path(req_val(&mut args, "--key-dir")?)?),
            "--deep-link" => deep_link = Some(parse_deep_link(req_val(&mut args, "--deep-link")?)?),
            other => parse_inline(other, &mut session_id, &mut key_dir, &mut deep_link)?,
        }
    }

    let resolved_session = session_id.unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
    format_pipe_name(&resolved_session).map_err(|e| format!("invalid --session value: {e}"))?;
    if deep_link.is_some() && !matches!(one_shot, None | Some("open-ui")) {
        return Err("option '--deep-link' can only be used with '--open-ui'".to_string());
    }
    let mode = match one_shot {
        Some("toggle") => TrayMode::Toggle,
        Some("open-ui") => TrayMode::OpenUi { deep_link },
        Some("net-heal") => TrayMode::NetHeal,
        Some("status") => TrayMode::Status,
        _ if deep_link.is_some() => TrayMode::OpenUi { deep_link },
        _ => TrayMode::Daemon,
    };
    Ok(TrayAction::Run(TrayConfig { session_id: resolved_session, key_dir, dry_run, mode }))
}

fn set_mode(slot: &mut Option<&'static str>, next: &'static str) -> Result<(), String> {
    if let Some(prev) = *slot {
        if prev != next { return Err(format!("conflicting one-shot modes '--{prev}' and '--{next}'")); }
    }
    *slot = Some(next);
    Ok(())
}

fn req_val<I: Iterator<Item = String>>(args: &mut I, opt: &str) -> Result<String, String> {
    args.next().ok_or_else(|| format!("option '{opt}' requires a value"))
}

fn parse_path(val: String) -> Result<PathBuf, String> {
    if val.is_empty() || val.bytes().any(|b| b == 0) {
        return Err("option '--key-dir' path cannot be empty or contain NUL".to_string());
    }
    Ok(PathBuf::from(val))
}

fn parse_deep_link(val: String) -> Result<String, String> {
    if val.is_empty() || val.starts_with('-') || val.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err("option '--deep-link' cannot be empty, start with '-', or contain control characters".to_string());
    }
    Ok(val)
}

fn parse_inline(
    raw: &str,
    session_id: &mut Option<String>,
    key_dir: &mut Option<PathBuf>,
    deep_link: &mut Option<String>,
) -> Result<(), String> {
    if let Some(v) = raw.strip_prefix("--session=").or_else(|| raw.strip_prefix("--session-id=")) {
        *session_id = Some(v.to_string());
    } else if let Some(v) = raw.strip_prefix("--key-dir=") {
        *key_dir = Some(parse_path(v.to_string())?);
    } else if let Some(v) = raw.strip_prefix("--deep-link=") {
        *deep_link = Some(parse_deep_link(v.to_string())?);
    } else { return Err(format!("unknown option '{raw}' (use --help for usage)")); }
    Ok(())
}

/// Concise CLI help banner for `hpw-tray`.
pub fn help_text() -> &'static str {
    concat!(
        "hpw-tray - Zero-Crate Ultra-Low-RAM System Tray & Ephemeral UI Launcher\n\n",
        "USAGE:\n  hpw-tray [OPTIONS]\n\nOPTIONS:\n",
        "  --session, -s <id>      IPC session ID (default: hpwd)\n",
        "  --key-dir, -k <path>    Directory containing KMAC256 IPC session key\n",
        "  --dry-run               Pass dry-run to NetHeal (skip live OS mutations)\n",
        "  --toggle                One-shot burst IPC toggle (Connect / Disconnect)\n",
        "  --open-ui               One-shot launch of sibling hpw-ui dashboard\n",
        "  --deep-link <uri>       Deep-link URI forwarded to hpw-ui\n",
        "  --net-heal              One-shot burst IPC NetHeal network recovery\n",
        "  --status                One-shot burst IPC Status query\n",
        "  --version, -V           Show binary version\n",
        "  --help, -h              Show this help message\n",
    )
}

/// Single-line version identifier for `hpw-tray`.
pub fn version_text() -> &'static str {
    concat!("hpw-tray ", env!("CARGO_PKG_VERSION"), " (zero-crate micro-tray; KMAC256 burst IPC)")
}
