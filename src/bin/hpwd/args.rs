//! Zero-dependency CLI argument parser for the headless `hpwd.exe` daemon.

use std::path::PathBuf;

use new_hpw::app::daemon::service::default_data_dir;
use new_hpw::ipc::pipe::format_pipe_name;

/// Runtime configuration for `hpwd.exe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonConfig {
    pub session_id: String,
    pub data_dir: PathBuf,
    pub dry_run: bool,
    pub below_normal: bool,
}

/// Top-level action selected by `hpwd.exe` command-line arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HpwdAction {
    Run(DaemonConfig),
    Help,
    Version,
}

/// Parses `hpwd.exe` command-line arguments (excluding `argv[0]`).
pub fn parse_args<I, S>(iter: I) -> Result<HpwdAction, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut session_id: Option<String> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut below_normal = false;

    let mut args = iter.into_iter().map(Into::into);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(HpwdAction::Help),
            "--version" | "-V" => return Ok(HpwdAction::Version),
            "--dry-run" => dry_run = true,
            "--below-normal" => below_normal = true,
            "--session" | "--session-id" | "-s" => {
                let val = args
                    .next()
                    .ok_or_else(|| "option '--session' requires a <id> value".to_string())?;
                session_id = Some(val);
            }
            "--data-dir" | "-d" => {
                let val = args
                    .next()
                    .ok_or_else(|| "option '--data-dir' requires a <path> value".to_string())?;
                if val.is_empty() {
                    return Err("option '--data-dir' path cannot be empty".to_string());
                }
                data_dir = Some(PathBuf::from(val));
            }
            other => {
                if let Some(val) = other
                    .strip_prefix("--session=")
                    .or_else(|| other.strip_prefix("--session-id="))
                {
                    session_id = Some(val.to_string());
                } else if let Some(val) = other.strip_prefix("--data-dir=") {
                    if val.is_empty() {
                        return Err("option '--data-dir' path cannot be empty".to_string());
                    }
                    data_dir = Some(PathBuf::from(val));
                } else {
                    return Err(format!("unknown option '{other}' (use --help for usage)"));
                }
            }
        }
    }

    let resolved_session = session_id.unwrap_or_else(|| format!("daemon-{}", std::process::id()));
    format_pipe_name(&resolved_session).map_err(|e| format!("invalid --session value: {e}"))?;

    Ok(HpwdAction::Run(DaemonConfig {
        session_id: resolved_session,
        data_dir: data_dir.unwrap_or_else(default_data_dir),
        dry_run,
        below_normal,
    }))
}

/// Concise CLI help banner for `hpwd.exe`.
pub fn help_text() -> &'static str {
    concat!(
        "hpwd - Ultra-Low-RAM Standalone Headless Post-Quantum VPN Daemon\n",
        "\n",
        "USAGE:\n",
        "  hpwd [OPTIONS]\n",
        "\n",
        "OPTIONS:\n",
        "  --session, --session-id, -s <id>  IPC session ID (Named Pipe / Unix socket)\n",
        "  --data-dir, -d <path>             WAL ProfileStore directory\n",
        "  --dry-run                         Disable live firewall and system proxy mutations\n",
        "  --below-normal                    Lower process scheduling priority\n",
        "  --version, -V                     Show daemon version and cipher suite\n",
        "  --help, -h                        Show this help message\n",
    )
}

/// Single-line version and cryptographic suite identifier for `hpwd.exe`.
pub fn version_text() -> &'static str {
    concat!(
        "hpwd ",
        env!("CARGO_PKG_VERSION"),
        " (headless; zero-GUI; X25519+ML-KEM-1024+XChaCha20Poly1305/AES-256-GCM)"
    )
}
