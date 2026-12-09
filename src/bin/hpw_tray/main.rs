//! Ultra-low-RAM zero-crate persistent system tray & ephemeral UI launcher (`hpw-tray`).
//!
//! Keeps idle physical RAM `< 1.5 MiB` by avoiding any WebView/GUI framework, talking to
//! `hpwd` strictly in short-lived KMAC256 bursts, and trimming idle pages back to the OS.

mod args;
mod ipc_bridge;
mod spawn_ui;
#[cfg(windows)]
mod win_tray;
#[cfg(test)]
mod tests;

use std::process::ExitCode;

use new_hpw::ipc::commands::IpcCommand;
use new_hpw::os::net::resilience::signals::install_signal_handlers;
use new_hpw::os::win32::memory::working_set::{set_below_normal_priority, trim_working_set};

use crate::args::{help_text, parse_args, version_text, TrayAction, TrayConfig, TrayMode};
use crate::ipc_bridge::{
    format_response_message, format_status_summary, send_ipc_command, toggle_connection,
};
use crate::spawn_ui::launch_ui_for_config;

fn main() -> ExitCode {
    match parse_args(std::env::args().skip(1)) {
        Ok(TrayAction::Help) => {
            print!("{}", help_text());
            ExitCode::SUCCESS
        }
        Ok(TrayAction::Version) => {
            println!("{}", version_text());
            ExitCode::SUCCESS
        }
        Ok(TrayAction::Run(cfg)) => run(cfg),
        Err(msg) => {
            eprintln!("[hpw-tray] error: {msg}\n{}", help_text());
            ExitCode::from(2)
        }
    }
}

fn run(cfg: TrayConfig) -> ExitCode {
    let _ = set_below_normal_priority();
    let _ = install_signal_handlers();
    let _ = trim_working_set();

    let res = match cfg.mode.clone() {
        TrayMode::Toggle => run_toggle(&cfg),
        TrayMode::OpenUi { deep_link } => run_open_ui(&cfg, deep_link.as_deref()),
        TrayMode::NetHeal => run_net_heal(&cfg),
        TrayMode::Status => run_status(&cfg),
        TrayMode::Daemon => run_daemon(cfg),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("[hpw-tray] {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_toggle(cfg: &TrayConfig) -> Result<(), String> {
    let outcome = toggle_connection(cfg)?;
    let state = if outcome.connected { "connected" } else { "disconnected" };
    println!("[hpw-tray] {state}: {}", outcome.message);
    Ok(())
}

fn run_open_ui(cfg: &TrayConfig, deep_link: Option<&str>) -> Result<(), String> {
    let pid = launch_ui_for_config(cfg, deep_link)?;
    println!("[hpw-tray] launched UI pid={pid}");
    Ok(())
}

fn run_net_heal(cfg: &TrayConfig) -> Result<(), String> {
    let resp = send_ipc_command(cfg, &IpcCommand::NetHeal { dry_run: cfg.dry_run })?;
    let msg = format_response_message(&resp)?;
    println!("[hpw-tray] net-heal: {msg}");
    Ok(())
}

fn run_status(cfg: &TrayConfig) -> Result<(), String> {
    let resp = send_ipc_command(cfg, &IpcCommand::Status)?;
    println!("{}", format_status_summary(&resp));
    Ok(())
}

fn run_daemon(cfg: TrayConfig) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_tray::run_windows_tray(cfg)
    }
    #[cfg(target_os = "linux")]
    {
        run_linux_headless_tray(cfg)
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        let _ = cfg;
        let _ = trim_working_set();
        Err("persistent tray daemon requires Windows or Linux".to_string())
    }
}

#[cfg(target_os = "linux")]
fn run_linux_headless_tray(cfg: TrayConfig) -> Result<(), String> {
    use std::io::{self, Write};
    use std::time::Duration;
    use new_hpw::os::linux::disable_core_dumps;
    use new_hpw::os::net::resilience::signals::is_shutdown_signaled;

    let _ = disable_core_dumps();
    println!(
        "[hpw-tray] headless tray launcher active (session={}, dry_run={}); use --toggle/--open-ui/--net-heal/--status",
        cfg.session_id, cfg.dry_run
    );
    let _ = io::stdout().flush();
    let _ = trim_working_set();

    while !is_shutdown_signaled() {
        std::thread::sleep(Duration::from_millis(500));
    }
    Ok(())
}
