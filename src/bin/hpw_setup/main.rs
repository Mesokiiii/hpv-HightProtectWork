//! Native single-file SFX installer & atomic updater stub (`hpw-setup-stub`).

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod sfx_zip;
mod win_install;

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Default)]
struct SetupArgs {
    verify_only: bool,
    verify_out: Option<PathBuf>,
    update_dir: Option<PathBuf>,
    silent: bool,
    relaunch: bool,
    no_launch: bool,
    wait_pid: Option<u32>,
}

fn main() -> ExitCode {
    let args = match parse_args(env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[hpw-setup] {e}");
            if !env::args().any(|a| a == "--silent" || a == "--verify-only") {
                win_install::show_error_dialog(&e);
            }
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[hpw-setup] error: {e}");
            if !args.silent && !args.verify_only {
                win_install::show_error_dialog(&e);
            }
            ExitCode::FAILURE
        }
    }
}

fn run(args: &SetupArgs) -> Result<(), String> {
    let exe_path = env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let exe_bytes = fs::read(&exe_path)
        .map_err(|e| format!("failed to read {}: {e}", exe_path.display()))?;
    let entries = sfx_zip::extract_sfx_entries(&exe_bytes)?;

    if args.verify_only {
        let msg = format!("SFX OK: {} files", entries.len());
        println!("{msg}");
        if let Some(out) = &args.verify_out {
            fs::write(out, format!("{msg}\n"))
                .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
        }
        return Ok(());
    }

    if let Some(pid) = args.wait_pid {
        win_install::wait_for_pid(pid);
    }
    let target_dir = args.update_dir.clone().unwrap_or_else(default_install_dir);
    win_install::stop_running_processes();
    win_install::extract_all_atomic(&target_dir, &entries)?;
    win_install::register_protocol_and_shortcuts(&target_dir, args.silent);

    if !args.no_launch && (!args.silent || args.relaunch) {
        win_install::relaunch_ui(&target_dir)?;
    }
    Ok(())
}

fn default_install_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let pf = env::var_os("ProgramFiles").unwrap_or_else(|| "C:\\Program Files".into());
        PathBuf::from(pf).join("HPW")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("./hpw_install")
    }
}

fn parse_args<I: Iterator<Item = String>>(mut it: I) -> Result<SetupArgs, String> {
    let mut args = SetupArgs::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--verify-only" => args.verify_only = true,
            "--verify-out" => args.verify_out = Some(PathBuf::from(it.next().ok_or("--verify-out requires a path")?)),
            "--update-dir" => args.update_dir = Some(PathBuf::from(it.next().ok_or("--update-dir requires a directory")?)),
            "--silent" => args.silent = true,
            "--relaunch" => args.relaunch = true,
            "--no-launch" => args.no_launch = true,
            "--wait-pid" => {
                let v = it.next().ok_or("--wait-pid requires a PID")?;
                args.wait_pid = Some(v.parse::<u32>().map_err(|_| format!("invalid --wait-pid: {v}"))?);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(args)
}
