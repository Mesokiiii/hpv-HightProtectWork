//! Argv-only `gsettings` execution, snapshotting, rollback, and restore helpers.

use crate::os::net::{OsNetError, OsNetResult};

pub(super) fn gset(schema: &str, key: &str, val: &str) -> Vec<String> {
    vec!["gsettings".into(), "set".into(), schema.into(), key.into(), val.into()]
}

pub(super) fn gget(schema: &str, key: &str) -> Vec<String> {
    vec!["gsettings".into(), "get".into(), schema.into(), key.into()]
}

/// Captures existing `gsettings` values for every `set` command in `cmds` (in reverse restore order).
pub(super) fn snapshot_gsettings(cmds: &[Vec<String>]) -> OsNetResult<Vec<Vec<String>>> {
    let mut restore_cmds = Vec::with_capacity(cmds.len());
    for cmd in cmds {
        if cmd.len() >= 4 && cmd[0] == "gsettings" && cmd[1] == "set" {
            let old = run_argv_capture(&gget(&cmd[2], &cmd[3]))?;
            restore_cmds.push(gset(&cmd[2], &cmd[3], old.trim()));
        }
    }
    restore_cmds.reverse();
    Ok(restore_cmds)
}

/// Applies `cmds` sequentially, rolling back previously applied entries on partial failure.
pub(super) fn apply_with_rollback(cmds: &[Vec<String>], saved: &[Vec<String>]) -> OsNetResult<()> {
    let total = cmds.len();
    for (idx, cmd) in cmds.iter().enumerate() {
        if let Err(err) = run_argv(cmd) {
            // `saved` is stored in reverse order; restore indices `0..idx` (from `idx - 1` down to `0`).
            let skip = total.saturating_sub(idx);
            for prev in saved.iter().skip(skip) {
                let _ = run_argv(prev);
            }
            return Err(err);
        }
    }
    Ok(())
}

/// Restores all saved `gsettings` commands, returning the first error after attempting all.
pub(super) fn restore_all(saved: &[Vec<String>]) -> OsNetResult<()> {
    let mut first_err = None;
    for cmd in saved {
        if let Err(e) = run_argv(cmd) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn run_argv(argv: &[String]) -> OsNetResult<()> {
    let _ = run_argv_capture(argv)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_argv_capture(argv: &[String]) -> OsNetResult<String> {
    use std::process::{Command, Stdio};
    let (prog, args) = argv.split_first().ok_or(OsNetError::InvalidInput("empty argv"))?;
    let out = Command::new(prog).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .output().map_err(|e| OsNetError::io("gsettings spawn", e))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(OsNetError::io("gsettings", if msg.is_empty() { out.status.to_string() } else { msg }));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn run_argv(_argv: &[String]) -> OsNetResult<()> { Err(OsNetError::UnsupportedPlatform) }

#[cfg(not(target_os = "linux"))]
fn run_argv_capture(_argv: &[String]) -> OsNetResult<String> { Err(OsNetError::UnsupportedPlatform) }
