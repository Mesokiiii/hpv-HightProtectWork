//! Least-privilege LUA autostart via `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
//!
//! Strictly opt-in and never requires Administrator elevation.

use super::autostart_reg::{delete_value, query_value, write_value};
use crate::os::net::{validate_win32_str, OsNetError, OsNetResult};

/// Per-user Windows Run registry key (LUA least-privilege; never touches HKLM).
pub const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";

/// Validated registry entry plan for HKCU Run autostart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoStartPlan {
    pub value_name: String,
    pub command_line: String,
}

fn is_abs_win_path(p: &str) -> bool {
    let b = p.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/') {
        return true;
    }
    if let Some(rest) = p.strip_prefix(r"\\") {
        let mut parts = rest.split('\\').filter(|s| !s.is_empty());
        return parts.next().is_some() && parts.next().is_some();
    }
    false
}

fn push_quoted_win_arg(cmd: &mut String, s: &str) {
    cmd.push('"');
    cmd.push_str(s);
    // Double trailing backslashes immediately preceding the closing quote (CommandLineToArgvW).
    let trailing = s.bytes().rev().take_while(|&b| b == b'\\').count();
    for _ in 0..trailing {
        cmd.push('\\');
    }
    cmd.push('"');
}

impl AutoStartPlan {
    /// Builds a safely quoted HKCU Run command line, requiring absolute `exe_path` and rejecting injection.
    pub fn build(app_name: &str, exe_path: &str, args: &[&str]) -> OsNetResult<Self> {
        validate_win32_str(app_name, "autostart app name must be non-empty without NUL")?;
        validate_win32_str(exe_path, "executable path must be non-empty without NUL")?;
        if exe_path.bytes().any(|b| b == b'"' || b == b'\r' || b == b'\n') {
            return Err(OsNetError::InvalidInput("executable path contains forbidden quote or newline"));
        }
        if !is_abs_win_path(exe_path) {
            return Err(OsNetError::InvalidInput("autostart executable path must be absolute"));
        }
        let mut cmd = String::with_capacity(exe_path.len() + 16);
        push_quoted_win_arg(&mut cmd, exe_path);
        for &arg in args {
            validate_win32_str(arg, "autostart argument must be non-empty without NUL")?;
            if arg.bytes().any(|b| b == b'"' || b == b'\r' || b == b'\n') {
                return Err(OsNetError::InvalidInput("autostart argument contains forbidden quote or newline"));
            }
            cmd.push(' ');
            if arg.bytes().any(|b| b == b' ' || b == b'\t') {
                push_quoted_win_arg(&mut cmd, arg);
            } else {
                cmd.push_str(arg);
            }
        }
        Ok(Self { value_name: app_name.to_string(), command_line: cmd })
    }
}

/// Strictly opt-in HKCU Run autostart manager with dry-run simulation mode for tests.
pub struct AutoStart {
    app_name: String,
    dry_run: bool,
    simulated_value: Option<String>,
}

impl AutoStart {
    /// Creates a live HKCU Run autostart manager (least-privilege, no elevation needed).
    pub fn new(app_name: impl Into<String>) -> OsNetResult<Self> {
        let app_name = app_name.into();
        validate_win32_str(&app_name, "autostart app name must be non-empty without NUL")?;
        Ok(Self { app_name, dry_run: false, simulated_value: None })
    }

    /// Creates an in-memory dry-run autostart manager that never writes to the registry.
    pub fn new_dry_run(app_name: impl Into<String>) -> OsNetResult<Self> {
        let mut s = Self::new(app_name)?;
        s.dry_run = true;
        Ok(s)
    }

    /// Opts in to per-user logon autostart by writing a quoted `REG_SZ` under `HKCU\...\Run`.
    pub fn enable(&mut self, exe_path: &str, args: &[&str]) -> OsNetResult<AutoStartPlan> {
        let plan = AutoStartPlan::build(&self.app_name, exe_path, args)?;
        if self.dry_run {
            self.simulated_value = Some(plan.command_line.clone());
            return Ok(plan);
        }
        write_value(&plan.value_name, &plan.command_line)?;
        Ok(plan)
    }

    /// Removes the per-user autostart entry; returns `Ok(true)` if removed or `Ok(false)` if absent.
    pub fn disable(&mut self) -> OsNetResult<bool> {
        if self.dry_run {
            return Ok(self.simulated_value.take().is_some());
        }
        delete_value(&self.app_name)
    }

    /// Reads the current autostart command line if registered (read-only).
    pub fn query(&self) -> OsNetResult<Option<String>> {
        if self.dry_run {
            return Ok(self.simulated_value.clone());
        }
        query_value(&self.app_name)
    }

    #[inline]
    pub fn is_enabled(&self) -> OsNetResult<bool> {
        Ok(self.query()?.is_some())
    }

    #[inline]
    pub fn app_name(&self) -> &str {
        &self.app_name
    }
}
