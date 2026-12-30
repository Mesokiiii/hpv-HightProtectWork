//! Linux shell environment & GNOME `gsettings` system proxy planner and RAII guard.

use std::fmt::Write as _;

use super::proxy_exec::{apply_with_rollback, gset, restore_all, run_argv, snapshot_gsettings};
use crate::os::net::{OsNetError, OsNetResult};

/// Validated Linux proxy configuration for shell exports and GNOME desktop integration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinuxProxyPlan {
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub socks_proxy: Option<String>,
    pub no_proxy: String,
}

impl LinuxProxyPlan {
    /// Validates all proxy endpoints and `no_proxy` against CRLF, NUL, and shell metacharacters.
    pub fn validate(&self) -> OsNetResult<()> {
        for opt in [&self.http_proxy, &self.https_proxy, &self.socks_proxy] {
            if let Some(ref p) = opt { let _ = parse_proxy_host_port(p)?; }
        }
        if self.no_proxy.bytes().any(|b| b <= 0x20 || b >= 0x7F || is_shell_meta(b) || b == b'@') {
            return Err(OsNetError::InvalidInput("no_proxy contains forbidden control/space/@/shell byte"));
        }
        Ok(())
    }

    /// Renders POSIX shell `export` lines (suitable for `/etc/profile.d`) after validation.
    pub fn render_env_exports(&self) -> String {
        if self.validate().is_err() { return String::new(); }
        let mut out = String::with_capacity(256);
        for (lo, hi, val) in [
            ("http_proxy", "HTTP_PROXY", self.http_proxy.as_deref()),
            ("https_proxy", "HTTPS_PROXY", self.https_proxy.as_deref()),
            ("all_proxy", "ALL_PROXY", self.socks_proxy.as_deref()),
        ] {
            if let Some(v) = val { let _ = write!(out, "export {lo}='{v}'\nexport {hi}='{v}'\n"); }
        }
        if !self.no_proxy.is_empty() {
            let _ = write!(out, "export no_proxy='{}'\nexport NO_PROXY='{}'\n", self.no_proxy, self.no_proxy);
        }
        out
    }

    /// Builds argv-only `gsettings` commands (zero shell) to configure GNOME desktop proxy.
    pub fn gsettings_commands(&self) -> Vec<Vec<String>> {
        if self.validate().is_err() { return Vec::new(); }
        if self.http_proxy.is_none() && self.https_proxy.is_none() && self.socks_proxy.is_none() {
            return vec![gsettings_reset_command()];
        }
        let mut cmds = vec![gset("org.gnome.system.proxy", "mode", "manual")];
        for (schema, opt) in [
            ("org.gnome.system.proxy.http", &self.http_proxy),
            ("org.gnome.system.proxy.https", &self.https_proxy),
            ("org.gnome.system.proxy.socks", &self.socks_proxy),
        ] {
            if let Some((h, p)) = opt.as_deref().and_then(|r| parse_proxy_host_port(r).ok()) {
                cmds.extend([gset(schema, "host", h), gset(schema, "port", &p.to_string())]);
            }
        }
        let items: Vec<String> = self.no_proxy.split(',').map(str::trim)
            .filter(|s| !s.is_empty()).map(|s| format!("'{s}'")).collect();
        if !items.is_empty() {
            cmds.push(gset("org.gnome.system.proxy", "ignore-hosts", &format!("[{}]", items.join(", "))));
        }
        cmds
    }
}

/// Returns the argv-only `gsettings` command that disables GNOME desktop manual proxy mode.
pub fn gsettings_reset_command() -> Vec<String> { gset("org.gnome.system.proxy", "mode", "none") }

/// RAII guard for applying and restoring Linux desktop proxy configuration.
#[derive(Debug)]
pub struct LinuxProxyGuard {
    active: bool,
    dry_run: bool,
    applied_commands: Vec<Vec<String>>,
    original_commands: Vec<Vec<String>>,
    env_exports: String,
}

impl LinuxProxyGuard {
    /// Snapshots existing `gsettings` keys, applies commands with rollback on failure, and caches env exports.
    pub fn activate(plan: &LinuxProxyPlan, dry_run: bool) -> OsNetResult<Self> {
        plan.validate()?;
        let (cmds, env_exports) = (plan.gsettings_commands(), plan.render_env_exports());
        let original_commands = if !dry_run {
            let saved = snapshot_gsettings(&cmds)?;
            apply_with_rollback(&cmds, &saved)?;
            saved
        } else {
            Vec::new()
        };
        Ok(Self { active: true, dry_run, applied_commands: cmds, original_commands, env_exports })
    }

    pub fn is_active(&self) -> bool { self.active }
    pub fn is_dry_run(&self) -> bool { self.dry_run }
    pub fn applied_commands(&self) -> &[Vec<String>] { &self.applied_commands }
    pub fn env_exports(&self) -> &str { &self.env_exports }

    /// Restores the snapshotted GNOME `gsettings` values (or resets mode to `none` if none saved).
    pub fn restore(&mut self) -> OsNetResult<()> {
        if self.active && !self.dry_run {
            if self.original_commands.is_empty() {
                run_argv(&gsettings_reset_command())?;
            } else {
                restore_all(&self.original_commands)?;
            }
        }
        self.active = false;
        Ok(())
    }
}

impl Drop for LinuxProxyGuard {
    fn drop(&mut self) { let _ = self.restore(); }
}

#[inline]
fn is_shell_meta(b: u8) -> bool {
    matches!(b, b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'&' | b'<' | b'>' | b'\\' | b'(' | b')' | b'{' | b'}')
}

fn parse_proxy_host_port(raw: &str) -> OsNetResult<(&str, u16)> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b >= 0x7F || is_shell_meta(b) || b == b'@') {
        return Err(OsNetError::InvalidInput("proxy URL is empty or contains forbidden bytes"));
    }
    let rest = ["http://", "https://", "socks5h://", "socks5://", "socks://"]
        .iter().find_map(|p| raw.strip_prefix(p)).unwrap_or(raw).trim_end_matches('/');
    let (host, port_s) = if let Some(v6) = rest.strip_prefix('[') {
        let (h, p) = v6.split_once("]:").ok_or(OsNetError::InvalidInput("malformed IPv6 proxy host:port"))?;
        if h.contains('[') || h.contains(']') { return Err(OsNetError::InvalidInput("malformed IPv6 brackets")); }
        (h, p)
    } else {
        let (h, p) = rest.rsplit_once(':').ok_or(OsNetError::InvalidInput("proxy endpoint requires ':port'"))?;
        if h.contains(':') || h.contains('[') || h.contains(']') {
            return Err(OsNetError::InvalidInput("unbracketed IPv6 or unbalanced brackets in proxy host"));
        }
        (h, p)
    };
    let port: u16 = port_s.parse().map_err(|_| OsNetError::InvalidInput("invalid proxy port"))?;
    if host.is_empty() || port == 0 { return Err(OsNetError::InvalidInput("proxy host/port invalid")); }
    Ok((host, port))
}
