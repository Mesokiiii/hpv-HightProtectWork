//! Hardened `systemd` service unit renderers for headless `hpwd` and PQ VPN server (`--serve`).

use std::fmt::Write as _;

use crate::os::net::{OsNetError, OsNetResult};

/// Parameters for generating hardened `systemd` unit files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdUnitConfig {
    pub exec_path: String,
    pub data_dir: String,
    pub session_id: String,
    pub user: Option<String>,
    pub listen_addr: Option<String>,
    pub psk_env_file: Option<String>,
}

impl SystemdUnitConfig {
    /// Validates every field against newline, NUL, quote, and whitespace injection.
    pub fn validate_common(&self) -> OsNetResult<()> {
        validate_abs_path(&self.exec_path, "exec_path must be an absolute safe path")?;
        if !self.data_dir.is_empty() { validate_safe_token(&self.data_dir, "data_dir invalid")?; }
        if !self.session_id.is_empty() { validate_safe_token(&self.session_id, "session_id invalid")?; }
        if let Some(ref u) = self.user {
            if u.is_empty() || u.starts_with('-') || !u.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
                return Err(OsNetError::InvalidInput("user must be a valid Linux username"));
            }
        }
        if let Some(ref a) = self.listen_addr {
            if a.is_empty() || !a.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'[' | b']' | b'-' | b'_')) {
                return Err(OsNetError::InvalidInput("listen_addr contains invalid characters"));
            }
        }
        if let Some(ref f) = self.psk_env_file {
            validate_abs_path(f, "psk_env_file must be an absolute safe path")?;
        }
        Ok(())
    }
}

/// Renders a hardened `systemd` unit file for the headless `hpwd` daemon (`Type=notify`).
pub fn render_hpwd_unit(cfg: &SystemdUnitConfig) -> OsNetResult<String> {
    cfg.validate_common()?;
    if cfg.data_dir.is_empty() || cfg.session_id.is_empty() {
        return Err(OsNetError::InvalidInput("hpwd unit requires non-empty data_dir and session_id"));
    }
    let mut u = String::with_capacity(768);
    let _ = write!(
        u,
        "[Unit]\n\
         Description=new_hpw Post-Quantum VPN Daemon (hpwd)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=notify\n\
         ExecStart={} --data-dir {} --session-id {}\n",
        cfg.exec_path, cfg.data_dir, cfg.session_id
    );
    if let Some(ref user) = cfg.user { let _ = writeln!(u, "User={user}"); }
    if let Some(ref env_file) = cfg.psk_env_file { let _ = writeln!(u, "EnvironmentFile={env_file}"); }
    let _ = write!(
        u,
        "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n\
         AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=strict\n\
         ReadWritePaths={}\n\
         ProtectHome=yes\n\
         PrivateTmp=yes\n\
         MemoryDenyWriteExecute=yes\n\
         RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX\n\
         RestrictNamespaces=yes\n\
         LockPersonality=yes\n\
         WatchdogSec=30s\n\
         Restart=on-failure\n\
         RestartSec=3s\n\
         MemoryMax=128M\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        cfg.data_dir
    );
    Ok(u)
}

/// Renders a hardened VPS `systemd` unit file for `new_hpw --serve` (minimal privilege).
pub fn render_pq_server_unit(cfg: &SystemdUnitConfig) -> OsNetResult<String> {
    cfg.validate_common()?;
    let listen = cfg.listen_addr.as_deref().unwrap_or("0.0.0.0:443");
    let mut u = String::with_capacity(640);
    let _ = write!(
        u,
        "[Unit]\n\
         Description=new_hpw Post-Quantum VPN Server\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={} --serve {listen}\n",
        cfg.exec_path
    );
    match cfg.user.as_deref() {
        Some(user) => { let _ = writeln!(u, "User={user}"); }
        None => u.push_str("DynamicUser=yes\n"),
    }
    if let Some(ref env_file) = cfg.psk_env_file { let _ = writeln!(u, "EnvironmentFile={env_file}"); }
    u.push_str(
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n\
         AmbientCapabilities=CAP_NET_BIND_SERVICE\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         PrivateTmp=yes\n\
         MemoryDenyWriteExecute=yes\n\
         RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n\
         RestrictNamespaces=yes\n\
         LockPersonality=yes\n\
         Restart=on-failure\n\
         RestartSec=3s\n\
         MemoryMax=256M\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
    );
    Ok(u)
}

fn validate_abs_path(p: &str, msg: &'static str) -> OsNetResult<()> {
    if !p.starts_with('/') { return Err(OsNetError::InvalidInput(msg)); }
    validate_safe_token(p, msg)
}

fn validate_safe_token(s: &str, msg: &'static str) -> OsNetResult<()> {
    if s.is_empty() || s.starts_with('-') || s.bytes().any(|b| b <= 0x20 || b >= 0x7F || matches!(b, b'"' | b'\'' | b'%' | b'\\')) {
        return Err(OsNetError::InvalidInput(msg));
    }
    Ok(())
}
