//! Pure-Rust WinINet `ProxySnapshot` and `ProxyPlan` state/restore planner.
//!
//! Fully deterministic and unit-testable without mutating host registry or WinINet state.

use super::validate::validate_no_ctrl_or_nul;
pub use super::validate::validate_proxy_host_port;
use super::wininet_ffi::{PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY};
use crate::os::net::OsNetResult;

/// Default loopback, link-local, and full RFC1918 private LAN bypass list for local HTTP proxies.
pub const DEFAULT_BYPASS_LIST: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;169.254.*;[::1];<local>";

/// High-level summary of a captured WinINet proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyMode {
    Direct,
    HttpProxy { server: String, bypass: String },
    AutoConfig { pac_url: String },
}

/// Immutable snapshot of WinINet per-connection proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySnapshot {
    pub flags: u32,
    pub server: Option<String>,
    pub bypass: Option<String>,
    pub pac_url: Option<String>,
}

impl ProxySnapshot {
    /// Creates a direct-connection (no proxy) snapshot.
    pub fn direct() -> Self {
        Self { flags: PROXY_TYPE_DIRECT, server: None, bypass: None, pac_url: None }
    }

    /// Creates an HTTP proxy snapshot.
    pub fn http_proxy(server: impl Into<String>, bypass: impl Into<String>) -> Self {
        let bypass_s = bypass.into();
        Self {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
            server: Some(server.into()),
            bypass: if bypass_s.is_empty() { None } else { Some(bypass_s) },
            pac_url: None,
        }
    }

    /// Constructs a snapshot directly from raw WinINet option values.
    pub fn from_raw(flags: u32, server: Option<String>, bypass: Option<String>, pac_url: Option<String>) -> Self {
        Self { flags, server, bypass, pac_url }
    }

    /// Returns `true` when `PROXY_TYPE_PROXY` is enabled with a non-empty server string.
    #[inline]
    pub fn is_proxy_enabled(&self) -> bool {
        (self.flags & PROXY_TYPE_PROXY) != 0 && self.server.as_deref().is_some_and(|s| !s.is_empty())
    }

    /// Classifies this snapshot into a typed `ProxyMode`.
    pub fn mode(&self) -> ProxyMode {
        if self.is_proxy_enabled() {
            return ProxyMode::HttpProxy {
                server: self.server.clone().unwrap_or_default(),
                bypass: self.bypass.clone().unwrap_or_default(),
            };
        }
        if (self.flags & PROXY_TYPE_AUTO_PROXY_URL) != 0 {
            if let Some(url) = self.pac_url.as_ref().filter(|u| !u.is_empty()) {
                return ProxyMode::AutoConfig { pac_url: url.clone() };
            }
        }
        ProxyMode::Direct
    }
}

/// Validated WinINet option payload ready to be applied via `InternetSetOptionW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyPlan {
    pub flags: u32,
    pub server: Option<String>,
    pub bypass: Option<String>,
    pub pac_url: Option<String>,
}

impl ProxyPlan {
    /// Builds a validated WinINet plan enabling an explicit HTTP proxy and bypass list.
    pub fn for_http_proxy(host_port: &str, bypass: &str) -> OsNetResult<Self> {
        validate_proxy_host_port(host_port)?;
        validate_no_ctrl_or_nul(bypass, "proxy bypass list contains invalid control or NUL byte")?;
        let effective_bypass = if bypass.trim().is_empty() { DEFAULT_BYPASS_LIST } else { bypass.trim() };
        Ok(Self {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
            server: Some(host_port.trim().to_string()),
            bypass: Some(effective_bypass.to_string()),
            pac_url: None,
        })
    }

    /// Builds a WinINet plan forcing direct mode (`PROXY_TYPE_DIRECT`, clearing proxy fields).
    pub fn for_direct() -> Self {
        Self { flags: PROXY_TYPE_DIRECT, server: None, bypass: None, pac_url: None }
    }

    /// Computes the exact WinINet plan needed to restore a previously captured `ProxySnapshot`.
    pub fn for_restore(snapshot: &ProxySnapshot) -> Self {
        let flags = if snapshot.flags == 0 { PROXY_TYPE_DIRECT } else { snapshot.flags };
        Self {
            flags,
            server: snapshot.server.clone(),
            bypass: snapshot.bypass.clone(),
            pac_url: snapshot.pac_url.clone(),
        }
    }

    /// Converts this plan into the resulting `ProxySnapshot`.
    pub fn to_snapshot(&self) -> ProxySnapshot {
        ProxySnapshot::from_raw(self.flags, self.server.clone(), self.bypass.clone(), self.pac_url.clone())
    }
}
