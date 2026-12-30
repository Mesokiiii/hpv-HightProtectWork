//! Core owned proxy profile model (`ServerProfile`) plus `ProxyKind` and `parse_host_port`.

use crate::lowlevel::Zeroize;
pub use crate::protocol::uri::kind::ProxyKind;
pub use crate::protocol::uri::split::{parse_host_port, parse_host_port_opt_default};
use crate::protocol::uri::util::{ascii_eq_ignore_case, fnv1a_hex_id, zeroize_string};

/// Compact owned server profile produced by URI and subscription parsers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub uuid_or_user: String,
    pub secret: String,
    pub sni: String,
    pub pbk: String,
    pub sid: String,
    pub fp: String,
    pub network: String,
    pub security: String,
    pub path: String,
    pub alpn: String,
    pub extra_params: Vec<(String, String)>,
}

impl ServerProfile {
    /// Initializes a profile with defaults and fallback `name` set to `host:port`.
    pub fn new(kind: ProxyKind, host: String, port: u16) -> Self {
        let name = format!("{host}:{port}");
        Self {
            id: String::new(),
            name,
            kind,
            host,
            port,
            uuid_or_user: String::new(),
            secret: String::new(),
            sni: String::new(),
            pbk: String::new(),
            sid: String::new(),
            fp: String::new(),
            network: String::new(),
            security: String::new(),
            path: String::new(),
            alpn: String::new(),
            extra_params: Vec::new(),
        }
    }

    /// Looks up the first matching extra parameter (case-insensitive ASCII key).
    pub fn get_extra(&self, key: &str) -> Option<&str> {
        self.extra_params
            .iter()
            .find(|(k, _)| ascii_eq_ignore_case(k, key))
            .map(|(_, v)| v.as_str())
    }

    /// Appends an extra parameter if its value is non-empty.
    pub fn push_extra(&mut self, key: impl Into<String>, val: impl Into<String>) {
        let v = val.into();
        if !v.is_empty() {
            self.extra_params.push((key.into(), v));
        }
    }

    /// Computes a deterministic 64-bit FNV-1a hex `id` over endpoint identity and label.
    pub fn finalize_id(&mut self) {
        let port_be = self.port.to_be_bytes();
        let extra_host = self.get_extra("host").unwrap_or("");
        let extra_mode = self.get_extra("mode").unwrap_or("");
        self.id = fnv1a_hex_id(&[
            self.kind.as_str().as_bytes(),
            self.host.as_bytes(),
            &port_be,
            self.uuid_or_user.as_bytes(),
            self.security.as_bytes(),
            self.sni.as_bytes(),
            self.pbk.as_bytes(),
            self.sid.as_bytes(),
            self.network.as_bytes(),
            self.path.as_bytes(),
            extra_host.as_bytes(),
            extra_mode.as_bytes(),
            self.name.as_bytes(),
        ]);
    }

    /// Securely wipes credential and endpoint metadata fields in memory via volatile writes + fence.
    pub fn zeroize_secrets(&mut self) {
        zeroize_string(&mut self.id);
        zeroize_string(&mut self.name);
        zeroize_string(&mut self.host);
        zeroize_string(&mut self.uuid_or_user);
        zeroize_string(&mut self.secret);
        zeroize_string(&mut self.sni);
        zeroize_string(&mut self.pbk);
        zeroize_string(&mut self.sid);
        zeroize_string(&mut self.fp);
        zeroize_string(&mut self.path);
        zeroize_string(&mut self.alpn);
        for (k, v) in &mut self.extra_params {
            zeroize_string(k);
            zeroize_string(v);
        }
    }
}

impl Zeroize for ServerProfile {
    #[inline]
    fn zeroize(&mut self) {
        self.zeroize_secrets();
    }
}
