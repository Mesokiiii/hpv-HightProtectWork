//! Strictly typed IPC command schema and compact JSON encoding/decoding.

use crate::ipc::wire::json_mini::{parse_json, to_json_string, JsonVal};
use crate::ipc::IpcError;

pub use super::response::{IpcResponse, RedactedProfile, RedactedSubscription, StatsSnapshot};
use super::schema_ext::{v2_cmd_from_json, v2_cmd_to_json};

/// Maximum length for string fields such as profile IDs or proxy host:port.
const MAX_FIELD_LEN: usize = 256;

/// Strictly typed control-plane IPC commands accepted by the `new_hpw` daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcCommand {
    Ping,
    Status,
    Connect { profile_id: String, tun_mode: bool },
    Disconnect,
    SetKillSwitch { enabled: bool },
    SetSystemProxy { host_port: Option<String> },
    GetStats,
    ReloadRoutes,
    Shutdown,
    ListProfiles,
    ImportUri { uri: String },
    DeleteProfile { profile_id: String },
    NetHeal { dry_run: bool },
    ListThemes,
    SetActiveTheme { theme_id: String },
    UpdateStatus,
    ListSubscriptions,
    ImportSub { url: String, hwid: Option<String> },
}

impl IpcCommand {
    /// Converts this command into its canonical [`JsonVal`] representation.
    pub fn to_json_val(&self) -> JsonVal {
        match self {
            Self::Ping => obj_cmd("ping", Vec::new()),
            Self::Status => obj_cmd("status", Vec::new()),
            Self::Connect { profile_id, tun_mode } => obj_cmd(
                "connect",
                vec![
                    ("profile_id".into(), JsonVal::Str(profile_id.clone())),
                    ("tun_mode".into(), JsonVal::Bool(*tun_mode)),
                ],
            ),
            Self::Disconnect => obj_cmd("disconnect", Vec::new()),
            Self::SetKillSwitch { enabled } => {
                obj_cmd("set_kill_switch", vec![("enabled".into(), JsonVal::Bool(*enabled))])
            }
            Self::SetSystemProxy { host_port } => {
                let hp = host_port.as_ref().map_or(JsonVal::Null, |s| JsonVal::Str(s.clone()));
                obj_cmd("set_system_proxy", vec![("host_port".into(), hp)])
            }
            Self::GetStats => obj_cmd("get_stats", Vec::new()),
            Self::ReloadRoutes => obj_cmd("reload_routes", Vec::new()),
            Self::Shutdown => obj_cmd("shutdown", Vec::new()),
            other => v2_cmd_to_json(other),
        }
    }

    /// Decodes an [`IpcCommand`] from a parsed [`JsonVal`].
    pub fn from_json_val(val: &JsonVal) -> Result<Self, IpcError> {
        let cmd = val.req_str("cmd")?;
        match cmd {
            "ping" => Ok(Self::Ping),
            "status" => Ok(Self::Status),
            "connect" => Ok(Self::Connect {
                profile_id: validate_field("profile_id", val.req_str("profile_id")?)?,
                tun_mode: val.req_bool("tun_mode")?,
            }),
            "disconnect" => Ok(Self::Disconnect),
            "set_kill_switch" => Ok(Self::SetKillSwitch { enabled: val.req_bool("enabled")? }),
            "set_system_proxy" => {
                let host_port = match val.opt_str("host_port")? {
                    Some(s) => Some(validate_field("host_port", &s)?),
                    None => None,
                };
                Ok(Self::SetSystemProxy { host_port })
            }
            "get_stats" => Ok(Self::GetStats),
            "reload_routes" => Ok(Self::ReloadRoutes),
            "shutdown" => Ok(Self::Shutdown),
            other => v2_cmd_from_json(other, val),
        }
    }

    /// Serializes this command into compact UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Vec<u8> {
        to_json_string(&self.to_json_val()).into_bytes()
    }

    /// Parses UTF-8 JSON bytes into a validated [`IpcCommand`].
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, IpcError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| IpcError::JsonSyntax("invalid utf-8 in command".into()))?;
        let val = parse_json(text)?;
        Self::from_json_val(&val)
    }
}

pub(super) fn obj_cmd(name: &str, mut fields: Vec<(String, JsonVal)>) -> JsonVal {
    let mut entries = Vec::with_capacity(fields.len() + 1);
    entries.push(("cmd".into(), JsonVal::Str(name.into())));
    entries.append(&mut fields);
    JsonVal::Object(entries)
}

pub(super) fn validate_field(name: &str, s: &str) -> Result<String, IpcError> {
    if s.is_empty() || s.len() > MAX_FIELD_LEN {
        return Err(IpcError::InvalidSchema(format!(
            "field '{name}' length must be 1..={MAX_FIELD_LEN}"
        )));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(IpcError::InvalidSchema(format!(
            "field '{name}' contains control characters"
        )));
    }
    Ok(s.to_owned())
}
