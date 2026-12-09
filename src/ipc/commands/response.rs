//! Strictly typed IPC response schema and compact JSON encoding/decoding.

use crate::ipc::wire::json_mini::{parse_json, to_json_string, JsonVal};
use crate::ipc::IpcError;

pub use super::response_ext::RedactedProfile;
use super::response_ext::{v2_resp_from_json, v2_resp_to_json};
pub use super::response_sub::RedactedSubscription;

/// Runtime traffic and session statistics snapshot returned by `GetStats`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatsSnapshot {
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub active_connections: u32,
    pub uptime_secs: u64,
}

/// Strictly typed response returned by an IPC [`super::dispatch::CommandHandler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcResponse {
    Pong,
    Ok { message: String },
    Status {
        connected: bool,
        active_profile: Option<String>,
        tun_mode: bool,
        kill_switch: bool,
        system_proxy: Option<String>,
    },
    Stats(StatsSnapshot),
    Error { code: i64, message: String },
    Profiles(Vec<RedactedProfile>),
    Subscriptions(Vec<RedactedSubscription>),
    Themes { active: String, available: Vec<String> },
    UpdateInfo {
        current_version: String,
        available_version: Option<String>,
        pq_verified: bool,
        stage: String,
        detail: String,
    },
}

impl IpcResponse {
    /// Converts this response into its canonical [`JsonVal`] representation.
    pub fn to_json_val(&self) -> JsonVal {
        match self {
            Self::Pong => obj_resp("pong", Vec::new()),
            Self::Ok { message } => {
                obj_resp("ok", vec![("message".into(), JsonVal::Str(message.clone()))])
            }
            Self::Status {
                connected, active_profile, tun_mode, kill_switch, system_proxy,
            } => obj_resp(
                "status",
                vec![
                    ("connected".into(), JsonVal::Bool(*connected)),
                    ("active_profile".into(), opt_to_json(active_profile)),
                    ("tun_mode".into(), JsonVal::Bool(*tun_mode)),
                    ("kill_switch".into(), JsonVal::Bool(*kill_switch)),
                    ("system_proxy".into(), opt_to_json(system_proxy)),
                ],
            ),
            Self::Stats(s) => obj_resp(
                "stats",
                vec![
                    ("bytes_tx".into(), JsonVal::Int(u64_to_i64(s.bytes_tx))),
                    ("bytes_rx".into(), JsonVal::Int(u64_to_i64(s.bytes_rx))),
                    ("active_connections".into(), JsonVal::Int(i64::from(s.active_connections))),
                    ("uptime_secs".into(), JsonVal::Int(u64_to_i64(s.uptime_secs))),
                ],
            ),
            Self::Error { code, message } => obj_resp(
                "error",
                vec![
                    ("code".into(), JsonVal::Int(*code)),
                    ("message".into(), JsonVal::Str(message.clone())),
                ],
            ),
            other => v2_resp_to_json(other),
        }
    }

    /// Decodes an [`IpcResponse`] from a parsed [`JsonVal`].
    pub fn from_json_val(val: &JsonVal) -> Result<Self, IpcError> {
        match val.req_str("resp")? {
            "pong" => Ok(Self::Pong),
            "ok" => Ok(Self::Ok { message: val.req_str("message")?.to_owned() }),
            "status" => Ok(Self::Status {
                connected: val.req_bool("connected")?,
                active_profile: val.opt_str("active_profile")?,
                tun_mode: val.req_bool("tun_mode")?,
                kill_switch: val.req_bool("kill_switch")?,
                system_proxy: val.opt_str("system_proxy")?,
            }),
            "stats" => Ok(Self::Stats(StatsSnapshot {
                bytes_tx: req_u64(val, "bytes_tx")?,
                bytes_rx: req_u64(val, "bytes_rx")?,
                active_connections: req_u32(val, "active_connections")?,
                uptime_secs: req_u64(val, "uptime_secs")?,
            })),
            "error" => Ok(Self::Error {
                code: val.req_i64("code")?,
                message: val.req_str("message")?.to_owned(),
            }),
            other => v2_resp_from_json(other, val),
        }
    }

    /// Serializes this response into compact UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Vec<u8> {
        to_json_string(&self.to_json_val()).into_bytes()
    }

    /// Parses UTF-8 JSON bytes into a validated [`IpcResponse`].
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, IpcError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| IpcError::JsonSyntax("invalid utf-8 in response".into()))?;
        Self::from_json_val(&parse_json(text)?)
    }
}

pub(super) fn obj_resp(kind: &str, mut fields: Vec<(String, JsonVal)>) -> JsonVal {
    let mut entries = Vec::with_capacity(fields.len() + 1);
    entries.push(("resp".into(), JsonVal::Str(kind.into())));
    entries.append(&mut fields);
    JsonVal::Object(entries)
}

pub(super) fn opt_to_json(val: &Option<String>) -> JsonVal {
    val.as_ref().map_or(JsonVal::Null, |s| JsonVal::Str(s.clone()))
}

#[inline]
pub(super) fn u64_to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

pub(super) fn req_u64(val: &JsonVal, key: &str) -> Result<u64, IpcError> {
    u64::try_from(val.req_i64(key)?)
        .map_err(|_| IpcError::InvalidSchema(format!("field '{key}' must be non-negative")))
}

fn req_u32(val: &JsonVal, key: &str) -> Result<u32, IpcError> {
    u32::try_from(val.req_i64(key)?)
        .map_err(|_| IpcError::InvalidSchema(format!("field '{key}' out of u32 range")))
}
