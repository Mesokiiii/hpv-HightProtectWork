//! IPC v2 redacted response types (`RedactedProfile`) and JSON codecs.
//!
//! Strictly strips all raw secrets (UUIDs, passwords, private keys, Reality pbk/sid)
//! from control-plane responses before serialization over Named Pipe / Unix sockets.

use crate::ipc::wire::json_mini::JsonVal;
use crate::ipc::IpcError;

use super::response::{obj_resp, opt_to_json, IpcResponse};
use super::response_sub::{decode_subscriptions_resp, encode_subscriptions_resp};

/// Redacted server profile metadata safe for IPC/UI display (zero raw credentials).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RedactedProfile {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub security: String,
    pub balancers_count: u16,
    pub balancer_types: String,
    pub outbounds_count: u16,
    pub sub_tag: String,
}

impl RedactedProfile {
    /// Serializes this redacted profile into a compact [`JsonVal::Object`].
    pub fn to_json_val(&self) -> JsonVal {
        JsonVal::Object(vec![
            ("id".into(), JsonVal::Str(self.id.clone())),
            ("name".into(), JsonVal::Str(self.name.clone())),
            ("kind".into(), JsonVal::Str(self.kind.clone())),
            ("host".into(), JsonVal::Str(self.host.clone())),
            ("port".into(), JsonVal::Int(i64::from(self.port))),
            ("security".into(), JsonVal::Str(self.security.clone())),
            ("balancers_count".into(), JsonVal::Int(i64::from(self.balancers_count))),
            ("balancer_types".into(), JsonVal::Str(self.balancer_types.clone())),
            ("outbounds_count".into(), JsonVal::Int(i64::from(self.outbounds_count))),
            ("sub_tag".into(), JsonVal::Str(self.sub_tag.clone())),
        ])
    }

    /// Decodes a [`RedactedProfile`] from a parsed [`JsonVal::Object`].
    ///
    /// Gracefully defaults `balancers_count` (`0`), `balancer_types` (`""`),
    /// `outbounds_count` (`0`), and `sub_tag` (`""`) when absent in older JSON payloads.
    pub fn from_json_val(val: &JsonVal) -> Result<Self, IpcError> {
        let port = u16::try_from(val.req_i64("port")?)
            .map_err(|_| IpcError::InvalidSchema("field 'port' out of u16 range".into()))?;
        Ok(Self {
            id: val.req_str("id")?.to_owned(),
            name: val.req_str("name")?.to_owned(),
            kind: val.req_str("kind")?.to_owned(),
            host: val.req_str("host")?.to_owned(),
            port,
            security: val.req_str("security")?.to_owned(),
            balancers_count: opt_u16(val, "balancers_count")?,
            balancer_types: val.opt_str("balancer_types")?.unwrap_or_default(),
            outbounds_count: opt_u16(val, "outbounds_count")?,
            sub_tag: val.opt_str("sub_tag")?.unwrap_or_default(),
        })
    }
}

/// Encodes IPC v2 [`IpcResponse`] extension variants into canonical [`JsonVal`].
pub(super) fn v2_resp_to_json(resp: &IpcResponse) -> JsonVal {
    match resp {
        IpcResponse::Profiles(items) => obj_resp(
            "profiles",
            vec![(
                "profiles".into(),
                JsonVal::Array(items.iter().map(RedactedProfile::to_json_val).collect()),
            )],
        ),
        IpcResponse::Subscriptions(items) => encode_subscriptions_resp(items),
        IpcResponse::Themes { active, available } => obj_resp(
            "themes",
            vec![
                ("active".into(), JsonVal::Str(active.clone())),
                ("available".into(), JsonVal::Array(available.iter().cloned().map(JsonVal::Str).collect())),
            ],
        ),
        IpcResponse::UpdateInfo {
            current_version, available_version, pq_verified, stage, detail,
        } => obj_resp(
            "update_info",
            vec![
                ("current_version".into(), JsonVal::Str(current_version.clone())),
                ("available_version".into(), opt_to_json(available_version)),
                ("pq_verified".into(), JsonVal::Bool(*pq_verified)),
                ("stage".into(), JsonVal::Str(stage.clone())),
                ("detail".into(), JsonVal::Str(detail.clone())),
            ],
        ),
        _ => unreachable!("non-v2 response passed to v2_resp_to_json"),
    }
}

/// Decodes IPC v2 [`IpcResponse`] extension variants from a parsed [`JsonVal`].
pub(super) fn v2_resp_from_json(kind: &str, val: &JsonVal) -> Result<IpcResponse, IpcError> {
    match kind {
        "profiles" => {
            let arr = req_array(val, "profiles")?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(RedactedProfile::from_json_val(item)?);
            }
            Ok(IpcResponse::Profiles(out))
        }
        "subscriptions" => decode_subscriptions_resp(val),
        "themes" => {
            let active = val.req_str("active")?.to_owned();
            let arr = req_array(val, "available")?;
            let mut available = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    IpcError::InvalidSchema("field 'available' must contain strings".into())
                })?;
                available.push(s.to_owned());
            }
            Ok(IpcResponse::Themes { active, available })
        }
        "update_info" => Ok(IpcResponse::UpdateInfo {
            current_version: val.req_str("current_version")?.to_owned(),
            available_version: val.opt_str("available_version")?,
            pq_verified: val.req_bool("pq_verified")?,
            stage: val.req_str("stage")?.to_owned(),
            detail: val.req_str("detail")?.to_owned(),
        }),
        other => Err(IpcError::InvalidSchema(format!("unknown resp '{other}'"))),
    }
}

fn req_array<'a>(val: &'a JsonVal, key: &str) -> Result<&'a [JsonVal], IpcError> {
    val.get(key)
        .and_then(JsonVal::as_array)
        .ok_or_else(|| IpcError::InvalidSchema(format!("missing array field '{key}'")))
}

fn opt_u16(val: &JsonVal, key: &str) -> Result<u16, IpcError> {
    match val.get(key) {
        None | Some(JsonVal::Null) => Ok(0),
        Some(JsonVal::Int(n)) => u16::try_from(*n)
            .map_err(|_| IpcError::InvalidSchema(format!("field '{key}' out of u16 range"))),
        Some(_) => Err(IpcError::InvalidSchema(format!("field '{key}' must be int or null"))),
    }
}
