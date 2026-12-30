//! Redacted subscription metadata DTO and JSON codec for IPC v2.
//!
//! Security invariant: raw subscription secret `url` (which often embeds
//! bearer tokens or account UUIDs) is intentionally excluded so credentials
//! never leak over IPC to the WebView or tray UI.

use crate::ipc::wire::json_mini::JsonVal;
use crate::ipc::IpcError;

use super::response::{obj_resp, opt_to_json, req_u64, u64_to_i64, IpcResponse};
use super::schema_validate::has_unsafe_ctrl;

/// Redacted subscription metadata safe for IPC/UI display (raw secret `url` excluded).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RedactedSubscription {
    pub tag: String,
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
    pub profile_title: Option<String>,
    pub update_interval_hours: Option<u32>,
    pub support_url: Option<String>,
    pub web_page_url: Option<String>,
    pub announce: Option<String>,
    pub announce_url: Option<String>,
    pub theme_url: Option<String>,
    pub routing_url: Option<String>,
    pub profile_icon_url: Option<String>,
    pub renew_url: Option<String>,
    pub fallback_url: Option<String>,
    pub provider_id: Option<String>,
    pub hwid_required: bool,
    pub hide_settings: bool,
    pub update_always: bool,
}

impl RedactedSubscription {
    /// Serializes this redacted subscription into a compact [`JsonVal::Object`].
    pub fn to_json_val(&self) -> JsonVal {
        let interval = self
            .update_interval_hours
            .map_or(JsonVal::Null, |h| JsonVal::Int(i64::from(h)));
        JsonVal::Object(vec![
            ("tag".into(), JsonVal::Str(self.tag.clone())),
            ("upload".into(), JsonVal::Int(u64_to_i64(self.upload))),
            ("download".into(), JsonVal::Int(u64_to_i64(self.download))),
            ("total".into(), JsonVal::Int(u64_to_i64(self.total))),
            ("expire".into(), JsonVal::Int(u64_to_i64(self.expire))),
            ("profile_title".into(), opt_to_json(&self.profile_title)),
            ("update_interval_hours".into(), interval),
            ("support_url".into(), opt_to_json(&self.support_url)),
            ("web_page_url".into(), opt_to_json(&self.web_page_url)),
            ("announce".into(), opt_to_json(&self.announce)),
            ("announce_url".into(), opt_to_json(&self.announce_url)),
            ("theme_url".into(), opt_to_json(&self.theme_url)),
            ("routing_url".into(), opt_to_json(&self.routing_url)),
            ("profile_icon_url".into(), opt_to_json(&self.profile_icon_url)),
            ("renew_url".into(), opt_to_json(&self.renew_url)),
            ("fallback_url".into(), opt_to_json(&self.fallback_url)),
            ("provider_id".into(), opt_to_json(&self.provider_id)),
            ("hwid_required".into(), JsonVal::Bool(self.hwid_required)),
            ("hide_settings".into(), JsonVal::Bool(self.hide_settings)),
            ("update_always".into(), JsonVal::Bool(self.update_always)),
        ])
    }

    /// Decodes a [`RedactedSubscription`] from a parsed [`JsonVal::Object`].
    pub fn from_json_val(val: &JsonVal) -> Result<Self, IpcError> {
        Ok(Self {
            tag: val.req_str("tag")?.to_owned(),
            upload: req_u64(val, "upload")?,
            download: req_u64(val, "download")?,
            total: req_u64(val, "total")?,
            expire: req_u64(val, "expire")?,
            profile_title: val.opt_str("profile_title")?,
            update_interval_hours: opt_u32(val, "update_interval_hours")?,
            support_url: opt_safe_url(val, "support_url", true)?,
            web_page_url: opt_safe_url(val, "web_page_url", false)?,
            announce: val.opt_str("announce")?,
            announce_url: opt_safe_url(val, "announce_url", false)?,
            theme_url: val.opt_str("theme_url")?,
            routing_url: val.opt_str("routing_url")?,
            profile_icon_url: opt_safe_url(val, "profile_icon_url", false)?,
            renew_url: opt_safe_url(val, "renew_url", false)?,
            fallback_url: val.opt_str("fallback_url")?,
            provider_id: val.opt_str("provider_id")?,
            hwid_required: opt_bool(val, "hwid_required")?,
            hide_settings: opt_bool(val, "hide_settings")?,
            update_always: opt_bool(val, "update_always")?,
        })
    }
}

/// Encodes `IpcResponse::Subscriptions` into its canonical wire [`JsonVal`].
pub(super) fn encode_subscriptions_resp(items: &[RedactedSubscription]) -> JsonVal {
    obj_resp(
        "subscriptions",
        vec![(
            "subscriptions".into(),
            JsonVal::Array(items.iter().map(RedactedSubscription::to_json_val).collect()),
        )],
    )
}

/// Decodes a `"subscriptions"` response object into [`IpcResponse::Subscriptions`].
pub(super) fn decode_subscriptions_resp(val: &JsonVal) -> Result<IpcResponse, IpcError> {
    let arr = val
        .get("subscriptions")
        .and_then(JsonVal::as_array)
        .ok_or_else(|| IpcError::InvalidSchema("missing array field 'subscriptions'".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(RedactedSubscription::from_json_val(item)?);
    }
    Ok(IpcResponse::Subscriptions(out))
}

fn opt_u32(val: &JsonVal, key: &str) -> Result<Option<u32>, IpcError> {
    match val.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Int(n)) => u32::try_from(*n)
            .map(Some)
            .map_err(|_| IpcError::InvalidSchema(format!("field '{key}' out of u32 range"))),
        Some(_) => Err(IpcError::InvalidSchema(format!("field '{key}' must be int or null"))),
    }
}

fn opt_bool(val: &JsonVal, key: &str) -> Result<bool, IpcError> {
    match val.get(key) {
        None | Some(JsonVal::Null) => Ok(false),
        Some(JsonVal::Bool(b)) => Ok(*b),
        Some(_) => Err(IpcError::InvalidSchema(format!("field '{key}' must be bool or null"))),
    }
}

fn opt_safe_url(val: &JsonVal, key: &str, allow_tg: bool) -> Result<Option<String>, IpcError> {
    let Some(u) = val.opt_str(key)? else { return Ok(None); };
    if has_unsafe_ctrl(&u) { return Err(IpcError::InvalidSchema(format!("field '{key}' contains control/bidi chars"))); }
    let lower = u.to_ascii_lowercase();
    let ok = (lower.starts_with("https://") && u.len() > 8) || (allow_tg && lower.starts_with("tg://") && u.len() > 5);
    if ok { Ok(Some(u)) } else { Err(IpcError::InvalidSchema(format!("field '{key}' scheme is not allowed"))) }
}
