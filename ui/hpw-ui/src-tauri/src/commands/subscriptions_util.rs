//! Subscription local helpers: URL/HWID validation, opt-in HWID derivation, and WAL overlay.

use core::fmt::Write as _;
use std::collections::HashMap;
use std::path::Path;

use new_hpw::app::daemon::controller::DaemonController;
use new_hpw::crypto::hash::blake3::blake3_hash;
use new_hpw::protocol::sub::{parse_http_url, unwrap_subscription_input_url, DEFAULT_SUB_UA};
use new_hpw::protocol::SubscriptionRequestOptions;
use new_hpw::storage::ProfileStore;

use crate::commands::dto::{ActionResultDto, SubscriptionDto};

pub(super) const MAX_SUB_URL_BYTES: usize = 8192;
pub(super) const MAX_HWID_BYTES: usize = 256;
pub(super) const MAX_TAG_BYTES: usize = 512;

pub(super) fn import_local(
    data_dir: &Path,
    url: &str,
    hwid: Option<String>,
) -> Result<ActionResultDto, String> {
    let mut ctrl = DaemonController::open(data_dir, true)?;
    let v2 = ctrl.profiles().settings_v2_or_default();
    let ua = if v2.v2_persisted && !v2.custom_sub_ua.trim().is_empty() { v2.custom_sub_ua }
        else { ctrl.profiles().settings().custom_sub_ua.clone() };
    let user_agent = if ua.trim().is_empty() { DEFAULT_SUB_UA.to_owned() } else { ua };
    let opts = SubscriptionRequestOptions { user_agent, hwid, ..SubscriptionRequestOptions::default() };
    let (_, message) = ctrl.import_subscription_with_options(url, &opts)?;
    Ok(ActionResultDto { ok: true, message })
}

pub(super) fn compute_opt_in_hwid(data_dir: &Path, tag: &str) -> String {
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".into());
    let digest = blake3_hash(format!("{host}|{}|{tag}", data_dir.display()).as_bytes());
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

pub(super) fn overlay_local_partner_fields(data_dir: &Path, list: &mut [SubscriptionDto]) {
    let by_tag: HashMap<_, _> = read_local_subscriptions(data_dir)
        .into_iter()
        .map(|s| (s.tag.clone(), s))
        .collect();
    for dto in list.iter_mut() {
        if let Some(src) = by_tag.get(&dto.tag) {
            dto.policy_flags |= src.policy_flags;
            (dto.hwid_active, dto.hwid_limit, dto.hwid_reset_url, dto.mirrors_count, dto.is_crypt_verified) =
                (src.hwid_active, src.hwid_limit, src.hwid_reset_url.clone(), src.mirrors_count, src.is_crypt_verified);
        }
    }
}

pub(super) fn read_local_subscriptions(data_dir: &Path) -> Vec<SubscriptionDto> {
    let Ok(store) = ProfileStore::open(data_dir.join("profiles.wal")) else { return Vec::new(); };
    let mut out: Vec<_> = store.list_subscriptions().into_iter().map(SubscriptionDto::from_entry).collect();
    out.sort_by(|a, b| a.tag.cmp(&b.tag));
    out
}

pub(super) fn validate_clean<'a>(raw: &'a str, max: usize, label: &str) -> Result<&'a str, String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > max || t.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!("Некорректный {label}"));
    }
    Ok(t)
}

pub(super) fn validate_subscription_url(raw: &str) -> Result<String, String> {
    let unwrapped = unwrap_subscription_input_url(validate_clean(raw, MAX_SUB_URL_BYTES, "URL подписки")?);
    validate_clean(&unwrapped, MAX_SUB_URL_BYTES, "URL подписки")?;
    parse_http_url(&unwrapped).map_err(|e| format!("Некорректный URL подписки: {e}"))?;
    Ok(unwrapped)
}

pub(super) fn validate_opt_hwid(hwid: Option<String>) -> Result<Option<String>, String> {
    match hwid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => Ok(Some(validate_clean(raw, MAX_HWID_BYTES, "HWID")?.to_owned())),
    }
}
