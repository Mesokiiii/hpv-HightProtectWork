//! HTTPS and `newhpw://crypt1/` subscription import and WAL persistence.

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use super::sub_failover::{compute_stable_sub_id, fetch_with_failover};
use crate::app::daemon::controller::DaemonController;
use crate::app::ui::dashboard::format_bytes;
use crate::protocol::partner::{open_crypt1, Crypt1Payload, PolicyFlags};
use crate::protocol::sub::headers_meta::sanitize_theme_url;
use crate::protocol::{SubscriptionMeta, SubscriptionRequestOptions};

const CRYPT1_PREFIX: &str = "newhpw://crypt1/";

impl DaemonController {
    /// Fetches a subscription (`https://` or `newhpw://crypt1/...`) with failover and persists WAL state.
    pub fn import_subscription_with_options(
        &mut self,
        url: &str,
        opts: &SubscriptionRequestOptions,
    ) -> Result<(usize, String), String> {
        let trimmed = url.trim();
        let (primary_url, extra_mirrors, crypt1) = self.resolve_import_source(trimmed)?;
        let mut eff = opts.clone();
        if eff.hwid.as_deref().is_some_and(|s| !s.is_empty()) {
            if eff.device_os.is_none() { eff.device_os = Some(if cfg!(windows) { "Windows" } else { "Linux" }.to_owned()); }
            if eff.ver_os.is_none() { eff.ver_os = Some("10".to_owned()); }
            if eff.device_model.is_none() { eff.device_model = Some("PC".to_owned()); }
        }
        let proxy_port = self.active_local_proxy_port();
        let (_used_url, mut fetched) = fetch_with_failover(&primary_url, &extra_mirrors, &eff, proxy_port)?;
        if let Some(c1) = crypt1 { merge_crypt1_meta(&mut fetched.meta, c1); }
        fetched.meta.sync_legacy_policy_bits();

        let sub_id = compute_stable_sub_id(&primary_url, &fetched.meta);
        let tag = fetched.meta.display_title().map(str::to_owned).unwrap_or_else(|| sub_id.clone());
        let old_ids: Vec<String> = self.profiles.list_profiles().into_iter()
            .filter(|p| p.get_extra("sub_id") == Some(sub_id.as_str()))
            .map(|p| p.id.clone()).collect();
        let mut kept_ids = HashSet::with_capacity(fetched.profiles.len());
        let mut count = 0usize;
        for mut profile in fetched.profiles {
            profile.push_extra("sub_id", sub_id.clone());
            profile.push_extra("sub_tag", tag.clone());
            let id = self.profiles.upsert_profile(profile).map_err(|e| e.to_string())?;
            kept_ids.insert(id);
            count += 1;
        }
        if count > 0 {
            for id in old_ids {
                if !kept_ids.contains(&id) { let _ = self.profiles.remove_profile(&id); }
            }
        }
        self.profiles.upsert_subscription(tag.clone(), &primary_url, fetched.meta.clone())
            .map_err(|e| e.to_string())?;
        let summary = format_sub_summary(&tag, count, &fetched.meta);
        self.last_message = summary.clone();
        Ok((count, summary))
    }

    /// Fetches a subscription using default `^Happ/` UA (with privacy-safe `hwid: None`).
    pub fn import_subscription_url(&mut self, url: &str) -> Result<(usize, String), String> {
        self.import_subscription_with_options(url, &SubscriptionRequestOptions::default())
    }

    fn resolve_import_source(&self, trimmed: &str) -> Result<(String, Vec<String>, Option<Crypt1Payload>), String> {
        let pfx = CRYPT1_PREFIX.len();
        if trimmed.get(..pfx).is_some_and(|p| p.eq_ignore_ascii_case(CRYPT1_PREFIX)) {
            let norm = format!("{CRYPT1_PREFIX}{}", &trimmed[pfx..]);
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let payload = open_crypt1(&norm, now, None)?;
            let mirrors: Vec<String> = payload.mirrors.iter().filter_map(|m| sanitize_theme_url(m)).take(4).collect();
            return Ok((payload.primary_url.clone(), mirrors, Some(payload)));
        }
        let mut mirrors = Vec::new();
        for entry in self.profiles.list_subscriptions() {
            if entry.url == trimmed {
                mirrors.extend(entry.meta.mirrors.iter().cloned());
                if let Some(ref fb) = entry.meta.fallback_url { mirrors.push(fb.clone()); }
            }
        }
        Ok((trimmed.to_owned(), mirrors, None))
    }

    fn active_local_proxy_port(&self) -> Option<u16> {
        if let Some(p) = self.system_proxy_addr.as_deref()
            .and_then(|s| s.rsplit_once(':'))
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .filter(|&p| p > 0)
        {
            return Some(p);
        }
        if self.switcher.is_active() {
            let p = self.profiles.settings().http_port;
            if p > 0 { return Some(p); }
        }
        None
    }
}

fn merge_crypt1_meta(meta: &mut SubscriptionMeta, c1: Crypt1Payload) {
    meta.policy_flags |= c1.policy.0 | PolicyFlags::PROV_IMPORTED_CRYPT1;
    meta.provider_pubkey = Some(c1.provider_pk);
    for m in c1.mirrors.iter().filter_map(|u| sanitize_theme_url(u)) {
        if meta.mirrors.len() >= 4 { break; }
        if !meta.mirrors.iter().any(|x| x == &m) { meta.mirrors.push(m); }
    }
    meta.link_expires_at = c1.expires_at;
    if meta.theme_blake3.is_none() { meta.theme_blake3 = c1.theme_blake3; }
    if meta.routing_blake3.is_none() { meta.routing_blake3 = c1.routing_blake3; }
    if meta.manifest_url.is_none() { meta.manifest_url = c1.manifest_url.as_deref().and_then(sanitize_theme_url); }
    if meta.provider_id.is_none() { meta.provider_id = c1.provider_id; }
    if meta.profile_title.is_none() { meta.profile_title = c1.profile_title; }
    if (meta.policy_flags & PolicyFlags::HIDE_SETTINGS) != 0 { meta.hide_settings = true; }
    if (meta.policy_flags & PolicyFlags::UPDATE_ALWAYS) != 0 { meta.update_always = true; }
    if (meta.policy_flags & PolicyFlags::HWID_REQUIRED) != 0 { meta.hwid_required = true; }
}

/// Formats a concise multi-field subscription import summary from parsed metadata.
pub fn format_sub_summary(tag: &str, count: usize, meta: &SubscriptionMeta) -> String {
    let exp = if meta.expire > 0 { meta.expire.to_string() } else { "never".to_string() };
    let mut parts = vec![format!("Sub '{tag}': {count} servers")];
    if meta.total > 0 {
        parts.push(format!("used {} / {}", format_bytes(meta.used_bytes()), format_bytes(meta.total)));
    } else if meta.used_bytes() > 0 {
        parts.push(format!("used {}", format_bytes(meta.used_bytes())));
    }
    parts.push(format!("expire={exp}"));
    if let Some(h) = meta.update_interval_hours { parts.push(format!("refresh={h}h")); }
    if let Some(ref u) = meta.support_url { parts.push(format!("support={u}")); }
    if let Some(ref u) = meta.web_page_url { parts.push(format!("web={u}")); }
    if let Some(ref u) = meta.theme_url { parts.push(format!("theme={u}")); }
    if let Some(ref u) = meta.routing_url { parts.push(format!("routing={u}")); }
    if let Some(ref pid) = meta.provider_id { parts.push(format!("provider={pid}")); }
    if meta.hwid_required { parts.push("hwid=required".to_owned()); }
    if meta.fallback_url.is_some() { parts.push("fallback=yes".to_owned()); }
    if meta.update_always { parts.push("update_always=true".to_owned()); }
    if let Some(ref ann) = meta.announce { parts.push(format!("announce=\"{}\"", preview_text(ann, 72))); }
    if !meta.extra_headers.is_empty() { parts.push(format!("extra_headers={}", meta.extra_headers.len())); }
    parts.join(" | ")
}

/// Flattens newlines and truncates text to at most `max_chars` Unicode scalars.
pub(super) fn preview_text(raw: &str, max_chars: usize) -> String {
    let clean: String = raw.chars().map(|c| if c == '\r' || c == '\n' { ' ' } else { c }).collect();
    let trimmed = clean.trim();
    let mut out: String = trimmed.chars().take(max_chars).collect();
    if trimmed.chars().count() > max_chars { out.push_str("..."); }
    out
}
