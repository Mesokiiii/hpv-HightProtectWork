//! Subscription HTTP response metadata parser (`Subscription-Userinfo`,
//! `Profile-Title`, `Profile-Update-Interval`, `Support-Url`, `Announce`,
//! `Content-Disposition`, `Routing`, `Fallback-Url`, `ProviderId`, `X-HPW-*`, and custom headers).

use crate::protocol::uri::ascii_eq_ignore_case;

use super::headers_hpw::apply_hpw_header;
pub use super::headers_meta::{
    decode_header_value, parse_bool_header, parse_content_disposition_name, sanitize_info_url,
    sanitize_provider_id, sanitize_routing_value, sanitize_theme_url, upsert_extra_header,
    MAX_EXTRA_HEADERS,
};
pub use super::meta::SubscriptionMeta;
use super::meta::{POLICY_HIDE_SETTINGS, POLICY_HWID_REQUIRED, POLICY_UPDATE_ALWAYS};

impl SubscriptionMeta {
    /// Parses subscription metadata from an iterator of `(header_name, header_value)` pairs.
    pub fn parse_from_headers<'a, I>(headers: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut meta = Self::default();
        for (name, value) in headers {
            meta.apply_header(name, value);
        }
        meta
    }

    /// Applies a single HTTP response header (case-insensitive name) onto `self`.
    pub fn apply_header(&mut self, name: &str, value: &str) {
        let (name, val) = (name.trim(), value.trim());
        if name.is_empty() || val.is_empty() {
            return;
        }
        let lower = name.to_ascii_lowercase();
        if apply_hpw_header(self, &lower, val) {
            return;
        }
        match lower.as_str() {
            "subscription-userinfo" => self.parse_userinfo(val),
            "profile-title" => {
                let d = decode_header_value(val);
                if !d.is_empty() {
                    self.profile_title = Some(d);
                }
            }
            "profile-update-interval" => {
                if let Some(h) = parse_u32_strict(val) {
                    self.update_interval_hours = Some(h);
                }
            }
            "subscription-update-interval" | "update-interval" => {
                if self.update_interval_hours.is_none() {
                    if let Some(h) = parse_u32_strict(val) {
                        self.update_interval_hours = Some(h);
                    }
                }
            }
            "support-url" => if let Some(u) = sanitize_info_url(val, true) { self.support_url = Some(u); },
            "profile-web-page-url" => if let Some(u) = sanitize_info_url(val, true) { self.web_page_url = Some(u); },
            "announce" => {
                let d = decode_header_value(val);
                if !d.is_empty() {
                    self.announce = Some(d);
                }
            }
            "announce-url" => if let Some(u) = sanitize_info_url(val, false) { self.announce_url = Some(u); },
            "profile-theme-url" | "x-theme-url" => if let Some(u) = sanitize_theme_url(val) { self.theme_url = Some(u); },
            "routing" | "routing-url" => if let Some(r) = sanitize_routing_value(val) { self.routing_url = Some(r); },
            "content-disposition" => if let Some(n) = parse_content_disposition_name(val) { self.content_disposition_name = Some(n); },
            "profile-icon-url" | "x-profile-icon" => if let Some(u) = sanitize_theme_url(val) { self.profile_icon_url = Some(u); },
            "refill-url" | "renew-url" | "subscription-renew-url" => if let Some(u) = sanitize_info_url(val, false) { self.renew_url = Some(u); },
            "fallback-url" => if let Some(u) = sanitize_theme_url(val) { self.fallback_url = Some(u); },
            "providerid" | "provider-id" => if let Some(p) = sanitize_provider_id(val) { self.provider_id = Some(p); },
            "update-always" | "subscription-auto-update-open-enable" => {
                if parse_bool_header(val) == Some(true) {
                    self.update_always = true;
                    self.policy_flags |= POLICY_UPDATE_ALWAYS;
                }
            }
            "profile-hwid-required" | "x-hwid-required" | "subscription-always-hwid-enable" => {
                if parse_bool_header(val) == Some(true) {
                    self.hwid_required = true;
                    self.policy_flags |= POLICY_HWID_REQUIRED;
                }
            }
            "x-hwid-not-supported" => {
                if parse_bool_header(val) == Some(true) {
                    self.hwid_required = true;
                    self.policy_flags |= POLICY_HWID_REQUIRED;
                }
                upsert_extra_header(&mut self.extra_headers, &lower, val);
            }
            "hide-settings" | "x-hide-settings" => {
                if parse_bool_header(val) == Some(true) {
                    self.hide_settings = true;
                    self.policy_flags |= POLICY_HIDE_SETTINGS;
                }
            }
            _ => upsert_extra_header(&mut self.extra_headers, &lower, val),
        }
    }

    /// Parses `upload=...; download=...; total=...; expire=...` userinfo syntax.
    pub fn parse_userinfo(&mut self, value: &str) {
        for part in value.split([';', ',']) {
            let seg = part.trim();
            let Some(eq) = seg.find('=') else { continue };
            let key = seg[..eq].trim();
            let int_part = seg[eq + 1..].trim().split('.').next().unwrap_or("");
            if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) { continue; }
            let Ok(num) = int_part.parse::<u64>() else { continue };
            if ascii_eq_ignore_case(key, "upload") { self.upload = num; }
            else if ascii_eq_ignore_case(key, "download") { self.download = num; }
            else if ascii_eq_ignore_case(key, "total") { self.total = num; }
            else if ascii_eq_ignore_case(key, "expire") { self.expire = num; }
        }
    }
}

#[inline]
fn parse_u32_strict(val: &str) -> Option<u32> {
    (!val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()))
        .then(|| val.parse::<u32>().ok())
        .flatten()
}
