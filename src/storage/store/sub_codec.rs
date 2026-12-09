//! Binary serialization codec for `SubscriptionEntry` (`SubscriptionMeta`) WAL records.

use crate::protocol::SubscriptionMeta;
use crate::storage::format::codec::{put_bool, put_opt_str, put_opt_u32, put_str, put_u32, put_u64};
use crate::storage::format::reader::Reader;
use crate::storage::StorageError;

use super::sub_codec_v5::{decode_v5_tail, encode_v5_tail};

const SUB_SCHEMA_V1: u8 = 1;
const SUB_SCHEMA_V2: u8 = 2;
const SUB_SCHEMA_V3: u8 = 3;
const SUB_SCHEMA_V4: u8 = 4;
const SUB_SCHEMA_V5: u8 = 5;
const MAX_CODEC_EXTRA_HEADERS: usize = 64;

/// Persisted subscription record binding a local `tag` and `url` to [`SubscriptionMeta`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionEntry {
    pub tag: String,
    pub url: String,
    pub meta: SubscriptionMeta,
}

/// Encodes a [`SubscriptionEntry`] into a binary WAL payload (`SUB_SCHEMA_V5`).
pub fn encode_subscription(entry: &SubscriptionEntry) -> Vec<u8> {
    let m = &entry.meta;
    let mut out = Vec::with_capacity(320);
    out.push(SUB_SCHEMA_V5);
    put_str(&mut out, &entry.tag);
    put_str(&mut out, &entry.url);
    put_u64(&mut out, m.upload);
    put_u64(&mut out, m.download);
    put_u64(&mut out, m.total);
    put_u64(&mut out, m.expire);
    put_opt_str(&mut out, m.profile_title.as_deref());
    put_opt_u32(&mut out, m.update_interval_hours);
    put_opt_str(&mut out, m.support_url.as_deref());
    put_opt_str(&mut out, m.web_page_url.as_deref());
    put_opt_str(&mut out, m.announce.as_deref());
    put_opt_str(&mut out, m.theme_url.as_deref());
    put_opt_str(&mut out, m.announce_url.as_deref());
    put_opt_str(&mut out, m.routing_url.as_deref());
    put_opt_str(&mut out, m.content_disposition_name.as_deref());
    put_opt_str(&mut out, m.profile_icon_url.as_deref());
    put_opt_str(&mut out, m.renew_url.as_deref());
    put_bool(&mut out, m.hwid_required);
    put_bool(&mut out, m.hide_settings);
    let extra_cap = m.extra_headers.len().min(MAX_CODEC_EXTRA_HEADERS);
    put_u32(&mut out, extra_cap as u32);
    for (k, v) in &m.extra_headers[..extra_cap] {
        put_str(&mut out, k);
        put_str(&mut out, v);
    }
    put_opt_str(&mut out, m.fallback_url.as_deref());
    put_opt_str(&mut out, m.provider_id.as_deref());
    put_bool(&mut out, m.update_always);
    encode_v5_tail(&mut out, m);
    out
}

/// Decodes a [`SubscriptionEntry`] from a binary WAL payload (backward-compatible V1..=V5).
pub fn decode_subscription(bytes: &[u8]) -> Result<SubscriptionEntry, StorageError> {
    let mut r = Reader::new(bytes);
    let ver = r.get_u8()?;
    if !(SUB_SCHEMA_V1..=SUB_SCHEMA_V5).contains(&ver) {
        return Err(StorageError::InvalidFormat("unsupported subscription schema"));
    }
    let tag = r.get_str()?;
    let url = r.get_str()?;
    let mut meta = SubscriptionMeta {
        upload: r.get_u64()?,
        download: r.get_u64()?,
        total: r.get_u64()?,
        expire: r.get_u64()?,
        profile_title: r.get_opt_str()?,
        update_interval_hours: r.get_opt_u32()?,
        support_url: r.get_opt_str()?,
        web_page_url: r.get_opt_str()?,
        announce: r.get_opt_str()?,
        theme_url: if ver >= SUB_SCHEMA_V2 { r.get_opt_str()? } else { None },
        ..SubscriptionMeta::default()
    };
    if ver >= SUB_SCHEMA_V3 {
        meta.announce_url = r.get_opt_str()?;
        meta.routing_url = r.get_opt_str()?;
        meta.content_disposition_name = r.get_opt_str()?;
        meta.profile_icon_url = r.get_opt_str()?;
        meta.renew_url = r.get_opt_str()?;
        meta.hwid_required = r.get_bool()?;
        meta.hide_settings = r.get_bool()?;
        let count = r.get_u32()? as usize;
        if count > MAX_CODEC_EXTRA_HEADERS {
            return Err(StorageError::InvalidFormat("too many subscription extra headers"));
        }
        let mut extra = Vec::with_capacity(count);
        for _ in 0..count {
            extra.push((r.get_str()?, r.get_str()?));
        }
        meta.extra_headers = extra;
    }
    if ver >= SUB_SCHEMA_V4 {
        meta.fallback_url = r.get_opt_str()?;
        meta.provider_id = r.get_opt_str()?;
        meta.update_always = r.get_bool()?;
    }
    if ver >= SUB_SCHEMA_V5 {
        let mut pos = bytes.len() - r.remaining();
        decode_v5_tail(bytes, &mut pos, &mut meta)?;
        if pos != bytes.len() {
            return Err(StorageError::InvalidFormat("trailing subscription bytes"));
        }
    } else {
        if r.remaining() != 0 {
            return Err(StorageError::InvalidFormat("trailing subscription bytes"));
        }
        meta.sync_legacy_policy_bits();
    }
    Ok(SubscriptionEntry { tag, url, meta })
}
