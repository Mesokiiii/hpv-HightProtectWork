//! Signed `.well-known/hpw-provider.json` manifest verifier and `X-HPW-Body-Sig`
//! Ed25519 subscription body signer/verifier.

use crate::crypto::hash::blake3::blake3_hash;
use crate::crypto::signatures::ed25519::{verify as ed_verify, Ed25519Public, Ed25519Secret, Ed25519Sig};
use crate::ipc::wire::json_mini::{parse_json, JsonVal};
use crate::lowlevel::ct::ct_eq_32;
use crate::protocol::sub::headers_meta::{sanitize_info_url, sanitize_theme_url};
use crate::protocol::uri::decode_base64_flexible;
use super::policy::PolicyFlags;

const MANIFEST_DOM: &[u8] = b"HPW-MANIFEST-V1";
const BODY_SIG_DOM: &[u8] = b"HPW-SUB-BODY-V1\n";
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_MIRRORS: usize = 4;

/// Authenticated metadata parsed from `.well-known/hpw-provider.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderManifest {
    pub provider_id: String,
    pub display_name: String,
    pub ed25519_pk: [u8; 32],
    pub mirrors: Vec<String>,
    pub default_policy: PolicyFlags,
    pub theme_url: Option<String>,
    pub theme_blake3: Option<[u8; 32]>,
    pub routing_url: Option<String>,
    pub routing_blake3: Option<[u8; 32]>,
    pub support_url: Option<String>,
    pub renew_url: Option<String>,
    pub expires_at: u64,
}

fn hex_nib(b: u8) -> Option<u8> {
    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
}

fn decode_fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let t = s.trim();
    if t.len() == N * 2 && t.bytes().all(|b| hex_nib(b).is_some()) {
        let (mut out, b) = ([0u8; N], t.as_bytes());
        for i in 0..N { out[i] = (hex_nib(b[2 * i]).unwrap() << 4) | hex_nib(b[2 * i + 1]).unwrap(); }
        return Ok(out);
    }
    let raw = decode_base64_flexible(t).map_err(|_| "invalid hex/base64 field")?;
    raw.try_into().map_err(|_| format!("expected {N}-byte decoded field"))
}

fn opt_hash(v: &JsonVal, key: &str) -> Result<Option<[u8; 32]>, String> {
    v.opt_str(key).map_err(|e| e.to_string())?.map(|s| decode_fixed::<32>(&s)).transpose()
}

fn opt_url(v: &JsonVal, key: &str, f: fn(&str) -> Option<String>) -> Result<Option<String>, String> {
    v.opt_str(key).map_err(|e| e.to_string())?.map(|s| f(&s).ok_or_else(|| format!("invalid {key}"))).transpose()
}

fn push_lb(dst: &mut Vec<u8>, b: &[u8]) {
    dst.extend_from_slice(&(b.len() as u32).to_le_bytes());
    dst.extend_from_slice(b);
}
fn push_os(dst: &mut Vec<u8>, s: &Option<String>) {
    if let Some(v) = s { dst.push(1); push_lb(dst, v.as_bytes()); } else { dst.push(0); }
}
fn push_o32(dst: &mut Vec<u8>, h: &Option<[u8; 32]>) {
    if let Some(v) = h { dst.push(1); dst.extend_from_slice(v); } else { dst.push(0); }
}

/// Produces the canonical unambiguous byte transcript signed by a provider manifest.
pub fn canonical_manifest_bytes(m: &ProviderManifest) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(MANIFEST_DOM);
    push_lb(&mut out, m.provider_id.as_bytes());
    push_lb(&mut out, m.display_name.as_bytes());
    out.extend_from_slice(&m.ed25519_pk);
    out.extend_from_slice(&(m.mirrors.len() as u32).to_le_bytes());
    for url in &m.mirrors { push_lb(&mut out, url.as_bytes()); }
    out.extend_from_slice(&(m.default_policy.0 & PolicyFlags::PROVIDER_WRITABLE_MASK).to_le_bytes());
    push_os(&mut out, &m.theme_url); push_o32(&mut out, &m.theme_blake3);
    push_os(&mut out, &m.routing_url); push_o32(&mut out, &m.routing_blake3);
    push_os(&mut out, &m.support_url); push_os(&mut out, &m.renew_url);
    out.extend_from_slice(&m.expires_at.to_le_bytes());
    out
}

/// Parses and cryptographically verifies `.well-known/hpw-provider.json`.
pub fn verify_manifest_json(
    raw: &str, now_unix: u64, pinned_pk: Option<&[u8; 32]>,
) -> Result<ProviderManifest, String> {
    if raw.len() > MAX_MANIFEST_BYTES { return Err("manifest exceeds 64 KiB".into()); }
    let root = parse_json(raw).map_err(|e| format!("manifest json: {e}"))?;
    let provider_id = root.req_str("provider_id").map_err(|e| e.to_string())?.to_owned();
    let display_name = root.req_str("display_name").map_err(|e| e.to_string())?.to_owned();
    let ed25519_pk = decode_fixed::<32>(root.req_str("ed25519_pk").map_err(|e| e.to_string())?)?;
    if let Some(pin) = pinned_pk {
        if !ct_eq_32(&ed25519_pk, pin) { return Err("manifest ed25519_pk mismatch".into()); }
    }
    let sig = decode_fixed::<64>(root.req_str("signature").map_err(|e| e.to_string())?)?;
    let mut mirrors = Vec::new();
    if let Some(arr) = root.get("mirrors") {
        let items = arr.as_array().ok_or("mirrors must be array")?;
        if items.len() > MAX_MIRRORS { return Err("manifest exceeds 4 mirrors".into()); }
        for it in items {
            let u = it.as_str().ok_or("mirror must be string")?;
            mirrors.push(sanitize_theme_url(u).ok_or("invalid mirror URL")?);
        }
    }
    let default_policy = match root.get("default_policy") {
        None | Some(JsonVal::Null) => PolicyFlags::default(),
        Some(JsonVal::Int(n)) => PolicyFlags::from_provider_raw(u64::try_from(*n).map_err(|_| "negative default_policy")?),
        Some(JsonVal::Str(s)) => PolicyFlags::parse_provider_csv(s)?,
        Some(_) => return Err("default_policy must be int or csv string".into()),
    };
    let expires_at = u64::try_from(root.req_i64("expires_at").map_err(|e| e.to_string())?)
        .map_err(|_| "negative expires_at")?;
    let manifest = ProviderManifest {
        provider_id, display_name, ed25519_pk, mirrors, default_policy,
        theme_url: opt_url(&root, "theme_url", sanitize_theme_url)?,
        theme_blake3: opt_hash(&root, "theme_blake3")?,
        routing_url: opt_url(&root, "routing_url", sanitize_theme_url)?,
        routing_blake3: opt_hash(&root, "routing_blake3")?,
        support_url: opt_url(&root, "support_url", |u| sanitize_info_url(u, true))?,
        renew_url: opt_url(&root, "renew_url", |u| sanitize_info_url(u, false))?,
        expires_at,
    };
    if !ed_verify(&Ed25519Public(ed25519_pk), &canonical_manifest_bytes(&manifest), &Ed25519Sig(sig)) {
        return Err("manifest Ed25519 signature verification failed".into());
    }
    if expires_at != 0 && now_unix >= expires_at { return Err("provider manifest expired".into()); }
    Ok(manifest)
}

fn sub_body_msg(body: &[u8], canonical_hdrs: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(BODY_SIG_DOM.len() + 44 + canonical_hdrs.len());
    msg.extend_from_slice(BODY_SIG_DOM);
    msg.extend_from_slice(&blake3_hash(body));
    msg.extend_from_slice(&(body.len() as u64).to_le_bytes());
    msg.extend_from_slice(&(canonical_hdrs.len() as u32).to_le_bytes());
    msg.extend_from_slice(canonical_hdrs.as_bytes());
    msg
}

/// Computes an Ed25519 `X-HPW-Body-Sig` signature over `body` and `canonical_hdrs`.
pub fn sign_sub_body(body: &[u8], canonical_hdrs: &str, sk: &Ed25519Secret) -> [u8; 64] {
    sk.sign(&sub_body_msg(body, canonical_hdrs)).0
}

/// Verifies an Ed25519 `X-HPW-Body-Sig` signature over `body` and `canonical_hdrs`.
pub fn verify_sub_body(body: &[u8], canonical_hdrs: &str, pk: &[u8; 32], sig: &[u8; 64]) -> bool {
    ed_verify(&Ed25519Public(*pk), &sub_body_msg(body, canonical_hdrs), &Ed25519Sig(*sig))
}
