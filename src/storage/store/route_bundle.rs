//! Signed `.hpwroute` partner routing bundle packer, verifier, and JSON rule parser.

use crate::crypto::hash::blake3::blake3_hash;
use crate::crypto::signatures::ed25519::{Ed25519Public, Ed25519Secret, Ed25519Sig};
use crate::ipc::wire::json_mini::{parse_json, JsonVal};
use crate::lowlevel::ct::ct_eq_32;
use crate::routing::RouteAction;
use crate::storage::format::codec::{put_u32, try_put_str};
use crate::storage::format::reader::{Reader, MAX_FIELD_LEN};
use crate::storage::store::route_bundle_guard::validate_and_guard;
use crate::storage::store::route_codec::{RouteMatchKind, RouteRule};
use crate::storage::StorageError;

const HPWR_MAGIC: &[u8; 4] = b"HPWR";
const HPWR_VERSION_V1: u8 = 1;
const HPWR_SIGN_DOMAIN: &[u8] = b"NHPW-HPWR-V1";
pub const MAX_BUNDLE_RULES: usize = 4096;
const MAX_BUNDLE_BYTES: usize = 2 * 1024 * 1024;
const MIN_BUNDLE_BYTES: usize = 4 + 1 + 32 + 4 + 64;

/// Verified partner routing bundle unpacked from a signed `.hpwroute` artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteBundle {
    pub rules: Vec<RouteRule>,
    pub provider_pk: [u8; 32],
}

/// Parses a JSON array of partner route rules, enforcing byte cap and protected-target guards.
pub fn parse_rules_json(raw: &str) -> Result<Vec<RouteRule>, StorageError> {
    if raw.len() > MAX_BUNDLE_BYTES {
        return Err(StorageError::InvalidFormat("route rules JSON exceeds 2 MiB limit"));
    }
    let val = parse_json(raw).map_err(|_| StorageError::InvalidFormat("invalid route rules JSON"))?;
    let items = val
        .as_array()
        .ok_or(StorageError::InvalidFormat("route rules must be a JSON array"))?;
    if items.len() > MAX_BUNDLE_RULES {
        return Err(StorageError::InvalidFormat("route rule count > 4096"));
    }
    let mut rules = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let kind_s = item.get("kind").and_then(JsonVal::as_str).ok_or(StorageError::InvalidFormat("missing kind"))?;
        let expr = item.get("expr").and_then(JsonVal::as_str).ok_or(StorageError::InvalidFormat("missing expr"))?.trim();
        let act_s = item.get("action").and_then(JsonVal::as_str).ok_or(StorageError::InvalidFormat("missing action"))?;
        let match_kind = match kind_s.trim().to_ascii_lowercase().as_str() {
            "domain_suffix" => RouteMatchKind::DomainSuffix,
            "domain_exact" => RouteMatchKind::DomainExact,
            "domain_keyword" => RouteMatchKind::DomainKeyword,
            "cidr_v4" => RouteMatchKind::CidrV4,
            "cidr_v6" => RouteMatchKind::CidrV6,
            "process" => RouteMatchKind::Process,
            _ => return Err(StorageError::InvalidFormat("unknown route rule kind")),
        };
        let action = match act_s.trim().to_ascii_lowercase().as_str() {
            "direct" => RouteAction::Direct,
            "proxy" => RouteAction::Proxy,
            "block" => RouteAction::Block,
            _ => return Err(StorageError::InvalidFormat("unknown route rule action")),
        };
        validate_and_guard(match_kind, expr)?;
        rules.push(RouteRule { id: (idx as u64) + 1, match_kind, pattern: expr.to_owned(), action });
    }
    Ok(rules)
}

/// Packs and signs `rules` into a `.hpwroute` v1 bundle, returning `(bytes, blake3_digest)`.
pub fn pack_signed_routes(
    rules: &[RouteRule],
    sk: &Ed25519Secret,
) -> Result<(Vec<u8>, [u8; 32]), StorageError> {
    if rules.len() > MAX_BUNDLE_RULES {
        return Err(StorageError::InvalidFormat("route rule count > 4096"));
    }
    let mut out = Vec::with_capacity(128 + rules.len() * 32);
    out.extend_from_slice(HPWR_MAGIC);
    out.push(HPWR_VERSION_V1);
    out.extend_from_slice(&sk.public_key().0);
    put_u32(&mut out, rules.len() as u32);
    for rule in rules {
        let expr = rule.pattern.trim();
        validate_and_guard(rule.match_kind, expr)?;
        out.push(rule.match_kind.as_u8());
        out.push(rule.action.as_u8());
        try_put_str(&mut out, expr, MAX_FIELD_LEN)?;
    }
    if out.len() + 64 > MAX_BUNDLE_BYTES {
        return Err(StorageError::InvalidFormat("route bundle exceeds 2 MiB limit"));
    }
    let sig = sk.sign(&build_sign_input(&out));
    out.extend_from_slice(sig.as_bytes());
    let digest = blake3_hash(&out);
    Ok((out, digest))
}

/// Verifies BLAKE3 digest, Ed25519 signature, and protected-target invariants of a `.hpwroute` bundle.
pub fn unpack_and_verify_routes(
    bytes: &[u8],
    expected_blake3: Option<&[u8; 32]>,
    expected_pk: Option<&[u8; 32]>,
) -> Result<RouteBundle, StorageError> {
    if bytes.len() < MIN_BUNDLE_BYTES || bytes.len() > MAX_BUNDLE_BYTES {
        return Err(StorageError::InvalidFormat("route bundle length out of bounds"));
    }
    if expected_blake3.is_some_and(|exp| !ct_eq_32(&blake3_hash(bytes), exp)) {
        return Err(StorageError::SecurityViolation("route bundle blake3 mismatch".into()));
    }
    let (body, sig_slice) = bytes.split_at(bytes.len() - 64);
    let mut r = Reader::new(body);
    if r.take(4)? != HPWR_MAGIC {
        return Err(StorageError::InvalidFormat("invalid route bundle magic"));
    }
    if r.get_u8()? != HPWR_VERSION_V1 {
        return Err(StorageError::InvalidFormat("unsupported route bundle version"));
    }
    let provider_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
    if expected_pk.is_some_and(|exp| !ct_eq_32(&provider_pk, exp)) {
        return Err(StorageError::SecurityViolation("route bundle pubkey mismatch".into()));
    }
    let sig: [u8; 64] = sig_slice.try_into().unwrap();
    if !Ed25519Public(provider_pk).verify(&build_sign_input(body), &Ed25519Sig(sig)) {
        return Err(StorageError::SecurityViolation("route bundle signature invalid".into()));
    }
    let count = r.get_u32()? as usize;
    if count > MAX_BUNDLE_RULES {
        return Err(StorageError::InvalidFormat("route rule count > 4096"));
    }
    let mut rules = Vec::with_capacity(count);
    for idx in 0..count {
        let match_kind = RouteMatchKind::from_u8(r.get_u8()?)
            .ok_or(StorageError::InvalidFormat("unknown RouteMatchKind"))?;
        let action = RouteAction::from_u8(r.get_u8()?)
            .ok_or(StorageError::InvalidFormat("unknown RouteAction"))?;
        let pattern = r.get_str()?;
        validate_and_guard(match_kind, &pattern)?;
        rules.push(RouteRule { id: (idx as u64) + 1, match_kind, pattern, action });
    }
    if r.remaining() != 0 {
        return Err(StorageError::InvalidFormat("trailing route bundle bytes"));
    }
    Ok(RouteBundle { rules, provider_pk })
}

fn build_sign_input(body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(HPWR_SIGN_DOMAIN.len() + body.len());
    msg.extend_from_slice(HPWR_SIGN_DOMAIN);
    msg.extend_from_slice(body);
    msg
}
