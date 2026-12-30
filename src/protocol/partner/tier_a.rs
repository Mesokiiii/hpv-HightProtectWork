//! Tier A compact `newhpw://crypt1/<base64url_nopad>` Encrypt-then-Sign codec
//! (`X25519 + SHA3-512 KDF + RFC 8439 ChaCha20-Poly1305 + Ed25519`, optional LZ4).

use crate::crypto::classical::x25519::{X25519Public, X25519Secret};
use crate::crypto::hash::keccak::Sha3_512;
use crate::crypto::signatures::ed25519::{verify as ed_verify, Ed25519Public, Ed25519Secret, Ed25519Sig};
use crate::crypto::symmetric::chacha::{chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place};
use crate::lowlevel::compress::{compress_if_beneficial, decompress_framed};
use crate::lowlevel::ct::ct_eq_32;
use crate::lowlevel::memory::Zeroize;
use crate::os::win32::entropy::random_array;
use crate::protocol::uri::{decode_base64_url_nopad_strict, encode_base64_url_nopad};
use super::{
    client_keys::client_tier_a_secret,
    policy::PolicyFlags,
    tier_a_codec::{decode_plain, encode_plain, MAX_PLAIN},
};

pub const CRYPT1_PREFIX: &str = "newhpw://crypt1/";
const VER_1: u8 = 1;
const FLAG_INLINE_PK: u8 = 0x10;
const FLAG_COMPRESSED: u8 = 0x20;
const BASE_HDR: usize = 47;
const MAX_URI_LEN: usize = 24 * 1024;
const MAX_RAW_LEN: usize = BASE_HDR + 32 + MAX_PLAIN + 80;
const SIG_DOM: &[u8] = b"HPW-CRYPT1-V1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crypt1Payload {
    pub primary_url: String,
    pub mirrors: Vec<String>,
    pub invite_token: Option<String>,
    pub provider_id: Option<String>,
    pub profile_title: Option<String>,
    pub theme_blake3: Option<[u8; 32]>,
    pub routing_blake3: Option<[u8; 32]>,
    pub manifest_url: Option<String>,
    pub hwid_salt: Option<[u8; 16]>,
    pub policy: PolicyFlags,
    pub provider_pk: [u8; 32],
    pub expires_at: u64,
    pub epoch: u16,
}

fn derive_kn(ss: &[u8; 32], hdr: &[u8], rcpt_pk: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let mut h = Sha3_512::new();
    h.update(b"HPW-CRYPT1-KDF-V1");
    h.update(ss);
    h.update(hdr);
    h.update(rcpt_pk);
    let mut out = h.finalize();
    let res = (out[..32].try_into().unwrap(), out[32..44].try_into().unwrap());
    out.zeroize();
    res
}

/// Encrypts and signs `payload` into a compact `newhpw://crypt1/<b64url>` URI.
pub fn seal_crypt1(
    payload: &Crypt1Payload,
    provider_sk: &Ed25519Secret,
    recipient_x25519_pk: &[u8; 32],
    inline_pk: bool,
) -> Result<String, String> {
    let mut plain = encode_plain(payload)?;
    let mut body = vec![0u8; plain.len()];
    let c_res = compress_if_beneficial(&plain, &mut body);
    plain.zeroize();
    let (comp, used) = c_res.map_err(|e| { body.zeroize(); e.to_string() })?;
    body.truncate(used);
    let eph = X25519Secret::from_bytes(random_array::<32>().map_err(|e| { body.zeroize(); e.to_string() })?);
    let mut ss = eph.diffie_hellman(&X25519Public(*recipient_x25519_pk)).map_err(|e| { body.zeroize(); e.to_string() })?;
    let vf = VER_1 | if inline_pk { FLAG_INLINE_PK } else { 0 } | if comp { FLAG_COMPRESSED } else { 0 };
    let mut w = Vec::with_capacity(BASE_HDR + 112 + body.len());
    w.push(vf);
    w.extend_from_slice(&payload.epoch.to_le_bytes());
    w.extend_from_slice(&payload.expires_at.to_le_bytes());
    w.extend_from_slice(&((payload.policy.0 & PolicyFlags::PROVIDER_WRITABLE_MASK) as u32).to_le_bytes());
    w.extend_from_slice(eph.public_key().as_bytes());
    if inline_pk { w.extend_from_slice(provider_sk.public_key().as_bytes()); }
    let (mut key, mut nonce) = derive_kn(&ss, &w, recipient_x25519_pk);
    ss.zeroize();
    let tag = chacha20_poly1305_seal_in_place(&key, &nonce, &w, &mut body);
    key.zeroize();
    nonce.zeroize();
    w.extend_from_slice(&body);
    w.extend_from_slice(&tag);
    w.extend_from_slice(provider_sk.sign(&[SIG_DOM, w.as_slice()].concat()).as_bytes());
    Ok(format!("{CRYPT1_PREFIX}{}", encode_base64_url_nopad(&w)))
}

/// Verifies strict base64url, Ed25519 signature FIRST, expiry, then decrypts `newhpw://crypt1/`.
pub fn open_crypt1(uri: &str, now_unix: u64, expected_pk: Option<&[u8; 32]>) -> Result<Crypt1Payload, String> {
    if uri.len() > MAX_URI_LEN { return Err("crypt1 URI exceeds 24 KiB".into()); }
    let raw = decode_base64_url_nopad_strict(uri.strip_prefix(CRYPT1_PREFIX).ok_or("bad crypt1 prefix")?)
        .map_err(|_| "bad base64url")?;
    if raw.len() < BASE_HDR + 80 || raw.len() > MAX_RAW_LEN { return Err("crypt1 size out of bounds".into()); }
    let vf = raw[0];
    if (vf & 0x0F) != VER_1 || (vf & !(0x0F | FLAG_INLINE_PK | FLAG_COMPRESSED)) != 0 { return Err("bad flags".into()); }
    let (inline, comp) = ((vf & FLAG_INLINE_PK) != 0, (vf & FLAG_COMPRESSED) != 0);
    let hdr_len = BASE_HDR + if inline { 32 } else { 0 };
    if raw.len() < hdr_len + 80 || raw.len() > hdr_len + MAX_PLAIN + 80 { return Err("crypt1 header/body bounds error".into()); }
    let (epoch, expires_at) = (u16::from_le_bytes([raw[1], raw[2]]), u64::from_le_bytes(raw[3..11].try_into().unwrap()));
    let pol_lo = u32::from_le_bytes(raw[11..15].try_into().unwrap());
    let provider_pk: [u8; 32] = if inline {
        let pk: [u8; 32] = raw[47..79].try_into().unwrap();
        if let Some(exp) = expected_pk { if !ct_eq_32(&pk, exp) { return Err("pk mismatch".into()); } }
        pk
    } else { *expected_pk.ok_or("expected_pk required without inline_pk")? };
    let sig_off = raw.len() - 64;
    if !ed_verify(&Ed25519Public(provider_pk), &[SIG_DOM, &raw[..sig_off]].concat(), &Ed25519Sig(raw[sig_off..].try_into().unwrap())) {
        return Err("crypt1 Ed25519 verification failed".into());
    }
    if expires_at != 0 && now_unix >= expires_at { return Err("crypt1 link expired".into()); }
    let cli_sk = X25519Secret::from_bytes(client_tier_a_secret(epoch).ok_or("unknown epoch")?);
    let mut ss = cli_sk.diffie_hellman(&X25519Public(raw[15..47].try_into().unwrap())).map_err(|e| e.to_string())?;
    let (mut key, mut nonce) = derive_kn(&ss, &raw[..hdr_len], cli_sk.public_key().as_bytes());
    ss.zeroize();
    let (ct_end, mut ct) = (sig_off - 16, raw[hdr_len..sig_off - 16].to_vec());
    let res = chacha20_poly1305_open_in_place(&key, &nonce, &raw[..hdr_len], &mut ct, (&raw[ct_end..sig_off]).try_into().unwrap());
    key.zeroize();
    nonce.zeroize();
    if res.is_err() { ct.zeroize(); return Err("crypt1 AEAD auth failed".into()); }
    let dec = decompress_framed(comp, &ct, MAX_PLAIN);
    ct.zeroize();
    let mut p = dec.map_err(|e| e.to_string())?;
    let mut policy = PolicyFlags::from_provider_raw(pol_lo as u64).with(PolicyFlags::PROV_IMPORTED_CRYPT1);
    if expected_pk.is_some() { policy = policy.with(PolicyFlags::PROV_KEY_PINNED); }
    let out = decode_plain(&p, policy, provider_pk, expires_at, epoch);
    p.zeroize();
    out
}
