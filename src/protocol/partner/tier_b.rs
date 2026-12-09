//! Tier B Post-Quantum `application/x-hpw-crypt` subscription envelope
//! (`ML-KEM-1024 + X25519 + Dual-PRF combiner + ChaCha20-Poly1305 + Ed25519`).

use crate::crypto::classical::x25519::{X25519Public, X25519Secret};
use crate::crypto::envelope::combiner::combine_hybrid_secrets;
use crate::crypto::hash::blake3::blake3_derive_key_32;
use crate::crypto::hash::keccak::{sha3_256, Sha3_512};
use crate::crypto::pq::mlkem::{decaps, encaps_from_coins, MlKem1024Ct, MlKem1024Dk, MlKem1024Ek};
use crate::crypto::signatures::ed25519::{verify as ed_verify, Ed25519Public, Ed25519Secret, Ed25519Sig};
use crate::crypto::symmetric::chacha::{chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place};
use crate::lowlevel::compress::{compress_if_beneficial, decompress_framed};
use crate::lowlevel::ct::{ct_eq_16, ct_eq_32};
use crate::lowlevel::memory::{SecretBuf, Zeroize};
use crate::os::win32::entropy::random_array;
use super::policy::PolicyFlags;

pub const TIER_B_MAGIC: &[u8; 4] = b"HPWC";
const VER_1: u8 = 1;
const FLAG_COMPRESSED: u8 = 0x01;
const HDR_LEN: usize = 4 + 1 + 1 + 4 + 8 + 8 + 16 + 32 + 32 + 1568; // 1674
const MAX_BODY_LEN: usize = 2 * 1024 * 1024;
const MAX_BLOB_LEN: usize = HDR_LEN + MAX_BODY_LEN + 80;
const SIG_DOM: &[u8] = b"HPW-TIERB-V1";

/// Decoded and authenticated Tier B post-quantum subscription envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierBEnvelope {
    pub policy: PolicyFlags,
    pub provider_pk: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub challenge_echo: [u8; 16],
    pub body: Vec<u8>,
}

fn derive_aead_kn(
    x_ss: &[u8; 32], kem_ss: &[u8; 32], hdr: &[u8],
    cli_x_pk: &[u8; 32], cli_ek: &[u8], challenge: &[u8; 16],
) -> (SecretBuf<32>, SecretBuf<12>) {
    let mut th = Sha3_512::new();
    th.update(b"HPW-TIERB-TRANSCRIPT-V1");
    th.update(hdr);
    th.update(cli_x_pk);
    th.update(&sha3_256(cli_ek));
    let transcript = th.finalize();
    let psk = SecretBuf::new(blake3_derive_key_32("HPW-TIERB-V1-CHALLENGE", challenge));
    let mut master = combine_hybrid_secrets(x_ss, kem_ss, psk.as_bytes(), &transcript);
    let key = SecretBuf::new(master.as_bytes()[..32].try_into().unwrap());
    let nonce = SecretBuf::new(master.as_bytes()[32..44].try_into().unwrap());
    master.zeroize();
    (key, nonce)
}

/// Seals `body` into a post-quantum `application/x-hpw-crypt` envelope echoing `challenge_nonce`.
#[allow(clippy::too_many_arguments)]
pub fn seal_tier_b(
    body: &[u8], policy: PolicyFlags, provider_sk: &Ed25519Secret,
    cli_eph_x25519_pk: &[u8; 32], cli_eph_mlkem_ek: &[u8; 1568],
    challenge_nonce: [u8; 16], issued_at: u64, expires_at: u64,
) -> Result<Vec<u8>, String> {
    if body.len() > MAX_BODY_LEN { return Err("tier_b body exceeds 2 MiB".into()); }
    let ek = MlKem1024Ek::from_slice(cli_eph_mlkem_ek).map_err(|e| e.to_string())?;
    let coins = SecretBuf::new(random_array::<32>().map_err(|e| e.to_string())?);
    let (kem_ct, kem_ss_raw) = encaps_from_coins(&ek, coins.as_bytes()).map_err(|e| e.to_string())?;
    drop(coins);
    let kem_ss = SecretBuf::new(kem_ss_raw);
    let srv_sk = X25519Secret::from_bytes(random_array::<32>().map_err(|e| e.to_string())?);
    let x_ss = SecretBuf::new(
        srv_sk.diffie_hellman(&X25519Public(*cli_eph_x25519_pk)).map_err(|e| e.to_string())?,
    );
    let mut work = vec![0u8; body.len()];
    let (comp, used) = compress_if_beneficial(body, &mut work)
        .map_err(|e| { work.zeroize(); e.to_string() })?;
    work.truncate(used);
    let mut out = Vec::with_capacity(HDR_LEN + work.len() + 80);
    out.extend_from_slice(TIER_B_MAGIC);
    out.push(VER_1);
    out.push(if comp { FLAG_COMPRESSED } else { 0 });
    out.extend_from_slice(&((policy.0 & PolicyFlags::PROVIDER_WRITABLE_MASK) as u32).to_le_bytes());
    out.extend_from_slice(&issued_at.to_le_bytes());
    out.extend_from_slice(&expires_at.to_le_bytes());
    out.extend_from_slice(&challenge_nonce);
    out.extend_from_slice(provider_sk.public_key().as_bytes());
    out.extend_from_slice(srv_sk.public_key().as_bytes());
    out.extend_from_slice(kem_ct.as_bytes());
    let (key, nonce) = derive_aead_kn(
        x_ss.as_bytes(), kem_ss.as_bytes(), &out, cli_eph_x25519_pk, cli_eph_mlkem_ek, &challenge_nonce,
    );
    drop((x_ss, kem_ss));
    let tag = chacha20_poly1305_seal_in_place(key.as_bytes(), nonce.as_bytes(), &out, &mut work);
    drop((key, nonce));
    out.extend_from_slice(&work);
    out.extend_from_slice(&tag);
    let sm = [SIG_DOM, out.as_slice()].concat();
    out.extend_from_slice(provider_sk.sign(&sm).as_bytes());
    Ok(out)
}

/// Verifies Ed25519 FIRST, checks challenge nonce and expiry, then decapsulates and decrypts Tier B.
pub fn open_tier_b(
    blob: &[u8], cli_eph_x25519_sk: &[u8; 32], cli_eph_mlkem_dk: &[u8; 3168],
    expected_nonce: &[u8; 16], expected_pk: Option<&[u8; 32]>, now_unix: u64,
) -> Result<TierBEnvelope, String> {
    if blob.len() < HDR_LEN + 80 || blob.len() > MAX_BLOB_LEN {
        return Err("tier_b envelope size out of bounds".into());
    }
    if &blob[0..4] != TIER_B_MAGIC || blob[4] != VER_1 { return Err("bad tier_b magic/version".into()); }
    let flags = blob[5];
    if (flags & !FLAG_COMPRESSED) != 0 { return Err("unsupported tier_b flags".into()); }
    let comp = (flags & FLAG_COMPRESSED) != 0;
    let pol_lo = u32::from_le_bytes(blob[6..10].try_into().unwrap());
    let issued_at = u64::from_le_bytes(blob[10..18].try_into().unwrap());
    let expires_at = u64::from_le_bytes(blob[18..26].try_into().unwrap());
    let challenge_echo: [u8; 16] = blob[26..42].try_into().unwrap();
    let provider_pk: [u8; 32] = blob[42..74].try_into().unwrap();
    if let Some(exp) = expected_pk {
        if !ct_eq_32(&provider_pk, exp) { return Err("tier_b provider_pk mismatch".into()); }
    }
    let sig_off = blob.len() - 64;
    let sm = [SIG_DOM, &blob[..sig_off]].concat();
    if !ed_verify(&Ed25519Public(provider_pk), &sm, &Ed25519Sig(blob[sig_off..].try_into().unwrap())) {
        return Err("tier_b Ed25519 verification failed".into());
    }
    if !ct_eq_16(&challenge_echo, expected_nonce) { return Err("tier_b challenge nonce mismatch".into()); }
    if expires_at != 0 && now_unix >= expires_at { return Err("tier_b envelope expired".into()); }
    let srv_x_pk: [u8; 32] = blob[74..106].try_into().unwrap();
    let kem_ct = MlKem1024Ct::from_slice(&blob[106..HDR_LEN]).map_err(|e| e.to_string())?;
    let cli_x_sk = X25519Secret::from_bytes(*cli_eph_x25519_sk);
    let x_ss = SecretBuf::new(cli_x_sk.diffie_hellman(&X25519Public(srv_x_pk)).map_err(|e| e.to_string())?);
    let dk = MlKem1024Dk::from_slice(cli_eph_mlkem_dk).map_err(|e| e.to_string())?;
    let kem_ss = SecretBuf::new(decaps(&dk, &kem_ct));
    let (key, nonce) = derive_aead_kn(
        x_ss.as_bytes(), kem_ss.as_bytes(), &blob[..HDR_LEN],
        cli_x_sk.public_key().as_bytes(), dk.ek_bytes(), &challenge_echo,
    );
    drop((x_ss, kem_ss));
    let ct_end = sig_off - 16;
    let mut pt = blob[HDR_LEN..ct_end].to_vec();
    let res = chacha20_poly1305_open_in_place(
        key.as_bytes(), nonce.as_bytes(), &blob[..HDR_LEN], &mut pt, (&blob[ct_end..sig_off]).try_into().unwrap(),
    );
    drop((key, nonce));
    if res.is_err() { pt.zeroize(); return Err("tier_b AEAD authentication failed".into()); }
    let dec = decompress_framed(comp, &pt, MAX_BODY_LEN);
    pt.zeroize();
    let body = dec.map_err(|e| e.to_string())?;
    let mut policy = PolicyFlags::from_provider_raw(pol_lo as u64).with(PolicyFlags::PROV_PQ_LINK_USED);
    if expected_pk.is_some() { policy = policy.with(PolicyFlags::PROV_KEY_PINNED); }
    Ok(TierBEnvelope { policy, provider_pk, issued_at, expires_at, challenge_echo, body })
}
