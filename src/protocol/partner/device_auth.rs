//! Per-device cryptographic identity (`device.id`), provider-scoped unlinkable
//! BLAKE3 device IDs, and Ed25519 Proof-of-Possession (PoP) fetch signing.

use core::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use crate::crypto::classical::x25519::x25519_base;
use crate::crypto::hash::blake3::{blake3_derive_key_32, Blake3Hasher};
use crate::crypto::signatures::ed25519::{verify as ed_verify, Ed25519Public, Ed25519Secret, Ed25519Sig};
use crate::lowlevel::memory::{zeroize_slice, Zeroize};
use crate::os::win32::entropy::fill_random;

const HEX_LUT: &[u8; 16] = b"0123456789abcdef";
const POP_DOMAIN: &[u8] = b"HPW-FETCH-POP-V1";
const SCOPE_KDF_CTX: &str = "new_hpw v1 scoped-device-id";

/// Persistent per-device Ed25519 + X25519 keypair, zeroized on drop.
pub struct DeviceIdentity { ed_seed: [u8; 32], x25519_sk: [u8; 32] }

impl Drop for DeviceIdentity {
    fn drop(&mut self) { self.ed_seed.zeroize(); self.x25519_sk.zeroize(); }
}
impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("DeviceIdentity([REDACTED])") }
}

fn from_raw_64(raw: &[u8]) -> DeviceIdentity {
    DeviceIdentity { ed_seed: raw[..32].try_into().unwrap(), x25519_sk: raw[32..64].try_into().unwrap() }
}
fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes { out.push(HEX_LUT[(b >> 4) as usize] as char); out.push(HEX_LUT[(b & 0x0F) as usize] as char); }
    out
}

fn read_verified_device_id(path: &Path) -> Result<Option<DeviceIdentity>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat device.id: {e}")),
    };
    if !meta.file_type().is_file() { return Err("device.id is symlink or non-regular file".into()); }
    #[cfg(unix)]
    { use std::os::unix::fs::MetadataExt; if (meta.mode() & 0o777) != 0o600 { return Err("insecure device.id mode (expected 0600)".into()); } }
    let mut raw = fs::read(path).map_err(|e| format!("read device.id: {e}"))?;
    if raw.len() != 64 { zeroize_slice(&mut raw); return Err("invalid device.id length".into()); }
    let id = from_raw_64(&raw);
    zeroize_slice(&mut raw);
    Ok(Some(id))
}

fn write_atomic_device_id(data_dir: &Path, path: &Path, raw: &[u8; 64]) -> Result<(), String> {
    let mut rnd = [0u8; 8];
    fill_random(&mut rnd).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let tmp = data_dir.join(format!("device.id.{}.tmp", hex_encode(&rnd)));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
    let wres = opts.open(&tmp).and_then(|mut f| f.write_all(raw).and_then(|()| f.sync_all()));
    if let Err(err) = wres { let _ = fs::remove_file(&tmp); return Err(format!("write device.id tmp: {err}")); }
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; if let Err(e) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)) { let _ = fs::remove_file(&tmp); return Err(format!("chmod device.id tmp: {e}")); } }
    if let Err(err) = fs::rename(&tmp, path) { let _ = fs::remove_file(&tmp); return Err(format!("rename device.id: {err}")); }
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(data_dir) { let _ = d.sync_all(); }
    Ok(())
}

fn build_fetch_msg(
    method: &str, path_query: &str, ts: u64, nonce: &[u8; 16],
    eph_x25519_pk: &[u8; 32], eph_mlkem_hash: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(POP_DOMAIN.len() + 96 + method.len() + path_query.len());
    msg.extend_from_slice(POP_DOMAIN);
    msg.extend_from_slice(&(method.len() as u32).to_le_bytes());
    msg.extend_from_slice(method.as_bytes());
    msg.extend_from_slice(&(path_query.len() as u32).to_le_bytes());
    msg.extend_from_slice(path_query.as_bytes());
    msg.extend_from_slice(&ts.to_le_bytes());
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(eph_x25519_pk);
    msg.extend_from_slice(eph_mlkem_hash);
    msg
}

impl DeviceIdentity {
    /// Loads `data_dir/device.id` (checking Unix `0600`) or writes a fresh keypair atomically.
    pub fn load_or_create(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join("device.id");
        if let Some(id) = read_verified_device_id(&path)? { return Ok(id); }
        fs::create_dir_all(data_dir).map_err(|e| format!("create_dir_all: {e}"))?;
        let mut raw = [0u8; 64];
        fill_random(&mut raw).map_err(|e| format!("CSPRNG failed: {e}"))?;
        let wres = write_atomic_device_id(data_dir, &path, &raw);
        let id = from_raw_64(&raw);
        raw.zeroize();
        wres?;
        Ok(id)
    }

    /// Deterministically derives a `DeviceIdentity` from `seed` for unit tests.
    pub fn from_seed_for_test(seed: &[u8; 32]) -> Self {
        Self {
            ed_seed: blake3_derive_key_32("new_hpw test device ed25519", seed),
            x25519_sk: blake3_derive_key_32("new_hpw test device x25519", seed),
        }
    }
    pub fn ed25519_public(&self) -> [u8; 32] { Ed25519Secret::from_seed(&self.ed_seed).public_key().0 }
    pub fn x25519_public(&self) -> [u8; 32] { x25519_base(&self.x25519_sk) }

    /// Derives a 32-hex-char provider-scoped device ID via BLAKE3 KDF, unlinkable across providers.
    pub fn scoped_device_id(&self, provider_scope: &str, salt: &[u8]) -> String {
        let mut h = Blake3Hasher::new_derive_key(SCOPE_KDF_CTX);
        h.update(&self.ed_seed);
        h.update(&(provider_scope.len() as u32).to_le_bytes());
        h.update(provider_scope.as_bytes());
        h.update(&(salt.len() as u32).to_le_bytes());
        h.update(salt);
        hex_encode(&h.finalize()[..16])
    }

    /// Signs a subscription fetch Proof-of-Possession challenge bound to ephemeral keys.
    pub fn sign_fetch(
        &self, method: &str, path_query: &str, ts: u64, nonce: &[u8; 16],
        eph_x25519_pk: &[u8; 32], eph_mlkem_hash: &[u8; 32],
    ) -> [u8; 64] {
        let msg = build_fetch_msg(method, path_query, ts, nonce, eph_x25519_pk, eph_mlkem_hash);
        Ed25519Secret::from_seed(&self.ed_seed).sign(&msg).0
    }
}

/// Verifies an Ed25519 fetch Proof-of-Possession signature produced by [`DeviceIdentity::sign_fetch`].
#[allow(clippy::too_many_arguments)]
pub fn verify_fetch_sig(
    device_pk: &[u8; 32], sig: &[u8; 64], method: &str, path_query: &str, ts: u64,
    nonce: &[u8; 16], eph_x25519_pk: &[u8; 32], eph_mlkem_hash: &[u8; 32],
) -> bool {
    let msg = build_fetch_msg(method, path_query, ts, nonce, eph_x25519_pk, eph_mlkem_hash);
    ed_verify(&Ed25519Public(*device_pk), &msg, &Ed25519Sig(*sig))
}
