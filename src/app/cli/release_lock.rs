//! Exclusive release keyfile lock, strict JSON key loading, and atomic keyfile persistence.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use crate::crypto::signatures::{HybridSigningKey, HYBRID_PK_LEN};
use crate::ipc::wire::json_mini::{parse_json, JsonVal};
use crate::lowlevel::ct::ct_eq_slice;
use crate::lowlevel::memory::Zeroize;

use super::hex_util::{parse_hex_exact, read_regular_bounded, write_file_atomic};
#[cfg(unix)]
use super::hex_util::UNIX_O_NOFOLLOW;
use super::partner_pack::to_hex;

const MAX_KEYFILE_BYTES: usize = 4096;

/// Exclusive OS advisory lock held around reading, signing, and advancing a release keyfile.
pub(super) struct KeyfileLock {
    _file: File,
    _path: PathBuf,
}

impl KeyfileLock {
    pub(super) fn acquire(key_path: &Path) -> Result<Self, String> {
        let parent = key_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        let fname = key_path.file_name().and_then(|n| n.to_str()).ok_or("invalid keyfile name")?;
        let lock_path = parent.join(format!("{fname}.lock"));
        if let Ok(m) = fs::symlink_metadata(&lock_path) {
            if m.file_type().is_symlink() || !m.is_file() {
                return Err(format!("lockfile symlink or non-regular file rejected: {}", lock_path.display()));
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            if UNIX_O_NOFOLLOW != 0 {
                opts.custom_flags(UNIX_O_NOFOLLOW);
            }
        }
        let file = opts.open(&lock_path).map_err(|e| format!("open lock {}: {e}", lock_path.display()))?;
        file.try_lock().map_err(|e| format!("keyfile lock unavailable ({}): {e}", lock_path.display()))?;
        Ok(Self { _file: file, _path: lock_path })
    }
}

/// Loads and validates the release keyfile using `parse_json` and verifies `pubkey_hex`.
pub(super) fn load_keyfile(path: &Path) -> Result<([u8; 32], u8), String> {
    let mut raw = read_regular_bounded(path, MAX_KEYFILE_BYTES)?;
    let parsed = parse_keyfile_bytes(&raw);
    raw.zeroize();
    parsed
}

fn parse_keyfile_bytes(raw: &[u8]) -> Result<([u8; 32], u8), String> {
    let text = core::str::from_utf8(raw).map_err(|_| "keyfile is not valid UTF-8".to_owned())?;
    let mut doc = parse_json(text).map_err(|e| format!("keyfile JSON error: {e}"))?;
    let mut seed_hex = String::new();
    let mut pubkey_hex = String::new();
    let mut next_leaf: Option<i64> = None;

    let res = match &mut doc {
        JsonVal::Object(entries) => {
            for (k, v) in entries.iter_mut() {
                match (k.as_str(), v) {
                    ("seed_hex", JsonVal::Str(s)) => seed_hex = core::mem::take(s),
                    ("pubkey_hex", JsonVal::Str(s)) => pubkey_hex = core::mem::take(s),
                    ("next_leaf", JsonVal::Int(n)) => next_leaf = Some(*n),
                    _ => {}
                }
            }
            if seed_hex.is_empty() {
                Err("keyfile missing seed_hex".to_owned())
            } else if pubkey_hex.is_empty() {
                Err("keyfile missing pubkey_hex".to_owned())
            } else if let Some(n) = next_leaf {
                let leaf = u8::try_from(n).map_err(|_| "keyfile next_leaf out of range".to_owned())?;
                let mut seed = parse_hex_exact::<32>(&seed_hex, "seed_hex")?;
                let expected_pk = parse_hex_exact::<HYBRID_PK_LEN>(&pubkey_hex, "pubkey_hex")?;
                let derived_pk = HybridSigningKey::from_seed(&seed).verifying_key().to_bytes();
                if !ct_eq_slice(&derived_pk, &expected_pk) {
                    seed.zeroize();
                    Err("keyfile pubkey_hex does not match derived key".to_owned())
                } else {
                    Ok((seed, leaf))
                }
            } else {
                Err("keyfile missing next_leaf".to_owned())
            }
        }
        _ => Err("keyfile root must be a JSON object".to_owned()),
    };
    seed_hex.into_bytes().zeroize();
    pubkey_hex.into_bytes().zeroize();
    res
}

/// Atomically persists the release keyfile with mode `0o600`, `sync_all`, `rename`, and `fsync(dir)`.
pub(super) fn save_keyfile(path: &Path, seed: &[u8; 32], next_leaf: u8, pk: &[u8; HYBRID_PK_LEN]) -> Result<(), String> {
    let seed_hex = to_hex(seed);
    let json = format!("{{\"seed_hex\":\"{seed_hex}\",\"next_leaf\":{next_leaf},\"pubkey_hex\":\"{}\"}}\n", to_hex(pk));
    seed_hex.into_bytes().zeroize();
    let res = write_file_atomic(path, json.as_bytes(), true);
    json.into_bytes().zeroize();
    res
}
