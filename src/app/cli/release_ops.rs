//! Release CLI operations: `keygen`, `pack-sfx`, and `sign` (PQ hybrid Ed25519 + WOTS+/Merkle).

use std::{collections::BTreeSet, fmt::Write as _, fs, path::{Path, PathBuf}, time::{SystemTime, UNIX_EPOCH}};

use crate::crypto::hash::blake3::blake3_hash;
use crate::crypto::signatures::{hashbased::MERKLE_LEAVES, HybridSigningKey, HYBRID_PK_LEN};
use crate::lowlevel::memory::Zeroize;
use crate::os::win32::entropy::random_array;
use crate::updater::manifest::{format::{ReleaseAsset, ReleaseManifest, SemVer}, verify::compute_asset_digests};
use crate::updater::pipeline::{pack_signed_manifest, verify_and_decode_manifest_offline, UpdateTrustAnchor};

use super::hex_util::{read_regular_bounded, write_file_atomic};
use super::partner_pack::to_hex;
use super::release_cmd::ReleaseCmd;
use super::release_lock::{load_keyfile, save_keyfile, KeyfileLock};
use super::zip_store::{write_store_zip_entries_checked, ZipEntry};

/// Magic header for the 56-byte self-extracting archive trailer.
pub const SFX_TRAILER_MAGIC: [u8; 8] = *b"NHPWSFX1";
const MAX_STUB_BYTES: usize = 64 * 1024 * 1024;
const MAX_RELEASE_FILE_BYTES: usize = 256 * 1024 * 1024;

/// Executes a parsed [`ReleaseCmd`] and returns formatted human-readable output.
pub fn run_release_cmd(cmd: ReleaseCmd) -> Result<String, String> {
    match cmd {
        ReleaseCmd::Keygen { out } => run_keygen(&out),
        ReleaseCmd::PackSfx { stub, dir, out, zip_out } => run_pack_sfx(&stub, &dir, &out, zip_out.as_deref()),
        ReleaseCmd::Sign { key, version, min_version, channel, base_url, assets, out } =>
            run_sign(&key, &version, min_version.as_deref(), &channel, &base_url, &assets, &out),
    }
}

fn run_keygen(out: &Path) -> Result<String, String> {
    let _lock = KeyfileLock::acquire(out)?;
    if fs::symlink_metadata(out).is_ok() { return Err(format!("refusing to overwrite existing keyfile: {}", out.display())); }
    let mut seed = random_array::<32>().map_err(|e| format!("CSPRNG error: {e}"))?;
    let pk = HybridSigningKey::from_seed(&seed).verifying_key().to_bytes();
    let res = save_keyfile(out, &seed, 0, &pk);
    seed.zeroize();
    res?;
    Ok(format!("Generated PQ hybrid release key -> {}\n\n{}\n", out.display(), format_pubkey_const(&pk)))
}

fn format_pubkey_const(pk: &[u8; HYBRID_PK_LEN]) -> String {
    let mut out = String::from("pub const PINNED_RELEASE_PUBKEY: [u8; HYBRID_PK_LEN] = [\n");
    for (row, chunk) in pk.chunks(16).enumerate() {
        let lbl = match row { 0 => "    // Ed25519 public key (32B)\n", 2 => "    // PQ Merkle root (32B)\n", 4 => "    // PQ WOTS+ seed (32B)\n", _ => "" };
        out.push_str(lbl);
        out.push_str("   ");
        for &b in chunk { let _ = write!(out, " 0x{b:02X},"); }
        out.push('\n');
    }
    out.push_str("];");
    out
}

fn is_file_executable(name: &str, meta: &fs::Metadata) -> bool {
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let _ = name; (meta.permissions().mode() & 0o111) != 0 }
    #[cfg(not(unix))] { let _ = meta; name.to_ascii_lowercase().ends_with(".exe") }
}

fn run_pack_sfx(stub: &Path, dir: &Path, out: &Path, zip_out: Option<&Path>) -> Result<String, String> {
    let stub_bytes = read_regular_bounded(stub, MAX_STUB_BYTES)?;
    if stub_bytes.is_empty() { return Err("SFX stub executable is empty".into()); }
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("readdir {}: {e}", dir.display()))? {
        let ent = entry.map_err(|e| format!("readdir entry: {e}"))?;
        let p = ent.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| format!("stat {}: {e}", p.display()))?;
        if meta.file_type().is_symlink() { return Err(format!("symlink rejected: {}", p.display())); }
        if !meta.is_file() { continue; }
        let name = ent.file_name().into_string().map_err(|_| "non-UTF-8 filename in dist dir")?;
        let exec = is_file_executable(&name, &meta);
        files.push((name, read_regular_bounded(&p, MAX_RELEASE_FILE_BYTES)?, exec));
    }
    if files.is_empty() { return Err(format!("no regular files found in {}", dir.display())); }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let entries: Vec<ZipEntry<'_>> = files.iter().map(|(n, b, exec)| ZipEntry { name: n.as_str(), data: b.as_slice(), executable: *exec }).collect();
    let zip_bytes = write_store_zip_entries_checked(&entries)?;
    if let Some(zp) = zip_out { write_file_atomic(zp, &zip_bytes, false)?; }
    let zip_hash = blake3_hash(&zip_bytes);
    let mut sfx = Vec::with_capacity(stub_bytes.len() + zip_bytes.len() + 56);
    sfx.extend_from_slice(&stub_bytes); sfx.extend_from_slice(&zip_bytes); sfx.extend_from_slice(&SFX_TRAILER_MAGIC);
    sfx.extend_from_slice(&(stub_bytes.len() as u64).to_le_bytes()); sfx.extend_from_slice(&(zip_bytes.len() as u64).to_le_bytes());
    sfx.extend_from_slice(&zip_hash);
    write_file_atomic(out, &sfx, false)?;
    let mut msg = format!("Packed SFX: {} ({} bytes, {} files)\n  sfx blake3: {}\n  zip blake3: {} ({} bytes)\n",
        out.display(), sfx.len(), files.len(), to_hex(&blake3_hash(&sfx)), to_hex(&zip_hash), zip_bytes.len());
    if let Some(zp) = zip_out { let _ = writeln!(msg, "  zip output: {}", zp.display()); }
    Ok(msg)
}

fn run_sign(
    key: &Path, version: &str, min_version: Option<&str>, channel: &str,
    base_url: &str, asset_paths: &[PathBuf], out: &Path,
) -> Result<String, String> {
    let ver = SemVer::parse(version).map_err(|e| format!("invalid --version: {e}"))?;
    let min_ver = match min_version { Some(m) => SemVer::parse(m).map_err(|e| format!("invalid --min-version: {e}"))?, None => SemVer(0, 1, 0).min(ver) };
    let _lock = KeyfileLock::acquire(key)?;
    let (mut seed, next_leaf) = load_keyfile(key)?;
    if (next_leaf as usize) >= MERKLE_LEAVES { seed.zeroize(); return Err(format!("PQ Merkle leaves exhausted (next_leaf={next_leaf} >= {MERKLE_LEAVES})")); }
    let sk = HybridSigningKey::from_seed(&seed);
    let base = base_url.trim_end_matches('/');
    let (mut assets, mut seen_names) = (Vec::with_capacity(asset_paths.len()), BTreeSet::new());
    for p in asset_paths {
        let name = p.file_name().and_then(|n| n.to_str()).ok_or("invalid asset filename")?.to_owned();
        if !seen_names.insert(name.clone()) { seed.zeroize(); return Err(format!("duplicate asset basename: {name}")); }
        let data = read_regular_bounded(p, MAX_RELEASE_FILE_BYTES).inspect_err(|_| seed.zeroize())?;
        let (sha3_512, blake3) = compute_asset_digests(&data);
        assets.push(ReleaseAsset { name: name.clone(), url: format!("{base}/{name}"), size: data.len() as u64, sha3_512, blake3 });
    }
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let manifest = ReleaseManifest { version: ver, channel: channel.to_owned(), timestamp, assets, min_version: min_ver };
    let canonical = manifest.to_canonical_bytes().map_err(|e| { seed.zeroize(); format!("encode manifest: {e}") })?;
    let sig = sk.sign_with_leaf(next_leaf, &canonical).map_err(|e| { seed.zeroize(); format!("sign manifest: {e}") })?;
    let packed = pack_signed_manifest(&canonical, &sig).map_err(|e| { seed.zeroize(); format!("pack manifest: {e}") })?;
    verify_and_decode_manifest_offline(&packed, &UpdateTrustAnchor::new(sk.verifying_key(), min_ver)).map_err(|e| { seed.zeroize(); format!("self-verify failed: {e}") })?;
    // Advance one-time Merkle leaf durably BEFORE writing signed manifest to disk.
    let save_res = save_keyfile(key, &seed, next_leaf + 1, &sk.verifying_key().to_bytes());
    seed.zeroize();
    save_res?;
    write_file_atomic(out, &packed, false).map_err(|e| format!("{e} (warning: Merkle leaf {next_leaf} already consumed)"))?;
    Ok(format!("Signed manifest v{ver} (leaf {next_leaf}/{MERKLE_LEAVES}, {} assets, {} bytes) -> {}\n  blake3: {}\n",
        manifest.assets.len(), packed.len(), out.display(), to_hex(&blake3_hash(&packed))))
}
