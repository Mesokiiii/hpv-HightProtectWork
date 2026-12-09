//! Release CLI operations: `keygen`, `pack-sfx`, and `sign` (PQ hybrid Ed25519 + WOTS+/Merkle).

use std::{fmt::Write as _, fs::{self, OpenOptions}, io::Write as _, path::{Path, PathBuf}, time::{SystemTime, UNIX_EPOCH}};

use crate::crypto::hash::blake3::blake3_hash;
use crate::crypto::signatures::{hashbased::MERKLE_LEAVES, HybridSigningKey, HYBRID_PK_LEN};
use crate::lowlevel::memory::Zeroize;
use crate::os::win32::entropy::random_array;
use crate::updater::manifest::{format::{ReleaseAsset, ReleaseManifest, SemVer}, verify::compute_asset_digests};
use crate::updater::pipeline::{pack_signed_manifest, verify_and_decode_manifest_offline, UpdateTrustAnchor};

use super::{partner_pack::to_hex, release_cmd::ReleaseCmd, zip_store::write_store_zip_checked};

/// Magic header for the 56-byte self-extracting archive trailer.
pub const SFX_TRAILER_MAGIC: [u8; 8] = *b"NHPWSFX1";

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

fn run_pack_sfx(stub: &Path, dir: &Path, out: &Path, zip_out: Option<&Path>) -> Result<String, String> {
    let stub_bytes = fs::read(stub).map_err(|e| format!("read stub {}: {e}", stub.display()))?;
    if stub_bytes.is_empty() { return Err("SFX stub executable is empty".into()); }
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("readdir {}: {e}", dir.display()))? {
        let ent = entry.map_err(|e| format!("readdir entry: {e}"))?;
        let p = ent.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| format!("stat {}: {e}", p.display()))?;
        if meta.file_type().is_symlink() { return Err(format!("symlink rejected: {}", p.display())); }
        if !meta.is_file() { continue; }
        let name = ent.file_name().into_string().map_err(|_| "non-UTF-8 filename in dist dir")?;
        files.push((name, fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))?));
    }
    if files.is_empty() { return Err(format!("no regular files found in {}", dir.display())); }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
    let zip_bytes = write_store_zip_checked(&refs)?;
    if let Some(zp) = zip_out { write_bytes(zp, &zip_bytes)?; }
    let zip_hash = blake3_hash(&zip_bytes);
    let mut sfx = Vec::with_capacity(stub_bytes.len() + zip_bytes.len() + 56);
    sfx.extend_from_slice(&stub_bytes); sfx.extend_from_slice(&zip_bytes); sfx.extend_from_slice(&SFX_TRAILER_MAGIC);
    sfx.extend_from_slice(&(stub_bytes.len() as u64).to_le_bytes()); sfx.extend_from_slice(&(zip_bytes.len() as u64).to_le_bytes());
    sfx.extend_from_slice(&zip_hash);
    write_bytes(out, &sfx)?;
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
    let (mut seed, next_leaf) = load_keyfile(key)?;
    if (next_leaf as usize) >= MERKLE_LEAVES { seed.zeroize(); return Err(format!("PQ Merkle leaves exhausted (next_leaf={next_leaf} >= {MERKLE_LEAVES})")); }
    let sk = HybridSigningKey::from_seed(&seed);
    let base = base_url.trim_end_matches('/');
    let mut assets = Vec::with_capacity(asset_paths.len());
    for p in asset_paths {
        let name = p.file_name().and_then(|n| n.to_str()).ok_or("invalid asset filename")?.to_owned();
        let data = fs::read(p).map_err(|e| format!("read asset {}: {e}", p.display()))?;
        let (sha3_512, blake3) = compute_asset_digests(&data);
        assets.push(ReleaseAsset { name: name.clone(), url: format!("{base}/{name}"), size: data.len() as u64, sha3_512, blake3 });
    }
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let manifest = ReleaseManifest { version: ver, channel: channel.to_owned(), timestamp, assets, min_version: min_ver };
    let canonical = manifest.to_canonical_bytes().map_err(|e| format!("encode manifest: {e}"))?;
    let sig = sk.sign_with_leaf(next_leaf, &canonical).map_err(|e| format!("sign manifest: {e}"))?;
    let packed = pack_signed_manifest(&canonical, &sig).map_err(|e| format!("pack manifest: {e}"))?;
    verify_and_decode_manifest_offline(&packed, &UpdateTrustAnchor::new(sk.verifying_key(), min_ver))
        .map_err(|e| format!("self-verify failed: {e}"))?;
    write_bytes(out, &packed)?;
    let pk = sk.verifying_key().to_bytes();
    let res = save_keyfile(key, &seed, next_leaf + 1, &pk);
    seed.zeroize();
    res?;
    Ok(format!("Signed manifest v{ver} (leaf {next_leaf}/{MERKLE_LEAVES}, {} assets, {} bytes) -> {}\n  blake3: {}\n",
        manifest.assets.len(), packed.len(), out.display(), to_hex(&blake3_hash(&packed))))
}

fn load_keyfile(path: &Path) -> Result<([u8; 32], u8), String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read keyfile {}: {e}", path.display()))?;
    let parsed = (|| -> Result<([u8; 32], u8), String> {
        let hex = raw.split_once("\"seed_hex\"").and_then(|(_, r)| r.trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?.split_once('"')).map(|(v, _)| v).ok_or("keyfile missing seed_hex")?;
        if hex.len() != 64 { return Err("keyfile seed_hex must be 64 hex chars".into()); }
        let mut seed = [0u8; 32];
        for i in 0..32 { seed[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "invalid hex in seed_hex")?; }
        let leaf = raw.split_once("\"next_leaf\"").and_then(|(_, r)| {
            let t = r.trim_start().strip_prefix(':')?.trim_start();
            t[..t.bytes().take_while(|b| b.is_ascii_digit()).count()].parse::<u8>().ok()
        }).ok_or("keyfile missing next_leaf")?;
        Ok((seed, leaf))
    })();
    raw.into_bytes().zeroize();
    parsed
}

fn save_keyfile(path: &Path, seed: &[u8; 32], next_leaf: u8, pk: &[u8; HYBRID_PK_LEN]) -> Result<(), String> {
    let seed_hex = to_hex(seed);
    let json = format!("{{\"seed_hex\":\"{seed_hex}\",\"next_leaf\":{next_leaf},\"pubkey_hex\":\"{}\"}}\n", to_hex(pk));
    seed_hex.into_bytes().zeroize();
    if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) { fs::create_dir_all(p).map_err(|e| format!("mkdir {}: {e}", p.display()))?; }
    let mut opts = OpenOptions::new(); opts.write(true).create(true).truncate(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
    let res = opts.open(path).map_err(|e| format!("create {}: {e}", path.display())).and_then(|mut f| {
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| format!("chmod {}: {e}", path.display()))?; }
        f.write_all(json.as_bytes()).map_err(|e| format!("write {}: {e}", path.display()))
    });
    json.into_bytes().zeroize();
    res
}

fn write_bytes(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) { fs::create_dir_all(p).map_err(|e| format!("mkdir {}: {e}", p.display()))?; }
    fs::write(path, data).map_err(|e| format!("write {}: {e}", path.display()))
}
