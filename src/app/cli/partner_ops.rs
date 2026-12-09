//! Partner CLI operations: `keygen`, `encrypt-link`, `verify`, and bundle delegation.

use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::app::partner_boot::parse_and_verify_bootstrap;
use crate::crypto::hash::blake3::blake3_hash;
use crate::crypto::signatures::ed25519::Ed25519Secret;
use crate::lowlevel::memory::Zeroize;
use crate::os::win32::entropy::random_array;
use crate::protocol::partner::{
    client_tier_a_public, open_crypt1, seal_crypt1, tier_a::CRYPT1_PREFIX, Crypt1Payload, PolicyFlags, CLIENT_LINK_EPOCH,
};
use crate::protocol::sub::headers_meta::sanitize_provider_id;
use crate::protocol::sub::ssrf_guard::validate_public_https_url;
use crate::protocol::uri::encode_base64_url_nopad;

use super::partner_cmd::PartnerCmd;
use super::partner_pack::{self, json_esc, to_hex};

/// Executes a parsed [`PartnerCmd`] and returns formatted text or JSON output.
pub fn run_partner_cmd(cmd: PartnerCmd) -> Result<String, String> {
    match cmd {
        PartnerCmd::Keygen { provider_id, out_dir, json } => run_keygen(&provider_id, &out_dir, json),
        PartnerCmd::EncryptLink { key_path, url, mirrors, policy, expire_secs, title, provider_id, invite, inline_pk, json } =>
            run_encrypt_link(&key_path, url, mirrors, &policy, expire_secs, title, provider_id, invite, inline_pk, json),
        PartnerCmd::Verify { input, json } => run_verify(&input, json),
        PartnerCmd::PackTheme { key_path, theme_id, src_dir, out_path, json } => partner_pack::run_pack_theme(&key_path, &theme_id, &src_dir, &out_path, json),
        PartnerCmd::PackRouting { key_path, in_path, out_path, json } => partner_pack::run_pack_routing(&key_path, &in_path, &out_path, json),
        PartnerCmd::BuildBundle { bootstrap_path, release_dir, out_zip, json } => partner_pack::run_build_bundle(&bootstrap_path, &release_dir, &out_zip, json),
    }
}

fn run_keygen(provider_id: &str, out_dir: &Path, json: bool) -> Result<String, String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let pid = sanitize_provider_id(provider_id).ok_or("invalid provider_id (printable ASCII, 1..=128)")?;
    let mut seed = random_array::<32>().map_err(|e| format!("CSPRNG error: {e}"))?;
    let pk = Ed25519Secret::from_seed(&seed).public_key();
    let pk_b64 = encode_base64_url_nopad(pk.as_bytes());
    let header = format!("X-HPW-Provider-PubKey: ed25519:{pk_b64}");
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
    let (key_path, pub_path) = (out_dir.join("provider.key.hex"), out_dir.join("provider.pub.json"));
    let mut key_buf = [0u8; 65];
    for (i, &b) in seed.iter().enumerate() { key_buf[i * 2] = HEX[(b >> 4) as usize]; key_buf[i * 2 + 1] = HEX[(b & 0x0F) as usize]; }
    key_buf[64] = b'\n'; seed.zeroize();
    let wres = write_secret_file(&key_path, &key_buf); key_buf.zeroize(); wres?;
    let pub_json = format!(
        "{{\n  \"provider_id\": \"{}\",\n  \"ed25519_pk_b64url\": \"{pk_b64}\",\n  \"ed25519_pk_hex\": \"{}\",\n  \"X-HPW-Provider-PubKey\": \"ed25519:{pk_b64}\"\n}}\n",
        json_esc(&pid), to_hex(pk.as_bytes())
    );
    fs::write(&pub_path, &pub_json).map_err(|e| format!("write {}: {e}", pub_path.display()))?;
    Ok(if json {
        format!("{{\"provider_id\":\"{}\",\"key_path\":\"{}\",\"pub_path\":\"{}\",\"ed25519_pk_b64url\":\"{pk_b64}\",\"header\":\"{}\"}}\n",
            json_esc(&pid), json_esc(&key_path.display().to_string()), json_esc(&pub_path.display().to_string()), json_esc(&header))
    } else {
        format!("Generated Ed25519 keypair for '{pid}':\n  secret key : {}\n  public json: {}\n  header     : {header}\n", key_path.display(), pub_path.display())
    })
}

#[allow(clippy::too_many_arguments)]
fn run_encrypt_link(
    key_path: &Path, url: String, mirrors: Vec<String>, policy_spec: &str, expire_secs: u64,
    title: Option<String>, provider_id: Option<String>, invite: Option<String>, inline_pk: bool, json: bool,
) -> Result<String, String> {
    let url = validate_public_https_url(&url)?;
    let mirrors = mirrors.iter().map(|m| validate_public_https_url(m)).collect::<Result<Vec<_>, _>>()?;
    let sk = load_ed25519_key(key_path)?;
    let policy = PolicyFlags::parse_csv(policy_spec)?;
    let rcpt_pk = client_tier_a_public(CLIENT_LINK_EPOCH).ok_or("missing client Tier A epoch key")?;
    let expires_at = if expire_secs == 0 { 0 } else { unix_now().saturating_add(expire_secs) };
    let payload = Crypt1Payload {
        primary_url: url, mirrors, invite_token: invite, provider_id, profile_title: title,
        theme_blake3: None, routing_blake3: None, manifest_url: None, hwid_salt: None,
        policy, provider_pk: sk.public_key().0, expires_at, epoch: CLIENT_LINK_EPOCH,
    };
    let uri = seal_crypt1(&payload, &sk, &rcpt_pk, inline_pk)?;
    let (len, qr_ok) = (uri.len(), uri.len() <= 512);
    Ok(if json {
        format!("{{\"uri\":\"{}\",\"length\":{len},\"qr_fit\":{qr_ok},\"expires_at\":{expires_at},\"epoch\":{CLIENT_LINK_EPOCH}}}\n", json_esc(&uri))
    } else {
        let qr = if qr_ok { "<= 512 chars OK" } else { "> 512 chars WARNING" };
        format!("{uri}\nlength: {len} chars | QR fit: {qr} | expires_at: {expires_at}\n")
    })
}

fn run_verify(input: &str, json: bool) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.starts_with(CRYPT1_PREFIX) {
        let p = open_crypt1(trimmed, unix_now(), None)?;
        let fp = to_hex(&blake3_hash(&p.provider_pk)[..8]);
        let flags = p.policy.to_names().join(",");
        return Ok(if json {
            format!("{{\"kind\":\"crypt1\",\"signature\":\"valid\",\"primary_url\":\"{}\",\"mirrors\":{},\"policy\":\"{}\",\"expires_at\":{},\"provider_pk_fp\":\"{fp}\"}}\n",
                json_esc(&p.primary_url), p.mirrors.len(), json_esc(&flags), p.expires_at)
        } else {
            format!("Crypt1 OK (Ed25519 + ChaCha20-Poly1305 valid):\n  primary_url : {}\n  mirrors     : {}\n  policy      : {flags}\n  expires_at  : {}\n  provider_fp : blake3:{fp}\n",
                p.primary_url, p.mirrors.len(), p.expires_at)
        });
    }
    let b = parse_and_verify_bootstrap(&read_regular_bounded(Path::new(trimmed), 8192)?)?;
    let fp = to_hex(&blake3_hash(&b.provider_pk)[..8]);
    Ok(if json {
        format!("{{\"kind\":\"bootstrap\",\"signature\":\"valid\",\"provider_id\":\"{}\",\"brand_name\":\"{}\",\"issued_at\":{},\"provider_pk_fp\":\"{fp}\"}}\n",
            json_esc(&b.provider_id), json_esc(&b.brand_name), b.issued_at)
    } else {
        format!("Bootstrap OK (Ed25519 partner_sig valid):\n  brand_name  : {}\n  provider_id : {}\n  issued_at   : {}\n  provider_fp : blake3:{fp}\n",
            b.brand_name, b.provider_id, b.issued_at)
    })
}

pub(super) fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() { return Err(format!("symlink or non-regular file rejected: {}", path.display())); }
    let mut buf = Vec::new();
    fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?
        .take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() > max_bytes { return Err(format!("file exceeds {max_bytes} bytes: {}", path.display())); }
    Ok(buf)
}

pub(super) fn load_ed25519_key(path: &Path) -> Result<Ed25519Secret, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read key {}: {e}", path.display()))?;
    let parsed = (|| -> Result<[u8; 32], String> {
        let t = raw.trim();
        let s = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
        if s.len() != 64 { return Err("Ed25519 seed key must be 64 hex chars (32 bytes)".into()); }
        let mut seed = [0u8; 32];
        for i in 0..32 { seed[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| "invalid hex in key")?; }
        Ok(seed)
    })();
    raw.into_bytes().zeroize();
    let mut seed = parsed?; let sk = Ed25519Secret::from_seed(&seed); seed.zeroize();
    Ok(sk)
}

fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new(); opts.write(true).create(true).truncate(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
    let mut f = opts.open(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| format!("chmod {}: {e}", path.display()))?; }
    f.write_all(data).map_err(|e| format!("write {}: {e}", path.display()))
}

#[inline] fn unix_now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) }
