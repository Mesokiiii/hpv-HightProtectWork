//! Binary plaintext codec and validation helpers for Tier A `newhpw://crypt1/` payloads.

use crate::lowlevel::memory::Zeroize;
use crate::protocol::sub::headers_meta::is_unsafe_text_char;
use crate::protocol::sub::ssrf_guard::validate_public_https_url;

use super::tier_a::Crypt1Payload;

pub(super) const MAX_PLAIN: usize = 16 * 1024;
const MAX_MIRRORS: usize = 4;

fn put_s(dst: &mut Vec<u8>, s: &str) -> Result<(), String> {
    dst.extend_from_slice(&u16::try_from(s.len()).map_err(|_| "field too long")?.to_le_bytes());
    dst.extend_from_slice(s.as_bytes());
    Ok(())
}

fn get_s(src: &[u8], pos: &mut usize) -> Result<String, String> {
    let h = src.get(*pos..*pos + 2).ok_or("truncated str len")?;
    let n = u16::from_le_bytes([h[0], h[1]]) as usize;
    let b = src.get(*pos + 2..*pos + 2 + n).ok_or("truncated str")?;
    *pos += 2 + n;
    core::str::from_utf8(b).map(str::to_owned).map_err(|_| "bad utf8".into())
}

fn opt_s(m: u8, bit: u8, s: &[u8], p: &mut usize) -> Result<Option<String>, String> {
    if m & bit != 0 { Ok(Some(get_s(s, p)?)) } else { Ok(None) }
}

fn opt_fix<const N: usize>(m: u8, bit: u8, s: &[u8], p: &mut usize) -> Result<Option<[u8; N]>, String> {
    if m & bit == 0 { return Ok(None); }
    let sl = s.get(*p..*p + N).ok_or("truncated fixed field")?;
    *p += N;
    Ok(Some(sl.try_into().unwrap()))
}

fn check_clean_text(opt: &Option<String>, name: &str) -> Result<(), String> {
    if let Some(s) = opt {
        if s.chars().any(is_unsafe_text_char) {
            return Err(format!("control or BiDi char in {name}"));
        }
    }
    Ok(())
}

pub(super) fn validate_payload(p: &Crypt1Payload) -> Result<(), String> {
    validate_public_https_url(&p.primary_url).map_err(|e| format!("invalid primary_url: {e}"))?;
    if p.mirrors.len() > MAX_MIRRORS {
        return Err("crypt1 exceeds 4 mirrors".into());
    }
    for m in &p.mirrors {
        validate_public_https_url(m).map_err(|e| format!("invalid mirror URL: {e}"))?;
    }
    if let Some(ref mu) = p.manifest_url {
        validate_public_https_url(mu).map_err(|e| format!("invalid manifest_url: {e}"))?;
    }
    check_clean_text(&p.invite_token, "invite_token")?;
    check_clean_text(&p.provider_id, "provider_id")?;
    check_clean_text(&p.profile_title, "profile_title")?;
    Ok(())
}

pub(super) fn encode_plain(p: &Crypt1Payload) -> Result<Vec<u8>, String> {
    validate_payload(p)?;
    let mut b = Vec::with_capacity(p.primary_url.len() + 64);
    put_s(&mut b, &p.primary_url)?;
    b.push(p.mirrors.len() as u8);
    for m in &p.mirrors { put_s(&mut b, m)?; }
    let mask = (p.invite_token.is_some() as u8)
        | ((p.provider_id.is_some() as u8) << 1)
        | ((p.profile_title.is_some() as u8) << 2)
        | ((p.theme_blake3.is_some() as u8) << 3)
        | ((p.routing_blake3.is_some() as u8) << 4)
        | ((p.manifest_url.is_some() as u8) << 5)
        | ((p.hwid_salt.is_some() as u8) << 6);
    b.push(mask);
    for o in [&p.invite_token, &p.provider_id, &p.profile_title] {
        if let Some(v) = o { put_s(&mut b, v)?; }
    }
    for o in [p.theme_blake3, p.routing_blake3] {
        if let Some(v) = o { b.extend_from_slice(&v); }
    }
    if let Some(ref v) = p.manifest_url { put_s(&mut b, v)?; }
    if let Some(v) = p.hwid_salt { b.extend_from_slice(&v); }
    if b.len() > MAX_PLAIN {
        b.zeroize();
        return Err("crypt1 plaintext exceeds 16 KiB".into());
    }
    Ok(b)
}

pub(super) fn decode_plain(
    p: &[u8],
    policy: super::policy::PolicyFlags,
    provider_pk: [u8; 32],
    expires_at: u64,
    epoch: u16,
) -> Result<Crypt1Payload, String> {
    let mut pos = 0usize;
    let primary_url = get_s(p, &mut pos)?;
    let mc = *p.get(pos).ok_or("truncated mirrors")? as usize;
    pos += 1;
    if mc > MAX_MIRRORS {
        return Err("crypt1 exceeds 4 mirrors".into());
    }
    let mut mirrors = Vec::with_capacity(mc);
    for _ in 0..mc { mirrors.push(get_s(p, &mut pos)?); }
    let m = *p.get(pos).ok_or("truncated mask")?;
    pos += 1;
    if (m & 0x80) != 0 { return Err("unknown crypt1 mask bit".into()); }
    let invite_token = opt_s(m, 1, p, &mut pos)?;
    let provider_id = opt_s(m, 2, p, &mut pos)?;
    let profile_title = opt_s(m, 4, p, &mut pos)?;
    let theme_blake3 = opt_fix::<32>(m, 8, p, &mut pos)?;
    let routing_blake3 = opt_fix::<32>(m, 16, p, &mut pos)?;
    let manifest_url = opt_s(m, 32, p, &mut pos)?;
    let hwid_salt = opt_fix::<16>(m, 64, p, &mut pos)?;
    if pos != p.len() { return Err("trailing crypt1 bytes".into()); }
    let out = Crypt1Payload {
        primary_url, mirrors, invite_token, provider_id, profile_title,
        theme_blake3, routing_blake3, manifest_url, hwid_salt,
        policy, provider_pk, expires_at, epoch,
    };
    validate_payload(&out)?;
    Ok(out)
}
