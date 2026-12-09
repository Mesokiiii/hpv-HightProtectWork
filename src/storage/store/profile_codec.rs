//! Binary serialization codec for `ServerProfile` WAL records.

use crate::protocol::{ProxyKind, ServerProfile};
use crate::storage::format::codec::{put_str, put_u16, put_u32};
use crate::storage::format::reader::Reader;
use crate::storage::StorageError;

const PROFILE_SCHEMA_V1: u8 = 1;
const MAX_EXTRA_PARAMS: usize = 256;

/// Encodes a [`ServerProfile`] into a compact little-endian WAL payload.
pub fn encode_profile(p: &ServerProfile) -> Result<Vec<u8>, StorageError> {
    if p.extra_params.len() > MAX_EXTRA_PARAMS {
        return Err(StorageError::InvalidFormat("too many extra_params"));
    }
    let mut out = Vec::with_capacity(256);
    out.push(PROFILE_SCHEMA_V1);
    out.push(kind_to_u8(p.kind));
    put_u16(&mut out, p.port);
    put_str(&mut out, &p.id);
    put_str(&mut out, &p.name);
    put_str(&mut out, &p.host);
    put_str(&mut out, &p.uuid_or_user);
    put_str(&mut out, &p.secret);
    put_str(&mut out, &p.sni);
    put_str(&mut out, &p.pbk);
    put_str(&mut out, &p.sid);
    put_str(&mut out, &p.fp);
    put_str(&mut out, &p.network);
    put_str(&mut out, &p.security);
    put_str(&mut out, &p.path);
    put_str(&mut out, &p.alpn);
    put_u32(&mut out, p.extra_params.len() as u32);
    for (k, v) in &p.extra_params {
        put_str(&mut out, k);
        put_str(&mut out, v);
    }
    Ok(out)
}

/// Decodes a [`ServerProfile`] from a binary WAL payload.
pub fn decode_profile(bytes: &[u8]) -> Result<ServerProfile, StorageError> {
    let mut r = Reader::new(bytes);
    if r.get_u8()? != PROFILE_SCHEMA_V1 {
        return Err(StorageError::InvalidFormat("unsupported profile schema"));
    }
    let kind = u8_to_kind(r.get_u8()?)?;
    let port = r.get_u16()?;
    let id = r.get_str()?;
    let name = r.get_str()?;
    let host = r.get_str()?;
    let uuid_or_user = r.get_str()?;
    let secret = r.get_str()?;
    let sni = r.get_str()?;
    let pbk = r.get_str()?;
    let sid = r.get_str()?;
    let fp = r.get_str()?;
    let network = r.get_str()?;
    let security = r.get_str()?;
    let path = r.get_str()?;
    let alpn = r.get_str()?;
    let extra_len = r.get_u32()? as usize;
    if extra_len > MAX_EXTRA_PARAMS {
        return Err(StorageError::InvalidFormat("extra_params exceeds cap"));
    }
    let mut extra_params = Vec::with_capacity(extra_len);
    for _ in 0..extra_len {
        let k = r.get_str()?;
        let v = r.get_str()?;
        extra_params.push((k, v));
    }
    if r.remaining() != 0 {
        return Err(StorageError::InvalidFormat("trailing profile bytes"));
    }
    Ok(ServerProfile {
        id,
        name,
        kind,
        host,
        port,
        uuid_or_user,
        secret,
        sni,
        pbk,
        sid,
        fp,
        network,
        security,
        path,
        alpn,
        extra_params,
    })
}

const fn kind_to_u8(kind: ProxyKind) -> u8 {
    match kind {
        ProxyKind::Vless => 1,
        ProxyKind::Vmess => 2,
        ProxyKind::Trojan => 3,
        ProxyKind::Shadowsocks => 4,
        ProxyKind::WireGuard => 5,
        ProxyKind::Hysteria2 => 6,
        ProxyKind::PqNative => 7,
        ProxyKind::XrayJson => 8,
    }
}

fn u8_to_kind(tag: u8) -> Result<ProxyKind, StorageError> {
    match tag {
        1 => Ok(ProxyKind::Vless),
        2 => Ok(ProxyKind::Vmess),
        3 => Ok(ProxyKind::Trojan),
        4 => Ok(ProxyKind::Shadowsocks),
        5 => Ok(ProxyKind::WireGuard),
        6 => Ok(ProxyKind::Hysteria2),
        7 => Ok(ProxyKind::PqNative),
        8 => Ok(ProxyKind::XrayJson),
        _ => Err(StorageError::InvalidFormat("unknown ProxyKind tag")),
    }
}
