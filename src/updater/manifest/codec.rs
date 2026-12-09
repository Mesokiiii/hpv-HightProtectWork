//! Deterministic domain-separated binary codec for `ReleaseManifest`.

use crate::updater::error::UpdateError;
use crate::updater::manifest::format::{
    ReleaseAsset, ReleaseManifest, SemVer, MAX_ASSETS, MAX_ASSET_NAME_LEN, MAX_CHANNEL_LEN,
    MAX_URL_LEN,
};

/// Domain-separated magic header and schema version (`new_hpw` updater v1).
pub const MANIFEST_MAGIC: [u8; 8] = *b"NHPWUPD1";
/// Maximum accepted canonical manifest byte length (256 KiB).
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// Encodes a validated `ReleaseManifest` into unambiguous little-endian canonical bytes.
pub fn encode_manifest(m: &ReleaseManifest) -> Result<Vec<u8>, UpdateError> {
    m.validate()?;
    let mut out = Vec::with_capacity(64 + m.assets.len() * 160);
    out.extend_from_slice(&MANIFEST_MAGIC);
    put_semver(&mut out, m.version);
    put_semver(&mut out, m.min_version);
    out.extend_from_slice(&m.timestamp.to_le_bytes());
    put_str(&mut out, &m.channel)?;
    out.extend_from_slice(&(m.assets.len() as u16).to_le_bytes());
    for asset in &m.assets {
        put_str(&mut out, &asset.name)?;
        put_str(&mut out, &asset.url)?;
        out.extend_from_slice(&asset.size.to_le_bytes());
        out.extend_from_slice(&asset.sha3_512);
        out.extend_from_slice(&asset.blake3);
    }
    if out.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::InvalidManifest("encoded manifest exceeds limit"));
    }
    Ok(out)
}

/// Decodes canonical manifest bytes with strict bounds and zero trailing data.
pub fn decode_manifest(bytes: &[u8]) -> Result<ReleaseManifest, UpdateError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::InvalidManifest("manifest exceeds size cap"));
    }
    let mut cur = Cursor { buf: bytes, pos: 0 };
    if cur.take_array::<8>()? != MANIFEST_MAGIC {
        return Err(UpdateError::InvalidManifest("bad manifest magic header"));
    }
    let version = take_semver(&mut cur)?;
    let min_version = take_semver(&mut cur)?;
    let timestamp = u64::from_le_bytes(cur.take_array::<8>()?);
    let channel = cur.take_string(MAX_CHANNEL_LEN)?;
    let count = u16::from_le_bytes(cur.take_array::<2>()?) as usize;
    if count > MAX_ASSETS {
        return Err(UpdateError::InvalidManifest("asset count exceeds limit"));
    }
    let mut assets = Vec::with_capacity(count);
    for _ in 0..count {
        let name = cur.take_string(MAX_ASSET_NAME_LEN)?;
        let url = cur.take_string(MAX_URL_LEN)?;
        let size = u64::from_le_bytes(cur.take_array::<8>()?);
        let sha3_512 = cur.take_array::<64>()?;
        let blake3 = cur.take_array::<32>()?;
        assets.push(ReleaseAsset { name, url, size, sha3_512, blake3 });
    }
    if cur.pos != cur.buf.len() {
        return Err(UpdateError::InvalidManifest("unexpected trailing bytes"));
    }
    let manifest = ReleaseManifest { version, channel, timestamp, assets, min_version };
    manifest.validate()?;
    Ok(manifest)
}

#[inline]
fn put_semver(out: &mut Vec<u8>, v: SemVer) {
    out.extend_from_slice(&v.0.to_le_bytes());
    out.extend_from_slice(&v.1.to_le_bytes());
    out.extend_from_slice(&v.2.to_le_bytes());
}

#[inline]
fn take_semver(cur: &mut Cursor<'_>) -> Result<SemVer, UpdateError> {
    Ok(SemVer(
        u16::from_le_bytes(cur.take_array::<2>()?),
        u16::from_le_bytes(cur.take_array::<2>()?),
        u16::from_le_bytes(cur.take_array::<2>()?),
    ))
}

#[inline]
fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), UpdateError> {
    let len = u16::try_from(s.len()).map_err(|_| UpdateError::InvalidManifest("string overflow"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    fn take_slice(&mut self, len: usize) -> Result<&'a [u8], UpdateError> {
        let end = self.pos.checked_add(len).ok_or(UpdateError::InvalidManifest("overflow"))?;
        if end > self.buf.len() {
            return Err(UpdateError::InvalidManifest("truncated manifest"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], UpdateError> {
        let mut arr = [0u8; N];
        arr.copy_from_slice(self.take_slice(N)?);
        Ok(arr)
    }

    fn take_string(&mut self, max_len: usize) -> Result<String, UpdateError> {
        let len = u16::from_le_bytes(self.take_array::<2>()?) as usize;
        if len == 0 || len > max_len {
            return Err(UpdateError::InvalidManifest("string length out of bounds"));
        }
        let s = core::str::from_utf8(self.take_slice(len)?)
            .map_err(|_| UpdateError::InvalidManifest("non-UTF8 manifest string"))?;
        Ok(s.to_owned())
    }
}
