//! RFC 1929 SOCKS5 username/password authentication with constant-time compare & zeroize.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

use crate::net::proxy::error::ProxyError;

pub const RFC1929_VER: u8 = 0x01;
pub const AUTH_STATUS_OK: u8 = 0x00;
pub const AUTH_STATUS_FAIL: u8 = 0x01;

const MAX_CRED_LEN: usize = 255;

/// Fixed-size zeroized SOCKS5 RFC 1929 credentials (zero heap allocation).
pub struct Socks5Credentials {
    user: [u8; MAX_CRED_LEN],
    user_len: u8,
    pass: [u8; MAX_CRED_LEN],
    pass_len: u8,
}

impl Socks5Credentials {
    /// Creates validated RFC 1929 credentials (1..=255 bytes each).
    pub fn new(user: impl AsRef<[u8]>, pass: impl AsRef<[u8]>) -> Result<Self, ProxyError> {
        let u = user.as_ref();
        let p = pass.as_ref();
        if u.is_empty() || u.len() > MAX_CRED_LEN || p.is_empty() || p.len() > MAX_CRED_LEN {
            return Err(ProxyError::MalformedRequest);
        }
        let mut creds = Self {
            user: [0u8; MAX_CRED_LEN],
            user_len: u.len() as u8,
            pass: [0u8; MAX_CRED_LEN],
            pass_len: p.len() as u8,
        };
        creds.user[..u.len()].copy_from_slice(u);
        creds.pass[..p.len()].copy_from_slice(p);
        Ok(creds)
    }

    /// Verifies fixed-size zero-padded candidate buffers in strict constant time.
    #[inline]
    pub fn verify_padded(
        &self,
        user_buf: &[u8; MAX_CRED_LEN],
        user_len: u8,
        pass_buf: &[u8; MAX_CRED_LEN],
        pass_len: u8,
    ) -> bool {
        let mut diff: u8 = (self.user_len ^ user_len) | (self.pass_len ^ pass_len);
        for i in 0..MAX_CRED_LEN {
            diff |= self.user[i] ^ user_buf[i];
            diff |= self.pass[i] ^ pass_buf[i];
        }
        core::hint::black_box(diff) == 0
    }

    /// Convenience constant-time verifier for arbitrary byte slices.
    pub fn verify(&self, user: &[u8], pass: &[u8]) -> bool {
        let mut ubuf = ZeroizeBuf([0u8; MAX_CRED_LEN]);
        let mut pbuf = ZeroizeBuf([0u8; MAX_CRED_LEN]);
        let ulen_ok = user.len() <= MAX_CRED_LEN;
        let plen_ok = pass.len() <= MAX_CRED_LEN;
        let uc = user.len().min(MAX_CRED_LEN);
        let pc = pass.len().min(MAX_CRED_LEN);
        ubuf.0[..uc].copy_from_slice(&user[..uc]);
        pbuf.0[..pc].copy_from_slice(&pass[..pc]);
        let matched = self.verify_padded(&ubuf.0, uc as u8, &pbuf.0, pc as u8);
        matched & ulen_ok & plen_ok
    }
}

impl Drop for Socks5Credentials {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.user);
        zeroize_bytes(&mut self.pass);
        unsafe {
            ptr::write_volatile(&mut self.user_len, 0);
            ptr::write_volatile(&mut self.pass_len, 0);
        }
        compiler_fence(Ordering::SeqCst);
    }
}

struct ZeroizeBuf([u8; MAX_CRED_LEN]);
impl Drop for ZeroizeBuf {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Runs server-side RFC 1929 username/password subnegotiation on `stream`.
pub fn negotiate_user_pass(
    stream: &mut TcpStream,
    creds: &Socks5Credentials,
) -> Result<(), ProxyError> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr)?;
    if hdr[0] != RFC1929_VER {
        let _ = stream.write_all(&[RFC1929_VER, AUTH_STATUS_FAIL]);
        return Err(ProxyError::InvalidVersion(hdr[0]));
    }
    let ulen = hdr[1] as usize;
    let mut ubuf = ZeroizeBuf([0u8; MAX_CRED_LEN]);
    if ulen > 0 {
        stream.read_exact(&mut ubuf.0[..ulen])?;
    }
    let mut plen_byte = [0u8; 1];
    stream.read_exact(&mut plen_byte)?;
    let plen = plen_byte[0] as usize;
    let mut pbuf = ZeroizeBuf([0u8; MAX_CRED_LEN]);
    if plen > 0 {
        stream.read_exact(&mut pbuf.0[..plen])?;
    }
    let ok = creds.verify_padded(&ubuf.0, ulen as u8, &pbuf.0, plen as u8);
    drop(ubuf);
    drop(pbuf);

    if ok {
        stream.write_all(&[RFC1929_VER, AUTH_STATUS_OK])?;
        stream.flush()?;
        Ok(())
    } else {
        let _ = stream.write_all(&[RFC1929_VER, AUTH_STATUS_FAIL]);
        let _ = stream.flush();
        Err(ProxyError::AuthFailed)
    }
}

/// Volatile zeroization with compiler fence to prevent dead-store elimination.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}
