//! Safe Wintun packet ring send/recv wrappers with zero-copy RAII guard.

use core::ops::Deref;
use core::slice;

use super::adapter::WintunSession;
use super::ffi::{ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, WINTUN_MAX_IP_PACKET_SIZE};
pub use super::loopback::LoopbackTun;
use crate::net::tun::TunError;
use crate::os::win32::Win32Error;
use crate::runtime::pool::PacketBuf;

/// Zero-copy RAII view into a Wintun receive-ring packet (releases ring slot on `Drop`).
pub struct ReceivedPacket<'a> {
    session: &'a WintunSession,
    ptr: *const u8,
    len: usize,
}

impl Deref for ReceivedPacket<'_> {
    type Target = [u8];

    #[inline(always)]
    fn deref(&self) -> &[u8] {
        // SAFETY: Wintun guarantees `ptr` stays valid for `len` bytes until released.
        unsafe { slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for ReceivedPacket<'_> {
    fn drop(&mut self) {
        // SAFETY: Matches the exact pointer returned by `WintunReceivePacket`.
        unsafe {
            (self.session.lib().api().release_receive_packet)(
                self.session.raw_handle(),
                self.ptr,
            );
        }
    }
}

impl WintunSession {
    /// Non-blocking zero-copy receive directly from the Wintun ring.
    pub fn try_recv_zero_copy(&self) -> Result<ReceivedPacket<'_>, TunError> {
        let mut size: u32 = 0;
        // SAFETY: Valid active session handle and writable `u32` output pointer.
        let ptr = unsafe {
            (self.lib().api().receive_packet)(self.raw_handle(), &mut size)
        };
        if ptr.is_null() {
            let err = Win32Error::last_error().code();
            return if err == ERROR_NO_MORE_ITEMS {
                Err(TunError::WouldBlock)
            } else {
                Err(TunError::Closed)
            };
        }
        let pkt_len = size as usize;
        if pkt_len == 0 || pkt_len > WINTUN_MAX_IP_PACKET_SIZE {
            // SAFETY: Matches pointer returned by `WintunReceivePacket`; release slot before returning error.
            unsafe {
                (self.lib().api().release_receive_packet)(self.raw_handle(), ptr);
            }
            return Err(TunError::PacketTooLarge(pkt_len));
        }
        Ok(ReceivedPacket { session: self, ptr, len: pkt_len })
    }

    /// Receive one IP packet into `dst` and immediately release the Wintun ring slot.
    pub fn recv_packet(&self, dst: &mut [u8]) -> Result<usize, TunError> {
        let pkt = self.try_recv_zero_copy()?;
        if pkt.len() > dst.len() {
            return Err(TunError::BufferTooSmall {
                required: pkt.len(),
                provided: dst.len(),
            });
        }
        dst[..pkt.len()].copy_from_slice(&pkt);
        Ok(pkt.len())
    }

    /// Receive one IP packet directly into a pooled `PacketBuf` from `BufferPool`.
    pub fn recv_into_buf(&self, buf: &mut PacketBuf) -> Result<usize, TunError> {
        let n = self.recv_packet(buf.as_full_mut())?;
        buf.set_len(n);
        Ok(n)
    }

    /// Allocate a send slot in the Wintun ring, copy `pkt`, and submit it to the kernel.
    pub fn send_packet(&self, pkt: &[u8]) -> Result<(), TunError> {
        if pkt.is_empty() || pkt.len() > WINTUN_MAX_IP_PACKET_SIZE {
            return Err(TunError::PacketTooLarge(pkt.len()));
        }
        // SAFETY: Valid active session handle and non-zero bounded length.
        let buf = unsafe {
            (self.lib().api().allocate_send_packet)(self.raw_handle(), pkt.len() as u32)
        };
        if buf.is_null() {
            let err = Win32Error::last_error().code();
            return if err == ERROR_BUFFER_OVERFLOW {
                Err(TunError::WouldBlock)
            } else {
                Err(TunError::Closed)
            };
        }
        // SAFETY: `buf` is valid for `pkt.len()` writable bytes until `WintunSendPacket`.
        unsafe {
            core::ptr::copy_nonoverlapping(pkt.as_ptr(), buf, pkt.len());
            (self.lib().api().send_packet)(self.raw_handle(), buf);
        }
        Ok(())
    }
}
