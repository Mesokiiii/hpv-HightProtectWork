//! Zero-privilege, zero-alloc-per-packet in-memory `LoopbackTun` for unit & E2E tests.

use std::alloc::{alloc_zeroed, handle_alloc_error, Layout};
use std::sync::{Arc, Mutex};

use crate::net::tun::TunError;
use crate::runtime::pool::{PacketBuf, PACKET_BUF_CAP};

const LOOPBACK_SLOTS: usize = 64;

#[repr(C, align(64))]
struct PacketRing {
    head: usize,
    tail: usize,
    count: usize,
    lens: [u16; LOOPBACK_SLOTS],
    slots: [[u8; PACKET_BUF_CAP]; LOOPBACK_SLOTS],
}

impl PacketRing {
    fn new_boxed() -> Box<Self> {
        let layout = Layout::new::<Self>();
        // SAFETY: All-zero `PacketRing` is a valid empty ring.
        let raw = unsafe { alloc_zeroed(layout) as *mut Self };
        if raw.is_null() {
            handle_alloc_error(layout);
        }
        // SAFETY: Exclusively owned, zero-initialized, properly aligned.
        unsafe { Box::from_raw(raw) }
    }
}

/// In-memory TUN device backed by fixed-size cache-aligned rings (zero heap alloc/packet).
#[derive(Clone)]
pub struct LoopbackTun {
    tx: Arc<Mutex<Box<PacketRing>>>,
    rx: Arc<Mutex<Box<PacketRing>>>,
}

impl LoopbackTun {
    /// Single-ended loopback: packets sent with `send_packet` are read via `recv_packet`.
    pub fn new() -> Self {
        let ring = Arc::new(Mutex::new(PacketRing::new_boxed()));
        Self { tx: Arc::clone(&ring), rx: ring }
    }

    /// Full-duplex pair `(a, b)`: `a.send_packet` feeds `b.recv_packet` and vice versa.
    pub fn pair() -> (Self, Self) {
        let a_to_b = Arc::new(Mutex::new(PacketRing::new_boxed()));
        let b_to_a = Arc::new(Mutex::new(PacketRing::new_boxed()));
        (
            Self { tx: Arc::clone(&a_to_b), rx: Arc::clone(&b_to_a) },
            Self { tx: b_to_a, rx: a_to_b },
        )
    }

    /// Enqueue a raw IP packet into the transmit ring.
    pub fn send_packet(&self, pkt: &[u8]) -> Result<(), TunError> {
        if pkt.is_empty() || pkt.len() > PACKET_BUF_CAP {
            return Err(TunError::PacketTooLarge(pkt.len()));
        }
        let mut ring = self.tx.lock().map_err(|_| TunError::Closed)?;
        if ring.count == LOOPBACK_SLOTS {
            return Err(TunError::WouldBlock);
        }
        let tail = ring.tail;
        ring.slots[tail][..pkt.len()].copy_from_slice(pkt);
        ring.lens[tail] = pkt.len() as u16;
        ring.tail = (tail + 1) & (LOOPBACK_SLOTS - 1);
        ring.count += 1;
        Ok(())
    }

    /// Dequeue one raw IP packet into `dst` (returns `TunError::WouldBlock` if empty).
    pub fn recv_packet(&self, dst: &mut [u8]) -> Result<usize, TunError> {
        let mut ring = self.rx.lock().map_err(|_| TunError::Closed)?;
        if ring.count == 0 {
            return Err(TunError::WouldBlock);
        }
        let head = ring.head;
        let len = ring.lens[head] as usize;
        if dst.len() < len {
            return Err(TunError::BufferTooSmall { required: len, provided: dst.len() });
        }
        dst[..len].copy_from_slice(&ring.slots[head][..len]);
        ring.head = (head + 1) & (LOOPBACK_SLOTS - 1);
        ring.count -= 1;
        Ok(len)
    }

    /// Receive one packet directly into a `BufferPool` `PacketBuf`.
    pub fn recv_into_buf(&self, buf: &mut PacketBuf) -> Result<usize, TunError> {
        let n = self.recv_packet(buf.as_full_mut())?;
        buf.set_len(n);
        Ok(n)
    }

    /// Send a packet from a `BufferPool` `PacketBuf`.
    pub fn send_buf(&self, buf: &PacketBuf) -> Result<(), TunError> {
        self.send_packet(buf.as_slice())
    }

    /// Number of queued packets waiting in the receive ring.
    pub fn pending_rx(&self) -> usize {
        self.rx.lock().map(|r| r.count).unwrap_or(0)
    }

    /// Drop all queued packets in the receive ring.
    pub fn clear_rx(&self) {
        if let Ok(mut ring) = self.rx.lock() {
            ring.head = 0;
            ring.tail = 0;
            ring.count = 0;
        }
    }
}

impl Default for LoopbackTun {
    fn default() -> Self {
        Self::new()
    }
}
