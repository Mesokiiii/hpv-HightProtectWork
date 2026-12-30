//! 5-tuple NAT flow key with Wyhash bit-mixing and cache-line-aligned slot layout.

/// Wyhash mixing constants (odd, high-entropy bit-mixing primes).
const WY_S0: u64 = 0xa076_1d64_78bd_642f;
const WY_S1: u64 = 0xe703_7ed1_a0b4_28db;
const WY_S2: u64 = 0x8ebc_6af0_9c88_c6e3;

/// Branchless 128-bit Wyhash multiply-xor-fold mixer.
#[inline(always)]
const fn wymix(a: u64, b: u64) -> u64 {
    let prod = (a as u128).wrapping_mul(b as u128);
    (prod as u64) ^ ((prod >> 64) as u64)
}

/// IPv4 5-tuple identifying a unidirectional NAT flow.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct FlowKey {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
}

impl FlowKey {
    pub const ZERO: Self = Self {
        src_ip: 0,
        dst_ip: 0,
        src_port: 0,
        dst_port: 0,
        proto: 0,
    };

    #[inline(always)]
    pub const fn new(
        src_ip: u32,
        dst_ip: u32,
        src_port: u16,
        dst_port: u16,
        proto: u8,
    ) -> Self {
        Self { src_ip, dst_ip, src_port, dst_port, proto }
    }

    /// Fast branchless Wyhash multiplicative bit-mix across all 104 bits of the 5-tuple.
    #[inline(always)]
    pub const fn hash_u64(&self) -> u64 {
        self.hash_u64_seeded(0)
    }

    /// Seeded branchless Wyhash bit-mix across all 104 bits (resists hash-collision DoS).
    #[inline(always)]
    pub const fn hash_u64_seeded(&self, seed: u64) -> u64 {
        let lo = ((self.src_ip as u64) << 32) | (self.dst_ip as u64);
        let hi = ((self.src_port as u64) << 24)
            | ((self.dst_port as u64) << 8)
            | (self.proto as u64);
        let s0 = WY_S0 ^ seed;
        let s1 = WY_S1 ^ seed.rotate_left(17);
        let m0 = wymix(lo ^ s0, hi ^ s1);
        wymix(m0 ^ WY_S2, lo ^ hi ^ s0)
    }
}

/// Per-flow NAT translation record (48 bytes, zero heap indirection).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FlowEntry {
    pub last_seen_ms: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub key: FlowKey,
    pub nat_port: u16,
    pub route_action: u8,
}

impl FlowEntry {
    pub const ZERO: Self = Self {
        last_seen_ms: 0,
        bytes_tx: 0,
        bytes_rx: 0,
        key: FlowKey::ZERO,
        nat_port: 0,
        route_action: 0,
    };
}

/// Single 64-byte cache-line-aligned Robin-Hood hash slot.
#[repr(C, align(64))]
#[derive(Copy, Clone)]
pub(crate) struct NatSlot {
    pub(crate) entry: FlowEntry,
    pub(crate) hash: u64,
    pub(crate) psl: u16,
    pub(crate) occupied: bool,
}

impl NatSlot {
    pub(crate) const EMPTY: Self = Self {
        entry: FlowEntry::ZERO,
        hash: 0,
        psl: 0,
        occupied: false,
    };
}

const _: () = assert!(core::mem::size_of::<NatSlot>() == 64);
