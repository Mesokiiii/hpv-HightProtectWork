//! 4-block (64-byte) parallel constant-time Poly1305 kernel (radix-2^44/44/42).
//!
//! Evaluates `H_new = ((H + m0)*r^4 + m1*r^3 + m2*r^2 + m3*r) mod (2^130 - 5)` using
//! independent `u128` accumulation into `(d0, d1, d2)` before one carry-reduction per 64 bytes.

use crate::lowlevel::bits::endian::load_u64_le;
use crate::lowlevel::memory::zeroize::Zeroize;

pub(super) const MASK44: u64 = 0x0fff_ffff_ffff;
pub(super) const MASK42: u64 = 0x03ff_ffff_ffff;
pub(super) const HIBIT: u64 = 1u64 << 40;

/// One precomputed power `r^k mod (2^130 - 5)` and its `20 * r_{1,2}` reduction multipliers.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct PolyPower {
    pub(super) r: [u64; 3],
    pub(super) s: [u64; 2],
}

impl PolyPower {
    pub(super) const ZERO: Self = Self { r: [0; 3], s: [0; 2] };

    #[inline(always)]
    pub(super) const fn from_r(r: [u64; 3]) -> Self {
        Self { r, s: [r[1] * 20, r[2] * 20] }
    }

    #[inline(always)]
    pub(super) fn zeroize_power(&mut self) {
        self.r.zeroize();
        self.s.zeroize();
    }
}

#[inline(always)]
fn load_msg_limbs(blk: &[u8]) -> (u64, u64, u64) {
    let lo = load_u64_le(&blk[0..8]);
    let hi = load_u64_le(&blk[8..16]);
    (lo & MASK44, ((lo >> 44) | (hi << 20)) & MASK44, (hi >> 24) | HIBIT)
}

#[inline(always)]
pub(super) fn mul_acc(
    m0: u64, m1: u64, m2: u64, p: &PolyPower, d0: &mut u128, d1: &mut u128, d2: &mut u128,
) {
    let ([r0, r1, r2], [s1, s2]) = (p.r, p.s);
    let w0 = m0 as u128;
    *d0 += w0 * (r0 as u128); *d1 += w0 * (r1 as u128); *d2 += w0 * (r2 as u128);
    let w1 = m1 as u128;
    *d0 += w1 * (s2 as u128); *d1 += w1 * (r0 as u128); *d2 += w1 * (r1 as u128);
    let w2 = m2 as u128;
    *d0 += w2 * (s1 as u128); *d1 += w2 * (s2 as u128); *d2 += w2 * (r0 as u128);
}

#[inline(always)]
pub(super) fn carry_reduce(d0: u128, mut d1: u128, mut d2: u128) -> [u64; 3] {
    let mut c = d0 >> 44; let mut h0 = (d0 as u64) & MASK44;
    d1 += c; c = d1 >> 44; let mut h1 = (d1 as u64) & MASK44;
    d2 += c; c = d2 >> 42; let h2 = (d2 as u64) & MASK42;
    h0 += (c as u64) * 5;
    let c3 = h0 >> 44; h0 &= MASK44; h1 += c3;
    [h0, h1, h2]
}

#[inline(always)]
fn mul_r_mod(a: [u64; 3], b: &PolyPower) -> [u64; 3] {
    let (mut d0, mut d1, mut d2) = (0u128, 0u128, 0u128);
    mul_acc(a[0], a[1], a[2], b, &mut d0, &mut d1, &mut d2);
    let [mut h0, mut h1, mut h2] = carry_reduce(d0, d1, d2);
    let c4 = h1 >> 44; h1 &= MASK44; h2 += c4;
    let c5 = h2 >> 42; h2 &= MASK42; h0 += c5 * 5;
    let c6 = h0 >> 44; h0 &= MASK44; h1 += c6;
    [h0, h1, h2]
}

/// Lazily populates `powers[1..4]` with `[r^2, r^3, r^4]` from `powers[0]` (`r^1`).
#[inline]
pub(super) fn compute_powers(powers: &mut [PolyPower; 4]) {
    let r2 = PolyPower::from_r(mul_r_mod(powers[0].r, &powers[0]));
    let r3 = PolyPower::from_r(mul_r_mod(r2.r, &powers[0]));
    let r4 = PolyPower::from_r(mul_r_mod(r2.r, &r2));
    powers[1] = r2;
    powers[2] = r3;
    powers[3] = r4;
}

#[inline(always)]
fn process_blocks_x4_inner(h: &mut [u64; 3], powers: &[PolyPower; 4], mut data: &[u8]) {
    let [mut h0, mut h1, mut h2] = *h;
    let (p1, p2, p3, p4) = (&powers[0], &powers[1], &powers[2], &powers[3]);

    while data.len() >= 64 {
        let (b3_0, b3_1, b3_2) = load_msg_limbs(&data[48..64]);
        let (mut d0, mut d1, mut d2) = (0u128, 0u128, 0u128);
        mul_acc(b3_0, b3_1, b3_2, p1, &mut d0, &mut d1, &mut d2);

        let (b2_0, b2_1, b2_2) = load_msg_limbs(&data[32..48]);
        mul_acc(b2_0, b2_1, b2_2, p2, &mut d0, &mut d1, &mut d2);

        let (b1_0, b1_1, b1_2) = load_msg_limbs(&data[16..32]);
        mul_acc(b1_0, b1_1, b1_2, p3, &mut d0, &mut d1, &mut d2);

        let (b0_0, b0_1, b0_2) = load_msg_limbs(&data[0..16]);
        mul_acc(h0 + b0_0, h1 + b0_1, h2 + b0_2, p4, &mut d0, &mut d1, &mut d2);

        [h0, h1, h2] = carry_reduce(d0, d1, d2);
        data = &data[64..];
    }
    *h = [h0, h1, h2];
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "bmi2,adx")]
unsafe fn process_blocks_x4_bmi2_adx(h: &mut [u64; 3], powers: &[PolyPower; 4], data: &[u8]) {
    process_blocks_x4_inner(h, powers, data);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "bmi2")]
unsafe fn process_blocks_x4_bmi2(h: &mut [u64; 3], powers: &[PolyPower; 4], data: &[u8]) {
    process_blocks_x4_inner(h, powers, data);
}

/// Processes full 64-byte chunks (4 blocks/iter) with runtime BMI2+ADX / BMI2 / portable dispatch.
#[inline]
pub(super) fn process_blocks_x4(h: &mut [u64; 3], powers: &[PolyPower; 4], data: &[u8]) {
    #[cfg(target_arch = "x86_64")]
    {
        let feat = crate::lowlevel::arch::cpu_features();
        if feat.bmi2 && crate::lowlevel::arch::has_adx() {
            unsafe { process_blocks_x4_bmi2_adx(h, powers, data) };
            return;
        }
        if feat.bmi2 {
            unsafe { process_blocks_x4_bmi2(h, powers, data) };
            return;
        }
    }
    process_blocks_x4_inner(h, powers, data);
}
