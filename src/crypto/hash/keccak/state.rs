//! Keccak-f[1600] 24-round cryptographic permutation (FIPS 202).
//!
//! Uses a register-resident 2-round-unrolled lane-complementing transform
//! (mask `{1, 7, 8, 14, 17, 22}`) that reduces Chi NOT operations from 25 to 5
//! per round (80% reduction, 480 NOTs saved per permutation) with zero array
//! indexing and constant-time branchless execution.

use crate::lowlevel::memory::zeroize::Zeroize;

/// Number of Keccak-f[1600] rounds defined by FIPS 202.
pub const ROUNDS: usize = 24;

/// Round constants for the Iota step (FIPS 202, Section 3.2.5).
pub(crate) const RC: [u64; ROUNDS] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082,
    0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088,
    0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b,
    0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080,
    0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080,
    0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

/// Executes one fused Theta + Rho + Pi + 5-NOT Lane-Complementing Chi + Iota round.
#[inline(always)]
fn round_lc(a: [u64; 25], rc: u64) -> [u64; 25] {
    let c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
    let c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
    let c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
    let c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
    let c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];

    let d0 = c4 ^ c1.rotate_left(1);
    let d1 = c0 ^ c2.rotate_left(1);
    let d2 = c1 ^ c3.rotate_left(1);
    let d3 = c2 ^ c4.rotate_left(1);
    let d4 = c3 ^ c0.rotate_left(1);

    // Row 0 (1 NOT shared by e1 and e2: nb2 = !b2).
    let b0 = a[0] ^ d0;
    let b1 = (a[6] ^ d1).rotate_left(44);
    let b2 = (a[12] ^ d2).rotate_left(43);
    let b3 = (a[18] ^ d3).rotate_left(21);
    let b4 = (a[24] ^ d4).rotate_left(14);
    let nb2 = !b2;
    let e0 = b0 ^ (b1 & b2) ^ rc;
    let e1 = b1 ^ (nb2 & b3);
    let e2 = nb2 ^ (b3 | b4);
    let e3 = b3 ^ (b4 & b0);
    let e4 = b4 ^ (b0 | b1);

    // Row 1 (1 NOT: !b3).
    let b0 = (a[3] ^ d3).rotate_left(28);
    let b1 = (a[9] ^ d4).rotate_left(20);
    let b2 = (a[10] ^ d0).rotate_left(3);
    let b3 = (a[16] ^ d1).rotate_left(45);
    let b4 = (a[22] ^ d2).rotate_left(61);
    let e5 = b0 ^ (b1 & b2);
    let e6 = b1 ^ (b2 | b3);
    let e7 = b2 ^ ((!b3) | b4);
    let e8 = b3 ^ (b4 & b0);
    let e9 = b4 ^ (b0 | b1);

    // Row 2 (1 NOT: !b0).
    let b0 = (a[1] ^ d1).rotate_left(1);
    let b1 = (a[7] ^ d2).rotate_left(6);
    let b2 = (a[13] ^ d3).rotate_left(25);
    let b3 = (a[19] ^ d4).rotate_left(8);
    let b4 = (a[20] ^ d0).rotate_left(18);
    let e10 = b0 ^ (b1 & b2);
    let e11 = b1 ^ (b2 | b3);
    let e12 = b2 ^ (b3 & b4);
    let e13 = b3 ^ (b4 | (!b0));
    let e14 = b4 ^ (b0 | b1);

    // Row 3 (1 NOT: !b3).
    let b0 = (a[4] ^ d4).rotate_left(27);
    let b1 = (a[5] ^ d0).rotate_left(36);
    let b2 = (a[11] ^ d1).rotate_left(10);
    let b3 = (a[17] ^ d2).rotate_left(15);
    let b4 = (a[23] ^ d3).rotate_left(56);
    let e15 = b0 ^ (b1 | b2);
    let e16 = b1 ^ (b2 & (!b3));
    let e17 = b2 ^ (b3 & b4);
    let e18 = b3 ^ (b4 | b0);
    let e19 = b4 ^ (b0 & b1);

    // Row 4 (1 NOT: !b3).
    let b0 = (a[2] ^ d2).rotate_left(62);
    let b1 = (a[8] ^ d3).rotate_left(55);
    let b2 = (a[14] ^ d4).rotate_left(39);
    let b3 = (a[15] ^ d0).rotate_left(41);
    let b4 = (a[21] ^ d1).rotate_left(2);
    let e20 = b0 ^ (b1 & b2);
    let e21 = b1 ^ (b2 | (!b3));
    let e22 = b2 ^ (b3 | b4);
    let e23 = b3 ^ (b4 & b0);
    let e24 = b4 ^ (b0 | b1);

    [
        e0, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12, e13, e14, e15, e16, e17, e18, e19,
        e20, e21, e22, e23, e24,
    ]
}

/// Portable scalar 24-round Keccak-f[1600] permutation (5-NOT lane-complemented).
#[inline]
pub(crate) fn keccak_f1600_scalar(state: &mut [u64; 25]) {
    let mut a = *state;
    a[1] = !a[1];
    a[7] = !a[7];
    a[8] = !a[8];
    a[14] = !a[14];
    a[17] = !a[17];
    a[22] = !a[22];

    let mut r = 0usize;
    while r < ROUNDS {
        let mut e = round_lc(a, RC[r]);
        a = round_lc(e, RC[r + 1]);
        e.zeroize();
        r += 2;
    }

    a[1] = !a[1];
    a[7] = !a[7];
    a[8] = !a[8];
    a[14] = !a[14];
    a[17] = !a[17];
    a[22] = !a[22];
    *state = a;
    a.zeroize();
}

/// Applies the full 24-round Keccak-f[1600] permutation in-place (BMI1/2 or scalar).
#[inline]
pub fn keccak_f1600(state: &mut [u64; 25]) {
    #[cfg(target_arch = "x86_64")]
    if super::state_bmi::has_bmi1_bmi2() {
        unsafe { super::state_bmi::keccak_f1600_bmi(state) };
        return;
    }
    keccak_f1600_scalar(state);
}
