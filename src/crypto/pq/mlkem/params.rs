//! NIST FIPS 203 ML-KEM-1024 (Category 5) parameters and modular arithmetic.

/// Polynomial degree.
pub const N: usize = 256;
/// Prime modulus `q = 2^8 * 13 + 1`.
pub const Q: i16 = 3329;
/// Module rank for ML-KEM-1024.
pub const K: usize = 4;
/// Centered binomial noise parameter eta_1.
pub const ETA1: usize = 2;
/// Centered binomial noise parameter eta_2.
pub const ETA2: usize = 2;
/// Ciphertext `u` compression bits.
pub const DU: u32 = 11;
/// Ciphertext `v` compression bits.
pub const DV: u32 = 5;

/// Encoded polynomial bytes (12 bits per coefficient).
pub const POLY_BYTES: usize = 384;
/// Encoded polynomial vector bytes (`K * 384`).
pub const POLYVEC_BYTES: usize = K * POLY_BYTES;
/// Compressed polynomial bytes at `d = 5` (`32 * 5`).
pub const POLY_COMP_D5_BYTES: usize = 160;
/// Compressed single polynomial bytes at `d = 11` (`32 * 11`).
pub const POLY_COMP_D11_BYTES: usize = 352;
/// Compressed vector `u` bytes (`K * 352`).
pub const POLYVEC_COMP_D11_BYTES: usize = K * POLY_COMP_D11_BYTES;

/// ML-KEM-1024 encapsulation key size in bytes.
pub const EK_BYTES: usize = POLYVEC_BYTES + 32; // 1568
/// ML-KEM-1024 decapsulation key size in bytes.
pub const DK_BYTES: usize = POLYVEC_BYTES + EK_BYTES + 32 + 32; // 3168
/// ML-KEM-1024 ciphertext size in bytes.
pub const CT_BYTES: usize = POLYVEC_COMP_D11_BYTES + POLY_COMP_D5_BYTES; // 1568
/// ML-KEM-1024 shared secret size in bytes.
pub const SS_BYTES: usize = 32;

/// `q^-1 mod 2^16 = 62209 = -3327i16`.
pub const QINV: i16 = -3327;
/// `R^2 mod q = 2^32 mod 3329 = 1353` for converting into Montgomery form.
pub const MONT_SQ: i16 = 1353;
/// `128^-1 * R mod q = 512` (exact mathematical inverse NTT scale).
pub const INV_NTT_SCALE: i16 = 512;
/// `128^-1 * R^2 mod q = 1441` (inverse NTT fused with `* R` to cancel basemul `R^-1`).
pub const INV_NTT_TOMONT_SCALE: i16 = 1441;
/// Barrett constant `floor((2^26 + q/2) / q) = 20159`.
pub const BARRETT_V: i32 = 20159;

/// Precomputed powers `17^(BitRev7(k)) * 2^16 mod 3329`, centered in `[-1664, 1664]`.
pub const ZETAS: [i16; 128] = [
    -1044, -758, -359, -1517, 1493, 1422, 287, 202,
    -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130,
    -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544,
    516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951,
    -398, 961, -1508, -725, 448, -1065, 677, -1275,
    -1103, 430, 555, 843, -1251, 871, 1550, 105,
    422, 587, 177, -235, -291, -460, 1574, 1653,
    -246, 778, 1159, -147, -777, 1483, -602, 1119,
    -1590, 644, -872, 349, 418, 329, -156, -75,
    817, 1097, 603, 610, 1322, -1285, -1465, 384,
    -1215, -136, 1218, -1335, -874, 220, -1187, -1659,
    -1185, -1530, -1278, 794, -1510, -854, -870, 478,
    -108, -308, 996, 991, 958, -1460, 1522, 1628,
];

/// Montgomery reduction: given `a in [-2^15*q, 2^15*q - 1]`, returns `r ≡ a * 2^-16 (mod q)` in `(-q, q)`.
#[inline(always)]
pub const fn montgomery_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV);
    ((a - (t as i32) * (Q as i32)) >> 16) as i16
}

/// Montgomery field multiply: returns `a * b * 2^-16 (mod q)`.
#[inline(always)]
pub const fn fqmul(a: i16, b: i16) -> i16 {
    montgomery_reduce((a as i32) * (b as i32))
}

/// Centered Barrett reduction: reduces any `i16` into `[-(q-1)/2, (q-1)/2] = [-1664, 1664]`.
#[inline(always)]
pub const fn barrett_reduce(a: i16) -> i16 {
    let t = (BARRETT_V * (a as i32) + (1 << 25)) >> 26;
    ((a as i32) - t * (Q as i32)) as i16
}

/// Branchless canonical reduction into `[0, q-1]` for any `a in [-q, 2q - 1]`.
#[inline(always)]
pub const fn csubq(a: i16) -> i16 {
    let pos = a + ((a >> 15) & Q);
    let sub = pos - Q;
    sub + ((sub >> 15) & Q)
}

/// Constant-time exact `Compress_d(x)` for `x in [0, q-1]` and `d in 1..=11`.
/// Uses fixed-point reciprocal multiplication (zero division instructions).
#[inline(always)]
pub const fn compress_d(x: u16, d: u32) -> u16 {
    debug_assert!(d >= 1 && d <= 11);
    const RECIP_3329: u64 = 20_642_679; // ceil(2^36 / 3329)
    let num = ((x as u64) << d) + ((Q as u64) >> 1);
    (((num * RECIP_3329) >> 36) as u16) & ((1u16 << d) - 1)
}

/// Exact `Decompress_d(y)` for `y in [0, 2^d - 1]` and `d in 1..=11`.
#[inline(always)]
pub const fn decompress_d(y: u16, d: u32) -> i16 {
    debug_assert!(d >= 1 && d <= 11);
    (((y as u32) * (Q as u32) + (1u32 << (d - 1))) >> d) as i16
}
