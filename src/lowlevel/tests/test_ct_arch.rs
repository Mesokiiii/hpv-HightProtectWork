//! Unit tests for constant-time (`ct`) and CPUID/SIMD (`arch`) primitives.

use crate::lowlevel::arch::{cpu_features, has_sse42, xor_in_place, xor_words, CpuFeatures};
use crate::lowlevel::ct::{
    ct_cmov_bytes, ct_cswap_bytes, ct_cswap_u64, ct_eq_16, ct_eq_32, ct_eq_slice, ct_eq_u32,
    ct_eq_u64, ct_eq_u8, ct_is_zero_32, ct_is_zero_u32, ct_is_zero_u64, ct_is_zero_u8, ct_lt_u32,
    ct_lt_u64, ct_mask_u32, ct_mask_u64, ct_mask_u8, ct_select_u32, ct_select_u64, ct_select_u8,
};

#[test]
fn test_ct_ops_and_select() {
    assert_eq!(ct_is_zero_u8(0), 1);
    assert_eq!(ct_is_zero_u8(1), 0);
    assert_eq!(ct_is_zero_u8(255), 0);
    assert_eq!(ct_is_zero_u32(0), 1);
    assert_eq!(ct_is_zero_u32(0x8000_0000), 0);
    assert_eq!(ct_is_zero_u64(0), 1);
    assert_eq!(ct_is_zero_u64(1u64 << 63), 0);

    assert_eq!(ct_eq_u8(42, 42), 1);
    assert_eq!(ct_eq_u8(42, 43), 0);
    assert_eq!(ct_eq_u32(0xDEAD_BEEF, 0xDEAD_BEEF), 1);
    assert_eq!(ct_eq_u32(0xDEAD_BEEF, 0xDEAD_BEEE), 0);
    assert_eq!(ct_eq_u64(u64::MAX, u64::MAX), 1);
    assert_eq!(ct_eq_u64(u64::MAX, 0), 0);

    for (a, b) in [
        (0u32, 0), (0, 1), (1, 0), (0x7FFF_FFFF, 0x8000_0000),
        (0x8000_0000, 0x7FFF_FFFF), (u32::MAX - 1, u32::MAX), (u32::MAX, u32::MAX),
    ] {
        assert_eq!(ct_lt_u32(a, b), u8::from(a < b));
    }
    for (a, b) in [
        (0u64, 0), (0, 1), (1, 0), (0, 1u64 << 63), (1u64 << 63, 0),
        (1u64 << 63, (1u64 << 63) + 1), ((1u64 << 63) + 1, 1u64 << 63),
        (u64::MAX - 1, u64::MAX), (u64::MAX, u64::MAX),
    ] {
        assert_eq!(ct_lt_u64(a, b), u8::from(a < b));
    }

    assert_eq!(ct_mask_u8(0), 0x00);
    assert_eq!(ct_mask_u8(1), 0xFF);
    assert_eq!(ct_mask_u32(0), 0);
    assert_eq!(ct_mask_u32(1), u32::MAX);
    assert_eq!(ct_mask_u64(0), 0);
    assert_eq!(ct_mask_u64(1), u64::MAX);

    assert_eq!(ct_select_u8(10, 20, 0), 10);
    assert_eq!(ct_select_u8(10, 20, 1), 20);
    assert_eq!(ct_select_u32(100, 200, 0), 100);
    assert_eq!(ct_select_u32(100, 200, 1), 200);
    assert_eq!(ct_select_u64(1, 2, 0), 1);
    assert_eq!(ct_select_u64(1, 2, 1), 2);
}

#[test]
fn test_ct_compare_cmov_cswap() {
    let a = [0xA5u8; 32];
    let mut b = a;
    assert!(ct_eq_32(&a, &b));
    assert!(ct_eq_slice(&a, &b));
    assert!(ct_eq_16(&[7u8; 16], &[7u8; 16]));
    assert!(ct_is_zero_32(&[0u8; 32]));
    assert!(!ct_is_zero_32(&a));
    b[31] ^= 1;
    assert!(!ct_eq_32(&a, &b));
    assert!(!ct_eq_slice(&a, &b));
    assert!(!ct_eq_slice(&a, &b[..31]));

    let mut dst = [1u8; 19];
    let src = [9u8; 19];
    ct_cmov_bytes(&mut dst, &src, 0);
    assert_eq!(dst, [1u8; 19]);
    ct_cmov_bytes(&mut dst, &src, 1);
    assert_eq!(dst, [9u8; 19]);

    let (mut x, mut y) = (0x1111u64, 0x2222u64);
    ct_cswap_u64(&mut x, &mut y, 0);
    assert_eq!((x, y), (0x1111, 0x2222));
    ct_cswap_u64(&mut x, &mut y, 1);
    assert_eq!((x, y), (0x2222, 0x1111));
    let (mut ba, mut bb) = ([3u8; 11], [4u8; 11]);
    ct_cswap_bytes(&mut ba, &mut bb, 1);
    assert_eq!((ba, bb), ([4u8; 11], [3u8; 11]));
}

#[test]
fn test_cpuid_and_xor_dispatch() {
    let f1 = CpuFeatures::detect();
    let f2 = cpu_features();
    assert_eq!(f1, f2);
    let _ = has_sse42();
    #[cfg(target_arch = "x86_64")]
    assert!(f2.sse2, "x86_64 baseline guarantees SSE2");

    for len in [0usize, 1, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 131, 257] {
        let orig: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(37) ^ 0x5A) as u8).collect();
        let key: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(73) ^ 0xA5) as u8).collect();
        let mut simd_buf = orig.clone();
        let mut swar_buf = orig.clone();
        xor_in_place(&mut simd_buf, &key);
        xor_words(&mut swar_buf, &key);
        assert_eq!(simd_buf, swar_buf, "mismatch at len={len}");
        xor_in_place(&mut simd_buf, &key);
        assert_eq!(simd_buf, orig, "double-XOR did not restore at len={len}");
    }
}
