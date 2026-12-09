//! Unit tests for `bits` (endian, SWAR, bitpack).

use crate::lowlevel::bits::{
    endian::{
        load_u128_be, load_u128_le, load_u16_be, load_u16_le, load_u32_be, load_u32_le,
        load_u64_be, load_u64_le, rotl32, rotl64, rotr32, rotr64, store_u128_be, store_u16_le,
        store_u32_be, store_u64_le,
    },
    pack_u16_slice, unpack_u16_slice, BitReader, BitWriter,
    swar::{
        clz_u64, count_byte_swar, ctz_u64, find_byte_swar, is_ascii_swar, popcnt_bytes,
        popcnt_u32, popcnt_u64, to_ascii_lower_swar,
    },
};

#[test]
fn test_endian_and_rotations() {
    let mut buf = [0u8; 16];
    store_u16_le(&mut buf, 0xABCD);
    assert_eq!(load_u16_le(&buf), 0xABCD);
    assert_eq!(load_u16_be(&buf), 0xCDAB);
    store_u32_be(&mut buf, 0x1234_5678);
    assert_eq!(load_u32_be(&buf), 0x1234_5678);
    assert_eq!(load_u32_le(&buf), 0x7856_3412);
    store_u64_le(&mut buf, 0x0123_4567_89AB_CDEF);
    assert_eq!(load_u64_le(&buf), 0x0123_4567_89AB_CDEF);
    assert_eq!(load_u64_be(&buf), 0xEFCD_AB89_6745_2301);
    let v128 = 0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10u128;
    store_u128_be(&mut buf, v128);
    assert_eq!(load_u128_be(&buf), v128);
    assert_eq!(load_u128_le(&buf), v128.swap_bytes());
    assert_eq!(rotl32(0x8000_0001, 1), 0x0000_0003);
    assert_eq!(rotr32(0x0000_0003, 1), 0x8000_0001);
    assert_eq!(rotl64(0x8000_0000_0000_0001, 1), 3);
    assert_eq!(rotr64(3, 1), 0x8000_0000_0000_0001);
}

#[test]
fn test_swar_search_and_lower_exhaustive() {
    let data = b"0123456789ABCDEF!hello\r\nworld";
    assert_eq!(find_byte_swar(data, b'!'), Some(16));
    assert_eq!(find_byte_swar(data, b'\r'), Some(22));
    assert_eq!(find_byte_swar(data, b'd'), Some(data.len() - 1));
    assert_eq!(find_byte_swar(data, b'z'), None);
    assert_eq!(count_byte_swar(b"ababa_ababa_a", b'a'), 7);
    assert!(is_ascii_swar(data));
    assert!(!is_ascii_swar(b"hello\x80world"));
    assert_eq!(popcnt_u32(0xF0F0_0F0F), 16);
    assert_eq!(popcnt_u64(u64::MAX), 64);
    assert_eq!(ctz_u64(0x10), 4);
    assert_eq!(clz_u64(1), 63);
    assert_eq!(popcnt_bytes(&[0xFF, 0x00, 0xAA, 0x55, 0x01, 0x80, 0x0F, 0xF0, 0x03]), 28);

    // Exhaustive all-256-byte check across all 8 SWAR lane offsets.
    let mut all: Vec<u8> = (0u8..=255).collect();
    let expected: Vec<u8> = all.iter().map(|&b| b.to_ascii_lowercase()).collect();
    for offset in 0..8 {
        let mut padded = vec![b'X'; offset];
        padded.extend_from_slice(&all);
        padded.push(b'Z');
        to_ascii_lower_swar(&mut padded);
        assert_eq!(&padded[offset..offset + 256], &expected[..]);
        assert_eq!(padded[offset + 256], b'z');
    }
    to_ascii_lower_swar(&mut all);
    assert_eq!(all, expected);
}

#[test]
fn test_bitpack_mlkem_12bit_and_mixed() {
    let coeffs: [u16; 256] = core::array::from_fn(|i| ((i * 13 + 7) % 3329) as u16);
    let mut packed = [0u8; 384];
    assert_eq!(pack_u16_slice(&coeffs, 12, &mut packed), Some(384));
    assert_eq!(packed[0], 7);
    assert_eq!(packed[1], ((7 >> 8) | ((20 & 0x0F) << 4)) as u8);
    assert_eq!(packed[2], (20 >> 4) as u8);
    let mut unpacked = [0u16; 256];
    assert!(unpack_u16_slice(&packed, 12, &mut unpacked));
    assert_eq!(unpacked, coeffs);

    let mut buf = [0u8; 8];
    let mut w = BitWriter::new(&mut buf);
    assert!(w.write_bits(0b101, 3));
    assert!(w.write_bits(0xABC, 12));
    assert!(w.write_bit(true));
    assert!(w.write_bits(0xDEAD_BEEF, 32));
    assert_eq!(w.bits_written(), 48);
    assert_eq!(w.finish(), Some(6));
    let mut r = BitReader::new(&buf[..6]);
    assert_eq!(r.read_bits(3), Some(0b101));
    assert_eq!(r.read_bits(12), Some(0xABC));
    assert_eq!(r.read_bit(), Some(true));
    assert_eq!(r.read_bits(32), Some(0xDEAD_BEEF));
    assert_eq!(r.remaining_bits(), 0);
    assert_eq!(r.read_bit(), None);
}
