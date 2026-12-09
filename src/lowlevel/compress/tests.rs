//! Lossless round-trip, ratio, edge-case, bomb-defense, and WAL compression unit tests.

use crate::lowlevel::bits::endian::{load_u16_le, store_u32_le};
use crate::lowlevel::compress::{
    compress_block, compress_if_beneficial, decompress_block, decompress_framed,
    decompress_framed_into, max_compressed_len, CompressError,
};
use crate::storage::format::record::{
    decode_record, encode_record, kind, WalRecord, HEADER_LEN, KIND_FLAG_COMPRESSED, TRAILER_LEN,
};

fn prng_bytes(len: usize, mut s: u64) -> Vec<u8> {
    (0..len).map(|_| {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
    }).collect()
}

fn sample_xray_json(repeats: usize) -> Vec<u8> {
    let mut s = String::from("{\"log\":{\"loglevel\":\"warning\"},\"outbounds\":[");
    for i in 0..repeats {
        if i > 0 { s.push(','); }
        s.push_str(&format!(
            "{{\"tag\":\"proxy-{i}\",\"protocol\":\"vless\",\"settings\":{{\"vnext\":[{{\"address\":\"edge-{i}.example.net\",\"port\":443,\"users\":[{{\"id\":\"11111111-2222-3333-4444-555555555555\",\"encryption\":\"none\",\"flow\":\"xtls-rprx-vision\"}}]}}]}},\"streamSettings\":{{\"network\":\"tcp\",\"security\":\"reality\"}}}}",
        ));
    }
    s.push_str("]}");
    s.into_bytes()
}

#[test]
fn roundtrip_empty_and_small_1_to_32_bytes() {
    for len in 0..=32usize {
        let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(29).wrapping_add(7)).collect();
        let mut comp = vec![0u8; max_compressed_len(len)];
        let n = compress_block(&data, &mut comp).expect("compress small");
        let mut dec = vec![0u8; len];
        assert_eq!(decompress_block(&comp[..n], &mut dec).expect("decompress small"), len);
        assert_eq!(dec, data);

        let mut wire = vec![0u8; len];
        let (flag, wn) = compress_if_beneficial(&data, &mut wire).expect("framed small");
        assert_eq!(decompress_framed(flag, &wire[..wn], 64).expect("unframe small"), data);
    }
}

#[test]
fn roundtrip_rle_offsets_1_to_8_and_short_period_edge() {
    for period in [1usize, 2, 3, 4, 5, 6, 7, 8, 13] {
        let pat: Vec<u8> = (0..period).map(|i| b'A' + (i as u8)).collect();
        for &len in &[16usize, 17, 25, 64, 512, 4096] {
            let data: Vec<u8> = (0..len).map(|i| pat[i % period]).collect();
            let mut comp = vec![0u8; max_compressed_len(len)];
            let n = compress_block(&data, &mut comp).expect("compress rle");
            if len >= 64 {
                assert!(n <= period + 12 + (len / 255), "period={period} len={len} n={n}");
            }
            let mut dec = vec![0u8; len];
            assert_eq!(decompress_block(&comp[..n], &mut dec).expect("dec rle"), len);
            assert_eq!(dec, data);
        }
    }
    // Hand-crafted offset=7, op=7, match_len=4 (match_len < period - offset edge case).
    let raw = [0x70, 1, 2, 3, 4, 5, 6, 7, 7, 0];
    let mut out = [0u8; 11];
    assert_eq!(decompress_block(&raw, &mut out).expect("short offset 7"), 11);
    assert_eq!(out, [1, 2, 3, 4, 5, 6, 7, 1, 2, 3, 4]);
}

#[test]
fn roundtrip_xray_json_ratio_and_tight_buffer_abort() {
    let json = sample_xray_json(16);
    assert!(json.len() >= 4000);
    let mut wire = vec![0u8; json.len()];
    let (is_comp, wn) = compress_if_beneficial(&json, &mut wire).expect("compress json");
    assert!(is_comp);
    let ratio = (json.len() as f64) / (wn as f64);
    assert!(ratio > 2.5, "expected >2.5x ratio on Xray JSON, got {ratio:.2}x");
    assert_eq!(decompress_framed(is_comp, &wire[..wn], json.len()).expect("framed"), json);

    let mut into = vec![0u8; json.len()];
    assert_eq!(decompress_framed_into(is_comp, &wire[..wn], &mut into).expect("into"), json.len());
    assert_eq!(into, json);

    // Exact tight output buffer succeeds; 1 byte smaller aborts with OutputTooSmall.
    let raw_comp_len = wn - 4;
    let mut exact = vec![0u8; raw_comp_len];
    assert_eq!(compress_block(&json, &mut exact).expect("exact fit"), raw_comp_len);
    let mut tight = vec![0u8; raw_comp_len - 1];
    assert_eq!(compress_block(&json, &mut tight), Err(CompressError::OutputTooSmall));
}

#[test]
fn incompressible_zero_expansion_and_over_64k_window() {
    let random = prng_bytes(4096, 0xCAFE_BABE_1234_5678);
    let mut wire = vec![0u8; random.len()];
    let (is_comp, wn) = compress_if_beneficial(&random, &mut wire).expect("incompressible");
    assert!(!is_comp && wn == random.len() && wire == random);
    assert_eq!(decompress_framed(is_comp, &wire, 8192).expect("raw unframe"), random);

    // > 64 KiB structured input exercises u16 modular table wrap across 65,536 bytes.
    let big = sample_xray_json(320);
    assert!(big.len() > 75_000);
    let mut big_wire = vec![0u8; big.len()];
    let (c, n) = compress_if_beneficial(&big, &mut big_wire).expect("big compress");
    assert!(c && n < big.len() / 4);
    assert_eq!(decompress_framed(c, &big_wire[..n], big.len()).expect("big dec"), big);
}

#[test]
fn rejects_corrupt_truncated_and_decompression_bombs() {
    let mut out = [0u8; 64];
    assert_eq!(decompress_block(&[0x10, b'A', 0x00, 0x00], &mut out), Err(CompressError::CorruptStream));
    assert_eq!(decompress_block(&[0x10, b'A', 0x05, 0x00], &mut out), Err(CompressError::CorruptStream));
    assert_eq!(decompress_block(&[0x50, b'A', b'B'], &mut out), Err(CompressError::CorruptStream));
    assert_eq!(decompress_block(&[0xF0, 0xFF], &mut out), Err(CompressError::CorruptStream));
    assert_eq!(decompress_block(&[0x11, b'A'], &mut out), Err(CompressError::CorruptStream));
    assert_eq!(decompress_block(&[0x40, 1, 2, 3, 4], &mut [0u8; 3]), Err(CompressError::OutputTooSmall));

    let mut bomb = [0u8; 8];
    store_u32_le(&mut bomb, 100_000_000);
    assert_eq!(decompress_framed(true, &bomb, 4096), Err(CompressError::ExpansionLimitExceeded));
    assert_eq!(decompress_framed(true, &[1, 2, 3], 4096), Err(CompressError::CorruptStream));
    let mut bad_len = [0u8; 6];
    store_u32_le(&mut bad_len, 20);
    bad_len[4] = 0x10;
    bad_len[5] = b'X';
    assert_eq!(decompress_framed(true, &bad_len, 4096), Err(CompressError::CorruptStream));
}

#[test]
fn wal_transparent_compression_and_incompressible_fallback() {
    let rec = WalRecord { seq: 7, kind: kind::PROFILE_PUT, payload: sample_xray_json(8) };
    let frame = encode_record(&rec).expect("encode compressed wal");
    assert_ne!(load_u16_le(&frame[12..14]) & KIND_FLAG_COMPRESSED, 0);
    assert!(frame.len() < HEADER_LEN + rec.payload.len() / 2 + TRAILER_LEN);
    let (decoded, consumed) = decode_record(&frame).expect("decode compressed wal");
    assert_eq!(consumed, frame.len());
    assert_eq!(decoded, rec);

    let rand_rec = WalRecord { seq: 8, kind: kind::META_PUT, payload: prng_bytes(256, 99) };
    let raw_frame = encode_record(&rand_rec).expect("encode incompressible wal");
    assert_eq!(load_u16_le(&raw_frame[12..14]) & KIND_FLAG_COMPRESSED, 0);
    assert_eq!(raw_frame.len(), HEADER_LEN + 256 + TRAILER_LEN);
    assert_eq!(decode_record(&raw_frame).expect("decode raw wal").0, rand_rec);
}
