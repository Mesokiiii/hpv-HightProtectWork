//! Differential parity tests for 1x, 2x, 5-7x, and 8x AVX2 multi-chunk BLAKE3.

use super::to_hex;
use crate::crypto::hash::blake3::compress::{
    compress, compress_scalar, first_8_words, words_from_le_bytes_64, CHUNK_END, CHUNK_LEN,
    CHUNK_START, IV, PARENT, ROOT,
};
use crate::crypto::hash::blake3::{blake3_derive_key, blake3_hash, blake3_keyed_mac, Blake3Hasher};

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn words_to_digest(w: [u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, dst) in out.chunks_exact_mut(4).enumerate() { dst.copy_from_slice(&w[i].to_le_bytes()); }
    out
}

fn ref_parent(left: [u32; 8], right: [u32; 8], flags: u32) -> [u32; 8] {
    let mut p = [0u32; 16];
    p[..8].copy_from_slice(&left);
    p[8..].copy_from_slice(&right);
    first_8_words(compress_scalar(&IV, &p, 0, 64, flags))
}

fn ref_chunk_out(chunk: &[u8], ctr: u64) -> ([u32; 8], [u32; 16], u64, u32, u32) {
    let (mut cv, mut off, mut blk) = (IV, 0usize, 0usize);
    while chunk.len().saturating_sub(off) > 64 {
        let bw = words_from_le_bytes_64(chunk[off..off + 64].try_into().unwrap());
        let sf = if blk == 0 { CHUNK_START } else { 0 };
        cv = first_8_words(compress_scalar(&cv, &bw, ctr, 64, sf));
        off += 64;
        blk += 1;
    }
    let mut last = [0u8; 64];
    let rem = chunk.len() - off;
    last[..rem].copy_from_slice(&chunk[off..]);
    let sf = if blk == 0 { CHUNK_START } else { 0 };
    (cv, words_from_le_bytes_64(&last), ctr, rem as u32, sf | CHUNK_END)
}

fn blake3_ref_scalar(data: &[u8]) -> [u8; 32] {
    if data.len() <= CHUNK_LEN {
        let (cv, bw, ctr, blen, fl) = ref_chunk_out(data, 0);
        return words_to_digest(first_8_words(compress_scalar(&cv, &bw, ctr, blen, fl | ROOT)));
    }
    let mut stack: Vec<[u32; 8]> = Vec::new();
    let chunks: Vec<&[u8]> = data.chunks(CHUNK_LEN).collect();
    for (idx, ch) in chunks[..chunks.len() - 1].iter().enumerate() {
        let (cv, bw, ctr, blen, fl) = ref_chunk_out(ch, idx as u64);
        let mut node = first_8_words(compress_scalar(&cv, &bw, ctr, blen, fl));
        let mut total = (idx as u64) + 1;
        while total & 1 == 0 {
            node = ref_parent(stack.pop().unwrap(), node, PARENT);
            total >>= 1;
        }
        stack.push(node);
    }
    let last_idx = chunks.len() - 1;
    let (cv, bw, ctr, blen, fl) = ref_chunk_out(chunks[last_idx], last_idx as u64);
    let mut right = first_8_words(compress_scalar(&cv, &bw, ctr, blen, fl));
    while stack.len() > 1 { right = ref_parent(stack.pop().unwrap(), right, PARENT); }
    words_to_digest(ref_parent(stack.pop().unwrap(), right, PARENT | ROOT))
}

#[test]
fn blake3_simd_1x_matches_scalar_and_vectors() {
    let block = [
        0x0102_0304, 0x0506_0708, 0x090A_0B0C, 0x0D0E_0F10,
        0x1112_1314, 0x1516_1718, 0x191A_1B1C, 0x1D1E_1F20,
        0x2122_2324, 0x2526_2728, 0x292A_2B2C, 0x2D2E_2F30,
        0x3132_3334, 0x3536_3738, 0x393A_3B3C, 0x3D3E_3F40,
    ];
    let ctr = 0x0000_0001_FFFF_FFFEu64;
    assert_eq!(
        compress(&IV, &block, ctr, 64, CHUNK_START),
        compress_scalar(&IV, &block, ctr, 64, CHUNK_START)
    );
}

#[test]
fn blake3_avx2_2x_to_8x_matches_scalar_all_boundaries() {
    let lens = [
        0usize, 1, 63, 64, 65, 1023, 1024, 1025, 1088, 1089, 1400, 1408, 1984, 1985, 2047, 2048,
        2049, 3072, 3500, 4096, 5120, 6144, 7168, 8191, 8192, 8193, 16384, 16385,
    ];
    for &len in &lens {
        let data = pattern(len);
        let expected = blake3_ref_scalar(&data);
        assert_eq!(blake3_hash(&data), expected, "oneshot mismatch at len={len}");
        let mut h_bulk = Blake3Hasher::new();
        h_bulk.update(&data);
        assert_eq!(h_bulk.finalize(), expected, "single-update mismatch at len={len}");
        let mut h_small = Blake3Hasher::new();
        for c in data.chunks(131) { h_small.update(c); }
        assert_eq!(h_small.finalize(), expected, "chunked-131 mismatch at len={len}");
        let mut h_split = Blake3Hasher::new();
        let cut = len.min(100);
        h_split.update(&data[..cut]);
        h_split.update(&data[cut..]);
        assert_eq!(h_split.finalize(), expected, "split-100 mismatch at len={len}");
    }
}

#[test]
fn blake3_avx2_bulk_unaligned_keyed_and_kdf_parity() {
    let (buf8k, buf16k) = (pattern(8192), pattern(16384));
    assert_eq!(
        to_hex(&blake3_hash(&buf8k)),
        "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63"
    );
    assert_eq!(
        to_hex(&blake3_hash(&buf16k)),
        "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4"
    );

    let mut h_two8k = Blake3Hasher::new();
    h_two8k.update(&buf16k[..8192]);
    h_two8k.update(&buf16k[8192..]);
    assert_eq!(h_two8k.finalize(), blake3_hash(&buf16k));

    let mut h_unaligned = Blake3Hasher::new();
    h_unaligned.update(&buf16k[..1024]);
    h_unaligned.update(&buf16k[1024..9216]);
    h_unaligned.update(&buf16k[9216..]);
    assert_eq!(h_unaligned.finalize(), blake3_hash(&buf16k));

    let key = [0x42u8; 32];
    for &len in &[1408usize, 4096, 7168, 16384] {
        let data = pattern(len);
        let mut hk = Blake3Hasher::new_keyed(&key);
        for c in data.chunks(257) { hk.update(c); }
        assert_eq!(blake3_keyed_mac(&key, &data), hk.finalize());

        let mut dk_bulk = [0u8; 96];
        blake3_derive_key("new_hpw simd parity", &data, &mut dk_bulk);
        let mut hd = Blake3Hasher::new_derive_key("new_hpw simd parity");
        for c in data.chunks(313) { hd.update(c); }
        let mut dk_stream = [0u8; 96];
        hd.finalize_xof(&mut dk_stream);
        assert_eq!(dk_bulk, dk_stream);
    }
}
