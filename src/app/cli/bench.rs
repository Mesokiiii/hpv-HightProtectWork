//! Hardware-accelerated cryptographic & low-level microbenchmark suite (`new_hpw --bench`).

mod crypto;

use core::hint::black_box;
use std::time::Instant;

use crate::app::cli::format::{format_bench_table, BenchRow};
use crate::crypto::hash::{blake3_hash, sha3_512};
use crate::lowlevel::compress::{compress_block, decompress_block, max_compressed_len};
use crate::net::packet::checksum::internet_checksum;

/// Standard tunnel packet payload size (1408 B MTU bucket).
const PKT_LEN: usize = 1408;
/// Bulk streaming payload size (16 KiB, exercises 8-way AVX2 BLAKE3 Merkle hashing).
const BULK_LEN: usize = 16 * 1024;
/// Structured JSON payload size (4 KiB) for SWAR LZ4 compression/decompression benchmarks.
const LZ4_LEN: usize = 4 * 1024;

#[cfg(not(debug_assertions))]
const TARGET_NS: u128 = 12_000_000;
#[cfg(debug_assertions)]
const TARGET_NS: u128 = 2_000_000;
const MIN_PROBE_NS: u128 = 200_000;

/// Runs warm-up + adaptive iteration calibration followed by a single clean timed loop.
fn measure<F: FnMut()>(
    name: &'static str,
    bytes_per_op: Option<u64>,
    warmup: u64,
    min_iters: u64,
    max_iters: u64,
    mut f: F,
) -> BenchRow {
    let cap = max_iters.max(1);
    let floor = min_iters.max(1).min(cap);
    let mut probe = warmup.max(1).min(cap);
    let mut probe_ns = 0u128;

    for _ in 0..3 {
        let t = Instant::now();
        for _ in 0..probe { f(); }
        probe_ns = t.elapsed().as_nanos();
        if probe_ns >= MIN_PROBE_NS || probe >= cap { break; }
        probe = probe.saturating_mul(8).min(cap);
    }

    let est = if probe_ns == 0 { cap } else { ((TARGET_NS.saturating_mul(probe as u128)) / probe_ns) as u64 };
    let iters = est.clamp(floor, cap);

    let t0 = Instant::now();
    for _ in 0..iters { f(); }
    let elapsed_us = t0.elapsed().as_micros();

    BenchRow { name, iterations: iters, elapsed_us, bytes_processed: bytes_per_op.map(|b| iters.saturating_mul(b)) }
}

fn bench_swar_checksum(payload: &[u8; PKT_LEN]) -> BenchRow {
    let mut acc = 0u16;
    let row = measure("SWAR RFC1071 Checksum (1408B)", Some(PKT_LEN as u64), 64, 16, 1_000_000, || {
        acc ^= internet_checksum(black_box(payload.as_slice()));
    });
    black_box(acc);
    row
}

fn bench_blake3_packet(payload: &[u8; PKT_LEN]) -> BenchRow {
    measure("BLAKE3 Hash (1408B)", Some(PKT_LEN as u64), 32, 8, 250_000, || {
        black_box(blake3_hash(black_box(payload.as_slice())));
    })
}

fn bench_blake3_bulk() -> BenchRow {
    let bulk = vec![0x5Au8; BULK_LEN];
    measure("BLAKE3 Bulk (16 KiB)", Some(BULK_LEN as u64), 8, 4, 50_000, || {
        black_box(blake3_hash(black_box(bulk.as_slice())));
    })
}

fn bench_sha3_512(payload: &[u8; PKT_LEN]) -> BenchRow {
    measure("SHA3-512 Sponge (1408B)", Some(PKT_LEN as u64), 16, 4, 100_000, || {
        black_box(sha3_512(black_box(payload.as_slice())));
    })
}

/// Benchmarks lossless SWAR LZ4 compress & decompress on 4 KiB realistic Xray/VLESS JSON.
fn bench_swar_lz4() -> (BenchRow, BenchRow) {
    let mut json = Vec::with_capacity(LZ4_LEN + 256);
    let mut idx = 0u32;
    while json.len() < LZ4_LEN {
        let entry = format!(
            "{{\"id\":\"node-{idx:02}\",\"proto\":\"vless\",\"host\":\"edge-eu-{idx:02}.newhpw.net\",\
             \"port\":443,\"security\":\"reality\",\"sni\":\"cloudflare.com\",\"alpn\":[\"h2\",\"http/1.1\"]}},"
        );
        json.extend_from_slice(entry.as_bytes());
        idx += 1;
    }
    json.truncate(LZ4_LEN);

    let mut comp = vec![0u8; max_compressed_len(LZ4_LEN)];
    let mut dec = vec![0u8; LZ4_LEN];
    let comp_len = compress_block(&json, &mut comp).expect("SWAR LZ4 compress");
    assert!(comp_len < LZ4_LEN, "4 KiB JSON must compress strictly below raw size");
    let dec_len = decompress_block(&comp[..comp_len], &mut dec).expect("SWAR LZ4 decompress");
    assert_eq!((dec_len, dec.as_slice()), (LZ4_LEN, json.as_slice()));

    let r_cmp = measure("SWAR LZ4 Compress (4 KiB JSON)", Some(LZ4_LEN as u64), 32, 8, 250_000, || {
        black_box(compress_block(black_box(json.as_slice()), black_box(comp.as_mut_slice())).unwrap());
    });
    let comp_slice = &comp[..comp_len];
    let r_dec = measure("SWAR LZ4 Decompress (4 KiB)", Some(LZ4_LEN as u64), 32, 8, 500_000, || {
        black_box(decompress_block(black_box(comp_slice), black_box(dec.as_mut_slice())).unwrap());
    });
    (r_cmp, r_dec)
}

/// Runs the full 12-suite hardware-vs-protocol cryptographic & LZ4 microbenchmark dashboard.
pub fn run_crypto_benchmarks() -> Vec<BenchRow> {
    let payload = [0xA5u8; PKT_LEN];
    let (lz4_cmp, lz4_dec) = bench_swar_lz4();
    vec![
        bench_swar_checksum(&payload),
        bench_blake3_packet(&payload),
        bench_blake3_bulk(),
        bench_sha3_512(&payload),
        crypto::bench_aes_gcm(&payload),
        crypto::bench_xchacha_poly(&payload),
        crypto::bench_cascaded_dual_aead(&payload),
        crypto::bench_x25519(),
        crypto::bench_mlkem_1024(),
        crypto::bench_hybrid_sig(),
        lz4_cmp,
        lz4_dec,
    ]
}

/// Executes all microbenchmarks and returns the formatted ISA banner + aligned ASCII table.
pub fn run_and_format() -> String {
    format_bench_table(&run_crypto_benchmarks())
}
