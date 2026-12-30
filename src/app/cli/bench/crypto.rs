//! AEAD, Cascaded Envelope, X25519, ML-KEM-1024, and HybridSig microbenchmarks.

use core::hint::black_box;

use crate::app::cli::format::BenchRow;
use crate::crypto::classical::{x25519_base, x25519_scalarmult};
use crate::crypto::envelope::{combine_hybrid_secrets, RatchetChannel};
use crate::crypto::pq::mlkem::{decaps, encaps_from_coins, keygen_from_seed};
use crate::crypto::signatures::{verify, HybridSigningKey};
use crate::crypto::symmetric::aes::Aes256Gcm;
use crate::crypto::symmetric::chacha::{open_in_place, seal_in_place};
use crate::lowlevel::arch::{cpu_features, has_adx, has_ssse3};

use super::{measure, PKT_LEN};

#[inline]
fn aes_bench_label() -> &'static str {
    let cpu = cpu_features();
    #[cfg(target_arch = "x86_64")]
    if cpu.sse2
        && cpu.avx2
        && cpu.aesni
        && cpu.pclmul
        && has_ssse3()
        && std::arch::is_x86_feature_detected!("vaes")
        && std::arch::is_x86_feature_detected!("vpclmulqdq")
    {
        return "AES-256-GCM 8x VAES (1408B s+o)";
    }
    if cpu.sse2 && cpu.aesni && cpu.pclmul && has_ssse3() {
        "AES-256-GCM 8x AES-NI (1408B s+o)"
    } else {
        "AES-256-GCM Scalar (1408B s+o)"
    }
}

/// Precomputed AES-256-GCM (stitched 8x VAES / AES-NI + H1..H8 PCLMUL) seal + open on 1408 B.
pub(super) fn bench_aes_gcm(payload: &[u8; PKT_LEN]) -> BenchRow {
    let gcm = Aes256Gcm::new(&[0x3Cu8; 32]);
    let aad = [0x17u8; 24];
    let mut nonce = [0u8; 12];
    let mut buf = *payload;
    let mut ctr = 1u64;

    measure(aes_bench_label(), Some((2 * PKT_LEN) as u64), 32, 4, 200_000, || {
        nonce[..8].copy_from_slice(&ctr.to_le_bytes());
        ctr = ctr.wrapping_add(1);
        let tag = gcm.seal_in_place(
            black_box(&nonce),
            black_box(aad.as_slice()),
            black_box(buf.as_mut_slice()),
        );
        gcm.open_in_place(&nonce, &aad, &mut buf, black_box(&tag)).unwrap();
        black_box(buf[0]);
    })
}

/// XChaCha20-Poly1305 (zero-spill AVX2 8x / SSSE3 4x + 4x parallel Poly1305) seal + open on 1408 B.
pub(super) fn bench_xchacha_poly(payload: &[u8; PKT_LEN]) -> BenchRow {
    let name = if cpu_features().avx2 {
        "XChaCha20+Poly4x AVX2 (1408B s+o)"
    } else if has_ssse3() {
        "XChaCha20+Poly4x SSSE3(1408B s+o)"
    } else {
        "XChaCha20+Poly4x SW (1408B s+o)"
    };
    let key = [0x5Du8; 32];
    let aad = [0x29u8; 16];
    let mut nonce = [0u8; 24];
    let mut buf = *payload;
    let mut ctr = 1u64;

    measure(name, Some((2 * PKT_LEN) as u64), 16, 4, 100_000, || {
        nonce[..8].copy_from_slice(&ctr.to_le_bytes());
        ctr = ctr.wrapping_add(1);
        let tag = seal_in_place(
            black_box(&key),
            black_box(&nonce),
            black_box(aad.as_slice()),
            black_box(buf.as_mut_slice()),
        );
        open_in_place(&key, &nonce, &aad, &mut buf, black_box(&tag)).unwrap();
        black_box(buf[0]);
    })
}

/// Cascaded Dual-AEAD (inner AES-256-GCM + outer XChaCha20-Poly1305) via precomputed `RatchetChannel`.
pub(super) fn bench_cascaded_dual_aead(payload: &[u8; PKT_LEN]) -> BenchRow {
    let master = combine_hybrid_secrets(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 64]);
    let mut tx = RatchetChannel::new_initiator(&master, 1);
    let mut rx = RatchetChannel::new_responder(&master, 1);
    let mut wire = [0u8; 2048];
    let mut out = [0u8; 2048];

    // Cap <= 32_000 (plus <= 1_168 probe calls) so total stays well below MAX_PACKETS_PER_EPOCH (65_536).
    measure("Cascaded Dual-AEAD (1408B s+o)", Some((2 * PKT_LEN) as u64), 16, 4, 32_000, || {
        let n = tx.seal(black_box(payload.as_slice()), 0, &mut wire).unwrap();
        let (_, m_len) = rx.open(&wire[..n], &mut out).unwrap();
        black_box((m_len, out[0]));
    })
}

/// Constant-time X25519 Montgomery ladder (inline `asm!` BMI2+ADX 4x64 or portable 5x51).
pub(super) fn bench_x25519() -> BenchRow {
    let name = if cpu_features().bmi2 && has_adx() {
        "X25519 Montgomery (BMI2+ADX-asm)"
    } else {
        "X25519 Montgomery (Scalar)"
    };
    let sk = [0x42u8; 32];
    let pk = x25519_base(&sk);

    measure(name, None, 2, 2, 10_000, || {
        black_box(x25519_scalarmult(black_box(&sk), black_box(&pk)));
    })
}

/// FIPS 203 ML-KEM-1024 full KeyGen + Encaps + Decaps (AVX2 NTT/CBD/Codec + 4-way AVX2 SHAKE).
pub(super) fn bench_mlkem_1024() -> BenchRow {
    let (d, z, m) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);

    measure("ML-KEM-1024 (KG+Enc+Dec)", None, 1, 1, 2_000, || {
        let (ek, dk) = keygen_from_seed(black_box(&d), black_box(&z));
        let (ct, ss1) = encaps_from_coins(&ek, black_box(&m)).unwrap();
        let ss2 = decaps(&dk, &ct);
        black_box((ss1, ss2));
    })
}

/// Dual Classical + PQ Hybrid Signature (Ed25519 + WOTS+/Merkle SHAKE256) sign + verify.
pub(super) fn bench_hybrid_sig() -> BenchRow {
    let mut seed = [0x7Au8; 32];
    let mut sk = HybridSigningKey::from_seed(&seed);
    let mut vk = sk.verifying_key();
    let msg = [0x9Bu8; 64];
    let mut leaf = 0u64;

    measure("HybridSig (Ed25519+WOTS+ s+v)", None, 1, 1, 1_000, || {
        let slot = (leaf & 15) as u8;
        if leaf > 0 && slot == 0 {
            seed[0] = seed[0].wrapping_add(1);
            sk = HybridSigningKey::from_seed(&seed);
            vk = sk.verifying_key();
        }
        let sig = sk.sign_with_leaf(slot, black_box(msg.as_slice())).unwrap();
        let ok = verify(&vk, black_box(msg.as_slice()), &sig);
        debug_assert!(ok); black_box(ok); leaf = leaf.wrapping_add(1);
    })
}
