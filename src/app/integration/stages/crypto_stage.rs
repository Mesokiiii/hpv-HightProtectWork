//! Integration self-test stage 1: LowLevel + Hash + Symmetric + X25519 + ML-KEM-1024 + HybridSig + Envelope.

use crate::app::integration::wiring::{run_stage, StageResult};
use crate::crypto::classical::{X25519Secret, x25519_base};
use crate::crypto::envelope::{combine_hybrid_secrets, RatchetChannel, Transcript};
use crate::crypto::hash::{blake3_hash, kmac256_32, sha3_512, shake256};
use crate::crypto::pq::mlkem::{decaps, encaps_from_coins, keygen_from_seed};
use crate::crypto::signatures::HybridSigningKey;
use crate::crypto::symmetric::aes::gcm::Aes256Gcm;
use crate::crypto::symmetric::chacha::aead::{open_in_place, seal_in_place};
use crate::lowlevel::arch::{cpuid::CpuFeatures, xor_in_place};
use crate::lowlevel::bits::find_byte_swar;
use crate::lowlevel::ct::ct_eq_32;
use crate::lowlevel::memory::{CacheAligned, FixedSlab, SpscRing};

/// Runs all cryptographic & low-level self-test stages and appends results.
pub fn run_all(out: &mut Vec<StageResult>) -> Result<(), String> {
    out.push(run_stage("01.LowLevel (SWAR/SIMD/Slab)", check_lowlevel)?);
    out.push(run_stage("02.Hash (SHA3/KMAC/BLAKE3)", check_hash)?);
    out.push(run_stage("03.Symmetric (XChaCha+AESGCM)", check_symmetric)?);
    out.push(run_stage("04.Classical (X25519 DH)", check_x25519)?);
    out.push(run_stage("05.PQ (ML-KEM-1024 FIPS203)", check_mlkem)?);
    out.push(run_stage("06.HybridSig (Ed25519+WOTS+)", check_hybrid_sig)?);
    out.push(run_stage("07.Envelope (DualAEAD+Ratchet)", check_envelope)?);
    Ok(())
}

fn check_lowlevel() -> Result<String, String> {
    let cpu = CpuFeatures::detect();
    if find_byte_swar(b"new_hpw-pq-core", b'-') != Some(7) {
        return Err("SWAR byte search mismatch".into());
    }
    let mut a = [0x5Au8; 64];
    let b = [0xA5u8; 64];
    xor_in_place(&mut a, &b);
    if a != [0xFFu8; 64] {
        return Err("SIMD/SWAR xor_in_place mismatch".into());
    }
    let aligned = CacheAligned::new(42u64);
    if core::mem::align_of_val(&aligned) != 64 {
        return Err("CacheAligned alignment != 64".into());
    }
    let mut slab: FixedSlab<u32, 8> = FixedSlab::new();
    let idx = slab.insert(99).ok_or("slab insert failed")?;
    if slab.remove(idx) != Some(99) {
        return Err("slab remove mismatch".into());
    }
    let ring: SpscRing<u32, 8> = SpscRing::new();
    ring.push(7).map_err(|_| "ring push failed")?;
    if ring.pop() != Some(7) {
        return Err("ring pop mismatch".into());
    }
    Ok(format!("sse2={} avx2={} align=64B", cpu.sse2, cpu.avx2))
}

fn check_hash() -> Result<String, String> {
    let h3 = sha3_512(b"new_hpw");
    let b3 = blake3_hash(b"new_hpw");
    let mac = kmac256_32(&[0x33u8; 32], b"ctx", b"new_hpw");
    let mut xof = [0u8; 32];
    shake256(b"new_hpw", &mut xof);
    if h3 == [0u8; 64] || b3 == [0u8; 32] || mac == [0u8; 32] || xof == [0u8; 32] {
        return Err("unexpected zero digest".into());
    }
    Ok("SHA3-512 + SHAKE256 + KMAC256 + BLAKE3 OK".into())
}

fn check_symmetric() -> Result<String, String> {
    let key = [0x17u8; 32];
    let mut buf = *b"pq-cascaded-plaintext-0123456789";
    let orig = buf;
    let tag = seal_in_place(&key, &[0x24u8; 24], b"aad", &mut buf);
    open_in_place(&key, &[0x24u8; 24], b"aad", &mut buf, &tag).map_err(|e| e.to_string())?;
    if buf != orig {
        return Err("XChaCha20-Poly1305 round-trip mismatch".into());
    }
    let aes = Aes256Gcm::new(&key);
    let atag = aes.seal_in_place(&[0x12u8; 12], b"aad", &mut buf);
    aes.open_in_place(&[0x12u8; 12], b"aad", &mut buf, &atag).map_err(|e| e.to_string())?;
    if buf != orig {
        return Err("AES-256-GCM round-trip mismatch".into());
    }
    Ok("XChaCha20-Poly1305 + Bitsliced AES-256-GCM OK".into())
}

fn check_x25519() -> Result<String, String> {
    let a = X25519Secret::from_bytes([0x11u8; 32]);
    let b = X25519Secret::from_bytes([0x22u8; 32]);
    let s1 = a.diffie_hellman(&b.public_key()).map_err(|e| e.to_string())?;
    let s2 = b.diffie_hellman(&a.public_key()).map_err(|e| e.to_string())?;
    if !ct_eq_32(&s1, &s2) || x25519_base(&[0x11u8; 32]) != a.public_key().0 {
        return Err("X25519 DH agreement failed".into());
    }
    Ok("RFC 7748 Montgomery ladder DH agreed".into())
}

fn check_mlkem() -> Result<String, String> {
    let (ek, dk) = keygen_from_seed(&[0xA1u8; 32], &[0xB2u8; 32]);
    let (mut ct, ss1) = encaps_from_coins(&ek, &[0xC3u8; 32]).map_err(|e| format!("{e:?}"))?;
    let ss2 = decaps(&dk, &ct);
    if !ct_eq_32(&ss1, &ss2) {
        return Err("ML-KEM-1024 shared secret mismatch".into());
    }
    ct.0[0] ^= 0x01;
    let rej = decaps(&dk, &ct);
    if ct_eq_32(&ss1, &rej) {
        return Err("ML-KEM-1024 implicit rejection failed".into());
    }
    Ok("FIPS 203 ML-KEM-1024 encaps/decaps + FO reject OK".into())
}

fn check_hybrid_sig() -> Result<String, String> {
    let sk = HybridSigningKey::from_seed(&[0x55u8; 32]);
    let vk = sk.verifying_key();
    let sig = sk.sign(b"new_hpw-signed-manifest").map_err(|e| e.to_string())?;
    if !vk.verify(b"new_hpw-signed-manifest", &sig) || vk.verify(b"tampered", &sig) {
        return Err("Hybrid signature verification failed".into());
    }
    Ok("Ed25519 + WOTS+/Merkle dual verify OK".into())
}

fn check_envelope() -> Result<String, String> {
    let mut tr = Transcript::new(b"new_hpw-self-test");
    tr.absorb(b"msg", b"hello");
    let (h64, _) = tr.finalize_dual();
    let master = combine_hybrid_secrets(&[1u8; 32], &[2u8; 32], &[3u8; 32], &h64);
    let mut tx = RatchetChannel::new_initiator(&master, 100);
    let mut rx = RatchetChannel::new_responder(&master, 100);
    let mut wire = [0u8; 2048];
    let mut plain = [0u8; 2048];
    let n = tx.seal_padded(b"pq-secret-frame", 0, &[0x5Cu8; 32], &mut wire).map_err(|e| e.to_string())?;
    let (_, m) = rx.open_padded(&wire[..n], &mut plain).map_err(|e| e.to_string())?;
    if &plain[..m] != b"pq-secret-frame" {
        return Err("Cascaded envelope round-trip mismatch".into());
    }
    if rx.open_padded(&wire[..n], &mut plain).is_ok() {
        return Err("Replay window failed to reject duplicate".into());
    }
    Ok(format!("Dual-AEAD + padded bucket ({n}B) + anti-replay OK"))
}
