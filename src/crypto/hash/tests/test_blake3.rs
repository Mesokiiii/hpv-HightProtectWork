//! Official BLAKE3 test vectors (standard, multi-chunk, XOF, keyed MAC, derive_key).

use super::to_hex;
use crate::crypto::hash::blake3::{
    blake3_derive_key, blake3_derive_key_32, blake3_hash, blake3_keyed_mac, Blake3Hasher,
};

const TEST_KEY: &[u8; 32] = b"whats the Elvish word for friend";
const TEST_CONTEXT: &str = "BLAKE3 2019-12-27 16:29:52 test vectors context";

/// Generates the official BLAKE3 test input pattern `i % 251`.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn blake3_standard_short_and_single_chunk_vectors() {
    assert_eq!(
        to_hex(&blake3_hash(b"")),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );
    assert_eq!(
        to_hex(&blake3_hash(&pattern(1))),
        "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"
    );
    assert_eq!(
        to_hex(&blake3_hash(&pattern(64))),
        "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"
    );
    assert_eq!(
        to_hex(&blake3_hash(&pattern(1024))),
        "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
    );
}

#[test]
fn blake3_multi_chunk_merkle_tree_vectors() {
    assert_eq!(
        to_hex(&blake3_hash(&pattern(1025))),
        "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
    );
    assert_eq!(
        to_hex(&blake3_hash(&pattern(2048))),
        "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
    );
    assert_eq!(
        to_hex(&blake3_hash(&pattern(2049))),
        "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"
    );
    assert_eq!(
        to_hex(&blake3_hash(&pattern(3072))),
        "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"
    );

    // Streaming in prime-sized increments across chunk & block boundaries.
    let input = pattern(3072);
    let mut hasher = Blake3Hasher::new();
    for chunk in input.chunks(37) {
        hasher.update(chunk);
    }
    assert_eq!(hasher.finalize(), blake3_hash(&input));
}

#[test]
fn blake3_xof_keyed_and_derive_key_vectors() {
    let mut xof64 = [0u8; 64];
    Blake3Hasher::new().finalize_xof(&mut xof64);
    assert_eq!(
        to_hex(&xof64),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262\
         e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a"
    );

    // Keyed MAC vectors (0 B and multi-chunk 1025 B).
    assert_eq!(
        to_hex(&blake3_keyed_mac(TEST_KEY, b"")),
        "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"
    );
    let data1025 = pattern(1025);
    assert_eq!(
        to_hex(&blake3_keyed_mac(TEST_KEY, &data1025)),
        "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69"
    );

    // Derive-key KDF vectors (0 B -> 32 B, and 1025 B -> 64 B XOF).
    assert_eq!(
        to_hex(&blake3_derive_key_32(TEST_CONTEXT, b"")),
        "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"
    );
    let mut dk64 = [0u8; 64];
    blake3_derive_key(TEST_CONTEXT, &data1025, &mut dk64);
    assert_eq!(
        to_hex(&dk64),
        "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb\
         5d31013a167509e9066273ab6e2123bc835b408b067d88f96addb550d96b6852"
    );

    // Non-multiple-of-4 XOF output length slice must match prefix.
    let mut dk37 = [0u8; 37];
    blake3_derive_key(TEST_CONTEXT, &data1025, &mut dk37);
    assert_eq!(&dk37[..], &dk64[..37]);
}
