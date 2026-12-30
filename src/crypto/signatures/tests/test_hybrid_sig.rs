//! Unit tests for WOTS+, Merkle auth paths, PQ hash-based sigs, and Hybrid signatures.

use super::super::hashbased::{merkle, pq_sig, wots, PqHashSecret, PqHashSig, MERKLE_LEAVES};
use super::super::hybrid::{
    verify, HybridSignature, HybridSigningKey, HybridVerifyingKey, HYBRID_PK_LEN, HYBRID_SIG_LEN,
};
use super::super::SigError;

#[test]
fn wots_sign_and_recover_roundtrip() {
    let sk_seed = [0x11u8; 32];
    let pub_seed = [0x22u8; 32];
    let digest = [0xab; 32];
    let pk_leaf = wots::wots_pk_from_seed(&sk_seed, &pub_seed, 3);
    let sig = wots::wots_sign(&sk_seed, &pub_seed, 3, &digest);
    let recovered = wots::wots_pk_from_sig(&sig, &pub_seed, 3, &digest);
    assert_eq!(pk_leaf, recovered);

    let mut bad_digest = digest;
    bad_digest[15] ^= 0x01;
    assert_ne!(pk_leaf, wots::wots_pk_from_sig(&sig, &pub_seed, 3, &bad_digest));
}

#[test]
fn merkle_all_16_leaves_verify_and_reject_tamper() {
    let pub_seed = [0x33u8; 32];
    let mut leaves = [[0u8; 32]; MERKLE_LEAVES];
    for (i, leaf) in leaves.iter_mut().enumerate() {
        leaf[0] = i as u8;
        leaf[31] = (i as u8).wrapping_mul(7);
    }
    let tree = merkle::build_tree(&leaves, &pub_seed);
    let root = tree.root();

    for i in 0..MERKLE_LEAVES {
        let path = merkle::auth_path(&tree, i as u8).unwrap();
        assert!(merkle::verify_merkle_root(&leaves[i], i as u8, &path, &pub_seed, &root));
        let mut tampered = path;
        tampered[2][0] ^= 0x80;
        assert!(!merkle::verify_merkle_root(&leaves[i], i as u8, &tampered, &pub_seed, &root));
    }
    assert_eq!(merkle::auth_path(&tree, 16), Err(SigError::LeafIndexOutOfRange));
}

#[test]
fn pq_hash_sig_roundtrip_and_serialization() {
    let sk = PqHashSecret::keygen(&[0x55u8; 32]);
    let pk = sk.public_key();
    let msg = b"new_hpw manifest v1";
    let sig = sk.sign(7, msg).unwrap();
    assert!(pq_sig::verify(&pk, msg, &sig));

    let wire = sig.to_bytes();
    let parsed = PqHashSig::from_bytes(&wire).unwrap();
    assert_eq!(sig, parsed);
    assert!(pq_sig::verify(&pk, msg, &parsed));
    assert!(!pq_sig::verify(&pk, b"wrong msg", &parsed));
}

#[test]
fn hybrid_sign_verify_and_single_bit_flip_rejection() {
    let sk = HybridSigningKey::from_seed(&[0x77u8; 32]);
    let vk = sk.verifying_key();
    let msg = b"release-2026.12-sha3-manifest";

    let sig = sk.sign(msg).unwrap();
    assert_eq!(sk.remaining_leaves(), 15);
    assert!(vk.verify(msg, &sig));
    assert!(verify(&vk, msg, &sig));
    assert_eq!(vk.verify_strict(msg, &sig), Ok(()));

    // Wire round-trip for key and signature.
    let vk_bytes = vk.to_bytes();
    assert_eq!(vk_bytes.len(), HYBRID_PK_LEN);
    assert_eq!(HybridVerifyingKey::from_bytes(&vk_bytes).unwrap(), vk);

    let sig_bytes = sig.to_bytes();
    assert_eq!(sig_bytes.len(), HYBRID_SIG_LEN);
    let sig_rt = HybridSignature::from_bytes(&sig_bytes).unwrap();
    assert!(vk.verify(msg, &sig_rt));

    // Flip 1 bit in Ed25519 portion -> MUST reject even though PQ portion is intact!
    let mut bad_ed = sig.clone();
    bad_ed.ed25519.0[10] ^= 0x04;
    assert!(!vk.verify(msg, &bad_ed));
    assert_eq!(vk.verify_strict(msg, &bad_ed), Err(SigError::VerificationFailed));

    // Flip 1 bit in PQ WOTS+ portion -> MUST reject even though Ed25519 is intact!
    let mut bad_pq_wots = sig.clone();
    bad_pq_wots.pq.wots_sig[0][0] ^= 0x01;
    assert!(!vk.verify(msg, &bad_pq_wots));

    // Flip 1 bit in PQ Merkle auth path -> MUST reject!
    let mut bad_pq_path = sig;
    bad_pq_path.pq.auth_path[3][31] ^= 0x80;
    assert!(!vk.verify(msg, &bad_pq_path));
}

#[test]
fn hybrid_leaf_exhaustion_enforced() {
    let sk = HybridSigningKey::keygen(&[0x99u8; 32]);
    let vk = sk.verifying_key();
    for i in 0..16u8 {
        let msg = [i; 8];
        let sig = sk.sign(&msg).unwrap();
        assert_eq!(sig.pq.leaf_idx, i);
        assert!(vk.verify(&msg, &sig));
    }
    assert_eq!(sk.remaining_leaves(), 0);
    assert_eq!(sk.sign(b"overflow"), Err(SigError::LeavesExhausted));
}

#[test]
fn wots_leaf_reuse_rejected_across_sign_and_sign_with_leaf() {
    let pq = PqHashSecret::keygen(&[0x31u8; 32]);
    assert!(pq.sign(7, b"first").is_ok());
    assert_eq!(pq.sign(7, b"second"), Err(SigError::LeafAlreadyUsed));

    let sk = HybridSigningKey::from_seed(&[0x62u8; 32]);
    let vk = sk.verifying_key();
    let s2 = sk.sign_with_leaf(2, b"explicit-2").unwrap();
    assert!(vk.verify(b"explicit-2", &s2));
    assert_eq!(sk.sign_with_leaf(2, b"reuse-2"), Err(SigError::LeafAlreadyUsed));

    let s0 = sk.sign(b"auto-0").unwrap();
    let s1 = sk.sign(b"auto-1").unwrap();
    let s3 = sk.sign(b"auto-skip-2").unwrap();
    assert_eq!((s0.pq.leaf_idx, s1.pq.leaf_idx, s3.pq.leaf_idx), (0, 1, 3));
    assert_eq!(sk.sign_with_leaf(0, b"reuse-0"), Err(SigError::LeafAlreadyUsed));
    assert_eq!(sk.remaining_leaves(), 12);
}
