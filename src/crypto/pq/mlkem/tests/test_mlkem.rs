//! End-to-end tests for NIST FIPS 203 ML-KEM-1024 keygen, encaps, decaps, and FO rejection.

use crate::crypto::hash::keccak::shake::Shake256;
use crate::lowlevel::memory::Zeroize;

use super::super::{
    decaps, encaps_from_coins, keygen_from_seed, MlKem1024Ct, MlKem1024Dk, MlKem1024Ek,
    MlKemError, CT_BYTES, DK_BYTES, EK_BYTES, SS_BYTES,
};

#[test]
fn test_mlkem1024_keygen_encaps_decaps_roundtrip() {
    for round in 0u8..4 {
        let d = [0x11u8.wrapping_add(round); 32];
        let z = [0x22u8.wrapping_add(round); 32];
        let m = [0x33u8.wrapping_add(round); 32];

        let (ek, dk) = keygen_from_seed(&d, &z);
        assert_eq!(ek.as_bytes().len(), EK_BYTES);
        assert_eq!(dk.as_bytes().len(), DK_BYTES);
        assert!(ek.validate().is_ok());

        let (ct, ss_enc) = encaps_from_coins(&ek, &m).expect("valid ek encapsulation");
        assert_eq!(ct.as_bytes().len(), CT_BYTES);
        assert_eq!(ss_enc.len(), SS_BYTES);

        let ss_dec = decaps(&dk, &ct);
        assert_eq!(ss_enc, ss_dec, "shared secret mismatch in round {round}");
    }
}

#[test]
fn test_mlkem1024_determinism() {
    let d = [0x01u8; 32];
    let z = [0x02u8; 32];
    let m = [0x03u8; 32];

    let (ek1, dk1) = keygen_from_seed(&d, &z);
    let (ek2, dk2) = keygen_from_seed(&d, &z);
    assert_eq!(ek1, ek2);
    assert_eq!(dk1.as_bytes(), dk2.as_bytes());

    let (ct1, ss1) = encaps_from_coins(&ek1, &m).unwrap();
    let (ct2, ss2) = encaps_from_coins(&ek2, &m).unwrap();
    assert_eq!(ct1, ct2);
    assert_eq!(ss1, ss2);
}

#[test]
fn test_mlkem1024_tampered_ciphertext_implicit_rejection() {
    let d = [0x77u8; 32];
    let z = [0x88u8; 32];
    let m = [0x99u8; 32];

    let (ek, dk) = keygen_from_seed(&d, &z);
    let (ct, ss_orig) = encaps_from_coins(&ek, &m).unwrap();

    // Flip bits in both c1 (byte 0, byte 700) and c2 (last byte 1567)
    for &flip_idx in &[0usize, 700, CT_BYTES - 1] {
        let mut tampered = ct.clone();
        tampered.0[flip_idx] ^= 0x01;

        let ss_rej_1 = decaps(&dk, &tampered);
        let ss_rej_2 = decaps(&dk, &tampered);

        // Must be deterministic and differ from original shared secret
        assert_eq!(ss_rej_1, ss_rej_2);
        assert_ne!(ss_rej_1, ss_orig);

        // Must match FIPS 203 implicit rejection J(z || ct) = SHAKE256(z || ct, 32)
        let mut xof = Shake256::new();
        xof.update(&z);
        xof.update(tampered.as_bytes());
        xof.finalize_xof();
        let mut expected_kbar = [0u8; 32];
        xof.squeeze(&mut expected_kbar);
        assert_eq!(ss_rej_1, expected_kbar, "implicit rejection mismatch at byte {flip_idx}");
    }
}

#[test]
fn test_mlkem1024_invalid_ek_modulus_check() {
    let d = [0x44u8; 32];
    let z = [0x55u8; 32];
    let m = [0x66u8; 32];

    let (mut ek, _) = keygen_from_seed(&d, &z);
    // Force first 12-bit coefficient to 0xFFF = 4095 >= 3329
    ek.0[0] = 0xFF;
    ek.0[1] |= 0x0F;

    assert_eq!(ek.validate(), Err(MlKemError::InvalidEncapsulationKey));
    assert_eq!(encaps_from_coins(&ek, &m), Err(MlKemError::InvalidEncapsulationKey));
    assert_eq!(MlKem1024Ek::from_slice(&ek.0), Err(MlKemError::InvalidEncapsulationKey));
    assert_eq!(MlKem1024Ek::from_slice(&[0u8; 10]), Err(MlKemError::InvalidLength));
    assert_eq!(MlKem1024Ct::from_slice(&[0u8; 10]), Err(MlKemError::InvalidLength));
    assert_eq!(MlKem1024Dk::from_slice(&[0u8; 10]).err(), Some(MlKemError::InvalidLength));
}

#[test]
fn test_dk_redacted_debug_and_zeroize() {
    let (_, mut dk) = keygen_from_seed(&[0xABu8; 32], &[0xCDu8; 32]);
    assert_eq!(format!("{dk:?}"), "MlKem1024Dk([REDACTED])");
    assert!(dk.as_bytes().iter().any(|&b| b != 0));
    dk.zeroize();
    assert!(dk.as_bytes().iter().all(|&b| b == 0));
}

#[test]
fn test_mlkem1024_dk_validation_fips203() {
    use crate::crypto::hash::keccak::sha3::sha3_256;
    use super::super::params::POLYVEC_BYTES;

    let (_, dk) = keygen_from_seed(&[0x12u8; 32], &[0x34u8; 32]);
    assert!(MlKem1024Dk::from_slice(dk.as_bytes()).is_ok());

    // Flip 1 bit in h_ek -> InvalidDecapsulationKey.
    let mut bad_h = *dk.as_bytes();
    bad_h[POLYVEC_BYTES + EK_BYTES] ^= 0x01;
    assert_eq!(MlKem1024Dk::from_slice(&bad_h).err(), Some(MlKemError::InvalidDecapsulationKey));

    // Set t_bytes[0] coeff >= 3329 and recompute h_ek -> still rejected by modulus check!
    let mut bad_t = *dk.as_bytes();
    bad_t[POLYVEC_BYTES] = 0xFF;
    bad_t[POLYVEC_BYTES + 1] |= 0x0F;
    let new_h = sha3_256(&bad_t[POLYVEC_BYTES..POLYVEC_BYTES + EK_BYTES]);
    bad_t[POLYVEC_BYTES + EK_BYTES..POLYVEC_BYTES + EK_BYTES + 32].copy_from_slice(&new_h);
    assert_eq!(MlKem1024Dk::from_slice(&bad_t).err(), Some(MlKemError::InvalidDecapsulationKey));
}
