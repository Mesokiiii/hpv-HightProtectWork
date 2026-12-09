//! Bit-exact equivalence tests for accelerated Ed25519 (const Fe, comb table, Strauss wNAF).

use crate::crypto::classical::fe25519::Fe;
use super::super::ed25519::{consts, point::ExtPoint, tables, vartime};

#[test]
fn ed25519_const_fe_and_fast_scalarmult_match_reference() {
    assert_eq!(consts::FE_D, Fe::from_bytes(&consts::D_BYTES));
    assert_eq!(consts::FE_D2, Fe::from_bytes(&consts::D2_BYTES));
    assert_eq!(consts::FE_BX, Fe::from_bytes(&consts::BX_BYTES));
    assert_eq!(consts::FE_BY, Fe::from_bytes(&consts::BY_BYTES));
    assert_eq!(consts::FE_BT, Fe::from_bytes(&consts::BT_BYTES));

    let b = ExtPoint::basepoint();
    let cases: [[u8; 32]; 7] = [
        [0u8; 32],
        { let mut s = [0u8; 32]; s[0] = 1; s },
        { let mut s = [0u8; 32]; s[0] = 8; s },
        [0x7fu8; 32],
        [0xffu8; 32],
        { let mut s = [0x5au8; 32]; s[0] = 0x88; s[31] = 0x10; s },
        core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(13)),
    ];
    for s in &cases {
        let fast = tables::scalarmult_base_ct(s);
        let slow = b.scalarmult_ct(s);
        assert!(fast.ct_eq(&slow));
        assert_eq!(fast.encode(), slow.encode());
    }
}

#[test]
fn ed25519_vartime_double_scalarmult_matches_reference() {
    let b = ExtPoint::basepoint();
    let a_pt = tables::scalarmult_base_ct(&[0x3du8; 32]).neg();
    let pairs: [([u8; 32], [u8; 32]); 6] = [
        ([0u8; 32], [0u8; 32]),
        ([0u8; 32], [0x42u8; 32]),
        ([0x19u8; 32], [0u8; 32]),
        ({ let mut s = [0u8; 32]; s[0] = 1; s }, { let mut s = [0u8; 32]; s[0] = 63; s }),
        ([0xffu8; 32], [0xffu8; 32]),
        (
            core::array::from_fn(|i| (i as u8).wrapping_mul(19).wrapping_add(5)),
            core::array::from_fn(|i| (i as u8).wrapping_mul(53).wrapping_add(9)),
        ),
    ];
    for (ka, kb) in &pairs {
        let fast = vartime::vartime_double_scalarmult(ka, &a_pt, kb);
        let slow = a_pt.scalarmult_ct(ka).add(&b.scalarmult_ct(kb));
        assert!(fast.ct_eq(&slow));
        assert_eq!(fast.encode(), slow.encode());
    }
}
