//! Differential parity tests: 4x64-bit BMI2/ADX vs 5x51-bit portable Curve25519 & X25519.

#[cfg(target_arch = "x86_64")]
mod x86_parity {
    use crate::crypto::classical::fe25519::{
        bmi2::{
            invert::{invert_fe64, invert_fe_bmi2, pow22523_fe64, pow22523_fe_bmi2},
            is_bmi2_adx_available, Fe64,
        },
        Fe,
    };
    use crate::crypto::classical::x25519::{
        ladder::{x25519_base_portable, x25519_scalarmult_portable},
        ladder_bmi2::{x25519_base_bmi2, x25519_scalarmult_bmi2},
    };

    use super::super::hex32;

    fn next_bytes32(state: &mut u64) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_exact_mut(8) {
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes());
        }
        out
    }

    #[test]
    fn fe64_boundary_and_field_parity() {
        // Max 256-bit edge case: 2^256 - 1 == 37 (mod 2^255 - 19).
        let m = Fe64([u64::MAX; 4]);
        assert_eq!(m.to_bytes(), Fe::from_u64(37).to_bytes());
        assert_eq!(m.add(m).to_bytes(), Fe::from_u64(74).to_bytes());
        assert_eq!(Fe64::ZERO.sub(m).to_bytes(), Fe::from_u64(37).neg().to_bytes());
        assert_eq!(m.mul_small(121_665).to_bytes(), Fe::from_u64(37 * 121_665).to_bytes());
        assert_eq!(Fe64([u64::MAX - 37, u64::MAX, u64::MAX, u64::MAX]).to_bytes(), [0u8; 32]);
        assert_eq!(Fe64([u64::MAX - 18, u64::MAX, u64::MAX, 0x7fff_ffff_ffff_ffff]).to_bytes(), [0u8; 32]);
        assert_eq!(Fe64([0, 0, 0, 0x8000_0000_0000_0000]).to_bytes(), Fe::from_u64(19).to_bytes());
        let has_adx = is_bmi2_adx_available();
        if has_adx {
            unsafe {
                assert_eq!(m.square().to_bytes(), Fe::from_u64(37 * 37).to_bytes());
                assert_eq!(m.mul(m).to_bytes(), Fe::from_u64(37 * 37).to_bytes());
                assert_eq!(invert_fe64(Fe64::ZERO).to_bytes(), [0u8; 32]);
            }
        }

        let mut rng = 0x2551_9bad_c0de_f00du64;
        for _ in 0..32 {
            let (ba, bb) = (next_bytes32(&mut rng), next_bytes32(&mut rng));
            let (fa, fb) = (Fe::from_bytes(&ba), Fe::from_bytes(&bb));
            let (xa, xb) = (Fe64::from_bytes(&ba), Fe64::from_bytes(&bb));

            assert_eq!(Fe64::from_fe(&fa).to_bytes(), fa.to_bytes());
            assert_eq!(xa.to_fe().to_bytes(), fa.to_bytes());
            assert_eq!(xa.add(xb).to_bytes(), fa.add(&fb).to_bytes());
            assert_eq!(xa.sub(xb).to_bytes(), fa.sub(&fb).to_bytes());
            assert_eq!(xa.mul_small(121_665).to_bytes(), fa.mul_small(121_665).to_bytes());
            assert_eq!(xa.mul_small(9).to_bytes(), fa.mul_small(9).to_bytes());
            if has_adx {
                unsafe {
                    assert_eq!(xa.mul(xb).to_bytes(), fa.mul(&fb).to_bytes());
                    assert_eq!(xa.square().to_bytes(), fa.square().to_bytes());
                    assert_eq!(invert_fe64(xa).mul(xa).to_bytes(), Fe::ONE.to_bytes());
                    assert_eq!(pow22523_fe64(xa).pow2k(3).mul(xa.square().square()).to_bytes(), Fe::ONE.to_bytes());
                    assert_eq!(pow22523_fe64(xa).to_bytes(), fa.pow22523().to_bytes());
                    assert_eq!(invert_fe_bmi2(&fa).mul(&fa), Fe::ONE);
                    assert_eq!(pow22523_fe_bmi2(&fa).to_bytes(), pow22523_fe64(xa).to_bytes());
                }
            }
        }
    }

    #[test]
    fn x25519_bmi2_vs_portable_rfc7748_and_chain() {
        let s1 = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u1 = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let e1 = hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        let s2 = hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u2 = hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        let e2 = hex32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
        assert_eq!(x25519_scalarmult_portable(&s1, &u1), e1);
        assert_eq!(x25519_scalarmult_portable(&s2, &u2), e2);
        if !is_bmi2_adx_available() {
            return;
        }
        unsafe {
            assert_eq!(x25519_scalarmult_bmi2(&s1, &u1), e1);
            assert_eq!(x25519_scalarmult_bmi2(&s2, &u2), e2);
            let mut u1_hi = u1;
            u1_hi[31] |= 0x80;
            assert_eq!(x25519_scalarmult_bmi2(&s1, &u1_hi), e1);

            let (mut kp, mut kb) = ([0u8; 32], [0u8; 32]);
            kp[0] = 9;
            kb[0] = 9;
            let (mut up, mut ub) = (kp, kb);
            for _ in 0..1000 {
                let np = x25519_scalarmult_portable(&kp, &up);
                let nb = x25519_scalarmult_bmi2(&kb, &ub);
                assert_eq!(np, nb);
                up = kp;
                kp = np;
                ub = kb;
                kb = nb;
            }
            let expected = hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
            assert_eq!(kp, expected);
            assert_eq!(kb, expected);
        }
    }

    #[test]
    fn x25519_bmi2_vs_portable_low_order_and_random_parity() {
        if !is_bmi2_adx_available() {
            return;
        }
        let sk = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let low_order = [
            hex32("0000000000000000000000000000000000000000000000000000000000000000"),
            hex32("0100000000000000000000000000000000000000000000000000000000000000"),
            hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        ];
        let mut base9 = [0u8; 32];
        base9[0] = 9;
        unsafe {
            for pt in low_order {
                assert_eq!(x25519_scalarmult_portable(&sk, &pt), [0u8; 32]);
                assert_eq!(x25519_scalarmult_bmi2(&sk, &pt), [0u8; 32]);
            }
            let mut rng = 0x7748_cafe_babe_1337u64;
            for _ in 0..32 {
                let (s, u) = (next_bytes32(&mut rng), next_bytes32(&mut rng));
                assert_eq!(x25519_scalarmult_bmi2(&s, &u), x25519_scalarmult_portable(&s, &u));
                let bp = x25519_base_portable(&s);
                let bb = x25519_base_bmi2(&s);
                assert_eq!(bb, bp);
                assert_eq!(bb, x25519_scalarmult_bmi2(&s, &base9));
            }
        }
    }
}
