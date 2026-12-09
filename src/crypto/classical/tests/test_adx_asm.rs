//! Targeted edge-case & differential tests for inline `asm!` `mulx`+`adcx`+`adox` kernels.

#[cfg(target_arch = "x86_64")]
mod adx_asm_tests {
    use crate::crypto::classical::fe25519::{
        bmi2::{
            is_bmi2_adx_available,
            mul_asm::fe64_mul_adx,
            square_asm::{fe64_sq_adx, fe64_sq_n_adx},
            Fe64,
        },
        Fe,
    };

    fn next_u64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_limbs(state: &mut u64) -> [u64; 4] {
        [next_u64(state), next_u64(state), next_u64(state), next_u64(state)]
    }

    /// Exhaustive boundary & carry-chain torture vectors for `fe64_mul_adx` & `fe64_sq_adx`.
    #[test]
    fn adx_asm_boundary_and_carry_torture() {
        if !is_bmi2_adx_available() {
            return;
        }
        const M: u64 = u64::MAX;
        const HI: u64 = 1u64 << 63;
        const LO63: u64 = 0x7fff_ffff_ffff_ffff;

        let vectors: &[[u64; 4]] = &[
            [0, 0, 0, 0],
            [1, 0, 0, 0],
            [9, 0, 0, 0],
            [0, 1, 0, 0],
            [0, 0, 1, 0],
            [0, 0, 0, 1],
            [M, M, M, M],         // 2^256 - 1 == 37 (mod p)
            [M - 37, M, M, M],    // 2^256 - 38 == 0 (mod p)
            [M - 38, M, M, M],    // 2^256 - 39 == -1 (mod p)
            [M - 18, M, M, LO63], // 2^255 - 19 == p == 0 (mod p)
            [M - 19, M, M, LO63], // 2^255 - 20 == p - 1 == -1 (mod p)
            [M - 17, M, M, LO63], // 2^255 - 18 == 1 (mod p)
            [0, 0, 0, HI],        // 2^255 == 19 (mod p)
            [0, 0, HI, HI],       // 2^191 + 2^255
            [HI, HI, HI, HI],     // MSB carry torture
            [M, 0, 0, M],         // sparse max limbs
            [M, 0, M, 0],         // alternating max (even)
            [0, M, 0, M],         // alternating max (odd)
            [0, 0, 0, M],         // top limb max only
        ];

        unsafe {
            // [u64::MAX; 4]^2 exercises full 4-limb carry chain wraparound + cmovc fold.
            assert_eq!(fe64_mul_adx(&[M; 4], &[M; 4]), [1369, 0, 0, 0]);
            assert_eq!(fe64_sq_adx(&[M; 4]), [1369, 0, 0, 0]);

            // Exact algebraic checks on p = 2^255 - 19, p - 1, and 2^255.
            let p = [M - 18, M, M, LO63];
            let pm1 = [M - 19, M, M, LO63];
            assert_eq!(Fe64(fe64_sq_adx(&p)).to_bytes(), [0u8; 32]);
            assert_eq!(Fe64(fe64_sq_adx(&pm1)).to_bytes(), Fe::ONE.to_bytes());
            assert_eq!(Fe64(fe64_mul_adx(&pm1, &pm1)).to_bytes(), Fe::ONE.to_bytes());
            assert_eq!(Fe64(fe64_sq_adx(&[0, 0, 0, HI])).to_bytes(), Fe::from_u64(361).to_bytes());

            // All 19x19 = 361 pairs cross-checked against 5x51-bit portable Fe.
            for &va in vectors {
                let fa = Fe64(va).to_fe();
                let sq = fe64_sq_adx(&va);
                let mul_self = fe64_mul_adx(&va, &va);
                let ref_sq = fa.square().to_bytes();
                assert_eq!(Fe64(sq).to_bytes(), ref_sq);
                assert_eq!(Fe64(mul_self).to_bytes(), ref_sq);
                assert_eq!(sq, mul_self);

                for &vb in vectors {
                    let fb = Fe64(vb).to_fe();
                    let ab = fe64_mul_adx(&va, &vb);
                    let ba = fe64_mul_adx(&vb, &va);
                    let ref_mul = fa.mul(&fb).to_bytes();
                    assert_eq!(Fe64(ab).to_bytes(), ref_mul);
                    assert_eq!(Fe64(ba).to_bytes(), ref_mul);
                }
            }
        }
    }

    /// Differential parity of `fe64_sq_n_adx` (n = 0..100) and 128 unmasked random pairs.
    #[test]
    fn adx_asm_sq_n_and_random_differential_parity() {
        if !is_bmi2_adx_available() {
            return;
        }
        let mut rng = 0xad12_c0de_2551_9999u64;
        let seeds = [
            [u64::MAX; 4],
            [u64::MAX - 19, u64::MAX, u64::MAX, 0x7fff_ffff_ffff_ffff],
            [0, 0, 0, 1u64 << 63],
            [9, 0, 0, 0],
            next_limbs(&mut rng),
            next_limbs(&mut rng),
        ];

        unsafe {
            for &seed in &seeds {
                let f_seed = Fe64(seed).to_fe();
                let mut zero_case = seed;
                fe64_sq_n_adx(&mut zero_case, 0);
                assert_eq!(zero_case, seed);

                for &n in &[1u32, 2, 3, 5, 10, 20, 50, 100] {
                    let mut looped = seed;
                    fe64_sq_n_adx(&mut looped, n);
                    let mut stepped = seed;
                    for _ in 0..n {
                        stepped = fe64_sq_adx(&stepped);
                    }
                    assert_eq!(looped, stepped);
                    assert_eq!(Fe64(looped).to_bytes(), f_seed.pow2k(n).to_bytes());
                }
            }

            for _ in 0..128 {
                let (a, b) = (next_limbs(&mut rng), next_limbs(&mut rng));
                let (fa, fb) = (Fe64(a).to_fe(), Fe64(b).to_fe());
                let (ab, ba) = (fe64_mul_adx(&a, &b), fe64_mul_adx(&b, &a));
                let (sq, aa) = (fe64_sq_adx(&a), fe64_mul_adx(&a, &a));
                assert_eq!(Fe64(ab).to_bytes(), fa.mul(&fb).to_bytes());
                assert_eq!(Fe64(ba).to_bytes(), fa.mul(&fb).to_bytes());
                assert_eq!(Fe64(sq).to_bytes(), fa.square().to_bytes());
                assert_eq!(sq, aa);
            }
        }
    }
}
