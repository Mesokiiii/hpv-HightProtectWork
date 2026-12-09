//! NIST FIPS 203 ML-KEM-1024 KeyGen, Encaps, and constant-time FO Decaps (Algorithms 16–18).

use crate::crypto::hash::keccak::sha3::{sha3_256, sha3_512};
use crate::crypto::hash::keccak::shake::Shake256;
use crate::lowlevel::ct::{ct_cmov_bytes, ct_eq_slice};
use crate::lowlevel::memory::Zeroize;

use super::indcpa::{kpke_decrypt, kpke_encrypt, kpke_encrypt_with_t, kpke_keygen};
use super::params::{DK_BYTES, EK_BYTES, POLYVEC_BYTES};
use super::polyvec::PolyVec;
pub use super::types::{MlKem1024Ct, MlKem1024Dk, MlKem1024Ek, MlKem1024Ss, MlKemError};

/// FIPS 203 Algorithm 16 (`ML-KEM.KeyGen_internal`): derives an ML-KEM-1024 keypair
/// deterministically from 32-byte seeds `d` (K-PKE seed) and `z` (implicit rejection seed).
pub fn keygen_from_seed(d: &[u8; 32], z: &[u8; 32]) -> (MlKem1024Ek, MlKem1024Dk) {
    let (ek_pke, mut dk_pke) = kpke_keygen(d);
    let h_ek = sha3_256(&ek_pke);

    let mut dk = [0u8; DK_BYTES];
    let ek_end = POLYVEC_BYTES + EK_BYTES;
    dk[..POLYVEC_BYTES].copy_from_slice(&dk_pke);
    dk[POLYVEC_BYTES..ek_end].copy_from_slice(&ek_pke);
    dk[ek_end..ek_end + 32].copy_from_slice(&h_ek);
    dk[ek_end + 32..].copy_from_slice(z);

    dk_pke.zeroize();
    (MlKem1024Ek(ek_pke), MlKem1024Dk(dk))
}

/// FIPS 203 Algorithm 17 (`ML-KEM.Encaps_internal`): validates `ek` (Section 7.2 modulus check),
/// encapsulates 32-byte randomness `m`, and returns `(ciphertext, shared_secret)`.
pub fn encaps_from_coins(
    ek: &MlKem1024Ek,
    m: &[u8; 32],
) -> Result<(MlKem1024Ct, [u8; 32]), MlKemError> {
    let t_bytes: &[u8; POLYVEC_BYTES] = (&ek.0[..POLYVEC_BYTES]).try_into().unwrap();
    let t_hat = PolyVec::from_bytes_12_checked(t_bytes)
        .ok_or(MlKemError::InvalidEncapsulationKey)?;
    let rho: &[u8; 32] = (&ek.0[POLYVEC_BYTES..]).try_into().unwrap();

    let h_ek = sha3_256(&ek.0);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(m);
    g_in[32..].copy_from_slice(&h_ek);

    let mut g_out = sha3_512(&g_in);
    g_in.zeroize();

    let mut shared_secret = [0u8; 32];
    let mut coins = [0u8; 32];
    shared_secret.copy_from_slice(&g_out[..32]);
    coins.copy_from_slice(&g_out[32..]);
    g_out.zeroize();

    let ct = kpke_encrypt_with_t(&t_hat, rho, m, &coins);
    coins.zeroize();
    Ok((MlKem1024Ct(ct), shared_secret))
}

/// FIPS 203 Algorithm 18 (`ML-KEM.Decaps_internal`) with constant-time Fujisaki-Okamoto
/// implicit rejection: returns `K` on valid ciphertext or `J(z || ct)` on tampered ciphertext.
pub fn decaps(dk: &MlKem1024Dk, ct: &MlKem1024Ct) -> [u8; 32] {
    let ek_end = POLYVEC_BYTES + EK_BYTES;
    let dk_pke: &[u8; POLYVEC_BYTES] = (&dk.0[..POLYVEC_BYTES]).try_into().unwrap();
    let ek_pke: &[u8; EK_BYTES] = (&dk.0[POLYVEC_BYTES..ek_end]).try_into().unwrap();
    let h_ek = &dk.0[ek_end..ek_end + 32];
    let z = &dk.0[ek_end + 32..];

    let mut m_prime = kpke_decrypt(dk_pke, &ct.0);

    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(&m_prime);
    g_in[32..].copy_from_slice(h_ek);
    let mut g_out = sha3_512(&g_in);
    g_in.zeroize();

    let mut k_prime = [0u8; 32];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&g_out[..32]);
    r_prime.copy_from_slice(&g_out[32..]);
    g_out.zeroize();

    let mut xof = Shake256::new();
    xof.update(z);
    xof.update(&ct.0);
    xof.finalize_xof();
    let mut k_bar = [0u8; 32];
    xof.squeeze(&mut k_bar);

    let mut ct_prime = kpke_encrypt(ek_pke, &m_prime, &r_prime);

    // Constant-time FO implicit rejection: overwrite k_prime with k_bar iff ct != ct_prime.
    let valid = ct_eq_slice(&ct.0, &ct_prime);
    let reject_choice = (!valid) as u8;
    ct_cmov_bytes(&mut k_prime, &k_bar, reject_choice);

    m_prime.zeroize();
    r_prime.zeroize();
    k_bar.zeroize();
    ct_prime.zeroize();
    k_prime
}
