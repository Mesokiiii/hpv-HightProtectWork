//! Strong newtypes and error enum for NIST FIPS 203 ML-KEM-1024.

use core::fmt;

use crate::crypto::hash::keccak::sha3::sha3_256;
use crate::lowlevel::ct::ct_eq_32;
use crate::lowlevel::memory::Zeroize;

use super::params::{CT_BYTES, DK_BYTES, EK_BYTES, POLYVEC_BYTES, SS_BYTES};
use super::polyvec::PolyVec;

/// Errors returned by ML-KEM-1024 validation and key deserialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlKemError {
    /// Encapsulation key failed FIPS 203 Section 7.2 modulus check (coefficient >= 3329).
    InvalidEncapsulationKey,
    /// Decapsulation key failed structural check.
    InvalidDecapsulationKey,
    /// Input byte slice had an unexpected length.
    InvalidLength,
}

impl fmt::Display for MlKemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncapsulationKey => f.write_str("invalid ML-KEM-1024 encapsulation key"),
            Self::InvalidDecapsulationKey => f.write_str("invalid ML-KEM-1024 decapsulation key"),
            Self::InvalidLength => f.write_str("invalid ML-KEM-1024 byte slice length"),
        }
    }
}

impl std::error::Error for MlKemError {}

/// ML-KEM-1024 encapsulation (public) key (`1568` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKem1024Ek(pub [u8; EK_BYTES]);

impl MlKem1024Ek {
    /// Parses and validates an encapsulation key from a byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, MlKemError> {
        let arr: [u8; EK_BYTES] = slice.try_into().map_err(|_| MlKemError::InvalidLength)?;
        let ek = Self(arr);
        ek.validate()?;
        Ok(ek)
    }

    /// Returns the raw 1568-byte encapsulation key.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; EK_BYTES] {
        &self.0
    }

    /// Runs FIPS 203 Section 7.2 encapsulation key modulus check (`all coeffs < 3329`).
    pub fn validate(&self) -> Result<(), MlKemError> {
        let t_bytes: &[u8; POLYVEC_BYTES] = (&self.0[..POLYVEC_BYTES]).try_into().unwrap();
        PolyVec::from_bytes_12_checked(t_bytes)
            .map(|_| ())
            .ok_or(MlKemError::InvalidEncapsulationKey)
    }
}

/// ML-KEM-1024 decapsulation (secret) key (`3168` bytes); zeroized on `Drop`.
#[derive(Clone)]
pub struct MlKem1024Dk(pub [u8; DK_BYTES]);

impl MlKem1024Dk {
    /// Parses and validates a decapsulation key from a 3168-byte slice (FIPS 203 Section 7.3).
    pub fn from_slice(slice: &[u8]) -> Result<Self, MlKemError> {
        let arr: [u8; DK_BYTES] = slice.try_into().map_err(|_| MlKemError::InvalidLength)?;
        let dk = Self(arr);
        dk.validate()?;
        Ok(dk)
    }

    /// Runs FIPS 203 Section 7.3 decapsulation key checks (`SHA3-256(ek_pke) == h_ek`, `t < q`).
    pub fn validate(&self) -> Result<(), MlKemError> {
        let ek_end = POLYVEC_BYTES + EK_BYTES;
        let ek_pke = &self.0[POLYVEC_BYTES..ek_end];
        let t_bytes: &[u8; POLYVEC_BYTES] = (&ek_pke[..POLYVEC_BYTES]).try_into().unwrap();
        let h_ek: &[u8; 32] = (&self.0[ek_end..ek_end + 32]).try_into().unwrap();
        if !ct_eq_32(&sha3_256(ek_pke), h_ek)
            || PolyVec::from_bytes_12_checked(t_bytes).is_none()
        {
            return Err(MlKemError::InvalidDecapsulationKey);
        }
        Ok(())
    }

    /// Returns the raw 3168-byte decapsulation key.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; DK_BYTES] {
        &self.0
    }

    /// Extracts the embedded 1568-byte encapsulation key slice.
    #[inline]
    pub fn ek_bytes(&self) -> &[u8] {
        &self.0[POLYVEC_BYTES..POLYVEC_BYTES + EK_BYTES]
    }
}

impl fmt::Debug for MlKem1024Dk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlKem1024Dk([REDACTED])")
    }
}

impl Zeroize for MlKem1024Dk {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for MlKem1024Dk {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// ML-KEM-1024 ciphertext (`1568` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKem1024Ct(pub [u8; CT_BYTES]);

impl MlKem1024Ct {
    /// Parses a ciphertext from a 1568-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, MlKemError> {
        let arr: [u8; CT_BYTES] = slice.try_into().map_err(|_| MlKemError::InvalidLength)?;
        Ok(Self(arr))
    }

    /// Returns the raw 1568-byte ciphertext.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; CT_BYTES] {
        &self.0
    }
}

/// ML-KEM-1024 shared secret (`32` bytes).
pub type MlKem1024Ss = [u8; SS_BYTES];
