//! RFC 8032 Ed25519 classical signature suite over Curve25519.

pub(crate) mod consts;
pub(crate) mod coords;
pub mod ops;
pub mod point;
pub mod scalar;
pub mod sha512;
pub(crate) mod tables;
pub(crate) mod vartime;

pub use ops::{verify, Ed25519Public, Ed25519Secret, Ed25519Sig};
