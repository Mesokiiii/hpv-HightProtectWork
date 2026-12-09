//! Classical Curve25519 field arithmetic (`fe25519`) and RFC 7748 X25519 engine.

pub mod fe25519;
pub mod x25519;

#[cfg(test)]
mod tests;

pub use fe25519::Fe;
pub use x25519::{x25519_base, x25519_scalarmult, X25519Error, X25519Public, X25519Secret};
