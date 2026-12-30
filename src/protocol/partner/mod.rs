//! HPW-Crypt v1 partner provisioning, post-quantum subscription envelopes,
//! scoped device identity (PoP), policy flags, and signed provider manifests.

pub mod client_keys;
pub mod device_auth;
pub mod manifest;
pub mod policy;
pub mod tier_a;
mod tier_a_codec;
pub mod tier_b;
mod tier_b_kdf;

#[cfg(test)]
mod tests;

pub use client_keys::{client_tier_a_public, client_tier_a_secret, CLIENT_LINK_EPOCH};
pub use device_auth::{verify_fetch_sig, DeviceIdentity};
pub use manifest::{
    canonical_manifest_bytes, sign_sub_body, verify_manifest_json, verify_sub_body,
    ProviderManifest,
};
pub use policy::PolicyFlags;
pub use tier_a::{open_crypt1, seal_crypt1, Crypt1Payload};
pub use tier_b::{open_tier_b, seal_tier_b, TierBEnvelope};
