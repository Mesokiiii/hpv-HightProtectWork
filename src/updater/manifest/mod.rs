//! Signed manifest schema, canonical binary codec, and PQ + dual-hash verification.

pub mod codec;
pub mod format;
pub mod semver;
pub mod verify;

pub use codec::{decode_manifest, encode_manifest, MANIFEST_MAGIC, MAX_MANIFEST_BYTES};
pub use format::{ReleaseAsset, ReleaseManifest, SemVer};
pub use verify::{
    compute_asset_digests, sign_manifest, verify_asset_bytes, verify_asset_file, verify_manifest,
};
