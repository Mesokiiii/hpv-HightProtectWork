//! Independent core/geodata upstream URL validation and atomic artifact staging.

pub mod github;
pub mod staging;
pub(crate) mod staging_fs;

pub use github::{
    compare_release_tags, is_tag_newer, validate_release_url, AllowedUpstream, ReleaseTag,
    GEODATA_RELEASES_PREFIX, SINGBOX_RELEASES_PREFIX, XRAY_RELEASES_PREFIX,
};
pub use staging::stage_verified_artifact;
