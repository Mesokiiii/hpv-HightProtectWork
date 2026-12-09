//! Zero-dependency CRC32C + BLAKE3 verified WAL storage and Xray config generator.

pub mod config_gen;
pub mod error;
pub mod format;
pub mod store;

#[cfg(test)]
mod tests;

pub use config_gen::{
    compute_file_sha3_512, generate_xray_config, verify_core_binary, verify_executable_path,
    CoreSupervisor, SupervisorConfig,
};
pub use error::StorageError;
pub use format::{
    crc32c, decode_record, encode_record, kind, WalFile, WalRecord, HEADER_LEN, TRAILER_LEN,
    WAL_MAGIC,
};
pub use store::{
    AppSettings, ProfileStore, RouteMatchKind, RouteRule, RouteRuleStore, SubscriptionEntry,
};
