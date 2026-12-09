//! Traffic-analysis countermeasures: constant-size bucket padding, CRIME-safe LZ4, and jitter.

pub mod compress;
pub mod frame;
pub mod jitter;

pub use compress::{
    compress_and_pad, unpad_and_decompress, MAX_RAW_BUCKET_PAYLOAD, MODE_LZ4, MODE_RAW,
};
pub use frame::{
    pad_payload, select_bucket, unpad_payload, BUCKETS, MAX_BUCKET_PAYLOAD, PAD_LEN_HEADER,
};
pub use jitter::{compute_jitter_us, JitterConfig, JitterGenerator};
