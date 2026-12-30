//! Low-level WAL framing, binary codec, CRC32C acceleration, and crash-safe WAL file.

pub mod codec;
pub mod crc32c;
pub mod reader;
pub mod record;
pub mod wal;
mod wal_io;
mod wal_os;

pub use crc32c::{crc32c, crc32c_scalar, crc32c_update};
pub use reader::{Reader, MAX_FIELD_LEN};
pub use record::{
    decode_record, encode_record, encode_record_into, kind, WalRecord, COMPRESS_THRESHOLD,
    HEADER_LEN, KIND_FLAG_COMPRESSED, MAX_PAYLOAD_LEN, TRAILER_LEN, WAL_MAGIC,
};
pub use wal::WalFile;
