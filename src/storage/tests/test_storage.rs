//! Unit tests for Castagnoli CRC32C, WAL framing, torn-tail recovery, and compaction.

use std::fs::OpenOptions;
use std::io::Write;

use crate::storage::format::crc32c::{crc32c, crc32c_scalar, crc32c_update};
use crate::storage::format::record::{
    decode_record, encode_record, kind, WalRecord, HEADER_LEN, TRAILER_LEN,
};
use crate::storage::format::wal::WalFile;
use crate::storage::tests::TempDir;
use crate::storage::StorageError;

#[test]
fn crc32c_castagnoli_known_vector_and_parity() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c_scalar(0, b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(b""), 0x0000_0000);

    let part = crc32c_update(0, b"1234");
    assert_eq!(crc32c_update(part, b"56789"), 0xE306_9283);

    // Runtime SSE4.2 path matches scalar table across all tail alignments.
    let mut buf = [0u8; 137];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    for len in 0..=buf.len() {
        assert_eq!(crc32c(&buf[..len]), crc32c_scalar(0, &buf[..len]));
    }
}

#[test]
fn wal_record_detects_truncation_crc_and_blake3_tampering() {
    let rec = WalRecord {
        seq: 42,
        kind: kind::SETTINGS,
        payload: b"hello-pq-wal".to_vec(),
    };
    let encoded = encode_record(&rec).expect("encode record");
    assert_eq!(encoded.len(), HEADER_LEN + rec.payload.len() + TRAILER_LEN);

    let (decoded, consumed) = decode_record(&encoded).expect("decode record");
    assert_eq!(consumed, encoded.len());
    assert_eq!(decoded, rec);

    assert_eq!(decode_record(&encoded[..5]), Err(StorageError::TruncatedRecord));
    assert_eq!(
        decode_record(&encoded[..encoded.len() - 1]),
        Err(StorageError::TruncatedRecord)
    );

    // Single bit flip in payload caught by CRC32C.
    let mut flipped = encoded.clone();
    flipped[HEADER_LEN] ^= 0x01;
    assert!(matches!(decode_record(&flipped), Err(StorageError::CrcMismatch { .. })));

    // Corrupted BLAKE3-16 tag with intact CRC32C caught by constant-time BLAKE3 check.
    let mut bad_tag = encoded;
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0x80;
    assert_eq!(decode_record(&bad_tag), Err(StorageError::HashMismatch { seq: 42 }));
}

#[test]
fn wal_file_append_replay_torn_tail_and_compact() {
    let dir = TempDir::new("wal");
    let path = dir.path().join("state.wal");

    {
        let mut wal = WalFile::open(&path).expect("open wal");
        assert_eq!(wal.append(kind::META_PUT, b"v1").expect("append 1"), 1);
        assert_eq!(wal.append(kind::META_PUT, b"v2").expect("append 2"), 2);
        assert_eq!(wal.append(kind::META_PUT, b"v3").expect("append 3"), 3);
    }

    // Simulate power loss mid-write by appending a partial 4th record at the tail.
    let partial = encode_record(&WalRecord {
        seq: 4,
        kind: kind::META_PUT,
        payload: b"torn-payload-never-finished".to_vec(),
    })
    .expect("encode partial");
    {
        let mut raw = OpenOptions::new().append(true).open(&path).expect("open raw");
        raw.write_all(&partial[..HEADER_LEN + 7]).expect("write torn tail");
    }

    // Reopen recovers cleanly, ignores partial record 4, and supports compaction.
    let mut wal = WalFile::open(&path).expect("reopen wal");
    let replayed = wal.replay().expect("replay wal");
    assert_eq!(replayed.len(), 3);
    assert_eq!(replayed[2].payload, b"v3");
    assert_eq!(wal.append(kind::META_PUT, b"v4").expect("append 4"), 4);

    let before_size = wal.byte_len();
    wal.compact(&[(kind::META_PUT, b"v4".to_vec())]).expect("compact wal");
    assert!(wal.byte_len() < before_size);
    let after = wal.replay().expect("replay compacted");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].seq, 1);
    assert_eq!(after[0].payload, b"v4");
}
