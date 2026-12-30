//! Unit tests for CRC32C, WAL framing, rollback, codecs, and `.hpwroute` bundle guards.

use std::fs::{self, OpenOptions};
use std::io::Write;

use crate::crypto::signatures::ed25519::Ed25519Secret;
use crate::protocol::{ProxyKind, ServerProfile, SubscriptionMeta};
use crate::storage::format::codec::try_put_bytes;
use crate::storage::format::crc32c::{crc32c, crc32c_scalar, crc32c_update};
use crate::storage::format::reader::MAX_FIELD_LEN;
use crate::storage::format::record::{decode_record, encode_record, kind, WalRecord, HEADER_LEN, TRAILER_LEN};
use crate::storage::format::wal::WalFile;
use crate::storage::store::profile_codec::encode_profile;
use crate::storage::store::profiles::ProfileStore;
use crate::storage::store::route_bundle::{pack_signed_routes, parse_rules_json, unpack_and_verify_routes};
use crate::storage::store::sub_codec::{decode_subscription, try_encode_subscription, SubscriptionEntry};
use crate::storage::tests::TempDir;
use crate::storage::StorageError;

#[test]
fn crc32c_castagnoli_known_vector_and_parity() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c_scalar(0, b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(b""), 0);
    assert_eq!(crc32c_update(crc32c_update(0, b"1234"), b"56789"), 0xE306_9283);
    let mut buf = [0u8; 137];
    for (i, b) in buf.iter_mut().enumerate() { *b = (i as u8).wrapping_mul(37).wrapping_add(11); }
    for len in 0..=buf.len() { assert_eq!(crc32c(&buf[..len]), crc32c_scalar(0, &buf[..len])); }
}

#[test]
fn wal_record_detects_truncation_crc_and_blake3_tampering() {
    let rec = WalRecord { seq: 42, kind: kind::SETTINGS, payload: b"hello-pq-wal".to_vec() };
    let encoded = encode_record(&rec).expect("encode record");
    assert_eq!(encoded.len(), HEADER_LEN + rec.payload.len() + TRAILER_LEN);
    let (decoded, consumed) = decode_record(&encoded).expect("decode record");
    assert_eq!((consumed, decoded), (encoded.len(), rec));
    assert_eq!(decode_record(&encoded[..5]), Err(StorageError::TruncatedRecord));
    assert_eq!(decode_record(&encoded[..encoded.len() - 1]), Err(StorageError::TruncatedRecord));
    let mut flipped = encoded.clone();
    flipped[HEADER_LEN] ^= 0x01;
    assert!(matches!(decode_record(&flipped), Err(StorageError::CrcMismatch { .. })));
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
        assert_eq!((wal.append(kind::META_PUT, b"v1").unwrap(), wal.append(kind::META_PUT, b"v2").unwrap(), wal.append(kind::META_PUT, b"v3").unwrap()), (1, 2, 3));
    }
    let partial = encode_record(&WalRecord { seq: 4, kind: kind::META_PUT, payload: b"torn-payload-never-finished".to_vec() }).unwrap();
    OpenOptions::new().append(true).open(&path).unwrap().write_all(&partial[..HEADER_LEN + 7]).unwrap();

    let mut wal = WalFile::open(&path).expect("reopen wal");
    let replayed = wal.replay().expect("replay wal");
    assert_eq!((replayed.len(), replayed[2].payload.as_slice()), (3, b"v3".as_slice()));
    assert_eq!(wal.append(kind::META_PUT, b"v4").expect("append 4"), 4);

    let before_size = wal.byte_len();
    wal.compact(&[(kind::META_PUT, b"v4".to_vec())]).expect("compact wal");
    assert!(wal.byte_len() < before_size);
    let after = wal.replay().expect("replay compacted");
    assert_eq!((after.len(), after[0].seq, after[0].payload.as_slice()), (1, 1, b"v4".as_slice()));
}

#[test]
fn wal_partial_append_rollback_seq_overflow_and_unknown_preserve() {
    let dir = TempDir::new("wal_rollback");
    let path = dir.path().join("state.wal");
    {
        let mut wal = WalFile::open(&path).unwrap();
        assert_eq!(wal.append(kind::META_PUT, b"ok").unwrap(), 1);
        let before = wal.byte_len();
        assert!(wal.fail_partial_append_for_test(b"partial-junk-bytes").is_err());
        assert_eq!((fs::metadata(&path).unwrap().len(), wal.replay().unwrap().len()), (before, 1));
        wal.force_seq_exhausted_for_test();
        assert!(wal.append(kind::META_PUT, b"overflow").is_err());
        assert_eq!(fs::metadata(&path).unwrap().len(), before);
    }
    let p_path = dir.path().join("profiles.wal");
    WalFile::open(&p_path).unwrap().append(42, b"future-record-v99").unwrap();
    ProfileStore::open(&p_path).unwrap().compact().unwrap();
    assert!(WalFile::open(&p_path).unwrap().replay().unwrap().iter().any(|r| r.kind == 42 && r.payload == b"future-record-v99"));
}

#[test]
fn codec_enforces_max_field_len_caps_v5_policy_sync_and_bundle_guards() {
    let big = "a".repeat(MAX_FIELD_LEN + 1);
    assert!(try_put_bytes(&mut Vec::new(), big.as_bytes(), MAX_FIELD_LEN).is_err());
    let mut p = ServerProfile::new(ProxyKind::Vless, "edge.example.com".into(), 443);
    p.path = big.clone();
    assert!(encode_profile(&p).is_err());

    let mut entry = SubscriptionEntry { tag: "t".into(), url: big, meta: SubscriptionMeta::default() };
    assert!(try_encode_subscription(&entry).is_err());
    entry.url = "https://example.com".into();
    entry.meta.extra_headers = (0..65).map(|i| (format!("h{i}"), "v".into())).collect();
    assert!(try_encode_subscription(&entry).is_err());
    entry.meta.extra_headers.clear();
    entry.meta.mirrors = vec!["https://m.example".into(); 5];
    assert!(try_encode_subscription(&entry).is_err());
    entry.meta.mirrors.clear();
    (entry.meta.hwid_required, entry.meta.hide_settings, entry.meta.update_always) = (true, true, true);
    let dec = decode_subscription(&try_encode_subscription(&entry).unwrap()).unwrap();
    assert_eq!(dec.meta.policy_flags & ((1 << 0) | (1 << 8) | (1 << 16)), (1 << 0) | (1 << 8) | (1 << 16));

    assert!(parse_rules_json(&" ".repeat(2 * 1024 * 1024 + 1)).is_err());
    for bad_json in [
        r#"[{"kind":"cidr_v4","expr":"10.0.0.0/8","action":"direct"}]"#,
        r#"[{"kind":"cidr_v4","expr":"100.64.0.0/10","action":"direct"}]"#,
        r#"[{"kind":"cidr_v4","expr":"255.255.255.255/32","action":"block"}]"#,
        r#"[{"kind":"cidr_v6","expr":"fc00::/7","action":"direct"}]"#,
        r#"[{"kind":"cidr_v6","expr":"2001::/32","action":"direct"}]"#,
        r#"[{"kind":"cidr_v6","expr":"2002:7f00::/24","action":"direct"}]"#,
        r#"[{"kind":"cidr_v6","expr":"64:ff9b:1::/48","action":"direct"}]"#,
        r#"[{"kind":"cidr_v6","expr":"fec0::/10","action":"direct"}]"#,
        r#"[{"kind":"domain_exact","expr":"github.com","action":"block"}]"#,
        r#"[{"kind":"domain_exact","expr":"release-assets.githubusercontent.com","action":"block"}]"#,
        r#"[{"kind":"domain_exact","expr":"0x7f000001","action":"block"}]"#,
        r#"[{"kind":"process","expr":"xray.exe.","action":"block"}]"#,
        r#"[{"kind":"process","expr":"xray.exe::$DATA","action":"block"}]"#,
    ] {
        assert!(parse_rules_json(bad_json).is_err(), "bundle should reject {bad_json}");
    }
    let sk = Ed25519Secret::from_seed(&[7u8; 32]);
    let ok = parse_rules_json(r#"[{"kind":"domain_suffix","expr":"example.org","action":"direct"}]"#).unwrap();
    let (bundle, digest) = pack_signed_routes(&ok, &sk).unwrap();
    assert_eq!(unpack_and_verify_routes(&bundle, Some(&digest), Some(&sk.public_key().0)).unwrap().rules.len(), 1);
}
