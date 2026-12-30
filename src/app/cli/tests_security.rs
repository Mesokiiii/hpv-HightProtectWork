//! Security regression tests for CLI hex parsing, partner pin/opts, zip_store, ANSI, and release lock.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::hex_util::{parse_hex_exact, strip_ansi_ctrl};
use super::partner_cmd::{parse_partner_args, PartnerCmd};
use super::partner_ops::{load_ed25519_key, run_partner_cmd};
use super::release_cmd::ReleaseCmd;
use super::release_ops::run_release_cmd;
use super::zip_store::{crc32_ieee, write_store_zip_checked, write_store_zip_entries_checked, ZipEntry};
use crate::crypto::signatures::ed25519::Ed25519Secret;
use crate::protocol::partner::{client_tier_a_public, seal_crypt1, Crypt1Payload, PolicyFlags, CLIENT_LINK_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TmpDir(PathBuf);
impl TmpDir {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("hpw-cli-{tag}-{}-{}", std::process::id(), TMP_SEQ.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir_all(&d).expect("mkdir");
        Self(d)
    }
}
impl Drop for TmpDir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

#[test]
fn strict_hex_parser_rejects_utf8_and_plus_without_panic_or_byte_leak() {
    assert_eq!(parse_hex_exact::<32>(&"0x".chars().chain("ab".repeat(32).chars()).collect::<String>(), "PSK").unwrap(), [0xAB; 32]);
    let multibyte = "é".repeat(32); // 64 UTF-8 bytes!
    assert!(parse_hex_exact::<32>(&multibyte, "PSK").is_err());
    let plus = format!("+1{}", "a".repeat(62));
    assert!(parse_hex_exact::<32>(&plus, "PSK").is_err());
    let err = parse_hex_exact::<32>(&format!("zz{}", "a".repeat(62)), "PSK").unwrap_err();
    assert!(!err.contains("0x7a"), "must not leak raw byte in error: {err}");

    let tmp = TmpDir::new("keyhex");
    let kf = tmp.0.join("bad.hex");
    fs::write(&kf, multibyte.as_bytes()).unwrap();
    assert!(load_ed25519_key(&kf).is_err());
}

#[test]
fn partner_scan_opts_and_verify_unpinned_vs_pinned() {
    let args = vec!["verify".into(), "https://example.com/sub?a=1&b=2".into(), "--expected-pk".into(), "ab".repeat(32)];
    let cmd = parse_partner_args(&args).expect("parse verify");
    assert_eq!(cmd, PartnerCmd::Verify {
        input: "https://example.com/sub?a=1&b=2".into(),
        expected_pk: Some("ab".repeat(32)),
        json: false,
    });

    let sk = Ed25519Secret::from_seed(&[0x42; 32]);
    let rcpt = client_tier_a_public(CLIENT_LINK_EPOCH).unwrap();
    let payload = Crypt1Payload {
        primary_url: "https://sub.example.com/feed".into(), mirrors: vec![], invite_token: None,
        provider_id: Some("acme".into()), profile_title: Some("Acme".into()), theme_blake3: None,
        routing_blake3: None, manifest_url: None, hwid_salt: None, policy: PolicyFlags(0),
        provider_pk: sk.public_key().0, expires_at: 0, epoch: CLIENT_LINK_EPOCH,
    };
    let uri = seal_crypt1(&payload, &sk, &rcpt, true).unwrap();
    let unpinned = run_partner_cmd(PartnerCmd::Verify { input: uri.clone(), expected_pk: None, json: false }).unwrap();
    assert!(unpinned.contains("UNPINNED / self-signed"));
    assert!(!unpinned.contains("signature: valid"));
    let pk_hex: String = sk.public_key().0.iter().map(|b| format!("{b:02x}")).collect();
    let pinned = run_partner_cmd(PartnerCmd::Verify { input: uri, expected_pk: Some(pk_hex), json: false }).unwrap();
    assert!(pinned.contains("PINNED valid"));
}

#[test]
fn zip_store_rejects_dups_leading_slash_and_uses_explicit_exec_flag() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    assert!(write_store_zip_checked(&[("a.txt", b"1"), ("a.txt", b"2")]).is_err());
    assert!(write_store_zip_checked(&[("/etc/passwd", b"x")]).is_err());
    assert!(write_store_zip_checked(&[("../evil.txt", b"x")]).is_err());
    assert!(write_store_zip_checked(&[("a\x00b.txt", b"x")]).is_err());

    let z = write_store_zip_entries_checked(&[
        ZipEntry { name: "README", data: b"doc", executable: false },
        ZipEntry { name: "hpw-ui", data: b"elf", executable: true },
    ]).unwrap();
    let e = z.len() - 22;
    let cd = u32::from_le_bytes(z[e + 16..e + 20].try_into().unwrap()) as usize;
    assert_eq!(u32::from_le_bytes(z[cd + 38..cd + 42].try_into().unwrap()), 0o100_644 << 16);
    let cd_next = cd + 46 + "README".len();
    assert_eq!(u32::from_le_bytes(z[cd_next + 38..cd_next + 42].try_into().unwrap()), 0o100_755 << 16);
}

#[test]
fn strip_ansi_ctrl_and_release_duplicate_asset_rejection() {
    assert_eq!(strip_ansi_ctrl("ok\x1b[31mRED\x1b[0m\r\n\x1b]0;title\x07\u{202E}x"), "okREDx");

    let tmp = TmpDir::new("rel");
    let kf = tmp.0.join("rel.key.json");
    run_release_cmd(ReleaseCmd::Keygen { out: kf.clone() }).unwrap();
    let d1 = tmp.0.join("a"); let d2 = tmp.0.join("b");
    fs::create_dir_all(&d1).unwrap(); fs::create_dir_all(&d2).unwrap();
    let (a1, a2) = (d1.join("bin.exe"), d2.join("bin.exe"));
    fs::write(&a1, b"1").unwrap(); fs::write(&a2, b"2").unwrap();
    let res = run_release_cmd(ReleaseCmd::Sign {
        key: kf.clone(), version: "1.0.0".into(), min_version: None, channel: "stable".into(),
        base_url: "https://example.com".into(), assets: vec![a1, a2], out: tmp.0.join("m.sig"),
    });
    assert!(res.is_err());
    // Leaf must NOT have been consumed when asset validation failed.
    assert!(fs::read_to_string(&kf).unwrap().contains("\"next_leaf\":0"));
}
