//! Tests for constant-time dual-hash verification (SHA3-512 + BLAKE3) and GitHub URL allowlist.

use core::cmp::Ordering;

use crate::updater::core_mgr::github::{
    compare_release_tags, is_tag_newer, validate_release_url, AllowedUpstream,
};
use crate::updater::manifest::verify::verify_asset_bytes;
use crate::updater::tests::helpers::make_asset;
use crate::updater::UpdateError;

#[test]
fn asset_dual_hash_single_bit_tamper_and_length_rejection() {
    let payload = b"authentic-xray-core-binary-v2";
    let asset = make_asset("xray-windows-64.exe", payload);
    verify_asset_bytes(payload, &asset).unwrap();

    // Single-bit flip in payload fails BOTH SHA3-512 and BLAKE3 (Content-Length unchanged!).
    let mut tampered = payload.to_vec();
    tampered[7] ^= 0x01;
    assert_eq!(
        verify_asset_bytes(&tampered, &asset),
        Err(UpdateError::HashMismatch {
            sha3_ok: false,
            blake3_ok: false,
        })
    );

    // Corrupting only expected SHA3-512 still fails.
    let mut bad_sha3 = asset.clone();
    bad_sha3.sha3_512[63] ^= 0x01;
    assert_eq!(
        verify_asset_bytes(payload, &bad_sha3),
        Err(UpdateError::HashMismatch {
            sha3_ok: false,
            blake3_ok: true,
        })
    );

    // Corrupting only expected BLAKE3 still fails.
    let mut bad_b3 = asset.clone();
    bad_b3.blake3[31] ^= 0x01;
    assert_eq!(
        verify_asset_bytes(payload, &bad_b3),
        Err(UpdateError::HashMismatch {
            sha3_ok: true,
            blake3_ok: false,
        })
    );

    // Length mismatch rejected.
    let truncated = &payload[..payload.len() - 1];
    assert_eq!(
        verify_asset_bytes(truncated, &asset),
        Err(UpdateError::SizeMismatch {
            expected: payload.len() as u64,
            actual: truncated.len() as u64,
        })
    );
}

#[test]
fn github_url_allowlist_and_tag_comparison() {
    assert_eq!(
        validate_release_url(
            "https://github.com/XTLS/Xray-core/releases/download/v1.8.24/Xray-windows-64.zip"
        ),
        Ok(AllowedUpstream::XrayCore)
    );
    assert_eq!(
        validate_release_url(
            "https://github.com/SagerNet/sing-box/releases/download/v1.10.1/sing-box.zip"
        ),
        Ok(AllowedUpstream::SingBox)
    );
    assert_eq!(
        validate_release_url(
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
        ),
        Ok(AllowedUpstream::V2rayRulesDat)
    );

    let rogue_urls = [
        "http://github.com/XTLS/Xray-core/releases/download/v1.8.24/xray.zip",
        "https://evil.example/XTLS/Xray-core/releases/download/v1.8.24/xray.zip",
        "https://github.com/rogue/Xray-core/releases/download/v1.8.24/xray.zip",
        "https://github.com/XTLS/Xray-core/releases/../../evil/repo/releases/download/v1/x.zip",
        "https://github.com/XTLS/Xray-core/releases/download/%2e%2e/evil.exe",
        "https://github.com/XTLS/Xray-core/releases/download/v1/x.zip?redirect=http://evil",
        "https://github.com/XTLS/Xray-core/releases/download/v1/x.zip#frag",
    ];
    for url in rogue_urls {
        assert!(
            matches!(validate_release_url(url), Err(UpdateError::DisallowedUrl(_))),
            "accepted rogue URL: {url}"
        );
    }

    assert_eq!(compare_release_tags("v1.8.23", "v1.8.24"), Ok(Ordering::Greater));
    assert_eq!(is_tag_newer("202412010000", "202412082210"), Ok(true));
    assert_eq!(is_tag_newer("202412082210", "202412082210"), Ok(false));
}
