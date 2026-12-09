//! Unit tests for HPW-Crypt v1 (Tier A, Tier B PQ, PolicyFlags, DeviceIdentity, Manifest).

use crate::crypto::classical::x25519::X25519Secret;
use crate::crypto::pq::mlkem::keygen_from_seed;
use crate::crypto::signatures::ed25519::Ed25519Secret;
use crate::protocol::uri::encode_base64_url_nopad;
use super::*;

#[test]
fn policy_flags_masking_and_csv() {
    let forged = PolicyFlags::from_provider_raw(u64::MAX);
    assert_eq!(forged.0, PolicyFlags::PROVIDER_WRITABLE_MASK);
    assert!(!forged.has(PolicyFlags::PROV_IMPORTED_CRYPT1 | PolicyFlags::PROV_KEY_PINNED));
    let parsed = PolicyFlags::parse_csv("hide_settings, REQUIRE_TIER_B_BODY, prefer_pq_tunnel").unwrap();
    assert!(parsed.has(PolicyFlags::HIDE_SETTINGS | PolicyFlags::REQUIRE_TIER_B_BODY | PolicyFlags::PREFER_PQ_TUNNEL));
    assert_eq!(parsed.to_names(), vec!["HIDE_SETTINGS", "PREFER_PQ_TUNNEL", "REQUIRE_TIER_B_BODY"]);
    assert!(PolicyFlags::parse_csv("NO_SUCH_FLAG").is_err());
}

#[test]
fn tier_a_roundtrip_compact_tamper_and_expiry() {
    let prov_sk = Ed25519Secret::from_seed(&[0x11; 32]);
    let prov_pk = prov_sk.public_key().0;
    let rcpt_pk = client_tier_a_public(CLIENT_LINK_EPOCH).unwrap();
    let payload = Crypt1Payload {
        primary_url: "https://sub.example.net/v1/profile".into(),
        mirrors: vec!["https://m1.example.net/v1/profile".into()],
        invite_token: Some("inv-991".into()),
        provider_id: Some("acme-vpn".into()),
        profile_title: Some("Acme PQ".into()),
        theme_blake3: Some([0xAA; 32]),
        routing_blake3: None,
        manifest_url: Some("https://acme.net/.well-known/hpw-provider.json".into()),
        hwid_salt: Some([0x55; 16]),
        policy: PolicyFlags(PolicyFlags::HIDE_SETTINGS | PolicyFlags::PROV_BOOTSTRAP_ORIGIN),
        provider_pk: prov_pk,
        expires_at: 2_000_000_000,
        epoch: CLIENT_LINK_EPOCH,
    };
    let uri = seal_crypt1(&payload, &prov_sk, &rcpt_pk, false).unwrap();
    assert!(uri.starts_with("newhpw://crypt1/") && uri.len() < 460);
    let opened = open_crypt1(&uri, 1_900_000_000, Some(&prov_pk)).unwrap();
    assert_eq!(opened.primary_url, payload.primary_url);
    assert_eq!(opened.mirrors, payload.mirrors);
    assert_eq!(opened.invite_token, payload.invite_token);
    assert_eq!(opened.theme_blake3, payload.theme_blake3);
    assert_eq!(opened.hwid_salt, payload.hwid_salt);
    assert!(opened.policy.has(PolicyFlags::HIDE_SETTINGS | PolicyFlags::PROV_IMPORTED_CRYPT1 | PolicyFlags::PROV_KEY_PINNED));
    assert!(!opened.policy.has(PolicyFlags::PROV_BOOTSTRAP_ORIGIN));

    let uri_inline = seal_crypt1(&payload, &prov_sk, &rcpt_pk, true).unwrap();
    let opened2 = open_crypt1(&uri_inline, 1_900_000_000, None).unwrap();
    assert_eq!(opened2.provider_pk, prov_pk);
    assert!(!opened2.policy.has(PolicyFlags::PROV_KEY_PINNED));
    assert!(open_crypt1(&uri, 2_000_000_000, Some(&prov_pk)).is_err());
    assert!(open_crypt1(&uri, 1_900_000_000, Some(&[0x22; 32])).is_err());
    let mut tampered = uri.into_bytes();
    let idx = tampered.len() - 5;
    tampered[idx] = if tampered[idx] == b'A' { b'B' } else { b'A' };
    assert!(open_crypt1(&String::from_utf8(tampered).unwrap(), 1_900_000_000, Some(&prov_pk)).is_err());
}

#[test]
fn tier_b_pq_roundtrip_nonce_tamper_and_expiry() {
    let prov_sk = Ed25519Secret::from_seed(&[0x33; 32]);
    let prov_pk = prov_sk.public_key().0;
    let cli_x_sk = [0x44; 32];
    let cli_x_pk = X25519Secret::from_bytes(cli_x_sk).public_key().to_bytes();
    let (ek, dk) = keygen_from_seed(&[0x55; 32], &[0x66; 32]);
    let nonce = [0x77; 16];
    let body = b"vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443#node-1\n".repeat(8);
    let pol = PolicyFlags(PolicyFlags::REQUIRE_TIER_B_BODY | PolicyFlags::PROV_BOOTSTRAP_ORIGIN);
    let blob = seal_tier_b(&body, pol, &prov_sk, &cli_x_pk, ek.as_bytes(), nonce, 1000, 2000).unwrap();
    assert_eq!(&blob[0..4], b"HPWC");
    let env = open_tier_b(&blob, &cli_x_sk, dk.as_bytes(), &nonce, Some(&prov_pk), 1500).unwrap();
    assert_eq!(env.body, body);
    assert_eq!(env.challenge_echo, nonce);
    assert!(env.policy.has(PolicyFlags::REQUIRE_TIER_B_BODY | PolicyFlags::PROV_PQ_LINK_USED | PolicyFlags::PROV_KEY_PINNED));
    assert!(!env.policy.has(PolicyFlags::PROV_BOOTSTRAP_ORIGIN));
    assert!(open_tier_b(&blob, &cli_x_sk, dk.as_bytes(), &[0x88; 16], Some(&prov_pk), 1500).is_err());
    assert!(open_tier_b(&blob, &cli_x_sk, dk.as_bytes(), &nonce, Some(&prov_pk), 2000).is_err());
    let mut bad = blob.clone();
    bad[120] ^= 0x01;
    assert!(open_tier_b(&bad, &cli_x_sk, dk.as_bytes(), &nonce, Some(&prov_pk), 1500).is_err());
}

#[test]
fn device_identity_unlinkability_and_pop() {
    let dev = DeviceIdentity::from_seed_for_test(&[0x99; 32]);
    let id_a = dev.scoped_device_id("provider-a", b"salt-1");
    assert_eq!(id_a.len(), 32);
    assert_eq!(id_a, dev.scoped_device_id("provider-a", b"salt-1"));
    assert_ne!(id_a, dev.scoped_device_id("provider-b", b"salt-1"));
    assert_ne!(id_a, dev.scoped_device_id("provider-a", b"salt-2"));
    let pk = dev.ed25519_public();
    let sig = dev.sign_fetch("GET", "/sub?tier=b", 1_700_000_000, &[1; 16], &[2; 32], &[3; 32]);
    assert!(verify_fetch_sig(&pk, &sig, "GET", "/sub?tier=b", 1_700_000_000, &[1; 16], &[2; 32], &[3; 32]));
    assert!(!verify_fetch_sig(&pk, &sig, "POST", "/sub?tier=b", 1_700_000_000, &[1; 16], &[2; 32], &[3; 32]));
    assert!(!verify_fetch_sig(&pk, &sig, "GET", "/sub?tier=b", 1_700_000_001, &[1; 16], &[2; 32], &[3; 32]));
}

#[test]
fn manifest_and_sub_body_verification() {
    let sk = Ed25519Secret::from_seed(&[0xAB; 32]);
    let pk = sk.public_key().0;
    let m = ProviderManifest {
        provider_id: "acme".into(), display_name: "Acme VPN".into(), ed25519_pk: pk,
        mirrors: vec!["https://m1.acme.test".into()],
        default_policy: PolicyFlags::from_provider_raw(PolicyFlags::REQUIRE_SIGNED_BODY),
        theme_url: None, theme_blake3: None, routing_url: None, routing_blake3: None,
        support_url: Some("https://acme.test/help".into()), renew_url: None, expires_at: 3000,
    };
    let sig_b64 = encode_base64_url_nopad(sk.sign(&canonical_manifest_bytes(&m)).as_bytes());
    let pk_b64 = encode_base64_url_nopad(&pk);
    let json = format!(
        "{{\"provider_id\":\"acme\",\"display_name\":\"Acme VPN\",\"ed25519_pk\":\"{pk_b64}\",\
        \"mirrors\":[\"https://m1.acme.test\"],\"default_policy\":\"REQUIRE_SIGNED_BODY\",\
        \"support_url\":\"https://acme.test/help\",\"expires_at\":3000,\"signature\":\"{sig_b64}\"}}"
    );
    assert_eq!(verify_manifest_json(&json, 2500, Some(&pk)).unwrap(), m);
    assert!(verify_manifest_json(&json, 3000, Some(&pk)).is_err());
    assert!(verify_manifest_json(&json.replace("Acme VPN", "Evil VPN"), 2500, Some(&pk)).is_err());

    let (body, hdrs) = (b"vless://node-data", "content-type:text/plain\nx-hpw-ts:2500");
    let bsig = sign_sub_body(body, hdrs, &sk);
    assert!(verify_sub_body(body, hdrs, &pk, &bsig));
    assert!(!verify_sub_body(b"vless://tampered", hdrs, &pk, &bsig));
    assert!(!verify_sub_body(body, "content-type:text/plain\nx-hpw-ts:2501", &pk, &bsig));
}
