//! E2E tests: HPW-Crypt v1 (Tier A/B), signed bundles, bootstrap, WAL v5, DeviceIdentity.

use new_hpw::app::partner_boot::{parse_and_verify_bootstrap, sign_bootstrap_canonical, BootstrapSignInput};
use new_hpw::app::theme::{pack_signed_theme, unpack_and_verify_theme};
use new_hpw::crypto::classical::x25519::X25519Secret;
use new_hpw::crypto::pq::mlkem::keygen_from_seed;
use new_hpw::crypto::signatures::ed25519::Ed25519Secret;
use new_hpw::protocol::partner::tier_a::CRYPT1_PREFIX;
use new_hpw::protocol::partner::{
    client_tier_a_public, open_crypt1, open_tier_b, seal_crypt1, seal_tier_b, verify_fetch_sig,
    Crypt1Payload, DeviceIdentity, PolicyFlags, CLIENT_LINK_EPOCH,
};
use new_hpw::protocol::{decode_base64_flexible, encode_base64, encode_base64_url_nopad, SubscriptionMeta};
use new_hpw::storage::store::route_bundle::{pack_signed_routes, parse_rules_json, unpack_and_verify_routes};
use new_hpw::storage::store::sub_codec::{decode_subscription, encode_subscription, SubscriptionEntry};

#[test]
fn crypt1_tier_a_compact_and_pq_tier_b_roundtrip_and_tamper() {
    let prov_sk = Ed25519Secret::from_seed(&[0x11u8; 32]);
    let prov_pk = *prov_sk.public_key().as_bytes();
    let rcpt_pk = client_tier_a_public(CLIENT_LINK_EPOCH).expect("epoch 1 pubkey");
    let (now, exp) = (1_700_000_000u64, 1_700_003_600u64);
    let payload = Crypt1Payload {
        primary_url: "https://sub.example.com/t/abc123".into(), mirrors: vec![], invite_token: Some("inv-42".into()),
        provider_id: Some("acme".into()), profile_title: Some("Acme VPN".into()), theme_blake3: None, routing_blake3: None,
        manifest_url: None, hwid_salt: None, policy: PolicyFlags(PolicyFlags::HWID_REQUIRED | PolicyFlags::HIDE_SUB_URL),
        provider_pk: prov_pk, expires_at: exp, epoch: CLIENT_LINK_EPOCH,
    };
    let uri = seal_crypt1(&payload, &prov_sk, &rcpt_pk, true).expect("seal crypt1");
    assert!(uri.len() <= 400, "compact crypt1 URI must fit <= 400 chars, got {}", uri.len());
    let opened = open_crypt1(&uri, now, Some(&prov_pk)).expect("open crypt1");
    assert_eq!((&opened.primary_url, &opened.invite_token, &opened.provider_id), (&payload.primary_url, &payload.invite_token, &payload.provider_id));
    assert_eq!((&opened.profile_title, opened.provider_pk), (&payload.profile_title, prov_pk));
    assert!(opened.policy.has(PolicyFlags::PROV_IMPORTED_CRYPT1 | PolicyFlags::PROV_KEY_PINNED));
    assert!(open_crypt1(&uri, exp, Some(&prov_pk)).is_err(), "expired crypt1 must fail");
    let mut raw_a = decode_base64_flexible(uri.strip_prefix(CRYPT1_PREFIX).unwrap()).unwrap();
    raw_a[82] ^= 0x01;
    assert!(open_crypt1(&format!("{CRYPT1_PREFIX}{}", encode_base64_url_nopad(&raw_a)), now, Some(&prov_pk)).is_err());

    let cli_x_sk = X25519Secret::from_bytes([0x22u8; 32]);
    let (ek, dk) = keygen_from_seed(&[0x33u8; 32], &[0x44u8; 32]);
    let (nonce, body) = ([0x5Au8; 16], b"vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443#PQNode");
    let pol = PolicyFlags(PolicyFlags::REQUIRE_TIER_B_BODY | PolicyFlags::APPLY_SIGNED_ROUTING);
    let blob = seal_tier_b(body, pol, &prov_sk, cli_x_sk.public_key().as_bytes(), ek.as_bytes(), nonce, now, exp)
        .expect("seal tier b");

    let env = open_tier_b(&blob, cli_x_sk.as_bytes(), dk.as_bytes(), &nonce, Some(&prov_pk), now + 10)
        .expect("open tier b");
    assert_eq!((env.body.as_slice(), env.challenge_echo, env.provider_pk), (body.as_slice(), nonce, prov_pk));
    assert!(env.policy.has(PolicyFlags::PROV_PQ_LINK_USED | PolicyFlags::PROV_KEY_PINNED));

    let mut bad_blob = blob.clone();
    bad_blob[120] ^= 0x01;
    assert!(open_tier_b(&bad_blob, cli_x_sk.as_bytes(), dk.as_bytes(), &nonce, Some(&prov_pk), now + 10).is_err());
    assert!(open_tier_b(&blob, cli_x_sk.as_bytes(), dk.as_bytes(), &[0xA5u8; 16], Some(&prov_pk), now + 10).is_err());
}

#[test]
fn signed_theme_and_route_bundles_verify_and_reject_tamper() {
    let sk = Ed25519Secret::from_seed(&[0x55u8; 32]);
    let pk = *sk.public_key().as_bytes();
    let other_pk = *Ed25519Secret::from_seed(&[0x66u8; 32]).public_key().as_bytes();

    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 8 8\"><rect width=\"8\" height=\"8\"/></svg>".to_vec();
    let assets = vec![("logo.svg".to_owned(), svg.clone())];
    let (tb, t_hash) = pack_signed_theme(
        "partner-dark", ":root { --bg: #111; background: url(\"logo.svg\"); }", &assets, &sk,
    ).expect("pack signed theme");

    let theme = unpack_and_verify_theme(&tb, Some(&t_hash), Some(&pk)).expect("verify theme");
    assert_eq!((theme.theme_id.as_str(), theme.provider_pk), ("partner-dark", pk));
    assert_eq!(theme.assets, vec![("logo.svg".to_owned(), svg)]);
    assert!(theme.css.contains("hpw-theme://partner-dark/logo.svg"));

    let mut bad_t_hash = t_hash; bad_t_hash[0] ^= 0xFF;
    let mut bad_tb = tb.clone(); let lt = bad_tb.len() - 1; bad_tb[lt] ^= 0x01;
    assert!(unpack_and_verify_theme(&tb, Some(&t_hash), Some(&other_pk)).is_err());
    assert!(unpack_and_verify_theme(&tb, Some(&bad_t_hash), Some(&pk)).is_err());
    assert!(unpack_and_verify_theme(&bad_tb, None, Some(&pk)).is_err());

    let rules_json = r#"[{"kind":"domain_suffix","expr":"example.org","action":"direct"},{"kind":"cidr_v4","expr":"198.51.100.0/24","action":"proxy"}]"#;
    let rules = parse_rules_json(rules_json).expect("parse valid route rules");
    let (rb, r_hash) = pack_signed_routes(&rules, &sk).expect("pack signed routes");
    let verified = unpack_and_verify_routes(&rb, Some(&r_hash), Some(&pk)).expect("verify routes");
    assert_eq!((&verified.rules, verified.provider_pk), (&rules, pk));

    let mut bad_r_hash = r_hash; bad_r_hash[0] ^= 0xFF;
    let mut bad_rb = rb.clone(); let lr = bad_rb.len() - 1; bad_rb[lr] ^= 0x01;
    assert!(unpack_and_verify_routes(&rb, Some(&r_hash), Some(&other_pk)).is_err());
    assert!(unpack_and_verify_routes(&rb, Some(&bad_r_hash), Some(&pk)).is_err());
    assert!(unpack_and_verify_routes(&bad_rb, None, Some(&pk)).is_err());
    assert!(parse_rules_json(r#"[{"kind":"cidr_v4","expr":"127.0.0.0/8","action":"proxy"}]"#).is_err());
    assert!(parse_rules_json(r#"[{"kind":"domain_exact","expr":"api.github.com","action":"block"}]"#).is_err());
}

#[test]
fn partner_bootstrap_and_wal_v5_roundtrip_and_device_unlinkability() {
    let sk = Ed25519Secret::from_seed(&[0x77u8; 32]);
    let pk = *sk.public_key().as_bytes();
    let issued = 1_700_000_000u64;
    let sign_in = BootstrapSignInput {
        provider_id: "acme-vpn", brand_name: "Acme VPN", brand_tagline: "Fast PQ", provider_pk: &pk,
        manifest_url: Some("https://cdn.example.com/m.json"), telegram_bot_url: Some("tg://resolve?domain=acmebot"),
        preseeded_crypt1: None, default_policy: 0x0001_0101, accent_hex: Some("#1A2B3C"),
        support_url: None, renew_url: Some("tg://resolve?domain=acmebot&start=renew"), issued_at: issued,
    };
    let sig = sign_bootstrap_canonical(&sign_in, &sk);
    let boot_json = format!(
        r##"{{"provider_id":"acme-vpn","brand_name":"Acme VPN","brand_tagline":"Fast PQ","issued_at":{issued},"provider_ed25519_pk":"ed25519:{}","partner_sig":"ed25519:{}","manifest_url":"https://cdn.example.com/m.json","telegram_bot_url":"tg://resolve?domain=acmebot","default_policy":"hide_settings,update-always,hwid_required","accent_hex":"#1a2b3c","renew_url":"tg://resolve?domain=acmebot&start=renew"}}"##,
        encode_base64(&pk), encode_base64(&sig),
    );
    let boot = parse_and_verify_bootstrap(boot_json.as_bytes()).expect("verify bootstrap");
    assert_eq!((boot.provider_id.as_str(), boot.brand_name.as_str(), boot.provider_pk), ("acme-vpn", "Acme VPN", pk));
    assert_eq!((boot.default_policy, boot.accent_hex.as_deref()), (0x0001_0101, Some("#1A2B3C")));
    assert!(parse_and_verify_bootstrap(boot_json.replace("Acme VPN", "Evil VPN").as_bytes()).is_err());
    assert!(parse_and_verify_bootstrap(boot_json.replace("start=renew", "start=evil").as_bytes()).is_err());
    assert!(parse_and_verify_bootstrap(boot_json.replace("hide_settings,update-always,hwid_required", "hide_settings").as_bytes()).is_err());
    assert!(parse_and_verify_bootstrap(boot_json.replace("hide_settings,update-always,hwid_required", "PROV_KEY_PINNED").as_bytes()).is_err());

    let entry = SubscriptionEntry {
        tag: "acme".into(), url: "https://sub.example.com/t/1".into(),
        meta: SubscriptionMeta {
            upload: 100, download: 200, total: 1000, expire: 1_900_000_000,
            profile_title: Some("Acme Pro".into()), provider_id: Some("acme-vpn".into()),
            renew_url: Some("tg://resolve?domain=acmebot".into()), hwid_required: true,
            policy_flags: PolicyFlags::HWID_REQUIRED | PolicyFlags::PROV_IMPORTED_CRYPT1,
            provider_pubkey: Some(pk),
            mirrors: vec!["https://m1.example.com/s".into(), "https://m2.example.com/s".into()],
            theme_blake3: Some([0x12u8; 32]), routing_blake3: Some([0x34u8; 32]),
            manifest_url: Some("https://cdn.example.com/m.json".into()),
            link_expires_at: 1_800_000_000, hwid_active: Some(2), hwid_limit: Some(5),
            hwid_reset_url: Some("tg://resolve?domain=acmebot&start=reset".into()),
            stable_sub_id: Some("sub-stable-99".into()), ..SubscriptionMeta::default()
        },
    };
    assert_eq!(decode_subscription(&encode_subscription(&entry)).expect("decode WAL v5"), entry);

    let dev = DeviceIdentity::from_seed_for_test(&[0x88u8; 32]);
    let (id_a, id_b) = (dev.scoped_device_id("provider-a.example", b"salt-1"), dev.scoped_device_id("provider-b.example", b"salt-1"));
    assert_eq!((id_a.len(), id_b.len()), (32, 32));
    assert_ne!(id_a, id_b, "scoped device IDs must be unlinkable across providers");
    assert_eq!(id_a, dev.scoped_device_id("provider-a.example", b"salt-1"));

    let (nonce, eph_x, eph_ml) = ([0xABu8; 16], [0xCDu8; 32], [0xEFu8; 32]);
    let pop_sig = dev.sign_fetch("GET", "/sub?id=1", issued, &nonce, &eph_x, &eph_ml);
    assert!(verify_fetch_sig(&dev.ed25519_public(), &pop_sig, "GET", "/sub?id=1", issued, &nonce, &eph_x, &eph_ml));
    assert!(!verify_fetch_sig(&dev.ed25519_public(), &pop_sig, "GET", "/sub?id=2", issued, &nonce, &eph_x, &eph_ml));
}
