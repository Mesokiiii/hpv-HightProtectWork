//! Comprehensive tests for VPN URI schemes (`vless`, `vmess`, `trojan`, `ss`,
//! `wireguard`, `hysteria2`, `pqnative`) and real-world subscription regressions.

use crate::protocol::{
    encode_base64, parse_proxy_uri, parse_subscription_body_stats, ProtocolError, ProxyKind,
};

#[test]
fn parse_vless_reality_full() {
    let uri = "vless://550e8400-e29b-41d4-a716-446655440000@[2001:db8::1]:443\
        ?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com\
        &fp=chrome&pbk=mK9xYzAbCdEfGhIjKlMnOpQrStUvWxYz0123456789A&sid=6ba85179e30d4fc2\
        &type=tcp&spx=%2F#Frankfurt%20Reality";
    let p = parse_proxy_uri(uri).unwrap();
    assert_eq!((p.kind, p.host.as_str(), p.port), (ProxyKind::Vless, "2001:db8::1", 443));
    assert_eq!(p.uuid_or_user, "550e8400-e29b-41d4-a716-446655440000");
    assert_eq!((p.security.as_str(), p.sni.as_str(), p.fp.as_str()), ("reality", "www.microsoft.com", "chrome"));
    assert_eq!((p.pbk.as_str(), p.sid.as_str(), p.network.as_str()), ("mK9xYzAbCdEfGhIjKlMnOpQrStUvWxYz0123456789A", "6ba85179e30d4fc2", "tcp"));
    assert_eq!((p.name.as_str(), p.id.len()), ("Frankfurt Reality", 16));
    assert_eq!((p.get_extra("flow"), p.get_extra("spx")), (Some("xtls-rprx-vision"), Some("/")));
}

#[test]
fn parse_vless_realworld_xhttp_extra_emoji_and_reality_pqv() {
    let xhttp = "vless://11111111-2222-3333-4444-555555555555@gw4.securecdn-app.xyz:24096\
        ?type=XHTTP&Encryption=mlkem+0rtt&security=TLS&sni=ck37.securecdn-app.xyz\
        &Host=ck37.securecdn-app.xyz&path=%2Fassets%2Fv1&Mode=packet-up&alpn=h2%2Chttp%2F1.1\
        &fp=edge&Authority=rpc.cdn.xyz&Extra=%7B%22xmux%22%3A%7B%22maxConnections%22%3A1%2C\
        %22hKeepAlivePeriod%22%3A15%7D%7D#%F0%9F%87%BA%F0%9F%87%B8%20%D0%A1%D0%A8%D0%90";
    let p = parse_proxy_uri(xhttp).unwrap();
    assert_eq!((p.host.as_str(), p.port, p.network.as_str(), p.security.as_str()), ("gw4.securecdn-app.xyz", 24096, "xhttp", "tls"));
    assert_eq!((p.sni.as_str(), p.path.as_str(), p.alpn.as_str(), p.fp.as_str()), ("ck37.securecdn-app.xyz", "/assets/v1", "h2,http/1.1", "edge"));
    assert_eq!(p.name, "🇺🇸 США");
    assert_eq!(p.get_extra("encryption"), Some("mlkem+0rtt"));
    assert_eq!(p.get_extra("host"), Some("ck37.securecdn-app.xyz"));
    assert_eq!(p.get_extra("mode"), Some("packet-up"));
    assert_eq!(p.get_extra("authority"), Some("rpc.cdn.xyz"));
    assert_eq!(p.get_extra("extra"), Some(r#"{"xmux":{"maxConnections":1,"hKeepAlivePeriod":15}}"#));
    for key in ["extra", "host", "mode", "authority", "encryption"] {
        assert!(p.extra_params.iter().any(|(k, _)| k == key), "missing canonical key {key}");
    }

    let reality = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@31.177.111.196:443\
        ?Encryption=none&Flow=xtls-rprx-vision&security=reality&sni=www.reg.ru&fp=firefox\
        &pbk=PBK+ABC123&sid=deadbeef&PQV=MLDSA65+KEY==&SPX=%2F&type=tcp#%D0%9E%D0%B1%D1%85%D0%BE%D0%B4";
    let r = parse_proxy_uri(reality).unwrap();
    assert_eq!((r.host.as_str(), r.port, r.name.as_str()), ("31.177.111.196", 443, "Обход"));
    assert_eq!((r.pbk.as_str(), r.sid.as_str(), r.sni.as_str(), r.fp.as_str()), ("PBK+ABC123", "deadbeef", "www.reg.ru", "firefox"));
    assert_eq!(r.get_extra("pqv"), Some("MLDSA65+KEY=="));
    assert_eq!((r.get_extra("flow"), r.get_extra("spx")), (Some("xtls-rprx-vision"), Some("/")));
    for key in ["pqv", "flow", "spx", "encryption"] {
        assert!(r.extra_params.iter().any(|(k, _)| k == key), "missing canonical key {key}");
    }
}

#[test]
fn shared_host_port_profiles_and_bom_subscription_ids() {
    let base = "vless://11111111-2222-3333-4444-555555555555@gw4.securecdn-app.xyz:24096\
        ?type=xhttp&security=tls&sni=ck37.securecdn-app.xyz&path=%2Fassets%2Fv1";
    let us = parse_proxy_uri(&format!("{base}#%F0%9F%87%BA%F0%9F%87%B8%20US")).unwrap();
    let de = parse_proxy_uri(&format!("{base}#%F0%9F%87%A9%F0%9F%87%AA%20DE")).unwrap();
    let alt_sni = parse_proxy_uri(&format!("{base}&sni=ck99.securecdn-app.xyz#%F0%9F%87%BA%F0%9F%87%B8%20US")).unwrap();
    let alt_path = parse_proxy_uri(&format!("{base}&path=%2Fv2#%F0%9F%87%BA%F0%9F%87%B8%20US")).unwrap();
    assert_ne!(us.id, de.id);
    assert_ne!(us.id, alt_sni.id);
    assert_ne!(us.id, alt_path.id);

    let sub = format!("  \u{FEFF}#profile-title: Catalyc\r\n\u{FEFF}{base}#%F0%9F%87%BA%F0%9F%87%B8\r\n# ignore\r\n{base}#%F0%9F%87%A9%F0%9F%87%AA\r\n");
    let (plain, sk_p) = parse_subscription_body_stats(sub.as_bytes());
    let (b64, sk_b) = parse_subscription_body_stats(encode_base64(sub.as_bytes()).as_bytes());
    assert_eq!((plain.len(), sk_p, b64.len(), sk_b), (2, 0, 2, 0));
    assert_eq!(plain, b64);
    assert_ne!(plain[0].id, plain[1].id);
}

#[test]
fn parse_vmess_base64_json_with_surrogates_and_nested_skip() {
    let json = r#"{
        "v":"2","ps":"\uD83C\uDDE9\uD83C\uDDEA Berlin WS","add":"de.example.com",
        "port":443,"id":"a3482e88-686a-4a58-8126-99c9df64b7bf","aid":0,"scy":"auto",
        "net":"ws","host":"cdn.example.com","path":"/vmess?ed=2048","tls":"tls",
        "sni":"cdn.example.com","fp":"firefox","extra":{"nested":[1,2,3]}
    }"#;
    let uri = format!("vmess://{}", encode_base64(json.as_bytes()));
    let p = parse_proxy_uri(&uri).unwrap();
    assert_eq!((p.kind, p.name.as_str(), p.host.as_str(), p.port), (ProxyKind::Vmess, "🇩🇪 Berlin WS", "de.example.com", 443));
    assert_eq!(p.uuid_or_user, "a3482e88-686a-4a58-8126-99c9df64b7bf");
    assert_eq!((p.network.as_str(), p.security.as_str(), p.sni.as_str()), ("ws", "tls", "cdn.example.com"));
    assert_eq!((p.path.as_str(), p.fp.as_str(), p.get_extra("host")), ("/vmess?ed=2048", "firefox", Some("cdn.example.com")));
}

#[test]
fn parse_trojan_with_special_password() {
    let uri = "trojan://p@ss%3A123@trojan.example.com:8443?security=tls&sni=cdn.example.com\
        &type=grpc&serviceName=tun&alpn=h2#Tokyo%20Trojan";
    let p = parse_proxy_uri(uri).unwrap();
    assert_eq!((p.kind, p.secret.as_str(), p.host.as_str(), p.port), (ProxyKind::Trojan, "p@ss:123", "trojan.example.com", 8443));
    assert_eq!((p.security.as_str(), p.sni.as_str(), p.network.as_str()), ("tls", "cdn.example.com", "grpc"));
    assert_eq!((p.path.as_str(), p.alpn.as_str(), p.name.as_str()), ("tun", "h2", "Tokyo Trojan"));
}

#[test]
fn parse_shadowsocks_sip002_legacy_and_aead2022() {
    let creds = encode_base64(b"aes-256-gcm:my:secret?pass");
    let sip002 = format!("ss://{creds}@ss.example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp#SIP002");
    let p1 = parse_proxy_uri(&sip002).unwrap();
    assert_eq!((p1.kind, p1.uuid_or_user.as_str(), p1.secret.as_str()), (ProxyKind::Shadowsocks, "aes-256-gcm", "my:secret?pass"));
    assert_eq!((p1.host.as_str(), p1.port, p1.name.as_str()), ("ss.example.com", 8388, "SIP002"));
    assert_eq!(p1.get_extra("plugin"), Some("obfs-local;obfs=http"));

    let legacy_b64 = encode_base64(b"chacha20-ietf-poly1305:old@pass@198.51.100.7:9000");
    let p2 = parse_proxy_uri(&format!("ss://{legacy_b64}#Legacy%20SS")).unwrap();
    assert_eq!((p2.uuid_or_user.as_str(), p2.secret.as_str()), ("chacha20-ietf-poly1305", "old@pass"));
    assert_eq!((p2.host.as_str(), p2.port, p2.name.as_str()), ("198.51.100.7", 9000, "Legacy SS"));

    let p3 = parse_proxy_uri("ss://2022-blake3-aes-128-gcm:Y2hhY2hhMjBrZXk%3D@[::1]:1080#AEAD2022").unwrap();
    assert_eq!((p3.uuid_or_user.as_str(), p3.secret.as_str(), p3.host.as_str(), p3.port), ("2022-blake3-aes-128-gcm", "Y2hhY2hhMjBrZXk=", "::1", 1080));
}

#[test]
fn parse_wireguard_hysteria2_and_pq_native() {
    let wg = "wireguard://PRIVKEY%2B123%3D@wg.example.com:51820\
        ?publickey=PUBKEY%2F456%3D&address=10.0.0.2/32,fd00::2/128&mtu=1280&reserved=1,2,3#WG%20EU";
    let pw = parse_proxy_uri(wg).unwrap();
    assert_eq!((pw.kind, pw.secret.as_str(), pw.pbk.as_str(), pw.port), (ProxyKind::WireGuard, "PRIVKEY+123=", "PUBKEY/456=", 51820));
    assert_eq!((pw.get_extra("mtu"), pw.get_extra("address")), (Some("1280"), Some("10.0.0.2/32,fd00::2/128")));

    let hy2 = "hy2://myauthpass@hy.example.com?sni=hy.example.com&obfs=salamander\
        &obfs-password=salam-secret&insecure=0#Hy2%20Fast";
    let ph = parse_proxy_uri(hy2).unwrap();
    assert_eq!((ph.kind, ph.secret.as_str(), ph.port, ph.sni.as_str()), (ProxyKind::Hysteria2, "myauthpass", 443, "hy.example.com"));
    assert_eq!((ph.get_extra("obfs"), ph.get_extra("obfs-password")), (Some("salamander"), Some("salam-secret")));

    let pp = parse_proxy_uri("pqnative://client01@pq.example.com:4433?pbk=MLKEM768KEY&sid=0102&sni=pq.example.com#PQ").unwrap();
    assert_eq!((pp.kind, pp.security.as_str(), pp.pbk.as_str()), (ProxyKind::PqNative, "pq-hybrid", "MLKEM768KEY"));
    assert!(matches!(parse_proxy_uri("ftp://example.com:21"), Err(ProtocolError::UnsupportedScheme(_))));
}
