//! Unit tests for CLI argument parsing, PQ server helpers, resilience CLI, and formatting.

use std::net::{TcpListener, TcpStream};
use std::thread;

use super::args::{help_text, parse_args, version_text, CliCommand};
use super::format::{format_bench_table, format_cpu_isa_banner, format_isa_summary, format_ping_line, BenchRow};
use super::heal_cmd::render_resilience_check;
use super::linux_cmd::{render_nft_killswitch_cli, render_systemd_unit_cli};
use super::server_cmd::{parse_psk_hex, serve_pq_session};
use crate::lowlevel::arch::CpuFeatures;
use crate::net::tunnel::transport::{MuxCmd, MuxHeader, PqTunnelStream};

#[test]
fn parse_empty_and_core_flags() {
    assert_eq!(parse_args(core::iter::empty::<&str>()).unwrap(), CliCommand::Help);
    for (a, e) in [
        ("--status", CliCommand::Status), ("status", CliCommand::Status), ("--bench", CliCommand::BenchCrypto),
        ("--self-test", CliCommand::SelfTest), ("--list", CliCommand::List), ("list", CliCommand::List),
        ("--list-subs", CliCommand::ListSubs), ("list-subs", CliCommand::ListSubs),
        ("--daemon", CliCommand::Daemon), ("--gui", CliCommand::Gui), ("--version", CliCommand::Version),
        ("-h", CliCommand::Help), ("--resilience-check", CliCommand::ResilienceCheck), ("resilience-check", CliCommand::ResilienceCheck),
    ] { assert_eq!(parse_args([a]).unwrap(), e); }
}

#[test]
fn parse_parameterized_and_linux_commands() {
    assert_eq!(parse_args(["--ping", "1.1.1.1:443", "8.8.8.8:53"]).unwrap(),
        CliCommand::Ping { targets: vec!["1.1.1.1:443".into(), "8.8.8.8:53".into()] });
    assert_eq!(parse_args(["--import", "vless://uuid@example.com:443#node"]).unwrap(),
        CliCommand::Import { uri: "vless://uuid@example.com:443#node".into() });
    assert_eq!(parse_args(["--route-check", "example.com"]).unwrap(),
        CliCommand::RouteCheck { target: "example.com".into() });
    assert_eq!(parse_args(["--import-sub", "https://sub.example.com/v1"]).unwrap(),
        CliCommand::ImportSub { url: "https://sub.example.com/v1".into(), user_agent: None, hwid: None });
    assert_eq!(parse_args(["--import-sub", "https://sub.example/a", "--ua", "Happ/4.8.11", "--hwid", "dev-1"]).unwrap(),
        CliCommand::ImportSub { url: "https://sub.example/a".into(), user_agent: Some("Happ/4.8.11".into()), hwid: Some("dev-1".into()) });
    assert_eq!(parse_args(["import-sub", "--user-agent=Custom/2.0", "--hwid=hw-9", "https://sub.example/b"]).unwrap(),
        CliCommand::ImportSub { url: "https://sub.example/b".into(), user_agent: Some("Custom/2.0".into()), hwid: Some("hw-9".into()) });
    assert_eq!(parse_args(["--export-xray", "prof-123"]).unwrap(), CliCommand::ExportXray {
        profile_id: "prof-123".into(), socks_port: 10808, http_port: 10809, loglevel: "warning".into(),
    });
    let psk = "ab".repeat(32);
    assert_eq!(parse_args(["--serve", "0.0.0.0:8443", psk.as_str()]).unwrap(),
        CliCommand::Serve { bind_addr: "0.0.0.0:8443".into(), psk_hex: Some(psk) });
    assert_eq!(parse_args(["--serve", "0.0.0.0:8443"]).unwrap(),
        CliCommand::Serve { bind_addr: "0.0.0.0:8443".into(), psk_hex: None });
    assert_eq!(parse_args(["--systemd-unit"]).unwrap(), CliCommand::SystemdUnit { target: "hpwd".into() });
    assert_eq!(parse_args(["systemd-unit", "server"]).unwrap(), CliCommand::SystemdUnit { target: "server".into() });
    assert_eq!(parse_args(["--nft-killswitch", "203.0.113.10:443"]).unwrap(),
        CliCommand::NftKillSwitch { server_endpoint: "203.0.113.10:443".into(), tun_ifname: "hpw0".into(), udp: false, no_lan: false, no_dhcp: false });
    assert_eq!(parse_args(["--nft-killswitch", "[2001:db8::1]:8443", "--tun", "tun0", "--udp", "--no-lan", "--no-dhcp"]).unwrap(),
        CliCommand::NftKillSwitch { server_endpoint: "[2001:db8::1]:8443".into(), tun_ifname: "tun0".into(), udp: true, no_lan: true, no_dhcp: true });
    assert_eq!(parse_args(["--nft-killswitch", "198.51.100.7:51820", "--tun=wg0"]).unwrap(),
        CliCommand::NftKillSwitch { server_endpoint: "198.51.100.7:51820".into(), tun_ifname: "wg0".into(), udp: false, no_lan: false, no_dhcp: false });
    for (argv, dry_run, force) in [(&["--net-heal"][..], false, false), (&["--net-heal", "--dry-run"][..], true, false), (&["--net-heal", "--force"][..], false, true), (&["--recover", "--dry-run", "--force"][..], true, true)] {
        assert_eq!(parse_args(argv.iter().copied()).unwrap(), CliCommand::NetHeal { dry_run, force });
    }
}

#[test]
fn parse_export_xray_options_and_validation() {
    assert_eq!(parse_args(["--export-xray", "myid", "--socks-port", "19808", "--http-port", "19809", "--loglevel", "info"]).unwrap(),
        CliCommand::ExportXray { profile_id: "myid".into(), socks_port: 19808, http_port: 19809, loglevel: "info".into() });
    assert_eq!(parse_args(["export-xray", "p1", "--socks-port=20808", "--http-port=20809", "--loglevel=debug"]).unwrap(),
        CliCommand::ExportXray { profile_id: "p1".into(), socks_port: 20808, http_port: 20809, loglevel: "debug".into() });
    for bad in [
        &["--export-xray", "myid", "--socks-port", "0"][..], &["--export-xray", "myid", "--http-port", "0"],
        &["--export-xray", "myid", "--socks-port", "19808", "--http-port", "19808"],
        &["--export-xray", "myid", "--socks-port", "10809"], &["--export-xray", "myid", "--loglevel", "trace"],
        &["--export-xray", "myid", "--socks-port"], &["--export-xray", "myid", "--unknown"],
    ] { assert!(parse_args(bad.iter().copied()).is_err(), "expected err for {bad:?}"); }
}

#[test]
fn parse_errors_on_missing_args_and_unknown_cmds() {
    for bad in [
        &["--ping"][..], &["--import"], &["--import-sub"], &["--import-sub", ""], &["--export-xray"],
        &["--import-sub", "https://sub.example/a", "--ua"], &["--import-sub", "https://sub.example/a", "--ua="],
        &["--import-sub", "https://sub.example/a", "--hwid"], &["--import-sub", "https://sub.example/a", "--hwid= "],
        &["--import-sub", "https://sub.example/a", "--bad"], &["--import-sub", "https://sub.example/a", "extra"],
        &["--serve"], &["--serve", "127.0.0.1:8443", "aa", "extra"], &["--route-check"], &["--systemd-unit", "bogus"],
        &["--systemd-unit", "hpwd", "extra"], &["--nft-killswitch"], &["--nft-killswitch", "not-an-ip:443"],
        &["--nft-killswitch", "1.1.1.1:0"], &["--nft-killswitch", "1.1.1.1:443", "--tun"],
        &["--nft-killswitch", "1.1.1.1:443", "--bad"], &["--net-heal", "--bogus"], &["--nonexistent"],
    ] { assert!(parse_args(bad.iter().copied()).is_err(), "expected err for {bad:?}"); }
}

#[test]
fn linux_and_resilience_cli_helpers_render_cleanly() {
    let hpwd = render_systemd_unit_cli("hpwd").expect("hpwd unit");
    assert!(hpwd.contains("[Service]") && hpwd.contains("hpwd"));
    let srv = render_systemd_unit_cli("server").expect("server unit");
    assert!(srv.contains("[Service]") && srv.contains("--serve") && srv.contains("EnvironmentFile=/etc/new_hpw/server.env") && srv.contains("HPW_PSK") && render_systemd_unit_cli("invalid").is_err());
    let tcp = render_nft_killswitch_cli("203.0.113.10:443", "hpw0", false, false, false).expect("nft tcp");
    assert!(tcp.contains("203.0.113.10") && tcp.contains("443") && tcp.contains("hpw0") && tcp.contains("10.0.0.0/8") && tcp.contains("dport 67"));
    let udp = render_nft_killswitch_cli("203.0.113.10:51820", "tun1", true, true, true).expect("nft udp");
    assert!(udp.contains("udp") && udp.contains("51820") && udp.contains("tun1") && !udp.contains("10.0.0.0/8") && !udp.contains("dport 67"));
    let check = render_resilience_check().expect("resilience check");
    for needle in ["[PASS] Dual-Clock", "[PASS] Signal Guard", "[PASS] Journal CRC32C", "[PASS] Resilience FSM"] {
        assert!(check.contains(needle), "missing '{needle}' in:\n{check}");
    }
}

#[test]
fn parse_psk_hex_and_pq_server_mux_loopback() {
    let psk = parse_psk_hex(&format!("0x{}", "5a".repeat(32))).expect("valid 32-byte psk");
    assert_eq!(psk, [0x5A; 32]);
    assert!(parse_psk_hex("deadbeef").is_err() && parse_psk_hex(&"zz".repeat(32)).is_err());
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        serve_pq_session(&mut PqTunnelStream::accept_handshake(sock, &psk).unwrap()).unwrap()
    });
    let mut cli = PqTunnelStream::connect_handshake(TcpStream::connect(addr).unwrap(), psk).unwrap();
    let hdr = MuxHeader::new(7, MuxCmd::Data, 5).unwrap();
    cli.send_mux(&hdr, b"hello").unwrap(); cli.flush().unwrap();
    assert_eq!(cli.recv_mux().unwrap(), (hdr, b"hello".to_vec()));
    drop(cli); assert_eq!(srv.join().unwrap(), 1);
}

#[test]
fn formatters_emit_expected_content() {
    for flag in ["--self-test", "--import-sub", "--list", "--list-subs", "--export-xray", "--serve",
        "--systemd-unit", "--nft-killswitch", "--net-heal", "--resilience-check"] {
        assert!(help_text().contains(flag), "missing help flag {flag}");
    }
    assert!(version_text().contains("ML-KEM-1024"));
    let table = format_bench_table(&[
        BenchRow { name: "SWAR Checksum", iterations: 100, elapsed_us: 1000, bytes_processed: Some(1024 * 1024) },
        BenchRow { name: "ML-KEM-1024", iterations: 10, elapsed_us: 2000, bytes_processed: None },
    ]);
    for n in ["Active CPU ISA :", "SIMD Dispatch  :", "PQ/ECC Dispatch:", "SWAR Checksum", "MiB/s", "op/s", "Total timed work:"] { assert!(table.contains(n)); }
    assert!(format_ping_line("127.0.0.1:443", Ok(1.25)).contains("[OK]") && format_ping_line("127.0.0.1:1", Err("refused")).contains("[FAIL]"));
}

#[test]
fn isa_banner_and_zero_guards() {
    let simd = format_isa_summary(CpuFeatures { sse2: true, avx2: true, aesni: true, pclmul: true, shani: true, bmi2: true }, true, true, true, true);
    for n in ["AVX2", "AES-NI", "PCLMUL", "BMI2", "ADX", "AES=AES-NI+PCLMUL", "ChaCha=AVX2-8x", "BLAKE3=AVX2-8x", "SHAKE-x4=AVX2-4x", "ML-KEM=AVX2-NTT+4x", "X25519=BMI2+ADX"] { assert!(simd.contains(n)); }
    let scalar = format_isa_summary(CpuFeatures::default(), false, false, false, false);
    for n in ["Portable-Scalar", "AES=Scalar", "ChaCha=Scalar", "X25519=Scalar"] { assert!(scalar.contains(n)); }
    assert!(format_cpu_isa_banner().contains("Active CPU ISA :"));
    let e = BenchRow { name: "Zero", iterations: 0, elapsed_us: 0, bytes_processed: Some(0) };
    assert_eq!((e.ns_per_op(), e.us_per_op(), e.mib_per_sec(), e.ops_per_sec()), (0.0, 0.0, Some(0.0), 0.0));
}
