//! Unit tests for the dashboard view model, theme constants, and telemetry snapshots.

use super::dashboard::{format_bytes, sanitize_ui_line, ConnectionPhase, DashboardState, PQ_CIPHER_SUITE};
use super::win32_controls::decode_utf16_no_split_surrogate;
use super::win32_events::is_https_subscription_url;
use crate::app::daemon::stats::EngineTelemetry;

#[test]
fn connection_phase_roundtrip_and_labels() {
    for raw in 0..=4u8 {
        let phase = ConnectionPhase::from_u8(raw);
        assert_eq!(phase as u8, raw);
        assert!(!phase.as_str().is_empty());
    }
    assert_eq!(ConnectionPhase::from_u8(99), ConnectionPhase::Disconnected);
}

#[test]
fn dashboard_formatting_includes_pq_suite_and_metrics() {
    let mut state = DashboardState::default();
    assert_eq!(state.cipher_suite, PQ_CIPHER_SUITE);
    state.phase = ConnectionPhase::Connected;
    state.active_profile = "eu-pq-01".into();
    state.epoch = 7;
    state.rtt_ms = 24;
    state.tx_bytes = 2048;
    state.rx_bytes = 3 * 1024 * 1024;
    state.kill_switch_armed = true;
    state.system_proxy_active = true;
    state.profile_count = 4;

    let banner = state.banner_line();
    assert!(banner.contains("CONNECTED"));
    assert!(banner.contains("eu-pq-01"));
    assert!(banner.contains("Epoch: 7"));

    let block = state.format_multiline();
    assert!(block.contains(PQ_CIPHER_SUITE));
    assert!(block.contains("2.00 KiB"));
    assert!(block.contains("3.00 MiB"));
    assert!(block.contains("ARMED"));
}

#[test]
fn format_bytes_scales_iec_units() {
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(1024), "1.00 KiB");
    assert_eq!(format_bytes(1024 * 1024), "1.00 MiB");
    assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GiB");
}

#[test]
fn engine_telemetry_atomic_updates_and_reset() {
    let tel = EngineTelemetry::new();
    tel.set_phase(ConnectionPhase::Connected);
    tel.set_kill_switch(true);
    tel.set_proxy_active(true);
    tel.set_rtt_ms(19);
    assert_eq!(tel.bump_epoch(), 1);
    tel.add_tx(4096, 4);
    tel.add_rx(8192, 8);
    assert_eq!(tel.inc_ipc(), 1);

    let snap = tel.snapshot();
    assert_eq!(snap.phase, ConnectionPhase::Connected);
    assert!(snap.kill_switch);
    assert!(snap.proxy_active);
    assert_eq!(snap.rtt_ms, 19);
    assert_eq!(snap.epoch, 1);
    assert_eq!(snap.tx_bytes, 4096);
    assert_eq!(snap.rx_bytes, 8192);
    assert_eq!(snap.ipc_requests, 1);

    tel.reset_session();
    let after = tel.snapshot();
    assert_eq!(after.phase, ConnectionPhase::Disconnected);
    assert_eq!(after.tx_bytes, 0);
    assert_eq!(after.rx_bytes, 0);
    assert_eq!(after.ipc_requests, 1);
}

#[test]
fn ui_url_line_and_utf16_surrogate_guards() {
    assert!(is_https_subscription_url("https://sub.example.com/a"));
    assert!(is_https_subscription_url("HTTPS://sub.example.com/a"));
    assert!(!is_https_subscription_url("http://sub.example.com/a"));
    assert!(!is_https_subscription_url("vless://uuid@example.com:443"));

    assert_eq!(sanitize_ui_line("ok\0fake\r\nline"), "okfakeline");
    let mut state = DashboardState::default();
    state.active_profile = "node\r\nFAKE".into();
    assert!(!state.banner_line().contains('\n'));
    assert!(!state.banner_line().contains('\r'));

    // Valid pair (U+1F600) followed by truncated lone high surrogate (0xD83D).
    assert_eq!(decode_utf16_no_split_surrogate(&[0xD83D, 0xDE00, 0xD83D]), "😀");
    assert_eq!(decode_utf16_no_split_surrogate(&[b'a' as u16, 0, b'b' as u16]), "a");
}
