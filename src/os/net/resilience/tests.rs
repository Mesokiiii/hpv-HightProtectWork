//! Cross-platform unit tests covering every `os::net::resilience` subsystem.

use core::mem::size_of;
use std::fs;
use std::path::PathBuf;

use super::linux_events::{RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE};
use super::win_events::{PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND};
use super::*;

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("new_hpw_resil_{}_{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn push_nlmsg(buf: &mut Vec<u8>, msg_type: u16, ifindex: u32) {
    let mut rec = [0u8; 24];
    rec[0..4].copy_from_slice(&24u32.to_ne_bytes());
    rec[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    rec[20..24].copy_from_slice(&ifindex.to_ne_bytes());
    buf.extend_from_slice(&rec);
}

#[test]
fn clock_sleep_detector_jitter_hibernation_and_non_monotonic() {
    let mut det = SleepDetector::with_initial(ClockSample { biased_ns: 10_000_000_000, unbiased_ns: 10_000_000_000 }, DEFAULT_SLEEP_THRESHOLD_MS);
    assert!(det.poll_sample(ClockSample { biased_ns: 10_100_000_000, unbiased_ns: 10_000_000_000 }).is_none());
    let wake = det.poll_sample(ClockSample { biased_ns: 28_810_100_000_000, unbiased_ns: 10_000_000_000 }).expect("8h jump");
    assert_eq!(wake.sleep_duration_ms, 28_800_000);
    assert!(det.poll_sample(ClockSample { biased_ns: 1_000_000, unbiased_ns: 2_000_000 }).is_none());
}

#[test]
fn signals_reason_roundtrip_and_atomic_trigger_reset() {
    for (raw, exp) in [(0, ShutdownReason::None), (1, ShutdownReason::Interrupt), (2, ShutdownReason::Terminate),
        (3, ShutdownReason::SystemShutdown), (4, ShutdownReason::Suspend), (99, ShutdownReason::None)] {
        assert_eq!(ShutdownReason::from_u8(raw), exp);
    }
    reset_shutdown_signal_for_test();
    assert!(!is_shutdown_signaled() && shutdown_signal_reason() == ShutdownReason::None);
    trigger_shutdown_reason(ShutdownReason::Terminate);
    assert!(is_shutdown_signaled() && shutdown_signal_reason() == ShutdownReason::Terminate);
    trigger_shutdown_reason(ShutdownReason::Suspend);
    assert_eq!(shutdown_signal_reason(), ShutdownReason::Suspend);
    reset_shutdown_signal_for_test();
    assert!(!is_shutdown_signaled());
}

#[test]
fn journal_crc32c_orphan_detection_and_dry_run_heal() {
    let (boot, dead_pid) = (current_boot_epoch_secs(), u32::MAX - 1);
    let mut j = NetStateJournal {
        flags: FLAG_PROXY_MUTATED | FLAG_WFP_ARMED | FLAG_NFT_ARMED | FLAG_ROUTES_MUTATED | FLAG_TUN_ACTIVE,
        owner_pid: dead_pid, boot_epoch_secs: boot, tun_ifname: "hpw0".into(), server_ip: "203.0.113.10".into(),
        server_port: 443, orig_proxy_enabled: true, orig_proxy_server: "127.0.0.1:8080".into(), orig_proxy_bypass: "<local>".into(),
    };
    let mut raw = j.encode();
    assert_eq!(NetStateJournal::decode(&raw).expect("decode"), j);
    raw[9] ^= 0x01;
    assert!(NetStateJournal::decode(&raw).is_err() && j.is_orphaned(boot));
    j.owner_pid = std::process::id();
    assert!(!j.is_orphaned(boot) && j.is_orphaned(boot.saturating_add(3_600)));

    let dir = temp_test_dir("heal");
    j.owner_pid = dead_pid;
    j.save_atomic(&dir).expect("save orphan");
    let rep = heal_network_state(&dir, false, true).expect("dry-run orphan heal");
    assert!(rep.journal_found && rep.dry_run && rep.orphan_pid == Some(dead_pid));
    assert!(rep.proxy_restored && rep.firewall_cleaned && rep.routes_cleaned && rep.dns_flushed);
    assert!(!rep.journal_cleared && journal_path(&dir).exists() && rep.format_summary().contains("dry-run"));

    j.owner_pid = std::process::id();
    j.save_atomic(&dir).expect("save live");
    let live = heal_network_state(&dir, false, true).expect("live skip");
    assert!(live.journal_found && live.orphan_pid.is_none() && !live.proxy_restored && !live.routes_cleaned);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn win_abi_sizes_and_sockaddr_v4_roundtrip() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(size_of::<DeviceNotifySubscribeParameters>(), 16);
    assert_eq!(size_of::<MibIpForwardRow2>(), 104);
    assert_eq!((map_power_event(PBT_APMSUSPEND), map_power_event(PBT_APMRESUMEAUTOMATIC)), (WIN_EVT_SUSPEND, WIN_EVT_RESUME));
    let flags = WinEventFlags::new();
    flags.push(WIN_EVT_RESUME);
    assert_eq!((flags.epoch(), flags.take_bits(), flags.take_bits()), (1, WIN_EVT_RESUME, 0));

    let sa = encode_sockaddr_inet_v4([192, 168, 1, 1]);
    let mut bad = sa;
    bad.raw[0] = 23;
    assert_eq!((decode_sockaddr_inet_v4(&sa), decode_sockaddr_inet_v4(&bad)), (Some([192, 168, 1, 1]), None));
    let r = WinUplinkRoute::from_row(&MibIpForwardRow2 { interface_index: 9, next_hop: sa, metric: 25, ..Default::default() });
    assert_eq!((r.interface_index, r.next_hop_v4, r.metric), (9, [192, 168, 1, 1], 25));
}

#[test]
fn linux_netlink_filter_and_proc_net_route_parser() {
    let mut buf = Vec::new();
    for (ty, idx) in [(RTM_NEWLINK, 7), (RTM_NEWADDR, 7)] { push_nlmsg(&mut buf, ty, idx); }
    assert_eq!((classify_netlink_batch(&buf, 7), classify_netlink_batch(&[1, 2, 3], 7)), (0, 0));
    for (ty, idx) in [(RTM_NEWLINK, 2), (RTM_NEWADDR, 2), (RTM_NEWROUTE, 2)] { push_nlmsg(&mut buf, ty, idx); }
    assert_eq!(classify_netlink_batch(&buf, 7), LINUX_EVT_LINK | LINUX_EVT_ADDR | LINUX_EVT_ROUTE);

    let (gw_w, gw_e, gw_t) = (format!("{:08X}", u32::from_ne_bytes([192, 168, 1, 1])),
        format!("{:08X}", u32::from_ne_bytes([10, 0, 0, 1])), format!("{:08X}", u32::from_ne_bytes([10, 8, 0, 1])));
    let table = format!(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
         hpw0\t00000000\t{gw_t}\t0003\t0\t0\t10\t00000000\t0\t0\t0\n\
         wlan0\t00000000\t{gw_w}\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
         eth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
         eth0\t00000000\t{gw_e}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    );
    let up = parse_proc_net_route(&table, Some("hpw0")).expect("physical uplink");
    assert_eq!((up.ifname.as_str(), up.gateway_v4, up.metric), ("eth0", [10, 0, 0, 1], 100));
}

#[test]
fn fsm_failsafe_lifecycle_debounce_and_strict_killswitch() {
    use super::fsm::{ResilienceAction::*, ResilienceEvent::*, ResilienceState::*};
    let mut fsm = NetResilienceFsm::default();
    assert_eq!(fsm.step(0, ConnectRequested), vec![StartPqReconnect]);
    assert_eq!(fsm.step(100, ConnectedOk), vec![RearmProtection, FlushDnsCache]);
    assert_eq!(fsm.step(500, SystemSuspend), vec![AbortDeadTunnel, ZeroizeEpochKeys, RelaxBlockingState]);
    assert_eq!(fsm.state(), Suspended);
    assert_eq!(fsm.step(600, ConnectedOk), vec![RearmProtection, FlushDnsCache]);
    assert_eq!(fsm.step(28_800_100, SystemWake { sleep_ms: 28_800_000 }),
        vec![AbortDeadTunnel, ZeroizeEpochKeys, RelaxBlockingState, MigrateBypassRoute, FlushDnsCache, StartPqReconnect]);
    assert!(fsm.step(28_800_250, NetworkChanged).is_empty());
    assert_eq!(fsm.step(28_800_600, NetworkChanged), vec![AbortDeadTunnel, ZeroizeEpochKeys, MigrateBypassRoute, FlushDnsCache, StartPqReconnect]);
    assert_eq!(fsm.step(28_804_200, ProbeFailed), vec![RelaxBlockingState, FlushDnsCache]);
    assert!(matches!(fsm.state(), FailSafeBypass { .. }));
    assert_eq!(fsm.step(28_820_000, Tick), vec![StartPqReconnect]);
    assert_eq!(fsm.step(28_820_100, ConnectedOk), vec![RearmProtection, FlushDnsCache]);
    assert_eq!(fsm.step(28_821_000, ShutdownSignal), vec![AbortDeadTunnel, ZeroizeEpochKeys, RelaxBlockingState, HealAndClearJournal]);
    assert_eq!(fsm.state(), ShuttingDown);
    assert!(fsm.step(28_822_000, ConnectRequested).is_empty());

    let mut strict = NetResilienceFsm::new(ResilienceConfig { policy: FailPolicy::StrictKillSwitch, ..Default::default() });
    let _ = strict.step(0, ConnectRequested);
    let _ = strict.step(50, ConnectedOk);
    assert_eq!(strict.step(1_000, SystemSuspend), vec![AbortDeadTunnel, ZeroizeEpochKeys]);
    let _ = strict.step(2_000, SystemWake { sleep_ms: 1_000 });
    for t in [3_000, 7_000, 15_000] {
        assert!(!strict.step(t, ProbeFailed).contains(&RelaxBlockingState) && matches!(strict.state(), Reconnecting { .. }));
    }
    for n in 0..10 { assert!((250..=8_000).contains(&strict.backoff_ms(n))); }
}
