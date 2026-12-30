//! Integration tests for A/B server switching and `LocalProxyRelay` cutover.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{atomic::{AtomicBool, Ordering}, Arc, Barrier};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use new_hpw::app::daemon::controller::DaemonController;
use new_hpw::app::ui::dashboard::ConnectionPhase;
use new_hpw::ipc::commands::{CommandHandler, IpcCommand, IpcResponse};
use new_hpw::net::proxy::relay::LocalProxyRelay;
use new_hpw::storage::ProfileStore;

const URI_A: &str = "vless://11111111-1111-1111-1111-111111111111@node-a.example.com:443?security=reality#server-a";
const URI_B: &str = "vless://22222222-2222-2222-2222-222222222222@node-b.example.com:443?security=reality#server-b";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("newhpw_ab_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir temp dir");
    dir
}

fn assert_ok(r: IpcResponse) { assert!(matches!(r, IpcResponse::Ok { .. }), "expected Ok, got {r:?}"); }

fn connect_with_guards(ctrl: &mut DaemonController, profile_id: String) {
    assert_ok(ctrl.handle(IpcCommand::Connect { profile_id, tun_mode: false }));
    assert_ok(ctrl.handle(IpcCommand::SetSystemProxy { host_port: Some("127.0.0.1:10809".into()) }));
    assert_ok(ctrl.handle(IpcCommand::SetKillSwitch { enabled: true }));
}

struct MockEcho { port: u16, stop: Arc<AtomicBool>, handle: Option<JoinHandle<()>> }

impl MockEcho {
    fn start(prefix: &'static [u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let port = listener.local_addr().expect("addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !flag.load(Ordering::Acquire) {
                let Ok((mut s, _)) = listener.accept() else { break };
                if flag.load(Ordering::Acquire) { break; }
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req = Vec::new();
                if s.read_to_end(&mut req).is_ok() {
                    let _ = s.write_all(prefix).and_then(|()| s.write_all(&req));
                    let _ = s.shutdown(Shutdown::Write);
                }
            }
        });
        Self { port, stop, handle: Some(handle) }
    }
}

impl Drop for MockEcho {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], self.port)), Duration::from_millis(50));
        if let Some(h) = self.handle.take() { let _ = h.join(); }
    }
}

fn roundtrip(port: u16, payload: &str) -> String {
    let mut s = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(2)).expect("connect");
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    s.write_all(payload.as_bytes()).and_then(|()| s.shutdown(Shutdown::Write)).expect("send");
    let mut out = Vec::new();
    s.read_to_end(&mut out).expect("read");
    String::from_utf8(out).expect("utf8")
}

#[test]
fn seamless_switch_preserves_proxy_and_killswitch_without_drop() {
    let dir = temp_dir("seamless");
    let mut ctrl = DaemonController::open(&dir, true).expect("open dry-run");
    let (pa, pb) = (ctrl.import_uri(URI_A).expect("A"), ctrl.import_uri(URI_B).expect("B"));
    connect_with_guards(&mut ctrl, pa.id);
    let before = ctrl.dashboard_snapshot();
    assert!(before.phase == ConnectionPhase::Connected && before.system_proxy_active && before.kill_switch_armed);
    assert_ok(ctrl.handle(IpcCommand::Connect { profile_id: pb.id.clone(), tun_mode: false }));
    let after = ctrl.dashboard_snapshot();
    assert!(after.epoch > before.epoch && after.system_proxy_active && after.kill_switch_armed);
    assert_eq!((after.phase, after.active_profile), (ConnectionPhase::Connected, pb.id));
    drop(ctrl);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failed_switch_rolls_back_and_keeps_previous_server_alive() {
    let dir = temp_dir("rollback");
    let store = ProfileStore::open(dir.join("profiles.wal")).expect("open store");
    let mut ctrl = DaemonController::new_with_store(store, true); // data_dir=None => dry-run in-memory only
    let pa = ctrl.import_uri(URI_A).expect("A");
    assert_ok(ctrl.handle(IpcCommand::Connect { profile_id: pa.id.clone(), tun_mode: false }));
    let before = ctrl.dashboard_snapshot();
    let resp = ctrl.handle(IpcCommand::Connect { profile_id: "nonexistent-server-xyz".into(), tun_mode: false });
    assert!(matches!(resp, IpcResponse::Error { code: 404, .. }), "unexpected: {resp:?}");
    let after = ctrl.dashboard_snapshot();
    assert_eq!((after.phase, after.active_profile, after.epoch), (ConnectionPhase::Connected, pa.id, before.epoch));
    drop(ctrl);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explicit_disconnect_tears_down_cleanly() {
    let dir = temp_dir("disconnect");
    let mut ctrl = DaemonController::open(&dir, true).expect("open dry-run");
    let pa = ctrl.import_uri(URI_A).expect("A");
    connect_with_guards(&mut ctrl, pa.id);
    assert_ok(ctrl.handle(IpcCommand::Disconnect));
    let s = ctrl.dashboard_snapshot();
    assert_eq!((s.phase, s.system_proxy_active, s.kill_switch_armed), (ConnectionPhase::Disconnected, false, false));
    assert_eq!(s.active_profile, "none");
    drop(ctrl);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn relay_zero_gap_concurrent_cutover_integration() {
    let (a, b) = (MockEcho::start(b"A|"), MockEcho::start(b"B|"));
    let mut relay = LocalProxyRelay::start(0, 0, a.port, a.port).expect("start relay");
    let ports = relay.listen_ports();
    assert_eq!((roundtrip(ports.http_port, "pre"), roundtrip(ports.socks_port, "pre")), ("A|pre".into(), "A|pre".into()));
    let barrier = Arc::new(Barrier::new(5));
    let workers: Vec<_> = (0..4usize).map(|tid| {
        let (bar, p) = (Arc::clone(&barrier), if tid % 2 == 0 { ports.http_port } else { ports.socks_port });
        thread::spawn(move || { bar.wait(); for i in 0..8 {
            let m = format!("w{tid}-{i}"); let r = roundtrip(p, &m);
            assert!(r == format!("A|{m}") || r == format!("B|{m}"), "bad: {r}");
        }})
    }).collect();
    barrier.wait();
    relay.swap_targets(b.port, b.port);
    for w in workers { w.join().expect("worker panic"); }
    assert_eq!((roundtrip(ports.http_port, "post"), roundtrip(ports.socks_port, "post")), ("B|post".into(), "B|post".into()));
    relay.swap_targets(a.port, a.port);
    assert_eq!(roundtrip(ports.http_port, "back"), "A|back");
    relay.swap_targets(b.port, b.port);
    assert_eq!(roundtrip(ports.socks_port, "fin"), "B|fin");
    assert!(relay.stats().generation >= 2, "expected generation >= 2");
    relay.stop();
}
