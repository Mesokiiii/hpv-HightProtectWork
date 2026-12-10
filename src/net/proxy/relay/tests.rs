//! Unit tests for the dual-port local loopback proxy relay.

use super::{LocalProxyRelay, RelayPorts};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

struct MockBackend {
    port: u16,
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockBackend {
    fn start(tag: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock backend");
        let port = listener.local_addr().expect("mock local_addr").port();
        let running = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&running);
        let handle = thread::spawn(move || {
            while flag.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else { break };
                if !flag.load(Ordering::Acquire) { break; }
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req = Vec::new();
                if stream.read_to_end(&mut req).is_ok() {
                    let mut reply = Vec::with_capacity(tag.len() + 1 + req.len());
                    reply.extend_from_slice(tag.as_bytes());
                    reply.push(b':');
                    reply.extend_from_slice(&req);
                    let _ = stream.write_all(&reply);
                    let _ = stream.shutdown(Shutdown::Write);
                }
            }
        });
        Self { port, running, handle: Some(handle) }
    }
}

impl Drop for MockBackend {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        let _ = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], self.port)), Duration::from_millis(50));
        if let Some(h) = self.handle.take() { let _ = h.join(); }
    }
}

fn roundtrip(port: u16, msg: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(2))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    stream.write_all(msg.as_bytes())?;
    stream.shutdown(Shutdown::Write)?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp)?;
    Ok(String::from_utf8(resp).expect("utf8 reply"))
}

#[test]
fn rejects_duplicate_nonzero_listen_ports_and_allows_ephemeral_pair() {
    let err = LocalProxyRelay::start(19455, 19455, 19456, 19457).err().expect("duplicate non-zero ports must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let mut relay = LocalProxyRelay::start(0, 0, 19456, 19457).expect("ephemeral bind");
    let RelayPorts { http_port, socks_port } = relay.listen_ports();
    assert!(http_port != 0 && socks_port != 0 && http_port != socks_port);
    assert!(relay.matches_listen_ports(http_port, socks_port));
    assert!(!relay.matches_listen_ports(http_port, http_port));
    relay.stop();
    relay.stop();
}

#[test]
fn seamless_ab_swap_zero_drops_and_fast_stop() {
    let (a_http, a_socks) = (MockBackend::start("A"), MockBackend::start("A"));
    let (b_http, b_socks) = (MockBackend::start("B"), MockBackend::start("B"));
    let mut relay = LocalProxyRelay::start(0, 0, a_http.port, a_socks.port).expect("start relay");
    let ports = relay.listen_ports();
    assert_eq!(relay.stats().generation, 0);

    for i in 0..4 {
        let msg = format!("pre-{i}");
        assert_eq!(roundtrip(ports.http_port, &msg).expect("http pre"), format!("A:{msg}"));
        assert_eq!(roundtrip(ports.socks_port, &msg).expect("socks pre"), format!("A:{msg}"));
    }

    let barrier = Arc::new(Barrier::new(5));
    let mut workers = Vec::new();
    for tid in 0..4usize {
        let b = Arc::clone(&barrier);
        let p = if tid % 2 == 0 { ports.http_port } else { ports.socks_port };
        workers.push(thread::spawn(move || {
            b.wait();
            for seq in 0..12 {
                let msg = format!("t{tid}-{seq}");
                let reply = roundtrip(p, &msg).expect("zero refused/dropped conns");
                assert!(reply == format!("A:{msg}") || reply == format!("B:{msg}"), "bad: {reply}");
            }
        }));
    }
    barrier.wait();
    thread::sleep(Duration::from_millis(2));
    assert_eq!(relay.swap_targets(b_http.port, b_socks.port), 1);
    for w in workers { w.join().expect("worker panic"); }

    for i in 0..8 {
        let msg = format!("post-{i}");
        assert_eq!(roundtrip(ports.http_port, &msg).expect("http post"), format!("B:{msg}"));
        assert_eq!(roundtrip(ports.socks_port, &msg).expect("socks post"), format!("B:{msg}"));
    }

    let stats = relay.stats();
    assert_eq!(stats.generation, 1);
    assert!(stats.total_conns >= 72 && stats.bytes_tx > 0 && stats.bytes_rx > 0);
    let t0 = Instant::now();
    relay.stop();
    assert!(t0.elapsed() < Duration::from_millis(500), "stop took {:?}", t0.elapsed());

    // Verify rejected_conns (target_port == 0), failed_dials (closed target), and start_with_bind.
    let dead = TcpListener::bind("127.0.0.1:0").expect("bind dead");
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let mut r2 = LocalProxyRelay::start_with_bind(Ipv4Addr::LOCALHOST, 0, 0, 0, dead_port).expect("start_with_bind");
    let p2 = r2.listen_ports();
    let _ = roundtrip(p2.http_port, "rej");
    let _ = roundtrip(p2.socks_port, "fail");
    for _ in 0..40 {
        let s = r2.stats();
        if s.rejected_conns >= 1 && s.failed_dials >= 1 { break; }
        thread::sleep(Duration::from_millis(15));
    }
    let s2 = r2.stats();
    assert!(s2.rejected_conns >= 1 && s2.failed_dials >= 1, "bad telemetry: {s2:?}");
    r2.stop();
}
