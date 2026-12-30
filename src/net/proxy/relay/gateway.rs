//! Dual-port blocking loopback accept gateway with sub-millisecond shutdown.

use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::pump::spawn_bridge;
use super::state::{RelayPorts, RelayShared, RelayStats};

const WAKE_POKE_TIMEOUT: Duration = Duration::from_millis(50);

/// Dual-port (HTTP + SOCKS5) lock-free local loopback TCP proxy relay for A/B upstream switching.
pub struct LocalProxyRelay {
    shared: Arc<RelayShared>,
    wake_ip: Ipv4Addr,
    listen_ports: RelayPorts,
    http_thread: Option<JoinHandle<()>>,
    socks_thread: Option<JoinHandle<()>>,
}

impl LocalProxyRelay {
    /// Bind both loopback listeners (`0` = ephemeral OS port) and spawn acceptors.
    pub fn start(listen_http: u16, listen_socks: u16, target_http: u16, target_socks: u16) -> io::Result<Self> {
        Self::start_with_bind(Ipv4Addr::LOCALHOST, listen_http, listen_socks, target_http, target_socks)
    }

    /// Bind both listeners on `bind_ip` (e.g. `127.0.0.1` or `0.0.0.0` for LAN sharing).
    pub fn start_with_bind(
        bind_ip: Ipv4Addr, listen_http: u16, listen_socks: u16, target_http: u16, target_socks: u16,
    ) -> io::Result<Self> {
        if listen_http == listen_socks && listen_http != 0 {
            return Err(io::Error::new(ErrorKind::InvalidInput, "listen_http and listen_socks must differ when non-zero"));
        }

        let wake_ip = if bind_ip.is_unspecified() { Ipv4Addr::LOCALHOST } else { bind_ip };
        let http_listener = TcpListener::bind(SocketAddr::from((bind_ip, listen_http)))?;
        let actual_http = http_listener.local_addr()?.port();
        let socks_listener = TcpListener::bind(SocketAddr::from((bind_ip, listen_socks)))?;
        let actual_socks = socks_listener.local_addr()?.port();

        let shared = Arc::new(RelayShared::new(target_http, target_socks));
        let http_shared = Arc::clone(&shared);
        let http_thread = thread::Builder::new()
            .name("hpw-relay-http".into())
            .spawn(move || accept_loop(http_listener, http_shared, true))?;

        let socks_shared = Arc::clone(&shared);
        let socks_thread = match thread::Builder::new()
            .name("hpw-relay-socks".into())
            .spawn(move || accept_loop(socks_listener, socks_shared, false))
        {
            Ok(h) => h,
            Err(err) => {
                shared.mark_stopped();
                poke_loopback(wake_ip, actual_http);
                let _ = http_thread.join();
                return Err(err);
            }
        };

        Ok(Self {
            shared,
            wake_ip,
            listen_ports: RelayPorts {
                http_port: actual_http,
                socks_port: actual_socks,
            },
            http_thread: Some(http_thread),
            socks_thread: Some(socks_thread),
        })
    }

    /// Atomically switch upstream HTTP and SOCKS5 ports, returning new generation.
    #[inline]
    pub fn swap_targets(&self, target_http: u16, target_socks: u16) -> u64 {
        self.shared.swap_targets(target_http, target_socks)
    }

    #[inline]
    pub fn listen_ports(&self) -> RelayPorts {
        self.listen_ports
    }

    #[inline]
    pub fn matches_listen_ports(&self, http_port: u16, socks_port: u16) -> bool {
        self.listen_ports.http_port == http_port && self.listen_ports.socks_port == socks_port
    }

    #[inline]
    pub fn stats(&self) -> RelayStats {
        self.shared.snapshot()
    }

    /// Gracefully stop both accept loops and join worker threads (idempotent).
    pub fn stop(&mut self) {
        self.shared.mark_stopped();
        if self.http_thread.is_some() {
            poke_loopback(self.wake_ip, self.listen_ports.http_port);
        }
        if self.socks_thread.is_some() {
            poke_loopback(self.wake_ip, self.listen_ports.socks_port);
        }
        if let Some(h) = self.http_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.socks_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for LocalProxyRelay {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<RelayShared>, is_http: bool) {
    while shared.is_running() {
        match listener.accept() {
            Ok((stream, _)) => {
                if !shared.is_running() {
                    drop(stream);
                    break;
                }
                let target = if is_http { shared.target_http() } else { shared.target_socks() };
                spawn_bridge(stream, target, Arc::clone(&shared));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) if !shared.is_running() => break,
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}

fn poke_loopback(ip: Ipv4Addr, port: u16) {
    if port != 0 {
        let addr = SocketAddr::from((ip, port));
        let _ = TcpStream::connect_timeout(&addr, WAKE_POKE_TIMEOUT);
    }
}
