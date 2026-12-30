//! High-throughput bidirectional loopback TCP splice with RAII concurrency guard.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use super::sock_opts::configure_tcp_socket;
use super::state::RelayShared;

/// Maximum concurrent proxied loopback connections allowed across both ports.
pub(super) const MAX_RELAY_CONNS: usize = 1024;

/// Fixed per-direction heap-boxed copy buffer (32 KiB) to avoid large stacks.
const PUMP_BUF_SIZE: usize = 32 * 1024;

/// Upstream loopback connect timeout before abandoning a dead backend slot.
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);

/// Compact thread stack size (128 KiB) for high concurrency on Windows/Unix.
const PUMP_THREAD_STACK: usize = 128 * 1024;

/// Batch threshold before flushing local byte counters into shared atomics.
const STATS_FLUSH_THRESHOLD: u64 = 65_536;

/// RAII active-connection counter guard ensuring `active_conns` never leaks.
struct ConnGuard {
    shared: Arc<RelayShared>,
}

impl ConnGuard {
    #[inline(always)]
    fn try_acquire(shared: Arc<RelayShared>) -> Option<Self> {
        if shared.try_acquire_conn(MAX_RELAY_CONNS) {
            Some(Self { shared })
        } else {
            None
        }
    }
}

impl Drop for ConnGuard {
    #[inline(always)]
    fn drop(&mut self) {
        self.shared.release_conn();
    }
}

/// Admit a client stream and spawn its bidirectional loopback bridge worker.
pub(super) fn spawn_bridge(client: TcpStream, target_port: u16, shared: Arc<RelayShared>) {
    if target_port == 0 {
        shared.inc_rejected_conn();
        return;
    }
    let Some(guard) = ConnGuard::try_acquire(Arc::clone(&shared)) else {
        shared.inc_rejected_conn();
        return;
    };
    if thread::Builder::new()
        .name("hpw-relay-conn".into())
        .stack_size(PUMP_THREAD_STACK)
        .spawn(move || {
            let _guard = guard;
            bridge_connection(client, target_port, &_guard.shared);
        })
        .is_err()
    {
        shared.inc_rejected_conn();
    }
}

fn bridge_connection(client: TcpStream, target_port: u16, shared: &RelayShared) {
    configure_tcp_socket(&client);
    let upstream_addr = SocketAddr::from(([127, 0, 0, 1], target_port));
    let Ok(upstream) = TcpStream::connect_timeout(&upstream_addr, UPSTREAM_CONNECT_TIMEOUT) else {
        shared.inc_failed_dial();
        return;
    };
    configure_tcp_socket(&upstream);

    thread::scope(|scope| {
        let rx_res = thread::Builder::new()
            .name("hpw-relay-rx".into())
            .stack_size(PUMP_THREAD_STACK)
            .spawn_scoped(scope, || {
                pump_half(&upstream, &client, shared, false);
            });
        if let Ok(rx_handle) = rx_res {
            pump_half(&client, &upstream, shared, true);
            let _ = rx_handle.join();
        } else { shared.inc_rejected_conn(); }
    });
}

fn pump_half(mut reader: &TcpStream, mut writer: &TcpStream, shared: &RelayShared, is_tx: bool) {
    let mut buf = vec![0u8; PUMP_BUF_SIZE].into_boxed_slice();
    let mut pending: u64 = 0;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => {
                let _ = writer.shutdown(Shutdown::Write);
                break;
            }
            Ok(n) => {
                if write_all_tight(&mut writer, &buf[..n]).is_err() {
                    let _ = reader.shutdown(Shutdown::Both);
                    let _ = writer.shutdown(Shutdown::Both);
                    break;
                }
                pending += n as u64;
                if pending >= STATS_FLUSH_THRESHOLD {
                    flush_stats(shared, is_tx, pending);
                    pending = 0;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = reader.shutdown(Shutdown::Both);
                let _ = writer.shutdown(Shutdown::Both);
                break;
            }
        }
    }
    if pending != 0 {
        flush_stats(shared, is_tx, pending);
    }
}

#[inline(always)]
fn flush_stats(shared: &RelayShared, is_tx: bool, bytes: u64) {
    if is_tx {
        shared.add_tx(bytes);
    } else {
        shared.add_rx(bytes);
    }
}

#[inline(always)]
fn write_all_tight(writer: &mut &TcpStream, mut slice: &[u8]) -> std::io::Result<()> {
    while !slice.is_empty() {
        match writer.write(slice) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => slice = &slice[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
