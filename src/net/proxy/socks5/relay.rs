//! High-throughput bidirectional TCP relay with 16 KB cache-aligned buffers.

use std::alloc::{alloc_zeroed, handle_alloc_error, Layout};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::thread;

use super::relay_dpi::read_initial_for_dpi;
use crate::net::proxy::dpi::{write_with_dpi_bypass, FragmentPolicy};

/// Size of each per-direction relay copy buffer (16 KiB, fits cleanly in L1d).
pub const RELAY_BUF_SIZE: usize = 16 * 1024;

#[repr(C, align(64))]
struct AlignedRelayBuf([u8; RELAY_BUF_SIZE]);

impl AlignedRelayBuf {
    #[inline]
    fn new_boxed() -> Box<Self> {
        let layout = Layout::new::<Self>();
        // SAFETY: `AlignedRelayBuf` is a plain byte array with all-zero valid state.
        let raw = unsafe { alloc_zeroed(layout) as *mut Self };
        if raw.is_null() {
            handle_alloc_error(layout);
        }
        // SAFETY: `raw` is non-null, 64-byte aligned, exclusively owned, and zeroed.
        unsafe { Box::from_raw(raw) }
    }
}

/// Relays data bidirectionally between `client` and `upstream` until both sides
/// reach half-close EOF, returning `(tx_bytes, rx_bytes)`:
/// - `tx_bytes`: bytes copied from `client` -> `upstream`
/// - `rx_bytes`: bytes copied from `upstream` -> `client`
pub fn relay_bidirectional(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
) -> io::Result<(u64, u64)> {
    relay_bidirectional_inner(client, upstream, None)
}

/// Same as [`relay_bidirectional`], but applies DPI fragmentation (`policy`) to
/// the first client-to-upstream payload before continuing normal streaming copy.
pub fn relay_bidirectional_dpi(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    policy: &FragmentPolicy,
) -> io::Result<(u64, u64)> {
    relay_bidirectional_inner(client, upstream, Some(policy))
}

fn relay_bidirectional_inner(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    dpi_policy: Option<&FragmentPolicy>,
) -> io::Result<(u64, u64)> {
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);

    let mut u_read = upstream.try_clone()?;
    let mut c_write = client.try_clone()?;

    thread::scope(|scope| {
        let rx_handle = scope.spawn(move || copy_half(&mut u_read, &mut c_write, None));
        let tx_res = copy_half(client, upstream, dpi_policy);
        let rx_res = rx_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::new(ErrorKind::Other, "relay thread panicked")));

        match (tx_res, rx_res) {
            (Ok(tx), Ok(rx)) => Ok((tx, rx)),
            (Err(e), _) => Err(e),
            (_, Err(e)) => Err(e),
        }
    })
}

/// Copies all bytes from `src` to `dst` using a 64-byte aligned 16 KiB stack buffer,
/// then propagates TCP half-close via `Shutdown::Write`.
fn copy_half(
    src: &mut TcpStream,
    dst: &mut TcpStream,
    first_dpi: Option<&FragmentPolicy>,
) -> io::Result<u64> {
    let mut buf = AlignedRelayBuf::new_boxed();
    let mut total: u64 = 0;

    if let Some(p) = first_dpi {
        let n = read_initial_for_dpi(src, dst, &mut buf.0)?;
        if n == 0 {
            shutdown_write_best_effort(dst);
            return Ok(0);
        }
        total = total.wrapping_add(write_with_dpi_bypass(dst, &buf.0[..n], p)? as u64);
    }

    loop {
        let n = match src.read(&mut buf.0) {
            Ok(0) => break,
            Ok(n) => n,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                let _ = src.shutdown(Shutdown::Both);
                let _ = dst.shutdown(Shutdown::Both);
                return Err(e);
            }
        };
        write_all_retry(dst, &buf.0[..n])?;
        total = total.wrapping_add(n as u64);
    }

    shutdown_write_best_effort(dst);
    Ok(total)
}

#[inline]
fn write_all_retry(dst: &mut TcpStream, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        match dst.write(data) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole relay buffer",
                ));
            }
            Ok(n) => data = &data[n..],
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[inline]
fn shutdown_write_best_effort(stream: &TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
}
