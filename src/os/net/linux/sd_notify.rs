//! Pure-Rust `sd_notify(3)` protocol over `$NOTIFY_SOCKET` (zero `libsystemd`).
//!
//! Supports both filesystem Unix sockets (`/run/systemd/notify`) and Linux
//! abstract namespace sockets (`@socket`) via `std::os::unix::net::UnixDatagram`.

use std::ffi::OsStr;

use crate::os::net::{OsNetError, OsNetResult};

/// Formats a single-line `STATUS=...` notification payload, rejecting CR/LF/NUL.
pub fn format_sd_status(msg: &str) -> OsNetResult<String> {
    if msg.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(OsNetError::InvalidInput("sd_notify status must not contain CR/LF/NUL"));
    }
    Ok(format!("STATUS={msg}"))
}

/// Sends a raw `sd_notify` key=value payload to `$NOTIFY_SOCKET`.
///
/// Returns `Ok(false)` cleanly when `$NOTIFY_SOCKET` is unset or empty, and
/// `Ok(true)` when the datagram was delivered to systemd.
pub fn sd_notify(state: &str) -> OsNetResult<bool> {
    if state.is_empty() || state.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(OsNetError::InvalidInput("sd_notify state must be non-empty without CR/LF/NUL"));
    }
    let Some(raw_socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    if raw_socket.is_empty() {
        return Ok(false);
    }
    send_to_notify_socket(&raw_socket, state.as_bytes())?;
    Ok(true)
}

/// Signals service readiness (`READY=1`) to systemd.
#[inline]
pub fn sd_notify_ready() -> OsNetResult<bool> {
    sd_notify("READY=1")
}

/// Sends a single-line human-readable status message (`STATUS=<msg>`) to systemd.
pub fn sd_notify_status(msg: &str) -> OsNetResult<bool> {
    let payload = format_sd_status(msg)?;
    sd_notify(&payload)
}

/// Resets systemd's `WatchdogSec` liveness timer (`WATCHDOG=1`).
#[inline]
pub fn sd_notify_watchdog() -> OsNetResult<bool> {
    sd_notify("WATCHDOG=1")
}

/// Signals orderly daemon shutdown (`STOPPING=1`) to systemd.
#[inline]
pub fn sd_notify_stopping() -> OsNetResult<bool> {
    sd_notify("STOPPING=1")
}

#[cfg(target_os = "linux")]
pub(crate) fn send_to_notify_socket(socket_target: &OsStr, payload: &[u8]) -> OsNetResult<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    use std::path::Path;

    let bytes = socket_target.as_bytes();
    let sock = UnixDatagram::unbound().map_err(|e| OsNetError::io("sd_notify.unbound", e))?;
    let sent = if let Some(abstract_name) = bytes.strip_prefix(b"@") {
        if abstract_name.is_empty() {
            return Err(OsNetError::InvalidInput("abstract NOTIFY_SOCKET name is empty"));
        }
        let addr = SocketAddr::from_abstract_name(abstract_name)
            .map_err(|e| OsNetError::io("sd_notify.from_abstract_name", e))?;
        sock.send_to_addr(payload, &addr)
            .map_err(|e| OsNetError::io("sd_notify.send_to_addr", e))?
    } else if bytes.starts_with(b"/") {
        sock.send_to(payload, Path::new(socket_target))
            .map_err(|e| OsNetError::io("sd_notify.send_to", e))?
    } else {
        return Err(OsNetError::InvalidInput("NOTIFY_SOCKET must start with '/' or '@'"));
    };
    if sent != payload.len() {
        return Err(OsNetError::io("sd_notify.send", "short datagram write"));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn send_to_notify_socket(_socket_target: &OsStr, _payload: &[u8]) -> OsNetResult<()> {
    Err(OsNetError::UnsupportedPlatform)
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::send_to_notify_socket;
    use std::ffi::OsString;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};

    #[test]
    fn delivers_datagram_over_abstract_linux_socket() {
        let name = format!("new_hpw_sd_notify_test_{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).expect("abstract addr");
        let srv = UnixDatagram::bind_addr(&addr).expect("bind abstract socket");
        let target = OsString::from(format!("@{name}"));
        send_to_notify_socket(&target, b"READY=1").expect("send_to_notify_socket");
        let mut buf = [0u8; 32];
        let n = srv.recv(&mut buf).expect("recv datagram");
        assert_eq!(&buf[..n], b"READY=1");
    }
}
