//! Zero-dependency OS TCP keepalive and low-latency socket tuning for `LocalProxyRelay`.

use std::net::TcpStream;

/// Configures `TCP_NODELAY` and OS TCP keepalive (60s idle, 10s probe interval)
/// so dead half-open peers are reaped without interrupting idle Telegram MTProto sessions.
pub(super) fn configure_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    enable_tcp_keepalive(stream);
}

#[cfg(windows)]
fn enable_tcp_keepalive(stream: &TcpStream) {
    use core::mem;
    use core::ptr;
    use std::os::windows::io::AsRawSocket;

    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_KEEPALIVE: i32 = 0x0008;
    const SIO_KEEPALIVE_VALS: u32 = 0x9800_0004;
    const KEEPALIVE_IDLE_MS: u32 = 60_000;
    const KEEPALIVE_INTERVAL_MS: u32 = 10_000;

    #[repr(C)]
    struct TcpKeepalive {
        onoff: u32,
        keepalivetime: u32,
        keepaliveinterval: u32,
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const u8,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut u8,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut u8,
            lp_completion_routine: *const u8,
        ) -> i32;
    }

    let sock = stream.as_raw_socket() as usize;
    let enabled: i32 = 1;
    let vals = TcpKeepalive {
        onoff: 1,
        keepalivetime: KEEPALIVE_IDLE_MS,
        keepaliveinterval: KEEPALIVE_INTERVAL_MS,
    };
    let mut bytes_returned: u32 = 0;

    // SAFETY: Valid Winsock handle from `TcpStream`; stack buffers match Win32 ABI sizes.
    unsafe {
        let _ = setsockopt(
            sock,
            SOL_SOCKET,
            SO_KEEPALIVE,
            (&enabled as *const i32).cast::<u8>(),
            mem::size_of::<i32>() as i32,
        );
        let _ = WSAIoctl(
            sock,
            SIO_KEEPALIVE_VALS,
            (&vals as *const TcpKeepalive).cast::<u8>(),
            mem::size_of::<TcpKeepalive>() as u32,
            ptr::null_mut(),
            0,
            &mut bytes_returned,
            ptr::null_mut(),
            ptr::null(),
        );
    }
}

#[cfg(unix)]
fn enable_tcp_keepalive(stream: &TcpStream) {
    use core::mem;
    use std::os::unix::io::AsRawFd;

    #[cfg(target_os = "linux")]
    const SOL_SOCKET: i32 = 1;
    #[cfg(target_os = "linux")]
    const SO_KEEPALIVE: i32 = 9;
    #[cfg(not(target_os = "linux"))]
    const SOL_SOCKET: i32 = 0xFFFF;
    #[cfg(not(target_os = "linux"))]
    const SO_KEEPALIVE: i32 = 0x0008;

    extern "C" {
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const core::ffi::c_void, optlen: u32) -> i32;
    }

    let enabled: i32 = 1;
    let fd = stream.as_raw_fd();
    // SAFETY: Valid file descriptor from `TcpStream`; stack ints live across syscalls.
    unsafe {
        let _ = setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (&enabled as *const i32).cast::<core::ffi::c_void>(), mem::size_of::<i32>() as u32);
        #[cfg(target_os = "linux")]
        {
            const IPPROTO_TCP: i32 = 6;
            const TCP_KEEPIDLE: i32 = 4;
            const TCP_KEEPINTVL: i32 = 5;
            const TCP_KEEPCNT: i32 = 6;
            let (idle, intvl, cnt): (i32, i32, i32) = (60, 10, 5);
            let sz = mem::size_of::<i32>() as u32;
            let _ = setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, (&idle as *const i32).cast::<core::ffi::c_void>(), sz);
            let _ = setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, (&intvl as *const i32).cast::<core::ffi::c_void>(), sz);
            let _ = setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, (&cnt as *const i32).cast::<core::ffi::c_void>(), sz);
        }
    }
}

#[cfg(not(any(windows, unix)))]
fn enable_tcp_keepalive(_stream: &TcpStream) {}
