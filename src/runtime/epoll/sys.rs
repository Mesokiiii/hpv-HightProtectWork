//! Isolated musl-compatible Linux FFI shims for `epoll`, `eventfd`, and `timerfd`.

#[cfg(target_os = "linux")]
mod imp {
    use core::ffi::c_void;
    use std::io;

    use super::super::abi::{ITimerSpec, RawEpollEvent};

    extern "C" {
        fn epoll_create1(flags: i32) -> i32;
        fn epoll_ctl(epfd: i32, op: i32, fd: i32, ev: *mut RawEpollEvent) -> i32;
        fn epoll_wait(epfd: i32, ev: *mut RawEpollEvent, max: i32, ms: i32) -> i32;
        fn eventfd(initval: u32, flags: i32) -> i32;
        fn timerfd_create(clockid: i32, flags: i32) -> i32;
        fn timerfd_settime(fd: i32, flags: i32, new: *const ITimerSpec, old: *mut ITimerSpec) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
    }

    #[inline]
    fn cvt_fd(rc: i32) -> io::Result<i32> {
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc) }
    }

    #[inline]
    fn cvt_ok(rc: i32) -> io::Result<()> {
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub(crate) fn epoll_create(flags: i32) -> io::Result<i32> {
        // SAFETY: `epoll_create1` takes only flags and returns an owned fd or -1.
        cvt_fd(unsafe { epoll_create1(flags) })
    }

    pub(crate) fn epoll_ctl_ev(epfd: i32, op: i32, fd: i32, ev: &mut RawEpollEvent) -> io::Result<()> {
        // SAFETY: `epfd` is open and `ev` points to a valid `RawEpollEvent`.
        cvt_ok(unsafe { epoll_ctl(epfd, op, fd, ev as *mut RawEpollEvent) })
    }

    pub(crate) fn epoll_ctl_del(epfd: i32, op: i32, fd: i32) -> io::Result<()> {
        // SAFETY: `epfd` is open; Linux >= 2.6.9 permits null `event` for `EPOLL_CTL_DEL`.
        cvt_ok(unsafe { epoll_ctl(epfd, op, fd, core::ptr::null_mut()) })
    }

    pub(crate) fn epoll_wait_eintr(
        epfd: i32,
        buf: &mut [RawEpollEvent],
        timeout_ms: i32,
    ) -> io::Result<usize> {
        let max = buf.len().min(i32::MAX as usize) as i32;
        loop {
            // SAFETY: `epfd` is open and `buf` has writable capacity for `max` events.
            let rc = unsafe { epoll_wait(epfd, buf.as_mut_ptr(), max, timeout_ms) };
            if rc >= 0 {
                return Ok((rc as usize).min(buf.len()));
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    pub(crate) fn eventfd_create(flags: i32) -> io::Result<i32> {
        // SAFETY: `eventfd` returns a new owned descriptor or -1.
        cvt_fd(unsafe { eventfd(0, flags) })
    }

    pub(crate) fn timerfd_open(clockid: i32, flags: i32) -> io::Result<i32> {
        // SAFETY: `timerfd_create` returns a new owned descriptor or -1.
        cvt_fd(unsafe { timerfd_create(clockid, flags) })
    }

    pub(crate) fn timerfd_arm(fd: i32, spec: &ITimerSpec) -> io::Result<()> {
        // SAFETY: `fd` is open and `spec` is an initialized `ITimerSpec`.
        cvt_ok(unsafe { timerfd_settime(fd, 0, spec as *const ITimerSpec, core::ptr::null_mut()) })
    }

    pub(crate) fn write_u64_nb(fd: i32, val: u64) -> io::Result<()> {
        loop {
            // SAFETY: `fd` is open and `&val` provides 8 readable bytes.
            let rc = unsafe { write(fd, (&val as *const u64).cast(), 8) };
            if rc == 8 { return Ok(()); }
            if rc >= 0 { return Err(io::Error::new(io::ErrorKind::WriteZero, "short eventfd write")); }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted { continue; }
            if err.kind() == io::ErrorKind::WouldBlock { return Ok(()); }
            return Err(err);
        }
    }

    pub(crate) fn read_u64_nb(fd: i32) -> io::Result<u64> {
        let mut val: u64 = 0;
        loop {
            // SAFETY: `fd` is open and `&mut val` provides 8 writable bytes.
            let rc = unsafe { read(fd, (&mut val as *mut u64).cast(), 8) };
            if rc == 8 { return Ok(val); }
            if rc >= 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short eventfd/timerfd read",
                ));
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted { continue; }
            if err.kind() == io::ErrorKind::WouldBlock { return Ok(0); }
            return Err(err);
        }
    }

    pub(crate) fn close_fd(fd: i32) {
        if fd >= 0 {
            // SAFETY: Invoked exclusively from RAII `Drop` on an owned descriptor.
            unsafe { close(fd); }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;
    use super::super::abi::{ITimerSpec, RawEpollEvent};

    #[inline]
    fn unsup() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "epoll/eventfd/timerfd require Linux")
    }

    pub(crate) fn epoll_create(_: i32) -> io::Result<i32> { Err(unsup()) }
    pub(crate) fn epoll_ctl_ev(_: i32, _: i32, _: i32, _: &mut RawEpollEvent) -> io::Result<()> { Err(unsup()) }
    pub(crate) fn epoll_ctl_del(_: i32, _: i32, _: i32) -> io::Result<()> { Err(unsup()) }
    pub(crate) fn epoll_wait_eintr(_: i32, _: &mut [RawEpollEvent], _: i32) -> io::Result<usize> { Err(unsup()) }
    pub(crate) fn eventfd_create(_: i32) -> io::Result<i32> { Err(unsup()) }
    pub(crate) fn timerfd_open(_: i32, _: i32) -> io::Result<i32> { Err(unsup()) }
    pub(crate) fn timerfd_arm(_: i32, _: &ITimerSpec) -> io::Result<()> { Err(unsup()) }
    pub(crate) fn write_u64_nb(_: i32, _: u64) -> io::Result<()> { Err(unsup()) }
    pub(crate) fn read_u64_nb(_: i32) -> io::Result<u64> { Err(unsup()) }
    pub(crate) fn close_fd(_: i32) {}
}

pub(crate) use imp::*;
