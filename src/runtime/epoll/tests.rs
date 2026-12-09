//! Portable ABI/flag/timespec unit tests and live Linux `epoll`/`eventfd`/`timerfd` tests.

use core::mem::size_of;

use crate::runtime::pool::ConnHandle;

use super::abi::{
    timespec_from_ms, EpollEvent, EpollInterest, ITimerSpec, RawEpollEvent, TimeSpec,
    CLOCK_MONOTONIC, EFD_CLOEXEC, EFD_NONBLOCK, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN,
    EPOLLONESHOT, EPOLLOUT, EPOLLRDHUP, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL,
    EPOLL_CTL_MOD, TFD_CLOEXEC, TFD_NONBLOCK,
};
use super::{EpollReactor, EventFdWakeup, LinuxEventLoop, TimerFd, TIMER_TOKEN, WAKEUP_TOKEN};

#[test]
fn test_kernel_abi_sizes_and_constants() {
    #[cfg(target_arch = "x86_64")]
    assert_eq!(size_of::<RawEpollEvent>(), 12);
    #[cfg(all(not(target_arch = "x86_64"), target_pointer_width = "64"))]
    assert_eq!(size_of::<RawEpollEvent>(), 16);

    assert_eq!(size_of::<TimeSpec>(), 16);
    assert_eq!(size_of::<ITimerSpec>(), 32);

    assert_eq!(EPOLL_CLOEXEC, 0x80000);
    assert_eq!((EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD), (1, 2, 3));
    assert_eq!((EPOLLIN, EPOLLOUT, EPOLLERR, EPOLLHUP), (0x001, 0x004, 0x008, 0x010));
    assert_eq!(EPOLLRDHUP, 0x2000);
    assert_eq!((EPOLLONESHOT, EPOLLET), (1 << 30, 1 << 31));
    assert_eq!((EFD_NONBLOCK, EFD_CLOEXEC), (0x800, 0x80000));
    assert_eq!((CLOCK_MONOTONIC, TFD_NONBLOCK, TFD_CLOEXEC), (1, 0x800, 0x80000));
    assert_eq!(WAKEUP_TOKEN, u64::MAX);
    assert_eq!(TIMER_TOKEN, u64::MAX - 1);
}

#[test]
fn test_interest_flags_event_predicates_and_packed_decode() {
    let mut mask = EpollInterest::READABLE | EpollInterest::EDGE_TRIGGERED | EpollInterest::RDHUP;
    assert_eq!(mask.bits(), EPOLLIN | EPOLLET | EPOLLRDHUP);
    assert!(mask.contains(EpollInterest::READABLE));
    assert!(mask.contains(EpollInterest::EDGE_TRIGGERED));
    assert!(!mask.contains(EpollInterest::WRITABLE));
    mask |= EpollInterest::WRITABLE | EpollInterest::ONESHOT;
    assert_eq!(mask.bits(), EPOLLIN | EPOLLOUT | EPOLLET | EPOLLRDHUP | EPOLLONESHOT);

    let handle = ConnHandle::new(77, 5);
    let raw_arr = [
        RawEpollEvent::new(EPOLLIN | EPOLLERR, handle.to_u64()),
        RawEpollEvent::new(EPOLLOUT | EPOLLRDHUP, 0xCAFE_BABE_1234_5678),
    ];
    let e0 = raw_arr[0].decode();
    let e1 = raw_arr[1].decode();
    assert!(e0.is_readable() && !e0.is_writable() && e0.is_error() && !e0.is_hangup());
    assert_eq!(e0.conn_handle(), handle);
    assert!(!e1.is_readable() && e1.is_writable() && !e1.is_error() && e1.is_hangup() && e1.is_rdhup());
    assert_eq!(e1.token, 0xCAFE_BABE_1234_5678);
    assert!(EpollEvent { token: 1, events: EPOLLHUP }.is_hangup());
}

#[test]
fn test_timespec_from_ms_accuracy() {
    assert_eq!(timespec_from_ms(0), TimeSpec { tv_sec: 0, tv_nsec: 0 });
    assert_eq!(timespec_from_ms(1), TimeSpec { tv_sec: 0, tv_nsec: 1_000_000 });
    assert_eq!(timespec_from_ms(999), TimeSpec { tv_sec: 0, tv_nsec: 999_000_000 });
    assert_eq!(timespec_from_ms(1_000), TimeSpec { tv_sec: 1, tv_nsec: 0 });
    assert_eq!(timespec_from_ms(1_500), TimeSpec { tv_sec: 1, tv_nsec: 500_000_000 });
    assert_eq!(timespec_from_ms(65_432), TimeSpec { tv_sec: 65, tv_nsec: 432_000_000 });

    let spec = ITimerSpec::from_ms(250, 1_025);
    assert_eq!(spec.it_value, TimeSpec { tv_sec: 0, tv_nsec: 250_000_000 });
    assert_eq!(spec.it_interval, TimeSpec { tv_sec: 1, tv_nsec: 25_000_000 });
}

#[cfg(not(target_os = "linux"))]
#[test]
fn test_non_linux_stubs_return_unsupported() {
    use std::io::ErrorKind;

    assert_eq!(EpollReactor::new().unwrap_err().kind(), ErrorKind::Unsupported);
    assert_eq!(EventFdWakeup::new().unwrap_err().kind(), ErrorKind::Unsupported);
    assert_eq!(TimerFd::new().unwrap_err().kind(), ErrorKind::Unsupported);
    assert_eq!(LinuxEventLoop::new().err().unwrap().kind(), ErrorKind::Unsupported);
}

#[cfg(target_os = "linux")]
#[test]
fn test_linux_epoll_wakeup_and_timerfd_roundtrip() {
    let reactor = EpollReactor::new().expect("epoll_create1");
    let wake = EventFdWakeup::new().expect("eventfd");
    let timer = TimerFd::new().expect("timerfd_create");
    let edge_in = EpollInterest::READABLE | EpollInterest::EDGE_TRIGGERED;

    reactor.register(wake.raw_fd(), 100, edge_in).expect("register eventfd");
    reactor.register(timer.raw_fd(), 200, edge_in).expect("register timerfd");

    let mut out = [EpollEvent::EMPTY; 8];
    assert_eq!(reactor.poll_batch(&mut out, 0).expect("empty poll"), 0);

    wake.notify().expect("eventfd notify");
    let n = reactor.poll_batch(&mut out, 100).expect("poll wakeup");
    assert_eq!(n, 1);
    assert_eq!(out[0].token, 100);
    assert!(out[0].is_readable());
    assert_eq!(wake.drain().expect("drain wakeup"), 1);
    assert_eq!(wake.drain().expect("drain EAGAIN"), 0);

    timer.arm_ms(5, 0).expect("arm timerfd");
    let n = reactor.poll_batch(&mut out, 250).expect("poll timer");
    assert_eq!(n, 1);
    assert_eq!(out[0].token, 200);
    assert!(out[0].is_readable());
    assert!(timer.drain().expect("drain timer") >= 1);

    reactor.deregister(wake.raw_fd()).expect("deregister eventfd");
    reactor.deregister(timer.raw_fd()).expect("deregister timerfd");
}

#[cfg(target_os = "linux")]
#[test]
fn test_linux_event_loop_wheel_tick_and_shutdown() {
    let mut ev_loop = LinuxEventLoop::new().expect("LinuxEventLoop::new");
    let _tid = ev_loop.wheel_mut().schedule(5, 0xDEAD_BEEF);
    let handle = ev_loop.wakeup_handle();
    let mut fired_target = false;

    ev_loop
        .run_until_shutdown(
            5,
            |_ev| {},
            |_now_ms, expired| {
                if expired.contains(&0xDEAD_BEEF) {
                    fired_target = true;
                    handle.request_shutdown();
                }
            },
        )
        .expect("run_until_shutdown");

    assert!(fired_target);
    assert!(ev_loop.is_shutdown());
    assert!(ev_loop.tick_count() >= 1);
}
