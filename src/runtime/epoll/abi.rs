//! Exact Linux kernel ABI constants, packed structs, interest flags, and decoded events
//! for `epoll`, `eventfd`, and `timerfd`.

use core::fmt;
use core::ops::{BitOr, BitOrAssign};
use core::ptr;

use crate::runtime::pool::ConnHandle;

pub const EPOLL_CLOEXEC: i32 = 0x80000;
pub const EPOLL_CTL_ADD: i32 = 1;
pub const EPOLL_CTL_DEL: i32 = 2;
pub const EPOLL_CTL_MOD: i32 = 3;

pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

pub const EFD_NONBLOCK: i32 = 0x800;
pub const EFD_CLOEXEC: i32 = 0x80000;

pub const CLOCK_MONOTONIC: i32 = 1;
pub const TFD_NONBLOCK: i32 = 0x800;
pub const TFD_CLOEXEC: i32 = 0x80000;

/// Raw Linux `struct epoll_event`: 12 bytes packed on `x86_64`, 16 bytes on `aarch64`.
#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy)]
pub struct RawEpollEvent {
    pub events: u32,
    pub data: u64,
}

impl RawEpollEvent {
    #[inline] pub const fn zeroed() -> Self { Self { events: 0, data: 0 } }
    #[inline] pub const fn new(events: u32, data: u64) -> Self { Self { events, data } }

    /// Decodes fields using unaligned reads safe for packed `x86_64` kernel ABI.
    #[inline]
    pub fn decode(&self) -> EpollEvent {
        // SAFETY: `self` points to a valid `RawEpollEvent`; `read_unaligned` handles packed layout.
        let events = unsafe { ptr::read_unaligned(ptr::addr_of!(self.events)) };
        let token = unsafe { ptr::read_unaligned(ptr::addr_of!(self.data)) };
        EpollEvent { token, events }
    }
}

impl fmt::Debug for RawEpollEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ev = self.decode();
        f.debug_struct("RawEpollEvent").field("events", &ev.events).field("data", &ev.token).finish()
    }
}

/// POSIX `struct timespec` (16 bytes on 64-bit Linux / musl 1.2+).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimeSpec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// POSIX `struct itimerspec` (32 bytes on 64-bit Linux / musl 1.2+).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ITimerSpec {
    pub it_interval: TimeSpec,
    pub it_value: TimeSpec,
}

impl ITimerSpec {
    #[inline]
    pub const fn from_ms(delay_ms: u64, interval_ms: u64) -> Self {
        Self { it_interval: timespec_from_ms(interval_ms), it_value: timespec_from_ms(delay_ms) }
    }
}

/// Converts milliseconds into a normalized [`TimeSpec`] without signed overflow.
#[inline]
pub const fn timespec_from_ms(ms: u64) -> TimeSpec {
    let secs = ms / 1_000;
    let rem_ms = ms % 1_000;
    let tv_sec = if secs > i64::MAX as u64 { i64::MAX } else { secs as i64 };
    TimeSpec { tv_sec, tv_nsec: (rem_ms * 1_000_000) as i64 }
}

/// Bitflag newtype for Linux `epoll` interest masks.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct EpollInterest(u32);

impl EpollInterest {
    pub const READABLE: Self = Self(EPOLLIN);
    pub const WRITABLE: Self = Self(EPOLLOUT);
    pub const EDGE_TRIGGERED: Self = Self(EPOLLET);
    pub const RDHUP: Self = Self(EPOLLRDHUP);
    pub const ONESHOT: Self = Self(EPOLLONESHOT);

    #[inline] pub const fn from_bits(bits: u32) -> Self { Self(bits) }
    #[inline] pub const fn bits(self) -> u32 { self.0 }
    #[inline] pub const fn union(self, other: Self) -> Self { Self(self.0 | other.0) }
    #[inline] pub const fn contains(self, other: Self) -> bool { (self.0 & other.0) == other.0 }
}

impl BitOr for EpollInterest {
    type Output = Self;
    #[inline] fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
}

impl BitOrAssign for EpollInterest {
    #[inline] fn bitor_assign(&mut self, rhs: Self) { self.0 |= rhs.0; }
}

/// Naturally aligned decoded `epoll` readiness event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EpollEvent {
    pub token: u64,
    pub events: u32,
}

impl EpollEvent {
    pub const EMPTY: Self = Self { token: 0, events: 0 };

    #[inline] pub const fn is_readable(&self) -> bool { (self.events & EPOLLIN) != 0 }
    #[inline] pub const fn is_writable(&self) -> bool { (self.events & EPOLLOUT) != 0 }
    #[inline] pub const fn is_error(&self) -> bool { (self.events & EPOLLERR) != 0 }
    #[inline] pub const fn is_hangup(&self) -> bool { (self.events & (EPOLLHUP | EPOLLRDHUP)) != 0 }
    #[inline] pub const fn is_rdhup(&self) -> bool { (self.events & EPOLLRDHUP) != 0 }
    #[inline] pub const fn conn_handle(&self) -> ConnHandle { ConnHandle::from_u64(self.token) }
}
