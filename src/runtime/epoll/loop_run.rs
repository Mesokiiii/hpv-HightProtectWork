//! Zero-allocation Linux `epoll` + `eventfd` + `timerfd` + `TimingWheel` event loop.

use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};
use std::io;
use std::sync::Arc;

use crate::lowlevel::memory::CacheAligned;
use crate::runtime::iocp::EVENT_BATCH_SIZE;
use crate::runtime::timer::{MonotonicClock, TimingWheel};

use super::abi::{EpollEvent, EpollInterest};
use super::reactor::EpollReactor;
use super::wakeup::{EventFdWakeup, TimerFd, WakeupHandle, TIMER_TOKEN, WAKEUP_TOKEN};

struct TimerDisarmGuard<'a>(&'a TimerFd, bool);
impl Drop for TimerDisarmGuard<'_> {
    fn drop(&mut self) {
        if self.1 { let _ = self.0.disarm(); }
    }
}

/// Native Linux async reactor loop combining `epoll`, `eventfd`, `timerfd`, and `TimingWheel`.
pub struct LinuxEventLoop {
    reactor: EpollReactor,
    wakeup: Arc<EventFdWakeup>,
    timer: TimerFd,
    shutdown: Arc<CacheAligned<AtomicBool>>,
    clock: MonotonicClock,
    wheel: TimingWheel,
    batch: [EpollEvent; EVENT_BATCH_SIZE],
    expired: Vec<u64>,
    dispatched: u64,
    ticks: u64,
}

impl LinuxEventLoop {
    /// Creates a new `LinuxEventLoop`, registering internal `eventfd` and `timerfd` sources.
    pub fn new() -> io::Result<Self> {
        let reactor = EpollReactor::new()?;
        let wakeup = Arc::new(EventFdWakeup::new()?);
        let timer = TimerFd::new()?;
        let internal = EpollInterest::READABLE | EpollInterest::EDGE_TRIGGERED;
        reactor.register_internal(wakeup.raw_fd(), WAKEUP_TOKEN, internal)?;
        reactor.register_internal(timer.raw_fd(), TIMER_TOKEN, internal)?;
        let clock = MonotonicClock::new();
        let wheel = TimingWheel::new(clock.now_ms());
        Ok(Self {
            reactor, wakeup, timer,
            shutdown: Arc::new(CacheAligned::new(AtomicBool::new(false))),
            clock, wheel,
            batch: [EpollEvent::EMPTY; EVENT_BATCH_SIZE],
            expired: Vec::with_capacity(EVENT_BATCH_SIZE),
            dispatched: 0, ticks: 0,
        })
    }

    #[inline] pub fn reactor(&self) -> &EpollReactor { &self.reactor }
    #[inline] pub fn clock(&self) -> &MonotonicClock { &self.clock }
    #[inline] pub fn wheel(&self) -> &TimingWheel { &self.wheel }
    #[inline] pub fn wheel_mut(&mut self) -> &mut TimingWheel { &mut self.wheel }
    #[inline] pub fn expired_tokens(&self) -> &[u64] { &self.expired }
    #[inline] pub fn is_shutdown(&self) -> bool { self.shutdown.load(Ordering::Acquire) }
    #[inline] pub fn dispatched_count(&self) -> u64 { self.dispatched }
    #[inline] pub fn tick_count(&self) -> u64 { self.ticks }

    /// Returns a cloneable, thread-safe [`WakeupHandle`] for cross-thread wakeup and shutdown.
    #[inline]
    pub fn wakeup_handle(&self) -> WakeupHandle {
        WakeupHandle::new(Arc::clone(&self.wakeup), Arc::clone(&self.shutdown))
    }

    /// Requests graceful shutdown and wakes any blocked `epoll_wait` immediately.
    #[inline]
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.wakeup.notify();
    }

    fn advance_wheel(&mut self) -> u64 {
        let now_ms = self.clock.now_ms();
        self.expired.clear();
        self.wheel.advance(now_ms, &mut self.expired);
        now_ms
    }

    /// Polls one batch (up to 64 events), dispatches user events, and advances the timing wheel.
    pub fn run_once<F>(&mut self, timeout_ms: i32, mut handler: F) -> io::Result<usize>
    where
        F: FnMut(&EpollEvent),
    {
        let n = self.reactor.poll_batch(&mut self.batch, timeout_ms)?;
        let (mut user_events, mut ticked) = (0usize, false);
        for i in 0..n {
            let ev = self.batch[i];
            match ev.token {
                WAKEUP_TOKEN => { let _ = self.wakeup.drain()?; }
                TIMER_TOKEN => { ticked |= self.timer.drain()? > 0; }
                _ => { self.dispatched += 1; user_events += 1; handler(&ev); }
            }
        }
        self.advance_wheel();
        if ticked { self.ticks += 1; }
        Ok(user_events)
    }

    /// Runs the reactor loop until [`Self::request_shutdown`] is signaled.
    /// Arms `timerfd` at `tick_ms` intervals (disarming cleanly when `tick_ms == 0` or on exit).
    pub fn run_until_shutdown<F, T>(&mut self, tick_ms: u64, mut on_event: F, mut on_tick: T) -> io::Result<()>
    where F: FnMut(&EpollEvent), T: FnMut(u64, &[u64]), {
        if tick_ms > 0 { self.timer.arm_ms(tick_ms, tick_ms)?; } else { self.timer.disarm()?; }
        let _disarm = TimerDisarmGuard(&self.timer, tick_ms > 0);
        while !self.is_shutdown() {
            let n = self.reactor.poll_batch(&mut self.batch, -1)?;
            let mut ticked = false;
            for i in 0..n {
                let ev = self.batch[i];
                match ev.token {
                    WAKEUP_TOKEN => { let _ = self.wakeup.drain()?; }
                    TIMER_TOKEN => { ticked |= self.timer.drain()? > 0; }
                    _ => { self.dispatched += 1; on_event(&ev); }
                }
            }
            if ticked && !self.is_shutdown() {
                let now_ms = self.clock.now_ms();
                self.expired.clear();
                self.wheel.advance(now_ms, &mut self.expired);
                self.ticks += 1;
                on_tick(now_ms, &self.expired);
            }
        }
        Ok(())
    }
}

impl fmt::Debug for LinuxEventLoop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxEventLoop")
            .field("reactor", &self.reactor).field("dispatched", &self.dispatched).field("ticks", &self.ticks)
            .finish()
    }
}
