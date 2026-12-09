//! Zero-allocation batch-polling `EventLoop` and re-exported `CompletionEvent`.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::lowlevel::memory::CacheAligned;
use crate::os::win32::Win32Error;

use super::context::IoOp;
pub use super::event::CompletionEvent;
use super::port::CompletionPort;

/// Fixed per-turn batch capacity for [`EventLoop`] (inline array, zero heap allocations).
pub const EVENT_BATCH_SIZE: usize = 64;

/// Zero-allocation batch-polling IOCP event loop backed by [`CompletionPort`].
pub struct EventLoop {
    port: CompletionPort,
    batch: [CompletionEvent; EVENT_BATCH_SIZE],
    running: CacheAligned<AtomicBool>,
    dispatched: u64,
    batches: u64,
}

impl EventLoop {
    /// Wraps an existing [`CompletionPort`] in a batch-polling event loop.
    pub fn new(port: CompletionPort) -> Self {
        Self {
            port,
            batch: [CompletionEvent::EMPTY; EVENT_BATCH_SIZE],
            running: CacheAligned::new(AtomicBool::new(false)),
            dispatched: 0,
            batches: 0,
        }
    }

    /// Creates a new [`CompletionPort`] and wraps it in an [`EventLoop`].
    pub fn create() -> Result<Self, Win32Error> {
        Ok(Self::new(CompletionPort::new()?))
    }

    /// Returns a shared reference to the underlying [`CompletionPort`].
    #[inline]
    pub fn port(&self) -> &CompletionPort {
        &self.port
    }

    /// Signals the loop to exit and posts a wakeup packet so blocked polling unblocks immediately.
    pub fn request_stop(&self) {
        self.running.store(false, Ordering::Release);
        let _ = self.port.post_wakeup(0);
    }

    /// Returns `true` while [`EventLoop::run`] is actively executing.
    #[inline]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Total completion events dispatched across the lifetime of this loop.
    #[inline]
    pub fn dispatched_count(&self) -> u64 {
        self.dispatched
    }

    /// Total non-empty batches processed across the lifetime of this loop.
    #[inline]
    pub fn batch_count(&self) -> u64 {
        self.batches
    }

    /// Polls up to [`EVENT_BATCH_SIZE`] completions and dispatches each to `handler`.
    pub fn poll_once<F>(&mut self, timeout_ms: u32, mut handler: F) -> Result<usize, Win32Error>
    where
        F: FnMut(&CompletionEvent),
    {
        let n = self.port.poll_batch(timeout_ms, &mut self.batch)?;
        if n > 0 {
            self.batches += 1;
            self.dispatched += n as u64;
            for ev in &self.batch[..n] {
                handler(ev);
            }
        }
        Ok(n)
    }

    /// Runs the batch-polling loop until `request_stop()`, `IoOp::Shutdown`, or `handler` returns `false`.
    pub fn run<F>(&mut self, poll_timeout_ms: u32, mut handler: F) -> Result<(), Win32Error>
    where
        F: FnMut(&CompletionEvent) -> bool,
    {
        self.running.store(true, Ordering::Release);
        while self.is_running() {
            let n = self.port.poll_batch(poll_timeout_ms, &mut self.batch)?;
            if n == 0 {
                continue;
            }
            self.batches += 1;
            for ev in &self.batch[..n] {
                self.dispatched += 1;
                if ev.op == IoOp::Shutdown || !handler(ev) {
                    self.running.store(false, Ordering::Release);
                    break;
                }
            }
        }
        Ok(())
    }
}
