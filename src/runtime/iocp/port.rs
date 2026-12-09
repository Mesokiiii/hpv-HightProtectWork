//! RAII Windows I/O Completion Port (`CompletionPort`) with O(1) zero-lock dispatch.

use core::fmt;
use core::ptr;

use crate::os::win32::ffi::types::{HANDLE, OVERLAPPED, OVERLAPPED_ENTRY};
use crate::os::win32::{OwnedHandle, Win32Error};

use super::completion::EVENT_BATCH_SIZE;
use super::context::IoContext;
use super::event::CompletionEvent;
use super::port_sys::{associate_iocp, create_iocp, poll_iocp, poll_iocp_batch, post_iocp};

/// Thread-safe RAII wrapper over a Win32 I/O Completion Port (`HANDLE`).
///
/// Automatically closes its kernel handle on `Drop` via [`OwnedHandle`].
pub struct CompletionPort {
    handle: OwnedHandle,
}

impl CompletionPort {
    /// Creates a new IOCP with default OS concurrency (`NumberOfConcurrentThreads = 0`).
    #[inline]
    pub fn new() -> Result<Self, Win32Error> {
        Self::with_concurrency(0)
    }

    /// Creates a new IOCP configured with an explicit worker concurrency hint.
    #[inline]
    pub fn with_concurrency(concurrent_threads: u32) -> Result<Self, Win32Error> {
        Ok(Self {
            handle: create_iocp(concurrent_threads)?,
        })
    }

    /// Associates a Win32 file, socket, or named-pipe `HANDLE` with this port and `key`.
    #[inline]
    pub fn associate_handle(&self, handle: HANDLE, key: usize) -> Result<(), Win32Error> {
        associate_iocp(self.handle.as_raw(), handle, key)
    }

    /// Posts a completion packet carrying `bytes`, `key`, and an optional [`IoContext`] pointer.
    ///
    /// Pass `core::ptr::null_mut()` for a lightweight wakeup notification. When non-null, `ctx`
    /// MUST stay live and at a stable memory address until dequeued by [`CompletionPort::poll`].
    #[inline]
    pub fn post(&self, bytes: u32, key: usize, ctx: *mut IoContext) -> Result<(), Win32Error> {
        post_iocp(self.handle.as_raw(), bytes, key, ctx.cast::<OVERLAPPED>())
    }

    /// Posts a zero-byte wakeup packet with a null `IoContext` pointer.
    #[inline]
    pub fn post_wakeup(&self, key: usize) -> Result<(), Win32Error> {
        self.post(0, key, ptr::null_mut())
    }

    /// Polls for one completion event, waiting at most `timeout_ms` milliseconds.
    ///
    /// Returns `Ok(None)` on `WAIT_TIMEOUT`. If a queued overlapped operation failed, returns
    /// `Ok(Some(ev))` with `ev.error != 0` so callers can recycle `ev.buf_idx` without leaking.
    #[inline]
    pub fn poll(&self, timeout_ms: u32) -> Result<Option<CompletionEvent>, Win32Error> {
        let Some(raw) = poll_iocp(self.handle.as_raw(), timeout_ms)? else {
            return Ok(None);
        };
        // SAFETY: Non-null `raw.overlapped` originated from an `IoContext` submitted to this port.
        let ev = unsafe {
            CompletionEvent::from_raw(raw.bytes, raw.key, raw.overlapped, raw.error)
        };
        Ok(Some(ev))
    }

    /// Dequeues up to `out.len()` completions using batched `GetQueuedCompletionStatusEx`.
    ///
    /// Performs a single kernel transition for batches up to [`EVENT_BATCH_SIZE`] (64) events,
    /// with zero heap allocations and O(1) offset-0 `IoContext` recovery per entry.
    pub fn poll_batch(
        &self,
        timeout_ms: u32,
        out: &mut [CompletionEvent],
    ) -> Result<usize, Win32Error> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut raw = [OVERLAPPED_ENTRY::zeroed(); EVENT_BATCH_SIZE];
        let mut total = 0;
        let mut wait = timeout_ms;
        while total < out.len() {
            let chunk = (out.len() - total).min(EVENT_BATCH_SIZE);
            let removed = poll_iocp_batch(self.handle.as_raw(), wait, &mut raw[..chunk])?;
            if removed == 0 {
                break;
            }
            for (dst, entry) in out[total..total + removed].iter_mut().zip(&raw[..removed]) {
                // SAFETY: Non-null `lpOverlapped` belongs to a live `IoContext` on this port.
                let error = if !entry.lpOverlapped.is_null() {
                    let status = unsafe { (*entry.lpOverlapped).Internal as i32 };
                    if status < 0 { status as u32 } else { 0 }
                } else {
                    0
                };
                *dst = unsafe {
                    CompletionEvent::from_raw(
                        entry.dwNumberOfBytesTransferred,
                        entry.lpCompletionKey,
                        entry.lpOverlapped,
                        error,
                    )
                };
            }
            total += removed;
            if removed < chunk {
                break;
            }
            wait = 0;
        }
        Ok(total)
    }

    /// Borrows the underlying raw Win32 IOCP `HANDLE`.
    #[inline]
    pub fn raw_handle(&self) -> HANDLE {
        self.handle.as_raw()
    }
}

impl fmt::Debug for CompletionPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompletionPort")
            .field("handle", &self.handle)
            .finish()
    }
}
