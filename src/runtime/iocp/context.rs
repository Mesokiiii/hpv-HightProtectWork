//! Cache-line-aligned `IoContext` with `OVERLAPPED` at byte offset 0 for O(1) IOCP dispatch.

use crate::lowlevel::memory::CACHE_LINE_SIZE;
use crate::os::win32::ffi::types::OVERLAPPED;

/// Operation discriminant embedded directly inside [`IoContext`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IoOp {
    None = 0,
    Read = 1,
    Write = 2,
    Accept = 3,
    Connect = 4,
    TunRead = 5,
    TunWrite = 6,
    Timer = 7,
    User = 8,
    Shutdown = 9,
}

/// Cache-line-aligned IOCP operation context with `OVERLAPPED` pinned at offset 0.
///
/// Directly eliminates `std::map` + global-mutex scans (`happd.exe` `0x140063B70`):
/// when `GetQueuedCompletionStatus` yields `*mut OVERLAPPED`, [`IoContext::from_overlapped_ptr`]
/// recovers `*mut IoContext` in O(1) via a zero-cost offset-0 pointer cast.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct IoContext {
    pub overlapped: OVERLAPPED,
    pub conn_id: u32,
    pub op: IoOp,
    pub buf_idx: u32,
    pub user_tag: u64,
}

const _: () = assert!(core::mem::offset_of!(IoContext, overlapped) == 0);
const _: () = assert!(core::mem::align_of::<IoContext>() == CACHE_LINE_SIZE);
const _: () = assert!(core::mem::size_of::<IoContext>() == CACHE_LINE_SIZE);

// SAFETY: `IoContext` contains POD fields and `OVERLAPPED` (whose `hEvent` is a Win32 kernel
// handle, safe to transfer across IOCP worker threads when ownership is synchronized via IOCP).
unsafe impl Send for IoContext {}
unsafe impl Sync for IoContext {}

impl IoContext {
    /// Constructs a new zeroed-`OVERLAPPED` I/O context for a single asynchronous operation.
    #[inline]
    pub const fn new(conn_id: u32, op: IoOp, buf_idx: u32, user_tag: u64) -> Self {
        Self {
            overlapped: OVERLAPPED::zeroed(),
            conn_id,
            op,
            buf_idx,
            user_tag,
        }
    }

    /// Constructs a completely zeroed idle context.
    #[inline]
    pub const fn zeroed() -> Self {
        Self::new(0, IoOp::None, u32::MAX, 0)
    }

    /// Clears the embedded `OVERLAPPED` header before submitting a fresh overlapped Win32 call.
    #[inline]
    pub fn reset_overlapped(&mut self) {
        self.overlapped = OVERLAPPED::zeroed();
    }

    /// Returns a raw pointer to the embedded `OVERLAPPED` header (identical address to `self`).
    #[inline]
    pub fn as_overlapped_ptr(&mut self) -> *mut OVERLAPPED {
        (&mut self.overlapped) as *mut OVERLAPPED
    }

    /// O(1) zero-lock recovery of `*mut IoContext` from an IOCP `*mut OVERLAPPED` pointer.
    ///
    /// Because `overlapped` is statically verified at byte offset 0 of `#[repr(C, align(64))]`
    /// `IoContext`, this compiles to a register move (zero branches, zero locks, zero maps).
    #[inline(always)]
    pub const fn from_overlapped_ptr(ptr: *mut OVERLAPPED) -> *mut IoContext {
        ptr.cast::<IoContext>()
    }

    /// Safely dereferences an IOCP `*mut OVERLAPPED` pointer as `&IoContext`.
    ///
    /// # Safety
    /// If non-null, `ptr` must originate from a live, properly aligned `IoContext::overlapped`
    /// with no conflicting mutable alias for lifetime `'a`.
    #[inline]
    pub unsafe fn ref_from_overlapped<'a>(ptr: *mut OVERLAPPED) -> Option<&'a IoContext> {
        if ptr.is_null() {
            return None;
        }
        let ctx = Self::from_overlapped_ptr(ptr);
        debug_assert_eq!((ctx as usize) % CACHE_LINE_SIZE, 0);
        Some(&*ctx)
    }

    /// Safely dereferences an IOCP `*mut OVERLAPPED` pointer as `&mut IoContext`.
    ///
    /// # Safety
    /// If non-null, `ptr` must originate from an exclusively owned, live, aligned `IoContext`.
    #[inline]
    pub unsafe fn mut_from_overlapped<'a>(ptr: *mut OVERLAPPED) -> Option<&'a mut IoContext> {
        if ptr.is_null() {
            return None;
        }
        let ctx = Self::from_overlapped_ptr(ptr);
        debug_assert_eq!((ctx as usize) % CACHE_LINE_SIZE, 0);
        Some(&mut *ctx)
    }
}

impl Default for IoContext {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}
