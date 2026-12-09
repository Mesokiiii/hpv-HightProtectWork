//! Decoded IOCP `CompletionEvent` produced via O(1) `IoContext` offset-0 recovery.

use crate::os::win32::ffi::types::OVERLAPPED;
use crate::runtime::pool::INVALID_BUF_IDX;

use super::context::{IoContext, IoOp};

/// Decoded IOCP completion event recovered in O(1) without locks or maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletionEvent {
    pub bytes: u32,
    pub key: usize,
    pub conn_id: u32,
    pub op: IoOp,
    pub buf_idx: u32,
    pub user_tag: u64,
    pub error: u32,
}

impl CompletionEvent {
    /// Empty placeholder event for initializing fixed-size batch arrays.
    pub const EMPTY: Self = Self {
        bytes: 0,
        key: 0,
        conn_id: 0,
        op: IoOp::None,
        buf_idx: INVALID_BUF_IDX,
        user_tag: 0,
        error: 0,
    };

    /// Returns `true` if the completed overlapped I/O operation succeeded (`error == 0`).
    #[inline]
    pub const fn is_ok(&self) -> bool {
        self.error == 0
    }

    /// Reconstructs a [`CompletionEvent`] in O(1) from raw IOCP dequeue outputs.
    ///
    /// # Safety
    /// If `overlapped` is non-null, it must point to a live, 64-byte-aligned [`IoContext`].
    #[inline]
    pub(crate) unsafe fn from_raw(
        bytes: u32,
        key: usize,
        overlapped: *mut OVERLAPPED,
        error: u32,
    ) -> Self {
        if let Some(ctx) = IoContext::ref_from_overlapped(overlapped) {
            Self {
                bytes,
                key,
                conn_id: ctx.conn_id,
                op: ctx.op,
                buf_idx: ctx.buf_idx,
                user_tag: ctx.user_tag,
                error,
            }
        } else {
            Self {
                bytes,
                key,
                conn_id: 0,
                op: IoOp::User,
                buf_idx: INVALID_BUF_IDX,
                user_tag: 0,
                error,
            }
        }
    }
}
