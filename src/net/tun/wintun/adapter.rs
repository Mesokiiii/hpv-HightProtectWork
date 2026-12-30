//! RAII `WintunAdapter` and `WintunSession` wrappers with deterministic Drop ordering.

use core::ptr;
use std::sync::Arc;

use super::ffi::{
    Guid, WinHandle, WintunAdapterHandle, WintunSessionHandle, WINTUN_MAX_RING_CAPACITY,
    WINTUN_MIN_RING_CAPACITY,
};
use super::loader::WintunLib;
use crate::net::tun::TunError;
use crate::os::win32::ffi::types::to_wide_null;
use crate::os::win32::Win32Error;

/// RAII wrapper around a Wintun network adapter (`WintunCloseAdapter` on `Drop`).
pub struct WintunAdapter {
    lib: Arc<WintunLib>,
    handle: WintunAdapterHandle,
}

// SAFETY: Wintun adapter handles are kernel-synchronized and thread-safe across sessions.
unsafe impl Send for WintunAdapter {}
unsafe impl Sync for WintunAdapter {}

impl WintunAdapter {
    /// Create a new Wintun adapter (`WintunCreateAdapter`).
    pub fn create(
        lib: Arc<WintunLib>,
        name: &str,
        tunnel_type: &str,
        requested_guid: Option<&Guid>,
    ) -> Result<Arc<Self>, TunError> {
        let name_w = to_wide_null(name);
        let type_w = to_wide_null(tunnel_type);
        let guid_ptr = match requested_guid {
            Some(g) => g as *const Guid,
            None => ptr::null(),
        };
        // SAFETY: Both strings are NUL-terminated UTF-16; `guid_ptr` is null or valid `Guid`.
        let handle = unsafe {
            (lib.api().create_adapter)(name_w.as_ptr(), type_w.as_ptr(), guid_ptr)
        };
        if handle.is_null() {
            return Err(TunError::AdapterCreateFailed(Win32Error::last_error().code()));
        }
        Ok(Arc::new(Self { lib, handle }))
    }

    /// Open an existing Wintun adapter by name (`WintunOpenAdapter`).
    pub fn open(lib: Arc<WintunLib>, name: &str) -> Result<Arc<Self>, TunError> {
        let name_w = to_wide_null(name);
        // SAFETY: `name_w` is NUL-terminated UTF-16.
        let handle = unsafe { (lib.api().open_adapter)(name_w.as_ptr()) };
        if handle.is_null() {
            return Err(TunError::AdapterOpenFailed(Win32Error::last_error().code()));
        }
        Ok(Arc::new(Self { lib, handle }))
    }

    /// Query the 64-bit Windows `NET_LUID` assigned to this adapter.
    pub fn luid(&self) -> u64 {
        let mut luid: u64 = 0;
        // SAFETY: `self.handle` is valid and `luid` points to writable 8-byte storage.
        unsafe { (self.lib.api().get_adapter_luid)(self.handle, &mut luid) };
        luid
    }

    /// Start a Wintun packet ring session (`ring_capacity` power-of-2 in `128KiB..=64MiB`).
    pub fn start_session(
        self: &Arc<Self>,
        ring_capacity: u32,
    ) -> Result<WintunSession, TunError> {
        if !ring_capacity.is_power_of_two()
            || ring_capacity < WINTUN_MIN_RING_CAPACITY
            || ring_capacity > WINTUN_MAX_RING_CAPACITY
        {
            return Err(TunError::InvalidRingCapacity(ring_capacity));
        }
        // SAFETY: `self.handle` is live; capacity validated per Wintun specification.
        let session = unsafe { (self.lib.api().start_session)(self.handle, ring_capacity) };
        if session.is_null() {
            return Err(TunError::SessionStartFailed(Win32Error::last_error().code()));
        }
        Ok(WintunSession {
            adapter: Arc::clone(self),
            handle: session,
        })
    }

    #[inline(always)]
    pub(crate) fn lib(&self) -> &WintunLib {
        &self.lib
    }
}

impl Drop for WintunAdapter {
    fn drop(&mut self) {
        self.lib.close_raw_adapter(self.handle);
        self.handle = ptr::null_mut();
    }
}

/// RAII Wintun ring session (`WintunEndSession` runs before `WintunAdapter` drops).
pub struct WintunSession {
    adapter: Arc<WintunAdapter>,
    handle: WintunSessionHandle,
}

// SAFETY: Wintun allows 1 concurrent RX + 1 concurrent TX thread on a session handle.
// Callers must NOT invoke RX methods concurrently from multiple threads (nor TX from multiple threads).
unsafe impl Send for WintunSession {}
unsafe impl Sync for WintunSession {}

impl WintunSession {
    /// Return the Win32 manual-reset event `HANDLE` signaled when RX packets arrive.
    #[inline]
    pub fn read_wait_event(&self) -> WinHandle {
        // SAFETY: `self.handle` is live for the entire lifetime of `&self`.
        unsafe { (self.adapter.lib().api().get_read_wait_event)(self.handle) }
    }

    /// Return the parent adapter's `NET_LUID`.
    #[inline]
    pub fn adapter_luid(&self) -> u64 {
        self.adapter.luid()
    }

    #[inline(always)]
    pub(crate) fn raw_handle(&self) -> WintunSessionHandle {
        self.handle
    }

    #[inline(always)]
    pub(crate) fn lib(&self) -> &WintunLib {
        self.adapter.lib()
    }
}

impl Drop for WintunSession {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.adapter` (and its `WintunLib`) outlives `self.handle` by field order.
            unsafe { (self.adapter.lib().api().end_session)(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}
