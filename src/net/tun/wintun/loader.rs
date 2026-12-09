//! Dynamic `LoadLibraryExW` loader resolving all 11 official Wintun C-ABI entry points.

#[cfg(windows)]
use core::ffi::c_void;
#[cfg(windows)]
use core::mem;
#[cfg(windows)]
use core::ptr;
use std::sync::Arc;

use super::ffi::{WintunApi, WintunAdapterHandle};
use crate::net::tun::TunError;
#[cfg(windows)]
use crate::os::win32::ffi::constants::{
    LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
};
#[cfg(windows)]
use crate::os::win32::ffi::kernel32::{FreeLibrary, GetProcAddress, LoadLibraryExW};
#[cfg(windows)]
use crate::os::win32::ffi::types::to_wide_null;
use crate::os::win32::ffi::types::HMODULE;

/// Dynamically loaded `wintun.dll` handle + resolved 11-function C-ABI dispatch table.
pub struct WintunLib {
    module: HMODULE,
    api: WintunApi,
}

// SAFETY: Loaded DLL module handles and immutable C-ABI function pointers are thread-safe.
unsafe impl Send for WintunLib {}
unsafe impl Sync for WintunLib {}

#[cfg(windows)]
#[inline]
unsafe fn resolve_sym<F: Copy>(module: HMODULE, name: &'static [u8]) -> Result<F, TunError> {
    debug_assert_eq!(*name.last().unwrap_or(&1), 0, "symbol must be NUL-terminated");
    let proc_ptr: *const c_void = GetProcAddress(module, name.as_ptr());
    if proc_ptr.is_null() {
        let label = core::str::from_utf8(&name[..name.len() - 1]).unwrap_or("unknown");
        return Err(TunError::SymbolMissing(label));
    }
    Ok(mem::transmute_copy::<*const c_void, F>(&proc_ptr))
}

impl WintunLib {
    /// Attempt to load `wintun.dll` using safe DLL search order (anti-DLL-hijacking).
    pub fn load_default() -> Result<Arc<Self>, TunError> {
        Self::load_from_path("wintun.dll")
    }

    /// Load `wintun.dll` from an explicit path or filename, resolving all 11 entry points.
    ///
    /// Returns `Err(TunError::DllNotFound)` cleanly if the DLL is absent on this machine.
    pub fn load_from_path(path: &str) -> Result<Arc<Self>, TunError> {
        #[cfg(not(windows))]
        {
            let _ = path;
            Err(TunError::DllNotFound)
        }
        #[cfg(windows)]
        {
            let wide = to_wide_null(path);
            let flags = if path.contains('\\') || path.contains('/') {
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
            } else {
                LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
            };
            // SAFETY: `wide` is NUL-terminated UTF-16; `hFile` must be null per Win32 spec.
            let module = unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), flags) };
            if module.is_null() {
                return Err(TunError::DllNotFound);
            }
            match Self::resolve_all(module) {
                Ok(api) => Ok(Arc::new(Self { module, api })),
                Err(err) => {
                    // SAFETY: `module` was just loaded by `LoadLibraryExW`.
                    unsafe { FreeLibrary(module) };
                    Err(err)
                }
            }
        }
    }

    #[cfg(windows)]
    fn resolve_all(m: HMODULE) -> Result<WintunApi, TunError> {
        // SAFETY: All 11 symbol signatures match official WireGuard `wintun.h` C-ABI.
        unsafe {
            Ok(WintunApi {
                create_adapter: resolve_sym(m, b"WintunCreateAdapter\0")?,
                open_adapter: resolve_sym(m, b"WintunOpenAdapter\0")?,
                close_adapter: resolve_sym(m, b"WintunCloseAdapter\0")?,
                start_session: resolve_sym(m, b"WintunStartSession\0")?,
                end_session: resolve_sym(m, b"WintunEndSession\0")?,
                get_read_wait_event: resolve_sym(m, b"WintunGetReadWaitEvent\0")?,
                receive_packet: resolve_sym(m, b"WintunReceivePacket\0")?,
                release_receive_packet: resolve_sym(m, b"WintunReleaseReceivePacket\0")?,
                allocate_send_packet: resolve_sym(m, b"WintunAllocateSendPacket\0")?,
                send_packet: resolve_sym(m, b"WintunSendPacket\0")?,
                get_adapter_luid: resolve_sym(m, b"WintunGetAdapterLUID\0")?,
            })
        }
    }

    #[inline(always)]
    pub(crate) fn api(&self) -> &WintunApi {
        &self.api
    }

    #[inline(always)]
    pub(crate) fn close_raw_adapter(&self, handle: WintunAdapterHandle) {
        if !handle.is_null() {
            // SAFETY: Handle was created/opened by this `WintunLib`.
            unsafe { (self.api.close_adapter)(handle) };
        }
    }
}

impl Drop for WintunLib {
    fn drop(&mut self) {
        #[cfg(windows)]
        if !self.module.is_null() {
            // SAFETY: `self.module` is owned by `WintunLib` and released once on drop.
            unsafe { FreeLibrary(self.module) };
        }
        #[cfg(not(windows))]
        let _ = self.module;
    }
}
