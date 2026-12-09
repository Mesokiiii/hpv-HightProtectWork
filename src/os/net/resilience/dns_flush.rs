//! Zero-bloat OS DNS resolver cache flush for Windows (`dnsapi.dll`) and Linux (`resolvectl`).

/// Outcome of an operating-system DNS resolver cache flush attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsFlushStatus {
    /// OS DNS resolver cache was flushed successfully (or simulated in `dry_run` mode).
    Flushed,
    /// No local OS DNS cache service/tool is present on this host.
    NotNeeded,
    /// DNS cache flush API or tool failed or is unavailable.
    Unavailable,
}

/// Flushes the operating system's local DNS resolver cache after suspend/network recovery.
///
/// When `dry_run` is `true`, returns [`DnsFlushStatus::Flushed`] without touching OS state.
pub fn flush_os_dns_cache(dry_run: bool) -> DnsFlushStatus {
    if dry_run {
        return DnsFlushStatus::Flushed;
    }
    platform::flush_impl()
}

#[cfg(windows)]
mod platform {
    use core::{mem, ptr};

    use super::DnsFlushStatus;
    use crate::os::win32::ffi::constants::LOAD_LIBRARY_SEARCH_SYSTEM32;
    use crate::os::win32::ffi::kernel32::{FreeLibrary, GetProcAddress, LoadLibraryExW};
    use crate::os::win32::ffi::types::{to_wide_null, BOOL};

    type DnsFlushResolverCacheFn = unsafe extern "system" fn() -> BOOL;

    pub(super) fn flush_impl() -> DnsFlushStatus {
        let dll = to_wide_null("dnsapi.dll");
        // SAFETY: NUL-terminated DLL name; `LOAD_LIBRARY_SEARCH_SYSTEM32` prevents DLL planting.
        let module = unsafe {
            LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
        };
        if module.is_null() {
            return DnsFlushStatus::Unavailable;
        }
        // SAFETY: `module` is non-null and symbol name is NUL-terminated.
        let sym = unsafe { GetProcAddress(module, b"DnsFlushResolverCache\0".as_ptr()) };
        let status = if sym.is_null() {
            DnsFlushStatus::Unavailable
        } else {
            // SAFETY: `DnsFlushResolverCache` takes no parameters and returns Win32 `BOOL`.
            let func: DnsFlushResolverCacheFn = unsafe { mem::transmute_copy(&sym) };
            if unsafe { func() } != 0 {
                DnsFlushStatus::Flushed
            } else {
                DnsFlushStatus::Unavailable
            }
        };
        // SAFETY: `module` was returned by `LoadLibraryExW` and is freed once here.
        unsafe {
            let _ = FreeLibrary(module);
        }
        status
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::io::ErrorKind;
    use std::process::{Command, Stdio};

    use super::DnsFlushStatus;

    pub(super) fn flush_impl() -> DnsFlushStatus {
        match Command::new("resolvectl")
            .arg("flush-caches")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(st) if st.success() => DnsFlushStatus::Flushed,
            Ok(_) => DnsFlushStatus::Unavailable,
            Err(e) if e.kind() == ErrorKind::NotFound => DnsFlushStatus::NotNeeded,
            Err(_) => DnsFlushStatus::Unavailable,
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    use super::DnsFlushStatus;

    pub(super) fn flush_impl() -> DnsFlushStatus {
        DnsFlushStatus::NotNeeded
    }
}
