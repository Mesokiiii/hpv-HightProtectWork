//! Headless Windows power suspend/resume & `iphlpapi.dll` network/route change monitor.
//! Dynamically loads `powrprof.dll` & `iphlpapi.dll` from `System32` (zero static/user32 imports).

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use crate::os::net::OsNetError;

pub const PBT_APMSUSPEND: u32 = 0x0004;
pub const PBT_APMRESUMESUSPEND: u32 = 0x0007;
pub const PBT_APMRESUMEAUTOMATIC: u32 = 0x0012;
pub const DEVICE_NOTIFY_CALLBACK: u32 = 2;
pub const WIN_EVT_SUSPEND: u32 = 1 << 0;
pub const WIN_EVT_RESUME: u32 = 1 << 1;
pub const WIN_EVT_IFACE_CHANGE: u32 = 1 << 2;
pub const WIN_EVT_ROUTE_CHANGE: u32 = 1 << 3;

/// Win32 `DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS` (`powrprof.h`): 16 bytes on 64-bit targets.
#[repr(C)] #[derive(Debug, Clone, Copy)]
pub struct DeviceNotifySubscribeParameters { pub callback: usize, pub context: *mut c_void }

#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<DeviceNotifySubscribeParameters>() == 16);

/// Maps a Win32 `PBT_APM*` broadcast code into a `WIN_EVT_*` bitmask (or `0`).
#[inline]
pub const fn map_power_event(evt_type: u32) -> u32 {
    match evt_type { PBT_APMSUSPEND => WIN_EVT_SUSPEND, PBT_APMRESUMESUSPEND | PBT_APMRESUMEAUTOMATIC => WIN_EVT_RESUME, _ => 0 }
}

/// Lock-free atomic event bitmask and monotonic change epoch shared with OS callbacks.
#[derive(Debug, Clone)]
pub struct WinEventFlags(Arc<(AtomicU32, AtomicU64)>);

impl WinEventFlags {
    #[inline] pub fn new() -> Self { Self(Arc::new((AtomicU32::new(0), AtomicU64::new(0)))) }
    #[inline] pub fn push(&self, bit: u32) {
        self.0 .0.fetch_or(bit, Ordering::AcqRel);
        self.0 .1.fetch_add(1, Ordering::AcqRel);
    }
    #[inline] pub fn take_bits(&self) -> u32 { self.0 .0.swap(0, Ordering::AcqRel) }
    #[inline] pub fn epoch(&self) -> u64 { self.0 .1.load(Ordering::Acquire) }
}
impl Default for WinEventFlags { #[inline] fn default() -> Self { Self::new() } }

#[cfg(windows)]
mod ffi {
    use core::{mem, ptr};
    use crate::os::win32::ffi::{constants::{ERROR_SUCCESS, LOAD_LIBRARY_SEARCH_SYSTEM32}, kernel32::{FreeLibrary, GetProcAddress, LoadLibraryExW}, types::{to_wide_null, HANDLE, HMODULE}};
    use super::*;

    type PowerRegFn = unsafe extern "system" fn(u32, *const DeviceNotifySubscribeParameters, *mut HANDLE) -> u32;
    type UnregHandleFn = unsafe extern "system" fn(HANDLE) -> u32;
    type MibCb = unsafe extern "system" fn(*mut c_void, *mut c_void, u32);
    type NotifyMibFn = unsafe extern "system" fn(u16, MibCb, *mut c_void, u8, *mut HANDLE) -> u32;

    unsafe extern "system" fn power_cb(ctx: *mut c_void, evt: u32, _: *mut c_void) -> u32 {
        let bit = map_power_event(evt);
        if bit != 0 && !ctx.is_null() { (*(ctx as *const WinEventFlags)).push(bit); }
        ERROR_SUCCESS
    }
    unsafe extern "system" fn mib_cb<const BIT: u32>(ctx: *mut c_void, _: *mut c_void, _: u32) {
        if !ctx.is_null() { (*(ctx as *const WinEventFlags)).push(BIT); }
    }
    unsafe fn sym<T: Copy>(m: HMODULE, name: &'static [u8]) -> Option<T> {
        if m.is_null() { return None; }
        let p = GetProcAddress(m, name.as_ptr());
        (!p.is_null()).then(|| mem::transmute_copy(&p))
    }
    fn sys32(name: &str) -> HMODULE {
        let w = to_wide_null(name);
        unsafe { LoadLibraryExW(w.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) }
    }

    pub struct WinHooks {
        ctx_ptr: *mut WinEventFlags, powrprof: HMODULE, iphlpapi: HMODULE,
        pub power_h: HANDLE, pub iface_h: HANDLE, pub route_h: HANDLE,
        power_unreg: Option<UnregHandleFn>, cancel_mib: Option<UnregHandleFn>,
    }
    impl WinHooks {
        pub fn start(flags: &WinEventFlags) -> Self {
            let ctx_ptr = Box::into_raw(Box::new(flags.clone()));
            let mut h = Self {
                ctx_ptr, powrprof: sys32("powrprof.dll"), iphlpapi: sys32("iphlpapi.dll"),
                power_h: ptr::null_mut(), iface_h: ptr::null_mut(), route_h: ptr::null_mut(),
                power_unreg: None, cancel_mib: None,
            };
            unsafe {
                if let (Some(reg), Some(unreg)) = (
                    sym::<PowerRegFn>(h.powrprof, b"PowerRegisterSuspendResumeNotification\0"),
                    sym::<UnregHandleFn>(h.powrprof, b"PowerUnregisterSuspendResumeNotification\0"),
                ) {
                    let p = DeviceNotifySubscribeParameters { callback: power_cb as *const () as usize, context: ctx_ptr.cast() };
                    let mut out = ptr::null_mut();
                    if reg(DEVICE_NOTIFY_CALLBACK, &p, &mut out) == ERROR_SUCCESS && !out.is_null() { h.power_h = out; h.power_unreg = Some(unreg); }
                }
                if let Some(cancel) = sym::<UnregHandleFn>(h.iphlpapi, b"CancelMibChangeNotify2\0") {
                    h.cancel_mib = Some(cancel);
                    let specs: [(&'static [u8], &mut HANDLE, MibCb); 2] = [
                        (b"NotifyIpInterfaceChange\0".as_slice(), &mut h.iface_h, mib_cb::<WIN_EVT_IFACE_CHANGE> as MibCb),
                        (b"NotifyRouteChange2\0".as_slice(), &mut h.route_h, mib_cb::<WIN_EVT_ROUTE_CHANGE> as MibCb),
                    ];
                    for (name, slot, cb) in specs {
                        if let Some(f) = sym::<NotifyMibFn>(h.iphlpapi, name) {
                            let mut out = ptr::null_mut();
                            if f(0, cb, ctx_ptr.cast(), 0, &mut out) == ERROR_SUCCESS && !out.is_null() { *slot = out; }
                        }
                    }
                }
            }
            h
        }
    }
    impl Drop for WinHooks {
        fn drop(&mut self) {
            // SAFETY: Unregister power & cancel BOTH MIB handles BEFORE freeing `ctx_ptr` & DLLs.
            unsafe {
                if !self.power_h.is_null() { if let Some(u) = self.power_unreg { let _ = u(self.power_h); } }
                if let Some(c) = self.cancel_mib {
                    for &h in &[self.iface_h, self.route_h] { if !h.is_null() { let _ = c(h); } }
                }
                if !self.ctx_ptr.is_null() { drop(Box::from_raw(self.ctx_ptr)); }
                for &m in &[self.iphlpapi, self.powrprof] { if !m.is_null() { let _ = FreeLibrary(m); } }
            }
        }
    }
}

/// Headless Windows suspend/resume and IP interface/route change notification monitor.
pub struct WinResilienceMonitor { #[cfg(windows)] hooks: ffi::WinHooks, flags: WinEventFlags }
unsafe impl Send for WinResilienceMonitor {}
unsafe impl Sync for WinResilienceMonitor {}

impl WinResilienceMonitor {
    #[cfg(windows)]
    pub fn start() -> Result<Self, OsNetError> {
        let flags = WinEventFlags::new();
        let mon = Self { hooks: ffi::WinHooks::start(&flags), flags };
        if !mon.has_power_hook() && !mon.has_net_hooks() { return Err(OsNetError::LibraryUnavailable("powrprof.dll/iphlpapi.dll")); }
        Ok(mon)
    }
    #[cfg(not(windows))]
    pub fn start() -> Result<Self, OsNetError> { Err(OsNetError::UnsupportedPlatform) }
    #[inline] pub fn poll_events(&self) -> u32 { self.flags.take_bits() }
    #[inline] pub fn change_epoch(&self) -> u64 { self.flags.epoch() }
    #[inline] pub fn has_power_hook(&self) -> bool { #[cfg(windows)] { !self.hooks.power_h.is_null() } #[cfg(not(windows))] { false } }
    #[inline] pub fn has_net_hooks(&self) -> bool { #[cfg(windows)] { !self.hooks.iface_h.is_null() || !self.hooks.route_h.is_null() } #[cfg(not(windows))] { false } }
}
