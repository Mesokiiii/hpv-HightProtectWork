//! Windows dedicated `VirtualAlloc`/`VirtualFree` page-aligned region backend.

#![cfg(windows)]
#![allow(non_camel_case_types, non_snake_case)]

use core::mem::MaybeUninit;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::os::win32::ffi::constants::ERROR_INVALID_PARAMETER;
use crate::os::win32::ffi::kernel32::{VirtualLock, VirtualUnlock};
use crate::os::win32::ffi::types::{BOOL, DWORD, LPVOID};
use crate::os::win32::Win32Error;

const MEM_COMMIT: DWORD = 0x0000_1000;
const MEM_RESERVE: DWORD = 0x0000_2000;
const MEM_RELEASE: DWORD = 0x0000_8000;
const PAGE_READWRITE: DWORD = 0x04;
const DEFAULT_PAGE_SIZE: usize = 4096;

#[repr(C)]
struct SYSTEM_INFO {
    wProcessorArchitecture: u16,
    wReserved: u16,
    dwPageSize: DWORD,
    lpMinimumApplicationAddress: LPVOID,
    lpMaximumApplicationAddress: LPVOID,
    dwActiveProcessorMask: usize,
    dwNumberOfProcessors: DWORD,
    dwProcessorType: DWORD,
    dwAllocationGranularity: DWORD,
    wProcessorLevel: u16,
    wProcessorRevision: u16,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemInfo(lpSystemInfo: *mut SYSTEM_INFO);
    fn VirtualAlloc(
        lpAddress: LPVOID,
        dwSize: usize,
        flAllocationType: DWORD,
        flProtect: DWORD,
    ) -> LPVOID;
    fn VirtualFree(lpAddress: LPVOID, dwSize: usize, dwFreeType: DWORD) -> BOOL;
}

static CACHED_PAGE_SIZE: AtomicUsize = AtomicUsize::new(0);

fn page_size() -> usize {
    let cached = CACHED_PAGE_SIZE.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let mut info = MaybeUninit::<SYSTEM_INFO>::uninit();
    // SAFETY: `info` is a valid writable `SYSTEM_INFO` buffer.
    unsafe { GetSystemInfo(info.as_mut_ptr()) };
    let raw = unsafe { info.assume_init().dwPageSize } as usize;
    let ps = if raw > 0 { raw } else { DEFAULT_PAGE_SIZE };
    CACHED_PAGE_SIZE.store(ps, Ordering::Relaxed);
    ps
}

fn round_up_page(len: usize) -> Option<usize> {
    let ps = page_size();
    let rem = len % ps;
    if rem == 0 { Some(len) } else { len.checked_add(ps - rem) }
}

pub(super) fn alloc(len: usize) -> Result<(NonNull<u8>, usize), Win32Error> {
    if len == 0 {
        return Ok((NonNull::dangling(), 0));
    }
    let alloc_len = round_up_page(len)
        .ok_or(Win32Error::from_code(ERROR_INVALID_PARAMETER))?;
    // SAFETY: Allocates a dedicated zeroed, page-aligned private region.
    let raw = unsafe {
        VirtualAlloc(ptr::null_mut(), alloc_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    };
    NonNull::new(raw.cast::<u8>())
        .map(|p| (p, alloc_len))
        .ok_or_else(Win32Error::last_error)
}

pub(super) fn lock(ptr: NonNull<u8>, alloc_len: usize) -> Result<bool, Win32Error> {
    if alloc_len == 0 {
        return Ok(false);
    }
    // SAFETY: `ptr` owns a dedicated `VirtualAlloc` region of `alloc_len` bytes.
    let ok = unsafe { VirtualLock(ptr.as_ptr().cast(), alloc_len) };
    if ok != 0 { Ok(true) } else { Err(Win32Error::last_error()) }
}

pub(super) fn unlock(ptr: NonNull<u8>, alloc_len: usize) {
    if alloc_len > 0 {
        // SAFETY: Matches a prior successful `VirtualLock(ptr, alloc_len)`.
        unsafe { let _ = VirtualUnlock(ptr.as_ptr().cast(), alloc_len); }
    }
}

pub(super) fn free(ptr: NonNull<u8>, alloc_len: usize) {
    if alloc_len > 0 {
        // SAFETY: `dwSize` must be 0 with `MEM_RELEASE` for `VirtualAlloc` regions.
        unsafe { let _ = VirtualFree(ptr.as_ptr().cast(), 0, MEM_RELEASE); }
    }
}
