//! GDI painting, window-data pointers, and DWM immersive dark-mode titlebar helpers.

#![allow(non_snake_case, non_upper_case_globals)]

#[cfg(windows)]
use core::mem::{size_of, transmute};
#[cfg(windows)]
use core::ptr;

#[cfg(windows)]
use super::super::constants::LOAD_LIBRARY_SEARCH_SYSTEM32;
#[cfg(windows)]
use super::super::kernel32::{FreeLibrary, GetProcAddress, LoadLibraryExW};
#[cfg(windows)]
use super::super::types::{to_wide_null, FALSE, LPCVOID, TRUE};
use super::super::types::{
    BOOL, COLORREF, DWORD, HBRUSH, HDC, HFONT, HGDIOBJ, HWND, LPCWSTR, UINT,
};
use super::types::{PAINTSTRUCT, RECT};
#[cfg(windows)]
use crate::os::win32::Win32Error;

pub const DWMWA_USE_IMMERSIVE_DARK_MODE_PRE20H1: DWORD = 19;
pub const DWMWA_USE_IMMERSIVE_DARK_MODE: DWORD = 20;

#[cfg_attr(windows, link(name = "gdi32"))]
extern "system" {
    pub fn CreateSolidBrush(color: COLORREF) -> HBRUSH;
    pub fn DeleteObject(ho: HGDIOBJ) -> BOOL;
    pub fn SetTextColor(hdc: HDC, color: COLORREF) -> COLORREF;
    pub fn SetBkColor(hdc: HDC, color: COLORREF) -> COLORREF;
    pub fn SetBkMode(hdc: HDC, mode: i32) -> i32;
    pub fn SelectObject(hdc: HDC, h: HGDIOBJ) -> HGDIOBJ;
    pub fn GetStockObject(i: i32) -> HGDIOBJ;
    pub fn CreateFontW(
        cHeight: i32,
        cWidth: i32,
        cEscapement: i32,
        cOrientation: i32,
        cWeight: i32,
        bItalic: DWORD,
        bUnderline: DWORD,
        bStrikeOut: DWORD,
        iCharSet: DWORD,
        iOutPrecision: DWORD,
        iClipPrecision: DWORD,
        iQuality: DWORD,
        iPitchAndFamily: DWORD,
        pszFaceName: LPCWSTR,
    ) -> HFONT;
}

#[cfg_attr(windows, link(name = "user32"))]
extern "system" {
    pub fn BeginPaint(hWnd: HWND, lpPaint: *mut PAINTSTRUCT) -> HDC;
    pub fn EndPaint(hWnd: HWND, lpPaint: *const PAINTSTRUCT) -> BOOL;
    pub fn FillRect(hDC: HDC, lprc: *const RECT, hbr: HBRUSH) -> i32;
    pub fn InvalidateRect(hWnd: HWND, lpRect: *const RECT, bErase: BOOL) -> BOOL;
    pub fn GetClientRect(hWnd: HWND, lpRect: *mut RECT) -> BOOL;
    pub fn DrawTextW(
        hdc: HDC,
        lpchText: LPCWSTR,
        cchText: i32,
        lprc: *mut RECT,
        format: UINT,
    ) -> i32;

    #[cfg(target_pointer_width = "64")]
    pub fn GetWindowLongPtrW(hWnd: HWND, nIndex: i32) -> isize;
    #[cfg(target_pointer_width = "64")]
    pub fn SetWindowLongPtrW(hWnd: HWND, nIndex: i32, dwNewLong: isize) -> isize;

    #[cfg(not(target_pointer_width = "64"))]
    #[link_name = "GetWindowLongW"]
    pub fn GetWindowLongPtrW(hWnd: HWND, nIndex: i32) -> isize;
    #[cfg(not(target_pointer_width = "64"))]
    #[link_name = "SetWindowLongW"]
    pub fn SetWindowLongPtrW(hWnd: HWND, nIndex: i32, dwNewLong: isize) -> isize;
}

#[cfg(windows)]
type DwmSetWindowAttributeFn = unsafe extern "system" fn(HWND, DWORD, LPCVOID, DWORD) -> i32;

/// Enables/disables Windows 10/11 immersive dark titlebar via dynamic `dwmapi.dll` lookup.
///
/// # Safety
/// `hwnd` must be a valid Win32 window handle owned by the calling process.
#[cfg(windows)]
pub unsafe fn set_dark_title_bar(hwnd: HWND, enabled: bool) -> Result<(), Win32Error> {
    let dll = to_wide_null("dwmapi.dll");
    // SAFETY: Loads `dwmapi.dll` strictly from System32.
    let module = unsafe { LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err(Win32Error::last_error());
    }
    let result = (|| {
        let sym = b"DwmSetWindowAttribute\0";
        // SAFETY: Valid loaded module handle and NUL-terminated ASCII symbol.
        let raw = unsafe { GetProcAddress(module, sym.as_ptr()) };
        if raw.is_null() {
            return Err(Win32Error::last_error());
        }
        // SAFETY: Signature matches `DwmSetWindowAttribute` in `dwmapi.h`.
        let set_attr: DwmSetWindowAttributeFn = unsafe { transmute(raw) };
        let val: BOOL = if enabled { TRUE } else { FALSE };
        let ptr_val = (&val as *const BOOL).cast();
        let sz = size_of::<BOOL>() as DWORD;
        // SAFETY: `val` stays alive across both DWM attribute calls.
        let hr = unsafe { set_attr(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ptr_val, sz) };
        if hr >= 0 {
            return Ok(());
        }
        let hr_legacy = unsafe { set_attr(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_PRE20H1, ptr_val, sz) };
        if hr_legacy >= 0 {
            Ok(())
        } else {
            Err(Win32Error::from_code(hr_legacy as u32))
        }
    })();
    // SAFETY: Matches `LoadLibraryExW`.
    unsafe { let _ = FreeLibrary(module); }
    result
}
