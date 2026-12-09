//! ABI-exact Win32 `user32` windowing & painting structures.

#![allow(non_camel_case_types, non_snake_case)]

use core::mem::size_of;
use core::ptr;

use super::super::types::{
    BOOL, DWORD, HBRUSH, HCURSOR, HDC, HICON, HINSTANCE, HWND, LPARAM, LPCWSTR, LRESULT, UINT,
    WPARAM,
};

pub type WNDPROC = Option<unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT>;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct POINT {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RECT {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PAINTSTRUCT {
    pub hdc: HDC,
    pub fErase: BOOL,
    pub rcPaint: RECT,
    pub fRestore: BOOL,
    pub fIncUpdate: BOOL,
    pub rgbReserved: [u8; 32],
}

impl PAINTSTRUCT {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            hdc: ptr::null_mut(),
            fErase: 0,
            rcPaint: RECT { left: 0, top: 0, right: 0, bottom: 0 },
            fRestore: 0,
            fIncUpdate: 0,
            rgbReserved: [0u8; 32],
        }
    }
}

impl Default for PAINTSTRUCT {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WNDCLASSEXW {
    pub cbSize: UINT,
    pub style: UINT,
    pub lpfnWndProc: WNDPROC,
    pub cbClsExtra: i32,
    pub cbWndExtra: i32,
    pub hInstance: HINSTANCE,
    pub hIcon: HICON,
    pub hCursor: HCURSOR,
    pub hbrBackground: HBRUSH,
    pub lpszMenuName: LPCWSTR,
    pub lpszClassName: LPCWSTR,
    pub hIconSm: HICON,
}

impl WNDCLASSEXW {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            cbSize: size_of::<Self>() as UINT,
            style: 0,
            lpfnWndProc: None,
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: ptr::null_mut(),
            hIcon: ptr::null_mut(),
            hCursor: ptr::null_mut(),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: ptr::null(),
            hIconSm: ptr::null_mut(),
        }
    }
}

impl Default for WNDCLASSEXW {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MSG {
    pub hwnd: HWND,
    pub message: UINT,
    pub wParam: WPARAM,
    pub lParam: LPARAM,
    pub time: DWORD,
    pub pt: POINT,
}

impl MSG {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            hwnd: ptr::null_mut(),
            message: 0,
            wParam: 0,
            lParam: 0,
            time: 0,
            pt: POINT { x: 0, y: 0 },
        }
    }
}

impl Default for MSG {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}
