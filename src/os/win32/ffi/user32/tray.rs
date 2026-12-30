//! Win32 System Tray (`shell32.dll` `Shell_NotifyIconW` and `NOTIFYICONDATAW`).

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

use core::mem::size_of;
use core::ptr;

use super::super::types::{BOOL, DWORD, GUID, HICON, HWND, UINT};

pub const NIM_ADD: DWORD = 0x0000_0000;
pub const NIM_MODIFY: DWORD = 0x0000_0001;
pub const NIM_DELETE: DWORD = 0x0000_0002;
pub const NIM_SETVERSION: DWORD = 0x0000_0004;
pub const NOTIFYICON_VERSION_4: UINT = 4;

pub const NIF_MESSAGE: UINT = 0x0000_0001;
pub const NIF_ICON: UINT = 0x0000_0002;
pub const NIF_TIP: UINT = 0x0000_0004;
pub const NIF_INFO: UINT = 0x0000_0010;
pub const NIIF_INFO: DWORD = 0x0000_0001;

/// Vista+ Win32 `NOTIFYICONDATAW` (976 bytes on x64, 956 bytes on x86).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NOTIFYICONDATAW {
    pub cbSize: DWORD,
    pub hWnd: HWND,
    pub uID: UINT,
    pub uFlags: UINT,
    pub uCallbackMessage: UINT,
    pub hIcon: HICON,
    pub szTip: [u16; 128],
    pub dwState: DWORD,
    pub dwStateMask: DWORD,
    pub szInfo: [u16; 256],
    pub uTimeoutOrVersion: UINT,
    pub szInfoTitle: [u16; 64],
    pub dwInfoFlags: DWORD,
    pub guidItem: GUID,
    pub hBalloonIcon: HICON,
}

impl NOTIFYICONDATAW {
    /// Creates a zeroed `NOTIFYICONDATAW` with `cbSize` pre-populated for Vista+ Windows.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            cbSize: size_of::<Self>() as DWORD,
            hWnd: ptr::null_mut(),
            uID: 0,
            uFlags: 0,
            uCallbackMessage: 0,
            hIcon: ptr::null_mut(),
            szTip: [0u16; 128],
            dwState: 0,
            dwStateMask: 0,
            szInfo: [0u16; 256],
            uTimeoutOrVersion: 0,
            szInfoTitle: [0u16; 64],
            dwInfoFlags: 0,
            guidItem: GUID::zeroed(),
            hBalloonIcon: ptr::null_mut(),
        }
    }

    /// Writes a UTF-8 tooltip into `szTip` (truncated to 127 UTF-16 code units + NUL,
    /// never splitting a UTF-16 surrogate pair).
    pub fn set_tip(&mut self, text: &str) {
        self.szTip.fill(0);
        let mut pos = 0usize;
        let mut tmp = [0u16; 2];
        for ch in text.chars() {
            let units = ch.encode_utf16(&mut tmp);
            if pos + units.len() > 127 {
                break;
            }
            self.szTip[pos..pos + units.len()].copy_from_slice(units);
            pos += units.len();
        }
    }
}

impl Default for NOTIFYICONDATAW {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

#[cfg_attr(windows, link(name = "shell32"))]
extern "system" {
    pub fn Shell_NotifyIconW(dwMessage: DWORD, lpData: *const NOTIFYICONDATAW) -> BOOL;
}
