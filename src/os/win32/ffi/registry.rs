//! Raw `advapi32.dll` Windows Registry FFI bindings and standard root `HKEY` constants.

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

use super::types::{DWORD, HKEY, LPCWSTR, LSTATUS, ULONG};

pub const HKEY_CLASSES_ROOT: HKEY = ((0x8000_0000u32 as i32) as isize) as HKEY;
pub const HKEY_CURRENT_USER: HKEY = ((0x8000_0001u32 as i32) as isize) as HKEY;
pub const HKEY_LOCAL_MACHINE: HKEY = ((0x8000_0002u32 as i32) as isize) as HKEY;
pub const HKEY_USERS: HKEY = ((0x8000_0003u32 as i32) as isize) as HKEY;

pub const KEY_QUERY_VALUE: DWORD = 0x0001;
pub const KEY_SET_VALUE: DWORD = 0x0002;
pub const KEY_CREATE_SUB_KEY: DWORD = 0x0004;
pub const KEY_ENUMERATE_SUB_KEYS: DWORD = 0x0008;
pub const KEY_READ: DWORD = 0x0002_0019;
pub const KEY_WRITE: DWORD = 0x0002_0006;
pub const KEY_ALL_ACCESS: DWORD = 0x000F_003F;

pub const REG_NONE: DWORD = 0;
pub const REG_SZ: DWORD = 1;
pub const REG_EXPAND_SZ: DWORD = 2;
pub const REG_BINARY: DWORD = 3;
pub const REG_DWORD: DWORD = 4;
pub const REG_QWORD: DWORD = 11;

#[cfg_attr(windows, link(name = "advapi32"))]
extern "system" {
    pub fn RegOpenKeyExW(
        hKey: HKEY,
        lpSubKey: LPCWSTR,
        ulOptions: DWORD,
        samDesired: DWORD,
        phkResult: *mut HKEY,
    ) -> LSTATUS;
    pub fn RegQueryValueExW(
        hKey: HKEY,
        lpValueName: LPCWSTR,
        lpReserved: *mut DWORD,
        lpType: *mut DWORD,
        lpData: *mut u8,
        lpcbData: *mut DWORD,
    ) -> LSTATUS;
    pub fn RegSetValueExW(
        hKey: HKEY,
        lpValueName: LPCWSTR,
        Reserved: DWORD,
        dwType: DWORD,
        lpData: *const u8,
        cbData: DWORD,
    ) -> LSTATUS;
    pub fn RegDeleteValueW(hKey: HKEY, lpValueName: LPCWSTR) -> LSTATUS;
    pub fn RegCloseKey(hKey: HKEY) -> LSTATUS;
    pub fn RegFlushKey(hKey: HKEY) -> LSTATUS;
    pub fn RegNotifyChangeKeyValue(
        hKey: HKEY,
        bWatchSubtree: i32,
        dwNotifyFilter: ULONG,
        hEvent: super::types::HANDLE,
        fAsynchronous: i32,
    ) -> LSTATUS;
}
