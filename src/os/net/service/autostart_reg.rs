//! Low-level `HKCU\...\Run` registry helpers over `advapi32` FFI.

use super::autostart::RUN_SUBKEY;
use crate::os::net::{OsNetError, OsNetResult};

#[cfg(windows)]
mod win {
    use core::ptr;

    use super::{OsNetError, OsNetResult, RUN_SUBKEY};
    use crate::os::win32::ffi::advapi32::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ,
    };
    use crate::os::win32::ffi::constants::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use crate::os::win32::ffi::types::{from_wide_null, to_wide_null, DWORD, HKEY};

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { let _ = RegCloseKey(self.0); }
                self.0 = ptr::null_mut();
            }
        }
    }

    fn open_run(access: DWORD) -> OsNetResult<RegKeyGuard> {
        let subkey = to_wide_null(RUN_SUBKEY);
        let mut hkey: HKEY = ptr::null_mut();
        let st = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut hkey) };
        if st != ERROR_SUCCESS as i32 || hkey.is_null() {
            return Err(OsNetError::from_win32("RegOpenKeyExW(HKCU\\Run)", st as u32));
        }
        Ok(RegKeyGuard(hkey))
    }

    pub(crate) fn write_value(name: &str, cmdline: &str) -> OsNetResult<()> {
        let key = open_run(KEY_SET_VALUE)?;
        let name_w = to_wide_null(name);
        let data_w = to_wide_null(cmdline);
        let byte_len = (data_w.len() * 2) as DWORD;
        let st = unsafe {
            RegSetValueExW(key.0, name_w.as_ptr(), 0, REG_SZ, data_w.as_ptr() as *const u8, byte_len)
        };
        if st != ERROR_SUCCESS as i32 {
            return Err(OsNetError::from_win32("RegSetValueExW", st as u32));
        }
        Ok(())
    }

    pub(crate) fn delete_value(name: &str) -> OsNetResult<bool> {
        let key = open_run(KEY_SET_VALUE)?;
        let name_w = to_wide_null(name);
        let st = unsafe { RegDeleteValueW(key.0, name_w.as_ptr()) };
        if st == ERROR_SUCCESS as i32 {
            Ok(true)
        } else if st == ERROR_FILE_NOT_FOUND as i32 {
            Ok(false)
        } else {
            Err(OsNetError::from_win32("RegDeleteValueW", st as u32))
        }
    }

    pub(crate) fn query_value(name: &str) -> OsNetResult<Option<String>> {
        const MAX_REG_VALUE_BYTES: DWORD = 32 * 1024;
        let key = open_run(KEY_QUERY_VALUE)?;
        let name_w = to_wide_null(name);
        let (mut ty, mut bytes) = (0 as DWORD, 0 as DWORD);
        let st = unsafe {
            RegQueryValueExW(key.0, name_w.as_ptr(), ptr::null_mut(), &mut ty, ptr::null_mut(), &mut bytes)
        };
        if st == ERROR_FILE_NOT_FOUND as i32 {
            return Ok(None);
        }
        if st != ERROR_SUCCESS as i32 {
            return Err(OsNetError::from_win32("RegQueryValueExW", st as u32));
        }
        if ty != REG_SZ {
            return Err(OsNetError::InvalidInput("HKCU Run registry value is not REG_SZ"));
        }
        if bytes > MAX_REG_VALUE_BYTES {
            return Err(OsNetError::InvalidInput("HKCU Run registry value exceeds 32 KiB"));
        }
        let mut buf = vec![0u16; (bytes as usize + 1) / 2];
        bytes = (buf.len() * 2) as DWORD;
        ty = 0;
        let st2 = unsafe {
            RegQueryValueExW(key.0, name_w.as_ptr(), ptr::null_mut(), &mut ty, buf.as_mut_ptr() as *mut u8, &mut bytes)
        };
        if st2 != ERROR_SUCCESS as i32 {
            return Err(OsNetError::from_win32("RegQueryValueExW", st2 as u32));
        }
        if ty != REG_SZ {
            return Err(OsNetError::InvalidInput("HKCU Run registry value type changed"));
        }
        let units = (bytes as usize / 2).min(buf.len());
        Ok(Some(from_wide_null(&buf[..units])))
    }
}

#[cfg(windows)]
pub(crate) use win::{delete_value, query_value, write_value};

#[cfg(not(windows))]
pub(crate) fn write_value(_name: &str, _cmdline: &str) -> OsNetResult<()> {
    let _ = RUN_SUBKEY;
    Err(OsNetError::UnsupportedPlatform)
}
#[cfg(not(windows))]
pub(crate) fn delete_value(_name: &str) -> OsNetResult<bool> {
    Err(OsNetError::UnsupportedPlatform)
}
#[cfg(not(windows))]
pub(crate) fn query_value(_name: &str) -> OsNetResult<Option<String>> {
    Err(OsNetError::UnsupportedPlatform)
}
