//! Process privilege detection, safe System32 DLL loader, and TUN driver checks.

use std::path::Path;

#[cfg(windows)]
pub(super) struct SystemDll(crate::os::win32::ffi::types::HMODULE);

#[cfg(windows)]
impl SystemDll {
    /// Loads a Windows system DLL strictly from `System32` (`LOAD_LIBRARY_SEARCH_SYSTEM32`).
    pub(super) fn load(name: &str) -> Option<Self> {
        use core::ptr;
        use crate::os::win32::ffi::constants::LOAD_LIBRARY_SEARCH_SYSTEM32;
        use crate::os::win32::ffi::kernel32::LoadLibraryExW;
        use crate::os::win32::ffi::types::to_wide_null;

        let wide = to_wide_null(name);
        // SAFETY: NUL-terminated UTF-16 DLL name; System32-only search defeats DLL planting.
        let m = unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if m.is_null() { None } else { Some(Self(m)) }
    }

    /// Resolves a NUL-terminated ASCII export symbol from this loaded DLL.
    pub(super) fn sym(&self, name_nul: &[u8]) -> Option<*const core::ffi::c_void> {
        use crate::os::win32::ffi::kernel32::GetProcAddress;
        // SAFETY: `self.0` is a live module handle and `name_nul` is NUL-terminated.
        let p = unsafe { GetProcAddress(self.0, name_nul.as_ptr()) };
        if p.is_null() { None } else { Some(p) }
    }
}

#[cfg(windows)]
impl Drop for SystemDll {
    fn drop(&mut self) {
        use crate::os::win32::ffi::kernel32::FreeLibrary;
        // SAFETY: `self.0` was returned by `LoadLibraryExW` and is released once here.
        unsafe { let _ = FreeLibrary(self.0); }
    }
}

/// Returns `true` if the current process runs with elevated (Administrator / root) privileges.
#[cfg(windows)]
pub fn is_process_elevated() -> bool {
    use core::{mem, ptr};
    use crate::os::win32::ffi::kernel32::{CloseHandle, GetCurrentProcess};
    use crate::os::win32::ffi::types::{BOOL, DWORD, HANDLE, LPVOID};

    const TOKEN_QUERY: DWORD = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    type OpenProcessTokenFn = unsafe extern "system" fn(HANDLE, DWORD, *mut HANDLE) -> BOOL;
    type GetTokenInformationFn =
        unsafe extern "system" fn(HANDLE, u32, LPVOID, DWORD, *mut DWORD) -> BOOL;

    let Some(dll) = SystemDll::load("advapi32.dll") else { return false; };
    let (Some(s1), Some(s2)) = (dll.sym(b"OpenProcessToken\0"), dll.sym(b"GetTokenInformation\0")) else {
        return false;
    };
    // SAFETY: Exported function signatures match `advapi32.dll` Win32 ABI.
    let open_token: OpenProcessTokenFn = unsafe { mem::transmute_copy(&s1) };
    let get_info: GetTokenInformationFn = unsafe { mem::transmute_copy(&s2) };

    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle for this process.
    if unsafe { open_token(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 || token.is_null() {
        return false;
    }
    let (mut elev, mut ret_len): (DWORD, DWORD) = (0, 0);
    // SAFETY: `elev` is a 4-byte `TOKEN_ELEVATION` buffer; `token` is closed immediately below.
    let ok = unsafe {
        get_info(token, TOKEN_ELEVATION, (&mut elev as *mut DWORD).cast(), 4, &mut ret_len)
    };
    unsafe { let _ = CloseHandle(token); }
    ok != 0 && elev != 0
}

/// Returns `true` if the current process runs as `root` or holds `CAP_NET_ADMIN` on Linux.
#[cfg(unix)]
pub fn is_process_elevated() -> bool {
    extern "C" { fn geteuid() -> u32; }
    // SAFETY: `geteuid` has no preconditions and returns the caller's effective UID.
    if unsafe { geteuid() == 0 } {
        return true;
    }
    #[cfg(target_os = "linux")]
    { has_linux_cap_net_admin() }
    #[cfg(not(target_os = "linux"))]
    { false }
}

#[cfg(target_os = "linux")]
fn has_linux_cap_net_admin() -> bool {
    const CAP_NET_ADMIN_BIT: u64 = 1u64 << 12;
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else { return false; };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(rest.trim(), 16)
                .is_ok_and(|mask| (mask & CAP_NET_ADMIN_BIT) != 0);
        }
    }
    false
}

/// Fallback for unsupported platforms.
#[cfg(not(any(windows, unix)))]
pub fn is_process_elevated() -> bool { false }

/// Returns `true` if the required platform TUN driver is present (`wintun.dll` or `/dev/net/tun`).
pub fn has_wintun_dll(xray_exe: &Path) -> bool {
    #[cfg(windows)]
    { xray_exe.parent().is_some_and(|dir| dir.join("wintun.dll").is_file()) }
    #[cfg(target_os = "linux")]
    { let _ = xray_exe; Path::new("/dev/net/tun").exists() }
    #[cfg(not(any(windows, target_os = "linux")))]
    { let _ = xray_exe; false }
}
