//! Safe WinINet apply and snapshot-query operations backed by `wininet_ffi`.

use core::mem;
use core::ptr;

use super::restore::{ProxyPlan, ProxySnapshot};
#[cfg(windows)]
use super::wininet_ffi::{
    GlobalFree, GlobalSize, InternetQueryOptionW, InternetSetOptionW,
    INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
    INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL,
    INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTION_LISTW,
    INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_PROXY_SERVER,
};
use crate::os::net::{OsNetError, OsNetResult};
#[cfg(windows)]
use crate::os::win32::ffi::types::{from_wide_null, to_wide_null, DWORD, LPVOID, LPWSTR};

/// Applies `plan` atomically to the WinINet LAN connection and broadcasts settings refresh.
#[cfg(windows)]
pub(crate) fn apply_plan_live(plan: &ProxyPlan) -> OsNetResult<()> {
    let mut server_w = plan.server.as_deref().map(to_wide_null).unwrap_or_else(|| vec![0u16]);
    let mut bypass_w = plan.bypass.as_deref().map(to_wide_null).unwrap_or_else(|| vec![0u16]);
    let mut pac_w = plan.pac_url.as_deref().map(to_wide_null).unwrap_or_else(|| vec![0u16]);
    let mut opts = [
        INTERNET_PER_CONN_OPTIONW::dword(INTERNET_PER_CONN_FLAGS, plan.flags),
        INTERNET_PER_CONN_OPTIONW::wide_ptr(INTERNET_PER_CONN_PROXY_SERVER, server_w.as_mut_ptr()),
        INTERNET_PER_CONN_OPTIONW::wide_ptr(INTERNET_PER_CONN_PROXY_BYPASS, bypass_w.as_mut_ptr()),
        INTERNET_PER_CONN_OPTIONW::wide_ptr(INTERNET_PER_CONN_AUTOCONFIG_URL, pac_w.as_mut_ptr()),
    ];
    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as DWORD,
        pszConnection: ptr::null_mut(),
        dwOptionCount: opts.len() as DWORD,
        dwOptionError: 0,
        pOptions: opts.as_mut_ptr(),
    };
    let ok = unsafe {
        InternetSetOptionW(
            ptr::null_mut(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&mut list as *mut _) as LPVOID,
            list.dwSize,
        )
    };
    if ok == 0 {
        return Err(OsNetError::last_error("InternetSetOptionW(PER_CONNECTION_OPTION)"));
    }
    if list.dwOptionError != 0 {
        return Err(OsNetError::Win32 { op: "InternetSetOptionW(dwOptionError)", code: list.dwOptionError });
    }
    unsafe {
        let _ = InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, ptr::null_mut(), 0);
        let _ = InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null_mut(), 0);
    }
    Ok(())
}

/// Frees any non-null WinINet `GlobalAlloc` string pointers in `opts[1..=3]`.
#[cfg(windows)]
unsafe fn free_option_strings(opts: &mut [INTERNET_PER_CONN_OPTIONW; 4]) {
    for opt in &mut opts[1..] {
        if !opt.Value.pszValue.is_null() {
            let _ = GlobalFree(opt.Value.pszValue as LPVOID);
            opt.Value.pszValue = ptr::null_mut();
        }
    }
}

/// Reads a `GlobalAlloc`-allocated UTF-16 WinINet string (bounded by `GlobalSize`) and frees it.
#[cfg(windows)]
unsafe fn take_global_wstr(p: LPWSTR) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let max_u16 = GlobalSize(p as LPVOID) / 2;
    if max_u16 == 0 {
        let _ = GlobalFree(p as LPVOID);
        return None;
    }
    let mut len = 0usize;
    while len < max_u16 && *p.add(len) != 0 {
        len += 1;
    }
    let s = from_wide_null(core::slice::from_raw_parts(p, len));
    let _ = GlobalFree(p as LPVOID);
    if s.is_empty() { None } else { Some(s) }
}

/// Queries the current WinINet LAN proxy settings without mutating host state.
#[cfg(windows)]
pub(crate) fn query_snapshot_live() -> OsNetResult<ProxySnapshot> {
    let mut opts = [
        INTERNET_PER_CONN_OPTIONW::dword(INTERNET_PER_CONN_FLAGS, 0),
        INTERNET_PER_CONN_OPTIONW::wide_ptr(INTERNET_PER_CONN_PROXY_SERVER, ptr::null_mut()),
        INTERNET_PER_CONN_OPTIONW::wide_ptr(INTERNET_PER_CONN_PROXY_BYPASS, ptr::null_mut()),
        INTERNET_PER_CONN_OPTIONW::wide_ptr(INTERNET_PER_CONN_AUTOCONFIG_URL, ptr::null_mut()),
    ];
    let mut size = mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as DWORD;
    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size,
        pszConnection: ptr::null_mut(),
        dwOptionCount: opts.len() as DWORD,
        dwOptionError: 0,
        pOptions: opts.as_mut_ptr(),
    };
    let ok = unsafe {
        InternetQueryOptionW(
            ptr::null_mut(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&mut list as *mut _) as LPVOID,
            &mut size,
        )
    };
    if ok == 0 {
        unsafe { free_option_strings(&mut opts); }
        return Err(OsNetError::last_error("InternetQueryOptionW(PER_CONNECTION_OPTION)"));
    }
    if list.dwOptionError != 0 {
        unsafe { free_option_strings(&mut opts); }
        return Err(OsNetError::Win32 { op: "InternetQueryOptionW(dwOptionError)", code: list.dwOptionError });
    }
    // SAFETY: Each option slot matches its queried type and WinINet strings are freed via GlobalFree.
    let (flags, server, bypass, pac) = unsafe {
        (
            opts[0].Value.dwValue,
            take_global_wstr(opts[1].Value.pszValue),
            take_global_wstr(opts[2].Value.pszValue),
            take_global_wstr(opts[3].Value.pszValue),
        )
    };
    Ok(ProxySnapshot::from_raw(flags, server, bypass, pac))
}

#[cfg(not(windows))]
pub(crate) fn apply_plan_live(_plan: &ProxyPlan) -> OsNetResult<()> {
    let _ = (mem::size_of::<usize>(), ptr::null::<u8>());
    Err(OsNetError::UnsupportedPlatform)
}

#[cfg(not(windows))]
pub(crate) fn query_snapshot_live() -> OsNetResult<ProxySnapshot> {
    Err(OsNetError::UnsupportedPlatform)
}
