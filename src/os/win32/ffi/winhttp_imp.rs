//! Windows `winhttp.dll` dynamic loader and TLS 1.2/1.3 request execution.

#![cfg(windows)]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

use core::{ffi::c_void, mem::{size_of, transmute_copy}, ptr};
use super::constants::{ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, LOAD_LIBRARY_SEARCH_SYSTEM32};
use super::kernel32::{FreeLibrary, GetProcAddress, LoadLibraryExW};
use super::types::{from_wide_null, to_wide_null, try_to_wide_null, BOOL, DWORD, HMODULE, LPCWSTR, LPVOID, ULONG_PTR, WORD};
use super::winhttp::{
    has_ctl_strict, has_forbidden_ctl, is_valid_header_name, WinHttpResponse,
    WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
    WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_NEVER,
    WINHTTP_OPTION_SECURE_PROTOCOLS,
};
use crate::os::win32::Win32Error;

type HINTERNET = LPVOID;
const ACCESS_DEFAULT_PROXY: DWORD = 0;
const ACCESS_AUTOMATIC_PROXY: DWORD = 4;
const FLAG_SECURE: DWORD = 0x0080_0000;
const ADDREQ_ADD_REPLACE: DWORD = 0x2000_0000 | 0x8000_0000;
const QUERY_STATUS_NUM: DWORD = 19 | 0x2000_0000;
const QUERY_RAW_HEADERS_CRLF: DWORD = 22;
const MAX_HEADERS_BYTES: usize = 256 * 1024;

struct DllGuard(HMODULE);
impl Drop for DllGuard { fn drop(&mut self) { unsafe { let _ = FreeLibrary(self.0); } } }

struct Api {
    open: unsafe extern "system" fn(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD) -> HINTERNET,
    set_timeouts: unsafe extern "system" fn(HINTERNET, i32, i32, i32, i32) -> BOOL,
    connect: unsafe extern "system" fn(HINTERNET, LPCWSTR, WORD, DWORD) -> HINTERNET,
    open_request: unsafe extern "system" fn(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, *const LPCWSTR, DWORD) -> HINTERNET,
    set_option: unsafe extern "system" fn(HINTERNET, DWORD, LPVOID, DWORD) -> BOOL,
    add_headers: unsafe extern "system" fn(HINTERNET, LPCWSTR, DWORD, DWORD) -> BOOL,
    send_request: unsafe extern "system" fn(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, ULONG_PTR) -> BOOL,
    receive_response: unsafe extern "system" fn(HINTERNET, LPVOID) -> BOOL,
    query_headers: unsafe extern "system" fn(HINTERNET, DWORD, LPCWSTR, LPVOID, *mut DWORD, *mut DWORD) -> BOOL,
    read_data: unsafe extern "system" fn(HINTERNET, LPVOID, DWORD, *mut DWORD) -> BOOL,
    close_handle: unsafe extern "system" fn(HINTERNET) -> BOOL,
    _dll: DllGuard,
}

impl Api {
    fn load() -> Result<Self, Win32Error> {
        let dll = to_wide_null("winhttp.dll");
        let m = unsafe { LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if m.is_null() { return Err(Win32Error::last_error()); }
        let _dll = DllGuard(m);
        Ok(unsafe { Self {
            open: sym(m, b"WinHttpOpen\0")?, set_timeouts: sym(m, b"WinHttpSetTimeouts\0")?,
            connect: sym(m, b"WinHttpConnect\0")?, open_request: sym(m, b"WinHttpOpenRequest\0")?,
            set_option: sym(m, b"WinHttpSetOption\0")?, add_headers: sym(m, b"WinHttpAddRequestHeaders\0")?,
            send_request: sym(m, b"WinHttpSendRequest\0")?, receive_response: sym(m, b"WinHttpReceiveResponse\0")?,
            query_headers: sym(m, b"WinHttpQueryHeaders\0")?, read_data: sym(m, b"WinHttpReadData\0")?,
            close_handle: sym(m, b"WinHttpCloseHandle\0")?, _dll,
        } })
    }
}

unsafe fn sym<T: Copy>(m: HMODULE, name: &[u8]) -> Result<T, Win32Error> {
    debug_assert_eq!(size_of::<T>(), size_of::<*const c_void>());
    let raw = GetProcAddress(m, name.as_ptr());
    if raw.is_null() { Err(Win32Error::last_error()) } else { Ok(transmute_copy(&raw)) }
}

fn check(ok: BOOL) -> Result<(), Win32Error> { if ok == 0 { Err(Win32Error::last_error()) } else { Ok(()) } }

struct Handle<'a> { raw: HINTERNET, api: &'a Api }
impl<'a> Handle<'a> {
    fn new(raw: HINTERNET, api: &'a Api) -> Result<Self, Win32Error> {
        if raw.is_null() { Err(Win32Error::last_error()) } else { Ok(Self { raw, api }) }
    }
}
impl Drop for Handle<'_> { fn drop(&mut self) { unsafe { let _ = (self.api.close_handle)(self.raw); } } }

unsafe fn set_secure_protocols(api: &Api, sess: HINTERNET) -> Result<(), Win32Error> {
    let mut protos: DWORD = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    if (api.set_option)(sess, WINHTTP_OPTION_SECURE_PROTOCOLS, (&mut protos as *mut DWORD).cast(), size_of::<DWORD>() as DWORD) != 0 {
        return Ok(());
    }
    let mut tls12: DWORD = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    check((api.set_option)(sess, WINHTTP_OPTION_SECURE_PROTOCOLS, (&mut tls12 as *mut DWORD).cast(), size_of::<DWORD>() as DWORD))
}

/// Synchronous HTTP/HTTPS `GET` via System32 `winhttp.dll` with strict OS TLS 1.2/1.3.
pub fn winhttp_get(
    host: &str, port: u16, path_and_query: &str, https: bool,
    user_agent: &str, extra_headers: &[(String, String)], timeout_ms: i32, max_body_bytes: usize,
) -> Result<WinHttpResponse, Win32Error> {
    if host.is_empty() || port == 0 || timeout_ms <= 0
        || has_ctl_strict(host) || has_ctl_strict(path_and_query) || has_ctl_strict(user_agent)
        || extra_headers.iter().any(|(k, v)| !is_valid_header_name(k) || has_forbidden_ctl(v))
    {
        return Err(Win32Error::from_code(ERROR_INVALID_PARAMETER));
    }
    let (ua, h_host, verb) = (try_to_wide_null(user_agent)?, try_to_wide_null(host)?, to_wide_null("GET"));
    let path = try_to_wide_null(if path_and_query.is_empty() { "/" } else { path_and_query })?;
    let api = Api::load()?;
    unsafe {
        let mut s = (api.open)(ua.as_ptr(), ACCESS_AUTOMATIC_PROXY, ptr::null(), ptr::null(), 0);
        if s.is_null() { s = (api.open)(ua.as_ptr(), ACCESS_DEFAULT_PROXY, ptr::null(), ptr::null(), 0); }
        let sess = Handle::new(s, &api)?;
        check((api.set_timeouts)(sess.raw, timeout_ms, timeout_ms, timeout_ms, timeout_ms))?;
        if https { set_secure_protocols(&api, sess.raw)?; }
        let conn = Handle::new((api.connect)(sess.raw, h_host.as_ptr(), port, 0), &api)?;
        let req = Handle::new((api.open_request)(conn.raw, verb.as_ptr(), path.as_ptr(), ptr::null(), ptr::null(), ptr::null(), if https { FLAG_SECURE } else { 0 }), &api)?;
        let mut redir: DWORD = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        check((api.set_option)(req.raw, WINHTTP_OPTION_REDIRECT_POLICY, (&mut redir as *mut DWORD).cast(), size_of::<DWORD>() as DWORD))?;
        for (k, v) in extra_headers {
            let hdr = try_to_wide_null(&format!("{k}: {v}\r\n"))?;
            check((api.add_headers)(req.raw, hdr.as_ptr(), (hdr.len() - 1) as DWORD, ADDREQ_ADD_REPLACE))?;
        }
        check((api.send_request)(req.raw, ptr::null(), 0, ptr::null_mut(), 0, 0, 0))?;
        check((api.receive_response)(req.raw, ptr::null_mut()))?;
        let (mut status, mut slen) = (0 as DWORD, size_of::<DWORD>() as DWORD);
        check((api.query_headers)(req.raw, QUERY_STATUS_NUM, ptr::null(), (&mut status as *mut DWORD).cast(), &mut slen, ptr::null_mut()))?;
        Ok(WinHttpResponse { status_code: status as u16, raw_headers: query_raw_headers(&api, req.raw)?, body: read_body(&api, req.raw, max_body_bytes)? })
    }
}

unsafe fn query_raw_headers(api: &Api, req: HINTERNET) -> Result<String, Win32Error> {
    let mut bytes: DWORD = 0;
    if (api.query_headers)(req, QUERY_RAW_HEADERS_CRLF, ptr::null(), ptr::null_mut(), &mut bytes, ptr::null_mut()) != 0 { return Ok(String::new()); }
    let err = Win32Error::last_error();
    if err.code() != ERROR_INSUFFICIENT_BUFFER { return Err(err); }
    if bytes == 0 { return Ok(String::new()); }
    if (bytes as usize) > MAX_HEADERS_BYTES { return Err(Win32Error::from_code(ERROR_MORE_DATA)); }
    let mut wide = vec![0u16; (bytes as usize).div_ceil(2)];
    check((api.query_headers)(req, QUERY_RAW_HEADERS_CRLF, ptr::null(), wide.as_mut_ptr().cast(), &mut bytes, ptr::null_mut()))?;
    Ok(from_wide_null(&wide[..(bytes as usize / 2).min(wide.len())]))
}

unsafe fn read_body(api: &Api, req: HINTERNET, max_bytes: usize) -> Result<Vec<u8>, Win32Error> {
    let (mut body, mut buf) = (Vec::new(), [0u8; 8192]);
    loop {
        let mut got: DWORD = 0;
        check((api.read_data)(req, buf.as_mut_ptr().cast(), buf.len() as DWORD, &mut got))?;
        if got == 0 { return Ok(body); }
        if body.len().saturating_add(got as usize) > max_bytes { return Err(Win32Error::from_code(ERROR_MORE_DATA)); }
        body.extend_from_slice(&buf[..got as usize]);
    }
}
