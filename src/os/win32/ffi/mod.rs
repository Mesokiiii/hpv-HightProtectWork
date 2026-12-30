//! Raw Win32 `extern "system"` FFI bindings split by OS subsystem DLL.

pub mod advapi32;
pub mod constants;
pub mod handle;
pub mod kernel32;
pub mod registry;
pub mod structs;
pub mod types;
pub mod user32;
pub mod winhttp;
#[cfg(windows)]
mod winhttp_imp;
pub mod wintrust;
pub mod ws2;

pub use handle::OwnedHandle;
pub use types::{
    from_wide_null, rgb, to_wide_null, try_to_wide_null, ATOM, BOOL, COLORREF, DWORD, FALSE, GUID,
    HANDLE, HBRUSH, HCURSOR, HDC, HFONT, HGDIOBJ, HICON, HINSTANCE, HKEY, HLOCAL, HMENU, HMODULE,
    HWND, INVALID_HANDLE_VALUE, LPARAM, LPCSTR, LPCVOID, LPCWSTR, LPSTR, LPVOID, LPWSTR, LRESULT,
    LSTATUS, NTSTATUS, OVERLAPPED, OVERLAPPED_ENTRY, SECURITY_ATTRIBUTES, TRUE, UINT, ULONG,
    ULONG_PTR, WORD, WPARAM,
};
