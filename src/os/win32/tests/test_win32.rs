//! Unit tests verifying CSPRNG entropy, UTF-16 encoding, `LockedSecret`, self-PID path, SDDL, and ABI sizes.

use core::mem::size_of;

use crate::os::win32::entropy::{fill_random, random_array, random_u64};
use crate::os::win32::ffi::types::{
    from_wide_null, to_wide_null, GUID, OVERLAPPED, OVERLAPPED_ENTRY, SECURITY_ATTRIBUTES,
};
use crate::os::win32::ffi::user32::{MSG, NOTIFYICONDATAW, PAINTSTRUCT, POINT, RECT, WNDCLASSEXW};
use crate::os::win32::ffi::ws2::{WSABUF, WSADATA};
use crate::os::win32::memory::{secure_zeroize, LockedSecret};

#[test]
fn test_fill_random_entropy_distinct_and_nonzero() {
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    fill_random(&mut a).expect("BCryptGenRandom fill a failed");
    fill_random(&mut b).expect("BCryptGenRandom fill b failed");
    assert_ne!(a, [0u8; 64], "random buffer a should not be all zeros");
    assert_ne!(b, [0u8; 64], "random buffer b should not be all zeros");
    assert_ne!(a, b, "two 64-byte CSPRNG outputs must be distinct");

    let arr1 = random_array::<32>().expect("random_array 1 failed");
    let arr2 = random_array::<32>().expect("random_array 2 failed");
    assert_ne!(arr1, [0u8; 32]);
    assert_ne!(arr1, arr2);

    let mut empty = [];
    fill_random(&mut empty).expect("empty fill_random must succeed");
    let _ = random_u64().expect("random_u64 failed");
}

#[test]
fn test_to_wide_null_and_roundtrip() {
    let empty = to_wide_null("");
    assert_eq!(empty, vec![0u16]);
    assert_eq!(from_wide_null(&empty), "");

    let ascii = to_wide_null("new_hpw");
    assert_eq!(ascii.last().copied(), Some(0));
    assert_eq!(from_wide_null(&ascii), "new_hpw");

    let unicode = "Привет-🔐-VPN";
    let wide = to_wide_null(unicode);
    assert_eq!(wide.last().copied(), Some(0));
    assert_eq!(from_wide_null(&wide), unicode);
}

#[test]
fn test_locked_secret_lock_debug_and_drop() {
    let secret = LockedSecret::<64>::try_random().expect("LockedSecret::try_random failed");
    #[cfg(windows)]
    assert!(secret.is_locked(), "VirtualLock must pin 64-byte secret in RAM");
    assert_ne!(secret.as_bytes(), &[0u8; 64]);

    let dbg = format!("{:?}", secret);
    assert!(dbg.contains("redacted"), "Debug output must redact secret bytes");
    drop(secret);

    let raw = [0xA5u8; 32];
    let pinned = LockedSecret::<32>::try_new(raw).expect("LockedSecret::try_new failed");
    assert_eq!(pinned.as_bytes(), &[0xA5u8; 32]);
    drop(pinned);

    let mut scratch = [0x5Au8; 48];
    secure_zeroize(&mut scratch);
    assert_eq!(scratch, [0u8; 48]);
}

#[cfg(windows)]
#[test]
fn test_current_process_id_image_name_and_sddl() {
    use crate::os::win32::ffi::advapi32::SecurityDescriptor;
    use crate::os::win32::ffi::constants::PROCESS_QUERY_LIMITED_INFORMATION;
    use crate::os::win32::ffi::kernel32::{
        query_process_image_path, GetCurrentProcessId, GetTickCount64, OpenProcess, OwnedHandle,
        QueryFullProcessImageNameW,
    };
    use crate::os::win32::ffi::types::{DWORD, FALSE};
    use crate::os::win32::Win32Error;

    let pid = unsafe { GetCurrentProcessId() };
    assert_ne!(pid, 0, "current PID must be non-zero");
    assert!(unsafe { GetTickCount64() } > 0);

    let handle = unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        OwnedHandle::from_raw_or_last_err(raw).expect("OpenProcess on self failed")
    };
    let mut buf = [0u16; 512];
    let mut len = buf.len() as DWORD;
    let ok = unsafe { QueryFullProcessImageNameW(handle.as_raw(), 0, buf.as_mut_ptr(), &mut len) };
    assert_ne!(ok, 0, "QueryFullProcessImageNameW failed: {}", Win32Error::last_error());
    let raw_path = from_wide_null(&buf[..len as usize]);
    assert!(raw_path.to_ascii_lowercase().ends_with(".exe"), "unexpected path: {}", raw_path);

    let helper_path = query_process_image_path(pid).expect("query_process_image_path failed");
    assert_eq!(raw_path, helper_path);

    let sd = SecurityDescriptor::from_sddl("D:P(A;;GA;;;SY)(A;;GA;;;BA)").expect("SDDL parse failed");
    assert!(!sd.as_ptr().is_null() && sd.size() > 0);
}

#[test]
fn test_win32_ffi_struct_abi_sizes() {
    assert_eq!(size_of::<GUID>(), 16);
    assert_eq!(size_of::<POINT>(), 8);
    assert_eq!(size_of::<RECT>(), 16);

    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(size_of::<OVERLAPPED>(), 32);
        assert_eq!(size_of::<OVERLAPPED_ENTRY>(), 32);
        assert_eq!(size_of::<SECURITY_ATTRIBUTES>(), 24);
        assert_eq!(size_of::<WSABUF>(), 16);
        assert_eq!(size_of::<WSADATA>(), 408);
        assert_eq!(size_of::<WNDCLASSEXW>(), 80);
        assert_eq!(size_of::<MSG>(), 48);
        assert_eq!(size_of::<PAINTSTRUCT>(), 72);
        assert_eq!(size_of::<NOTIFYICONDATAW>(), 976);
    }
    #[cfg(target_pointer_width = "32")]
    {
        assert_eq!(size_of::<OVERLAPPED>(), 20);
        assert_eq!(size_of::<SECURITY_ATTRIBUTES>(), 12);
        assert_eq!(size_of::<WSABUF>(), 8);
        assert_eq!(size_of::<WSADATA>(), 400);
        assert_eq!(size_of::<NOTIFYICONDATAW>(), 956);
    }
}
