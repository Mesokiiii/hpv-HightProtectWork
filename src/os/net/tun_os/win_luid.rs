//! Cross-platform TUN `(if_index, if_luid)` polling and physical interface alias resolution.

use std::{thread, time::{Duration, Instant}};

const POLL_INTERVAL: Duration = Duration::from_millis(40);

/// Validates that an interface name matches `[A-Za-z0-9_-]{1,15}` (prevents path/arg injection).
pub(crate) fn validate_ifname(ifname: &str) -> Result<(), String> {
    let b = ifname.as_bytes();
    if b.is_empty() || b.len() > 15 || !b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
        return Err("interface name must match [A-Za-z0-9_-]{1,15}".into());
    }
    Ok(())
}

/// Polls until OS exposes TUN interface `ifname` and returns `(if_index, if_luid)`.
///
/// On Windows, `if_luid` is the kernel `NET_LUID` from `ConvertInterfaceAliasToLuid`,
/// ready to pass directly into WFP `KillSwitchConfig::tun_luid`.
pub fn wait_for_tun_interface_luid(ifname: &str, timeout: Duration) -> Result<(u32, u64), String> {
    validate_ifname(ifname)?;
    #[cfg(windows)]
    let probe = {
        use core::mem;
        use super::win_priv::SystemDll;
        use crate::os::win32::ffi::types::{to_wide_null, LPCWSTR};

        type AliasToLuid = unsafe extern "system" fn(LPCWSTR, *mut u64) -> u32;
        type LuidToIndex = unsafe extern "system" fn(*const u64, *mut u32) -> u32;

        let dll = SystemDll::load("iphlpapi.dll").ok_or("failed to load iphlpapi.dll")?;
        let s1 = dll.sym(b"ConvertInterfaceAliasToLuid\0").ok_or("ConvertInterfaceAliasToLuid missing")?;
        let s2 = dll.sym(b"ConvertInterfaceLuidToIndex\0").ok_or("ConvertInterfaceLuidToIndex missing")?;
        // SAFETY: Exported function signatures match `netioapi.h` Win32 ABI.
        let (to_luid, to_idx): (AliasToLuid, LuidToIndex) =
            unsafe { (mem::transmute_copy(&s1), mem::transmute_copy(&s2)) };
        let wide = to_wide_null(ifname);
        move || -> Option<(u32, u64)> {
            let (_keep, mut luid, mut idx) = (&dll, 0u64, 0u32);
            let ok = unsafe { to_luid(wide.as_ptr(), &mut luid) } == 0
                && unsafe { to_idx(&luid, &mut idx) } == 0;
            (ok && idx != 0 && luid != 0).then_some((idx, luid))
        }
    };
    #[cfg(not(windows))]
    let probe = {
        let path = format!("/sys/class/net/{ifname}/ifindex");
        move || {
            let idx = std::fs::read_to_string(&path).ok()?.trim().parse::<u32>().ok()?;
            (idx != 0).then_some((idx, u64::from(idx)))
        }
    };

    let deadline = Instant::now() + timeout;
    loop {
        if let Some(pair) = probe() {
            return Ok(pair);
        }
        if Instant::now() >= deadline {
            return Err(format!("TUN '{ifname}' wait timed out"));
        }
        thread::sleep(POLL_INTERVAL);
    }
}

/// Resolves an OS network interface alias/name from its numeric `if_index`.
///
/// Used to pass the trusted physical uplink interface name to Xray `sockopt.interface`.
pub fn resolve_interface_alias(if_index: u32) -> Option<String> {
    if if_index == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        use core::mem;
        use super::win_priv::SystemDll;

        const MAX_ALIAS_LEN: usize = 257; // NDIS_IF_MAX_STRING_SIZE (256) + NUL
        type IndexToLuid = unsafe extern "system" fn(u32, *mut u64) -> u32;
        type LuidToAlias = unsafe extern "system" fn(*const u64, *mut u16, usize) -> u32;

        let dll = SystemDll::load("iphlpapi.dll")?;
        let s1 = dll.sym(b"ConvertInterfaceIndexToLuid\0")?;
        let s2 = dll.sym(b"ConvertInterfaceLuidToAlias\0")?;
        // SAFETY: Exported function signatures match `netioapi.h` Win32 ABI.
        let (idx_to_luid, luid_to_alias): (IndexToLuid, LuidToAlias) =
            unsafe { (mem::transmute_copy(&s1), mem::transmute_copy(&s2)) };

        let mut luid: u64 = 0;
        if unsafe { idx_to_luid(if_index, &mut luid) } != 0 || luid == 0 {
            return None;
        }
        let mut buf = [0u16; MAX_ALIAS_LEN];
        if unsafe { luid_to_alias(&luid, buf.as_mut_ptr(), buf.len()) } != 0 {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let alias = String::from_utf16_lossy(&buf[..len]);
        let trimmed = alias.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }
    #[cfg(target_os = "linux")]
    {
        let entries = std::fs::read_dir("/sys/class/net").ok()?;
        for entry in entries.flatten() {
            let idx_path = entry.path().join("ifindex");
            if let Ok(raw) = std::fs::read_to_string(idx_path) {
                if raw.trim().parse::<u32>().ok() == Some(if_index) {
                    return entry.file_name().into_string().ok();
                }
            }
        }
        None
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = if_index;
        None
    }
}
