//! Platform-specific owner-only temporary session key file creation.

use std::fs;
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::Write;
use std::path::Path;

use crate::ipc::IpcError;

use super::session_key_rw::wipe_and_remove;

#[cfg(target_os = "linux")]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use crate::ipc::unix::abi::{chmod_path, current_euid, DEFAULT_DIR_MODE, DEFAULT_SOCKET_MODE};
#[cfg(target_os = "linux")]
use crate::ipc::unix::server_fs::UmaskGuard;
#[cfg(all(unix, not(target_os = "linux")))]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

#[cfg(windows)]
pub(super) fn write_owner_only_tmp(
    dir: &Path,
    tmp: &Path,
    key: &[u8; 32],
) -> Result<Option<(u64, u64)>, IpcError> {
    use core::ptr;
    use crate::ipc::pipe::win_acl::build_key_security_descriptor;
    use crate::os::win32::ffi::constants::{
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE, GENERIC_WRITE,
    };
    use crate::os::win32::ffi::kernel32::{CreateFileW, FlushFileBuffers, OwnedHandle, WriteFile};
    use crate::os::win32::ffi::types::{to_wide_null, DWORD};
    use crate::os::win32::Win32Error;
    fs::create_dir_all(dir)?;
    let dmeta = fs::symlink_metadata(dir)?;
    if dmeta.file_type().is_symlink() || !dmeta.file_type().is_dir() {
        return Err(IpcError::InvalidPipeName("ipc key dir must not be a symlink".into()));
    }
    let sd = build_key_security_descriptor()?;
    let sa = sd.security_attributes(false);
    let wide = to_wide_null(tmp.to_string_lossy().as_ref());
    // SAFETY: `wide` is NUL-terminated UTF-16; `sa` borrows live `sd`; `CREATE_NEW` rejects existing files.
    let handle = unsafe {
        let raw = CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_NONE,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        );
        OwnedHandle::from_raw_or_last_err(raw)
            .map_err(|e| IpcError::OsError { func: "CreateFileW", code: e.code() })?
    };
    let mut written: DWORD = 0;
    // SAFETY: `handle` is freshly created by us; `key` has 32 readable bytes.
    let res = (|| {
        if unsafe { WriteFile(handle.as_raw(), key.as_ptr().cast(), 32, &mut written, ptr::null_mut()) } == 0
            || written != 32
        {
            return Err(IpcError::OsError { func: "WriteFile", code: Win32Error::last_error().code() });
        }
        if unsafe { FlushFileBuffers(handle.as_raw()) } == 0 {
            return Err(IpcError::OsError {
                func: "FlushFileBuffers",
                code: Win32Error::last_error().code(),
            });
        }
        Ok(None)
    })();
    drop(handle);
    if res.is_err() {
        wipe_and_remove(tmp, None);
    }
    res
}

#[cfg(target_os = "linux")]
pub(super) fn write_owner_only_tmp(
    dir: &Path,
    tmp: &Path,
    key: &[u8; 32],
) -> Result<Option<(u64, u64)>, IpcError> {
    let _umask = UmaskGuard::private();
    fs::DirBuilder::new().recursive(true).mode(DEFAULT_DIR_MODE).create(dir)?;
    let dmeta = fs::symlink_metadata(dir)?;
    if dmeta.file_type().is_symlink() || !dmeta.file_type().is_dir() || dmeta.uid() != current_euid() {
        return Err(IpcError::InvalidPipeName(
            "ipc key dir must be a non-symlink dir owned by euid".into(),
        ));
    }
    let mut f = OpenOptions::new().write(true).create_new(true).mode(DEFAULT_SOCKET_MODE).open(tmp)?;
    let id = { let m = f.metadata()?; (m.dev(), m.ino()) };
    let res = (|| {
        f.write_all(key)?;
        f.sync_all()?;
        chmod_path(tmp, DEFAULT_SOCKET_MODE)?;
        Ok(Some(id))
    })();
    drop(f);
    if res.is_err() {
        wipe_and_remove(tmp, Some(id));
    }
    res
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(super) fn write_owner_only_tmp(
    dir: &Path,
    tmp: &Path,
    key: &[u8; 32],
) -> Result<Option<(u64, u64)>, IpcError> {
    use std::sync::Mutex;
    extern "C" { fn umask(mask: u32) -> u32; fn geteuid() -> u32; }
    static LOCK: Mutex<()> = Mutex::new(());
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: serialized process umask guard.
    let prev = unsafe { umask(0o077) };
    let res = (|| {
        fs::create_dir_all(dir)?;
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(tmp)?;
        let m = f.metadata()?;
        let id = (m.dev(), m.ino());
        // SAFETY: `geteuid` is always safe.
        if m.uid() != unsafe { geteuid() } {
            drop(f);
            wipe_and_remove(tmp, Some(id));
            return Err(IpcError::PeerRejected("key owner mismatch".into()));
        }
        let w = (|| {
            f.write_all(key)?;
            f.sync_all()?;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
            Ok(Some(id))
        })();
        drop(f);
        if w.is_err() {
            wipe_and_remove(tmp, Some(id));
        }
        w
    })();
    // SAFETY: restores prior umask while holding `LOCK`.
    unsafe { let _ = umask(prev); }
    res
}