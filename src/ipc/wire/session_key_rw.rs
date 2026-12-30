//! Safe read-only `O_NOFOLLOW`+`fstat` open and identity-checked wipe/unlink for session keys.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::ipc::IpcError;

#[cfg(target_os = "linux")]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use crate::ipc::unix::abi::{current_euid, O_NOFOLLOW};
#[cfg(all(unix, not(target_os = "linux")))]
use std::os::unix::fs::MetadataExt;

pub(super) fn open_key_readonly(path: &Path) -> Result<File, IpcError> {
    #[cfg(target_os = "linux")]
    {
        let file = OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(path)?;
        let m = file.metadata()?;
        if !m.file_type().is_file() || m.uid() != current_euid() || (m.mode() & 0o077) != 0 {
            return Err(IpcError::PeerRejected(
                "session key failed fstat ownership/mode checks".into(),
            ));
        }
        Ok(file)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        extern "C" { fn geteuid() -> u32; }
        let sm = fs::symlink_metadata(path)?;
        if sm.file_type().is_symlink() || !sm.file_type().is_file() {
            return Err(IpcError::PeerRejected("session key must be a regular file".into()));
        }
        let file = File::open(path)?;
        let m = file.metadata()?;
        // SAFETY: `geteuid` is always safe.
        if !m.file_type().is_file()
            || (m.dev(), m.ino()) != (sm.dev(), sm.ino())
            || m.uid() != unsafe { geteuid() }
            || (m.mode() & 0o077) != 0
        {
            return Err(IpcError::PeerRejected("session key failed fstat checks".into()));
        }
        Ok(file)
    }
    #[cfg(windows)]
    {
        let m = fs::symlink_metadata(path)?;
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            return Err(IpcError::PeerRejected("session key must be a regular file".into()));
        }
        Ok(File::open(path)?)
    }
}

pub(super) fn wipe_and_remove(path: &Path, expected_id: Option<(u64, u64)>) {
    #[cfg(target_os = "linux")]
    {
        let Ok(mut f) = OpenOptions::new().write(true).custom_flags(O_NOFOLLOW).open(path) else {
            return;
        };
        let Ok(m) = f.metadata() else { return; };
        let id = (m.dev(), m.ino());
        if !m.file_type().is_file()
            || m.uid() != current_euid()
            || m.len() > 32
            || expected_id.is_some_and(|exp| exp != id)
        {
            return;
        }
        let _ = f.write_all(&[0u8; 32][..m.len() as usize]);
        let _ = f.sync_all();
        drop(f);
        if let Ok(cur) = fs::symlink_metadata(path) {
            if cur.file_type().is_file() && (cur.dev(), cur.ino()) == id {
                let _ = fs::remove_file(path);
            }
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        extern "C" { fn geteuid() -> u32; }
        let Ok(sm) = fs::symlink_metadata(path) else { return; };
        if sm.file_type().is_symlink() || !sm.file_type().is_file() || sm.len() > 32 {
            return;
        }
        let Ok(mut f) = OpenOptions::new().write(true).open(path) else { return; };
        let Ok(m) = f.metadata() else { return; };
        let id = (m.dev(), m.ino());
        // SAFETY: `geteuid` is always safe.
        if !m.file_type().is_file()
            || (sm.dev(), sm.ino()) != id
            || m.uid() != unsafe { geteuid() }
            || m.len() > 32
            || expected_id.is_some_and(|exp| exp != id)
        {
            return;
        }
        let _ = f.write_all(&[0u8; 32][..m.len() as usize]);
        let _ = f.sync_all();
        drop(f);
        if let Ok(cur) = fs::symlink_metadata(path) {
            if cur.file_type().is_file() && (cur.dev(), cur.ino()) == id {
                let _ = fs::remove_file(path);
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = expected_id;
        let Ok(meta) = fs::symlink_metadata(path) else { return; };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 32 {
            return;
        }
        if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
            if let Ok(fm) = f.metadata() {
                if fm.file_type().is_file() && fm.len() <= 32 {
                    let _ = f.write_all(&[0u8; 32][..fm.len() as usize]);
                    let _ = f.sync_all();
                }
            }
        }
        let _ = fs::remove_file(path);
    }
}