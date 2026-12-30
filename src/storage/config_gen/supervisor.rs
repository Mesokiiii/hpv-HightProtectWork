//! Supervised optional external `xray.exe` child-process lifecycle manager.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use super::supervisor_io::{
    graceful_stop_child, open_log_stdio, resolve_log_path, wipe_and_remove_file,
    write_config_atomic,
};
use super::supervisor_job::KillOnCloseJob;
use crate::storage::config_gen::verify::verify_core_binary;
use crate::storage::StorageError;

const MAX_LOG_TAIL_BYTES: usize = 256 * 1024;

/// Launch policy for [`CoreSupervisor`], enforcing path allowlist and SHA3-512 verification.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Candidate path to the external `xray.exe` binary.
    pub exe_path: PathBuf,
    /// Directories permitted to contain the canonicalized core binary.
    pub allowed_dirs: Vec<PathBuf>,
    /// Mandatory expected SHA3-512 digest of the binary before execution.
    pub expected_sha3_512: [u8; 64],
    /// Destination path for writing the sanitized Xray JSON config.
    pub config_path: PathBuf,
}

/// Manages an optional external `xray.exe` sidecar with cryptographic verification and `Drop` kill.
pub struct CoreSupervisor {
    child: Option<Child>,
    job: Option<KillOnCloseJob>,
    verified_exe: Option<PathBuf>,
    config_path: Option<PathBuf>,
    log_path: Option<PathBuf>,
}

impl Default for CoreSupervisor {
    fn default() -> Self { Self::new() }
}

impl CoreSupervisor {
    /// Creates an idle supervisor with no running child process.
    #[inline]
    pub const fn new() -> Self {
        Self { child: None, job: None, verified_exe: None, config_path: None, log_path: None }
    }

    /// Verifies the executable allowlist + SHA3-512 digest, writes config atomically, and spawns `xray`.
    pub fn start(&mut self, cfg: &SupervisorConfig, xray_json: &str) -> Result<u32, StorageError> {
        self.stop()?;
        let verified_exe = verify_core_binary(&cfg.exe_path, &cfg.expected_sha3_512, &cfg.allowed_dirs)?;
        write_config_atomic(&cfg.config_path, xray_json.as_bytes())?;
        let log_path = resolve_log_path(&cfg.config_path);
        let (stdout_io, stderr_io) = open_log_stdio(&log_path);
        let mut cmd = Command::new(&verified_exe);
        cmd.env_clear();
        #[cfg(windows)]
        let keep_env: &[&str] = &["SystemRoot", "WINDIR", "TEMP", "TMP", "PATH", "PATHEXT", "COMSPEC"];
        #[cfg(not(windows))]
        let keep_env: &[&str] = &["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR"];
        for var in keep_env { if let Some(val) = std::env::var_os(var) { cmd.env(var, val); } }
        cmd.args(["run", "-c"]).arg(&cfg.config_path).stdin(Stdio::null()).stdout(stdout_io).stderr(stderr_io);
        if let Some(exe_dir) = verified_exe.parent().filter(|p| !p.as_os_str().is_empty()) {
            cmd.current_dir(exe_dir).env("XRAY_LOCATION_ASSET", exe_dir);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000 | 0x0000_0200); // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        }
        let child = cmd.spawn().map_err(|e| {
            wipe_and_remove_file(&cfg.config_path);
            StorageError::ProcessError(format!("failed to spawn xray core: {e}"))
        })?;
        let (job, pid) = (KillOnCloseJob::attach(&child), child.id());
        self.child = Some(child);
        self.job = job;
        self.verified_exe = Some(verified_exe);
        self.config_path = Some(cfg.config_path.clone());
        self.log_path = log_path;
        Ok(pid)
    }

    /// Reads the tail of the supervised core's log file (capped at 256 KiB, rejects symlinks).
    pub fn read_log_tail(&self, max_bytes: usize) -> Option<String> {
        if max_bytes == 0 { return None; }
        let path = self.log_path.as_ref()?;
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() { return None; }
        let mut file = File::open(path).ok()?;
        let len = file.metadata().ok()?.len();
        let want = max_bytes.min(MAX_LOG_TAIL_BYTES);
        if len > want as u64 {
            file.seek(SeekFrom::End(-(want as i64))).ok()?;
        }
        let mut bytes = Vec::with_capacity(want.min(len as usize));
        file.take(want as u64).read_to_end(&mut bytes).ok()?;
        let text = String::from_utf8_lossy(&bytes).trim().to_owned();
        (!text.is_empty()).then_some(text)
    }

    /// Returns the OS process ID if a supervised child is currently tracked.
    #[inline]
    pub fn pid(&self) -> Option<u32> { self.child.as_ref().map(Child::id) }

    /// Returns `true` if the child is still running; keeps handle on transient `try_wait()` errors.
    pub fn is_running(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else { return false; };
        match child.try_wait() {
            Ok(None) | Err(_) => true,
            Ok(Some(_)) => { self.child = None; self.job = None; false }
        }
    }

    /// Gracefully terminates child, releases Job Object, and wipes plaintext config file.
    pub fn stop(&mut self) -> Result<(), StorageError> {
        if let Some(mut child) = self.child.take() { graceful_stop_child(&mut child); }
        self.job = None;
        if let Some(cfg_path) = self.config_path.take() { wipe_and_remove_file(&cfg_path); }
        Ok(())
    }
}

impl Drop for CoreSupervisor {
    fn drop(&mut self) { let _ = self.stop(); }
}
