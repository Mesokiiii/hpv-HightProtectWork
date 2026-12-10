//! Supervised optional external `xray.exe` child-process lifecycle manager.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use super::supervisor_io::{
    graceful_stop_child, open_log_stdio, resolve_log_path, write_config_atomic,
};
use crate::storage::config_gen::verify::verify_core_binary;
use crate::storage::StorageError;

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
        Self { child: None, verified_exe: None, config_path: None, log_path: None }
    }

    /// Verifies the executable allowlist + SHA3-512 digest, writes config atomically, and spawns `xray`.
    pub fn start(&mut self, cfg: &SupervisorConfig, xray_json: &str) -> Result<u32, StorageError> {
        self.stop()?;

        let verified_exe =
            verify_core_binary(&cfg.exe_path, &cfg.expected_sha3_512, &cfg.allowed_dirs)?;
        write_config_atomic(&cfg.config_path, xray_json.as_bytes())?;

        let log_path = resolve_log_path(&cfg.config_path);
        let (stdout_io, stderr_io) = open_log_stdio(&log_path);

        let mut cmd = Command::new(&verified_exe);
        cmd.args(["run", "-c"])
            .arg(&cfg.config_path)
            .stdin(Stdio::null())
            .stdout(stdout_io)
            .stderr(stderr_io);

        if let Some(exe_dir) = verified_exe.parent().filter(|p| !p.as_os_str().is_empty()) {
            cmd.current_dir(exe_dir);
            cmd.env("XRAY_LOCATION_ASSET", exe_dir);
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        }

        let child = cmd
            .spawn()
            .map_err(|e| StorageError::ProcessError(format!("failed to spawn xray core: {e}")))?;

        let pid = child.id();
        self.child = Some(child);
        self.verified_exe = Some(verified_exe);
        self.config_path = Some(cfg.config_path.clone());
        self.log_path = log_path;
        Ok(pid)
    }

    /// Reads the tail of the supervised core's log file (`logs/xray.log`) using bounded seek+read.
    pub fn read_log_tail(&self, max_bytes: usize) -> Option<String> {
        if max_bytes == 0 { return None; }
        let path = self.log_path.as_ref()?;
        let mut file = File::open(path).ok()?;
        let len = file.metadata().ok()?.len();
        let want = max_bytes.min(i64::MAX as usize);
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
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Returns `true` if the child is still running; reaps exited handles automatically.
    pub fn is_running(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) | Err(_) => {
                self.child = None;
                false
            }
        }
    }

    /// Gracefully terminates (`CTRL_BREAK_EVENT`/`SIGTERM` + fallback kill) and reaps child.
    pub fn stop(&mut self) -> Result<(), StorageError> {
        if let Some(mut child) = self.child.take() {
            graceful_stop_child(&mut child);
        }
        Ok(())
    }
}

impl Drop for CoreSupervisor {
    fn drop(&mut self) { let _ = self.stop(); }
}
