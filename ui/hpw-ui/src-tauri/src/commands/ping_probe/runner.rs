//! Ephemeral hidden `xray.exe` sidecar orchestration for parallel URLTest probing.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use new_hpw::protocol::ServerProfile;

use super::{config::build_combined_probe_config, measure::measure_http_proxy_delay, url::ProbeUrl};

const XRAY_START_TIMEOUT: Duration = Duration::from_millis(2500);
const MAX_PROBE_WORKERS: usize = 12;
static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

struct ProbeProcessGuard { child: Child, config_path: PathBuf }

impl Drop for ProbeProcessGuard {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() { let _ = self.child.kill(); }
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.config_path);
    }
}

/// Removes stale `probe_xray_*.json` temp configs in `data_dir` without following symlinks.
pub fn cleanup_stale_probe_configs(data_dir: &Path) -> Result<(), String> {
    let rd = match fs::read_dir(data_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read_dir failed for probe cleanup: {e}")),
    };
    let mut first_err: Option<String> = None;
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str().filter(|s| s.starts_with("probe_xray_") && s.ends_with(".json")) else { continue };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() { continue; }
        if let Err(e) = fs::remove_file(&path) {
            if e.kind() != ErrorKind::NotFound && first_err.is_none() {
                first_err = Some(format!("failed to remove {s}: {e}"));
            }
        }
    }
    first_err.map_or(Ok(()), Err)
}

pub(super) fn run_xray_urltest(
    data_dir: &Path, xray_exe: &Path, profiles: &[&ServerProfile], probe_url: &ProbeUrl,
) -> Option<Vec<Option<u32>>> {
    let _ = cleanup_stale_probe_configs(data_dir);
    let ports = allocate_free_ports(profiles.len())?;
    let (cfg_json, slot_ports) = build_combined_probe_config(profiles, &ports);
    let first_port = slot_ports.iter().copied().flatten().next()?;
    let cfg_path = write_private_probe_config(data_dir, cfg_json.as_bytes())?;
    let mut guard = spawn_probe_xray(xray_exe, cfg_path)?;
    if !wait_for_probe_ready(&mut guard, first_port) { return None; }
    let req_bytes = probe_url.build_http_proxy_request();
    let jobs: Vec<(usize, u16)> = slot_ports.iter().enumerate().filter_map(|(i, p)| p.map(|port| (i, port))).collect();
    let cursor = AtomicUsize::new(0);
    let workers = jobs.len().min(MAX_PROBE_WORKERS).max(1);
    let buckets = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers).map(|_| s.spawn(|| {
            let mut local = Vec::new();
            loop {
                let k = cursor.fetch_add(1, Ordering::Relaxed);
                if k >= jobs.len() { break; }
                let (slot, port) = jobs[k];
                local.push((slot, measure_http_proxy_delay(port, &req_bytes)));
            }
            local
        })).collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect::<Vec<_>>()
    });
    let mut out = vec![None; profiles.len()];
    for bucket in buckets { for (slot, ms) in bucket { out[slot] = ms; } }
    drop(guard);
    Some(out)
}

fn write_private_probe_config(data_dir: &Path, bytes: &[u8]) -> Option<PathBuf> {
    fs::create_dir_all(data_dir).ok()?;
    for _ in 0..8 {
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let cfg_path = data_dir.join(format!("probe_xray_{}_{seq}.json", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
        match opts.open(&cfg_path) {
            Ok(mut f) => {
                if f.write_all(bytes).is_ok() { return Some(cfg_path); }
                drop(f);
                let _ = fs::remove_file(&cfg_path);
                return None;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

fn allocate_free_ports(count: usize) -> Option<Vec<u16>> {
    let (mut listeners, mut ports) = (Vec::with_capacity(count), Vec::with_capacity(count));
    for _ in 0..count {
        let l = TcpListener::bind(("127.0.0.1", 0)).ok()?;
        ports.push(l.local_addr().ok()?.port());
        listeners.push(l);
    }
    drop(listeners);
    Some(ports)
}

fn spawn_probe_xray(xray_exe: &Path, cfg_path: PathBuf) -> Option<ProbeProcessGuard> {
    let mut cmd = Command::new(xray_exe);
    cmd.args(["run", "-c"]).arg(&cfg_path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if let Some(exe_dir) = xray_exe.parent().filter(|p| !p.as_os_str().is_empty()) {
        cmd.current_dir(exe_dir).env("XRAY_LOCATION_ASSET", exe_dir);
    }
    #[cfg(windows)]
    { use std::os::windows::process::CommandExt; cmd.creation_flags(0x0800_0000); }
    match cmd.spawn() {
        Ok(child) => Some(ProbeProcessGuard { child, config_path: cfg_path }),
        Err(_) => { let _ = fs::remove_file(&cfg_path); None }
    }
}

fn wait_for_probe_ready(guard: &mut ProbeProcessGuard, first_port: u16) -> bool {
    let first_addr = SocketAddr::from(([127, 0, 0, 1], first_port));
    let deadline = Instant::now() + XRAY_START_TIMEOUT;
    while Instant::now() < deadline {
        if guard.child.try_wait().ok().flatten().is_some() { return false; }
        if TcpStream::connect_timeout(&first_addr, Duration::from_millis(60)).is_ok() { return true; }
        std::thread::sleep(Duration::from_millis(30));
    }
    false
}
