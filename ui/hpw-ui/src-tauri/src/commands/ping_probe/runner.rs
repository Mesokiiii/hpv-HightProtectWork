//! Ephemeral hidden `xray.exe` sidecar orchestration for parallel URLTest probing.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use new_hpw::protocol::ServerProfile;

use super::config::build_combined_probe_config;
use super::measure::measure_http_proxy_delay;
use super::url::ProbeUrl;

const XRAY_START_TIMEOUT: Duration = Duration::from_millis(2500);
const MAX_PROBE_WORKERS: usize = 12;
static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

struct ProbeProcessGuard {
    child: Child,
    config_path: PathBuf,
}

impl Drop for ProbeProcessGuard {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config_path);
    }
}

pub(super) fn run_xray_urltest(
    data_dir: &Path,
    xray_exe: &Path,
    profiles: &[&ServerProfile],
    probe_url: &ProbeUrl,
) -> Option<Vec<Option<u32>>> {
    let ports = allocate_free_ports(profiles.len())?;
    let (cfg_json, slot_ports) = build_combined_probe_config(profiles, &ports);
    let first_port = slot_ports.iter().copied().flatten().next()?;

    let _ = std::fs::create_dir_all(data_dir);
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let cfg_path = data_dir.join(format!("probe_xray_{}_{seq}.json", std::process::id()));
    std::fs::write(&cfg_path, cfg_json.as_bytes()).ok()?;

    let mut guard = spawn_probe_xray(xray_exe, cfg_path)?;
    if !wait_for_probe_ready(&mut guard, first_port) {
        return None;
    }

    let req_bytes = probe_url.build_http_proxy_request();
    let jobs: Vec<(usize, u16)> = slot_ports
        .iter()
        .enumerate()
        .filter_map(|(i, p)| p.map(|port| (i, port)))
        .collect();

    let cursor = AtomicUsize::new(0);
    let workers = jobs.len().min(MAX_PROBE_WORKERS).max(1);
    let buckets = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let k = cursor.fetch_add(1, Ordering::Relaxed);
                        if k >= jobs.len() {
                            break;
                        }
                        let (slot, port) = jobs[k];
                        local.push((slot, measure_http_proxy_delay(port, &req_bytes)));
                    }
                    local
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect::<Vec<_>>()
    });

    let mut out = vec![None; profiles.len()];
    for bucket in buckets {
        for (slot, ms) in bucket {
            out[slot] = ms;
        }
    }
    drop(guard);
    Some(out)
}

fn allocate_free_ports(count: usize) -> Option<Vec<u16>> {
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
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
    cmd.args(["run", "-c"])
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(exe_dir) = xray_exe.parent().filter(|p| !p.as_os_str().is_empty()) {
        cmd.current_dir(exe_dir);
        cmd.env("XRAY_LOCATION_ASSET", exe_dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    match cmd.spawn() {
        Ok(child) => Some(ProbeProcessGuard { child, config_path: cfg_path }),
        Err(_) => {
            let _ = std::fs::remove_file(&cfg_path);
            None
        }
    }
}

fn wait_for_probe_ready(guard: &mut ProbeProcessGuard, first_port: u16) -> bool {
    let first_addr = SocketAddr::from(([127, 0, 0, 1], first_port));
    let deadline = Instant::now() + XRAY_START_TIMEOUT;
    while Instant::now() < deadline {
        if guard.child.try_wait().ok().flatten().is_some() {
            return false;
        }
        if TcpStream::connect_timeout(&first_addr, Duration::from_millis(60)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    false
}
