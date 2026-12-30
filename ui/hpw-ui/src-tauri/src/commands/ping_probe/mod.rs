//! Canonical real-delay (URLTest `generate_204`) server prober backed by a hidden `xray` sidecar.
//!
//! Spawns a single ephemeral `xray.exe` process with isolated loopback HTTP inbounds
//! (one per profile), sends parallel probe requests through each profile's full proxy
//! stack, measures true end-to-end RTT, and cleans up via RAII `Drop`.

mod config;
mod measure;
mod runner;
mod url;

use std::path::{Path, PathBuf};

use new_hpw::protocol::{ProxyKind, ServerProfile};
use new_hpw::storage::config_gen::{verify_executable_path, DEFAULT_ALLOWED_BINARIES};

use crate::commands::dto::{PingResultDto, UiSettingsDto};

pub use config::build_combined_probe_config;
pub use runner::cleanup_stale_probe_configs;
pub use url::{parse_http_status, validate_probe_url, ProbeUrl};

pub const MAX_PING_ENDPOINTS: usize = 64;

/// Runs canonical real-delay URLTest probing across `profiles` via a hidden `xray.exe` sidecar.
pub fn probe_profiles_real_delay(
    data_dir: &Path,
    profiles: &[ServerProfile],
) -> Vec<PingResultDto> {
    let targets: Vec<&ServerProfile> = profiles
        .iter()
        .filter(|p| {
            p.host == "multi-outbound"
                || p.host == "xray-json"
                || (!p.host.is_empty() && p.host != "0.0.0.0" && p.port > 1)
        })
        .take(MAX_PING_ENDPOINTS)
        .collect();
    if targets.is_empty() {
        return Vec::new();
    }

    let probe_url = load_probe_url(data_dir);
    let mut rtts: Vec<Option<u32>> = vec![None; targets.len()];
    let (mut xray_indices, mut fallback_indices) = (Vec::new(), Vec::new());
    for (idx, p) in targets.iter().enumerate() {
        if is_xray_profile(p) {
            xray_indices.push(idx);
        } else {
            fallback_indices.push(idx);
        }
    }

    if !xray_indices.is_empty() {
        if let Some(xray_exe) = find_xray_binary(data_dir) {
            let xray_profiles: Vec<&ServerProfile> =
                xray_indices.iter().map(|&i| targets[i]).collect();
            if let Some(measured) =
                runner::run_xray_urltest(data_dir, &xray_exe, &xray_profiles, &probe_url)
            {
                for (&orig_idx, rtt) in xray_indices.iter().zip(measured) {
                    rtts[orig_idx] = rtt;
                }
            } else {
                fallback_indices.extend(xray_indices);
            }
        } else {
            fallback_indices.extend(xray_indices);
        }
    }

    if !fallback_indices.is_empty() {
        measure::run_tcp_fallback(&targets, &fallback_indices, &mut rtts);
    }

    targets
        .iter()
        .zip(rtts)
        .map(|(p, rtt_ms)| PingResultDto { id: p.id.clone(), rtt_ms })
        .collect()
}

fn is_xray_profile(p: &ServerProfile) -> bool {
    !matches!(p.kind, ProxyKind::PqNative | ProxyKind::WireGuard | ProxyKind::Hysteria2)
}

fn load_probe_url(data_dir: &Path) -> ProbeUrl {
    std::fs::read_to_string(data_dir.join("ui_settings.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<UiSettingsDto>(&raw).ok())
        .map(|dto| ProbeUrl::parse(&dto.probe_url))
        .unwrap_or_default()
}

fn find_xray_binary(data_dir: &Path) -> Option<PathBuf> {
    let mut dirs = Vec::with_capacity(3);
    if let Some(exe_dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) {
        dirs.push(exe_dir.clone());
        #[cfg(debug_assertions)]
        {
            let dev_dist = exe_dir.join("../../../../dist");
            if dev_dist.is_dir() {
                dirs.push(dev_dist);
            }
        }
    }
    let core_dir = data_dir.join("core");
    if core_dir.is_dir() {
        dirs.push(core_dir);
    }
    for dir in &dirs {
        for name in DEFAULT_ALLOWED_BINARIES {
            let cand = dir.join(name);
            if cand.is_file() {
                if let Ok(ok) = verify_executable_path(&cand, &dirs, DEFAULT_ALLOWED_BINARIES) {
                    return Some(ok);
                }
            }
        }
    }
    None
}
