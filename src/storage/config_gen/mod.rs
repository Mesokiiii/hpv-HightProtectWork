//! Sanitized Xray JSON configuration generation and verified external core supervision.

mod json_fmt;
pub mod supervisor;
mod supervisor_io;
mod supervisor_job;
pub mod verify;
pub mod xray_balancer;
mod xray_extra_opts;
pub mod xray_json;
pub mod xray_options;
mod xray_outbound;
mod xray_raw_checks;
mod xray_raw_guard;
mod xray_raw_obs;
mod xray_raw_parts;
pub mod xray_raw_sanitize;
mod xray_stream;
pub mod xray_telegram;
mod xray_transport;
pub mod xray_tun;
pub mod xray_tun_bind;
mod xray_xhttp_extra;
#[cfg(test)]
mod tests_security;

pub use supervisor::{CoreSupervisor, SupervisorConfig};
pub use verify::{
    compute_file_sha3_512, verify_core_binary, verify_executable_path, DEFAULT_ALLOWED_BINARIES,
};
pub use xray_balancer::{
    generate_balanced_xray_config, BalancerRule, BalancerStrategy, LeastLoadCost,
    LeastLoadSettings, ObservatorySpec,
};
pub use xray_json::{
    generate_xray_config, generate_xray_config_with_hints, generate_xray_config_with_loglevel,
    generate_xray_config_with_options, XrayExtraOptions,
};
pub use xray_options::XrayRuntimeHints;
pub use xray_raw_sanitize::{sanitize_xray_json_profile, sanitize_xray_json_with_hints};
pub use xray_telegram::{ProxyTarget, TELEGRAM_CIDRS, TELEGRAM_DOMAINS};
pub use xray_tun::generate_tun_gateway_config;
pub use xray_tun_bind::apply_runtime_hints_to_json;
