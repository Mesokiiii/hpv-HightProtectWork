//! Sanitized Xray JSON configuration generation and verified external core supervision.

mod json_fmt;
pub mod supervisor;
mod supervisor_io;
pub mod verify;
pub mod xray_balancer;
pub mod xray_json;
mod xray_outbound;
mod xray_raw_guard;
mod xray_raw_parts;
pub mod xray_raw_sanitize;
mod xray_stream;
mod xray_transport;
pub mod xray_tun;
mod xray_xhttp_extra;

pub use supervisor::{CoreSupervisor, SupervisorConfig};
pub use verify::{
    compute_file_sha3_512, verify_core_binary, verify_executable_path, DEFAULT_ALLOWED_BINARIES,
};
pub use xray_balancer::{
    generate_balanced_xray_config, BalancerRule, BalancerStrategy, LeastLoadCost,
    LeastLoadSettings, ObservatorySpec,
};
pub use xray_json::{generate_xray_config, generate_xray_config_with_loglevel};
pub use xray_raw_sanitize::sanitize_xray_json_profile;
pub use xray_tun::generate_tun_gateway_config;
