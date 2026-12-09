//! Background VPN daemon controller, telemetry, and authenticated IPC service lifecycle.

mod ab_switch;
mod burst;
mod connect_pipe;
mod connect_tun;
pub mod controller;
mod handler;
mod handler_ext;
pub mod secret_redact;
pub mod service;
pub mod stats;
mod sub_failover;
mod sub_import;
mod tun_gateway;
mod xray_launch;

#[cfg(test)]
mod tests;
