//! CLI command parsing, microbenchmarks, formatting, and top-level dispatch.

pub mod args;
pub mod bench;
pub mod commands;
pub mod format;
pub mod heal_cmd;
mod hex_util;
pub mod linux_cmd;
pub mod partner_cmd;
pub mod partner_ops;
mod partner_pack;
pub mod release_cmd;
mod release_lock;
pub mod release_ops;
pub mod server_cmd;
pub mod sub_cmd;
pub mod zip_store;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_security;
