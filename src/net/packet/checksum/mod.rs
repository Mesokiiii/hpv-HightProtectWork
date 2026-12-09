//! SWAR RFC 1071 checksum engine and RFC 1624 incremental NAT deltas.

pub mod rfc1071;
pub mod swar_sum;

pub use rfc1071::{
    finish_checksum, finish_udp_checksum, incremental_update_u16, incremental_update_u32,
    incremental_update_udp_u16, incremental_update_udp_u32, internet_checksum,
    ipv4_pseudo_checksum, ipv6_pseudo_checksum,
};
pub use swar_sum::{adc_u64, checksum_accumulate_u64, fold_u32_to_u16, fold_u64_to_u16};
