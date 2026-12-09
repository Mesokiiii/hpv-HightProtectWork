//! Ultra-fast O(L)/O(32)/O(128) routing engine and zero-copy GeoIP/GeoSite reader.

pub mod engine;
pub mod geodata;
pub mod trie;

#[cfg(test)]
mod tests;

pub use engine::{
    is_private_v4, is_private_v6, PerAppMatcher, PerAppMode, RouteAction, RouteContext,
    RoutingEngine,
};
pub use geodata::{
    list_geoip_codes, list_geosite_codes, load_geoip_country, load_geosite_category, GeoIpStats,
    GeoSiteStats, ProtoError, ProtoIter, ProtoVal, WireType,
};
pub use trie::{CidrTrieV4, CidrTrieV6, DomainTrie};
