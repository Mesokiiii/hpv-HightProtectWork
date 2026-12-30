//! Unified zero-allocation routing engine combining Per-App, Domain, CIDR, and LAN rules.

use std::net::IpAddr;

use crate::routing::geodata::geoip::load_geoip_country_with;
use crate::routing::geodata::geosite::load_geosite_category_with;
use crate::routing::geodata::{GeoIpStats, GeoSiteStats, ProtoError};
use crate::routing::trie::{CidrTrieV4, CidrTrieV6, DomainTrie};

use super::per_app::{PerAppMatcher, PerAppMode};
use super::rule::{is_private_v4, is_private_v6, parse_ip_target, unwrap_v4_mapped, RouteAction, RouteContext};

#[inline]
fn keep_block(slot: &mut RouteAction, incoming: RouteAction) {
    if *slot != RouteAction::Block { *slot = incoming; }
}

/// High-speed routing engine with deterministic rule precedence:
/// Per-App -> Domain Trie -> IPv4/IPv6 CIDR Tries -> Private LAN bypass -> Default action.
#[derive(Clone, Debug)]
pub struct RoutingEngine {
    per_app: PerAppMatcher,
    domains: DomainTrie<RouteAction>,
    cidr_v4: CidrTrieV4<RouteAction>,
    cidr_v6: CidrTrieV6<RouteAction>,
    bypass_lan: bool,
    default_action: RouteAction,
}

impl Default for RoutingEngine {
    fn default() -> Self { Self::new() }
}

impl RoutingEngine {
    /// Creates a `RoutingEngine` with `RouteAction::Proxy` default and LAN bypass enabled.
    pub fn new() -> Self { Self::with_default(RouteAction::Proxy) }

    /// Creates a `RoutingEngine` with a custom default action and LAN bypass enabled.
    pub fn with_default(default_action: RouteAction) -> Self {
        Self {
            per_app: PerAppMatcher::new(PerAppMode::AllProxy),
            domains: DomainTrie::new(),
            cidr_v4: CidrTrieV4::new(),
            cidr_v6: CidrTrieV6::new(),
            bypass_lan: true,
            default_action,
        }
    }

    #[inline] pub fn default_action(&self) -> RouteAction { self.default_action }
    #[inline] pub fn set_default_action(&mut self, action: RouteAction) { self.default_action = action; }
    #[inline] pub fn bypass_lan(&self) -> bool { self.bypass_lan }
    #[inline] pub fn set_bypass_lan(&mut self, enabled: bool) { self.bypass_lan = enabled; }
    #[inline] pub fn per_app(&self) -> &PerAppMatcher { &self.per_app }
    #[inline] pub fn per_app_mut(&mut self) -> &mut PerAppMatcher { &mut self.per_app }
    #[inline] pub fn domains(&self) -> &DomainTrie<RouteAction> { &self.domains }
    #[inline] pub fn domains_mut(&mut self) -> &mut DomainTrie<RouteAction> { &mut self.domains }
    #[inline] pub fn cidr_v4(&self) -> &CidrTrieV4<RouteAction> { &self.cidr_v4 }
    #[inline] pub fn cidr_v4_mut(&mut self) -> &mut CidrTrieV4<RouteAction> { &mut self.cidr_v4 }
    #[inline] pub fn cidr_v6(&self) -> &CidrTrieV6<RouteAction> { &self.cidr_v6 }
    #[inline] pub fn cidr_v6_mut(&mut self) -> &mut CidrTrieV6<RouteAction> { &mut self.cidr_v6 }

    #[inline] pub fn add_domain_suffix(&mut self, domain: &str, action: RouteAction) {
        self.domains.insert_suffix_with(domain, action, keep_block);
    }
    #[inline] pub fn add_domain_exact(&mut self, domain: &str, action: RouteAction) {
        self.domains.insert_exact_with(domain, action, keep_block);
    }
    #[inline] pub fn add_domain_keyword(&mut self, keyword: &str, action: RouteAction) {
        self.domains.insert_keyword_with(keyword, action, keep_block);
    }
    #[inline] pub fn add_cidr_v4(&mut self, ip: [u8; 4], prefix_len: u8, action: RouteAction) {
        self.cidr_v4.insert_with(u32::from_be_bytes(ip), prefix_len, action, keep_block);
    }
    #[inline] pub fn add_cidr_v6(&mut self, ip: [u8; 16], prefix_len: u8, action: RouteAction) {
        self.cidr_v6.insert_with(u128::from_be_bytes(ip), prefix_len, action, keep_block);
    }

    /// Streams a country's IPv4/IPv6 CIDRs from `geoip.dat` directly into the CIDR tries.
    pub fn load_geoip(&mut self, data: &[u8], country_code: &str, action: RouteAction) -> Result<GeoIpStats, ProtoError> {
        load_geoip_country_with(data, country_code, action, &mut self.cidr_v4, &mut self.cidr_v6, keep_block)
    }

    /// Streams a category's domains from `geosite.dat` directly into the domain trie.
    pub fn load_geosite(&mut self, data: &[u8], category_code: &str, action: RouteAction) -> Result<GeoSiteStats, ProtoError> {
        load_geosite_category_with(data, category_code, action, &mut self.domains, keep_block)
    }

    /// Decides the [`RouteAction`] for `ctx` with zero heap allocations.
    #[inline]
    pub fn decide(&self, ctx: &RouteContext<'_>) -> RouteAction {
        if let Some(proc_name) = ctx.process_name {
            if let Some(action) = self.per_app.decide(proc_name) { return action; }
        }
        if let Some(domain) = ctx.domain {
            if let Some(&action) = self.domains.match_domain(domain) { return action; }
        }
        let v4_opt = ctx.dst_ip_v4.or_else(|| ctx.dst_ip_v6.and_then(unwrap_v4_mapped));
        if let Some(ip4) = v4_opt {
            if let Some(&action) = self.cidr_v4.match_octets(ip4) { return action; }
        }
        if let Some(ip6) = ctx.dst_ip_v6 {
            if let Some(&action) = self.cidr_v6.match_octets(ip6) { return action; }
        }
        if self.bypass_lan && (v4_opt.map_or(false, is_private_v4) || ctx.dst_ip_v6.map_or(false, is_private_v6)) {
            return RouteAction::Direct;
        }
        self.default_action
    }

    /// Convenience helper for CLI/proxy target checks (`"google.com"`, `"1.1.1.1"`, `"[::1]"`).
    pub fn decide_target(&self, target: &str, dst_port: u16, proc_name: Option<&str>) -> RouteAction {
        let mut ctx = RouteContext { dst_port, process_name: proc_name, ..RouteContext::default() };
        match parse_ip_target(target) {
            Some(IpAddr::V4(v4)) => ctx.dst_ip_v4 = Some(v4.octets()),
            Some(IpAddr::V6(v6)) => ctx.dst_ip_v6 = Some(v6.octets()),
            None => ctx.domain = Some(target),
        }
        self.decide(&ctx)
    }
}
