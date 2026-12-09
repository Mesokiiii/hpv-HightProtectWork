//! Zero-dependency Linux `/proc/net/route` physical uplink gateway resolver.
//!
//! Parses the kernel's IPv4 FIB table in a single allocation-free scan (allocating only the
//! winning interface name) and excludes our own TUN device to find the true physical uplink.

use std::net::Ipv4Addr;

use crate::os::net::OsNetError;

/// Linux route flag: route is usable (`RTF_UP`).
pub const RTF_UP: u32 = 0x0001;
/// Linux route flag: destination is a gateway (`RTF_GATEWAY`).
pub const RTF_GATEWAY: u32 = 0x0002;

const RTF_UP_GATEWAY: u32 = RTF_UP | RTF_GATEWAY;

/// Resolved active Linux physical IPv4 default uplink gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxUplink {
    pub ifname: String,
    pub gateway_v4: [u8; 4],
    pub metric: u32,
}

impl LinuxUplink {
    /// Returns the resolved IPv4 gateway address as an [`Ipv4Addr`].
    #[inline]
    pub const fn gateway_addr(&self) -> Ipv4Addr {
        Ipv4Addr::new(
            self.gateway_v4[0],
            self.gateway_v4[1],
            self.gateway_v4[2],
            self.gateway_v4[3],
        )
    }
}

/// Parses Linux `/proc/net/route` content and selects the lowest-metric default IPv4 gateway.
///
/// Requires `Destination == 00000000`, `Mask == 00000000`, `(Flags & (RTF_UP | RTF_GATEWAY))
/// == (RTF_UP | RTF_GATEWAY)`, non-zero `Gateway`, and `Some(Iface) != exclude_ifname`.
/// Host-order 32-bit hex gateways are decoded via `to_ne_bytes()` (e.g. `0101A8C0` -> `192.168.1.1`).
pub fn parse_proc_net_route(text: &str, exclude_ifname: Option<&str>) -> Option<LinuxUplink> {
    let mut best: Option<(&str, [u8; 4], u32)> = None;

    for line in text.lines() {
        let mut cols = line.split_ascii_whitespace();
        let iface = match cols.next() {
            Some(s) if s != "Iface" => s,
            _ => continue,
        };
        if exclude_ifname == Some(iface) {
            continue;
        }
        let Some(dest_hex) = cols.next() else { continue };
        let Some(gw_hex) = cols.next() else { continue };
        let Some(flags_hex) = cols.next() else { continue };
        if cols.next().is_none() || cols.next().is_none() {
            continue;
        }
        let Some(metric_str) = cols.next() else { continue };
        let Some(mask_hex) = cols.next() else { continue };

        let (Some(dest), Some(mask)) = (parse_hex_u32(dest_hex), parse_hex_u32(mask_hex)) else {
            continue;
        };
        if dest != 0 || mask != 0 {
            continue;
        }
        let Some(flags) = parse_hex_u32(flags_hex) else { continue };
        if (flags & RTF_UP_GATEWAY) != RTF_UP_GATEWAY {
            continue;
        }
        let Some(gw_raw) = parse_hex_u32(gw_hex) else { continue };
        if gw_raw == 0 {
            continue;
        }
        let Ok(metric) = metric_str.parse::<u32>() else { continue };
        let gateway_v4 = gw_raw.to_ne_bytes();

        if best.map_or(true, |(_, _, best_metric)| metric < best_metric) {
            best = Some((iface, gateway_v4, metric));
        }
    }

    best.map(|(ifname, gateway_v4, metric)| LinuxUplink {
        ifname: ifname.to_owned(),
        gateway_v4,
        metric,
    })
}

/// Reads `/proc/net/route` on Linux and resolves the lowest-metric active default physical uplink.
///
/// Returns [`OsNetError::InvalidState`] when offline (no valid default gateway found), or
/// [`OsNetError::UnsupportedPlatform`] on non-Linux platforms.
#[cfg(target_os = "linux")]
pub fn detect_physical_uplink(exclude_ifname: Option<&str>) -> Result<LinuxUplink, OsNetError> {
    let text = std::fs::read_to_string("/proc/net/route")
        .map_err(|e| OsNetError::io("read /proc/net/route", e))?;
    parse_proc_net_route(&text, exclude_ifname)
        .ok_or(OsNetError::InvalidState("no active default uplink gateway"))
}

/// Non-Linux stub returning [`OsNetError::UnsupportedPlatform`].
#[cfg(not(target_os = "linux"))]
pub fn detect_physical_uplink(_exclude_ifname: Option<&str>) -> Result<LinuxUplink, OsNetError> {
    Err(OsNetError::UnsupportedPlatform)
}

#[inline]
fn parse_hex_u32(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 8 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}
