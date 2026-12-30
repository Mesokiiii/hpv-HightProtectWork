//! Cross-platform Linux deployment generators (`--systemd-unit` and `--nft-killswitch`).

use std::net::{IpAddr, SocketAddr};

use super::args::CliCommand;
use crate::os::net::linux::nftables::{render_nft_apply_script, NftKillSwitchConfig};
use crate::os::net::linux::systemd::{render_hpwd_unit, render_pq_server_unit, SystemdUnitConfig};

/// Default Linux TUN interface name used by `--nft-killswitch` when `--tun` is omitted.
pub const DEFAULT_LINUX_TUN_IFNAME: &str = "hpw0";

/// Parses optional `[hpwd|server]` argument for `--systemd-unit`.
pub fn parse_systemd_unit_args<I: Iterator<Item = String>>(args: &mut I) -> Result<CliCommand, String> {
    let target = match args.next() {
        None => "hpwd".to_string(),
        Some(t) if t == "hpwd" || t == "server" => t,
        Some(other) => return Err(format!("systemd-unit expects 'hpwd' or 'server', got '{other}'")),
    };
    if let Some(extra) = args.next() {
        return Err(format!("unexpected extra argument '{extra}' for systemd-unit"));
    }
    Ok(CliCommand::SystemdUnit { target })
}

/// Parses `<server_ip:port> [--tun <ifname>] [--udp] [--no-lan] [--no-dhcp]`.
pub fn parse_nft_killswitch_args<I: Iterator<Item = String>>(args: &mut I) -> Result<CliCommand, String> {
    let mut server_endpoint: Option<String> = None;
    let mut tun_ifname = DEFAULT_LINUX_TUN_IFNAME.to_string();
    let (mut udp, mut no_lan, mut no_dhcp) = (false, false, false);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--udp" => udp = true,
            "--no-lan" => no_lan = true,
            "--no-dhcp" => no_dhcp = true,
            "--tun" => {
                let val = args.next().ok_or_else(|| "option '--tun' requires an <ifname> value".to_string())?;
                if val.is_empty() { return Err("option '--tun' interface name cannot be empty".to_string()); }
                tun_ifname = val;
            }
            other => {
                if let Some(val) = other.strip_prefix("--tun=") {
                    if val.is_empty() { return Err("option '--tun' interface name cannot be empty".to_string()); }
                    tun_ifname = val.to_string();
                } else if other.starts_with('-') {
                    return Err(format!("unknown option '{other}' for nft-killswitch"));
                } else if server_endpoint.is_none() {
                    server_endpoint = Some(other.to_string());
                } else {
                    return Err(format!("unexpected extra argument '{other}' for nft-killswitch"));
                }
            }
        }
    }

    let endpoint = server_endpoint.ok_or_else(|| {
        "nft-killswitch requires <server_ip:port> [--tun <ifname>] [--udp] [--no-lan] [--no-dhcp]".to_string()
    })?;
    parse_ip_port(&endpoint)?;
    Ok(CliCommand::NftKillSwitch { server_endpoint: endpoint, tun_ifname, udp, no_lan, no_dhcp })
}

/// Parses an explicit IPv4 `a.b.c.d:port` or IPv6 `[addr]:port` endpoint with non-zero port.
pub fn parse_ip_port(endpoint: &str) -> Result<(IpAddr, u16), String> {
    let addr: SocketAddr = endpoint.parse().map_err(|_| {
        format!("invalid <server_ip:port> '{endpoint}' (expected IPv4 ip:port or IPv6 [ip]:port)")
    })?;
    if addr.port() == 0 {
        return Err("nft-killswitch server port must be non-zero (1..=65535)".to_string());
    }
    Ok((addr.ip(), addr.port()))
}

/// Renders a hardened `systemd` unit file for `hpwd` or `server`.
pub fn render_systemd_unit_cli(target: &str) -> Result<String, String> {
    match target {
        "hpwd" => {
            let cfg = SystemdUnitConfig {
                exec_path: "/usr/local/bin/hpwd".to_string(),
                data_dir: "/var/lib/new_hpw".to_string(),
                session_id: "hpwd".to_string(),
                user: None,
                listen_addr: None,
                psk_env_file: None,
            };
            render_hpwd_unit(&cfg).map_err(|e| e.to_string())
        }
        "server" => {
            let cfg = SystemdUnitConfig {
                exec_path: "/usr/local/bin/new_hpw".to_string(),
                data_dir: "/var/lib/new_hpw".to_string(),
                session_id: "server".to_string(),
                user: None,
                listen_addr: Some("0.0.0.0:443".to_string()),
                psk_env_file: Some("/etc/new_hpw/server.env".to_string()),
            };
            let mut unit = render_pq_server_unit(&cfg).map_err(|e| e.to_string())?;
            unit.insert_str(0, "# Configure HPW_PSK=<64-hex> in /etc/new_hpw/server.env (chmod 0600)\n");
            Ok(unit)
        }
        other => Err(format!("unknown systemd-unit target '{other}' (expected 'hpwd' or 'server')")),
    }
}

/// Renders an atomic `nftables` anti-leak Kill-Switch ruleset for `endpoint` and `tun_ifname`.
pub fn render_nft_killswitch_cli(
    endpoint: &str, tun_ifname: &str, udp: bool, no_lan: bool, no_dhcp: bool,
) -> Result<String, String> {
    let (server_ip, server_port) = parse_ip_port(endpoint)?;
    let cfg = NftKillSwitchConfig {
        tun_ifname: tun_ifname.to_string(),
        server_ip,
        server_port,
        server_proto_udp: udp,
        allow_lan: !no_lan,
        allow_dhcp: !no_dhcp,
        allow_dns_on_tun: true,
    };
    render_nft_apply_script(&cfg).map_err(|e| e.to_string())
}

/// Executes `--systemd-unit [hpwd|server]` and writes the unit file to stdout.
pub fn run_systemd_unit(target: &str) -> i32 {
    match render_systemd_unit_cli(target) {
        Ok(unit) => { print!("{unit}"); 0 }
        Err(err) => { eprintln!("systemd-unit error: {err}"); 1 }
    }
}

/// Executes `--nft-killswitch` and prints the generated nftables ruleset.
pub fn run_nft_killswitch(endpoint: &str, tun_ifname: &str, udp: bool, no_lan: bool, no_dhcp: bool) -> i32 {
    match render_nft_killswitch_cli(endpoint, tun_ifname, udp, no_lan, no_dhcp) {
        Ok(script) => { print!("{script}"); 0 }
        Err(err) => { eprintln!("nft-killswitch error: {err}"); 1 }
    }
}
