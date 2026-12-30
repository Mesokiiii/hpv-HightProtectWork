//! Standalone Post-Quantum Hybrid Tunnel Server (`--serve`) and profile CLI executors.

use std::{io::{ErrorKind, Read, Write}, net::TcpListener, sync::{atomic::{AtomicUsize, Ordering}, Arc}, thread, time::Duration};

use super::args::CliCommand;
use super::hex_util::parse_hex_exact;
use crate::app::daemon::service::default_data_dir;
use crate::lowlevel::{memory::Zeroize, zeroize_bytes};
use crate::net::tunnel::{transport::{MuxCmd, MuxHeader, PqTunnelStream}, TunnelError};
use crate::storage::{config_gen::generate_xray_config_with_loglevel, ProfileStore};

const MAX_CONCURRENT_CONNS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(120);

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); } }

fn try_acquire_conn(active: &Arc<AtomicUsize>) -> Option<ConnGuard> {
    let mut cur = active.load(Ordering::Acquire);
    while cur < MAX_CONCURRENT_CONNS {
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ConnGuard(Arc::clone(active))),
            Err(next) => cur = next,
        }
    }
    None
}

/// Parses a 64-character hex string (optional `0x` prefix) into a 256-bit PSK.
pub fn parse_psk_hex(raw: &str) -> Result<[u8; 32], String> { parse_hex_exact::<32>(raw, "PSK") }

/// Serves multiplexed and raw padded echo frames on an established `PqTunnelStream`.
pub fn serve_pq_session<S: Read + Write>(tunnel: &mut PqTunnelStream<S>) -> Result<u64, TunnelError> {
    let mut frames = 0u64;
    loop {
        let raw = match tunnel.recv_padded() {
            Ok(data) => data,
            Err(TunnelError::UnexpectedEof) => break,
            Err(TunnelError::Io(e)) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted) => break,
            Err(err) => return Err(err),
        };
        match MuxHeader::decode_frame(&raw) {
            Ok((hdr, payload)) => match hdr.cmd {
                MuxCmd::KeepAlive => tunnel.send_mux(&MuxHeader::keep_alive(), &[])?,
                MuxCmd::Open | MuxCmd::Data => tunnel.send_mux(&hdr, payload)?,
                MuxCmd::Close => tunnel.send_mux(&MuxHeader::new(hdr.stream_id, MuxCmd::Close, 0)?, &[])?,
            },
            Err(_) => tunnel.send_padded(&raw)?,
        }
        tunnel.flush()?; frames = frames.saturating_add(1);
    }
    Ok(frames)
}

/// Runs a bounded Post-Quantum Hybrid Tunnel Server (`HPW_PSK` env fallback supported).
pub fn run_serve(bind_addr: &str, psk_arg: Option<&str>) -> i32 {
    let mut psk = match resolve_psk(psk_arg) { Ok(k) => k, Err(e) => { eprintln!("serve PSK error: {e}"); return 2; } };
    let listener = match TcpListener::bind(bind_addr) {
        Ok(l) => l,
        Err(e) => { zeroize_bytes(&mut psk); eprintln!("serve bind error on '{bind_addr}': {e}"); return 1; }
    };
    let local = listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| bind_addr.into());
    println!("[pq-server] listening on {local} (max_conns={MAX_CONCURRENT_CONNS}, idle={}s)", IDLE_READ_TIMEOUT.as_secs());
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else { eprintln!("[pq-server] accept error"); continue; };
        let Some(guard) = try_acquire_conn(&active) else { eprintln!("[pq-server] limit reached ({MAX_CONCURRENT_CONNS})"); continue; };
        let (peer, mut peer_psk) = (stream.peer_addr().ok(), psk);
        thread::spawn(move || {
            let _guard = guard;
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
            let hs = PqTunnelStream::accept_handshake(stream, &peer_psk);
            zeroize_bytes(&mut peer_psk);
            match hs {
                Ok(mut tunnel) => {
                    let _ = tunnel.inner().set_read_timeout(Some(IDLE_READ_TIMEOUT));
                    println!("[pq-server] peer {peer:?} authenticated (epoch={})", tunnel.tx_epoch());
                    if let Err(err) = serve_pq_session(&mut tunnel) { eprintln!("[pq-server] peer {peer:?} closed: {err}"); }
                }
                Err(err) => eprintln!("[pq-server] handshake rejected {peer:?}: {err}"),
            }
        });
    }
    zeroize_bytes(&mut psk);
    0
}

fn resolve_psk(psk_arg: Option<&str>) -> Result<[u8; 32], String> {
    if let Some(arg) = psk_arg {
        eprintln!("[pq-server] warning: PSK on argv is visible in process listings; prefer HPW_PSK env");
        return parse_psk_hex(arg);
    }
    let env_val = std::env::var("HPW_PSK").map_err(|_| "missing PSK (pass <psk_hex> or set HPW_PSK)".to_owned())?;
    let res = parse_psk_hex(&env_val);
    env_val.into_bytes().zeroize();
    res
}

/// Parses `<profile_id> [--socks-port <u16>] [--http-port <u16>] [--loglevel <level>]`.
pub fn parse_export_xray_args<I: Iterator<Item = String>>(args: &mut I) -> Result<CliCommand, String> {
    let (mut id, mut socks, mut http, mut lvl) = (None::<String>, 10808u16, 10809u16, String::from("warning"));
    while let Some(arg) = args.next() {
        if let Some(v) = arg.strip_prefix("--socks-port=") { socks = parse_port(v, "--socks-port")?; }
        else if let Some(v) = arg.strip_prefix("--http-port=") { http = parse_port(v, "--http-port")?; }
        else if let Some(v) = arg.strip_prefix("--loglevel=") { lvl = parse_lvl(v)?; }
        else {
            match arg.as_str() {
                "--socks-port" => socks = parse_port(&args.next().ok_or("option '--socks-port' requires a value")?, "--socks-port")?,
                "--http-port" => http = parse_port(&args.next().ok_or("option '--http-port' requires a value")?, "--http-port")?,
                "--loglevel" => lvl = parse_lvl(&args.next().ok_or("option '--loglevel' requires a value")?)?,
                s if s.starts_with('-') => return Err(format!("unknown option '{s}' for export-xray")),
                s if id.is_none() => id = Some(s.to_string()),
                s => return Err(format!("unexpected extra argument '{s}' for export-xray")),
            }
        }
    }
    let profile_id = id.filter(|s| !s.is_empty()).ok_or("export-xray requires a profile ID or name")?;
    if socks == http { return Err(format!("export-xray --socks-port and --http-port must differ (both {socks})")); }
    Ok(CliCommand::ExportXray { profile_id, socks_port: socks, http_port: http, loglevel: lvl })
}

fn parse_port(raw: &str, flag: &str) -> Result<u16, String> {
    let port: u16 = raw.parse().map_err(|_| format!("invalid {flag} port '{raw}' (expected 1..=65535)"))?;
    if port == 0 { Err(format!("{flag} port must be non-zero (1..=65535)")) } else { Ok(port) }
}

fn parse_lvl(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        lvl @ ("warning" | "info" | "debug" | "error" | "none") => Ok(lvl.to_string()),
        _ => Err(format!("invalid --loglevel '{raw}' (expected warning|info|debug|error|none)")),
    }
}

/// Prints sanitized `xray.json` configuration for a stored profile ID or display name.
pub fn run_export_xray(profile_id: &str, socks_port: u16, http_port: u16, loglevel: &str) -> i32 {
    let wal = default_data_dir().join("profiles.wal");
    if !wal.exists() { eprintln!("no profiles stored yet (missing {})", wal.display()); return 1; }
    let store = match ProfileStore::open(&wal) { Ok(s) => s, Err(e) => { eprintln!("export-xray store error: {e}"); return 1; } };
    let Some(profile) = store.find_by_tag(profile_id) else { eprintln!("profile '{profile_id}' not found"); return 1; };
    let mut settings = store.settings().clone();
    (settings.socks_port, settings.http_port) = (socks_port, http_port);
    match generate_xray_config_with_loglevel(profile, &settings, &[], loglevel) {
        Ok(json) => { println!("{json}"); 0 }
        Err(err) => { eprintln!("export-xray error: {err}"); 1 }
    }
}
