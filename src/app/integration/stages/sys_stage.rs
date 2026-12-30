//! Integration self-test stage 3: Win32/OS + IOCP Runtime + Protocol + Routing + IPC + WAL + Updater.

use std::net::{IpAddr, Ipv4Addr};

use crate::app::daemon::controller::DaemonController;
use crate::app::daemon::service::DaemonService;
use crate::app::integration::wiring::{run_stage, StageResult};
use crate::crypto::signatures::HybridSigningKey;
use crate::ipc::commands::{IpcCommand, IpcResponse};
use crate::ipc::pipe::IpcClient;
use crate::os::net::proxy::{ProxyGuard, ProxySnapshot};
use crate::os::net::wfp::{KillSwitch, KillSwitchConfig};
use crate::os::win32::{fill_random, LockedSecret};
use crate::protocol::parse_proxy_uri;
use crate::routing::{RouteAction, RoutingEngine};
use crate::runtime::iocp::{CompletionPort, IoContext, IoOp};
use crate::runtime::pool::BufferPool;
use crate::storage::{generate_xray_config, AppSettings, ProfileStore};
use crate::updater::manifest::{
    compute_asset_digests, sign_manifest, verify_asset_bytes, verify_manifest, ReleaseAsset,
    ReleaseManifest, SemVer,
};

/// Runs all OS, runtime, protocol, routing, IPC, storage, and updater self-tests (zero host mutations).
pub fn run_all(out: &mut Vec<StageResult>) -> Result<(), String> {
    out.push(run_stage("08-09.OS (CSPRNG+WFP+ProxyDry)", check_os_and_net)?);
    out.push(run_stage("10.Runtime (IOCP+BufPool)", check_runtime)?);
    out.push(run_stage("15-16.Protocol+Routing (Trie)", check_protocol_and_routing)?);
    out.push(run_stage("17-18.AuthIPC+WAL+XrayGen", check_ipc_and_storage)?);
    out.push(run_stage("19.Updater (PQ Hybrid Sign)", check_updater)?);
    Ok(())
}

fn check_os_and_net() -> Result<String, String> {
    let mut rnd = [0u8; 32];
    fill_random(&mut rnd).map_err(|e| e.to_string())?;
    let secret = LockedSecret::new(rnd);
    if secret.as_bytes() == &[0u8; 32] {
        return Err("OS CSPRNG returned all zeros".into());
    }
    let mut ks = KillSwitch::new_dry_run();
    let cfg = KillSwitchConfig::new(1, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]).with_dry_run(true);
    let n = ks.arm(&cfg).map_err(|e| e.to_string())?;
    ks.disarm().map_err(|e| e.to_string())?;
    let mut guard = ProxyGuard::new_dry_run(ProxySnapshot::direct());
    guard.enable_http_proxy("127.0.0.1:10809", "").map_err(|e| e.to_string())?;
    guard.restore_original().map_err(|e| e.to_string())?;
    Ok(format!("BCryptGenRandom + LockedSecret + WFP({n} rules dry) + ProxyGuard OK"))
}

fn check_runtime() -> Result<String, String> {
    let mut pool: BufferPool<8> = BufferPool::new();
    let id = pool.alloc_with_slice(b"iocp-buf").ok_or("BufferPool alloc failed")?;
    if pool.get(id).map(|b| b.as_slice()) != Some(b"iocp-buf".as_slice()) {
        return Err("BufferPool read mismatch".into());
    }
    pool.free(id);
    let port = CompletionPort::new().map_err(|e| e.to_string())?;
    let mut ctx = IoContext::new(42, IoOp::Read, id, 0xCAFE);
    // SAFETY: `ctx` stays pinned on this stack frame until dequeued by `poll` on the next line.
    unsafe { port.post(64, 7, &mut ctx) }.map_err(|e| e.to_string())?;
    let ev = port.poll(500).map_err(|e| e.to_string())?.ok_or("IOCP poll timeout")?;
    if ev.conn_id != 42 || ev.bytes != 64 {
        return Err("IOCP completion event mismatch".into());
    }
    Ok("O(1) CompletionPort + IoContext offset-0 + BufferPool OK".into())
}

fn check_protocol_and_routing() -> Result<String, String> {
    let uri = "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=reality&sni=example.com&pbk=abc&sid=01#Node1";
    let p = parse_proxy_uri(uri).map_err(|e| e.to_string())?;
    let mut router = RoutingEngine::new();
    router.add_domain_suffix("blocked.test", RouteAction::Block);
    router.add_domain_suffix("direct.test", RouteAction::Direct);
    if router.decide_target("sub.blocked.test", 443, None) != RouteAction::Block
        || router.decide_target("api.direct.test", 443, None) != RouteAction::Direct
        || router.decide_target("192.168.1.10", 80, None) != RouteAction::Direct
    {
        return Err("RoutingEngine precedence mismatch".into());
    }
    Ok(format!("VLESS({}) + DomainTrie + LAN bypass OK", p.name))
}

fn check_ipc_and_storage() -> Result<String, String> {
    let tmp = std::env::temp_dir().join(format!("newhpw_e2e_{}.wal", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let store = ProfileStore::open(&tmp).map_err(|e| e.to_string())?;
    let mut ctrl = DaemonController::new_with_store(store, true);
    let prof = ctrl.import_uri("vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=reality&sni=a.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA#S1")?;
    let cfg_json = generate_xray_config(&prof, &AppSettings::default(), &[]).map_err(|e| e.to_string())?;
    if !cfg_json.contains("\"realitySettings\"") {
        return Err("Xray config missing realitySettings".into());
    }
    let mut svc = DaemonService::new(ctrl, "e2e-mem")?;
    let token = svc.auth_token().clone();
    let (cli_end, mut srv_end) = DaemonService::memory_pair();
    let t = std::thread::spawn(move || svc.serve_stream(&mut srv_end));
    let mut client = IpcClient::connect_memory(cli_end, token);
    let pong = client.call(&IpcCommand::Ping).map_err(|e| e.to_string())?;
    let _ = client.call(&IpcCommand::Shutdown).map_err(|e| e.to_string())?;
    let _ = t.join();
    let _ = std::fs::remove_file(&tmp);
    if pong != IpcResponse::Pong {
        return Err("IPC Ping did not return Pong".into());
    }
    Ok("KMAC256 Auth IPC + WAL ProfileStore + Xray JSON OK".into())
}

fn check_updater() -> Result<String, String> {
    let sk = HybridSigningKey::from_seed(&[0x99u8; 32]);
    let vk = sk.verifying_key();
    let payload = b"new_hpw-release-binary-bytes";
    let (sha3_512, blake3) = compute_asset_digests(payload);
    let asset = ReleaseAsset {
        name: "new_hpw.exe".into(),
        url: "https://github.com/XTLS/Xray-core/releases/download/v1.0.0/new_hpw.exe".into(),
        size: payload.len() as u64,
        sha3_512,
        blake3,
    };
    let manifest = ReleaseManifest {
        version: SemVer(0, 2, 0),
        channel: "stable".into(),
        timestamp: 1_700_000_000,
        assets: vec![asset.clone()],
        min_version: SemVer(0, 1, 0),
    };
    let (raw, sig) = sign_manifest(&manifest, &sk).map_err(|e| e.to_string())?;
    let verified = verify_manifest(&raw, &sig, &vk, SemVer(0, 1, 0)).map_err(|e| e.to_string())?;
    verify_asset_bytes(payload, &verified.assets[0]).map_err(|e| e.to_string())?;
    Ok("Ed25519+WOTS+ Manifest + SHA3-512+BLAKE3 Asset OK".into())
}
