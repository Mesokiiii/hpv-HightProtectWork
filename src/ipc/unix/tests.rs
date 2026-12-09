//! Cross-platform unit tests and live Linux UDS + `SO_PEERCRED` loopback tests.

use core::mem::{align_of, size_of};
use std::path::{Path, PathBuf};

use crate::ipc::IpcError;

use super::abi::{
    format_unix_socket_path, sanitize_session_id, UCred, DEFAULT_SOCKET_MODE,
    MAX_UNIX_PATH_BYTES, SOL_SOCKET, SO_PEERCRED, UNIX_PATH_MAX,
};
use super::path_util::resolve_runtime_dir;
use super::peer_cred::{UnixPeerInfo, UnixPeerPolicy};
use super::server::UnixIpcConfig;

#[test]
fn ucred_abi_and_constants_match_linux_kernel() {
    assert_eq!(size_of::<UCred>(), 12);
    assert_eq!(align_of::<UCred>(), 4);
    assert_eq!(SOL_SOCKET, 1);
    assert_eq!(SO_PEERCRED, 17);
    assert_eq!(UNIX_PATH_MAX, 108);
    assert_eq!(MAX_UNIX_PATH_BYTES, 107);
}

#[test]
fn sanitize_session_id_and_path_length_cap() {
    assert_eq!(sanitize_session_id("daemon-01_A").unwrap(), "daemon-01_A");
    assert!(sanitize_session_id(&"a".repeat(48)).is_ok());
    assert!(sanitize_session_id("").is_err());
    assert!(sanitize_session_id(&"a".repeat(49)).is_err());
    assert!(sanitize_session_id("bad/slash").is_err());
    assert!(sanitize_session_id("..").is_err());
    assert!(sanitize_session_id("bad\0nul").is_err());
    assert!(sanitize_session_id("bad space").is_err());

    let p = format_unix_socket_path(Path::new("/run/new_hpw"), "sess-1").unwrap();
    assert_eq!(p, PathBuf::from("/run/new_hpw/newhpw-v1-sess-1.sock"));
    assert!(format_unix_socket_path(Path::new("rel/dir"), "sess-1").is_err());
    assert!(format_unix_socket_path(Path::new("/run/../etc"), "sess-1").is_err());

    // "/newhpw-v1-a.sock" is 17 bytes -> 90-byte dir yields exact 107-byte cap.
    let dir_90 = format!("/{}", "x".repeat(89));
    let exact = format_unix_socket_path(Path::new(&dir_90), "a").unwrap();
    assert_eq!(exact.to_str().unwrap().len(), 107);
    let dir_91 = format!("/{}", "x".repeat(90));
    assert!(format_unix_socket_path(Path::new(&dir_91), "a").is_err());
}

#[test]
fn resolve_runtime_dir_follows_xdg_root_and_uid_fallbacks() {
    assert_eq!(resolve_runtime_dir(Some("/run/user/1000"), 1000), PathBuf::from("/run/user/1000/new_hpw"));
    assert_eq!(resolve_runtime_dir(Some("/run/user/1000/"), 1000), PathBuf::from("/run/user/1000/new_hpw"));
    assert_eq!(resolve_runtime_dir(None, 0), PathBuf::from("/run/new_hpw"));
    assert_eq!(resolve_runtime_dir(None, 1000), PathBuf::from("/tmp/new_hpw-1000"));
    assert_eq!(resolve_runtime_dir(Some("../escape"), 1000), PathBuf::from("/tmp/new_hpw-1000"));
}

#[test]
fn peer_policy_enforces_uid_dir_deleted_and_sibling_boundaries() {
    let policy = UnixPeerPolicy::new(vec![1000, 0], vec![PathBuf::from("/opt/new_hpw")], true).unwrap();
    let ok_peer = UnixPeerInfo {
        pid: 4242, uid: 1000, gid: 1000, exe_path: Some(PathBuf::from("/opt/new_hpw/hpw-cli")),
    };
    assert_eq!(policy.verify_peer(&ok_peer), Ok(()));

    let root_peer = UnixPeerInfo { uid: 0, ..ok_peer.clone() };
    assert_eq!(policy.verify_peer(&root_peer), Ok(()));

    let bad_uid = UnixPeerInfo { uid: 1001, ..ok_peer.clone() };
    assert!(matches!(policy.verify_peer(&bad_uid), Err(IpcError::PeerRejected(_))));

    let bad_pid = UnixPeerInfo { pid: 0, ..ok_peer.clone() };
    assert!(matches!(policy.verify_peer(&bad_pid), Err(IpcError::PeerRejected(_))));

    let deleted = UnixPeerInfo { exe_path: Some(PathBuf::from("/opt/new_hpw/hpw-cli (deleted)")), ..ok_peer.clone() };
    assert!(matches!(policy.verify_peer(&deleted), Err(IpcError::PeerRejected(_))));

    let sibling = UnixPeerInfo { exe_path: Some(PathBuf::from("/opt/new_hpw_evil/hpw-cli")), ..ok_peer.clone() };
    assert!(matches!(policy.verify_peer(&sibling), Err(IpcError::PeerRejected(_))));

    let trav = UnixPeerInfo { exe_path: Some(PathBuf::from("/opt/new_hpw/../tmp/hpw")), ..ok_peer.clone() };
    assert!(matches!(policy.verify_peer(&trav), Err(IpcError::PeerRejected(_))));

    let missing_exe = UnixPeerInfo { exe_path: None, ..ok_peer.clone() };
    assert!(matches!(policy.verify_peer(&missing_exe), Err(IpcError::PeerRejected(_))));

    let uid_only = UnixPeerPolicy::new(vec![1000], vec![], false).unwrap();
    assert_eq!(uid_only.verify_peer(&missing_exe), Ok(()));

    let cfg = UnixIpcConfig::with_runtime_dir(Path::new("/run/new_hpw"), "unit-01", policy).unwrap();
    assert_eq!(cfg.socket_mode, DEFAULT_SOCKET_MODE);
    assert_eq!(cfg.socket_path, PathBuf::from("/run/new_hpw/newhpw-v1-unit-01.sock"));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_uds_loopback_peercred_anti_hijack_and_kmac_roundtrip() {
    use std::os::unix::fs::MetadataExt;
    use std::thread;

    use crate::ipc::commands::dispatch::{AuthenticatedDispatcher, CommandHandler};
    use crate::ipc::commands::schema::{IpcCommand, IpcResponse};
    use crate::ipc::wire::auth::IpcAuthToken;

    use super::abi::current_euid;
    use super::client::UnixIpcClient;
    use super::server::UnixIpcServer;

    struct PingHandler;
    impl CommandHandler for PingHandler {
        fn handle(&mut self, cmd: IpcCommand) -> IpcResponse {
            match cmd {
                IpcCommand::Ping => IpcResponse::Pong,
                _ => IpcResponse::Error { code: 400, message: "unexpected".into() },
            }
        }
    }

    let pid = std::process::id();
    let dir = PathBuf::from(format!("/tmp/newhpw-uds-test-{pid}"));
    let policy = UnixPeerPolicy::current_exe_dir().unwrap();
    let cfg = UnixIpcConfig::with_runtime_dir(&dir, format!("t-{pid}"), policy.clone()).unwrap();
    let sock_path = cfg.socket_path.clone();

    let server = UnixIpcServer::bind(cfg.clone()).unwrap();
    let mode = std::fs::symlink_metadata(&sock_path).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // Active socket MUST NOT be hijacked by a second bind!
    assert!(UnixIpcServer::bind(cfg).is_err());

    let token = IpcAuthToken([0x6Du8; 32]);
    let srv_tok = token.clone();
    let srv = thread::spawn(move || {
        let (mut stream, peer) = server.accept_verified().unwrap();
        assert_eq!(peer.pid, pid);
        assert_eq!(peer.uid, current_euid());
        assert!(peer.exe_path.is_some());
        let mut disp = AuthenticatedDispatcher::new(srv_tok);
        assert_eq!(disp.serve_one(&mut stream, &mut PingHandler).unwrap(), IpcCommand::Ping);
    });

    let (mut cli, srv_peer) = UnixIpcClient::connect_verified(&sock_path, token, &policy).unwrap();
    assert_eq!(srv_peer.pid, pid);
    assert_eq!(cli.send_command(&IpcCommand::Ping).unwrap(), IpcResponse::Pong);
    srv.join().unwrap();
    assert!(!sock_path.exists());
    let _ = std::fs::remove_dir(&dir);
}
