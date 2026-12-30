//! Peer executable path verification, SDDL ACL, and live Named Pipe loopback tests.

use crate::ipc::pipe::peer_verify::{normalize_win_path, AllowedPeerPolicy};
use crate::ipc::pipe::win_acl::format_pipe_name;

#[test]
fn peer_path_policy_rejects_basename_traversal_and_sibling_prefix() {
    assert!(AllowedPeerPolicy::from_prefix("happ.exe").is_err());
    assert!(AllowedPeerPolicy::from_prefix(r"\\server\share\bin").is_err());
    assert!(normalize_win_path(r"C:\App\..\Evil\x.exe").is_err());
    assert!(format_pipe_name("../escape").is_err());
    assert!(format_pipe_name("").is_err());
    assert_eq!(
        format_pipe_name("sess-01").unwrap(),
        r"\\.\pipe\newhpw-v1-sess-01"
    );

    let policy = AllowedPeerPolicy::from_prefix(r"C:\Program Files\new_hpw").unwrap();
    assert!(policy
        .verify_path(r"\\?\C:\Program Files\new_hpw\newhpw-cli.exe")
        .is_ok());
    assert!(policy
        .verify_path(r"C:\Program Files\new_hpw_evil\newhpw-cli.exe")
        .is_err());
    assert!(policy.verify_path(r"C:\Temp\happ.exe").is_err());
    assert!(normalize_win_path(r"C:\App\foo.exe.").is_err());
    assert!(normalize_win_path(r"C:\App\foo.exe ").is_err());
    assert!(normalize_win_path(r"C:\App\foo.exe:stream").is_err());
    assert!(AllowedPeerPolicy::exact_siblings_in_dir(r"C:\App", &["hpw-ui.exe."]).is_err());
    assert!(AllowedPeerPolicy::exact_siblings_in_dir(r"C:\App", &["hpw-ui.exe "]).is_err());
}

#[cfg(windows)]
#[test]
fn peer_verify_self_pid_and_sddl_acl() {
    use crate::ipc::pipe::peer_verify::verify_pid_peer;
    use crate::ipc::pipe::win_acl::build_per_session_sddl;

    let pid = std::process::id();
    let self_policy = AllowedPeerPolicy::current_exe_dir().unwrap();
    let info = verify_pid_peer(pid, &self_policy).unwrap();
    assert_eq!(info.pid, pid);
    assert!(!info.exe_path.is_empty());

    let wrong_policy = AllowedPeerPolicy::from_prefix(r"Z:\NonExistent\Dir").unwrap();
    assert!(verify_pid_peer(pid, &wrong_policy).is_err());

    let sddl = build_per_session_sddl().unwrap();
    assert!(sddl.starts_with("D:P(A;;GA;;;SY)(A;;0x0012019B;;;S-1-"));
    assert!(sddl.ends_with("S:(ML;;NWNR;;;ME)"));
}

#[cfg(windows)]
#[test]
fn windows_named_pipe_authenticated_loopback_with_peer_verify() {
    use std::thread;

    use crate::ipc::commands::dispatch::{AuthenticatedDispatcher, CommandHandler};
    use crate::ipc::commands::schema::{IpcCommand, IpcResponse};
    use crate::ipc::pipe::server::{NamedPipeServer, PipeServerConfig};
    use crate::ipc::pipe::IpcClient;
    use crate::ipc::wire::auth::IpcAuthToken;

    struct PingOnly;
    impl CommandHandler for PingOnly {
        fn handle(&mut self, cmd: IpcCommand) -> IpcResponse {
            match cmd {
                IpcCommand::Ping => IpcResponse::Pong,
                _ => IpcResponse::Error { code: 400, message: "unexpected".into() },
            }
        }
    }

    let session = format!("unit-{}", std::process::id());
    let policy = AllowedPeerPolicy::current_exe_dir().unwrap();
    let mut server = NamedPipeServer::bind(PipeServerConfig::new(&session, policy)).unwrap();
    let token = IpcAuthToken([0x3Cu8; 32]);
    let srv_tok = token.clone();

    let srv = thread::spawn(move || {
        let (mut stream, peer) = server.accept_verified().unwrap();
        assert_eq!(peer.pid, std::process::id());
        let mut disp = AuthenticatedDispatcher::new(srv_tok);
        let cmd = disp.serve_one(&mut stream, &mut PingOnly).unwrap();
        assert_eq!(cmd, IpcCommand::Ping);
    });

    let mut cli = IpcClient::connect_named_pipe(&session, token).unwrap();
    assert_eq!(cli.call(&IpcCommand::Ping).unwrap(), IpcResponse::Pong);
    srv.join().unwrap();
}
