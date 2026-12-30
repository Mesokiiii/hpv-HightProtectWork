//! IPC wire-layer framing, compact JSON, per-frame KMAC256 auth, and handshake.

pub mod auth;
pub mod challenge;
pub mod codec;
pub mod json_mini;
mod json_num;
pub mod json_parse;
pub mod json_ser;
pub mod json_str;
pub mod session_key;
mod session_key_os;
mod session_key_rw;

pub use auth::{
    open_ipc_frame, seal_ipc_frame, sign_ipc_frame, sign_ipc_frame_dir, verify_ipc_frame,
    IpcAuthToken, AUTH_HEADER_LEN,
};
pub use challenge::{client_handshake, server_handshake, HandshakeIdentity};
pub use codec::{decode_frame, encode_frame, read_frame, write_frame, MAX_FRAME_LEN};
pub use json_mini::{
    parse_json, to_json_string, try_to_json_string, JsonVal, MAX_JSON_DEPTH, MAX_JSON_NODES,
};
pub use session_key::{
    default_ipc_key_dir, format_session_key_path, read_session_key, try_default_ipc_key_dir,
    SessionKeyFile,
};
