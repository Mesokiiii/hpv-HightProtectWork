//! Wire-compatible JSON encoding and decoding for [`IpcResponse::Status`].

use crate::ipc::wire::json_mini::JsonVal;
use crate::ipc::IpcError;

use super::response::{obj_resp, opt_to_json, IpcResponse};

/// Encodes [`IpcResponse::Status`] into a canonical `"status"` JSON object.
pub(super) fn status_to_json(resp: &IpcResponse) -> JsonVal {
    let IpcResponse::Status {
        connected,
        active_profile,
        tun_mode,
        kill_switch,
        kill_switch_desired,
        kill_switch_lockdown,
        system_proxy,
    } = resp
    else {
        unreachable!("status_to_json called on non-Status response");
    };
    obj_resp(
        "status",
        vec![
            ("connected".into(), JsonVal::Bool(*connected)),
            ("active_profile".into(), opt_to_json(active_profile)),
            ("tun_mode".into(), JsonVal::Bool(*tun_mode)),
            ("kill_switch".into(), JsonVal::Bool(*kill_switch)),
            ("kill_switch_desired".into(), JsonVal::Bool(*kill_switch_desired)),
            ("kill_switch_lockdown".into(), JsonVal::Bool(*kill_switch_lockdown)),
            ("system_proxy".into(), opt_to_json(system_proxy)),
        ],
    )
}

/// Decodes a `"status"` JSON object with wire-compatible defaults for older daemons:
/// `kill_switch_desired` defaults to `kill_switch`, and `kill_switch_lockdown` defaults to `false`.
pub(super) fn status_from_json(val: &JsonVal) -> Result<IpcResponse, IpcError> {
    let kill_switch = val.req_bool("kill_switch")?;
    Ok(IpcResponse::Status {
        connected: val.req_bool("connected")?,
        active_profile: val.opt_str("active_profile")?,
        tun_mode: val.req_bool("tun_mode")?,
        kill_switch,
        kill_switch_desired: val.opt_bool("kill_switch_desired")?.unwrap_or(kill_switch),
        kill_switch_lockdown: val.opt_bool("kill_switch_lockdown")?.unwrap_or(false),
        system_proxy: val.opt_str("system_proxy")?,
    })
}
