//! IPC v2 extended command JSON encoding, decoding, and URI field validation.

use crate::ipc::wire::json_mini::JsonVal;
use crate::ipc::IpcError;

use super::schema::{obj_cmd, IpcCommand};
use super::schema_validate::{has_unsafe_ctrl, validate_field, validate_id_field};

/// Maximum permitted byte length for imported proxy URIs (`ImportUri`).
pub const MAX_URI_LEN: usize = 8192;

/// Validates a URI string field (`1..=8192` bytes, no control/C1/bidi characters).
pub fn validate_uri_field(name: &str, s: &str) -> Result<String, IpcError> {
    if s.is_empty() || s.len() > MAX_URI_LEN {
        return Err(IpcError::InvalidSchema(format!(
            "field '{name}' length must be 1..={MAX_URI_LEN}"
        )));
    }
    if has_unsafe_ctrl(s) {
        return Err(IpcError::InvalidSchema(format!(
            "field '{name}' contains control or bidi chars"
        )));
    }
    Ok(s.to_owned())
}

/// Encodes IPC v2 [`IpcCommand`] extension variants into canonical [`JsonVal`].
pub(super) fn v2_cmd_to_json(cmd: &IpcCommand) -> JsonVal {
    match cmd {
        IpcCommand::ListProfiles => obj_cmd("list_profiles", Vec::new()),
        IpcCommand::ImportUri { uri } => {
            obj_cmd("import_uri", vec![("uri".into(), JsonVal::Str(uri.clone()))])
        }
        IpcCommand::DeleteProfile { profile_id } => obj_cmd(
            "delete_profile",
            vec![("profile_id".into(), JsonVal::Str(profile_id.clone()))],
        ),
        IpcCommand::NetHeal { dry_run } => {
            obj_cmd("net_heal", vec![("dry_run".into(), JsonVal::Bool(*dry_run))])
        }
        IpcCommand::ListThemes => obj_cmd("list_themes", Vec::new()),
        IpcCommand::SetActiveTheme { theme_id } => obj_cmd(
            "set_active_theme",
            vec![("theme_id".into(), JsonVal::Str(theme_id.clone()))],
        ),
        IpcCommand::UpdateStatus => obj_cmd("update_status", Vec::new()),
        IpcCommand::ListSubscriptions => obj_cmd("list_subscriptions", Vec::new()),
        IpcCommand::ImportSub { url, hwid } => {
            let hwid_val = hwid.as_ref().map_or(JsonVal::Null, |s| JsonVal::Str(s.clone()));
            obj_cmd(
                "import_sub",
                vec![("url".into(), JsonVal::Str(url.clone())), ("hwid".into(), hwid_val)],
            )
        }
        _ => unreachable!("non-v2 command passed to v2_cmd_to_json"),
    }
}

/// Decodes IPC v2 [`IpcCommand`] extension variants from a parsed [`JsonVal`].
pub(super) fn v2_cmd_from_json(cmd: &str, val: &JsonVal) -> Result<IpcCommand, IpcError> {
    match cmd {
        "list_profiles" => Ok(IpcCommand::ListProfiles),
        "import_uri" => Ok(IpcCommand::ImportUri {
            uri: validate_uri_field("uri", val.req_str("uri")?)?,
        }),
        "delete_profile" => Ok(IpcCommand::DeleteProfile {
            profile_id: validate_id_field("profile_id", val.req_str("profile_id")?)?,
        }),
        "net_heal" => Ok(IpcCommand::NetHeal {
            dry_run: val.req_bool("dry_run")?,
        }),
        "list_themes" => Ok(IpcCommand::ListThemes),
        "set_active_theme" => Ok(IpcCommand::SetActiveTheme {
            theme_id: validate_id_field("theme_id", val.req_str("theme_id")?)?,
        }),
        "update_status" => Ok(IpcCommand::UpdateStatus),
        "list_subscriptions" => Ok(IpcCommand::ListSubscriptions),
        "import_sub" => {
            let url = validate_uri_field("url", val.req_str("url")?)?;
            let hwid = match val.opt_str("hwid")? {
                Some(s) => Some(validate_field("hwid", &s)?),
                None => None,
            };
            Ok(IpcCommand::ImportSub { url, hwid })
        }
        other => Err(IpcError::InvalidSchema(format!("unknown cmd '{other}'"))),
    }
}
