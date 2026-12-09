//! Sanitized Xray transport sub-settings (`ws`, `grpc`, `xhttp`, `httpupgrade`).

use crate::protocol::ServerProfile;
use crate::storage::config_gen::json_fmt::{push_kv_bool, push_kv_str, sanitize_field};
use crate::storage::config_gen::xray_xhttp_extra::append_xhttp_extra;
use crate::storage::StorageError;

/// Appends network-specific transport settings (`ws`, `grpc`, `xhttp`, `httpupgrade`).
pub(crate) fn append_transport_settings(
    out: &mut String,
    network: &str,
    p: &ServerProfile,
) -> Result<(), StorageError> {
    match network {
        "ws" => append_ws(out, p),
        "grpc" => append_grpc(out, p),
        "xhttp" => append_xhttp(out, p),
        "httpupgrade" => append_httpupgrade(out, p),
        _ => Ok(()),
    }
}

fn append_ws(out: &mut String, p: &ServerProfile) -> Result<(), StorageError> {
    let path = if p.path.is_empty() {
        "/"
    } else {
        sanitize_field(&p.path, "invalid ws path")?
    };
    out.push_str(",\"wsSettings\":{");
    push_kv_str(out, false, "path", path);
    if let Some(host) = p.get_extra("host") {
        let host = sanitize_field(host.trim(), "invalid ws host")?;
        if !host.is_empty() {
            out.push_str(",\"headers\":{");
            push_kv_str(out, false, "Host", host);
            out.push('}');
        }
    }
    out.push('}');
    Ok(())
}

fn append_grpc(out: &mut String, p: &ServerProfile) -> Result<(), StorageError> {
    let svc = p
        .get_extra("serviceName")
        .unwrap_or_else(|| p.path.trim_start_matches('/'));
    let svc = sanitize_field(svc.trim(), "invalid grpc serviceName")?;
    out.push_str(",\"grpcSettings\":{");
    push_kv_str(out, false, "serviceName", svc);
    if p.get_extra("mode").is_some_and(|v| v.trim().eq_ignore_ascii_case("multi"))
        || p.get_extra("multiMode").is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    {
        push_kv_bool(out, true, "multiMode", true);
    }
    if let Some(auth) = p.get_extra("authority") {
        let auth = sanitize_field(auth.trim(), "invalid grpc authority")?;
        if !auth.is_empty() {
            push_kv_str(out, true, "authority", auth);
        }
    }
    out.push('}');
    Ok(())
}

fn append_xhttp(out: &mut String, p: &ServerProfile) -> Result<(), StorageError> {
    let path = if p.path.is_empty() {
        "/"
    } else {
        sanitize_field(&p.path, "invalid xhttp path")?
    };
    out.push_str(",\"xhttpSettings\":{");
    push_kv_str(out, false, "path", path);
    if let Some(host) = p.get_extra("host") {
        let host = sanitize_field(host.trim(), "invalid xhttp host")?;
        if !host.is_empty() {
            push_kv_str(out, true, "host", host);
        }
    }
    if let Some(mode) = p.get_extra("mode") {
        let mode = sanitize_field(mode.trim(), "invalid xhttp mode")?;
        if !mode.is_empty() {
            push_kv_str(out, true, "mode", mode);
        }
    }
    append_xhttp_extra(out, p)?;
    out.push('}');
    Ok(())
}

fn append_httpupgrade(out: &mut String, p: &ServerProfile) -> Result<(), StorageError> {
    let path = if p.path.is_empty() {
        "/"
    } else {
        sanitize_field(&p.path, "invalid httpupgrade path")?
    };
    out.push_str(",\"httpupgradeSettings\":{");
    push_kv_str(out, false, "path", path);
    if let Some(host) = p.get_extra("host") {
        let host = sanitize_field(host.trim(), "invalid httpupgrade host")?;
        if !host.is_empty() {
            push_kv_str(out, true, "host", host);
        }
    }
    out.push('}');
    Ok(())
}
