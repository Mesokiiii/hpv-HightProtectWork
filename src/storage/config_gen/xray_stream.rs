//! Sanitized Xray `streamSettings` builder (Reality, strict TLS, and transports).

use crate::protocol::{ProxyKind, ServerProfile};
use crate::storage::config_gen::json_fmt::{
    push_kv_bool, push_kv_str, push_kv_str_array, sanitize_field,
};
use crate::storage::config_gen::xray_transport::append_transport_settings;
use crate::storage::StorageError;

/// Appends `"streamSettings":{...}` onto `out` for `profile`.
///
/// Never emits `allowInsecure: true` or arbitrary command/socket hooks.
pub(crate) fn append_stream_settings(
    out: &mut String,
    profile: &ServerProfile,
) -> Result<(), StorageError> {
    let network = normalize_network(&profile.network)?;
    let security = normalize_security(&profile.security, profile.kind)?;

    out.push_str(",\"streamSettings\":{");
    push_kv_str(out, false, "network", network);
    push_kv_str(out, true, "security", security);

    match security {
        "reality" => append_reality_settings(out, profile)?,
        "tls" => append_tls_settings(out, profile)?,
        _ => {}
    }

    append_transport_settings(out, network, profile)?;
    out.push('}');
    Ok(())
}

fn normalize_network(raw: &str) -> Result<&'static str, StorageError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => Ok("tcp"),
        "ws" | "websocket" => Ok("ws"),
        "grpc" => Ok("grpc"),
        "xhttp" | "splithttp" => Ok("xhttp"),
        "httpupgrade" => Ok("httpupgrade"),
        _ => Err(StorageError::InvalidFormat("unsupported xray transport network")),
    }
}

fn normalize_security(raw: &str, kind: ProxyKind) -> Result<&'static str, StorageError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "reality" => Ok("reality"),
        "tls" => Ok("tls"),
        "none" => {
            if kind == ProxyKind::Trojan {
                return Err(StorageError::InvalidFormat("trojan requires tls or reality security"));
            }
            Ok("none")
        }
        "" => match kind {
            ProxyKind::Trojan => Ok("tls"),
            _ => Ok("none"),
        },
        _ => Err(StorageError::InvalidFormat("unsupported xray security mode")),
    }
}

fn append_reality_settings(out: &mut String, p: &ServerProfile) -> Result<(), StorageError> {
    let pbk = sanitize_field(p.pbk.trim(), "invalid reality publicKey")?;
    if !(32..=64).contains(&pbk.len())
        || !pbk.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'='))
    {
        return Err(StorageError::InvalidFormat("reality publicKey must be valid base64 key"));
    }
    let sni_raw = if p.sni.trim().is_empty() { p.host.trim() } else { p.sni.trim() };
    let sni = sanitize_field(sni_raw, "invalid reality serverName")?;
    let sid = sanitize_field(p.sid.trim(), "invalid reality shortId")?;
    if sid.len() > 16 || sid.len() % 2 != 0 || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StorageError::InvalidFormat("reality shortId must be even <=16 hex chars"));
    }
    let fp = if p.fp.trim().is_empty() {
        "chrome"
    } else {
        sanitize_field(p.fp.trim(), "invalid reality fingerprint")?
    };
    let spx = sanitize_field(p.get_extra("spx").unwrap_or("/"), "invalid reality spiderX")?;

    out.push_str(",\"realitySettings\":{");
    push_kv_bool(out, false, "show", false);
    push_kv_str(out, true, "fingerprint", fp);
    push_kv_str(out, true, "serverName", sni);
    push_kv_str(out, true, "publicKey", pbk);
    push_kv_str(out, true, "shortId", sid);
    push_kv_str(out, true, "spiderX", spx);
    if let Some(pqv) = p.get_extra("pqv").or_else(|| p.get_extra("mldsa65Verify")) {
        let pqv = sanitize_field(pqv.trim(), "invalid reality mldsa65Verify")?;
        if !pqv.is_empty() {
            push_kv_str(out, true, "mldsa65Verify", pqv);
        }
    }
    out.push('}');
    Ok(())
}

fn append_tls_settings(out: &mut String, p: &ServerProfile) -> Result<(), StorageError> {
    let sni_raw = if p.sni.trim().is_empty() { p.host.trim() } else { p.sni.trim() };
    let sni = sanitize_field(sni_raw, "invalid tls serverName")?;
    let fp = sanitize_field(p.fp.trim(), "invalid tls fingerprint")?;

    out.push_str(",\"tlsSettings\":{");
    push_kv_str(out, false, "serverName", sni);
    push_kv_bool(out, true, "allowInsecure", false);
    if !fp.is_empty() {
        push_kv_str(out, true, "fingerprint", fp);
    }
    if !p.alpn.trim().is_empty() {
        let mut alpns = Vec::new();
        for item in p.alpn.split(',') {
            let trimmed = sanitize_field(item.trim(), "invalid alpn entry")?;
            if !trimmed.is_empty() {
                alpns.push(trimmed.to_owned());
            }
        }
        if !alpns.is_empty() {
            push_kv_str_array(out, true, "alpn", &alpns);
        }
    }
    out.push('}');
    Ok(())
}
