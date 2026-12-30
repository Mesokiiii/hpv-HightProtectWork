//! Sanitized Xray primary outbound builder (VLESS, VMess, Trojan, Shadowsocks).

use crate::protocol::{ProxyKind, ServerProfile};
use crate::storage::config_gen::json_fmt::{push_kv_str, push_kv_u64, sanitize_field};
use crate::storage::config_gen::xray_stream::append_stream_settings;
use crate::storage::StorageError;

/// Appends the primary `"proxy"` outbound JSON object for `profile` onto `out`.
pub(crate) fn append_proxy_outbound(
    out: &mut String,
    profile: &ServerProfile,
) -> Result<(), StorageError> {
    append_tagged_proxy_outbound(out, "proxy", profile)
}

/// Appends a proxy outbound JSON object with a custom sanitized `tag` onto `out`.
pub(crate) fn append_tagged_proxy_outbound(
    out: &mut String,
    tag: &str,
    profile: &ServerProfile,
) -> Result<(), StorageError> {
    let tag = sanitize_field(tag.trim(), "invalid outbound tag")?;
    if tag.is_empty() {
        return Err(StorageError::InvalidFormat("outbound tag must be non-empty"));
    }
    match profile.kind {
        ProxyKind::Vless => append_vless(out, tag, profile, validate_host_port(profile)?),
        ProxyKind::Vmess => append_vmess(out, tag, profile, validate_host_port(profile)?),
        ProxyKind::Trojan => append_trojan(out, tag, profile, validate_host_port(profile)?),
        ProxyKind::Shadowsocks => append_shadowsocks(out, tag, profile, validate_host_port(profile)?),
        ProxyKind::XrayJson => Err(StorageError::InvalidFormat(
            "XrayJson profile must be rendered via generate_xray_config",
        )),
        ProxyKind::WireGuard | ProxyKind::Hysteria2 | ProxyKind::PqNative => Err(
            StorageError::InvalidFormat("protocol runs natively in new_hpw, not xray-core"),
        ),
    }
}

fn validate_host_port(profile: &ServerProfile) -> Result<&str, StorageError> {
    let host = sanitize_field(profile.host.trim(), "invalid server host")?;
    if host.is_empty() || profile.port == 0 {
        return Err(StorageError::InvalidFormat("server host and port required"));
    }
    Ok(host)
}

fn append_vless(out: &mut String, tag: &str, p: &ServerProfile, host: &str) -> Result<(), StorageError> {
    let id = sanitize_field(p.uuid_or_user.trim(), "invalid vless uuid")?;
    if id.is_empty() {
        return Err(StorageError::InvalidFormat("vless requires non-empty uuid"));
    }
    let enc = sanitize_field(p.get_extra("encryption").unwrap_or("none"), "invalid encryption")?;
    let flow = sanitize_field(p.get_extra("flow").unwrap_or(""), "invalid flow")?;

    out.push('{');
    push_kv_str(out, false, "tag", tag);
    push_kv_str(out, true, "protocol", "vless");
    out.push_str(",\"settings\":{\"vnext\":[{");
    push_kv_str(out, false, "address", host);
    push_kv_u64(out, true, "port", u64::from(p.port));
    out.push_str(",\"users\":[{");
    push_kv_str(out, false, "id", id);
    push_kv_str(out, true, "encryption", enc);
    if !flow.is_empty() {
        push_kv_str(out, true, "flow", flow);
    }
    out.push_str("}]}]}");
    append_stream_settings(out, p)?;
    out.push('}');
    Ok(())
}

fn append_vmess(out: &mut String, tag: &str, p: &ServerProfile, host: &str) -> Result<(), StorageError> {
    let id = sanitize_field(p.uuid_or_user.trim(), "invalid vmess uuid")?;
    if id.is_empty() {
        return Err(StorageError::InvalidFormat("vmess requires non-empty uuid"));
    }
    let aid: u64 = p
        .get_extra("aid")
        .unwrap_or("0")
        .trim()
        .parse()
        .map_err(|_| StorageError::InvalidFormat("invalid vmess alterId"))?;
    let scy = sanitize_field(p.get_extra("scy").unwrap_or("auto"), "invalid vmess security")?;

    out.push('{');
    push_kv_str(out, false, "tag", tag);
    push_kv_str(out, true, "protocol", "vmess");
    out.push_str(",\"settings\":{\"vnext\":[{");
    push_kv_str(out, false, "address", host);
    push_kv_u64(out, true, "port", u64::from(p.port));
    out.push_str(",\"users\":[{");
    push_kv_str(out, false, "id", id);
    push_kv_u64(out, true, "alterId", aid);
    push_kv_str(out, true, "security", scy);
    out.push_str("}]}]}");
    append_stream_settings(out, p)?;
    out.push('}');
    Ok(())
}

fn append_trojan(out: &mut String, tag: &str, p: &ServerProfile, host: &str) -> Result<(), StorageError> {
    let pass = sanitize_field(p.secret.trim(), "invalid trojan password")?;
    if pass.is_empty() {
        return Err(StorageError::InvalidFormat("trojan requires non-empty password"));
    }
    out.push('{');
    push_kv_str(out, false, "tag", tag);
    push_kv_str(out, true, "protocol", "trojan");
    out.push_str(",\"settings\":{\"servers\":[{");
    push_kv_str(out, false, "address", host);
    push_kv_u64(out, true, "port", u64::from(p.port));
    push_kv_str(out, true, "password", pass);
    out.push_str("}]}");
    append_stream_settings(out, p)?;
    out.push('}');
    Ok(())
}

fn append_shadowsocks(out: &mut String, tag: &str, p: &ServerProfile, host: &str) -> Result<(), StorageError> {
    let method = sanitize_field(p.uuid_or_user.trim(), "invalid shadowsocks method")?;
    let pass = sanitize_field(p.secret.trim(), "invalid shadowsocks password")?;
    if method.is_empty() || pass.is_empty() {
        return Err(StorageError::InvalidFormat("shadowsocks method and password required"));
    }
    if !matches!(
        method.to_ascii_lowercase().as_str(),
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
            | "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" | "xchacha20-ietf-poly1305"
    ) {
        return Err(StorageError::InvalidFormat("unsupported or weak shadowsocks cipher"));
    }
    out.push('{');
    push_kv_str(out, false, "tag", tag);
    push_kv_str(out, true, "protocol", "shadowsocks");
    out.push_str(",\"settings\":{\"servers\":[{");
    push_kv_str(out, false, "address", host);
    push_kv_u64(out, true, "port", u64::from(p.port));
    push_kv_str(out, true, "method", method);
    push_kv_str(out, true, "password", pass);
    out.push_str("}]}");
    append_stream_settings(out, p)?;
    out.push('}');
    Ok(())
}
