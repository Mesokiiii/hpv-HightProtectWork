//! Helper module for `routes.wal` CRUD codecs and OS autostart registration.

use std::path::Path;

use new_hpw::routing::RouteAction;
use new_hpw::storage::store::route_codec::validate_route_rule;
use new_hpw::storage::{RouteMatchKind, RouteRule, RouteRuleStore};

use crate::commands::dto::RouteRuleDto;

const MAX_ROUTE_RULES: usize = 2048;

pub(super) fn load_route_rules(data_dir: &Path) -> Result<Vec<RouteRuleDto>, String> {
    let wal = data_dir.join("routes.wal");
    if !wal.exists() {
        return Ok(Vec::new());
    }
    let store = RouteRuleStore::open(&wal).map_err(|e| format!("routes.wal error: {e}"))?;
    Ok(store.list_rules().iter().map(rule_to_dto).collect())
}

pub(super) fn persist_route_rules(data_dir: &Path, rules: &[RouteRuleDto]) -> Result<usize, String> {
    if rules.len() > MAX_ROUTE_RULES {
        return Err(format!("too many routing rules (max {MAX_ROUTE_RULES})"));
    }
    let mut parsed = Vec::with_capacity(rules.len());
    for (i, dto) in rules.iter().enumerate() {
        let item = dto_to_rule(dto).map_err(|e| format!("rule #{}: {e}", i + 1))?;
        validate_route_rule(item.0, &item.1).map_err(|e| format!("rule #{}: {e}", i + 1))?;
        parsed.push(item);
    }
    std::fs::create_dir_all(data_dir).map_err(|e| format!("data dir error: {e}"))?;
    let mut store = RouteRuleStore::open(data_dir.join("routes.wal"))
        .map_err(|e| format!("routes.wal open failed: {e}"))?;
    store.clear().map_err(|e| format!("routes.wal clear failed: {e}"))?;
    for (k, pat, act) in &parsed {
        store.add_rule(*k, pat, *act).map_err(|e| format!("add rule failed: {e}"))?;
    }
    let _ = store.compact();
    Ok(parsed.len())
}

fn rule_to_dto(r: &RouteRule) -> RouteRuleDto {
    let (kind, match_expr) = match r.match_kind {
        RouteMatchKind::DomainExact => ("domain", format!("full:{}", r.pattern)),
        RouteMatchKind::DomainSuffix => ("domain", r.pattern.clone()),
        RouteMatchKind::DomainKeyword => ("domain", format!("keyword:{}", r.pattern)),
        RouteMatchKind::CidrV4 | RouteMatchKind::CidrV6 => ("ip", r.pattern.clone()),
        RouteMatchKind::Process => ("app", r.pattern.clone()),
    };
    let action = match r.action {
        RouteAction::Proxy => "vpn",
        RouteAction::Direct => "direct",
        RouteAction::Block => "block",
    };
    RouteRuleDto { match_expr, kind: kind.into(), action: action.into() }
}

fn dto_to_rule(dto: &RouteRuleDto) -> Result<(RouteMatchKind, String, RouteAction), String> {
    let raw = dto.match_expr.trim();
    if raw.is_empty() {
        return Err("match expression cannot be empty".into());
    }
    let action = match dto.action.trim().to_ascii_lowercase().as_str() {
        "vpn" | "proxy" => RouteAction::Proxy,
        "direct" => RouteAction::Direct,
        "block" => RouteAction::Block,
        other => return Err(format!("invalid action '{other}'")),
    };
    let (kind, pat) = match dto.kind.trim().to_ascii_lowercase().as_str() {
        "domain" => {
            if let Some(r) = raw.strip_prefix("full:") {
                (RouteMatchKind::DomainExact, r.trim().into())
            } else if let Some(r) = raw.strip_prefix("keyword:") {
                (RouteMatchKind::DomainKeyword, r.trim().into())
            } else {
                (RouteMatchKind::DomainSuffix, raw.strip_prefix("domain:").unwrap_or(raw).trim().into())
            }
        }
        "ip" if raw.contains(':') => (
            RouteMatchKind::CidrV6,
            if raw.contains('/') { raw.into() } else { format!("{raw}/128") },
        ),
        "ip" => (
            RouteMatchKind::CidrV4,
            if raw.contains('/') { raw.into() } else { format!("{raw}/32") },
        ),
        "app" => (RouteMatchKind::Process, raw.into()),
        other => return Err(format!("invalid kind '{other}'")),
    };
    Ok((kind, pat, action))
}

#[cfg(windows)]
pub(super) fn apply_os_autostart(enabled: bool) {
    use std::os::windows::process::CommandExt;
    const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let mut cmd = std::process::Command::new("reg.exe");
    cmd.creation_flags(0x0800_0000);
    if enabled {
        if let Ok(exe) = std::env::current_exe() {
            let val = format!("\"{}\"", exe.display());
            let _ = cmd.args(["add", RUN_KEY, "/v", "new_hpw", "/t", "REG_SZ", "/d", &val, "/f"]).status();
        }
    } else {
        let _ = cmd.args(["delete", RUN_KEY, "/v", "new_hpw", "/f"]).status();
    }
}

#[cfg(target_os = "linux")]
pub(super) fn apply_os_autostart(enabled: bool) {
    let Ok(home) = std::env::var("HOME") else { return };
    let dir = std::path::PathBuf::from(home).join(".config/autostart");
    let file = dir.join("new_hpw.desktop");
    if enabled {
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(
                &file,
                format!("[Desktop Entry]\nType=Application\nName=new_hpw\nExec=\"{}\"\n", exe.display()),
            );
        }
    } else {
        let _ = std::fs::remove_file(&file);
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(super) fn apply_os_autostart(_enabled: bool) {}
