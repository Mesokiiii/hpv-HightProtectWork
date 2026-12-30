//! Helper module for atomic `routes.wal` CRUD codecs and hardened OS autostart registration.

use core::sync::atomic::{AtomicU64, Ordering};
use std::fs;
use std::path::Path;

use new_hpw::routing::RouteAction;
use new_hpw::storage::store::route_codec::validate_route_rule;
use new_hpw::storage::{RouteMatchKind, RouteRule, RouteRuleStore};

use crate::commands::dto::RouteRuleDto;

const MAX_ROUTE_RULES: usize = 2048;
static WAL_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
    fs::create_dir_all(data_dir).map_err(|e| format!("data dir error: {e}"))?;
    let seq = WAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = data_dir.join(format!("routes.wal.tmp.{}.{seq}", std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    let write_res = (|| -> Result<(), String> {
        let mut store = RouteRuleStore::open(&tmp_path)
            .map_err(|e| format!("routes temp WAL open failed: {e}"))?;
        for (k, pat, act) in &parsed {
            store.add_rule(*k, pat, *act).map_err(|e| format!("add rule failed: {e}"))?;
        }
        store.compact().map_err(|e| format!("routes temp WAL compact failed: {e}"))?;
        drop(store);
        fs::rename(&tmp_path, data_dir.join("routes.wal"))
            .map_err(|e| format!("atomic routes.wal rename failed: {e}"))
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(parsed.len())
}

/// Escapes `%`, `\`, `"`, `` ` ``, and `$` for a quoted Freedesktop `.desktop` `Exec=` argument.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn escape_desktop_exec(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '%' => out.push_str("%%"),
            '\\' | '"' | '`' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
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
    if raw.is_empty() { return Err("match expression cannot be empty".into()); }
    let action = match dto.action.trim().to_ascii_lowercase().as_str() {
        "vpn" | "proxy" => RouteAction::Proxy,
        "direct" => RouteAction::Direct,
        "block" => RouteAction::Block,
        other => return Err(format!("invalid action '{other}'")),
    };
    let (kind, pat) = match dto.kind.trim().to_ascii_lowercase().as_str() {
        "domain" => {
            if let Some(r) = raw.strip_prefix("full:") { (RouteMatchKind::DomainExact, r.trim().into()) }
            else if let Some(r) = raw.strip_prefix("keyword:") { (RouteMatchKind::DomainKeyword, r.trim().into()) }
            else { (RouteMatchKind::DomainSuffix, raw.strip_prefix("domain:").unwrap_or(raw).trim().into()) }
        }
        "ip" if raw.contains(':') => (RouteMatchKind::CidrV6, if raw.contains('/') { raw.into() } else { format!("{raw}/128") }),
        "ip" => (RouteMatchKind::CidrV4, if raw.contains('/') { raw.into() } else { format!("{raw}/32") }),
        "app" => (RouteMatchKind::Process, raw.into()),
        other => return Err(format!("invalid kind '{other}'")),
    };
    Ok((kind, pat, action))
}

#[cfg(windows)]
pub(super) fn apply_os_autostart(enabled: bool) {
    use std::os::windows::process::CommandExt;
    const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let Ok(reg_exe) = crate::win_sys::system32_exe("reg.exe") else { return };
    let mut cmd = std::process::Command::new(reg_exe);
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
            let escaped = escape_desktop_exec(&exe.to_string_lossy());
            let _ = fs::create_dir_all(&dir);
            let _ = fs::write(&file, format!("[Desktop Entry]\nType=Application\nName=new_hpw\nExec=\"{escaped}\"\n"));
        }
    } else {
        let _ = fs::remove_file(&file);
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(super) fn apply_os_autostart(_enabled: bool) {}
