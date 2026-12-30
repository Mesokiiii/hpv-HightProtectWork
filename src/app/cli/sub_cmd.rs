//! Subscription CLI argument parsing (`--import-sub`) and metadata listing (`--list-subs`).

use core::fmt::Write as _;

use super::args::CliCommand;
use super::hex_util::strip_ansi_ctrl;
use crate::app::daemon::{controller::DaemonController, service::default_data_dir};
use crate::app::ui::dashboard::format_bytes;
use crate::protocol::SubscriptionRequestOptions;
use crate::storage::{ProfileStore, SubscriptionEntry};

/// Parses `<url> [--ua <str>|--ua=<str>] [--hwid <str>|--hwid=<str>]` for `--import-sub`.
pub fn parse_import_sub_args<I: Iterator<Item = String>>(args: &mut I) -> Result<CliCommand, String> {
    let (mut url, mut user_agent, mut hwid) = (None::<String>, None::<String>, None::<String>);
    while let Some(arg) = args.next() {
        if let Some(v) = arg.strip_prefix("--ua=").or_else(|| arg.strip_prefix("--user-agent=")) {
            user_agent = Some(non_empty(v, "--ua")?);
        } else if let Some(v) = arg.strip_prefix("--hwid=") {
            hwid = Some(non_empty(v, "--hwid")?);
        } else {
            match arg.as_str() {
                "--ua" | "--user-agent" => {
                    let v = args.next().ok_or("option '--ua' requires a value")?;
                    user_agent = Some(non_empty(&v, "--ua")?);
                }
                "--hwid" => {
                    let v = args.next().ok_or("option '--hwid' requires a value")?;
                    hwid = Some(non_empty(&v, "--hwid")?);
                }
                s if s.starts_with('-') => return Err(format!("unknown option '{s}' for import-sub")),
                s if url.is_none() => url = Some(s.to_owned()),
                s => return Err(format!("unexpected extra argument '{s}' for import-sub")),
            }
        }
    }
    let url = url
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "import-sub requires an https:// subscription URL".to_owned())?;
    Ok(CliCommand::ImportSub { url, user_agent, hwid })
}

fn non_empty(raw: &str, flag: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.is_empty() { Err(format!("option '{flag}' requires a non-empty value")) } else { Ok(t.to_owned()) }
}

/// Fetches a subscription using Happ-compatible defaults (or custom `--ua` / opt-in `--hwid`).
pub fn run_import_sub(url: &str, user_agent: Option<&str>, hwid: Option<&str>) -> i32 {
    let mut ctrl = match DaemonController::open(&default_data_dir(), true) {
        Ok(c) => c,
        Err(err) => { eprintln!("import-sub storage error: {err}"); return 1; }
    };
    let mut opts = SubscriptionRequestOptions::default();
    if let Some(ua) = user_agent { opts.user_agent = ua.to_owned(); }
    if let Some(id) = hwid { opts.hwid = Some(id.to_owned()); }
    match ctrl.import_subscription_with_options(url, &opts) {
        Ok((count, summary)) => { println!("{}\nPersisted {count} profile(s) into profiles.wal", strip_ansi_ctrl(&summary)); 0 }
        Err(err) => { eprintln!("import-sub error: {}", strip_ansi_ctrl(&err)); 1 }
    }
}

/// Opens `profiles.wal` and prints all persisted subscriptions with full metadata.
pub fn run_list_subs() -> i32 {
    let wal = default_data_dir().join("profiles.wal");
    if !wal.exists() {
        println!("No subscriptions stored yet (use --import-sub).");
        return 0;
    }
    let store = match ProfileStore::open(&wal) {
        Ok(s) => s,
        Err(err) => { eprintln!("list-subs store error: {err}"); return 1; }
    };
    let mut subs = store.list_subscriptions();
    subs.sort_by(|a, b| a.tag.cmp(&b.tag));
    print!("{}", format_subscription_list(&subs));
    0
}

/// Formats all persisted subscription entries and every `SubscriptionMeta` field.
pub fn format_subscription_list(subs: &[&SubscriptionEntry]) -> String {
    if subs.is_empty() { return "No subscriptions stored (0 subscriptions).\n".to_owned(); }
    let mut out = String::new();
    for (idx, sub) in subs.iter().enumerate() {
        if idx > 0 { out.push('\n'); }
        let m = &sub.meta;
        let total = if m.total > 0 { format_bytes(m.total) } else { "unlimited".to_owned() };
        let exp = if m.expire > 0 { m.expire.to_string() } else { "never".to_owned() };
        let _ = writeln!(out, "[{}]", strip_ansi_ctrl(&sub.tag));
        let _ = writeln!(out, "  url                      : {}", strip_ansi_ctrl(&sub.url));
        let _ = writeln!(
            out, "  quota                    : {} / {} (up {}, down {})",
            format_bytes(m.used_bytes()), total, format_bytes(m.upload), format_bytes(m.download),
        );
        let _ = writeln!(out, "  expire                   : {exp}");
        push_opt(&mut out, "profile_title", m.profile_title.as_deref());
        if let Some(h) = m.update_interval_hours { let _ = writeln!(out, "  update_interval_hours    : {h}"); }
        push_opt(&mut out, "support_url", m.support_url.as_deref());
        push_opt(&mut out, "web_page_url", m.web_page_url.as_deref());
        push_opt(&mut out, "announce", m.announce.as_deref());
        push_opt(&mut out, "announce_url", m.announce_url.as_deref());
        push_opt(&mut out, "theme_url", m.theme_url.as_deref());
        push_opt(&mut out, "routing_url", m.routing_url.as_deref());
        push_opt(&mut out, "profile_icon_url", m.profile_icon_url.as_deref());
        push_opt(&mut out, "renew_url", m.renew_url.as_deref());
        push_opt(&mut out, "fallback_url", m.fallback_url.as_deref());
        push_opt(&mut out, "provider_id", m.provider_id.as_deref());
        push_opt(&mut out, "content_disposition_name", m.content_disposition_name.as_deref());
        let _ = writeln!(out, "  hwid_required            : {}", m.hwid_required);
        let _ = writeln!(out, "  hide_settings            : {}", m.hide_settings);
        let _ = writeln!(out, "  update_always            : {}", m.update_always);
        if !m.extra_headers.is_empty() {
            let _ = writeln!(out, "  extra_headers ({})        :", m.extra_headers.len());
            for (k, v) in &m.extra_headers {
                let _ = writeln!(out, "    {}: {}", strip_ansi_ctrl(k), strip_ansi_ctrl(v));
            }
        }
    }
    let _ = writeln!(out, "Total: {} subscription(s)", subs.len());
    out
}

fn push_opt(out: &mut String, label: &str, val: Option<&str>) {
    if let Some(v) = val { let _ = writeln!(out, "  {label:<24} : {}", strip_ansi_ctrl(v)); }
}
