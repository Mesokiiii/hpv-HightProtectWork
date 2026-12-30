//! Partner CLI subcommand model and zero-dependency argument parser.

use std::path::PathBuf;

/// Parsed `new_hpw partner <subcommand>` action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartnerCmd {
    Keygen { provider_id: String, out_dir: PathBuf, json: bool },
    EncryptLink {
        key_path: PathBuf, url: String, mirrors: Vec<String>, policy: String, expire_secs: u64,
        title: Option<String>, provider_id: Option<String>, invite: Option<String>, inline_pk: bool, json: bool,
    },
    PackTheme { key_path: PathBuf, theme_id: String, src_dir: PathBuf, out_path: PathBuf, json: bool },
    PackRouting { key_path: PathBuf, in_path: PathBuf, out_path: PathBuf, json: bool },
    Verify { input: String, expected_pk: Option<String>, json: bool },
    BuildBundle { bootstrap_path: PathBuf, release_dir: PathBuf, out_zip: PathBuf, json: bool },
}

/// Parses arguments following `new_hpw partner` into a [`PartnerCmd`].
pub fn parse_partner_args(args: &[String]) -> Result<PartnerCmd, String> {
    let Some((sub, rest)) = args.split_first() else { return Err(partner_usage()); };
    match sub.as_str() {
        "keygen" => parse_keygen(rest), "encrypt-link" => parse_encrypt_link(rest),
        "pack-theme" | "pack-routing" | "build-bundle" => parse_pack_or_bundle(sub, rest),
        "verify" => parse_verify(rest), "help" | "--help" | "-h" => Err(partner_usage()),
        other => Err(format!("unknown partner subcommand '{other}'\n{}", partner_usage())),
    }
}

fn partner_usage() -> String {
    concat!(
        "USAGE: new_hpw partner <keygen|encrypt-link|pack-theme|pack-routing|verify|build-bundle> [OPTIONS]\n",
        "  keygen       --provider-id <id> [--out <dir>] [--json]\n",
        "  encrypt-link --key <hex> --url <https://...> [--mirror <url>]... [--policy <csv|0xhex>] [--expire <secs>]\n",
        "               [--title <str>] [--provider-id <id>] [--invite <tok>] [--inline-pk|--no-inline-pk] [--json]\n",
        "  pack-theme   --key <hex> --id <theme_id> --src <dir> --out <file.hpwtheme> [--json]\n",
        "  pack-routing --key <hex> --in <rules.json> --out <file.hpwroute> [--json]\n",
        "  verify       <newhpw://crypt1/... | partner_bootstrap.json> [--expected-pk <hex|b64url>] [--json]\n",
        "  build-bundle --bootstrap <partner_bootstrap.json> --release-dir <dir> --out <bundle.zip> [--json]"
    ).to_owned()
}

struct Opts { kv: Vec<(String, String)>, pos: Vec<String>, json: bool, inline_pk: Option<bool> }

fn scan_opts(args: &[String], allow_inline_pk: bool) -> Result<Opts, String> {
    let (mut kv, mut pos, mut json, mut inline_pk, mut i) = (Vec::new(), Vec::new(), false, None, 0);
    while i < args.len() {
        let tok = args[i].as_str();
        if !tok.starts_with('-') { pos.push(tok.to_owned()); i += 1; continue; }
        let (k, inline) = tok.split_once('=').map_or((tok, None), |(a, b)| (a, Some(b)));
        match k {
            "--json" if inline.is_none() => json = true,
            "--inline-pk" if allow_inline_pk && inline.is_none() => inline_pk = Some(true),
            "--no-inline-pk" if allow_inline_pk && inline.is_none() => inline_pk = Some(false),
            s => {
                let v = match inline {
                    Some(val) => val.to_owned(),
                    None => { i += 1; args.get(i).cloned().ok_or_else(|| format!("option '{s}' requires a value"))? }
                };
                if v.trim().is_empty() { return Err(format!("option '{s}' requires a non-empty value")); }
                kv.push((s.to_owned(), v));
            }
        }
        i += 1;
    }
    Ok(Opts { kv, pos, json, inline_pk })
}

fn parse_keygen(args: &[String]) -> Result<PartnerCmd, String> {
    let o = scan_opts(args, false)?;
    if o.pos.len() > 1 { return Err(format!("unexpected keygen argument '{}'", o.pos[1])); }
    let (mut pid, mut out_dir) = (o.pos.first().cloned(), PathBuf::from("."));
    for (k, v) in o.kv {
        match k.as_str() {
            "--provider-id" | "--id" => pid = Some(v), "--out" | "--out-dir" | "-o" => out_dir = PathBuf::from(v),
            s => return Err(format!("unknown keygen option '{s}'")),
        }
    }
    Ok(PartnerCmd::Keygen { provider_id: pid.ok_or("keygen requires --provider-id <id>")?, out_dir, json: o.json })
}

fn parse_encrypt_link(args: &[String]) -> Result<PartnerCmd, String> {
    let o = scan_opts(args, true)?;
    if o.pos.len() > 1 { return Err(format!("unexpected encrypt-link argument '{}'", o.pos[1])); }
    let (mut key, mut url, mut mirrors, mut policy) = (None, o.pos.first().cloned(), Vec::new(), String::new());
    let (mut expire_secs, mut title, mut provider_id, mut invite) = (0u64, None, None, None);
    for (k, v) in o.kv {
        match k.as_str() {
            "--key" | "-k" => key = Some(PathBuf::from(v)), "--url" | "-u" => url = Some(v),
            "--mirror" | "-m" => mirrors.push(v),
            "--mirrors" => mirrors.extend(v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)),
            "--policy" | "-p" => policy = v,
            "--expire" | "--expire-secs" => expire_secs = v.parse().map_err(|_| format!("invalid --expire '{v}'"))?,
            "--title" => title = Some(v), "--provider-id" => provider_id = Some(v), "--invite" => invite = Some(v),
            s => return Err(format!("unknown encrypt-link option '{s}'")),
        }
    }
    Ok(PartnerCmd::EncryptLink {
        key_path: key.ok_or("encrypt-link requires --key <hex>")?, url: url.ok_or("encrypt-link requires --url <https://...>")?,
        mirrors, policy, expire_secs, title, provider_id, invite, inline_pk: o.inline_pk.unwrap_or(true), json: o.json,
    })
}

fn parse_verify(args: &[String]) -> Result<PartnerCmd, String> {
    let o = scan_opts(args, false)?;
    if o.pos.len() > 1 { return Err(format!("unexpected verify argument '{}'", o.pos[1])); }
    let (mut input, mut expected_pk) = (o.pos.first().cloned(), None);
    for (k, v) in o.kv {
        match k.as_str() {
            "--in" | "--input" | "-i" => input = Some(v),
            "--expected-pk" | "--pin-pk" => expected_pk = Some(v),
            s => return Err(format!("unknown verify option '{s}'")),
        }
    }
    Ok(PartnerCmd::Verify { input: input.ok_or("verify requires a crypt1 URI or bootstrap file path")?, expected_pk, json: o.json })
}

fn parse_pack_or_bundle(sub: &str, args: &[String]) -> Result<PartnerCmd, String> {
    let o = scan_opts(args, false)?;
    if let Some(p) = o.pos.first() { return Err(format!("unexpected {sub} argument '{p}'")); }
    let (mut key, mut id, mut src, mut inp, mut out, mut boot, mut rel) = (None, None, None, None, None, None, None);
    for (k, v) in o.kv {
        match (sub, k.as_str()) {
            ("pack-theme" | "pack-routing", "--key" | "-k") => key = Some(PathBuf::from(v)),
            ("pack-theme", "--id" | "--theme-id") => id = Some(v),
            ("pack-theme", "--src" | "--src-dir" | "--in") => src = Some(PathBuf::from(v)),
            ("pack-routing", "--in" | "-i") => inp = Some(PathBuf::from(v)),
            ("build-bundle", "--bootstrap" | "-b") => boot = Some(PathBuf::from(v)),
            ("build-bundle", "--release-dir" | "--release" | "-r") => rel = Some(PathBuf::from(v)),
            (_, "--out" | "-o") => out = Some(PathBuf::from(v)),
            (_, s) => return Err(format!("unknown {sub} option '{s}'")),
        }
    }
    match sub {
        "pack-theme" => Ok(PartnerCmd::PackTheme { key_path: key.ok_or("pack-theme requires --key")?, theme_id: id.ok_or("pack-theme requires --id")?, src_dir: src.ok_or("pack-theme requires --src")?, out_path: out.ok_or("pack-theme requires --out")?, json: o.json }),
        "pack-routing" => Ok(PartnerCmd::PackRouting { key_path: key.ok_or("pack-routing requires --key")?, in_path: inp.ok_or("pack-routing requires --in")?, out_path: out.ok_or("pack-routing requires --out")?, json: o.json }),
        _ => Ok(PartnerCmd::BuildBundle { bootstrap_path: boot.ok_or("build-bundle requires --bootstrap")?, release_dir: rel.ok_or("build-bundle requires --release-dir")?, out_zip: out.ok_or("build-bundle requires --out")?, json: o.json }),
    }
}
