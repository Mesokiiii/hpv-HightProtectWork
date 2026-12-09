//! Release CLI subcommand model and zero-dependency argument parser (`new_hpw release`).

use std::path::PathBuf;

/// Parsed `new_hpw release <subcommand>` action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseCmd {
    Keygen { out: PathBuf },
    PackSfx { stub: PathBuf, dir: PathBuf, out: PathBuf, zip_out: Option<PathBuf> },
    Sign {
        key: PathBuf,
        version: String,
        min_version: Option<String>,
        channel: String,
        base_url: String,
        assets: Vec<PathBuf>,
        out: PathBuf,
    },
}

/// Parses arguments following `new_hpw release` into a [`ReleaseCmd`].
pub fn parse_release_args(args: &[String]) -> Result<ReleaseCmd, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(release_usage());
    };
    match sub.as_str() {
        "keygen" => parse_keygen(rest),
        "pack-sfx" => parse_pack_sfx(rest),
        "sign" => parse_sign(rest),
        "help" | "--help" | "-h" => Err(release_usage()),
        other => Err(format!("unknown release subcommand '{other}'\n{}", release_usage())),
    }
}

fn release_usage() -> String {
    concat!(
        "USAGE: new_hpw release <keygen|pack-sfx|sign> [OPTIONS]\n",
        "  keygen   --out <keyfile.json>\n",
        "  pack-sfx --stub <stub.exe> --dir <dist_dir> --out <setup.exe> [--zip-out <portable.zip>]\n",
        "  sign     --key <keyfile.json> --version <X.Y.Z> [--min-version <A.B.C>] [--channel stable]\n",
        "           --base-url <https://...> --asset <path>... --out <manifest.nhpwsig>"
    )
    .to_owned()
}

fn scan_kv(args: &[String]) -> Result<Vec<(String, String)>, String> {
    let (mut kv, mut i) = (Vec::new(), 0);
    while i < args.len() {
        let (k, inline) = args[i]
            .split_once('=')
            .map_or((args[i].as_str(), None), |(a, b)| (a, Some(b)));
        if !k.starts_with('-') {
            return Err(format!("unexpected positional argument '{k}'"));
        }
        let v = match inline {
            Some(s) => s.to_owned(),
            None => {
                i += 1;
                args.get(i).cloned().ok_or_else(|| format!("option '{k}' requires a value"))?
            }
        };
        if v.trim().is_empty() {
            return Err(format!("option '{k}' requires a non-empty value"));
        }
        kv.push((k.to_owned(), v));
        i += 1;
    }
    Ok(kv)
}

fn parse_keygen(args: &[String]) -> Result<ReleaseCmd, String> {
    let mut out = None;
    for (k, v) in scan_kv(args)? {
        match k.as_str() {
            "--out" | "-o" => out = Some(PathBuf::from(v)),
            s => return Err(format!("unknown keygen option '{s}'")),
        }
    }
    Ok(ReleaseCmd::Keygen { out: out.ok_or("release keygen requires --out <keyfile>")? })
}

fn parse_pack_sfx(args: &[String]) -> Result<ReleaseCmd, String> {
    let (mut stub, mut dir, mut out, mut zip_out) = (None, None, None, None);
    for (k, v) in scan_kv(args)? {
        match k.as_str() {
            "--stub" => stub = Some(PathBuf::from(v)),
            "--dir" => dir = Some(PathBuf::from(v)),
            "--out" | "-o" => out = Some(PathBuf::from(v)),
            "--zip-out" => zip_out = Some(PathBuf::from(v)),
            s => return Err(format!("unknown pack-sfx option '{s}'")),
        }
    }
    Ok(ReleaseCmd::PackSfx {
        stub: stub.ok_or("release pack-sfx requires --stub <stub.exe>")?,
        dir: dir.ok_or("release pack-sfx requires --dir <dist_dir>")?,
        out: out.ok_or("release pack-sfx requires --out <setup.exe>")?,
        zip_out,
    })
}

fn parse_sign(args: &[String]) -> Result<ReleaseCmd, String> {
    let (mut key, mut version, mut min_version) = (None, None, None);
    let (mut channel, mut base_url, mut assets, mut out) =
        ("stable".to_owned(), None, Vec::new(), None);
    for (k, v) in scan_kv(args)? {
        match k.as_str() {
            "--key" | "-k" => key = Some(PathBuf::from(v)),
            "--version" | "-v" => version = Some(v),
            "--min-version" => min_version = Some(v),
            "--channel" => channel = v,
            "--base-url" => base_url = Some(v),
            "--asset" | "-a" => assets.push(PathBuf::from(v)),
            "--out" | "-o" => out = Some(PathBuf::from(v)),
            s => return Err(format!("unknown sign option '{s}'")),
        }
    }
    if assets.is_empty() {
        return Err("release sign requires at least one --asset <path>".into());
    }
    Ok(ReleaseCmd::Sign {
        key: key.ok_or("release sign requires --key <keyfile>")?,
        version: version.ok_or("release sign requires --version <X.Y.Z>")?,
        min_version,
        channel,
        base_url: base_url.ok_or("release sign requires --base-url <https://...>")?,
        assets,
        out: out.ok_or("release sign requires --out <manifest.nhpwsig>")?,
    })
}
