//! Hardened Linux/Unix HTTPS fetcher via argv-only `curl` (`-q`, absolute path preference, TLS >= 1.2).

use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::updater::error::UpdateError;
use crate::updater::pipeline::fetch::{extract_location, FETCH_USER_AGENT, MAX_HEADER_BYTES, MAX_REDIRECTS};
use crate::updater::pipeline::state::UpdateTrustAnchor;
use crate::updater::pipeline::url_guard::validate_https_url;

const MIN_REDIR_BODY_BYTES: usize = 16 * 1024;

/// Downloads bounded bytes via hardened `curl`, validating every redirect hop against `trust`.
pub(crate) fn fetch_bounded(
    initial_url: &str, max_bytes: usize, timeout_secs: u32, trust: &UpdateTrustAnchor,
) -> Result<Vec<u8>, UpdateError> {
    let read_cap = max_bytes.max(MIN_REDIR_BODY_BYTES);
    let mut current = initial_url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        validate_https_url(&current, trust)?;
        let raw = run_curl_once(&current, read_cap, timeout_secs)?;
        let (code, head, body) = split_headers_and_body(&raw)?;
        if head.len() > MAX_HEADER_BYTES { return Err(UpdateError::Io(ErrorKind::InvalidData)); }
        if (200..300).contains(&code) {
            if body.len() > max_bytes {
                return Err(UpdateError::SizeMismatch { expected: max_bytes as u64, actual: body.len() as u64 });
            }
            return Ok(body.to_vec());
        }
        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            let loc = extract_location(head)?.ok_or(UpdateError::DisallowedUrl("redirect missing Location header"))?;
            validate_https_url(loc, trust)?;
            current = loc.to_owned();
            continue;
        }
        return Err(UpdateError::Io(ErrorKind::Other));
    }
    Err(UpdateError::DisallowedUrl("too many HTTPS redirects"))
}

fn resolve_curl_bin() -> &'static str {
    for cand in ["/usr/bin/curl", "/bin/curl"] {
        if Path::new(cand).is_file() { return cand; }
    }
    "curl"
}

fn run_curl_once(url: &str, max_bytes: usize, timeout_secs: u32) -> Result<Vec<u8>, UpdateError> {
    let max_time = timeout_secs.max(1).to_string();
    let max_size = max_bytes.to_string();
    let args = [
        "-q", "--silent", "--show-error",
        "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
        "--max-redirs", "0", "--max-time", &max_time, "--max-filesize", &max_size,
        "--dump-header", "-", "--user-agent", FETCH_USER_AGENT,
        "-H", "Accept: application/octet-stream", "--", url,
    ];
    let mut child = Command::new(resolve_curl_bin()).args(args)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let mut stdout = child.stdout.take().ok_or(UpdateError::Io(ErrorKind::Other))?;
    let raw = match read_bounded(&mut stdout, MAX_HEADER_BYTES, max_bytes) {
        Ok(buf) => buf,
        Err(err) => { let _ = child.kill(); let _ = child.wait(); return Err(err); }
    };
    if !child.wait()?.success() { return Err(UpdateError::Io(ErrorKind::Other)); }
    Ok(raw)
}

fn read_bounded<R: Read>(r: &mut R, max_headers: usize, max_bytes: usize) -> Result<Vec<u8>, UpdateError> {
    let (mut out, mut buf, mut hdr_end) = (Vec::new(), [0u8; 8192], None);
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 { return Ok(out); }
        out.extend_from_slice(&buf[..n]);
        if hdr_end.is_none() {
            hdr_end = locate_final_body_offset(&out);
            if hdr_end.map_or(out.len(), |off| off) > max_headers {
                return Err(UpdateError::Io(ErrorKind::InvalidData));
            }
        }
        if let Some(off) = hdr_end {
            let body_len = out.len().saturating_sub(off);
            if body_len > max_bytes {
                return Err(UpdateError::SizeMismatch { expected: max_bytes as u64, actual: body_len as u64 });
            }
        }
    }
}

fn parse_block_header(rest: &[u8]) -> Result<Option<(u16, &str, usize, bool)>, UpdateError> {
    let crlf = rest.windows(4).position(|w| w == b"\r\n\r\n").map(|i| (i, 4));
    let lf = rest.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
    let Some((pos, sep)) = (match (crlf, lf) {
        (Some(a), Some(b)) if a.0 <= b.0 => Some(a), (Some(_), Some(b)) => Some(b),
        (Some(a), None) | (None, Some(a)) => Some(a), (None, None) => None,
    }) else { return Ok(None); };
    let head = core::str::from_utf8(&rest[..pos]).map_err(|_| UpdateError::Io(ErrorKind::InvalidData))?;
    let mut parts = head.lines().next().unwrap_or("").trim().split_ascii_whitespace();
    let code: u16 = parts.next().filter(|s| s.starts_with("HTTP/"))
        .and_then(|_| parts.next()?.parse().ok()).ok_or(UpdateError::Io(ErrorKind::InvalidData))?;
    let is_proxy = code == 200 && parts.collect::<Vec<_>>().join(" ").eq_ignore_ascii_case("connection established");
    Ok(Some((code, head, pos + sep, is_proxy)))
}

fn locate_final_body_offset(raw: &[u8]) -> Option<usize> {
    let mut off = 0usize;
    while let Some(rest) = raw.get(off..) {
        if !rest.starts_with(b"HTTP/") { return Some(off); }
        let (code, _, next, is_proxy) = parse_block_header(rest).ok()??;
        off = next;
        if !(100..200).contains(&code) && !(is_proxy && raw.get(off..).is_none_or(|r| r.starts_with(b"HTTP/"))) {
            return Some(off);
        }
    }
    None
}

fn split_headers_and_body(raw: &[u8]) -> Result<(u16, &str, &[u8]), UpdateError> {
    let mut rest = raw;
    loop {
        if !rest.starts_with(b"HTTP/") { return Err(UpdateError::Io(ErrorKind::InvalidData)); }
        let (code, head, next, is_proxy) = parse_block_header(rest)?
            .ok_or(UpdateError::Io(ErrorKind::InvalidData))?;
        rest = &rest[next..];
        if !(100..200).contains(&code) && !(is_proxy && rest.starts_with(b"HTTP/")) {
            return Ok((code, head, rest));
        }
    }
}
