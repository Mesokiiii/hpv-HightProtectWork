//! Hardened Linux/Unix HTTPS fetcher via argv-only `curl` (strict TLS >= 1.2 + bounded size).

use std::io::{ErrorKind, Read};
use std::process::{Command, Stdio};

use crate::updater::error::UpdateError;
use crate::updater::pipeline::fetch::{extract_location, FETCH_USER_AGENT, MAX_REDIRECTS};
use crate::updater::pipeline::state::UpdateTrustAnchor;
use crate::updater::pipeline::url_guard::validate_https_url;

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MIN_REDIR_BODY_BYTES: usize = 16 * 1024;

/// Downloads bounded bytes via hardened `curl`, validating every redirect hop against `trust`.
pub(crate) fn fetch_bounded(
    initial_url: &str,
    max_bytes: usize,
    timeout_secs: u32,
    trust: &UpdateTrustAnchor,
) -> Result<Vec<u8>, UpdateError> {
    let read_cap = max_bytes.max(MIN_REDIR_BODY_BYTES);
    let mut current = initial_url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        validate_https_url(&current, trust)?;
        let raw = run_curl_once(&current, read_cap, timeout_secs)?;
        let (code, head, body) = split_headers_and_body(&raw)?;
        if (200..300).contains(&code) {
            if body.len() > max_bytes {
                return Err(UpdateError::SizeMismatch {
                    expected: max_bytes as u64,
                    actual: body.len() as u64,
                });
            }
            return Ok(body.to_vec());
        }
        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            let loc = extract_location(head)
                .ok_or(UpdateError::DisallowedUrl("redirect missing Location header"))?;
            validate_https_url(loc, trust)?;
            current = loc.to_owned();
            continue;
        }
        return Err(UpdateError::Io(ErrorKind::Other));
    }
    Err(UpdateError::DisallowedUrl("too many HTTPS redirects"))
}

fn run_curl_once(url: &str, max_bytes: usize, timeout_secs: u32) -> Result<Vec<u8>, UpdateError> {
    let max_time = timeout_secs.max(1).to_string();
    let max_size = max_bytes.to_string();
    let args = [
        "--silent", "--show-error",
        "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
        "--max-redirs", "0", "--max-time", &max_time, "--max-filesize", &max_size,
        "--dump-header", "-", "--user-agent", FETCH_USER_AGENT,
        "-H", "Accept: application/octet-stream", "--", url,
    ];
    let mut child = Command::new("curl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdout = child.stdout.take().ok_or(UpdateError::Io(ErrorKind::Other))?;
    let total_cap = max_bytes.saturating_add(MAX_HEADER_BYTES);
    let raw = match read_bounded(&mut stdout, total_cap, max_bytes) {
        Ok(buf) => buf,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    let status = child.wait()?;
    if !status.success() {
        return Err(UpdateError::Io(ErrorKind::Other));
    }
    Ok(raw)
}

fn read_bounded<R: Read>(r: &mut R, limit: usize, max_bytes: usize) -> Result<Vec<u8>, UpdateError> {
    let (mut out, mut buf) = (Vec::new(), [0u8; 8192]);
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > limit {
            return Err(UpdateError::SizeMismatch {
                expected: max_bytes as u64,
                actual: (max_bytes as u64).saturating_add(1),
            });
        }
        out.extend_from_slice(&buf[..n]);
    }
}

fn split_headers_and_body(raw: &[u8]) -> Result<(u16, &str, &[u8]), UpdateError> {
    let mut rest = raw;
    loop {
        if !rest.starts_with(b"HTTP/") {
            return Err(UpdateError::Io(ErrorKind::InvalidData));
        }
        let crlf = rest.windows(4).position(|w| w == b"\r\n\r\n").map(|i| (i, 4));
        let lf = rest.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
        let (pos, sep) = match (crlf, lf) {
            (Some(a), Some(b)) => if a.0 <= b.0 { a } else { b },
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => return Err(UpdateError::Io(ErrorKind::InvalidData)),
        };
        let head = core::str::from_utf8(&rest[..pos])
            .map_err(|_| UpdateError::Io(ErrorKind::InvalidData))?;
        let mut parts = head.lines().next().unwrap_or("").trim().split_ascii_whitespace();
        let code: u16 = parts
            .next()
            .filter(|s| s.starts_with("HTTP/"))
            .and_then(|_| parts.next()?.parse().ok())
            .ok_or(UpdateError::Io(ErrorKind::InvalidData))?;
        rest = &rest[pos + sep..];
        if !(100..200).contains(&code) {
            return Ok((code, head, rest));
        }
    }
}
