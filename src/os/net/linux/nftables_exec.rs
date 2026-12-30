//! Subprocess runner for atomic Linux `nft -f -` script execution.

#[cfg(target_os = "linux")]
use crate::os::net::OsNetError;
use crate::os::net::OsNetResult;

#[cfg(target_os = "linux")]
pub(super) fn run_nft_script(script: &str) -> OsNetResult<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("nft").args(["-f", "-"])
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped())
        .spawn().map_err(|e| OsNetError::io("nft spawn", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).map_err(|e| OsNetError::io("nft stdin", e))?;
    }
    let out = child.wait_with_output().map_err(|e| OsNetError::io("nft wait", e))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(OsNetError::io("nft -f -", if msg.is_empty() { out.status.to_string() } else { msg }));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn run_nft_script(_script: &str) -> OsNetResult<()> {
    Err(crate::os::net::OsNetError::UnsupportedPlatform)
}
