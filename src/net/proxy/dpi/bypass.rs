//! TCP writer applying pure-Rust TLS ClientHello multi-record DPI fragmentation.

use std::io::{self, Write};
use std::net::TcpStream;
use std::thread;
use std::time::Duration;

use crate::net::proxy::dpi::fragment::{plan_fragments, FragmentPolicy};

/// Writes `first_payload` to `stream` applying TLS ClientHello fragmentation per
/// `policy` with `TCP_NODELAY` enabled so fragments are flushed as distinct TCP
/// segments without Nagle coalescing.
///
/// Returns the total number of wire bytes written to `stream` (including added
/// 5-byte TLS record headers when split into multiple records). Non-TLS payloads
/// are written unmodified in a single write.
pub fn write_with_dpi_bypass(
    stream: &mut TcpStream,
    first_payload: &[u8],
    policy: &FragmentPolicy,
) -> io::Result<usize> {
    if first_payload.is_empty() {
        return Ok(0);
    }

    let mut fragments: Vec<Vec<u8>> = Vec::with_capacity(8);
    plan_fragments(first_payload, policy, &mut fragments);

    if fragments.len() <= 1 {
        let data = fragments.first().map(Vec::as_slice).unwrap_or(first_payload);
        stream.write_all(data)?;
        stream.flush()?;
        return Ok(data.len());
    }

    let prev_nodelay = stream.nodelay().ok();
    let _ = stream.set_nodelay(true);

    let mut total_written = 0usize;
    let delay = Duration::from_micros(policy.delay_us as u64);
    let last_idx = fragments.len() - 1;

    let write_res: io::Result<()> = (|| {
        for (idx, frag) in fragments.iter().enumerate() {
            stream.write_all(frag)?;
            stream.flush()?;
            total_written += frag.len();
            if policy.delay_us > 0 && idx < last_idx {
                thread::sleep(delay);
            }
        }
        Ok(())
    })();

    if let Some(false) = prev_nodelay {
        let _ = stream.set_nodelay(false);
    }

    write_res?;
    Ok(total_written)
}
