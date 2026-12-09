//! Deterministic TLS ClientHello multi-record fragment planner for DPI bypass.

pub use crate::net::proxy::dpi::policy::{FragmentPolicy, TLS_MAX_RECORD_PAYLOAD};

use crate::net::proxy::dpi::tls_hello::{
    find_sni_offset, is_tls_client_hello, parse_record_header, TLS_CONTENT_HANDSHAKE,
    TLS_RECORD_HEADER_LEN,
};

/// Deterministically plans valid multi-record TLS fragments from `tls_record` into `out`.
///
/// Clears `out` before populating it. If `tls_record` is not a complete TLS
/// ClientHello record (or cannot be split), pushes `tls_record` unmodified as a
/// single entry so non-TLS protocols are never corrupted.
pub fn plan_fragments(tls_record: &[u8], policy: &FragmentPolicy, out: &mut Vec<Vec<u8>>) {
    out.clear();
    if tls_record.is_empty() {
        return;
    }

    let hdr = match parse_record_header(tls_record) {
        Some(h) if h.content_type == TLS_CONTENT_HANDSHAKE && is_tls_client_hello(tls_record) => h,
        _ => {
            out.push(tls_record.to_vec());
            return;
        }
    };

    let rec_len = hdr.length as usize;
    let rec_end = match TLS_RECORD_HEADER_LEN.checked_add(rec_len) {
        Some(end) if end <= tls_record.len() && rec_len >= 2 => end,
        _ => {
            out.push(tls_record.to_vec());
            return;
        }
    };

    let payload = &tls_record[TLS_RECORD_HEADER_LEN..rec_end];
    let n = payload.len();
    let rec_prefix = [TLS_CONTENT_HANDSHAKE, hdr.version[0], hdr.version[1]];
    let (cuts, cut_count) = compute_mandatory_cuts(&tls_record[..rec_end], n, policy);

    let cmin = policy.chunk_min.clamp(1, TLS_MAX_RECORD_PAYLOAD);
    let cmax = if policy.chunk_max == 0 {
        TLS_MAX_RECORD_PAYLOAD
    } else {
        policy.chunk_max.clamp(cmin, TLS_MAX_RECORD_PAYLOAD)
    };

    let mut seg_start = 0usize;
    for &cut in &cuts[..cut_count] {
        emit_segment(&rec_prefix, payload, seg_start, cut, cmin, cmax, out);
        seg_start = cut;
    }
    emit_segment(&rec_prefix, payload, seg_start, n, cmin, cmax, out);

    // Preserve any trailing records/bytes verbatim after the first ClientHello record.
    if rec_end < tls_record.len() {
        out.push(tls_record[rec_end..].to_vec());
    }
}

/// Returns sorted, deduplicated mandatory cut points strictly inside `1..payload_len`.
fn compute_mandatory_cuts(
    full_record: &[u8],
    payload_len: usize,
    policy: &FragmentPolicy,
) -> ([usize; 2], usize) {
    let mut cuts = [0usize; 2];
    let mut len = 0usize;

    if policy.split_pos > 0 && policy.split_pos < payload_len {
        cuts[len] = policy.split_pos;
        len += 1;
    }

    if policy.split_at_sni {
        if let Some((sni_s, sni_e)) = find_sni_offset(full_record) {
            if sni_s >= TLS_RECORD_HEADER_LEN && sni_e > sni_s {
                let ps = sni_s - TLS_RECORD_HEADER_LEN;
                let pe = sni_e - TLS_RECORD_HEADER_LEN;
                let mid = if pe - ps >= 2 { ps + (pe - ps) / 2 } else { ps };
                if mid > 0 && mid < payload_len && (len == 0 || cuts[0] != mid) {
                    cuts[len] = mid;
                    len += 1;
                }
            }
        }
    }

    if len == 2 && cuts[0] > cuts[1] {
        cuts.swap(0, 1);
    }
    (cuts, len)
}

fn emit_segment(
    prefix: &[u8; 3],
    payload: &[u8],
    start: usize,
    end: usize,
    cmin: usize,
    cmax: usize,
    out: &mut Vec<Vec<u8>>,
) {
    let mut cursor = start;
    let mut state = ((payload.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        ^ (start as u64)
        ^ 0x517C_C1B7_2722_0A95;
    while cursor < end {
        let rem = end - cursor;
        let step = if rem <= cmax {
            rem
        } else if cmin == cmax {
            cmax
        } else {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let chosen = cmin + (state as usize % ((cmax - cmin) + 1));
            chosen.min(rem)
        };
        push_tls_record(prefix, &payload[cursor..cursor + step], out);
        cursor += step;
    }
}

#[inline]
fn push_tls_record(prefix: &[u8; 3], chunk: &[u8], out: &mut Vec<Vec<u8>>) {
    let len_be = (chunk.len() as u16).to_be_bytes();
    let mut rec = Vec::with_capacity(TLS_RECORD_HEADER_LEN + chunk.len());
    rec.extend_from_slice(prefix);
    rec.extend_from_slice(&len_be);
    rec.extend_from_slice(chunk);
    out.push(rec);
}
