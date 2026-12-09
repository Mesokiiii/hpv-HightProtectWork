//! Minimal Protobuf wire encoder helpers for constructing synthetic `geoip.dat` & `geosite.dat`.

use crate::routing::geodata::varint::encode_varint;

pub(crate) fn push_varint(out: &mut Vec<u8>, v: u64) {
    let mut tmp = [0u8; 10];
    let n = encode_varint(v, &mut tmp);
    out.extend_from_slice(&tmp[..n]);
}

pub(crate) fn push_tag(out: &mut Vec<u8>, field_num: u32, wire_type: u8) {
    push_varint(out, ((field_num as u64) << 3) | (wire_type as u64));
}

pub(crate) fn push_varint_field(out: &mut Vec<u8>, field_num: u32, val: u64) {
    push_tag(out, field_num, 0);
    push_varint(out, val);
}

pub(crate) fn push_bytes_field(out: &mut Vec<u8>, field_num: u32, data: &[u8]) {
    push_tag(out, field_num, 2);
    push_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

pub(crate) fn build_cidr(ip: &[u8], prefix: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    push_bytes_field(&mut buf, 1, ip);
    if prefix != 0 {
        push_varint_field(&mut buf, 2, prefix as u64);
    }
    buf
}

pub(crate) fn build_geoip_entry(code: &str, cidrs: &[(&[u8], u32)], code_last: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    if !code_last {
        push_bytes_field(&mut buf, 1, code.as_bytes());
    }
    for &(ip, prefix) in cidrs {
        let c = build_cidr(ip, prefix);
        push_bytes_field(&mut buf, 2, &c);
    }
    if code_last {
        push_bytes_field(&mut buf, 1, code.as_bytes());
    }
    buf
}

pub(crate) fn build_domain_entry(kind: u64, value: &str, omit_zero_kind: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    if !(omit_zero_kind && kind == 0) {
        push_varint_field(&mut buf, 1, kind);
    }
    push_bytes_field(&mut buf, 2, value.as_bytes());
    buf
}

pub(crate) fn build_geosite_entry(code: &str, domains: &[(u64, &str, bool)]) -> Vec<u8> {
    let mut buf = Vec::new();
    push_bytes_field(&mut buf, 1, code.as_bytes());
    for &(kind, val, omit_zero) in domains {
        let d = build_domain_entry(kind, val, omit_zero);
        push_bytes_field(&mut buf, 2, &d);
    }
    buf
}
