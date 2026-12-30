//! Pure-Rust PE32/PE32+ Authenticode Security Directory parser (`IMAGE_DIRECTORY_ENTRY_SECURITY`).

const WIN_CERT_REVISION_2_0: u16 = 0x0200;
const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
const MAX_PE_DATA_DIRS: u32 = 16;

/// Summary of pure-Rust PE/COFF Authenticode Security Directory inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeAuthenticodeInfo {
    pub is_pe: bool,
    pub is_pe64: bool,
    pub cert_table_offset: u32,
    pub cert_table_size: u32,
}

impl PeAuthenticodeInfo {
    /// Returns `true` iff this PE contains a valid in-bounds Authenticode certificate table.
    #[inline]
    pub const fn has_certificate(&self) -> bool {
        self.is_pe && self.cert_table_offset > 0 && self.cert_table_size >= 8
    }
}

/// Parses DOS/PE headers in pure Rust to locate and validate `IMAGE_DIRECTORY_ENTRY_SECURITY`.
pub fn inspect_pe_authenticode(bytes: &[u8]) -> PeAuthenticodeInfo {
    let empty = PeAuthenticodeInfo {
        is_pe: false,
        is_pe64: false,
        cert_table_offset: 0,
        cert_table_size: 0,
    };
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return empty;
    }
    let lfanew = read_u32_le(bytes, 60) as usize;
    let Some(pe_sig_end) = lfanew.checked_add(4) else { return empty; };
    let Some(opt) = lfanew.checked_add(24) else { return empty; };
    let Some(magic_end) = opt.checked_add(2) else { return empty; };
    if pe_sig_end > bytes.len() || magic_end > bytes.len() || &bytes[lfanew..pe_sig_end] != b"PE\0\0" {
        return empty;
    }
    let magic = u16::from_le_bytes([bytes[opt], bytes[opt + 1]]);
    let (is_pe64, num_rva_rel, sec_dir_rel) = match magic {
        0x010B => (false, 92usize, 128usize),
        0x020B => (true, 108usize, 144usize),
        _ => return empty,
    };
    let no_cert = PeAuthenticodeInfo { is_pe: true, is_pe64, cert_table_offset: 0, cert_table_size: 0 };
    let (Some(num_rva_off), Some(sec_dir_off)) = (opt.checked_add(num_rva_rel), opt.checked_add(sec_dir_rel)) else {
        return no_cert;
    };
    let (Some(num_rva_end), Some(sec_dir_end)) = (num_rva_off.checked_add(4), sec_dir_off.checked_add(8)) else {
        return no_cert;
    };
    if num_rva_end > bytes.len() || sec_dir_end > bytes.len() {
        return no_cert;
    }
    let size_of_opt_off = match lfanew.checked_add(20) {
        Some(o) if o.checked_add(2).is_some_and(|e| e <= bytes.len()) => o,
        _ => return no_cert,
    };
    let size_of_opt = u16::from_le_bytes([bytes[size_of_opt_off], bytes[size_of_opt_off + 1]]) as usize;
    let min_header_end = if size_of_opt > 0 {
        match opt.checked_add(size_of_opt) {
            Some(end) if end <= bytes.len() => end.max(sec_dir_end),
            _ => return no_cert,
        }
    } else {
        sec_dir_end
    };
    let num_rvas = read_u32_le(bytes, num_rva_off);
    if num_rvas <= 4 || num_rvas > MAX_PE_DATA_DIRS {
        return no_cert;
    }
    let cert_off = read_u32_le(bytes, sec_dir_off);
    let cert_size = read_u32_le(bytes, sec_dir_off + 4);
    if !validate_win_certificate(bytes, cert_off, cert_size, min_header_end) {
        return no_cert;
    }
    PeAuthenticodeInfo { is_pe: true, is_pe64, cert_table_offset: cert_off, cert_table_size: cert_size }
}

fn validate_win_certificate(bytes: &[u8], cert_off: u32, cert_size: u32, min_header_end: usize) -> bool {
    let off = cert_off as usize;
    let sz = cert_size as usize;
    if off == 0 || sz < 8 || off < min_header_end || (off & 7) != 0 {
        return false;
    }
    let Some(end) = off.checked_add(sz) else { return false; };
    if end > bytes.len() {
        return false;
    }
    let dw_len = read_u32_le(bytes, off) as usize;
    let (Some(rev_off), Some(type_off)) = (off.checked_add(4), off.checked_add(6)) else {
        return false;
    };
    let rev = u16::from_le_bytes([bytes[rev_off], bytes[rev_off + 1]]);
    let cert_type = u16::from_le_bytes([bytes[type_off], bytes[type_off + 1]]);
    dw_len >= 8 && dw_len <= sz && rev == WIN_CERT_REVISION_2_0 && cert_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA
}

#[inline]
fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}
