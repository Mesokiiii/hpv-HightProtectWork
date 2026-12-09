//! Pure-Rust PE32/PE32+ Authenticode Security Directory parser (`IMAGE_DIRECTORY_ENTRY_SECURITY`).

/// Summary of pure-Rust PE/COFF Authenticode Security Directory inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeAuthenticodeInfo {
    pub is_pe: bool,
    pub is_pe64: bool,
    pub cert_table_offset: u32,
    pub cert_table_size: u32,
}

impl PeAuthenticodeInfo {
    /// Returns `true` iff this PE contains a non-empty in-bounds Authenticode certificate table.
    #[inline]
    pub const fn has_certificate(&self) -> bool {
        self.is_pe && self.cert_table_offset > 0 && self.cert_table_size >= 8
    }
}

/// Parses DOS/PE headers in pure Rust to locate `IMAGE_DIRECTORY_ENTRY_SECURITY` (index 4).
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
    let opt = match lfanew.checked_add(24) {
        Some(off) if off + 2 <= bytes.len() && &bytes[lfanew..lfanew + 4] == b"PE\0\0" => off,
        _ => return empty,
    };
    let magic = u16::from_le_bytes([bytes[opt], bytes[opt + 1]]);
    let (is_pe64, num_rva_off, sec_dir_off) = match magic {
        0x010B => (false, opt + 92, opt + 128),
        0x020B => (true, opt + 108, opt + 144),
        _ => return empty,
    };
    if sec_dir_off + 8 > bytes.len() {
        return PeAuthenticodeInfo {
            is_pe: true,
            is_pe64,
            cert_table_offset: 0,
            cert_table_size: 0,
        };
    }
    let num_rvas = read_u32_le(bytes, num_rva_off);
    if num_rvas <= 4 {
        return PeAuthenticodeInfo {
            is_pe: true,
            is_pe64,
            cert_table_offset: 0,
            cert_table_size: 0,
        };
    }
    let cert_off = read_u32_le(bytes, sec_dir_off);
    let cert_size = read_u32_le(bytes, sec_dir_off + 4);
    let in_bounds = cert_off > 0
        && cert_size >= 8
        && (cert_off as usize)
            .checked_add(cert_size as usize)
            .is_some_and(|end| end <= bytes.len());
    PeAuthenticodeInfo {
        is_pe: true,
        is_pe64,
        cert_table_offset: if in_bounds { cert_off } else { 0 },
        cert_table_size: if in_bounds { cert_size } else { 0 },
    }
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
