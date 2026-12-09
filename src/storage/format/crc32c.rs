//! Fast Castagnoli CRC32C checksum with compile-time lookup table
//! and runtime x86_64 SSE4.2 hardware instruction dispatch.

/// Reflected Castagnoli polynomial (`0x1EDC6F41` bit-reversed).
const POLY_CASTAGNOLI: u32 = 0x82F6_3B78;

/// Compile-time 256-entry Castagnoli CRC32C lookup table.
const CRC32C_TABLE: [u32; 256] = build_table();

const fn build_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ POLY_CASTAGNOLI;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// Computes the Castagnoli CRC32C checksum of `data`.
///
/// Uses hardware SSE4.2 `crc32` instructions when available at runtime
/// on `x86_64`, falling back to the 256-entry lookup table otherwise.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Incrementally updates a Castagnoli CRC32C checksum with `data`.
#[inline]
pub fn crc32c_update(init: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if crate::lowlevel::arch::has_sse42() {
            // SAFETY: SSE4.2 availability was checked at runtime via CPUID above.
            return unsafe { crc32c_sse42(init, data) };
        }
    }
    crc32c_scalar(init, data)
}

/// Portable scalar Castagnoli CRC32C using the 256-entry lookup table.
#[inline]
pub fn crc32c_scalar(init: u32, data: &[u8]) -> u32 {
    let mut crc = !init;
    for &byte in data {
        let idx = ((crc ^ (byte as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42(init: u32, data: &[u8]) -> u32 {
    use core::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};

    let mut crc = (!init) as u64;
    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let word = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3],
            chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        crc = _mm_crc32_u64(crc, word);
    }

    let mut rem_crc = crc as u32;
    for &byte in chunks.remainder() {
        rem_crc = _mm_crc32_u8(rem_crc, byte);
    }
    !rem_crc
}
