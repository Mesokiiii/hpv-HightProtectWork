//! Pure-Rust PE64 (x86_64) and Linux static ELF64 (x86_64, no `PT_INTERP`) header verifier.

use crate::updater::error::UpdateError;
use crate::updater::self_upd::authenticode::inspect_pe_authenticode;

const PE_MACHINE_AMD64: u16 = 0x8664;
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LSB: u8 = 1;
const ELF_MACHINE_X86_64: u16 = 0x003E;
const ELF_PT_INTERP: u32 = 3;
const ELF64_PHDR_MIN_SIZE: usize = 56;
const ELF_MAX_PHDRS: usize = 256;

/// Validates binary headers as either Windows x64 `PE64` or Linux static x86_64 `ELF64`.
///
/// Immediately rejects HTML error pages, truncated downloads, wrong CPU architectures,
/// and dynamically linked Linux ELFs (`PT_INTERP` present).
pub fn verify_binary_format(bytes: &[u8]) -> Result<&'static str, UpdateError> {
    if bytes.len() < 64 {
        return Err(UpdateError::AuthenticodeFailed("binary too short for PE64/ELF64 header"));
    }
    if &bytes[0..2] == b"MZ" {
        return verify_pe64_x64(bytes);
    }
    if &bytes[0..4] == b"\x7fELF" {
        return verify_static_elf64_x64(bytes);
    }
    Err(UpdateError::AuthenticodeFailed(
        "unrecognized binary format (expected PE64 or static ELF64)",
    ))
}

fn verify_pe64_x64(bytes: &[u8]) -> Result<&'static str, UpdateError> {
    let lfanew = read_u32_le(bytes, 60) as usize;
    let Some(min_end) = lfanew.checked_add(26) else {
        return Err(UpdateError::AuthenticodeFailed("PE header offset overflow"));
    };
    if min_end > bytes.len() || &bytes[lfanew..lfanew + 4] != b"PE\0\0" {
        return Err(UpdateError::AuthenticodeFailed("invalid or truncated PE signature"));
    }
    if read_u16_le(bytes, lfanew + 4) != PE_MACHINE_AMD64 {
        return Err(UpdateError::AuthenticodeFailed("PE machine is not x86_64 (0x8664)"));
    }
    let pe = inspect_pe_authenticode(bytes);
    if !pe.is_pe || !pe.is_pe64 {
        return Err(UpdateError::AuthenticodeFailed("PE optional header is not PE32+ (PE64)"));
    }
    Ok("PE64")
}

fn verify_static_elf64_x64(bytes: &[u8]) -> Result<&'static str, UpdateError> {
    if bytes[4] != ELF_CLASS_64 || bytes[5] != ELF_DATA_LSB {
        return Err(UpdateError::AuthenticodeFailed("ELF is not little-endian ELF64"));
    }
    if read_u16_le(bytes, 18) != ELF_MACHINE_X86_64 {
        return Err(UpdateError::AuthenticodeFailed("ELF machine is not x86_64 (0x3E)"));
    }
    let phoff = usize::try_from(read_u64_le(bytes, 32))
        .map_err(|_| UpdateError::AuthenticodeFailed("ELF64 program header offset overflow"))?;
    let phentsize = read_u16_le(bytes, 54) as usize;
    let phnum = read_u16_le(bytes, 56) as usize;
    if phnum > 0 {
        if phentsize < ELF64_PHDR_MIN_SIZE || phnum > ELF_MAX_PHDRS {
            return Err(UpdateError::AuthenticodeFailed("invalid ELF64 program header table"));
        }
        let table_end = phoff
            .checked_add(phnum.saturating_mul(phentsize))
            .ok_or(UpdateError::AuthenticodeFailed("ELF64 program header overflow"))?;
        if table_end > bytes.len() {
            return Err(UpdateError::AuthenticodeFailed("truncated ELF64 program header table"));
        }
        for i in 0..phnum {
            if read_u32_le(bytes, phoff + i * phentsize) == ELF_PT_INTERP {
                return Err(UpdateError::AuthenticodeFailed(
                    "dynamic ELF with PT_INTERP rejected; static ELF64 required",
                ));
            }
        }
    }
    Ok("ELF64")
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3],
        bytes[off + 4], bytes[off + 5], bytes[off + 6], bytes[off + 7],
    ])
}
