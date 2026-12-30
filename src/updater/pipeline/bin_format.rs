//! Pure-Rust PE64 (x86_64) and Linux static ELF64 (x86_64) header verifier.

use crate::updater::error::UpdateError;
use crate::updater::self_upd::authenticode::inspect_pe_authenticode;

const PE_MACHINE_AMD64: u16 = 0x8664;
const PE_IMAGE_FILE_DLL: u16 = 0x2000;
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LSB: u8 = 1;
const ELF_TYPE_EXEC: u16 = 2;
const ELF_TYPE_DYN: u16 = 3;
const ELF_MACHINE_X86_64: u16 = 0x003E;
const ELF_PT_DYNAMIC: u32 = 2;
const ELF_PT_INTERP: u32 = 3;
const ELF64_PHDR_MIN_SIZE: usize = 56;
const ELF_MAX_PHDRS: usize = 256;

/// Validates binary headers and enforces that PE64 vs static ELF64 matches the target OS.
///
/// Rejects DLLs (`IMAGE_FILE_DLL`), `ET_NONE`/`ET_REL`/`ET_CORE`, `phnum == 0`,
/// `PT_DYNAMIC`, `PT_INTERP`, HTML error pages, and wrong CPU architectures.
pub fn verify_binary_format(bytes: &[u8]) -> Result<&'static str, UpdateError> {
    if bytes.len() < 64 {
        return Err(UpdateError::AuthenticodeFailed("binary too short for PE64/ELF64 header"));
    }
    #[cfg(windows)]
    {
        if &bytes[0..2] == b"MZ" {
            return verify_pe64_x64(bytes);
        }
        Err(UpdateError::AuthenticodeFailed("target OS Windows requires PE64 executable"))
    }
    #[cfg(not(windows))]
    {
        if &bytes[0..4] == b"\x7fELF" {
            return verify_static_elf64_x64(bytes);
        }
        Err(UpdateError::AuthenticodeFailed("target OS Unix requires static ELF64 executable"))
    }
}

pub(crate) fn verify_pe64_x64(bytes: &[u8]) -> Result<&'static str, UpdateError> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return Err(UpdateError::AuthenticodeFailed("missing MZ header"));
    }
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
    let characteristics = read_u16_le(bytes, lfanew + 22);
    if (characteristics & PE_IMAGE_FILE_DLL) != 0 {
        return Err(UpdateError::AuthenticodeFailed("PE DLL rejected; executable required"));
    }
    let pe = inspect_pe_authenticode(bytes);
    if !pe.is_pe || !pe.is_pe64 {
        return Err(UpdateError::AuthenticodeFailed("PE optional header is not PE32+ (PE64)"));
    }
    Ok("PE64")
}

pub(crate) fn verify_static_elf64_x64(bytes: &[u8]) -> Result<&'static str, UpdateError> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return Err(UpdateError::AuthenticodeFailed("missing ELF header"));
    }
    if bytes[4] != ELF_CLASS_64 || bytes[5] != ELF_DATA_LSB {
        return Err(UpdateError::AuthenticodeFailed("ELF is not little-endian ELF64"));
    }
    let e_type = read_u16_le(bytes, 16);
    if e_type != ELF_TYPE_EXEC && e_type != ELF_TYPE_DYN {
        return Err(UpdateError::AuthenticodeFailed("ELF e_type must be ET_EXEC or ET_DYN"));
    }
    if read_u16_le(bytes, 18) != ELF_MACHINE_X86_64 {
        return Err(UpdateError::AuthenticodeFailed("ELF machine is not x86_64 (0x3E)"));
    }
    let phoff = usize::try_from(read_u64_le(bytes, 32))
        .map_err(|_| UpdateError::AuthenticodeFailed("ELF64 program header offset overflow"))?;
    let phentsize = read_u16_le(bytes, 54) as usize;
    let phnum = read_u16_le(bytes, 56) as usize;
    if phnum == 0 || phentsize < ELF64_PHDR_MIN_SIZE || phnum > ELF_MAX_PHDRS {
        return Err(UpdateError::AuthenticodeFailed("invalid or empty ELF64 program header table"));
    }
    let table_end = phnum
        .checked_mul(phentsize)
        .and_then(|sz| phoff.checked_add(sz))
        .ok_or(UpdateError::AuthenticodeFailed("ELF64 program header overflow"))?;
    if table_end > bytes.len() {
        return Err(UpdateError::AuthenticodeFailed("truncated ELF64 program header table"));
    }
    for i in 0..phnum {
        let p_type = read_u32_le(bytes, phoff + i * phentsize);
        if p_type == ELF_PT_INTERP || p_type == ELF_PT_DYNAMIC {
            return Err(UpdateError::AuthenticodeFailed(
                "dynamic ELF with PT_INTERP/PT_DYNAMIC rejected; static ELF64 required",
            ));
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
