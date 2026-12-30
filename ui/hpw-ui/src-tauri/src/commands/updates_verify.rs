//! Pre-launch integrity, symlink/reparse, dual-hash, and Authenticode verification for staged updates.

use core::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::Path;

use new_hpw::crypto::hash::{Blake3Hasher, Sha3_512};
use new_hpw::lowlevel::ct::ct_eq_slice;
use new_hpw::updater::pipeline::VerifiedUpdateInfo;
#[cfg(windows)]
use new_hpw::updater::self_upd::authenticode::{inspect_pe_authenticode, verify_file_authenticode};

const HASH_CHUNK_BYTES: usize = 16 * 1024;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Full SHA3-512 + BLAKE3 digests captured right after staging to defeat later disk swaps.
pub(super) struct StagedDigest {
    pub size: u64,
    pub sha3_512: [u8; 64],
    pub blake3: [u8; 32],
}

/// Validates symlink/jail confinement and records full digests matching `manifest_info`.
pub(super) fn capture_staged_digest(
    staged_path: &Path, stage_dir: &Path, info: &VerifiedUpdateInfo,
) -> Result<StagedDigest, String> {
    let (_lock, digest, _header) = hash_confined_file(staged_path, stage_dir)?;
    if info.artifact_size != 0 && digest.size != info.artifact_size {
        return Err("Размер загруженного установщика не совпадает с манифестом".to_owned());
    }
    if !info.sha3_512_prefix.is_empty()
        && !hex_prefix_8(&digest.sha3_512).eq_ignore_ascii_case(&info.sha3_512_prefix)
    {
        return Err("Контрольная сумма SHA3-512 не совпадает с манифестом".to_owned());
    }
    if !info.blake3_prefix.is_empty()
        && !hex_prefix_8(&digest.blake3).eq_ignore_ascii_case(&info.blake3_prefix)
    {
        return Err("Контрольная сумма BLAKE3 не совпадает с манифестом".to_owned());
    }
    Ok(digest)
}

/// Re-verifies confinement, full dual-hash, and Authenticode policy while holding a share-read lock.
pub(super) fn lock_and_reverify_installer(
    staged_path: &Path, stage_dir: &Path, expected: &StagedDigest,
) -> Result<(File, Option<&'static str>), String> {
    let (file, got, header) = hash_confined_file(staged_path, stage_dir)?;
    if got.size != expected.size {
        return Err("Файл установщика был изменён перед запуском (неверный размер)".to_owned());
    }
    if !(ct_eq_slice(&got.sha3_512, &expected.sha3_512) & ct_eq_slice(&got.blake3, &expected.blake3)) {
        return Err("Файл установщика не прошёл повторную проверку SHA3-512/BLAKE3".to_owned());
    }
    Ok((file, check_authenticode_policy(staged_path, &header)?))
}

#[cfg(windows)]
fn check_authenticode_policy(path: &Path, header: &[u8]) -> Result<Option<&'static str>, String> {
    let has_cert = inspect_pe_authenticode(header).has_certificate();
    let current_trusted = std::env::current_exe().ok().is_some_and(|exe| verify_file_authenticode(&exe).is_ok());
    if has_cert || current_trusted {
        verify_file_authenticode(path)
            .map_err(|_| "Установщик отклонён Windows Authenticode (WinVerifyTrust)".to_owned())?;
        return Ok(None);
    }
    Ok(Some("без подписи Authenticode (проверен PQ+Ed25519 манифест и SHA3-512/BLAKE3)"))
}

#[cfg(not(windows))]
fn check_authenticode_policy(_path: &Path, _header: &[u8]) -> Result<Option<&'static str>, String> { Ok(None) }

fn hash_confined_file(path: &Path, stage_dir: &Path) -> Result<(File, StagedDigest, Vec<u8>), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("Не удалось проверить файл обновления: {e}"))?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() || is_reparse(&meta) {
        return Err("Файл обновления не является обычным файлом (symlink/reparse)".to_owned());
    }
    let canon_dir = fs::canonicalize(stage_dir).map_err(|e| format!("Не удалось проверить каталог обновлений: {e}"))?;
    let canon_file = fs::canonicalize(path).map_err(|e| format!("Не удалось канонизировать путь установщика: {e}"))?;
    if canon_file.parent() != Some(canon_dir.as_path()) {
        return Err("Путь установщика выходит за пределы каталога обновлений".to_owned());
    }
    let mut file = open_locked_readonly(&canon_file)?;
    let (mut sha3, mut b3) = (Sha3_512::new(), Blake3Hasher::new());
    let (mut buf, mut total, mut header) = ([0u8; HASH_CHUNK_BYTES], 0u64, Vec::with_capacity(4096));
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("Ошибка чтения установщика: {e}"))?;
        if n == 0 { break; }
        if header.len() < 4096 {
            let take = (4096 - header.len()).min(n);
            header.extend_from_slice(&buf[..take]);
        }
        sha3.update(&buf[..n]);
        b3.update(&buf[..n]);
        total = total.checked_add(n as u64).ok_or_else(|| "Переполнение размера файла".to_owned())?;
    }
    Ok((file, StagedDigest { size: total, sha3_512: sha3.finalize(), blake3: b3.finalize() }, header))
}

fn open_locked_readonly(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    { use std::os::windows::fs::OpenOptionsExt; opts.share_mode(0x1); }
    #[cfg(target_os = "linux")]
    { use std::os::unix::fs::OpenOptionsExt; opts.custom_flags(0x20000); }
    opts.open(path).map_err(|e| format!("Не удалось заблокировать файл обновления для проверки: {e}"))
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    { use std::os::windows::fs::MetadataExt; (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 }
    #[cfg(not(windows))]
    { let _ = meta; false }
}

fn hex_prefix_8(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(16);
    for b in bytes.iter().take(8) { let _ = write!(s, "{b:02x}"); }
    s
}
