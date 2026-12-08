use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use flate2::read::DeflateDecoder;
use flate2::Crc;
use thiserror::Error;
use uuid::Uuid;

pub const MAX_ARCHIVE_ENTRIES: usize = 20_000;
pub const MAX_ENTRY_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB header cap
pub const MAX_TOTAL_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB archive ceiling
pub const MAX_INSPECT_ENTRY_BYTES: usize = 8 * 1024 * 1024; // 8 MiB per extracted inspectable slice
pub const MAX_TOTAL_INSPECTED_BYTES: usize = 32 * 1024 * 1024; // 32 MiB RAM ceiling for worker
pub const MAX_COMPRESSION_RATIO: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MobilePlatform {
    Android,
    Ios,
}

impl MobilePlatform {
    pub fn from_str_opt(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "android" => Some(Self::Android),
            "ios" => Some(Self::Ios),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::Ios => "ios",
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ArchiveViolation {
    #[error("Invalid archive magic bytes (expected ZIP PK\\x03\\x04 header)")]
    InvalidMagicBytes,

    #[error("Zip-Slip path traversal rejected in archive entry `{0}`")]
    ZipSlipDetected(String),

    #[error("Zip-Bomb protection triggered: {0}")]
    ZipBombDetected(String),

    #[error("Too many entries in archive ({0} > 20000 limit)")]
    TooManyEntries(usize),

    #[error("Corrupt or truncated ZIP archive: {0}")]
    CorruptArchive(String),

    #[error("Missing required platform entry `{0}`")]
    MissingPlatformEntry(&'static str),
}

/// RAII temporary workspace cleanup guard ensuring ephemeral scan files are
/// unconditionally purged from disk on completion, error, or panic.
pub struct EphemeralScanWorkdir {
    path: PathBuf,
}

impl EphemeralScanWorkdir {
    pub fn create(scan_id: Uuid) -> std::io::Result<Self> {
        let dir = std::env::temp_dir().join(format!("kawalops-mscan-{scan_id}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralScanWorkdir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone)]
pub struct GuardedArchiveContents {
    pub total_entries: usize,
    pub total_declared_uncompressed: u64,
    pub entry_names: Vec<String>,
    pub files: HashMap<String, Vec<u8>>,
}

/// Pure-Rust ZIP parser & safe bounded extractor enforcing magic bytes, anti-zip-slip,
/// compression-ratio caps, and bounded streaming decompression inside `MemoryMax=1G`.
pub struct MobileArchiveGuard;

impl MobileArchiveGuard {
    pub fn inspect_and_extract(
        archive_bytes: &[u8],
        platform: MobilePlatform,
    ) -> Result<GuardedArchiveContents, ArchiveViolation> {
        if archive_bytes.len() < 22 || &archive_bytes[..4] != b"PK\x03\x04" {
            return Err(ArchiveViolation::InvalidMagicBytes);
        }

        let eocd_pos = find_eocd(archive_bytes)
            .ok_or_else(|| ArchiveViolation::CorruptArchive("missing End of Central Directory".to_string()))?;

        let total_entries = read_u16_le(archive_bytes, eocd_pos + 10)? as usize;
        let cd_size = read_u32_le(archive_bytes, eocd_pos + 12)? as usize;
        let cd_offset = read_u32_le(archive_bytes, eocd_pos + 16)? as usize;

        if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
            return Err(ArchiveViolation::ZipBombDetected(
                "Zip64 extreme container dimensions exceed Bootstrap VPS cap".to_string(),
            ));
        }
        if total_entries > MAX_ARCHIVE_ENTRIES {
            return Err(ArchiveViolation::TooManyEntries(total_entries));
        }
        if cd_offset.checked_add(cd_size).is_none_or(|end| end > eocd_pos) {
            return Err(ArchiveViolation::CorruptArchive(
                "central directory bounds extend past EOCD".to_string(),
            ));
        }

        let mut pos = cd_offset;
        let cd_end = cd_offset + cd_size;
        let mut entry_names = Vec::with_capacity(total_entries.min(256));
        let mut total_declared_uncompressed: u64 = 0;
        let mut total_inflated_bytes: usize = 0;
        let mut files = HashMap::new();

        for idx in 0..total_entries {
            if pos + 46 > cd_end || &archive_bytes[pos..pos + 4] != b"PK\x01\x02" {
                return Err(ArchiveViolation::CorruptArchive(format!(
                    "invalid Central Directory header at entry {idx}"
                )));
            }

            let method = read_u16_le(archive_bytes, pos + 10)?;
            let expected_crc = read_u32_le(archive_bytes, pos + 16)?;
            let comp_size = u64::from(read_u32_le(archive_bytes, pos + 20)?);
            let uncomp_size = u64::from(read_u32_le(archive_bytes, pos + 24)?);
            let name_len = read_u16_le(archive_bytes, pos + 28)? as usize;
            let extra_len = read_u16_le(archive_bytes, pos + 30)? as usize;
            let comment_len = read_u16_le(archive_bytes, pos + 32)? as usize;
            let local_offset = read_u32_le(archive_bytes, pos + 42)? as usize;

            let name_start = pos + 46;
            let next_pos = name_start + name_len + extra_len + comment_len;
            if next_pos > cd_end {
                return Err(ArchiveViolation::CorruptArchive(
                    "central directory variable fields out of bounds".to_string(),
                ));
            }

            let raw_name = std::str::from_utf8(&archive_bytes[name_start..name_start + name_len])
                .map_err(|_| ArchiveViolation::CorruptArchive("non-UTF8 archive filename".to_string()))?;
            validate_safe_archive_path(raw_name)?;

            if uncomp_size > MAX_ENTRY_UNCOMPRESSED_BYTES {
                return Err(ArchiveViolation::ZipBombDetected(format!(
                    "entry `{raw_name}` uncompressed size {uncomp_size} exceeds 64 MiB limit"
                )));
            }
            if (comp_size > 0 && uncomp_size / comp_size > MAX_COMPRESSION_RATIO && uncomp_size > 1_048_576)
                || (comp_size == 0 && uncomp_size > 65_536)
            {
                return Err(ArchiveViolation::ZipBombDetected(format!(
                    "suspicious compression ratio on `{raw_name}` ({comp_size} -> {uncomp_size})"
                )));
            }

            total_declared_uncompressed = total_declared_uncompressed
                .checked_add(uncomp_size)
                .ok_or_else(|| ArchiveViolation::ZipBombDetected("integer overflow".to_string()))?;
            if total_declared_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES {
                return Err(ArchiveViolation::ZipBombDetected(format!(
                    "cumulative archive size {total_declared_uncompressed} exceeds 512 MiB ceiling"
                )));
            }

            entry_names.push(raw_name.to_string());

            if should_extract_entry(platform, raw_name) && !raw_name.ends_with('/') {
                if total_inflated_bytes < MAX_TOTAL_INSPECTED_BYTES {
                    let extracted = extract_bounded_local_entry(
                        archive_bytes,
                        local_offset,
                        method,
                        comp_size as usize,
                        uncomp_size,
                        expected_crc,
                        raw_name,
                    )?;
                    total_inflated_bytes = total_inflated_bytes.saturating_add(extracted.len());
                    if total_inflated_bytes > MAX_TOTAL_INSPECTED_BYTES {
                        return Err(ArchiveViolation::ZipBombDetected(
                            "cumulative inspected payload exceeded 32 MiB ceiling".to_string(),
                        ));
                    }
                    files.insert(raw_name.to_string(), extracted);
                }
            }

            pos = next_pos;
        }

        match platform {
            MobilePlatform::Android => {
                if !files.contains_key("AndroidManifest.xml")
                    && !entry_names.iter().any(|n| n == "AndroidManifest.xml")
                {
                    return Err(ArchiveViolation::MissingPlatformEntry("AndroidManifest.xml"));
                }
            }
            MobilePlatform::Ios => {
                let has_info_plist = entry_names
                    .iter()
                    .any(|n| is_ios_bundle_info_plist(n));
                let has_payload_app = entry_names
                    .iter()
                    .any(|n| n.starts_with("Payload/") && n.contains(".app/"));
                if !has_info_plist && !has_payload_app {
                    return Err(ArchiveViolation::MissingPlatformEntry(
                        "Payload/*.app/Info.plist",
                    ));
                }
            }
        }

        Ok(GuardedArchiveContents {
            total_entries,
            total_declared_uncompressed,
            entry_names,
            files,
        })
    }
}

pub fn is_ios_bundle_info_plist(entry: &str) -> bool {
    let mut parts = entry.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("Payload"), Some(app_dir), Some("Info.plist"), None) if app_dir.ends_with(".app")
    )
}

fn should_extract_entry(platform: MobilePlatform, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    match platform {
        MobilePlatform::Android => {
            name == "AndroidManifest.xml"
                || lower == "res/xml/network_security_config.xml"
                || (lower.starts_with("classes") && lower.ends_with(".dex"))
                || lower.ends_with("/strings.xml")
                || lower.starts_with("assets/")
                || lower.ends_with(".properties")
                || (lower.starts_with("res/") && lower.ends_with(".json"))
        }
        MobilePlatform::Ios => {
            is_ios_bundle_info_plist(name)
                || (name.starts_with("Payload/")
                    && (lower.ends_with(".plist")
                        || lower.ends_with(".json")
                        || lower.ends_with(".js")
                        || !lower.contains('.')))
        }
    }
}

pub fn validate_safe_archive_path(raw: &str) -> Result<(), ArchiveViolation> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.starts_with('/')
        || (raw.len() >= 2 && raw.as_bytes()[1] == b':')
    {
        return Err(ArchiveViolation::ZipSlipDetected(raw.to_string()));
    }
    for segment in raw.split('/') {
        if segment == ".." {
            return Err(ArchiveViolation::ZipSlipDetected(raw.to_string()));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_bounded_local_entry(
    archive: &[u8],
    local_offset: usize,
    cd_method: u16,
    comp_size: usize,
    declared_uncomp: u64,
    expected_crc: u32,
    entry_name: &str,
) -> Result<Vec<u8>, ArchiveViolation> {
    if local_offset + 30 > archive.len() || &archive[local_offset..local_offset + 4] != b"PK\x03\x04" {
        return Err(ArchiveViolation::CorruptArchive(format!(
            "missing local header for `{entry_name}`"
        )));
    }
    let l_name_len = read_u16_le(archive, local_offset + 26)? as usize;
    let l_extra_len = read_u16_le(archive, local_offset + 28)? as usize;

    let l_name_start = local_offset + 30;
    let l_name_end = l_name_start
        .checked_add(l_name_len)
        .ok_or_else(|| ArchiveViolation::CorruptArchive("local name overflow".to_string()))?;
    if l_name_end > archive.len() {
        return Err(ArchiveViolation::CorruptArchive("local name OOB".to_string()));
    }
    let local_name = std::str::from_utf8(&archive[l_name_start..l_name_end])
        .map_err(|_| ArchiveViolation::CorruptArchive("non-UTF8 local header name".to_string()))?;
    validate_safe_archive_path(local_name)?;

    let data_start = l_name_end
        .checked_add(l_extra_len)
        .ok_or_else(|| ArchiveViolation::CorruptArchive("data start overflow".to_string()))?;
    let data_end = data_start
        .checked_add(comp_size)
        .ok_or_else(|| ArchiveViolation::CorruptArchive("data end overflow".to_string()))?;
    if data_end > archive.len() {
        return Err(ArchiveViolation::CorruptArchive(format!(
            "compressed payload out of bounds on `{entry_name}`"
        )));
    }
    let compressed_slice = &archive[data_start..data_end];

    let max_read = (declared_uncomp as usize)
        .max(1024)
        .min(MAX_INSPECT_ENTRY_BYTES);

    let inflated = match cd_method {
        0 => {
            if compressed_slice.len() > MAX_INSPECT_ENTRY_BYTES {
                return Err(ArchiveViolation::ZipBombDetected(format!(
                    "stored entry `{entry_name}` exceeds inspectable cap"
                )));
            }
            compressed_slice.to_vec()
        }
        8 => {
            let mut decoder = DeflateDecoder::new(Cursor::new(compressed_slice));
            let mut out = Vec::with_capacity(declared_uncomp.min(max_read as u64) as usize);
            let mut limited = (&mut decoder).take((max_read + 1) as u64);
            limited
                .read_to_end(&mut out)
                .map_err(|e| ArchiveViolation::CorruptArchive(format!("deflate error on `{entry_name}`: {e}")))?;

            if out.len() > max_read {
                return Err(ArchiveViolation::ZipBombDetected(format!(
                    "inflated stream on `{entry_name}` exceeded bounded ceiling (declared {declared_uncomp}, limit {max_read})"
                )));
            }
            out
        }
        other => {
            return Err(ArchiveViolation::CorruptArchive(format!(
                "unsupported ZIP compression method {other} on `{entry_name}`"
            )));
        }
    };

    if expected_crc != 0 {
        let actual_crc = compute_crc32(&inflated);
        if actual_crc != expected_crc {
            return Err(ArchiveViolation::CorruptArchive(format!(
                "CRC-32 mismatch on `{entry_name}` (archive tampered or corrupt)"
            )));
        }
    }

    Ok(inflated)
}

pub fn compute_crc32(data: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(data);
    crc.sum()
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    let min_pos = data.len().saturating_sub(65_557);
    let mut i = data.len().checked_sub(22)?;
    loop {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([data[i + 20], data[i + 21]]) as usize;
            if i + 22 + comment_len == data.len() {
                return Some(i);
            }
        }
        if i == min_pos {
            break;
        }
        i -= 1;
    }
    None
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, ArchiveViolation> {
    if offset + 2 > data.len() {
        return Err(ArchiveViolation::CorruptArchive("unexpected EOF reading u16".to_string()));
    }
    Ok(u16::from_le_bytes([data[offset], data[offset + 1]]))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, ArchiveViolation> {
    if offset + 4 > data.len() {
        return Err(ArchiveViolation::CorruptArchive("unexpected EOF reading u32".to_string()));
    }
    Ok(u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]))
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use flate2::{write::DeflateEncoder, Compression};
    use std::io::Write;

    pub fn build_zip_from_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();

        for (name, content) in entries {
            let local_offset = out.len() as u32;
            let crc = super::compute_crc32(content);
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(content).unwrap();
            let comp = enc.finish().unwrap();

            // Local file header
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&8u16.to_le_bytes()); // method deflate
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&(content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&comp);

            // Central directory header
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&8u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(content.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // EOCD
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::test_helpers::build_zip_from_entries;

    #[test]
    fn rejects_spoofed_elf_or_text_without_zip_magic() {
        let err = MobileArchiveGuard::inspect_and_extract(b"\x7fELFspoofed.apk", MobilePlatform::Android)
            .expect_err("non-ZIP magic must fail immediately");
        assert!(matches!(err, ArchiveViolation::InvalidMagicBytes));
    }

    #[test]
    fn rejects_zip_slip_traversal_entries() {
        let zip = build_zip_from_entries(&[
            ("AndroidManifest.xml", b"<manifest package=\"id.test\"/>"),
            ("../../etc/passwd", b"root:x:0:0"),
        ]);
        let err = MobileArchiveGuard::inspect_and_extract(&zip, MobilePlatform::Android)
            .expect_err("traversal entry must be blocked");
        assert!(matches!(err, ArchiveViolation::ZipSlipDetected(_)));
    }

    #[test]
    fn rejects_zip_bomb_with_extreme_compression_ratio() {
        // Compress 1.5 MiB of zeros (compresses to ~1.5 KiB -> ratio > 100x)
        let big_zeros = vec![0_u8; 1_600_000];
        let zip = build_zip_from_entries(&[
            ("AndroidManifest.xml", b"<manifest package=\"id.test\"/>"),
            ("assets/bomb.txt", &big_zeros),
        ]);
        let err = MobileArchiveGuard::inspect_and_extract(&zip, MobilePlatform::Android)
            .expect_err("high compression ratio bomb must be stopped");
        assert!(matches!(err, ArchiveViolation::ZipBombDetected(_)));
    }

    #[test]
    fn rejects_zip_bomb_with_spoofed_small_header_on_deflate_stream() {
        // Build valid deflate zip with 20 KiB entry, then spoof CD/local uncomp_size header to 10 bytes
        let payload = vec![b'A'; 20_000];
        let mut zip = build_zip_from_entries(&[
            ("AndroidManifest.xml", b"<manifest package=\"id.test\"/>"),
            ("assets/fake.json", &payload),
        ]);
        // Corrupt the 20_000 (0x4e20) u32 occurrences in headers down to 10
        let target = 20_000u32.to_le_bytes();
        let small = 10u32.to_le_bytes();
        for w in 0..zip.len().saturating_sub(4) {
            if zip[w..w + 4] == target {
                zip[w..w + 4].copy_from_slice(&small);
            }
        }
        let err = MobileArchiveGuard::inspect_and_extract(&zip, MobilePlatform::Android)
            .expect_err("spoofed header stream overflow must be stopped cleanly");
        assert!(matches!(err, ArchiveViolation::ZipBombDetected(_)));
    }

    #[test]
    fn ephemeral_workdir_deletes_directory_on_drop() {
        let dir_path = {
            let guard = EphemeralScanWorkdir::create(Uuid::new_v4()).unwrap();
            let p = guard.path().to_path_buf();
            std::fs::write(p.join("probe.tmp"), b"ephemeral").unwrap();
            assert!(p.exists());
            p
        };
        assert!(!dir_path.exists());
    }
}
