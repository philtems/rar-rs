//! Safe extraction for RAR5/RAR7 archives (stored/compressed, encrypted files and
//! headers, solid files, multi-volume sets) with CRC32/BLAKE2sp verification,
//! safe paths, metadata, links and dry-run/testing.

use std::collections::HashMap;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::archive::Rar5Archive;
use crate::codec::rar5::Rar5Unpacker;
use crate::crypto::aes::CbcDecryptor;
use crate::crypto::blake2sp::Blake2sp;
use crate::crypto::crc::{crc32_update, crc32_update_parallel};
use crate::crypto::rar5::Rar5Keys;
use crate::error::{RarError, Result};
use crate::format::rar5::extra::{FileEncryption, Redirection};
use crate::format::rar5::header::{
    archive_flags, header_flags, FileHeader, HeaderType, Rar5Header,
};
use crate::format::types::{CompressionMethod, HostOs};
use crate::progress::ProgressCallback;

/// Options controlling extraction.
#[derive(Debug, Clone)]
pub struct ExtractOptions {
    /// Overwrite existing files (`-o+`). If false, existing files are skipped (`-o-`).
    pub overwrite: bool,
    /// Verify CRC32 and BLAKE2sp checksums.
    pub verify_checksums: bool,
    /// Restore Unix permissions (and file attributes where supported).
    pub restore_attributes: bool,
    /// Restore modification/access times.
    pub restore_times: bool,
    /// Restore Unix owner/group (`-ow`). Parsed and exposed in extraction options;
    /// changing ownership requires OS privileges not available through pure std.
    pub restore_owner: bool,
    /// Extract without archived directory paths (`e` command).
    pub flatten_paths: bool,
    /// Do not touch the filesystem (test command `t`).
    pub dry_run: bool,
    /// Allow Unix symlinks whose target escapes the destination (disabled by default).
    pub allow_unsafe_symlinks: bool,
    /// Password for encrypted headers (`-hp`) and/or encrypted file data (`-p`).
    pub password: Option<String>,
    /// Optional progress callback receiving cumulative uncompressed bytes.
    pub progress: Option<ProgressCallback>,
    /// Worker threads for RAR5 block-parallel decompression (1 = sequential).
    pub threads: usize,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            overwrite: true,
            verify_checksums: true,
            restore_attributes: true,
            restore_times: true,
            restore_owner: false,
            flatten_paths: false,
            dry_run: false,
            allow_unsafe_symlinks: false,
            password: None,
            progress: None,
            threads: 1,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractReport {
    pub files: usize,
    pub directories: usize,
    pub links: usize,
    pub skipped: usize,
    pub bytes_written: u64,
    pub crc_verified: usize,
    pub blake2sp_verified: usize,
}

/// Validate an archive member name and convert it to a relative safe path.
///
/// Treats both `/` and `\` as separators for cross-platform safety, rejects
/// absolute paths, `.`/`..`, NUL bytes, and drive-prefix-like components.
pub fn sanitize_archive_path(name: &str) -> Result<PathBuf> {
    if name.is_empty() {
        return Err(RarError::PathNotSafe(name.to_string()));
    }
    if name.as_bytes().contains(&0) {
        return Err(RarError::PathNotSafe(name.to_string()));
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(RarError::PathNotSafe(name.to_string()));
    }
    let mut out = PathBuf::new();
    for comp in name.split(['/', '\\']) {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." || comp.contains(':') {
            return Err(RarError::PathNotSafe(name.to_string()));
        }
        out.push(comp);
    }
    if out.as_os_str().is_empty() {
        return Err(RarError::PathNotSafe(name.to_string()));
    }
    Ok(out)
}

pub(crate) fn ensure_safe_parent(root: &Path, rel_parent: &Path, dry_run: bool) -> Result<PathBuf> {
    let mut cur = root.to_path_buf();
    for comp in rel_parent.components() {
        let Component::Normal(part) = comp else {
            return Err(RarError::PathNotSafe(rel_parent.display().to_string()));
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(RarError::PathNotSafe(cur.display().to_string()));
                }
                if !meta.is_dir() {
                    return Err(RarError::PathNotSafe(format!(
                        "{} is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !dry_run {
                    fs::create_dir(&cur)?;
                }
            }
            Err(e) => return Err(RarError::Io(e)),
        }
    }
    Ok(cur)
}

pub(crate) fn target_path_for(root: &Path, rel: &Path, dry_run: bool) -> Result<PathBuf> {
    let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
    let parent = ensure_safe_parent(root, parent_rel, dry_run)?;
    Ok(parent.join(rel.file_name().unwrap()))
}

pub(crate) fn prepare_dest_root(dest: &Path, dry_run: bool) -> Result<PathBuf> {
    if dry_run {
        // Still reject an existing symlink destination root.
        if let Ok(meta) = fs::symlink_metadata(dest) {
            if meta.file_type().is_symlink() {
                return Err(RarError::PathNotSafe(dest.display().to_string()));
            }
        }
        return Ok(dest.to_path_buf());
    }
    fs::create_dir_all(dest)?;
    let canon = fs::canonicalize(dest)?;
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            return Err(RarError::PathNotSafe(dest.display().to_string()));
        }
    }
    Ok(canon)
}

fn file_time_to_system(value: u64, is_unix: bool, nanos: Option<u32>) -> Option<SystemTime> {
    if is_unix {
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(value, nanos.unwrap_or(0)))
    } else {
        // Windows FILETIME: 100 ns intervals since 1601-01-01.
        const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
        let secs_1601 = value / 10_000_000;
        let rem = (value % 10_000_000) as u32;
        if secs_1601 < EPOCH_DIFF_SECS {
            return None;
        }
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs_1601 - EPOCH_DIFF_SECS, rem * 100))
    }
}

fn member_times(
    file: &crate::format::rar5::header::FileHeader,
) -> (Option<SystemTime>, Option<SystemTime>) {
    if let Some(ft) = file.file_time() {
        let mtime = ft
            .mtime
            .and_then(|v| file_time_to_system(v, ft.is_unix(), ft.mtime_ns))
            .or_else(|| {
                file.mtime
                    .and_then(|v| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(v as u64)))
            });
        let atime = ft
            .atime
            .and_then(|v| file_time_to_system(v, ft.is_unix(), ft.atime_ns));
        (mtime, atime)
    } else {
        let mtime = file
            .mtime
            .and_then(|v| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(v as u64)));
        (mtime, None)
    }
}

fn apply_times_to_file(
    file: &File,
    mtime: Option<SystemTime>,
    atime: Option<SystemTime>,
) -> Result<()> {
    if mtime.is_none() && atime.is_none() {
        return Ok(());
    }
    let mut times = FileTimes::new();
    if let Some(t) = mtime {
        times = times.set_modified(t);
    }
    if let Some(t) = atime {
        times = times.set_accessed(t);
    }
    file.set_times(times)?;
    Ok(())
}

pub(crate) fn apply_times_to_path(
    path: &Path,
    mtime: Option<SystemTime>,
    atime: Option<SystemTime>,
) -> Result<()> {
    if mtime.is_none() && atime.is_none() {
        return Ok(());
    }
    let file = File::open(path)?;
    apply_times_to_file(&file, mtime, atime)
}

#[cfg(unix)]
pub(crate) fn apply_permissions(path: &Path, mode: u64, host: HostOs) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if host == HostOs::Unix && mode != 0 {
        let perm = fs::Permissions::from_mode((mode & 0o7777) as u32);
        fs::set_permissions(path, perm)?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn apply_permissions(_path: &Path, _mode: u64, _host: HostOs) -> Result<()> {
    Ok(())
}

pub(crate) fn validate_symlink_target(link_rel: &Path, target: &str) -> Result<()> {
    if target.is_empty() || target.as_bytes().contains(&0) {
        return Err(RarError::PathNotSafe(target.to_string()));
    }
    // Reject absolute targets.
    if target.starts_with('/') || target.starts_with('\\') {
        return Err(RarError::PathNotSafe(format!("symlink target {target:?}")));
    }
    // Windows drive/UNC style absolute.
    let bytes = target.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return Err(RarError::PathNotSafe(format!("symlink target {target:?}")));
    }
    // Resolve lexically relative to the link's parent directory and ensure it
    // never escapes above the destination root.
    let mut depth: i32 = link_rel
        .parent()
        .map(|p| p.components().count() as i32)
        .unwrap_or(0);
    for comp in target.split(['/', '\\']) {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            depth -= 1;
            if depth < 0 {
                return Err(RarError::PathNotSafe(format!(
                    "symlink target {target:?} escapes destination"
                )));
            }
        } else {
            depth += 1;
        }
    }
    Ok(())
}

pub(crate) fn remove_existing_target(path: &Path, overwrite: bool) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !overwrite {
                return Ok(false);
            }
            if meta.is_dir() {
                return Err(RarError::PathNotSafe(format!(
                    "cannot overwrite directory with file: {}",
                    path.display()
                )));
            }
            // Remove symlinks/files without following them.
            fs::remove_file(path)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(RarError::Io(e)),
    }
}

pub(crate) struct PendingDir {
    pub(crate) path: PathBuf,
    pub(crate) mode: u64,
    pub(crate) host: HostOs,
    pub(crate) mtime: Option<SystemTime>,
    pub(crate) atime: Option<SystemTime>,
}

/// Supertrait for random-access archive volumes.
pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

/// Extract all entries of a single volume parsed in `archive` from `reader`.
pub fn extract_archive<R: Read + Seek>(
    reader: &mut R,
    archive: &Rar5Archive,
    destination: &Path,
    options: &ExtractOptions,
) -> Result<ExtractReport> {
    let mut volumes: [&mut dyn ReadSeek; 1] = [reader];
    let archives: [&Rar5Archive; 1] = [archive];
    extract_core(&mut volumes, &archives, destination, options)
}

struct FilePart {
    volume: usize,
    header: Rar5Header,
}

enum Entry {
    Directory {
        header: Rar5Header,
    },
    Redirection {
        header: Rar5Header,
    },
    File {
        parts: Vec<FilePart>,
        final_header: Rar5Header,
    },
}

fn collect_entries(archives: &[&Rar5Archive]) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut open_file: Option<usize> = None;

    for (vi, ar) in archives.iter().enumerate() {
        // Validate volume numbering in the main header.
        let main = ar
            .headers
            .iter()
            .find(|h| h.header_type == HeaderType::Main)
            .ok_or(RarError::InvalidHeader("missing main header"))?;
        let (flags, vol, _) = main
            .main_header()
            .ok_or(RarError::InvalidHeader("invalid main header"))?;
        if vi == 0 {
            if let Some(v) = vol {
                if v != 0 {
                    return Err(RarError::InvalidHeader("volume number mismatch"));
                }
            }
        } else {
            if flags & archive_flags::VOLUME == 0 {
                return Err(RarError::InvalidHeader("volume flag missing"));
            }
            match vol {
                Some(v) if v == vi as u64 => {}
                Some(_) => return Err(RarError::InvalidHeader("volume number mismatch")),
                None => return Err(RarError::InvalidHeader("volume number missing")),
            }
        }

        for h in &ar.headers {
            let Some(file) = h.file_header() else {
                continue;
            };
            let from_prev = h.flags & header_flags::DATA_CONTINUES_FROM_PREVIOUS != 0;
            let in_next = h.flags & header_flags::DATA_CONTINUES_IN_NEXT != 0;
            if from_prev {
                let idx = open_file.ok_or(RarError::InvalidHeader(
                    "split part continues from previous without first part",
                ))?;
                let Entry::File {
                    parts,
                    final_header,
                } = &mut entries[idx]
                else {
                    return Err(RarError::InvalidHeader("invalid split continuation"));
                };
                if final_header
                    .file_header()
                    .is_none_or(|f| f.name != file.name)
                {
                    return Err(RarError::InvalidHeader("split part name mismatch"));
                }
                parts.push(FilePart {
                    volume: vi,
                    header: h.clone(),
                });
                *final_header = h.clone();
                if !in_next {
                    open_file = None;
                }
            } else {
                if open_file.is_some() {
                    return Err(RarError::InvalidHeader(
                        "split file expected continuation in next volume",
                    ));
                }
                if file.is_directory() {
                    entries.push(Entry::Directory { header: h.clone() });
                } else if file.redirection().is_some() {
                    entries.push(Entry::Redirection { header: h.clone() });
                } else {
                    entries.push(Entry::File {
                        parts: vec![FilePart {
                            volume: vi,
                            header: h.clone(),
                        }],
                        final_header: h.clone(),
                    });
                    if in_next {
                        open_file = Some(entries.len() - 1);
                    }
                }
            }
        }
    }
    if open_file.is_some() {
        return Err(RarError::Truncated(
            "split file missing continuation volume",
        ));
    }
    // A trailing volume whose end header announces another volume is incomplete.
    if let Some(last) = archives.last() {
        if let Some(end) = last
            .headers
            .iter()
            .rev()
            .find(|h| h.header_type == HeaderType::EndOfArchive)
        {
            if let crate::format::rar5::header::HeaderPayload::EndOfArchive { flags } = &end.payload
            {
                if flags & 0x0001 != 0 {
                    return Err(RarError::Truncated("volume set incomplete"));
                }
            }
        }
    }
    Ok(entries)
}

fn derive_keys_cached(
    cache: &mut HashMap<([u8; 16], u8), Rar5Keys>,
    password: &str,
    salt: &[u8; 16],
    kdf_count: u8,
) -> Result<Rar5Keys> {
    let cache_key = (*salt, kdf_count);
    if let Some(keys) = cache.get(&cache_key) {
        return Ok(keys.clone());
    }
    let keys = Rar5Keys::derive(password.as_bytes(), salt, kdf_count)?;
    cache.insert(cache_key, keys.clone());
    Ok(keys)
}

fn validate_parts_encryption(parts: &[FilePart], final_header: &FileHeader) -> Result<()> {
    let any = parts.iter().any(|p| {
        p.header
            .file_header()
            .is_some_and(|f| f.encryption().is_some())
    });
    if !any {
        return Ok(());
    }
    let first = parts[0]
        .header
        .file_header()
        .and_then(|f| f.encryption())
        .ok_or(RarError::InvalidHeader("split part encryption mismatch"))?;
    for p in parts {
        let f = p
            .header
            .file_header()
            .ok_or(RarError::InvalidHeader("missing file header"))?;
        let enc = f
            .encryption()
            .ok_or(RarError::InvalidHeader("split part encryption mismatch"))?;
        if enc.version != first.version
            || enc.kdf_count != first.kdf_count
            || enc.salt != first.salt
            || enc.iv != first.iv
        {
            return Err(RarError::InvalidHeader("split part encryption mismatch"));
        }
    }
    if final_header.encryption().is_none() {
        return Err(RarError::InvalidHeader("split part encryption mismatch"));
    }
    Ok(())
}

const PACKED_STREAM_CHUNK: usize = 32 * 1024;

struct StreamPart {
    volume: usize,
    offset: u64,
    size: u64,
    verify_header: Option<FileHeader>,
}

/// Pull-based reader for compressed or encrypted packed data.
///
/// Reads volume spans on demand in 32 KiB chunks and decrypts AES-256-CBC one
/// 16-byte block at a time, carrying the chaining value across chunks and split
/// volumes. Non-final split parts are checksummed on their raw packed bytes as
/// they are consumed.
struct PackedStream<'a, 'v> {
    volumes: &'a mut [&'v mut dyn ReadSeek],
    parts: Vec<StreamPart>,
    part_idx: usize,
    part_remaining: u64,
    part_crc: u32,
    part_blake: Blake2sp,
    total_remaining: u64,
    total_len: u64,
    buf: Vec<u8>,
    buf_pos: usize,
    buf_len: usize,
    decrypt: Option<CbcDecryptor>,
    file_name: String,
    keys: Option<Rar5Keys>,
}

impl<'a, 'v> PackedStream<'a, 'v> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        volumes: &'a mut [&'v mut dyn ReadSeek],
        parts: &[FilePart],
        archives: &[&Rar5Archive],
        file: &FileHeader,
        keys: Option<&Rar5Keys>,
        verify_checksums_enabled: bool,
        encryption: Option<(&[u8; 32], &[u8; 16])>,
    ) -> Result<Self> {
        let mut stream_parts = Vec::with_capacity(parts.len());
        let mut total: u64 = 0;
        for part in parts {
            let pf = part
                .header
                .file_header()
                .ok_or(RarError::InvalidHeader("missing file header"))?;
            let archive = archives[part.volume];
            let offset = part.header.data_offset;
            let size = part.header.data_size;
            if offset
                .checked_add(size)
                .is_none_or(|end| end > archive.file_len)
            {
                return Err(RarError::Truncated("file data area"));
            }
            total = total
                .checked_add(size)
                .ok_or(RarError::LimitExceeded("split file size"))?;
            let verify_header = if part.header.flags & header_flags::DATA_CONTINUES_IN_NEXT != 0
                && verify_checksums_enabled
            {
                Some(pf.clone())
            } else {
                None
            };
            stream_parts.push(StreamPart {
                volume: part.volume,
                offset,
                size,
                verify_header,
            });
        }
        if encryption.is_some() && !total.is_multiple_of(16) {
            return Err(RarError::Crypto(
                "ciphertext length is not a multiple of 16",
            ));
        }
        let decrypt = encryption.map(|(key, iv)| CbcDecryptor::new(key, iv));
        let mut stream = Self {
            volumes,
            parts: stream_parts,
            part_idx: 0,
            part_remaining: 0,
            part_crc: 0xFFFF_FFFF,
            part_blake: Blake2sp::new(),
            total_remaining: total,
            total_len: total,
            buf: Vec::new(),
            buf_pos: 0,
            buf_len: 0,
            decrypt,
            file_name: file.name.clone(),
            keys: keys.cloned(),
        };
        if stream.parts.is_empty() {
            return Err(RarError::InvalidHeader("missing file data parts"));
        }
        stream.start_part()?;
        Ok(stream)
    }

    fn start_part(&mut self) -> Result<()> {
        let part = &self.parts[self.part_idx];
        self.part_remaining = part.size;
        self.part_crc = 0xFFFF_FFFF;
        self.part_blake = Blake2sp::new();
        self.volumes[part.volume].seek(SeekFrom::Start(part.offset))?;
        Ok(())
    }

    fn finish_part(&mut self) -> Result<()> {
        let idx = self.part_idx;
        if let Some(header) = self.parts[idx].verify_header.clone() {
            let crc = self.part_crc ^ 0xFFFF_FFFF;
            let blake = std::mem::replace(&mut self.part_blake, Blake2sp::new()).finalize();
            verify_checksums(&self.file_name, &header, crc, &blake, self.keys.as_ref())?;
        }
        self.part_idx += 1;
        if self.part_idx < self.parts.len() {
            self.start_part()?;
        }
        Ok(())
    }

    fn read_raw_exact(&mut self, out: &mut [u8]) -> Result<()> {
        let mut written = 0usize;
        while written < out.len() {
            if self.part_idx >= self.parts.len() {
                return Err(RarError::Truncated("file data area"));
            }
            if self.part_remaining == 0 {
                self.finish_part()?;
                continue;
            }
            let part = &self.parts[self.part_idx];
            let take = out
                .len()
                .saturating_sub(written)
                .min(usize::try_from(self.part_remaining).unwrap_or(usize::MAX));
            self.volumes[part.volume].read_exact(&mut out[written..written + take])?;
            if self.parts[self.part_idx].verify_header.is_some() {
                self.part_blake.update(&out[written..written + take]);
                self.part_crc = crc32_update(self.part_crc, &out[written..written + take]);
            }
            self.part_remaining -= take as u64;
            written += take;
            if self.part_remaining == 0 {
                self.finish_part()?;
            }
        }
        Ok(())
    }

    fn read_plain_exact(&mut self, out: &mut [u8]) -> Result<()> {
        let mut off = 0usize;
        while off < out.len() {
            if self.buf_pos < self.buf_len {
                let take = (self.buf_len - self.buf_pos).min(out.len() - off);
                out[off..off + take].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + take]);
                self.buf_pos += take;
                off += take;
                continue;
            }
            if self.total_remaining == 0 {
                return Err(RarError::Truncated("file data area"));
            }
            let want = (PACKED_STREAM_CHUNK as u64).min(self.total_remaining) as usize;
            let mut chunk = std::mem::take(&mut self.buf);
            if chunk.len() < want {
                chunk.resize(want, 0);
            }
            let read_result = self.read_raw_exact(&mut chunk[..want]);
            self.buf = chunk;
            read_result?;
            self.total_remaining -= want as u64;
            if let Some(dec) = self.decrypt.as_mut() {
                dec.decrypt_in_place(&mut self.buf[..want])?;
            }
            self.buf_pos = 0;
            self.buf_len = want;
        }
        Ok(())
    }

    fn total_len(&self) -> u64 {
        self.total_len
    }
}

struct FileSink {
    file: Option<File>,
    blake: Blake2sp,
    crc_state: u32,
    seen: u64,
    hash_enabled: bool,
    compute_crc: bool,
    compute_blake: bool,
    threads: usize,
}

impl FileSink {
    fn new(
        file: Option<File>,
        hash_enabled: bool,
        compute_crc: bool,
        compute_blake: bool,
        threads: usize,
    ) -> Self {
        Self {
            file,
            blake: Blake2sp::new(),
            crc_state: 0xFFFF_FFFF,
            seen: 0,
            hash_enabled,
            compute_crc,
            compute_blake,
            threads,
        }
    }

    #[inline]
    fn write(&mut self, chunk: &[u8]) -> Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.seen += chunk.len() as u64;
        if self.hash_enabled {
            if self.compute_crc {
                self.crc_state = if self.threads > 1 && chunk.len() >= 256 * 1024 {
                    crc32_update_parallel(self.crc_state, chunk, self.threads)
                } else {
                    crc32_update(self.crc_state, chunk)
                };
            }
            if self.compute_blake {
                if self.threads > 1 && chunk.len() >= 128 * 1024 {
                    self.blake.update_parallel(chunk, self.threads);
                } else {
                    self.blake.update(chunk);
                }
            }
        }
        if let Some(f) = self.file.as_mut() {
            f.write_all(chunk)?;
        }
        Ok(())
    }

    fn finalize_blake(&mut self) -> [u8; 32] {
        let blake = std::mem::replace(&mut self.blake, Blake2sp::new());
        blake.finalize()
    }

    fn finalize_crc(&self) -> u32 {
        self.crc_state ^ 0xFFFF_FFFF
    }
}

struct TargetCleanup<'a> {
    path: &'a Path,
    armed: bool,
}

impl Drop for TargetCleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(self.path);
        }
    }
}

fn stream_data_area<F>(
    reader: &mut dyn ReadSeek,
    offset: u64,
    size: u64,
    mut consume: F,
) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    reader.seek(SeekFrom::Start(offset))?;
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let take = remaining.min(buf.len() as u64) as usize;
        reader.read_exact(&mut buf[..take])?;
        consume(&buf[..take])?;
        remaining -= take as u64;
    }
    Ok(())
}

pub(crate) fn extract_core(
    volumes: &mut [&mut dyn ReadSeek],
    archives: &[&Rar5Archive],
    destination: &Path,
    options: &ExtractOptions,
) -> Result<ExtractReport> {
    if volumes.is_empty() || volumes.len() != archives.len() {
        return Err(RarError::InvalidHeader("volume/archive count mismatch"));
    }
    for archive in archives {
        if archive.has_encrypted_headers && !archive.headers_decrypted {
            return Err(RarError::PasswordRequired);
        }
    }
    let entries = collect_entries(archives)?;
    let total_bytes: u64 = entries
        .iter()
        .map(|entry| match entry {
            Entry::File { final_header, .. } => final_header
                .file_header()
                .filter(|f| !f.unpacked_size_unknown())
                .map(|f| f.unpacked_size)
                .unwrap_or(0),
            _ => 0,
        })
        .fold(0u64, u64::saturating_add);
    if let Some(cb) = &options.progress {
        cb.report(0, total_bytes);
    }
    let mut done_bytes: u64 = 0;
    let root = prepare_dest_root(destination, options.dry_run)?;
    if !options.dry_run {
        fs::create_dir_all(&root)?;
    }
    let mut report = ExtractReport::default();
    let mut pending_dirs: Vec<PendingDir> = Vec::new();
    let mut unpacker = Rar5Unpacker::new();
    let mut key_cache: HashMap<([u8; 16], u8), Rar5Keys> = HashMap::new();

    for entry in &entries {
        match entry {
            Entry::Directory { header } => {
                let file = header.file_header().unwrap();
                let rel = sanitize_archive_path(&file.name)?;
                if options.flatten_paths {
                    continue;
                }
                let target = target_path_for(&root, &rel, options.dry_run)?;
                if !options.dry_run {
                    match fs::symlink_metadata(&target) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() || !meta.is_dir() {
                                return Err(RarError::PathNotSafe(target.display().to_string()));
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            fs::create_dir_all(&target)?;
                        }
                        Err(e) => return Err(RarError::Io(e)),
                    }
                }
                let (mtime, atime) = member_times(file);
                report.directories += 1;
                if !options.dry_run {
                    pending_dirs.push(PendingDir {
                        path: target,
                        mode: file.attributes,
                        host: file.host_os,
                        mtime,
                        atime,
                    });
                }
            }
            Entry::Redirection { header } => {
                let file = header.file_header().unwrap();
                let rel = sanitize_archive_path(&file.name)?;
                let target = if options.flatten_paths {
                    let name = rel
                        .file_name()
                        .ok_or_else(|| RarError::PathNotSafe(file.name.clone()))?;
                    root.join(name)
                } else {
                    target_path_for(&root, &rel, options.dry_run)?
                };
                let redir = file.redirection().unwrap();
                match redir.redir_type {
                    Redirection::TYPE_UNIX_SYMLINK
                    | Redirection::TYPE_WINDOWS_SYMLINK
                    | Redirection::TYPE_WINDOWS_JUNCTION => {
                        if !options.allow_unsafe_symlinks {
                            validate_symlink_target(&rel, &redir.target)?;
                        }
                        if options.dry_run {
                            report.links += 1;
                            continue;
                        }
                        ensure_safe_parent(
                            &root,
                            rel.parent().unwrap_or_else(|| Path::new("")),
                            false,
                        )?;
                        if !remove_existing_target(&target, options.overwrite)? {
                            report.skipped += 1;
                            continue;
                        }
                        #[cfg(unix)]
                        {
                            std::os::unix::fs::symlink(&redir.target, &target)?;
                        }
                        #[cfg(not(unix))]
                        {
                            return Err(RarError::UnsupportedFeature(
                                "symlink extraction only implemented on Unix".to_string(),
                            ));
                        }
                        report.links += 1;
                    }
                    Redirection::TYPE_HARD_LINK => {
                        let source_rel = sanitize_archive_path(&redir.target)?;
                        let source_path = root.join(&source_rel);
                        if options.dry_run {
                            report.links += 1;
                            continue;
                        }
                        if !fs::symlink_metadata(&source_path)
                            .map(|m| m.is_file())
                            .unwrap_or(false)
                        {
                            return Err(RarError::UnsupportedFeature(format!(
                                "hard link target not already extracted: {} -> {}",
                                file.name, redir.target
                            )));
                        }
                        ensure_safe_parent(
                            &root,
                            rel.parent().unwrap_or_else(|| Path::new("")),
                            false,
                        )?;
                        if !remove_existing_target(&target, options.overwrite)? {
                            report.skipped += 1;
                            continue;
                        }
                        fs::hard_link(&source_path, &target)?;
                        report.links += 1;
                    }
                    Redirection::TYPE_FILE_COPY => {
                        let source_rel = sanitize_archive_path(&redir.target)?;
                        let source_path = root.join(&source_rel);
                        if options.dry_run {
                            report.links += 1;
                            continue;
                        }
                        if !fs::symlink_metadata(&source_path)
                            .map(|m| m.is_file())
                            .unwrap_or(false)
                        {
                            return Err(RarError::UnsupportedFeature(format!(
                                "file reference target not already extracted: {} -> {}",
                                file.name, redir.target
                            )));
                        }
                        ensure_safe_parent(
                            &root,
                            rel.parent().unwrap_or_else(|| Path::new("")),
                            false,
                        )?;
                        if !remove_existing_target(&target, options.overwrite)? {
                            report.skipped += 1;
                            continue;
                        }
                        fs::copy(&source_path, &target)?;
                        report.files += 1;
                    }
                    other => {
                        return Err(RarError::UnsupportedFeature(format!(
                            "redirection type {other}: {}",
                            file.name
                        )));
                    }
                }
            }
            Entry::File {
                parts,
                final_header,
            } => {
                let file = final_header
                    .file_header()
                    .ok_or(RarError::InvalidHeader("missing file header"))?;
                let rel = sanitize_archive_path(&file.name)?;
                let target = if options.flatten_paths {
                    let name = rel
                        .file_name()
                        .ok_or_else(|| RarError::PathNotSafe(file.name.clone()))?;
                    root.join(name)
                } else {
                    target_path_for(&root, &rel, options.dry_run)?
                };

                validate_parts_encryption(parts, file)?;
                let enc = file.encryption().cloned();
                let mut keys_opt: Option<Rar5Keys> = None;
                if let Some(enc) = &enc {
                    if enc.version != 0 {
                        return Err(RarError::UnsupportedVersion(enc.version));
                    }
                    let password = options
                        .password
                        .as_deref()
                        .ok_or(RarError::PasswordRequired)?;
                    let keys =
                        derive_keys_cached(&mut key_cache, password, &enc.salt, enc.kdf_count)?;
                    if let Some(check) = &enc.check_value {
                        keys.verify_check_value(check)?;
                    }
                    keys_opt = Some(keys);
                }

                let is_store = file.compression.method == CompressionMethod::Store;

                // Unencrypted stored files can be streamed directly from the
                // volume readers without materializing the whole file.
                if is_store && enc.is_none() {
                    let mut total_packed: u64 = 0;
                    for part in parts {
                        let archive = archives[part.volume];
                        let offset = part.header.data_offset;
                        let size = part.header.data_size;
                        if offset
                            .checked_add(size)
                            .is_none_or(|end| end > archive.file_len)
                        {
                            return Err(RarError::Truncated("file data area"));
                        }
                        total_packed = total_packed
                            .checked_add(size)
                            .ok_or(RarError::LimitExceeded("split file size"))?;
                    }
                    if total_packed != file.unpacked_size && !file.unpacked_size_unknown() {
                        return Err(RarError::InvalidHeader(
                            "stored file data size differs from unpacked size",
                        ));
                    }
                }

                let existing = fs::symlink_metadata(&target).ok();
                if let Some(meta) = &existing {
                    if meta.is_dir() {
                        return Err(RarError::PathNotSafe(format!(
                            "cannot overwrite directory with file: {}",
                            target.display()
                        )));
                    }
                }
                let skip_existing = existing.is_some() && !options.overwrite && !options.dry_run;

                let mut cleanup = TargetCleanup {
                    path: &target,
                    armed: false,
                };
                let mut out_file: Option<File> = None;
                if !options.dry_run && !skip_existing {
                    if existing
                        .as_ref()
                        .is_some_and(|m| m.file_type().is_symlink())
                    {
                        fs::remove_file(&target)?;
                    }
                    let mut opts = OpenOptions::new();
                    opts.write(true).create(true).truncate(true);
                    out_file = Some(opts.open(&target)?);
                    cleanup.armed = true;
                }
                let compute_crc = file.data_crc32.is_some();
                let compute_blake = file.file_hash().and_then(|h| h.as_blake2sp()).is_some();
                let mut sink = FileSink::new(
                    out_file,
                    !skip_existing,
                    compute_crc,
                    compute_blake,
                    options.threads,
                );

                let progress_cb = options.progress.as_ref();
                let base_done = done_bytes;
                let report_partial = |produced: u64| {
                    if let Some(cb) = progress_cb {
                        let current = base_done.saturating_add(produced);
                        cb.report(current, total_bytes.max(current));
                    }
                };

                let file_progress_bytes;
                if is_store && enc.is_none() {
                    for part in parts {
                        let pf = part
                            .header
                            .file_header()
                            .ok_or(RarError::InvalidHeader("missing file header"))?;
                        let offset = part.header.data_offset;
                        let size = part.header.data_size;
                        let verify_part = part.header.flags & header_flags::DATA_CONTINUES_IN_NEXT
                            != 0
                            && options.verify_checksums;
                        let mut part_blake = Blake2sp::new();
                        let mut part_crc = 0xFFFF_FFFFu32;
                        stream_data_area(volumes[part.volume], offset, size, |chunk| {
                            sink.write(chunk)?;
                            if verify_part {
                                part_blake.update(chunk);
                                part_crc = crc32_update(part_crc, chunk);
                            }
                            report_partial(sink.seen);
                            Ok(())
                        })?;
                        if verify_part {
                            let hash = part_blake.finalize();
                            verify_checksums(
                                &file.name,
                                pf,
                                part_crc ^ 0xFFFF_FFFF,
                                &hash,
                                keys_opt.as_ref(),
                            )?;
                        }
                    }
                    file_progress_bytes = if file.unpacked_size_unknown() {
                        sink.seen
                    } else {
                        file.unpacked_size
                    };
                } else {
                    let encryption = enc
                        .as_ref()
                        .map(|e| (&keys_opt.as_ref().unwrap().key, &e.iv));
                    let mut stream = PackedStream::new(
                        volumes,
                        parts,
                        archives,
                        file,
                        keys_opt.as_ref(),
                        options.verify_checksums,
                        encryption,
                    )?;
                    if is_store {
                        if file.unpacked_size_unknown() {
                            return Err(RarError::UnsupportedFeature(
                                "encrypted stored file with unknown size".to_string(),
                            ));
                        }
                        if stream.total_len() < file.unpacked_size {
                            return Err(RarError::Truncated("encrypted stored file data"));
                        }
                        let mut remaining = file.unpacked_size;
                        let mut buf = [0u8; 64 * 1024];
                        while remaining > 0 {
                            let take = remaining.min(buf.len() as u64) as usize;
                            stream.read_plain_exact(&mut buf[..take])?;
                            sink.write(&buf[..take])?;
                            report_partial(sink.seen);
                            remaining -= take as u64;
                        }
                        file_progress_bytes = file.unpacked_size;
                    } else {
                        let expected = if file.unpacked_size_unknown() {
                            None
                        } else {
                            Some(file.unpacked_size)
                        };
                        unpacker.decode_file_streaming(
                            |dst| stream.read_plain_exact(dst),
                            expected,
                            file.compression.solid,
                            file.compression.algorithm,
                            file.compression.dictionary_size,
                            Some(&report_partial),
                            options.threads,
                            |chunk| sink.write(chunk),
                        )?;
                        file_progress_bytes = if file.unpacked_size_unknown() {
                            sink.seen
                        } else {
                            file.unpacked_size
                        };
                    }
                }

                done_bytes = done_bytes.saturating_add(file_progress_bytes);
                if let Some(cb) = &options.progress {
                    cb.report(done_bytes, total_bytes.max(done_bytes));
                }
                if skip_existing {
                    report.skipped += 1;
                    continue;
                }

                let bytes_written = sink.seen;
                let hash = sink.finalize_blake();
                let crc = sink.finalize_crc();
                let out_file = sink.file.take();
                if options.verify_checksums {
                    let (crc_done, hash_done) =
                        verify_checksums(&file.name, file, crc, &hash, keys_opt.as_ref())?;
                    if crc_done {
                        report.crc_verified += 1;
                    }
                    if hash_done {
                        report.blake2sp_verified += 1;
                    }
                }
                if let Some(mut f) = out_file {
                    if let Err(e) = f.flush() {
                        return Err(RarError::Io(e));
                    }
                    let (mtime, atime) = member_times(file);
                    if options.restore_times {
                        if let Err(e) = apply_times_to_file(&f, mtime, atime) {
                            return Err(e);
                        }
                    }
                    drop(f);
                    if options.restore_attributes {
                        apply_permissions(&target, file.attributes, file.host_os)?;
                    }
                }
                cleanup.armed = false;
                report.bytes_written += bytes_written;
                report.files += 1;
            }
        }
    }

    // Apply directory permissions/times last (children creation changes dir mtime).
    for dir in pending_dirs.into_iter().rev() {
        if options.restore_attributes {
            apply_permissions(&dir.path, dir.mode, dir.host)?;
        }
        if options.restore_times {
            apply_times_to_path(&dir.path, dir.mtime, dir.atime)?;
        }
    }
    if let Some(cb) = &options.progress {
        let total = total_bytes.max(done_bytes);
        cb.report(total, total);
    }

    Ok(report)
}

fn verify_checksums(
    name: &str,
    file: &FileHeader,
    crc: u32,
    blake: &[u8; 32],
    keys: Option<&Rar5Keys>,
) -> Result<(bool, bool)> {
    let mut crc_done = false;
    let mut hash_done = false;
    let tweaked = file
        .encryption()
        .is_some_and(|e| e.flags & FileEncryption::TWEAKED_CHECKSUMS != 0);
    if let Some(expected) = file.data_crc32 {
        let actual = if tweaked {
            keys.ok_or(RarError::PasswordRequired)?.tweak_crc32(crc)
        } else {
            crc
        };
        if expected != actual {
            return Err(RarError::ChecksumMismatch {
                name: name.to_string(),
                kind: "CRC32",
                expected: format!("{expected:08X}"),
                actual: format!("{actual:08X}"),
            });
        }
        crc_done = true;
    }
    if let Some(hash_rec) = file.file_hash() {
        if let Some(expected) = hash_rec.as_blake2sp() {
            let actual = if tweaked {
                keys.ok_or(RarError::PasswordRequired)?.tweak_hash(blake)
            } else {
                *blake
            };
            if expected != actual {
                let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
                return Err(RarError::ChecksumMismatch {
                    name: name.to_string(),
                    kind: "BLAKE2sp",
                    expected: hex(&expected),
                    actual: hex(&actual),
                });
            }
            hash_done = true;
        }
    }
    Ok((crc_done, hash_done))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_rejects_traversal() {
        assert!(sanitize_archive_path("../evil").is_err());
        assert!(sanitize_archive_path("a/../../evil").is_err());
        assert!(sanitize_archive_path("/etc/passwd").is_err());
        assert!(sanitize_archive_path("\\windows\\system32").is_err());
        assert!(sanitize_archive_path("C:/windows/evil").is_err());
        assert!(sanitize_archive_path("a\0b").is_err());
        assert!(sanitize_archive_path("").is_err());
        assert_eq!(
            sanitize_archive_path("dir/sub/file.txt").unwrap(),
            PathBuf::from("dir/sub/file.txt")
        );
        assert_eq!(
            sanitize_archive_path("dir\\sub\\file.txt").unwrap(),
            PathBuf::from("dir/sub/file.txt")
        );
        assert_eq!(
            sanitize_archive_path("a//b/./c").unwrap(),
            PathBuf::from("a/b/c")
        );
    }

    #[test]
    fn symlink_target_validation() {
        assert!(validate_symlink_target(Path::new("dir/link"), "a.txt").is_ok());
        assert!(validate_symlink_target(Path::new("dir/link"), "../a.txt").is_ok());
        assert!(validate_symlink_target(Path::new("dir/link"), "../../a.txt").is_err());
        assert!(validate_symlink_target(Path::new("link"), "../a.txt").is_err());
        assert!(validate_symlink_target(Path::new("dir/link"), "/etc/passwd").is_err());
        assert!(validate_symlink_target(Path::new("dir/link"), "C:/x").is_err());
    }
}
