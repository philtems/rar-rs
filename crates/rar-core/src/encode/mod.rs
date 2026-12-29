//! RAR5/RAR7 archive writer: container, method 0, LZ+Huffman compression,
//! solid groups and sorting, multi-volume splitting, RR5, `.rev` and AES-256
//! encryption.

pub mod filter;
pub mod lz;
pub mod rar4;
pub mod rar4_filter;
pub mod rar4_lz;
pub mod rar4_rr;
pub mod rr;

pub use filter::{EncoderFilterOptions, FilterMode};
pub use rar4::create_archive_rar4;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::aes::cbc_encrypt;
use crate::crypto::blake2sp::blake2sp;
use crate::crypto::crc::crc32;
use crate::crypto::rar5::Rar5Keys;
use crate::error::{RarError, Result};
use crate::format::rar5::vint::write_vint;
use crate::format::types::RAR5_MAGIC;
use crate::progress::ProgressCallback;

use lz::{LzEncoder, MAX_DICT_SIZE, MIN_DICT_SIZE};

/// Archive format created by [`create_archive`] (`-ma4` / `-ma5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ArchiveFormat {
    /// RAR5/RAR7 (default).
    #[default]
    Rar5,
    /// RAR 4.x (`-ma4`).
    Rar4,
}

/// Quick Open (`QO`) service creation mode (`-qo`, `-qo+`, `-qo-`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuickOpenMode {
    /// Create QO when the archive contains file entries (default).
    #[default]
    Auto,
    /// Do not emit a QO service (`-qo-`).
    Disabled,
    /// Always emit a QO service (`-qo+`).
    Enabled,
}

/// Advanced metadata storage switches (`-ts`, `-ow`, `-ams`, `-os`).
#[derive(Debug, Clone)]
pub struct MetadataOptions {
    /// Store modification time in the file header or FileTime record (`-ts-`
    /// clears this and all extended times).
    pub store_mtime: bool,
    /// Store a FileTime extra record even when only mtime is requested.
    pub mtime_extra: bool,
    /// Store creation time in the FileTime record (`-tsc`).
    pub extra_ctime: bool,
    /// Store access time in the FileTime record (`-tsa`).
    pub extra_atime: bool,
    /// Store Unix owner names or UID/GID (`-ow` on Unix).
    pub owner: bool,
    /// Store original archive name/time in the main Metadata record (`-ams`).
    pub save_archive_metadata: bool,
    /// Request NTFS alternate streams (`-os`; used with attached_services on
    /// non-Windows platforms).
    pub store_streams: bool,
    /// Request ACL/security data (`-ow` NTFS on Windows).
    pub store_acl: bool,
}

impl Default for MetadataOptions {
    fn default() -> Self {
        Self {
            store_mtime: true,
            mtime_extra: false,
            extra_ctime: false,
            extra_atime: false,
            owner: false,
            save_archive_metadata: false,
            store_streams: false,
            store_acl: false,
        }
    }
}

/// ACL/stream services attached to a file entry by the RAR5 writer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttachedServices {
    /// Raw self-relative Windows SECURITY_DESCRIPTOR written as an `ACL` service.
    pub acl: Option<Vec<u8>>,
    /// NTFS alternate streams `(name, data)` written as `STM` services. Names
    /// start with `:` and contain neither `/` nor `\`.
    pub streams: Vec<(String, Vec<u8>)>,
}

/// Options controlling archive creation (`a` command).
#[derive(Debug, Clone)]
pub struct WriteOptions {
    /// Target archive format (`-ma4` selects RAR4, default RAR5).
    pub format: ArchiveFormat,
    /// Compression method 0 (store) .. 5 (maximal).
    pub method: u8,
    /// Explicit dictionary size in bytes (`-md`), or `None` for the method
    /// default (128 KiB for `-m0`, up to 64 MiB for `-m5`). Non-power-of-two
    /// requests are rounded up to the next supported power of two.
    pub dictionary_size: Option<u64>,
    /// Enable solid archiving (`-s`).
    pub solid: bool,
    /// Reset solid group after N files (`-s=Nf` / `-sN`).
    pub solid_reset_files: Option<usize>,
    /// Reset solid group when extension changes (`-s=e`).
    pub solid_reset_on_ext_change: bool,
    /// Reset solid group after about N uncompressed bytes (`-s=Nk/m/g`).
    pub solid_reset_bytes: Option<u64>,
    /// Reset solid state at each new volume (`-s=v`).
    pub solid_reset_per_volume: bool,
    /// Sort regular files for solid archives (`-ds` disables).
    pub sort_solid: bool,
    /// Explicit `rarfiles.lst` path (otherwise HOME/etc/cwd discovery).
    pub rarfiles_list: Option<PathBuf>,
    /// Maximum volume size in bytes (`-v...`).
    pub volume_size: Option<u64>,
    /// Recovery record amount (`-rr...`): percent for RAR5; sectors or
    /// percent for RAR4 depending on [`Self::recovery_is_percent`].
    pub recovery_percent: Option<u64>,
    /// True when the RAR4 `-rr...` switch used a `p`/`%` suffix.
    pub recovery_is_percent: bool,
    /// Number of recovery volumes `.rev` to create (`-rvN`).
    pub recovery_volumes: u16,
    /// Password for file data (`-p`) or headers+data (`-hp`).
    pub password: Option<String>,
    /// Encrypt headers too (`-hp`).
    pub encrypt_headers: bool,
    /// Store BLAKE2sp hash record instead of CRC32 (`-htb`).
    pub hash_blake2sp: bool,
    /// PBKDF2 exponent (default 15).
    pub kdf_count: u8,
    /// Optional archive comment (`CMT` service, `-z`).
    pub comment: Option<String>,
    /// Optional encoder filters (`-mc`, Delta/E8/E8E9/ARM).
    pub filters: EncoderFilterOptions,
    /// Quick Open service mode (`-qo`, `-qo+`, `-qo-`).
    pub quick_open: QuickOpenMode,
    /// Advanced metadata switches (`-ts`, `-ow`, `-ams`, `-os`).
    pub metadata: MetadataOptions,
    /// Synthetic ACL/STM services keyed by stored archive name (or basename
    /// when no exact path matches).
    pub attached_services: BTreeMap<String, AttachedServices>,
    /// Optional progress callback receiving cumulative input bytes processed.
    pub progress: Option<ProgressCallback>,
    /// Number of worker threads for non-solid archives. When several input
    /// files are present, workers process independent files; for a single
    /// file, the m4/m5 optimal parser splits it into 128 KiB chunks across
    /// up to 8 worker threads. 1 = sequential (default). Solid archives are
    /// always sequential.
    pub threads: usize,
}

impl Default for WriteOptions {
    fn default() -> Self {
        Self {
            format: ArchiveFormat::Rar5,
            method: 3,
            dictionary_size: None,
            solid: false,
            solid_reset_files: None,
            solid_reset_on_ext_change: false,
            solid_reset_bytes: None,
            solid_reset_per_volume: false,
            sort_solid: true,
            rarfiles_list: None,
            volume_size: None,
            recovery_percent: None,
            recovery_is_percent: false,
            recovery_volumes: 0,
            password: None,
            encrypt_headers: false,
            hash_blake2sp: false,
            kdf_count: 15,
            comment: None,
            filters: EncoderFilterOptions::default(),
            quick_open: QuickOpenMode::default(),
            metadata: MetadataOptions::default(),
            attached_services: BTreeMap::new(),
            progress: None,
            threads: 1,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteReport {
    pub archive_paths: Vec<PathBuf>,
    pub rev_paths: Vec<PathBuf>,
    pub files: usize,
    pub directories: usize,
    pub links: usize,
    pub solid_groups: usize,
    pub bytes_written: u64,
}

#[derive(Debug, Clone)]
enum EntryKind {
    File { path: PathBuf },
    Dir,
    Symlink { target: String },
}

impl InputEntry {
    fn read_file_data(&self) -> Result<Vec<u8>> {
        match &self.kind {
            EntryKind::File { path } => Ok(fs::read(path)?),
            _ => Ok(Vec::new()),
        }
    }
}

#[derive(Debug, Clone)]
struct InputEntry {
    name: String,
    kind: EntryKind,
    size: u64,
    mtime: Option<u32>,
    mtime_ns: Option<u32>,
    ctime: Option<u64>,
    ctime_ns: Option<u32>,
    atime: Option<u64>,
    atime_ns: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    mode: u64,
}

#[cfg(not(unix))]
fn time_parts(t: Option<std::time::SystemTime>) -> (Option<u64>, Option<u32>) {
    match t.and_then(|t| t.duration_since(UNIX_EPOCH).ok()) {
        Some(d) => (Some(d.as_secs()), Some(d.subsec_nanos())),
        None => (None, None),
    }
}

type ExtraFileTimes = (
    Option<u32>,
    Option<u64>,
    Option<u32>,
    Option<u64>,
    Option<u32>,
    Option<u32>,
    Option<u32>,
);

fn extra_file_times(meta: &fs::Metadata) -> ExtraFileTimes {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let ctime = (meta.ctime() >= 0).then_some(meta.ctime() as u64);
        let atime = (meta.atime() >= 0).then_some(meta.atime() as u64);
        (
            Some(meta.mtime_nsec() as u32),
            ctime,
            Some(meta.ctime_nsec() as u32),
            atime,
            Some(meta.atime_nsec() as u32),
            Some(meta.uid()),
            Some(meta.gid()),
        )
    }
    #[cfg(not(unix))]
    {
        let (_, ctime_ns) = time_parts(meta.created().ok());
        let (ctime, _) = time_parts(meta.created().ok());
        let (atime, atime_ns) = time_parts(meta.accessed().ok());
        let (_, mtime_ns) = time_parts(meta.modified().ok());
        (mtime_ns, ctime, ctime_ns, atime, atime_ns, None, None)
    }
}

fn unix_mode(meta: &fs::Metadata, _is_dir: bool, _is_symlink: bool) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mode() as u64
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        if _is_dir {
            0o040755
        } else if _is_symlink {
            0o120777
        } else {
            0o100644
        }
    }
}

fn mtime_secs(meta: &fs::Metadata) -> Option<u32> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
}

fn normalize_archive_name(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::ParentDir => {
                return Err(RarError::PathNotSafe(path.display().to_string()));
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Ok(parts.join("/"))
}

fn collect_input(
    path: &Path,
    archive_prefix: Option<&str>,
    out: &mut Vec<InputEntry>,
) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    let name = match archive_prefix {
        Some(p) => p.to_string(),
        None => normalize_archive_name(path)?,
    };
    let is_symlink = meta.file_type().is_symlink();
    let is_dir = meta.is_dir();
    let mode = unix_mode(&meta, is_dir, is_symlink);
    let mtime = mtime_secs(&meta);
    let (mtime_ns, ctime, ctime_ns, atime, atime_ns, uid, gid) = extra_file_times(&meta);
    if is_symlink {
        let target = fs::read_link(path)?;
        let name = if name.is_empty() {
            path.file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            name
        };
        out.push(InputEntry {
            name,
            kind: EntryKind::Symlink {
                target: target.to_string_lossy().into_owned(),
            },
            size: 0,
            mtime,
            mtime_ns,
            ctime,
            ctime_ns,
            atime,
            atime_ns,
            uid,
            gid,
            mode,
        });
    } else if is_dir {
        if !name.is_empty() {
            out.push(InputEntry {
                name: name.clone(),
                kind: EntryKind::Dir,
                size: 0,
                mtime,
                mtime_ns,
                ctime,
                ctime_ns,
                atime,
                atime_ns,
                uid,
                gid,
                mode,
            });
        }
        let mut children: Vec<PathBuf> = fs::read_dir(path)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        children.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        for child in children {
            let child_name = if name.is_empty() {
                child
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default()
            } else {
                format!(
                    "{}/{}",
                    name,
                    child
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default()
                )
            };
            collect_input(&child, Some(&child_name), out)?;
        }
    } else if meta.is_file() {
        let name = if name.is_empty() {
            path.file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            name
        };
        out.push(InputEntry {
            name,
            size: meta.len(),
            kind: EntryKind::File {
                path: path.to_path_buf(),
            },
            mtime,
            mtime_ns,
            ctime,
            ctime_ns,
            atime,
            atime_ns,
            uid,
            gid,
            mode,
        });
    }
    Ok(())
}

fn collect_inputs(inputs: &[PathBuf]) -> Result<Vec<InputEntry>> {
    let mut out = Vec::new();
    for input in inputs {
        collect_input(input, None, &mut out)?;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Solid sorting and rarfiles.lst
// ---------------------------------------------------------------------------

struct RarFileList {
    entries: Vec<(String, usize)>,
    default_rank: usize,
}

fn parse_rarfiles_list(text: &str) -> RarFileList {
    let mut entries = Vec::new();
    let mut default_rank = None;
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let token = line.split_whitespace().next().unwrap_or("");
        if token == "$default" {
            if default_rank.is_none() {
                default_rank = Some(idx);
            }
        } else if !token.is_empty() {
            entries.push((token.to_string(), idx));
        }
    }
    RarFileList {
        entries,
        default_rank: default_rank.unwrap_or(30000),
    }
}

fn load_rarfiles_list(explicit: Option<&Path>) -> Option<RarFileList> {
    if let Some(p) = explicit {
        let text = fs::read_to_string(p).ok()?;
        return Some(parse_rarfiles_list(&text));
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = env::var_os("RARFILES_LST") {
        candidates.push(PathBuf::from(p));
    }
    if let Some(home) = env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join("rarfiles.lst"));
    }
    candidates.push(PathBuf::from("/etc/rarfiles.lst"));
    candidates.push(PathBuf::from("rarfiles.lst"));
    let path = candidates.into_iter().find(|p| p.is_file())?;
    let text = fs::read_to_string(path).ok()?;
    Some(parse_rarfiles_list(&text))
}

fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn base_name(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

fn extension_of(name: &str) -> &str {
    let base = base_name(name);
    match base.rfind('.') {
        Some(pos) if pos + 1 < base.len() => &base[pos + 1..],
        _ => "",
    }
}

fn rank_for(entry: &InputEntry, list: &RarFileList) -> usize {
    let base = base_name(&entry.name);
    let mut best: Option<(usize, (bool, usize, usize))> = None;
    for (pattern, rank) in &list.entries {
        if wildcard_match(pattern.as_bytes(), base.as_bytes()) {
            let exact = !pattern.contains('*') && !pattern.contains('?');
            let literal = pattern.chars().filter(|c| *c != '*' && *c != '?').count();
            let spec = (exact, literal, pattern.len());
            if best.is_none_or(|(_, bs)| spec > bs) {
                best = Some((*rank, spec));
            }
        }
    }
    best.map(|(r, _)| r).unwrap_or(list.default_rank)
}

fn sort_regular_files(files: &mut [InputEntry], list: Option<&RarFileList>) {
    files.sort_by(|a, b| {
        let ra = list.map(|l| rank_for(a, l)).unwrap_or(30000);
        let rb = list.map(|l| rank_for(b, l)).unwrap_or(30000);
        ra.cmp(&rb)
            .then_with(|| extension_of(&a.name).cmp(extension_of(&b.name)))
            .then_with(|| base_name(&a.name).cmp(base_name(&b.name)))
            .then_with(|| a.size.cmp(&b.size))
            .then_with(|| a.name.cmp(&b.name))
    });
}

// ---------------------------------------------------------------------------
// Header helpers
// ---------------------------------------------------------------------------

pub(crate) fn round_up_even(v: u64) -> u64 {
    if v.is_multiple_of(2) {
        v
    } else {
        v + 1
    }
}

pub(crate) fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return Ok(buf);
        }
    }
    // Fallback PRNG (not cryptographically strong, only used if /dev/urandom fails).
    let mut seed = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15)
        ^ (std::process::id() as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    for b in &mut buf {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *b = (seed >> 24) as u8;
    }
    Ok(buf)
}

pub(crate) fn write_vint_fixed(out: &mut Vec<u8>, value: u64, width: usize) {
    for i in 0..width {
        let mut b = ((value >> (7 * i)) & 0x7F) as u8;
        if i + 1 < width {
            b |= 0x80;
        }
        out.push(b);
    }
}

pub(crate) fn extra_record(typ: u64, payload: &[u8]) -> Vec<u8> {
    let mut type_bytes = Vec::new();
    write_vint(&mut type_bytes, typ);
    let size = type_bytes.len() + payload.len();
    let mut out = Vec::new();
    write_vint(&mut out, size as u64);
    out.extend_from_slice(&type_bytes);
    out.extend_from_slice(payload);
    out
}

pub(crate) fn build_header(
    typ: u64,
    flags: u64,
    specific: &[u8],
    extra: &[u8],
    data_size: Option<u64>,
) -> Result<Vec<u8>> {
    let mut flags = flags;
    if !extra.is_empty() {
        flags |= 0x1;
    }
    if data_size.is_some() {
        flags |= 0x2;
    }
    let mut body = Vec::new();
    write_vint(&mut body, typ);
    write_vint(&mut body, flags);
    if !extra.is_empty() {
        write_vint(&mut body, extra.len() as u64);
    }
    if let Some(ds) = data_size {
        write_vint(&mut body, ds);
    }
    body.extend_from_slice(specific);
    body.extend_from_slice(extra);
    let mut size_vint = Vec::new();
    write_vint(&mut size_vint, body.len() as u64);
    if size_vint.len() > 3 {
        return Err(RarError::LimitExceeded("RAR5 header size vint > 3 bytes"));
    }
    let mut crc_input = size_vint.clone();
    crc_input.extend_from_slice(&body);
    let crc = crc32(&crc_input);
    let mut out = Vec::with_capacity(4 + size_vint.len() + body.len());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size_vint);
    out.extend_from_slice(&body);
    Ok(out)
}

pub(crate) fn build_main_header_plain(
    archive_flags: u64,
    volume_number: Option<u64>,
    quick_open_offset: Option<u64>,
    recovery_offset: Option<u64>,
    metadata_extra: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut specific = Vec::new();
    write_vint(&mut specific, archive_flags);
    if archive_flags & 0x2 != 0 {
        write_vint_fixed(&mut specific, volume_number.unwrap_or(0), 2);
    }
    let mut extra = Vec::new();
    if quick_open_offset.is_some() || recovery_offset.is_some() {
        let mut loc_flags = 0u64;
        if quick_open_offset.is_some() {
            loc_flags |= 0x1;
        }
        if recovery_offset.is_some() {
            loc_flags |= 0x2;
        }
        let mut payload = Vec::new();
        write_vint(&mut payload, loc_flags);
        if let Some(off) = quick_open_offset {
            write_vint_fixed(&mut payload, off, 4);
        }
        if let Some(off) = recovery_offset {
            write_vint_fixed(&mut payload, off, 4);
        }
        extra.extend_from_slice(&extra_record(0x01, &payload));
    }
    if let Some(md) = metadata_extra {
        extra.extend_from_slice(md);
    }
    build_header(1, 0, &specific, &extra, None)
}

fn build_main_metadata_extra(archive_name: &str) -> Vec<u8> {
    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut payload = Vec::new();
    write_vint(&mut payload, 0x0f); // name + time + Unix + nanoseconds
    write_vint(&mut payload, archive_name.len() as u64);
    payload.extend_from_slice(archive_name.as_bytes());
    payload.extend_from_slice(&nanos.to_le_bytes());
    extra_record(0x02, &payload)
}

fn build_archive_encryption_header(
    salt: &[u8; 16],
    kdf_count: u8,
    check: &[u8; 12],
) -> Result<Vec<u8>> {
    let mut specific = Vec::new();
    write_vint(&mut specific, 0); // version
    write_vint(&mut specific, 1); // flags: check value present
    specific.push(kdf_count);
    specific.extend_from_slice(salt);
    specific.extend_from_slice(check);
    build_header(4, 0, &specific, &[], None)
}

pub(crate) fn build_service_header_plain(
    name: &[u8],
    unpacked_size: u64,
    data_size: u64,
    crc: Option<u32>,
    base_flags: u64,
    extra: &[u8],
) -> Result<Vec<u8>> {
    let mut file_flags = 0u64;
    if crc.is_some() {
        file_flags |= 0x4;
    }
    let mut specific = Vec::new();
    write_vint(&mut specific, file_flags);
    write_vint(&mut specific, unpacked_size);
    write_vint(&mut specific, 0); // attributes
    if let Some(c) = crc {
        specific.extend_from_slice(&c.to_le_bytes());
    }
    write_vint(&mut specific, 0); // compression info
    write_vint(&mut specific, 1); // host OS Unix
    write_vint(&mut specific, name.len() as u64);
    specific.extend_from_slice(name);
    build_header(3, base_flags, &specific, extra, Some(data_size))
}

fn header_disk_len(plain_len: usize, encrypted: bool) -> usize {
    if encrypted {
        16 + ((plain_len + 15) & !15)
    } else {
        plain_len
    }
}

pub(crate) fn encode_header_disk(plain: Vec<u8>, header_key: Option<&[u8; 32]>) -> Result<Vec<u8>> {
    if let Some(key) = header_key {
        let mut padded = plain;
        let rem = padded.len() % 16;
        if rem != 0 {
            padded.resize(padded.len() + 16 - rem, 0);
        }
        let iv = random_bytes(16)?;
        let mut iv_arr = [0u8; 16];
        iv_arr.copy_from_slice(&iv);
        let enc = cbc_encrypt(key, &iv_arr, &padded)?;
        let mut out = Vec::with_capacity(16 + enc.len());
        out.extend_from_slice(&iv_arr);
        out.extend_from_slice(&enc);
        Ok(out)
    } else {
        Ok(plain)
    }
}

fn build_file_encryption_extra(enc: &FileEncData, iv: &[u8; 16], flags: u64) -> Vec<u8> {
    let mut payload = Vec::new();
    write_vint(&mut payload, 0); // version
    write_vint(&mut payload, flags);
    payload.push(enc.kdf_count);
    payload.extend_from_slice(&enc.salt);
    payload.extend_from_slice(iv);
    payload.extend_from_slice(&enc.check);
    extra_record(0x01, &payload)
}

#[derive(Clone)]
struct FileEncData {
    salt: [u8; 16],
    iv: [u8; 16],
    check: [u8; 12],
    keys: Rar5Keys,
    kdf_count: u8,
}

#[cfg(unix)]
fn passwd_name(uid: u32) -> Option<String> {
    use std::sync::OnceLock;
    static MAP: OnceLock<std::collections::HashMap<u32, String>> = OnceLock::new();
    let map = MAP.get_or_init(|| {
        let mut m = std::collections::HashMap::new();
        if let Ok(text) = fs::read_to_string("/etc/passwd") {
            for line in text.lines() {
                let mut fields = line.split(':');
                let name = fields.next().unwrap_or("");
                let _pw = fields.next();
                if let Some(id) = fields.next().and_then(|v| v.parse::<u32>().ok()) {
                    if !name.is_empty() {
                        m.insert(id, name.to_string());
                    }
                }
            }
        }
        m
    });
    map.get(&uid).cloned()
}

#[cfg(not(unix))]
fn passwd_name(uid: u32) -> Option<String> {
    let _ = uid;
    None
}

#[cfg(unix)]
fn group_name(gid: u32) -> Option<String> {
    use std::sync::OnceLock;
    static MAP: OnceLock<std::collections::HashMap<u32, String>> = OnceLock::new();
    let map = MAP.get_or_init(|| {
        let mut m = std::collections::HashMap::new();
        if let Ok(text) = fs::read_to_string("/etc/group") {
            for line in text.lines() {
                let mut fields = line.split(':');
                let name = fields.next().unwrap_or("");
                let _pw = fields.next();
                if let Some(id) = fields.next().and_then(|v| v.parse::<u32>().ok()) {
                    if !name.is_empty() {
                        m.insert(id, name.to_string());
                    }
                }
            }
        }
        m
    });
    map.get(&gid).cloned()
}

#[cfg(not(unix))]
fn group_name(gid: u32) -> Option<String> {
    let _ = gid;
    None
}

/// Build FileTime (0x03) and UnixOwner (0x06) extra records for an entry.
/// Returns `(extra_bytes, has_file_time_record)`.
fn build_entry_metadata_extras(entry: &InputEntry, options: &WriteOptions) -> (Vec<u8>, bool) {
    let md = &options.metadata;
    let mut extra = Vec::new();
    let store_mtime = md.store_mtime && entry.mtime.is_some();
    let store_ctime = md.store_mtime && md.extra_ctime && entry.ctime.is_some();
    let store_atime = md.store_mtime && md.extra_atime && entry.atime.is_some();
    let mut has_time = false;
    if store_mtime && (md.mtime_extra || md.extra_ctime || md.extra_atime) {
        let mut flags = 0x1u64 | 0x2 | 0x10; // Unix time, mtime, nanoseconds
        if store_ctime {
            flags |= 0x4;
        }
        if store_atime {
            flags |= 0x8;
        }
        let mut payload = Vec::new();
        write_vint(&mut payload, flags);
        let msec = entry.mtime.unwrap_or(0);
        payload.extend_from_slice(&msec.to_le_bytes());
        if store_ctime {
            payload.extend_from_slice(&(entry.ctime.unwrap_or(0) as u32).to_le_bytes());
        }
        if store_atime {
            payload.extend_from_slice(&(entry.atime.unwrap_or(0) as u32).to_le_bytes());
        }
        payload.extend_from_slice(&entry.mtime_ns.unwrap_or(0).to_le_bytes());
        if store_ctime {
            payload.extend_from_slice(&entry.ctime_ns.unwrap_or(0).to_le_bytes());
        }
        if store_atime {
            payload.extend_from_slice(&entry.atime_ns.unwrap_or(0).to_le_bytes());
        }
        extra.extend_from_slice(&extra_record(0x03, &payload));
        has_time = true;
    }
    if md.owner {
        if let (Some(uid), Some(gid)) = (entry.uid, entry.gid) {
            let uname = passwd_name(uid);
            let gname = group_name(gid);
            let mut payload = Vec::new();
            if uname.is_some() || gname.is_some() {
                let mut flags = 0u64;
                if uname.is_some() {
                    flags |= 0x1;
                }
                if gname.is_some() {
                    flags |= 0x2;
                }
                write_vint(&mut payload, flags);
                if let Some(u) = uname {
                    write_vint(&mut payload, u.len() as u64);
                    payload.extend_from_slice(u.as_bytes());
                }
                if let Some(g) = gname {
                    write_vint(&mut payload, g.len() as u64);
                    payload.extend_from_slice(g.as_bytes());
                }
            } else {
                write_vint(&mut payload, 0x0c);
                write_vint(&mut payload, uid as u64);
                write_vint(&mut payload, gid as u64);
            }
            extra.extend_from_slice(&extra_record(0x06, &payload));
        }
    }
    (extra, has_time)
}

struct PreparedFile<'a> {
    name: String,
    data_len: u64,
    packed: Cow<'a, [u8]>,
    compression_raw: u64,
    mtime: Option<u32>,
    mode: u64,
    enc: Option<FileEncData>,
    hash_blake: bool,
    final_crc: u32,
    final_hash: Option<[u8; 32]>,
    metadata_extra: Vec<u8>,
    has_time_extra: bool,
    /// 2 for regular file headers, 3 for attached ACL/STM services.
    header_type: u64,
    common_flags: u64,
}

fn build_file_part_header_plain(
    prep: &PreparedFile<'_>,
    data_size: u64,
    from_prev: bool,
    in_next: bool,
    is_final: bool,
    chunk_crc: u32,
    chunk_hash: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut file_flags = 0u64;
    if prep.mtime.is_some() && !prep.has_time_extra {
        file_flags |= 0x2;
    }
    if !prep.hash_blake {
        file_flags |= 0x4;
    }
    let mut specific = Vec::new();
    write_vint(&mut specific, file_flags);
    write_vint(&mut specific, prep.data_len);
    write_vint(&mut specific, prep.mode);
    if let Some(m) = prep.mtime {
        if !prep.has_time_extra {
            specific.extend_from_slice(&m.to_le_bytes());
        }
    }
    if !prep.hash_blake {
        let crc = if is_final { prep.final_crc } else { chunk_crc };
        specific.extend_from_slice(&crc.to_le_bytes());
    }
    write_vint(&mut specific, prep.compression_raw);
    write_vint(&mut specific, 1); // host OS Unix
    write_vint(&mut specific, prep.name.len() as u64);
    specific.extend_from_slice(prep.name.as_bytes());

    let mut extra = Vec::new();
    extra.extend_from_slice(&prep.metadata_extra);
    if let Some(enc) = &prep.enc {
        let flags = if is_final { 0x3u64 } else { 0x1u64 };
        extra.extend_from_slice(&build_file_encryption_extra(enc, &enc.iv, flags));
    }
    if prep.hash_blake {
        let digest = if is_final {
            prep.final_hash.unwrap_or([0u8; 32])
        } else {
            *chunk_hash
        };
        let mut payload = Vec::new();
        write_vint(&mut payload, 0); // BLAKE2sp
        payload.extend_from_slice(&digest);
        extra.extend_from_slice(&extra_record(0x02, &payload));
    }
    let mut flags = prep.common_flags;
    if from_prev {
        flags |= 0x8;
    }
    if in_next {
        flags |= 0x10;
    }
    build_header(prep.header_type, flags, &specific, &extra, Some(data_size))
}

fn build_dir_header(entry: &InputEntry, options: &WriteOptions) -> Result<Vec<u8>> {
    let (metadata_extra, has_time) = build_entry_metadata_extras(entry, options);
    let mtime = if options.metadata.store_mtime {
        entry.mtime
    } else {
        None
    };
    let mut file_flags = 0x1u64; // directory
    if mtime.is_some() && !has_time {
        file_flags |= 0x2;
    }
    let mut specific = Vec::new();
    write_vint(&mut specific, file_flags);
    write_vint(&mut specific, 0); // unpacked size
    write_vint(&mut specific, entry.mode);
    if let Some(m) = mtime {
        if !has_time {
            specific.extend_from_slice(&m.to_le_bytes());
        }
    }
    write_vint(&mut specific, 0); // compression info
    write_vint(&mut specific, 1); // host OS Unix
    write_vint(&mut specific, entry.name.len() as u64);
    specific.extend_from_slice(entry.name.as_bytes());
    build_header(2, 0, &specific, &metadata_extra, None)
}

fn build_symlink_header(
    entry: &InputEntry,
    target: &str,
    options: &WriteOptions,
) -> Result<Vec<u8>> {
    let (metadata_extra, has_time) = build_entry_metadata_extras(entry, options);
    let mtime = if options.metadata.store_mtime {
        entry.mtime
    } else {
        None
    };
    let mut file_flags = 0u64;
    if mtime.is_some() && !has_time {
        file_flags |= 0x2;
    }
    let mut specific = Vec::new();
    write_vint(&mut specific, file_flags);
    write_vint(&mut specific, 0); // unpacked size
    write_vint(&mut specific, entry.mode);
    if let Some(m) = mtime {
        if !has_time {
            specific.extend_from_slice(&m.to_le_bytes());
        }
    }
    write_vint(&mut specific, 0); // compression info
    write_vint(&mut specific, 1); // host OS Unix
    write_vint(&mut specific, entry.name.len() as u64);
    specific.extend_from_slice(entry.name.as_bytes());
    let mut payload = Vec::new();
    write_vint(&mut payload, 1); // Unix symlink
    write_vint(&mut payload, 0); // flags
    write_vint(&mut payload, target.len() as u64);
    payload.extend_from_slice(target.as_bytes());
    let mut extra = extra_record(0x05, &payload);
    extra.extend_from_slice(&metadata_extra);
    build_header(2, 0, &specific, &extra, None)
}

// ---------------------------------------------------------------------------
// Volume writer
// ---------------------------------------------------------------------------

struct QoEntry {
    /// Absolute offset of the copied file header within the volume.
    offset: u64,
    /// Raw on-disk header bytes (including IV/padding when headers are encrypted).
    header: Vec<u8>,
}

static SPOOL_COUNTER: AtomicU64 = AtomicU64::new(0);

struct SpoolGuard {
    path: PathBuf,
}

impl Drop for SpoolGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_spool_dir(archive_path: &Path) -> Result<PathBuf> {
    let parent = archive_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = SPOOL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = parent.join(format!(
        ".rar-rs-spool-{}-{}-{}",
        std::process::id(),
        stamp,
        n
    ));
    fs::create_dir(&dir)?;
    Ok(dir)
}

struct VolumeWriter<'a> {
    options: &'a WriteOptions,
    header_key: Option<[u8; 32]>,
    type4_header: Option<Vec<u8>>,
    header_encrypted: bool,
    solid_archive: bool,
    has_rr: bool,
    has_qo: bool,
    service_enc_ctx: Option<FileEncData>,
    volume_size: Option<u64>,
    spool_dir: PathBuf,
    volumes: Vec<PathBuf>,
    volume_file: Option<File>,
    body_len: usize,
    volume_index: usize,
    comment: Option<Vec<u8>>,
    qo_entries: Vec<QoEntry>,
    main_metadata_extra: Option<Vec<u8>>,
}

impl<'a> VolumeWriter<'a> {
    fn open_volume(&mut self) -> Result<()> {
        let path = self
            .spool_dir
            .join(format!("vol_{}.tmp", self.volume_index));
        let mut file = File::create(&path)?;
        let prefix_len = self.current_prefix_len(self.volume_index)?;
        if prefix_len > 0 {
            let zeros = vec![0u8; prefix_len];
            file.write_all(&zeros)?;
        }
        self.volumes.push(path);
        self.volume_file = Some(file);
        self.body_len = 0;
        self.qo_entries.clear();
        Ok(())
    }

    fn write_body(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let f = self
            .volume_file
            .as_mut()
            .ok_or(RarError::InvalidHeader("volume file closed"))?;
        f.write_all(data)?;
        self.body_len += data.len();
        Ok(())
    }
    fn main_disk_len(&self, volume_index: usize) -> Result<usize> {
        let mut flags = 0x1u64; // assume volume flag for length measurement
        if volume_index > 0 {
            flags |= 0x2;
        }
        if self.solid_archive {
            flags |= 0x4;
        }
        if self.has_rr {
            flags |= 0x8;
        }
        let sample = build_main_header_plain(
            flags,
            if volume_index > 0 { Some(0) } else { None },
            if self.has_qo { Some(0) } else { None },
            if self.has_rr { Some(0) } else { None },
            self.main_metadata_extra.as_deref(),
        )?;
        Ok(header_disk_len(sample.len(), self.header_encrypted))
    }

    fn end_disk_len(&self) -> Result<usize> {
        let sample = build_header(5, 0x4, &[0], &[], None)?;
        Ok(header_disk_len(sample.len(), self.header_encrypted))
    }

    fn comment_parts_with_iv(&self, c: &[u8], iv: [u8; 16]) -> Result<(Vec<u8>, Vec<u8>)> {
        if let Some(ctx) = &self.service_enc_ctx {
            let extra = build_file_encryption_extra(ctx, &iv, 0x1);
            let mut padded = c.to_vec();
            let rem = padded.len() % 16;
            if rem != 0 {
                padded.resize(padded.len() + 16 - rem, 0);
            }
            let data_disk = cbc_encrypt(&ctx.keys.key, &iv, &padded)?;
            // RAR stores the padded length in unpacked_size and computes the
            // CMT CRC32 over the padded plaintext, matching what `rar 7.30`
            // writes for encrypted services.
            let crc = crc32(&padded);
            let plain = build_service_header_plain(
                b"CMT",
                data_disk.len() as u64,
                data_disk.len() as u64,
                Some(crc),
                0,
                &extra,
            )?;
            let header_disk = encode_header_disk(plain, self.header_key.as_ref())?;
            Ok((header_disk, data_disk))
        } else {
            let plain = build_service_header_plain(
                b"CMT",
                c.len() as u64,
                c.len() as u64,
                Some(crc32(c)),
                0,
                &[],
            )?;
            let header_disk = encode_header_disk(plain, self.header_key.as_ref())?;
            Ok((header_disk, c.to_vec()))
        }
    }

    fn comment_block_len(&self, volume_index: usize) -> Result<usize> {
        // The archive comment is stored once, in the first volume.
        if volume_index == 0 {
            if let Some(c) = &self.comment {
                let (h, d) = self.comment_parts_with_iv(c, [0u8; 16])?;
                return Ok(h.len() + d.len());
            }
        }
        Ok(0)
    }

    fn current_prefix_len(&self, volume_index: usize) -> Result<usize> {
        let type4_len = self.type4_header.as_ref().map(|h| h.len()).unwrap_or(0);
        Ok(8 + type4_len
            + self.main_disk_len(volume_index)?
            + self.comment_block_len(volume_index)?)
    }

    fn static_overhead(&self, volume_index: usize) -> Result<usize> {
        let type4_len = self.type4_header.as_ref().map(|h| h.len()).unwrap_or(0);
        Ok(8 + type4_len
            + self.main_disk_len(volume_index)?
            + self.comment_block_len(volume_index)?
            + self.end_disk_len()?)
    }

    fn qo_data_upper_len_with(&self, extra_entry: Option<usize>) -> usize {
        let mut total = 0usize;
        for e in &self.qo_entries {
            total = total.saturating_add(e.header.len().saturating_add(35));
        }
        if let Some(l) = extra_entry {
            total = total.saturating_add(l.saturating_add(35));
        }
        total
    }

    fn qo_block_upper_len_with(&self, extra_entry: Option<usize>) -> Result<usize> {
        if !self.has_qo {
            return Ok(0);
        }
        let plain_len = self.qo_data_upper_len_with(extra_entry);
        let data_disk_len = if self.service_enc_ctx.is_some() {
            plain_len.saturating_add(15) & !15
        } else {
            plain_len
        };
        let extra = if let Some(ctx) = &self.service_enc_ctx {
            build_file_encryption_extra(ctx, &[0u8; 16], 0x1)
        } else {
            Vec::new()
        };
        let unpacked_len = if self.service_enc_ctx.is_some() {
            data_disk_len
        } else {
            plain_len
        };
        let header_plain = build_service_header_plain(
            b"QO",
            unpacked_len as u64,
            data_disk_len as u64,
            None,
            0x4,
            &extra,
        )?;
        Ok(header_disk_len(header_plain.len(), self.header_encrypted) + data_disk_len)
    }

    fn qo_entry_increment(&self, new_header_len: usize) -> Result<usize> {
        if !self.has_qo {
            return Ok(0);
        }
        let before = self.qo_block_upper_len_with(None)?;
        let after = self.qo_block_upper_len_with(Some(new_header_len))?;
        Ok(after.saturating_sub(before))
    }

    fn rr_reserve_len(&self, volume_size: u64) -> Result<usize> {
        if !self.has_rr {
            return Ok(0);
        }
        // A RR protects bytes preceding its header; the end header follows it.
        let end_len = self.end_disk_len()? as u64;
        let max_protected = volume_size.saturating_sub(end_len).max(1);
        let percent = self.options.recovery_percent.unwrap_or(3);
        let (data_len, header_plain_len) = rr::rr_size_upper_bound(max_protected, percent)?;
        let header_len = header_disk_len(header_plain_len, self.header_encrypted) as u64;
        Ok(header_len.saturating_add(data_len) as usize)
    }

    fn capacity(&self, volume_index: usize) -> Result<Option<usize>> {
        match self.volume_size {
            Some(v) => {
                let overhead = self.static_overhead(volume_index)?;
                let qo_est = self.qo_block_upper_len_with(None)?;
                let available = (v as usize).saturating_sub(overhead + qo_est);
                let with_rr = available.saturating_sub(self.rr_reserve_len(v)?);
                // Tiny volumes where even the RR reserve does not fit keep the
                // previous behavior (RAR itself exceeds -v in such cases too).
                Ok(Some(if with_rr > 0 { with_rr } else { available }))
            }
            None => Ok(None),
        }
    }

    fn qo_block_with_iv(&self, qo_header_abs: u64, iv: [u8; 16]) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut qo_plain = Vec::new();
        for entry in &self.qo_entries {
            let backward = qo_header_abs
                .checked_sub(entry.offset)
                .ok_or(RarError::InvalidHeader("QO entry offset exceeds QO header"))?;
            let mut rest = Vec::new();
            write_vint(&mut rest, 0); // flags
            write_vint(&mut rest, backward);
            write_vint(&mut rest, entry.header.len() as u64);
            rest.extend_from_slice(&entry.header);
            let mut size_bytes = Vec::new();
            write_vint(&mut size_bytes, rest.len() as u64);
            let mut crc_input = Vec::with_capacity(size_bytes.len() + rest.len());
            crc_input.extend_from_slice(&size_bytes);
            crc_input.extend_from_slice(&rest);
            let crc = crc32(&crc_input);
            qo_plain.extend_from_slice(&crc.to_le_bytes());
            qo_plain.extend_from_slice(&size_bytes);
            qo_plain.extend_from_slice(&rest);
        }
        if let Some(ctx) = &self.service_enc_ctx {
            let extra = build_file_encryption_extra(ctx, &iv, 0x1);
            let mut padded = qo_plain.clone();
            let rem = padded.len() % 16;
            if rem != 0 {
                padded.resize(padded.len() + 16 - rem, 0);
            }
            let data_disk = cbc_encrypt(&ctx.keys.key, &iv, &padded)?;
            let plain = build_service_header_plain(
                b"QO",
                data_disk.len() as u64,
                data_disk.len() as u64,
                None,
                0x4,
                &extra,
            )?;
            let header_disk = encode_header_disk(plain, self.header_key.as_ref())?;
            Ok((header_disk, data_disk))
        } else {
            let plain = build_service_header_plain(
                b"QO",
                qo_plain.len() as u64,
                qo_plain.len() as u64,
                None,
                0x4,
                &[],
            )?;
            let header_disk = encode_header_disk(plain, self.header_key.as_ref())?;
            Ok((header_disk, qo_plain))
        }
    }

    fn append_file_header_disk(&mut self, disk: Vec<u8>) -> Result<()> {
        if self.has_qo {
            let offset =
                (self.current_prefix_len(self.volume_index)? + self.body_len) as u64;
            self.write_body(&disk)?;
            self.qo_entries.push(QoEntry {
                offset,
                header: disk,
            });
        } else {
            self.write_body(&disk)?;
        }
        Ok(())
    }

    fn finalize_current(&mut self, is_last: bool) -> Result<()> {
        let main_disk_len = self.main_disk_len(self.volume_index)?;
        let volume_flag = self.volume_index > 0 || !is_last;
        let mut archive_flags = 0u64;
        if volume_flag {
            archive_flags |= 0x1;
        }
        if self.volume_index > 0 {
            archive_flags |= 0x2;
        }
        if self.solid_archive {
            archive_flags |= 0x4;
        }
        if self.has_rr {
            archive_flags |= 0x8;
        }
        let comment_len = self.comment_block_len(self.volume_index)?;
        let before_qo = main_disk_len + comment_len + self.body_len;
        let qo_offset_rel = if self.has_qo {
            Some(before_qo as u64)
        } else {
            None
        };
        let mut qo_parts: Option<(Vec<u8>, Vec<u8>)> = None;
        let mut qo_block_len = 0usize;
        if self.has_qo {
            let type4_len = self.type4_header.as_ref().map(|h| h.len()).unwrap_or(0);
            let qo_header_abs = (8 + type4_len + before_qo) as u64;
            let iv_vec = random_bytes(16)?;
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&iv_vec);
            let (qh, qd) = self.qo_block_with_iv(qo_header_abs, iv)?;
            qo_block_len = qh.len() + qd.len();
            qo_parts = Some((qh, qd));
        }
        let recovery_offset = if self.has_rr {
            Some((before_qo + qo_block_len) as u64)
        } else {
            None
        };
        let main_plain = build_main_header_plain(
            archive_flags,
            if self.volume_index > 0 {
                Some(self.volume_index as u64)
            } else {
                None
            },
            qo_offset_rel,
            recovery_offset,
            self.main_metadata_extra.as_deref(),
        )?;
        let main_disk = encode_header_disk(main_plain, self.header_key.as_ref())?;
        if main_disk.len() != main_disk_len {
            return Err(RarError::InvalidHeader("main header length changed"));
        }
        let mut prefix = Vec::new();
        prefix.extend_from_slice(RAR5_MAGIC);
        if let Some(t4) = &self.type4_header {
            prefix.extend_from_slice(t4);
        }
        prefix.extend_from_slice(&main_disk);
        if self.volume_index == 0 {
            if let Some(c) = &self.comment {
                let iv_vec = random_bytes(16)?;
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&iv_vec);
                let (hd, data_disk) = self.comment_parts_with_iv(c, iv)?;
                prefix.extend_from_slice(&hd);
                prefix.extend_from_slice(&data_disk);
            }
        }
        let prefix_len = self.current_prefix_len(self.volume_index)?;
        if prefix.len() != prefix_len {
            return Err(RarError::InvalidHeader("volume prefix length changed"));
        }
        let body_end = (prefix.len() as u64)
            .checked_add(self.body_len as u64)
            .ok_or(RarError::LimitExceeded("volume body offset"))?;
        {
            let f = self
                .volume_file
                .as_mut()
                .ok_or(RarError::InvalidHeader("volume file closed"))?;
            f.seek(SeekFrom::Start(0))?;
            f.write_all(&prefix)?;
            f.seek(SeekFrom::Start(body_end))?;
            if let Some((qh, qd)) = qo_parts {
                f.write_all(&qh)?;
                f.write_all(&qd)?;
            }
        }
        if self.has_rr {
            let path = self.volumes[self.volume_index].clone();
            let vol = fs::read(&path)?;
            let percent = self.options.recovery_percent.unwrap_or(3);
            let (rr_header_plain, rr_data) = rr::build_rr_service(&vol, percent)?;
            // Like RAR 7.30, -hp encrypts the RR header with the header key but
            // leaves the recovery data area in clear (no FileEncryption extra).
            let rr_header_disk =
                encode_header_disk(rr_header_plain, self.header_key.as_ref())?;
            let f = self
                .volume_file
                .as_mut()
                .ok_or(RarError::InvalidHeader("volume file closed"))?;
            f.seek(SeekFrom::End(0))?;
            f.write_all(&rr_header_disk)?;
            f.write_all(&rr_data)?;
        }
        let end_flags = if is_last { 0u8 } else { 1u8 };
        let end_plain = build_header(5, 0x4, &[end_flags], &[], None)?;
        let end_disk = encode_header_disk(end_plain, self.header_key.as_ref())?;
        let f = self
            .volume_file
            .as_mut()
            .ok_or(RarError::InvalidHeader("volume file closed"))?;
        f.seek(SeekFrom::End(0))?;
        f.write_all(&end_disk)?;
        f.flush()?;
        Ok(())
    }

    fn start_new_volume(&mut self) -> Result<()> {
        self.finalize_current(false)?;
        self.volume_file = None;
        self.volume_index += 1;
        self.open_volume()?;
        Ok(())
    }

    fn write_simple_header(&mut self, plain: Vec<u8>) -> Result<()> {
        let disk_len = header_disk_len(plain.len(), self.header_encrypted);
        if self.volume_size.is_some() {
            loop {
                let cap = self.capacity(self.volume_index)?.unwrap();
                let qo_inc = self.qo_entry_increment(disk_len)?;
                if self.body_len + disk_len + qo_inc <= cap {
                    break;
                }
                if self.body_len == 0 {
                    return Err(RarError::LimitExceeded("volume size too small for header"));
                }
                self.start_new_volume()?;
            }
        }
        let disk = encode_header_disk(plain, self.header_key.as_ref())?;
        self.append_file_header_disk(disk)
    }

    fn write_file(&mut self, prep: &PreparedFile<'_>) -> Result<()> {
        self.write_file_inner(prep, true)
    }

    fn write_attached_service(&mut self, prep: &PreparedFile<'_>) -> Result<()> {
        self.write_file_inner(prep, false)
    }

    fn write_file_inner(&mut self, prep: &PreparedFile<'_>, register_qo: bool) -> Result<()> {
        let total = prep.packed.len();
        if total == 0 {
            let plain = build_file_part_header_plain(prep, 0, false, false, true, 0, &[0u8; 32])?;
            if register_qo {
                return self.write_simple_header(plain);
            }
            let disk_len = header_disk_len(plain.len(), self.header_encrypted);
            if self.volume_size.is_some() {
                loop {
                    let cap = self.capacity(self.volume_index)?.unwrap();
                    if self.body_len + disk_len <= cap {
                        break;
                    }
                    if self.body_len == 0 {
                        return Err(RarError::LimitExceeded("volume size too small for header"));
                    }
                    self.start_new_volume()?;
                }
            }
            let disk = encode_header_disk(plain, self.header_key.as_ref())?;
            self.write_body(&disk)?;
            return Ok(());
        }
        let mut offset = 0usize;
        let mut first_part = true;
        while offset < total {
            let remaining_data = total - offset;
            let chunk;
            loop {
                let cap = self.capacity(self.volume_index)?;
                let Some(cap) = cap else {
                    chunk = remaining_data;
                    break;
                };
                if self.body_len >= cap {
                    if self.body_len == 0 {
                        return Err(RarError::LimitExceeded(
                            "volume size too small for file header",
                        ));
                    }
                    self.start_new_volume()?;
                    continue;
                }
                let avail = cap - self.body_len;
                let mut candidate = remaining_data;
                let mut ok = false;
                for _ in 0..8 {
                    let is_final = candidate == remaining_data;
                    let in_next = !is_final;
                    let plain_len = build_file_part_header_plain(
                        prep,
                        candidate as u64,
                        !first_part,
                        in_next,
                        is_final,
                        0,
                        &[0u8; 32],
                    )?
                    .len();
                    let hlen = header_disk_len(plain_len, self.header_encrypted);
                    let qo_inc = if register_qo {
                        self.qo_entry_increment(hlen)?
                    } else {
                        0
                    };
                    let reserved = hlen.saturating_add(qo_inc);
                    if reserved.saturating_add(candidate) <= avail {
                        ok = true;
                        break;
                    }
                    if avail <= reserved + 1 {
                        break;
                    }
                    let new_candidate = avail - reserved;
                    if new_candidate == 0 || new_candidate >= candidate {
                        break;
                    }
                    candidate = new_candidate;
                }
                if !ok {
                    if self.body_len == 0 {
                        return Err(RarError::LimitExceeded(
                            "volume size too small for file data",
                        ));
                    }
                    self.start_new_volume()?;
                    continue;
                }
                chunk = candidate;
                break;
            }
            if chunk == 0 {
                return Err(RarError::LimitExceeded("zero-sized file part"));
            }
            let is_final = chunk == remaining_data;
            let in_next = !is_final;
            let packed_bytes: &[u8] = prep.packed.as_ref();
            let chunk_data = &packed_bytes[offset..offset + chunk];
            let (chunk_crc, chunk_hash) = if is_final {
                (0u32, [0u8; 32])
            } else if prep.hash_blake {
                (0u32, blake2sp(chunk_data))
            } else {
                (crc32(chunk_data), [0u8; 32])
            };
            let plain = build_file_part_header_plain(
                prep,
                chunk as u64,
                !first_part,
                in_next,
                is_final,
                chunk_crc,
                &chunk_hash,
            )?;
            let disk = encode_header_disk(plain, self.header_key.as_ref())?;
            if register_qo {
                self.append_file_header_disk(disk)?;
            } else {
                self.write_body(&disk)?;
            }
            self.write_body(chunk_data)?;
            offset += chunk;
            first_part = false;
            if offset < total {
                self.start_new_volume()?;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<PathBuf>> {
        self.finalize_current(true)?;
        self.volume_file = None;
        Ok(std::mem::take(&mut self.volumes))
    }
}

fn ensure_rar_extension(path: &Path) -> PathBuf {
    if path.extension().is_none() {
        let mut s = path.as_os_str().to_os_string();
        s.push(".rar");
        PathBuf::from(s)
    } else {
        path.to_path_buf()
    }
}

fn split_archive_base(path: &Path) -> (PathBuf, String) {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    let lower = fname.to_ascii_lowercase();
    let mut base = if let Some(stem) = lower.strip_suffix(".rar") {
        fname[..stem.len()].to_string()
    } else {
        fname
    };
    let lower_base = base.to_ascii_lowercase();
    if let Some(pos) = lower_base.rfind("part") {
        let digits = &lower_base[pos + 4..];
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            base.truncate(pos);
        }
    }
    if base.is_empty() {
        base = "archive".to_string();
    }
    (dir, base)
}

fn attached_services_for<'a>(
    options: &'a WriteOptions,
    name: &str,
) -> Option<&'a AttachedServices> {
    if let Some(s) = options.attached_services.get(name) {
        return Some(s);
    }
    let base = name.rsplit('/').next().unwrap_or(name);
    options.attached_services.get(base)
}

fn validate_stream_name(name: &str) -> Result<()> {
    if !name.starts_with(':')
        || name.len() < 2
        || name[1..].contains(':')
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(RarError::InvalidHeader(
            "invalid STM stream name (expected :name without /, \\ or extra :)",
        ));
    }
    Ok(())
}

fn prepare_non_solid_file(
    entry: &InputEntry,
    data: Vec<u8>,
    encoder: &mut LzEncoder,
    options: &WriteOptions,
    file_enc_ctx: Option<&FileEncData>,
    dict_power: u64,
    progress: Option<&dyn Fn(u64)>,
) -> Result<PreparedFile<'static>> {
    let data_len = data.len();
    let store_raw = dict_power << 10;
    let real_crc = crc32(&data);
    let real_blake = if options.hash_blake2sp {
        Some(blake2sp(&data))
    } else {
        None
    };
    let (packed, compression_raw): (Cow<'static, [u8]>, u64) = if data.is_empty() {
        (Cow::Owned(Vec::new()), store_raw)
    } else if options.method == 0 {
        (Cow::Owned(data), store_raw)
    } else {
        let packed = encoder.encode_with_filters_progress(
            &data,
            false,
            &options.filters,
            progress,
        )?;
        if packed.len() < data.len() {
            let raw = ((options.method as u64) << 7) | (dict_power << 10);
            (Cow::Owned(packed), raw)
        } else {
            (Cow::Owned(data), store_raw)
        }
    };
    let mut enc_data = None;
    let mut final_crc = real_crc;
    let mut final_hash = real_blake;
    let mut packed = packed;
    if let Some(ctx) = file_enc_ctx {
        let iv_vec = random_bytes(16)?;
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv_vec);
        let mut padded = match packed {
            Cow::Borrowed(bytes) => bytes.to_vec(),
            Cow::Owned(bytes) => bytes,
        };
        let rem = padded.len() % 16;
        if rem != 0 {
            padded.resize(padded.len() + 16 - rem, 0);
        }
        packed = Cow::Owned(cbc_encrypt(&ctx.keys.key, &iv, &padded)?);
        final_crc = ctx.keys.tweak_crc32(real_crc);
        if let Some(h) = real_blake {
            final_hash = Some(ctx.keys.tweak_hash(&h));
        }
        enc_data = Some(FileEncData {
            salt: ctx.salt,
            iv,
            check: ctx.check,
            keys: ctx.keys.clone(),
            kdf_count: ctx.kdf_count,
        });
    }
    let (metadata_extra, has_time_extra) = build_entry_metadata_extras(entry, options);
    Ok(PreparedFile {
        name: entry.name.clone(),
        data_len: data_len as u64,
        packed,
        compression_raw,
        mtime: if options.metadata.store_mtime {
            entry.mtime
        } else {
            None
        },
        mode: entry.mode,
        enc: enc_data,
        hash_blake: options.hash_blake2sp,
        final_crc,
        final_hash,
        metadata_extra,
        has_time_extra,
        header_type: 2,
        common_flags: 0,
    })
}

fn build_attached_service_prep<'a>(
    service_name: &str,
    data: &[u8],
    service_data_name: Option<&str>,
    options: &WriteOptions,
    file_enc_ctx: Option<&FileEncData>,
) -> Result<PreparedFile<'a>> {
    let real_crc = crc32(data);
    let real_hash = if options.hash_blake2sp {
        Some(blake2sp(data))
    } else {
        None
    };
    let mut packed = data.to_vec();
    let mut enc_data = None;
    let mut final_crc = real_crc;
    let mut final_hash = real_hash;
    if let Some(ctx) = file_enc_ctx {
        let iv_vec = random_bytes(16)?;
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv_vec);
        let rem = packed.len() % 16;
        if rem != 0 {
            packed.resize(packed.len() + 16 - rem, 0);
        }
        packed = cbc_encrypt(&ctx.keys.key, &iv, &packed)?;
        final_crc = ctx.keys.tweak_crc32(real_crc);
        if let Some(h) = real_hash {
            final_hash = Some(ctx.keys.tweak_hash(&h));
        }
        enc_data = Some(FileEncData {
            salt: ctx.salt,
            iv,
            check: ctx.check,
            keys: ctx.keys.clone(),
            kdf_count: ctx.kdf_count,
        });
    }
    let mut extra = Vec::new();
    if let Some(sd) = service_data_name {
        extra.extend_from_slice(&extra_record(0x07, sd.as_bytes()));
    }
    Ok(PreparedFile {
        name: service_name.to_string(),
        data_len: data.len() as u64,
        packed: Cow::Owned(packed),
        compression_raw: 0,
        mtime: None,
        mode: 0,
        enc: enc_data,
        hash_blake: options.hash_blake2sp,
        final_crc,
        final_hash,
        metadata_extra: extra,
        has_time_extra: false,
        header_type: 3,
        common_flags: 0x20,
    })
}

/// Default RAR5 dictionary size for compression method 0..5.
pub fn default_dictionary_size(method: u8) -> u64 {
    match method {
        0 => MIN_DICT_SIZE as u64,
        1 => 1024 * 1024,
        2 => 2 * 1024 * 1024,
        3 => 4 * 1024 * 1024,
        4 => 16 * 1024 * 1024,
        _ => 64 * 1024 * 1024,
    }
}

/// Resolve the requested/default dictionary size to `(bytes, power)` where
/// `bytes = 128 KiB << power`, as encoded in RAR5 Compression information.
fn resolve_dictionary_size(options: &WriteOptions) -> Result<(u64, u64)> {
    let requested = options
        .dictionary_size
        .unwrap_or_else(|| default_dictionary_size(options.method));
    let min = MIN_DICT_SIZE as u64;
    let max = MAX_DICT_SIZE as u64;
    if requested < min {
        return Err(RarError::UnsupportedFeature(format!(
            "dictionary size {requested} is below the 128 KiB minimum"
        )));
    }
    if requested > max {
        return Err(RarError::UnsupportedFeature(format!(
            "dictionary size {requested} exceeds the encoder maximum of 2 GiB"
        )));
    }
    let mut size = min;
    let mut power = 0u64;
    while size < requested {
        size <<= 1;
        power += 1;
    }
    Ok((size, power))
}

/// Create a RAR5 archive (and optional volumes / `.rev` files) from `inputs`.
pub fn create_archive(
    archive_path: &Path,
    inputs: &[PathBuf],
    options: &WriteOptions,
) -> Result<WriteReport> {
    if options.format == ArchiveFormat::Rar4 {
        return rar4::create_archive_rar4(archive_path, inputs, options);
    }
    let archive_path = ensure_rar_extension(archive_path);
    if options.method > 5 {
        return Err(RarError::UnsupportedVersion(options.method as u64));
    }
    if options.encrypt_headers && options.password.is_none() {
        return Err(RarError::PasswordRequired);
    }
    if options.recovery_volumes > 0 && options.volume_size.is_none() {
        return Err(RarError::InvalidHeader(
            "recovery volumes require multi-volume archive (-v)",
        ));
    }
    let (dict_size, dict_power) = resolve_dictionary_size(options)?;
    let store_raw = dict_power << 10;
    let entries = collect_inputs(inputs)?;
    let mut regular: Vec<InputEntry> = Vec::new();
    let mut symlinks: Vec<InputEntry> = Vec::new();
    let mut dirs: Vec<InputEntry> = Vec::new();
    for e in entries {
        match e.kind {
            EntryKind::File { .. } => regular.push(e),
            EntryKind::Symlink { .. } => symlinks.push(e),
            EntryKind::Dir => dirs.push(e),
        }
    }
    let solid_archive = options.solid && options.method != 0;
    let list = if solid_archive && options.sort_solid {
        load_rarfiles_list(options.rarfiles_list.as_deref())
    } else {
        None
    };
    if solid_archive && options.sort_solid {
        sort_regular_files(&mut regular, list.as_ref());
    }
    let total_bytes: u64 = regular
        .iter()
        .map(|entry| entry.size)
        .fold(0u64, u64::saturating_add);
    if let Some(cb) = &options.progress {
        cb.report(0, total_bytes);
    }
    let mut done_bytes: u64 = 0;

    // Encryption setup.
    let mut header_key: Option<[u8; 32]> = None;
    let mut type4_header: Option<Vec<u8>> = None;
    let mut file_enc_ctx: Option<FileEncData> = None;
    if let Some(pw) = options.password.as_deref() {
        let salt_vec = random_bytes(16)?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);
        let keys = Rar5Keys::derive(pw.as_bytes(), &salt, options.kdf_count)?;
        let check = keys.check_value();
        if options.encrypt_headers {
            type4_header = Some(build_archive_encryption_header(
                &salt,
                options.kdf_count,
                &check,
            )?);
            header_key = Some(keys.key);
        }
        file_enc_ctx = Some(FileEncData {
            salt,
            iv: [0u8; 16],
            check,
            keys,
            kdf_count: options.kdf_count,
        });
    }
    let header_encrypted = header_key.is_some();

    let has_entries = !regular.is_empty() || !symlinks.is_empty() || !dirs.is_empty();
    let has_qo = match options.quick_open {
        QuickOpenMode::Disabled => false,
        QuickOpenMode::Enabled => true,
        QuickOpenMode::Auto => has_entries,
    };
    let service_enc_ctx = if options.encrypt_headers {
        file_enc_ctx.clone()
    } else {
        None
    };
    let main_metadata_extra = if options.metadata.save_archive_metadata {
        let original_name = archive_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive.rar".to_string());
        Some(build_main_metadata_extra(&original_name))
    } else {
        None
    };
    let spool_dir = create_spool_dir(&archive_path)?;
    let _spool_guard = SpoolGuard {
        path: spool_dir.clone(),
    };
    let mut writer = VolumeWriter {
        options,
        header_key,
        type4_header,
        header_encrypted,
        solid_archive,
        has_rr: options.recovery_percent.is_some(),
        has_qo,
        service_enc_ctx,
        volume_size: options.volume_size,
        spool_dir,
        volumes: Vec::new(),
        volume_file: None,
        body_len: 0,
        volume_index: 0,
        comment: options.comment.as_ref().map(|s| s.as_bytes().to_vec()),
        qo_entries: Vec::new(),
        main_metadata_extra,
    };
    writer.open_volume()?;

    let mut encoder = if !solid_archive && options.method >= 4 {
        LzEncoder::with_dictionary_method_and_key_table(dict_size as u32, options.method)
    } else {
        LzEncoder::with_dictionary_and_method(dict_size as u32, options.method)
    };
    if !solid_archive && regular.len() <= 1 {
        encoder.set_threads(options.threads.max(1));
    }
    let mut solid_state_active = false;
    let mut group_files = 0usize;
    let mut group_bytes = 0u64;
    let mut group_ext: Option<String> = None;
    let mut solid_groups = 0usize;
    let mut report = WriteReport::default();

    if !solid_archive && options.threads > 1 && regular.len() > 1 {
        let workers = options.threads.min(regular.len()).min(64);
        let mut parallel_result: Result<()> = Ok(());
        let next_idx = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let (tx, rx) = mpsc::sync_channel::<(usize, Result<PreparedFile<'static>>)>(workers);
            let next_idx_ref = &next_idx;
            let regular_ref = &regular;
            let options_ref = options;
            let enc_ctx_ref = file_enc_ctx.as_ref();
            for _ in 0..workers {
                let tx = tx.clone();
                scope.spawn(move || {
                    let mut encoder = if options_ref.method >= 4 {
                        LzEncoder::with_dictionary_method_and_key_table(
                            dict_size as u32,
                            options_ref.method,
                        )
                    } else {
                        LzEncoder::with_dictionary_and_method(
                            dict_size as u32,
                            options_ref.method,
                        )
                    };
                    loop {
                        let idx = next_idx_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= regular_ref.len() {
                            break;
                        }
                        let entry = &regular_ref[idx];
                        let res = (|| -> Result<PreparedFile<'static>> {
                            let file_data = entry.read_file_data()?;
                            prepare_non_solid_file(
                                entry,
                                file_data,
                                &mut encoder,
                                options_ref,
                                enc_ctx_ref,
                                dict_power,
                                None,
                            )
                        })();
                        if tx.send((idx, res)).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(tx);
            let mut ready: BTreeMap<usize, Result<PreparedFile<'static>>> = BTreeMap::new();
            let mut next_write = 0usize;
            while next_write < regular.len() {
                match rx.recv() {
                    Ok((idx, res)) => {
                        ready.insert(idx, res);
                    }
                    Err(_) => {
                        parallel_result = Err(RarError::Io(std::io::Error::other(
                            "compression worker stopped",
                        )));
                        break;
                    }
                }
                while let Some(res) = ready.remove(&next_write) {
                    let prep = match res {
                        Ok(p) => p,
                        Err(e) => {
                            parallel_result = Err(e);
                            break;
                        }
                    };
                    let entry = &regular[next_write];
                    let write_res = (|| -> Result<()> {
                        writer.write_file(&prep)?;
                        if let Some(svcs) = attached_services_for(options, &entry.name) {
                            if let Some(acl) = &svcs.acl {
                                let svc_prep = build_attached_service_prep(
                                    "ACL",
                                    acl,
                                    None,
                                    options,
                                    file_enc_ctx.as_ref(),
                                )?;
                                writer.write_attached_service(&svc_prep)?;
                            }
                            for (stream_name, stream_data) in &svcs.streams {
                                validate_stream_name(stream_name)?;
                                let svc_prep = build_attached_service_prep(
                                    "STM",
                                    stream_data,
                                    Some(stream_name),
                                    options,
                                    file_enc_ctx.as_ref(),
                                )?;
                                writer.write_attached_service(&svc_prep)?;
                            }
                        }
                        Ok(())
                    })();
                    if let Err(e) = write_res {
                        parallel_result = Err(e);
                        break;
                    }
                    report.files += 1;
                    done_bytes = done_bytes.saturating_add(prep.data_len);
                    if let Some(cb) = &options.progress {
                        cb.report(done_bytes, total_bytes.max(done_bytes));
                    }
                    next_write += 1;
                }
                if parallel_result.is_err() {
                    break;
                }
            }
        });
        parallel_result?;
    } else {
        for entry in &regular {
            let file_data = entry.read_file_data()?;
            let data = file_data.as_slice();
            let mut solid_continue = false;
            if solid_archive {
                if options.solid_reset_per_volume
                    && writer.volume_index > 0
                    && writer.body_len == 0
                    && solid_state_active
                {
                    solid_state_active = false;
                    group_files = 0;
                    group_bytes = 0;
                    group_ext = None;
                }
                if solid_state_active {
                    let mut reset = false;
                    if let Some(n) = options.solid_reset_files {
                        if group_files >= n {
                            reset = true;
                        }
                    }
                    if options.solid_reset_on_ext_change {
                        let ext = extension_of(&entry.name);
                        if group_ext.as_deref() != Some(ext) {
                            reset = true;
                        }
                    }
                    if let Some(b) = options.solid_reset_bytes {
                        if group_bytes >= b {
                            reset = true;
                        }
                    }
                    solid_continue = !reset;
                }
            }

            let progress_cb = options.progress.as_ref();
            let base_done = done_bytes;
            let report_partial = |produced: u64| {
                if let Some(cb) = progress_cb {
                    let current = base_done.saturating_add(produced);
                    cb.report(current, total_bytes.max(current));
                }
            };
            let (packed, compression_raw): (Cow<'_, [u8]>, u64) = if data.is_empty() {
                if solid_archive {
                    solid_state_active = false;
                    group_files = 0;
                    group_bytes = 0;
                    group_ext = None;
                }
                (Cow::Borrowed(&[]), store_raw)
            } else if solid_archive {
                if solid_continue {
                    encoder.begin_undo();
                }
                let packed = encoder.encode_with_filters_progress(
                    data,
                    solid_continue,
                    &options.filters,
                    Some(&report_partial),
                )?;
                if packed.len() >= data.len() {
                    // Incompressible member: store it raw. A stored file has no
                    // compressed stream and therefore must not alter the solid
                    // compression state used by the previous/next compressed file.
                    if solid_continue {
                        encoder.rollback_undo();
                        group_files += 1;
                        group_bytes += data.len() as u64;
                    } else {
                        solid_state_active = false;
                        group_files = 0;
                        group_bytes = 0;
                        group_ext = None;
                    }
                    let raw = store_raw | if solid_continue { 0x40 } else { 0 };
                    (Cow::Borrowed(data), raw)
                } else {
                    if solid_continue {
                        encoder.commit_undo();
                    } else {
                        solid_groups += 1;
                        group_files = 0;
                        group_bytes = 0;
                        group_ext = None;
                    }
                    group_files += 1;
                    group_bytes += data.len() as u64;
                    if group_ext.is_none() {
                        group_ext = Some(extension_of(&entry.name).to_string());
                    }
                    solid_state_active = true;
                    let raw = ((options.method as u64) << 7)
                        | if solid_continue { 0x40 } else { 0 }
                        | (dict_power << 10);
                    (Cow::Owned(packed), raw)
                }
            } else if options.method == 0 {
                (Cow::Borrowed(data), store_raw)
            } else {
                let packed = encoder.encode_with_filters_progress(
                    data,
                    false,
                    &options.filters,
                    Some(&report_partial),
                )?;
                if packed.len() < data.len() {
                    let raw = ((options.method as u64) << 7) | (dict_power << 10);
                    (Cow::Owned(packed), raw)
                } else {
                    (Cow::Borrowed(data), store_raw)
                }
            };

            let real_crc = crc32(data);
            let real_blake = if options.hash_blake2sp {
                Some(blake2sp(data))
            } else {
                None
            };
            let mut enc_data = None;
            let mut final_crc = real_crc;
            let mut final_hash = real_blake;
            let mut packed = packed;
            if let Some(ctx) = &file_enc_ctx {
                let iv_vec = random_bytes(16)?;
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&iv_vec);
                let mut padded = match packed {
                    Cow::Borrowed(bytes) => bytes.to_vec(),
                    Cow::Owned(bytes) => bytes,
                };
                let rem = padded.len() % 16;
                if rem != 0 {
                    padded.resize(padded.len() + 16 - rem, 0);
                }
                packed = Cow::Owned(cbc_encrypt(&ctx.keys.key, &iv, &padded)?);
                final_crc = ctx.keys.tweak_crc32(real_crc);
                if let Some(h) = real_blake {
                    final_hash = Some(ctx.keys.tweak_hash(&h));
                }
                enc_data = Some(FileEncData {
                    salt: ctx.salt,
                    iv,
                    check: ctx.check,
                    keys: ctx.keys.clone(),
                    kdf_count: ctx.kdf_count,
                });
            }
            let (metadata_extra, has_time_extra) = build_entry_metadata_extras(entry, options);
            let prep = PreparedFile {
                name: entry.name.clone(),
                data_len: data.len() as u64,
                packed,
                compression_raw,
                mtime: if options.metadata.store_mtime {
                    entry.mtime
                } else {
                    None
                },
                mode: entry.mode,
                enc: enc_data,
                hash_blake: options.hash_blake2sp,
                final_crc,
                final_hash,
                metadata_extra,
                has_time_extra,
                header_type: 2,
                common_flags: 0,
            };
            writer.write_file(&prep)?;
            if let Some(svcs) = attached_services_for(options, &entry.name) {
                if let Some(acl) = &svcs.acl {
                    let svc_prep =
                        build_attached_service_prep("ACL", acl, None, options, file_enc_ctx.as_ref())?;
                    writer.write_attached_service(&svc_prep)?;
                }
                for (stream_name, stream_data) in &svcs.streams {
                    validate_stream_name(stream_name)?;
                    let svc_prep = build_attached_service_prep(
                        "STM",
                        stream_data,
                        Some(stream_name),
                        options,
                        file_enc_ctx.as_ref(),
                    )?;
                    writer.write_attached_service(&svc_prep)?;
                }
            }
            report.files += 1;
            done_bytes = done_bytes.saturating_add(data.len() as u64);
            if let Some(cb) = &options.progress {
                cb.report(done_bytes, total_bytes.max(done_bytes));
            }
        }

    }

    for entry in &symlinks {
        if let EntryKind::Symlink { target } = &entry.kind {
            let plain = build_symlink_header(entry, target, options)?;
            writer.write_simple_header(plain)?;
            report.links += 1;
        }
    }
    for entry in &dirs {
        let plain = build_dir_header(entry, options)?;
        writer.write_simple_header(plain)?;
        report.directories += 1;
    }

    let volume_temps = writer.finish()?;
    let mut archive_paths = Vec::new();
    let mut bytes_written = 0u64;
    if volume_temps.len() == 1 {
        let temp = &volume_temps[0];
        if archive_path.exists() && !archive_path.is_dir() {
            let _ = fs::remove_file(&archive_path);
        }
        fs::rename(temp, &archive_path)?;
        bytes_written += fs::metadata(&archive_path)?.len();
        archive_paths.push(archive_path.clone());
    } else {
        let (dir, base) = split_archive_base(&archive_path);
        let width = volume_temps.len().to_string().len();
        for (i, temp) in volume_temps.iter().enumerate() {
            let name = format!("{}.part{:0width$}.rar", base, i + 1, width = width);
            let p = dir.join(name);
            if p.exists() && !p.is_dir() {
                let _ = fs::remove_file(&p);
            }
            fs::rename(temp, &p)?;
            bytes_written += fs::metadata(&p)?.len();
            archive_paths.push(p);
        }
    }
    let mut rev_paths = Vec::new();
    if options.recovery_volumes > 0 {
        let mut volume_bytes = Vec::with_capacity(archive_paths.len());
        for p in &archive_paths {
            volume_bytes.push(fs::read(p)?);
        }
        let revs = rr::build_rev_files(&volume_bytes, options.recovery_volumes)?;
        let (dir, base) = split_archive_base(&archive_path);
        let width = volume_bytes.len().to_string().len();
        for (i, rev) in revs.iter().enumerate() {
            let name = format!("{}.part{:0width$}.rev", base, i + 1, width = width);
            let p = dir.join(name);
            fs::write(&p, rev)?;
            bytes_written += rev.len() as u64;
            rev_paths.push(p);
        }
    }
    report.archive_paths = archive_paths;
    report.rev_paths = rev_paths;
    report.solid_groups = solid_groups;
    report.bytes_written = bytes_written;
    if let Some(cb) = &options.progress {
        let total = total_bytes.max(done_bytes);
        cb.report(total, total);
    }
    Ok(report)
}
