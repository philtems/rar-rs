//! RAR 1.5–4.x extraction (stored, RAR 2.9 LZ+Huffman, AES-128, multi-volume).

use std::collections::BTreeMap;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::codec::rar15::Rar15Decoder;
use crate::codec::rar20::Rar20Decoder;
use crate::codec::rar4::Rar29Decoder;
use crate::crypto::aes::cbc_decrypt128;
use crate::crypto::crc::crc32;
use crate::crypto::legacy::{LegacyCipher, LegacyMethod};
use crate::crypto::rar4::Rar4Keys;
use crate::error::{RarError, Result};
use crate::extract::{
    apply_permissions, apply_times_to_path, ensure_safe_parent, prepare_dest_root,
    remove_existing_target, sanitize_archive_path, target_path_for, validate_symlink_target,
    ExtractOptions, ExtractReport, PendingDir,
};
use crate::format::rar4::{
    end_flags, main_flags, Rar4Archive, Rar4FileHeader, Rar4Header, Rar4Payload,
};
use crate::format::types::HostOs;

#[derive(Debug)]
pub struct Rar4Volume {
    pub path: Option<PathBuf>,
    pub data: Vec<u8>,
    pub archive: Rar4Archive,
}

#[derive(Debug)]
pub struct Rar4VolumeSet {
    pub volumes: Vec<Rar4Volume>,
}

impl Rar4VolumeSet {
    pub fn from_bytes(volumes: Vec<Vec<u8>>, password: Option<&[u8]>) -> Result<Self> {
        if volumes.is_empty() {
            return Err(RarError::InvalidHeader("empty RAR4 volume set"));
        }
        let mut out = Vec::with_capacity(volumes.len());
        for data in volumes {
            let archive = Rar4Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
            out.push(Rar4Volume {
                path: None,
                data,
                archive,
            });
        }
        Ok(Self { volumes: out })
    }

    pub fn open_path<P: AsRef<Path>>(path: P, password: Option<&[u8]>) -> Result<Self> {
        let path = path.as_ref();
        let rev_set = match crate::rar4_recovery::load_rar4_rev_set(path) {
            Ok(set) => set,
            Err(e) => {
                if path.exists() {
                    None
                } else {
                    return Err(e);
                }
            }
        };
        if let Some(set) = rev_set {
            let (p2, _p1) = crate::rar4_recovery::rar4_rev_counts(&set);
            let data_paths = crate::rar4_recovery::rar4_rev_data_paths(&set);
            let mut existing: Vec<Option<Vec<u8>>> = Vec::with_capacity(p2);
            for p in data_paths {
                match fs::read(p) {
                    Ok(data) => existing.push(Some(data)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => existing.push(None),
                    Err(e) => return Err(RarError::Io(e)),
                }
            }
            let reconstructed = crate::rar4_recovery::reconstruct_rar4_missing(&set, &existing)?;
            let mut replacements: BTreeMap<usize, Vec<u8>> = reconstructed.into_iter().collect();
            let mut volumes = Vec::with_capacity(p2);
            for (j, p) in data_paths.iter().enumerate() {
                let data = if let Some(bytes) = replacements.remove(&j) {
                    bytes
                } else {
                    existing[j].clone().ok_or_else(|| {
                        RarError::RecoveryFailed(format!("missing RAR4 volume {}", j + 1))
                    })?
                };
                let archive = Rar4Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
                volumes.push(Rar4Volume {
                    path: Some(p.clone()),
                    data,
                    archive,
                });
            }
            return Ok(Self { volumes });
        }
        let paths = discover_rar4_volume_paths(path)?;
        let mut volumes = Vec::with_capacity(paths.len());
        for p in paths {
            let data = fs::read(&p)?;
            let archive = Rar4Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
            volumes.push(Rar4Volume {
                path: Some(p),
                data,
                archive,
            });
        }
        Ok(Self { volumes })
    }

    pub fn extract(&self, destination: &Path, options: &ExtractOptions) -> Result<ExtractReport> {
        extract_rar4_volumes(&self.volumes, destination, options)
    }
}

pub(crate) fn discover_rar4_volume_paths(path: &Path) -> Result<Vec<PathBuf>> {
    let Some(name_os) = path.file_name() else {
        return Ok(vec![path.to_path_buf()]);
    };
    let name = name_os.to_string_lossy().into_owned();
    let lower = name.to_ascii_lowercase();
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // New numbering: name.partN.rar
    if let Some(stem) = lower.strip_suffix(".rar") {
        if let Some(pos) = stem.rfind("part") {
            let digits = &stem[pos + 4..];
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                let prefix = &name[..pos + 4];
                let ext = &name[name.len() - 4..];
                let mut found: BTreeMap<u64, PathBuf> = BTreeMap::new();
                if let Ok(rd) = fs::read_dir(dir) {
                    for ent in rd.flatten() {
                        let fname = ent.file_name().to_string_lossy().into_owned();
                        if fname.len() <= prefix.len() + 4 || !fname.starts_with(prefix) {
                            continue;
                        }
                        if !fname.to_ascii_lowercase().ends_with(".rar") {
                            continue;
                        }
                        let num_part = &fname[prefix.len()..fname.len() - 4];
                        if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
                            continue;
                        }
                        if let Ok(n) = num_part.parse::<u64>() {
                            if n > 0 {
                                found.insert(n, ent.path());
                            }
                        }
                    }
                }
                let _ = ext;
                if !found.is_empty() {
                    let given = digits.parse::<u64>().unwrap_or(1).max(1);
                    let start = if found.contains_key(&1) { 1 } else { given };
                    let max_n = *found.keys().next_back().unwrap();
                    let mut out = Vec::new();
                    for n in start..=max_n {
                        match found.get(&n) {
                            Some(p) => out.push(p.clone()),
                            None => return Err(RarError::Truncated("missing RAR4 volume")),
                        }
                    }
                    return Ok(out);
                }
            }
        }
    }
    // Old numbering: name.rar, name.r00, name.r01, ...
    let (base, is_old) = if let Some(stem) = lower.strip_suffix(".rar") {
        (name[..stem.len()].to_string(), false)
    } else if lower.len() > 4
        && lower.as_bytes()[lower.len() - 4] == b'.'
        && lower.as_bytes()[lower.len() - 3] == b'r'
    {
        let digits = &lower[lower.len() - 2..];
        if digits.bytes().all(|b| b.is_ascii_digit()) {
            (name[..name.len() - 4].to_string(), true)
        } else {
            return Ok(vec![path.to_path_buf()]);
        }
    } else {
        return Ok(vec![path.to_path_buf()]);
    };
    let mut found: BTreeMap<u32, PathBuf> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            let fl = fname.to_ascii_lowercase();
            if fl == format!("{}.rar", base.to_ascii_lowercase()) {
                found.insert(0, ent.path());
            } else if fl.starts_with(&format!("{}.r", base.to_ascii_lowercase()))
                && fl.len() == base.len() + 4
            {
                let digits = &fl[base.len() + 2..];
                if digits.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(n) = digits.parse::<u32>() {
                        found.insert(n + 1, ent.path());
                    }
                }
            }
        }
    }
    if found.is_empty() {
        return Ok(vec![path.to_path_buf()]);
    }
    let max_n = *found.keys().next_back().unwrap();
    let mut out = Vec::new();
    for n in 0..=max_n {
        match found.get(&n) {
            Some(p) => out.push(p.clone()),
            None => {
                if is_old && n == 0 {
                    continue;
                }
                return Err(RarError::Truncated("missing RAR4 volume"));
            }
        }
    }
    Ok(out)
}

struct FilePart {
    volume: usize,
    header: Rar4Header,
}

enum Entry {
    Directory {
        header: Rar4Header,
    },
    File {
        parts: Vec<FilePart>,
        final_header: Rar4Header,
    },
}

fn collect_entries(volumes: &[Rar4Volume]) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut open_file: Option<usize> = None;
    for (vi, vol) in volumes.iter().enumerate() {
        let ar = &vol.archive;
        for h in &ar.headers {
            let Some(file) = h.file_header() else {
                continue;
            };
            if file.split_before {
                let idx = open_file.ok_or(RarError::InvalidHeader(
                    "RAR4 split part without first part",
                ))?;
                let Entry::File {
                    parts,
                    final_header,
                } = &mut entries[idx]
                else {
                    return Err(RarError::InvalidHeader("invalid RAR4 split continuation"));
                };
                if final_header
                    .file_header()
                    .is_none_or(|f| f.name != file.name)
                {
                    return Err(RarError::InvalidHeader("RAR4 split part name mismatch"));
                }
                parts.push(FilePart {
                    volume: vi,
                    header: h.clone(),
                });
                *final_header = h.clone();
                if !file.split_after {
                    open_file = None;
                }
            } else {
                if open_file.is_some() {
                    return Err(RarError::InvalidHeader(
                        "RAR4 split file expected continuation",
                    ));
                }
                if file.is_directory {
                    entries.push(Entry::Directory { header: h.clone() });
                } else {
                    entries.push(Entry::File {
                        parts: vec![FilePart {
                            volume: vi,
                            header: h.clone(),
                        }],
                        final_header: h.clone(),
                    });
                    if file.split_after {
                        open_file = Some(entries.len() - 1);
                    }
                }
            }
        }
    }
    if open_file.is_some() {
        return Err(RarError::Truncated(
            "RAR4 split file missing continuation volume",
        ));
    }
    if let Some(last) = volumes.last() {
        if let Some(end) = last
            .archive
            .headers
            .iter()
            .rev()
            .find_map(|h| match &h.payload {
                Rar4Payload::End(e) => Some(e),
                _ => None,
            })
        {
            if end.flags & end_flags::NEXT_VOLUME != 0 {
                return Err(RarError::Truncated("RAR4 volume set incomplete"));
            }
        }
    }
    Ok(entries)
}

fn dos_time_to_system(ftime: u32) -> Option<SystemTime> {
    let sec = ((ftime & 0x1F) * 2) as u64;
    let min = ((ftime >> 5) & 0x3F) as u64;
    let hour = ((ftime >> 11) & 0x1F) as u64;
    let day = ((ftime >> 16) & 0x1F) as i64;
    let month = ((ftime >> 21) & 0x0F) as i64;
    let year = (((ftime >> 25) & 0x7F) as i64) + 1980;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    // civil_from_days inverse (Howard Hinnant).
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total = days * 86400 + (hour * 3600 + min * 60 + sec) as i64;
    if total < 0 {
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::from_secs(total as u64))
}

fn host_os_for_attrs(host_os: u8) -> HostOs {
    if host_os == 3 {
        HostOs::Unix
    } else {
        HostOs::Windows
    }
}

fn default_mode(file: &Rar4FileHeader) -> u64 {
    if file.host_os == 3 {
        file.attr as u64
    } else if file.is_directory {
        0o040755
    } else {
        0o100644
    }
}

fn apply_times_to_file(file: &File, mtime: Option<SystemTime>) -> Result<()> {
    if let Some(t) = mtime {
        let mut times = FileTimes::new();
        times = times.set_modified(t);
        file.set_times(times)?;
    }
    Ok(())
}

fn extract_rar4_volumes(
    volumes: &[Rar4Volume],
    destination: &Path,
    options: &ExtractOptions,
) -> Result<ExtractReport> {
    for v in volumes {
        if v.archive.has_encrypted_headers && !v.archive.headers_decrypted {
            return Err(RarError::PasswordRequired);
        }
    }
    let entries = collect_entries(volumes)?;
    let total_bytes: u64 = entries
        .iter()
        .map(|entry| match entry {
            Entry::File { final_header, .. } => final_header
                .file_header()
                .map(|f| f.unp_size)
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
    let mut decoder = Rar29Decoder::new();
    let mut aes_key_cache: Option<(Option<[u8; 8]>, Rar4Keys)> = None;
    let mut dec15 = Rar15Decoder::new();
    let mut dec20: Option<Rar20Decoder> = None;
    let mut dec20_window: u64 = 0;
    let archive_solid = volumes
        .first()
        .is_some_and(|v| (v.archive.main_flags & main_flags::SOLID) != 0);
    let mut files_seen: u64 = 0;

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
                let mtime = dos_time_to_system(file.ftime);
                report.directories += 1;
                if !options.dry_run {
                    pending_dirs.push(PendingDir {
                        path: target,
                        mode: default_mode(file),
                        host: host_os_for_attrs(file.host_os),
                        mtime,
                        atime: None,
                    });
                }
            }
            Entry::File {
                parts,
                final_header,
            } => {
                let file_index = files_seen;
                files_seen += 1;
                let file = final_header
                    .file_header()
                    .ok_or(RarError::InvalidHeader("missing RAR4 file header"))?;
                let progress_bytes = file.unp_size;
                let rel = sanitize_archive_path(&file.name)?;
                let target = if options.flatten_paths {
                    let name = rel
                        .file_name()
                        .ok_or_else(|| RarError::PathNotSafe(file.name.clone()))?;
                    root.join(name)
                } else {
                    target_path_for(&root, &rel, options.dry_run)?
                };

                let mut raw_packed: Vec<u8> = Vec::new();
                for part in parts {
                    let pf = part
                        .header
                        .file_header()
                        .ok_or(RarError::InvalidHeader("missing RAR4 file header"))?;
                    let vol = &volumes[part.volume];
                    let offset = part.header.data_offset;
                    let size = part.header.add_size as u64;
                    if offset
                        .checked_add(size)
                        .is_none_or(|end| end > vol.archive.file_len)
                    {
                        return Err(RarError::Truncated("RAR4 file data area"));
                    }
                    let start = offset as usize;
                    let end = start + size as usize;
                    let part_data = &vol.data[start..end];
                    if pf.split_after
                        && options.verify_checksums
                        && pf.file_crc != 0xFFFF_FFFF
                        && pf.unp_ver >= 20
                    {
                        let actual = crc32(part_data);
                        if actual != pf.file_crc {
                            return Err(RarError::ChecksumMismatch {
                                name: file.name.clone(),
                                kind: "CRC32",
                                expected: format!("{:08X}", pf.file_crc),
                                actual: format!("{actual:08X}"),
                            });
                        }
                    }
                    raw_packed.extend_from_slice(part_data);
                }

                let mut plain_packed = if file.encrypted {
                    let password = options
                        .password
                        .as_deref()
                        .ok_or(RarError::PasswordRequired)?;
                    if let Some(method) = LegacyMethod::for_unp_ver(file.unp_ver) {
                        let mut cipher = LegacyCipher::from_password(method, password.as_bytes());
                        let mut data = raw_packed;
                        cipher.decrypt(&mut data)?;
                        data
                    } else {
                        let keys = match &aes_key_cache {
                            Some((cached_salt, keys)) if *cached_salt == file.salt => keys.clone(),
                            _ => {
                                let keys =
                                    Rar4Keys::derive(password.as_bytes(), file.salt.as_ref())?;
                                aes_key_cache = Some((file.salt, keys.clone()));
                                keys
                            }
                        };
                        cbc_decrypt128(&keys.key, &keys.iv, &raw_packed)?
                    }
                } else {
                    raw_packed
                };

                let is_store = file.method == 0x30 || file.method == 0;
                let data: Vec<u8> = if is_store {
                    if file.encrypted {
                        let n = usize::try_from(file.unp_size)
                            .map_err(|_| RarError::LimitExceeded("RAR4 stored size"))?;
                        if n > plain_packed.len() {
                            return Err(RarError::Truncated("RAR4 encrypted stored data"));
                        }
                        plain_packed.truncate(n);
                        plain_packed
                    } else {
                        if plain_packed.len() as u64 != file.unp_size {
                            return Err(RarError::InvalidHeader(
                                "RAR4 stored data size differs from unpacked size",
                            ));
                        }
                        plain_packed
                    }
                } else {
                    match file.unp_ver {
                        29 | 36 => {
                            let solid = file.solid;
                            let progress_cb = options.progress.as_ref();
                            let base_done = done_bytes;
                            let report_partial = |produced: u64| {
                                if let Some(cb) = progress_cb {
                                    let current = base_done.saturating_add(produced);
                                    cb.report(current, total_bytes.max(current));
                                }
                            };
                            decoder.decode_file_with_window_progress(
                                &plain_packed,
                                file.unp_size,
                                solid,
                                file.window_size,
                                Some(&report_partial),
                            )?
                        }
                        10 | 13 | 15 => {
                            let solid = archive_solid && file_index > 0;
                            dec15.decode_file(&plain_packed, file.unp_size, solid)?
                        }
                        20 | 26 => {
                            let solid = file.solid;
                            let need_new = dec20.is_none()
                                || (!solid && dec20_window != file.window_size.max(0x10_0000));
                            if need_new {
                                dec20_window = file.window_size.max(0x10_0000);
                                dec20 = Some(Rar20Decoder::new(dec20_window));
                            }
                            dec20.as_mut().unwrap().decode_file(
                                &plain_packed,
                                file.unp_size,
                                solid,
                            )?
                        }
                        other => {
                            return Err(RarError::UnsupportedVersion(other as u64));
                        }
                    }
                };

                // Unix symlink: host OS Unix, mode S_IFLNK, data is target path.
                if file.host_os == 3 && (file.attr & 0o170000) == 0o120000 {
                    let target_str = String::from_utf8_lossy(&data).into_owned();
                    if !options.allow_unsafe_symlinks {
                        validate_symlink_target(&rel, &target_str)?;
                    }
                    if options.dry_run {
                        report.links += 1;
                        done_bytes = done_bytes.saturating_add(progress_bytes);
                        if let Some(cb) = &options.progress {
                            cb.report(done_bytes, total_bytes.max(done_bytes));
                        }
                        continue;
                    }
                    ensure_safe_parent(
                        &root,
                        rel.parent().unwrap_or_else(|| Path::new("")),
                        false,
                    )?;
                    if !remove_existing_target(&target, options.overwrite)? {
                        report.skipped += 1;
                        done_bytes = done_bytes.saturating_add(progress_bytes);
                        if let Some(cb) = &options.progress {
                            cb.report(done_bytes, total_bytes.max(done_bytes));
                        }
                        continue;
                    }
                    #[cfg(unix)]
                    {
                        std::os::unix::fs::symlink(&target_str, &target)?;
                    }
                    #[cfg(not(unix))]
                    {
                        return Err(RarError::UnsupportedFeature(
                            "symlink extraction only implemented on Unix".to_string(),
                        ));
                    }
                    report.links += 1;
                    done_bytes = done_bytes.saturating_add(progress_bytes);
                    if let Some(cb) = &options.progress {
                        cb.report(done_bytes, total_bytes.max(done_bytes));
                    }
                    continue;
                }

                let existing = fs::symlink_metadata(&target).ok();
                if let Some(meta) = &existing {
                    if meta.is_dir() {
                        return Err(RarError::PathNotSafe(format!(
                            "cannot overwrite directory with file: {}",
                            target.display()
                        )));
                    }
                    if !options.overwrite && !options.dry_run {
                        report.skipped += 1;
                        done_bytes = done_bytes.saturating_add(progress_bytes);
                        if let Some(cb) = &options.progress {
                            cb.report(done_bytes, total_bytes.max(done_bytes));
                        }
                        continue;
                    }
                }
                let mut out_file: Option<File> = None;
                if !options.dry_run {
                    if existing
                        .as_ref()
                        .is_some_and(|m| m.file_type().is_symlink())
                    {
                        fs::remove_file(&target)?;
                    }
                    let mut opts = OpenOptions::new();
                    opts.write(true).create(true).truncate(true);
                    out_file = Some(opts.open(&target)?);
                }
                let mut io_result: Result<()> = Ok(());
                if let Some(f) = out_file.as_mut() {
                    if let Err(e) = f.write_all(&data) {
                        io_result = Err(RarError::Io(e));
                    }
                }
                if let Err(e) = io_result {
                    if let Some(f) = out_file {
                        drop(f);
                    }
                    if !options.dry_run {
                        let _ = fs::remove_file(&target);
                    }
                    return Err(e);
                }
                if options.verify_checksums && file.file_crc != 0xFFFF_FFFF {
                    let actual = crc32(&data);
                    if actual != file.file_crc {
                        if let Some(f) = out_file {
                            drop(f);
                        }
                        if !options.dry_run {
                            let _ = fs::remove_file(&target);
                        }
                        return Err(RarError::ChecksumMismatch {
                            name: file.name.clone(),
                            kind: "CRC32",
                            expected: format!("{:08X}", file.file_crc),
                            actual: format!("{actual:08X}"),
                        });
                    }
                    report.crc_verified += 1;
                }
                if let Some(mut f) = out_file {
                    if let Err(e) = f.flush() {
                        let _ = fs::remove_file(&target);
                        return Err(RarError::Io(e));
                    }
                    if options.restore_times {
                        let mtime = dos_time_to_system(file.ftime);
                        if let Err(e) = apply_times_to_file(&f, mtime) {
                            let _ = fs::remove_file(&target);
                            return Err(e);
                        }
                    }
                    drop(f);
                    if options.restore_attributes {
                        if let Err(e) = apply_permissions(
                            &target,
                            default_mode(file),
                            host_os_for_attrs(file.host_os),
                        ) {
                            let _ = fs::remove_file(&target);
                            return Err(e);
                        }
                    }
                }
                report.bytes_written += data.len() as u64;
                report.files += 1;
                done_bytes = done_bytes.saturating_add(progress_bytes);
                if let Some(cb) = &options.progress {
                    cb.report(done_bytes, total_bytes.max(done_bytes));
                }
            }
        }
    }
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
