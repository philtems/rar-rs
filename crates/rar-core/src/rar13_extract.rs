//! RAR 1.3/1.4 extraction (stored members).

use std::collections::BTreeMap;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::crypto::legacy::{LegacyCipher, LegacyMethod};
use crate::error::{RarError, Result};
use crate::extract::{
    apply_permissions, apply_times_to_path, prepare_dest_root, remove_existing_target,
    sanitize_archive_path, target_path_for, ExtractOptions, ExtractReport, PendingDir,
};
use crate::format::rar13::{Rar13Archive, Rar13Member};
use crate::format::types::HostOs;

#[derive(Debug)]
pub struct Rar13Volume {
    pub path: Option<PathBuf>,
    pub data: Vec<u8>,
    pub archive: Rar13Archive,
}

#[derive(Debug)]
pub struct Rar13VolumeSet {
    pub volumes: Vec<Rar13Volume>,
}

impl Rar13VolumeSet {
    pub fn from_bytes(volumes: Vec<Vec<u8>>) -> Result<Self> {
        if volumes.is_empty() {
            return Err(RarError::InvalidHeader("empty RAR 1.3 volume set"));
        }
        let mut out = Vec::with_capacity(volumes.len());
        for data in volumes {
            let archive = Rar13Archive::open(Cursor::new(data.as_slice()))?;
            out.push(Rar13Volume {
                path: None,
                data,
                archive,
            });
        }
        Ok(Self { volumes: out })
    }

    pub fn open_path<P: AsRef<Path>>(path: P) -> Result<Self> {
        let paths = discover_rar13_volumes(path.as_ref())?;
        let mut volumes = Vec::with_capacity(paths.len());
        for p in paths {
            let data = fs::read(&p)?;
            let archive = Rar13Archive::open(Cursor::new(data.as_slice()))?;
            volumes.push(Rar13Volume {
                path: Some(p),
                data,
                archive,
            });
        }
        Ok(Self { volumes })
    }

    pub fn extract(&self, destination: &Path, options: &ExtractOptions) -> Result<ExtractReport> {
        extract_rar13_volumes(&self.volumes, destination, options)
    }
}

fn discover_rar13_volumes(path: &Path) -> Result<Vec<PathBuf>> {
    let Some(name_os) = path.file_name() else {
        return Ok(vec![path.to_path_buf()]);
    };
    let name = name_os.to_string_lossy().into_owned();
    let lower = name.to_ascii_lowercase();
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base = if let Some(stem) = lower.strip_suffix(".rar") {
        name[..stem.len()].to_string()
    } else if lower.len() > 4
        && lower.as_bytes()[lower.len() - 4] == b'.'
        && lower.as_bytes()[lower.len() - 3] == b'r'
    {
        name[..name.len() - 4].to_string()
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
        if let Some(p) = found.get(&n) {
            out.push(p.clone());
        } else if n > 0 {
            return Err(RarError::Truncated("missing RAR 1.3 volume"));
        }
    }
    Ok(out)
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

fn rar13_checksum(data: &[u8]) -> u16 {
    let mut sum: u16 = 0;
    for &b in data {
        sum = sum.wrapping_add(b as u16);
        sum = sum.rotate_left(1);
    }
    sum
}

struct Part {
    volume: usize,
    member: Rar13Member,
}

fn extract_rar13_volumes(
    volumes: &[Rar13Volume],
    destination: &Path,
    options: &ExtractOptions,
) -> Result<ExtractReport> {
    // Group split members across volumes.
    let mut groups: Vec<(Vec<Part>, Rar13Member)> = Vec::new();
    let mut open: Option<usize> = None;
    for (vi, vol) in volumes.iter().enumerate() {
        for m in &vol.archive.members {
            if m.split_before() {
                let idx = open.ok_or(RarError::InvalidHeader(
                    "RAR 1.3 split part without first part",
                ))?;
                if groups[idx].1.name != m.name {
                    return Err(RarError::InvalidHeader("RAR 1.3 split name mismatch"));
                }
                groups[idx].0.push(Part {
                    volume: vi,
                    member: m.clone(),
                });
                groups[idx].1 = m.clone();
                if !m.split_after() {
                    open = None;
                }
            } else {
                if open.is_some() {
                    return Err(RarError::InvalidHeader(
                        "RAR 1.3 split file expected continuation",
                    ));
                }
                groups.push((
                    vec![Part {
                        volume: vi,
                        member: m.clone(),
                    }],
                    m.clone(),
                ));
                if m.split_after() {
                    open = Some(groups.len() - 1);
                }
            }
        }
    }
    if open.is_some() {
        return Err(RarError::Truncated("RAR 1.3 split file missing volume"));
    }

    let total_bytes: u64 = groups
        .iter()
        .filter(|(_, m)| !m.is_directory())
        .map(|(_, m)| m.unp_size as u64)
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
    for (parts, final_m) in &groups {
        let progress_bytes = final_m.unp_size as u64;
        let rel = sanitize_archive_path(&final_m.name)?;
        if final_m.is_directory() {
            if options.flatten_paths {
                continue;
            }
            let target = target_path_for(&root, &rel, options.dry_run)?;
            if !options.dry_run {
                fs::create_dir_all(&target)?;
            }
            let mtime = dos_time_to_system(final_m.file_time);
            report.directories += 1;
            if !options.dry_run {
                pending_dirs.push(PendingDir {
                    path: target,
                    mode: 0o040755,
                    host: HostOs::Windows,
                    mtime,
                    atime: None,
                });
            }
            continue;
        }
        let target = if options.flatten_paths {
            let name = rel
                .file_name()
                .ok_or_else(|| RarError::PathNotSafe(final_m.name.clone()))?;
            root.join(name)
        } else {
            target_path_for(&root, &rel, options.dry_run)?
        };
        if final_m.method != 0 {
            return Err(RarError::UnsupportedFeature(format!(
                "RAR 1.3/1.4 compression method {} not implemented yet",
                final_m.method
            )));
        }
        let mut packed = Vec::new();
        for part in parts {
            let vol = &volumes[part.volume];
            let start = part.member.data_offset as usize;
            let end = start + part.member.pack_size as usize;
            if end > vol.data.len() {
                return Err(RarError::Truncated("RAR 1.3 member data"));
            }
            packed.extend_from_slice(&vol.data[start..end]);
        }
        if final_m.encrypted() {
            let password = options
                .password
                .as_deref()
                .ok_or(RarError::PasswordRequired)?;
            let mut cipher = LegacyCipher::from_password(LegacyMethod::Rar13, password.as_bytes());
            cipher.decrypt(&mut packed)?;
        }
        if packed.len() as u32 != final_m.unp_size {
            if final_m.encrypted() && packed.len() as u64 >= final_m.unp_size as u64 {
                let n = final_m.unp_size as usize;
                packed.truncate(n);
            } else {
                return Err(RarError::InvalidHeader(
                    "RAR 1.3 stored size differs from unpacked size",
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
        if let Some(f) = out_file.as_mut() {
            if let Err(e) = f.write_all(&packed) {
                if let Some(f) = out_file {
                    drop(f);
                }
                if !options.dry_run {
                    let _ = fs::remove_file(&target);
                }
                return Err(RarError::Io(e));
            }
        }
        if options.verify_checksums {
            let actual = rar13_checksum(&packed);
            if actual != final_m.checksum {
                if let Some(f) = out_file {
                    drop(f);
                }
                if !options.dry_run {
                    let _ = fs::remove_file(&target);
                }
                return Err(RarError::ChecksumMismatch {
                    name: final_m.name.clone(),
                    kind: "RAR13 checksum",
                    expected: format!("{:04X}", final_m.checksum),
                    actual: format!("{actual:04X}"),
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
                if let Some(t) = dos_time_to_system(final_m.file_time) {
                    let mut times = FileTimes::new();
                    times = times.set_modified(t);
                    if let Err(e) = f.set_times(times) {
                        let _ = fs::remove_file(&target);
                        return Err(RarError::Io(e));
                    }
                }
            }
            drop(f);
            if options.restore_attributes {
                let _ = apply_permissions(&target, 0o100644, HostOs::Windows);
            }
        }
        report.bytes_written += packed.len() as u64;
        report.files += 1;
        done_bytes = done_bytes.saturating_add(progress_bytes);
        if let Some(cb) = &options.progress {
            cb.report(done_bytes, total_bytes.max(done_bytes));
        }
    }
    for dir in pending_dirs.into_iter().rev() {
        if options.restore_times {
            apply_times_to_path(&dir.path, dir.mtime, dir.atime)?;
        }
    }
    if let Some(cb) = &options.progress {
        let total = total_bytes.max(done_bytes);
        cb.report(total, total);
    }
    let _ = remove_existing_target;
    Ok(report)
}
