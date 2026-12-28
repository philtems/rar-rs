//! RAR5 recovery record (`RR`) repair and recovery volume (`.rev`) reconstruction.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::crypto::crc::{crc32, crc64_xz, crc64_zero};
use crate::crypto::gf16;
use crate::error::{RarError, Result};
use crate::format::rar5::rev::{Rev5Header, Rev5Volume};
use crate::format::types::{find_rar4_signature, find_rar5_signature, RAR4_MAGIC, RAR5_REV_MAGIC};

const RR_MARK: &[u8; 4] = b"{RB}";
const RR_HEADER_BASE: usize = 72;
const RR_MAX_PIECE: usize = 65536;
const RR_MAX_DATA_SECTORS: usize = 200;

#[derive(Debug, Clone)]
struct RrRecord {
    record_size: u32,
    piece_offset: u64,
    protected_size: u64,
    sector_size: u64,
    total_per_parity: u64,
    data_sectors: u16,
    parity_sectors: u16,
    parity_index: u16,
    sector_crc64: Vec<u64>,
    archive_id: [u8; 8],
    parity_piece: Vec<u8>,
}

fn le_u16(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

fn le_u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn le_u64(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
}

fn round_up_even(v: u64) -> u64 {
    if v.is_multiple_of(2) {
        v
    } else {
        v + 1
    }
}

fn try_parse_rr_record(data: &[u8], pos: usize) -> Option<RrRecord> {
    if pos + RR_HEADER_BASE > data.len() || &data[pos..pos + 4] != RR_MARK {
        return None;
    }
    let stored_crc64 = le_u64(data, pos + 4);
    let record_size = le_u32(data, pos + 12);
    let header_size = le_u32(data, pos + 16);
    let record_type = data[pos + 20];
    let record_version = data[pos + 21];
    if record_type != 1 || record_version != 1 {
        return None;
    }
    let piece_offset = le_u64(data, pos + 22);
    let last_part_size = le_u32(data, pos + 30);
    let protected_size = le_u64(data, pos + 34);
    let sector_size = le_u64(data, pos + 42);
    let total_per_parity = le_u64(data, pos + 50);
    let data_sectors = le_u16(data, pos + 58);
    let parity_sectors = le_u16(data, pos + 60);
    let parity_index = le_u16(data, pos + 62);

    let nd = data_sectors as usize;
    let np = parity_sectors as usize;
    if nd == 0 || nd > RR_MAX_DATA_SECTORS || np == 0 || nd + np > 65535 {
        return None;
    }
    let expected_header = RR_HEADER_BASE.checked_add(8usize.checked_mul(nd)?)?;
    if header_size as usize != expected_header {
        return None;
    }
    if protected_size == 0 || sector_size == 0 || !sector_size.is_multiple_of(2) {
        return None;
    }
    if protected_size > (nd as u64).checked_mul(sector_size)? {
        return None;
    }
    if protected_size <= ((nd as u64) - 1).checked_mul(sector_size)? {
        return None;
    }
    let expected_sector = round_up_even(protected_size.div_ceil(nd as u64));
    if sector_size != expected_sector {
        return None;
    }
    let pieces = sector_size.div_ceil(RR_MAX_PIECE as u64);
    let expected_total = sector_size.checked_add((header_size as u64).checked_mul(pieces)?)?;
    if total_per_parity != expected_total {
        return None;
    }
    if piece_offset >= sector_size || !piece_offset.is_multiple_of(RR_MAX_PIECE as u64) {
        return None;
    }
    let expected_piece_len = (sector_size - piece_offset).min(RR_MAX_PIECE as u64);
    let record_size_usize = record_size as usize;
    if record_size_usize != expected_header + expected_piece_len as usize {
        return None;
    }
    if pos.checked_add(record_size_usize)? > data.len() {
        return None;
    }
    let last_sector_actual = protected_size - (nd as u64 - 1) * sector_size;
    let expected_last_part = if last_sector_actual > piece_offset {
        (last_sector_actual - piece_offset).min(RR_MAX_PIECE as u64)
    } else {
        0
    };
    if last_part_size as u64 != expected_last_part {
        return None;
    }
    if parity_index as usize >= np {
        return None;
    }
    let calc_crc = crc64_xz(&data[pos + 12..pos + record_size_usize]);
    if calc_crc != stored_crc64 {
        return None;
    }
    let crc_start = pos + 64;
    let crc_end = crc_start + 8 * nd;
    let mut sector_crc64 = Vec::with_capacity(nd);
    for chunk in data[crc_start..crc_end].as_chunks::<8>().0 {
        sector_crc64.push(u64::from_le_bytes(*chunk));
    }
    let mut archive_id = [0u8; 8];
    archive_id.copy_from_slice(&data[crc_end..crc_end + 8]);
    let parity_piece = data[pos + expected_header..pos + record_size_usize].to_vec();
    Some(RrRecord {
        record_size,
        piece_offset,
        protected_size,
        sector_size,
        total_per_parity,
        data_sectors,
        parity_sectors,
        parity_index,
        sector_crc64,
        archive_id,
        parity_piece,
    })
}

fn same_rr_meta(a: &RrRecord, b: &RrRecord) -> bool {
    a.protected_size == b.protected_size
        && a.sector_size == b.sector_size
        && a.total_per_parity == b.total_per_parity
        && a.data_sectors == b.data_sectors
        && a.parity_sectors == b.parity_sectors
        && a.archive_id == b.archive_id
}

/// Report produced by [`repair_archive`] / [`repair_archive_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairReport {
    pub protected_size: u64,
    pub sector_size: u64,
    pub data_sectors: u16,
    pub parity_sectors: u16,
    pub archive_id: [u8; 8],
    pub damaged_sectors: Vec<u16>,
    pub repaired_sectors: usize,
}

/// Repair the protected region of a RAR5 archive using its embedded recovery
/// record (`RR`). Returns the repaired archive bytes and a report.
///
/// The RR data area is located by scanning for valid `{RB}` records (CRC-64/XZ
/// checked), so this also works when headers inside the protected region are
/// damaged. The RR header and trailing bytes are preserved unchanged.
pub fn repair_archive(data: &[u8]) -> Result<(Vec<u8>, RepairReport)> {
    if find_rar4_signature(data).is_some() && find_rar5_signature(data).is_none() {
        return crate::rar4_recovery::repair_archive_rar4(data);
    }
    let mut all_records: Vec<(usize, RrRecord)> = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        if &data[pos..pos + 4] == RR_MARK {
            if let Some(rec) = try_parse_rr_record(data, pos) {
                let advance = rec.record_size as usize;
                all_records.push((pos, rec));
                pos += advance;
                continue;
            }
        }
        pos += 1;
    }
    if all_records.is_empty() {
        return Err(RarError::RecoveryFailed(
            "no valid recovery record found".to_string(),
        ));
    }
    // Group records by shared metadata and use the largest consistent group.
    let mut groups: Vec<Vec<(usize, RrRecord)>> = Vec::new();
    for item in all_records {
        if let Some(group) = groups.iter_mut().find(|g| same_rr_meta(&g[0].1, &item.1)) {
            group.push(item);
        } else {
            groups.push(vec![item]);
        }
    }
    let group = groups
        .into_iter()
        .max_by_key(|g| g.len())
        .ok_or_else(|| RarError::RecoveryFailed("no recovery record group".to_string()))?;
    let first_pos = group[0].0 as u64;
    let meta = &group[0].1;
    let p = meta.protected_size;
    let s = meta.sector_size;
    let nd = meta.data_sectors as usize;
    let np = meta.parity_sectors as usize;
    if p > data.len() as u64 || p > first_pos {
        return Err(RarError::RecoveryFailed(
            "recovery record protected size inconsistent".to_string(),
        ));
    }

    // Assemble complete parity sectors from all valid pieces.
    let pieces = (s as usize).div_ceil(RR_MAX_PIECE);
    let mut parity_pieces: Vec<Vec<Option<Vec<u8>>>> = vec![vec![None; pieces]; np];
    for (_, rec) in &group {
        let idx = rec.parity_index as usize;
        let piece_idx = (rec.piece_offset / RR_MAX_PIECE as u64) as usize;
        if idx >= np || piece_idx >= pieces {
            continue;
        }
        let expected_len = (s - rec.piece_offset).min(RR_MAX_PIECE as u64) as usize;
        if rec.parity_piece.len() != expected_len {
            continue;
        }
        if parity_pieces[idx][piece_idx].is_none() {
            parity_pieces[idx][piece_idx] = Some(rec.parity_piece.clone());
        }
    }
    let parity_sectors: Vec<Option<Vec<u8>>> = parity_pieces
        .into_iter()
        .map(|pieces| {
            let mut out = Vec::with_capacity(s as usize);
            for piece in pieces {
                match piece {
                    Some(v) => out.extend_from_slice(&v),
                    None => return None,
                }
            }
            Some(out)
        })
        .collect();

    // Identify damaged data sectors using the per-piece CRC-64 arrays.
    let mut damaged = vec![false; nd];
    for (_, rec) in &group {
        let piece_len = rec.parity_piece.len() as u64;
        for j in 0..nd {
            let start = j as u64 * s + rec.piece_offset;
            let end = (start + piece_len).min(p);
            let crc = if start < end && start < p {
                crc64_zero(&data[start as usize..end as usize])
            } else {
                0
            };
            if crc != rec.sector_crc64[j] {
                damaged[j] = true;
            }
        }
    }
    let damaged_indices: Vec<usize> = damaged
        .iter()
        .enumerate()
        .filter_map(|(j, &d)| if d { Some(j) } else { None })
        .collect();
    let report = RepairReport {
        protected_size: p,
        sector_size: s,
        data_sectors: meta.data_sectors,
        parity_sectors: meta.parity_sectors,
        archive_id: meta.archive_id,
        damaged_sectors: damaged_indices.iter().map(|&j| j as u16).collect(),
        repaired_sectors: damaged_indices.len(),
    };
    if damaged_indices.is_empty() {
        return Ok((data.to_vec(), report));
    }

    let available_parity: Vec<usize> = parity_sectors
        .iter()
        .enumerate()
        .filter_map(|(i, p)| if p.is_some() { Some(i) } else { None })
        .collect();
    let m = damaged_indices.len();
    if available_parity.len() < m {
        return Err(RarError::RecoveryFailed(format!(
            "{} damaged sectors but only {} complete parity sectors",
            m,
            available_parity.len()
        )));
    }
    let chosen = &available_parity[..m];

    // Build and invert the Cauchy sub-matrix for the damaged sectors.
    let mut matrix = vec![vec![0u16; m]; m];
    for (r, &pi) in chosen.iter().enumerate() {
        for (c, &dj) in damaged_indices.iter().enumerate() {
            matrix[r][c] = gf16::cauchy_coeff(nd, pi, dj);
        }
    }
    let inv_matrix = gf16::invert_matrix(&matrix)
        .ok_or_else(|| RarError::RecoveryFailed("singular recovery matrix".to_string()))?;

    // Load the protected region into zero-padded sectors.
    let mut sectors: Vec<Vec<u8>> = vec![vec![0u8; s as usize]; nd];
    for (j, sector) in sectors.iter_mut().enumerate() {
        let start = j as u64 * s;
        if start >= p {
            break;
        }
        let end = (start + s).min(p);
        let len = (end - start) as usize;
        sector[..len].copy_from_slice(&data[start as usize..end as usize]);
    }

    let words = (s / 2) as usize;
    let mut rhs: Vec<Vec<u16>> = Vec::with_capacity(m);
    for &pi in chosen {
        let pdata = parity_sectors[pi].as_ref().unwrap();
        let mut row = Vec::with_capacity(words);
        for chunk in pdata.as_chunks::<2>().0 {
            row.push(u16::from_le_bytes(*chunk));
        }
        rhs.push(row);
    }
    for (j, sector) in sectors.iter().enumerate() {
        if damaged[j] {
            continue;
        }
        let sector_words: Vec<u16> = sector
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        for (r, &pi) in chosen.iter().enumerate() {
            let coeff = gf16::cauchy_coeff(nd, pi, j);
            if coeff == 0 {
                continue;
            }
            let row = &mut rhs[r];
            for w in 0..words {
                row[w] ^= gf16::mul(coeff, sector_words[w]);
            }
        }
    }

    for (c, &dj) in damaged_indices.iter().enumerate() {
        let mut out_words = vec![0u16; words];
        for (r, row) in rhs.iter().enumerate() {
            let coeff = inv_matrix[c][r];
            if coeff == 0 {
                continue;
            }
            for w in 0..words {
                out_words[w] ^= gf16::mul(coeff, row[w]);
            }
        }
        let sector = &mut sectors[dj];
        for (w, val) in out_words.iter().enumerate() {
            let bytes = val.to_le_bytes();
            sector[2 * w] = bytes[0];
            sector[2 * w + 1] = bytes[1];
        }
    }

    let mut repaired = data.to_vec();
    for (j, sector) in sectors.iter().enumerate() {
        let start = j as u64 * s;
        if start >= p {
            break;
        }
        let end = (start + s).min(p);
        let len = (end - start) as usize;
        repaired[start as usize..end as usize].copy_from_slice(&sector[..len]);
    }

    // Sanity check: all piece CRCs must now match.
    for (_, rec) in &group {
        let piece_len = rec.parity_piece.len() as u64;
        for j in 0..nd {
            let start = j as u64 * s + rec.piece_offset;
            let end = (start + piece_len).min(p);
            let crc = if start < end && start < p {
                crc64_zero(&repaired[start as usize..end as usize])
            } else {
                0
            };
            if crc != rec.sector_crc64[j] {
                return Err(RarError::RecoveryFailed(
                    "repaired sector CRC mismatch".to_string(),
                ));
            }
        }
    }
    Ok((repaired, report))
}

/// Repair an archive file and write `fixed.<name>` next to it when repairs were
/// needed. Returns the output path (if written) and the report.
pub fn repair_archive_file(path: &Path) -> Result<(Option<PathBuf>, RepairReport)> {
    let data = fs::read(path)?;
    let (repaired, report) = repair_archive(&data)?;
    if report.repaired_sectors == 0 {
        return Ok((None, report));
    }
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let file_name = path
        .file_name()
        .ok_or(RarError::InvalidHeader("archive path has no file name"))?;
    let mut new_name = OsString::from("fixed.");
    new_name.push(file_name);
    let out_path = parent.join(new_name);
    fs::write(&out_path, &repaired)?;
    Ok((Some(out_path), report))
}

// ---------------------------------------------------------------------------
// RAR5 recovery volumes (.rev)
// ---------------------------------------------------------------------------

/// One parsed recovery volume file.
#[derive(Debug, Clone)]
pub struct RevFile {
    pub path: Option<PathBuf>,
    pub header: Rev5Header,
    /// Parity data area (length `data_len`).
    pub parity: Vec<u8>,
}

/// A consistent set of RAR5 recovery volumes and the data volume layout they
/// describe.
#[derive(Debug, Clone)]
pub struct RevSet {
    pub data_count: u16,
    pub rec_count: u16,
    pub volumes: Vec<Rev5Volume>,
    pub data_len: usize,
    pub data_paths: Vec<PathBuf>,
    pub revs: Vec<RevFile>,
}

impl RevSet {
    /// Reconstruct missing or corrupt data volumes. `existing` is indexed by
    /// 0-based data volume index; entries that are missing, have the wrong size
    /// or fail their CRC-32 are treated as lost. Returns `(index, bytes)` for
    /// each reconstructed volume.
    pub fn reconstruct_missing(
        &self,
        existing: &[Option<Vec<u8>>],
    ) -> Result<Vec<(usize, Vec<u8>)>> {
        let n = self.data_count as usize;
        if existing.len() != n {
            return Err(RarError::RecoveryFailed(
                "existing volume count mismatch".to_string(),
            ));
        }
        let mut known: Vec<Option<&[u8]>> = vec![None; n];
        let mut missing: Vec<usize> = Vec::new();
        for j in 0..n {
            let expected_size = self.volumes[j].size as usize;
            let expected_crc = self.volumes[j].crc32;
            if let Some(Some(bytes)) = existing.get(j) {
                if bytes.len() == expected_size && crc32(bytes) == expected_crc {
                    known[j] = Some(bytes.as_slice());
                    continue;
                }
            }
            missing.push(j);
        }
        if missing.is_empty() {
            return Ok(Vec::new());
        }
        let m = missing.len();
        let l = self.data_len;
        if l == 0 || !l.is_multiple_of(2) {
            return Err(RarError::RecoveryFailed(
                "invalid recovery volume data length".to_string(),
            ));
        }

        // Collect valid, unique recovery volumes sorted by recovery index.
        let mut valid: BTreeMap<usize, &RevFile> = BTreeMap::new();
        for rev in &self.revs {
            if !rev.header.header_crc_valid || rev.header.data_crc_valid != Some(true) {
                continue;
            }
            if rev.parity.len() != l {
                continue;
            }
            let h = &rev.header;
            if h.data_count != self.data_count
                || h.rec_count != self.rec_count
                || h.volumes != self.volumes
            {
                continue;
            }
            let Some(r) = h.rec_num.checked_sub(h.data_count) else {
                continue;
            };
            let r = r as usize;
            if r >= self.rec_count as usize {
                continue;
            }
            valid.entry(r).or_insert(rev);
        }
        if valid.len() < m {
            return Err(RarError::RecoveryFailed(format!(
                "{} missing volumes but only {} valid recovery volumes",
                m,
                valid.len()
            )));
        }
        let chosen: Vec<(usize, &RevFile)> = valid.into_iter().take(m).collect();

        let mut matrix = vec![vec![0u16; m]; m];
        for (row, &(r, _)) in chosen.iter().enumerate() {
            for (col, &j) in missing.iter().enumerate() {
                matrix[row][col] = gf16::cauchy_coeff(n, r, j);
            }
        }
        let inv_matrix = gf16::invert_matrix(&matrix)
            .ok_or_else(|| RarError::RecoveryFailed("singular recovery matrix".to_string()))?;

        let words = l / 2;
        let mut rhs: Vec<Vec<u16>> = Vec::with_capacity(m);
        for (_, rev) in &chosen {
            let mut row = Vec::with_capacity(words);
            for chunk in rev.parity.as_chunks::<2>().0 {
                row.push(u16::from_le_bytes(*chunk));
            }
            rhs.push(row);
        }
        for (j, bytes) in known.iter().enumerate() {
            let Some(bytes) = bytes else {
                continue;
            };
            for (row_idx, &(r, _)) in chosen.iter().enumerate() {
                let coeff = gf16::cauchy_coeff(n, r, j);
                if coeff == 0 {
                    continue;
                }
                let row = &mut rhs[row_idx];
                for (w, slot) in row.iter_mut().enumerate() {
                    let lo = bytes.get(2 * w).copied().unwrap_or(0) as u16;
                    let hi = bytes.get(2 * w + 1).copied().unwrap_or(0) as u16;
                    let word = lo | (hi << 8);
                    *slot ^= gf16::mul(coeff, word);
                }
            }
        }

        let mut result = Vec::with_capacity(m);
        for (col, &j) in missing.iter().enumerate() {
            let mut out_words = vec![0u16; words];
            for (row_idx, row) in rhs.iter().enumerate() {
                let coeff = inv_matrix[col][row_idx];
                if coeff == 0 {
                    continue;
                }
                for w in 0..words {
                    out_words[w] ^= gf16::mul(coeff, row[w]);
                }
            }
            let mut bytes = vec![0u8; l];
            for (w, val) in out_words.iter().enumerate() {
                let b = val.to_le_bytes();
                bytes[2 * w] = b[0];
                bytes[2 * w + 1] = b[1];
            }
            let expected_size = self.volumes[j].size as usize;
            if expected_size > bytes.len() {
                return Err(RarError::RecoveryFailed(
                    "reconstructed volume larger than recovery data".to_string(),
                ));
            }
            bytes.truncate(expected_size);
            if crc32(&bytes) != self.volumes[j].crc32 {
                return Err(RarError::RecoveryFailed(format!(
                    "reconstructed volume {} CRC32 mismatch",
                    j + 1
                )));
            }
            result.push((j, bytes));
        }
        Ok(result)
    }
}

fn split_part_name(name: &str) -> Option<(String, String, usize)> {
    let lower = name.to_ascii_lowercase();
    let (stem, ext) = if let Some(stem) = lower.strip_suffix(".rar") {
        (stem, ".rar")
    } else {
        (lower.strip_suffix(".rev")?, ".rev")
    };
    let part_pos = stem.rfind("part")?;
    let digits = &stem[part_pos + 4..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix = &name[..part_pos + 4];
    Some((prefix.to_string(), ext.to_string(), digits.len()))
}

/// Load the `.rev` set associated with `path` (a `name.partN.rar` data volume
/// or a `name.partN.rev` recovery volume). Returns `Ok(None)` when no `.rev`
/// files exist for this base name.
pub fn load_rev_set(path: &Path) -> Result<Option<RevSet>> {
    let Some(name_os) = path.file_name() else {
        return Ok(None);
    };
    let name = name_os.to_string_lossy().into_owned();
    let Some((prefix, _ext, width)) = split_part_name(&name) else {
        return Ok(None);
    };
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut rev_paths: BTreeMap<u64, PathBuf> = BTreeMap::new();
    let mut data_paths_found: BTreeMap<u64, PathBuf> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if fname.len() <= prefix.len() + 4 || !fname.starts_with(&prefix) {
                continue;
            }
            let lower = fname.to_ascii_lowercase();
            let (num_part, is_rev) = if lower.ends_with(".rev") {
                (&fname[prefix.len()..fname.len() - 4], true)
            } else if lower.ends_with(".rar") {
                (&fname[prefix.len()..fname.len() - 4], false)
            } else {
                continue;
            };
            if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(num) = num_part.parse::<u64>() else {
                continue;
            };
            if num == 0 {
                continue;
            }
            if is_rev {
                rev_paths.insert(num, ent.path());
            } else {
                data_paths_found.insert(num, ent.path());
            }
        }
    }
    if rev_paths.is_empty() {
        return Ok(None);
    }

    let mut parsed: Vec<RevFile> = Vec::new();
    for rp in rev_paths.values() {
        let bytes = fs::read(rp)?;
        let header = match Rev5Header::parse(&bytes) {
            Ok(h) => h,
            Err(_) => continue,
        };
        if !header.header_crc_valid || header.data_crc_valid != Some(true) {
            continue;
        }
        let parity = bytes[header.data_offset as usize..].to_vec();
        parsed.push(RevFile {
            path: Some(rp.clone()),
            header,
            parity,
        });
    }
    if parsed.is_empty() {
        return Err(RarError::RecoveryFailed(
            "no valid recovery volume (.rev)".to_string(),
        ));
    }
    // Keep the largest consistent group of recovery volumes.
    let mut groups: Vec<Vec<RevFile>> = Vec::new();
    for rev in parsed {
        let h = &rev.header;
        if let Some(group) = groups.iter_mut().find(|g| {
            let gh = &g[0].header;
            gh.data_count == h.data_count
                && gh.rec_count == h.rec_count
                && gh.volumes == h.volumes
                && gh.data_len == h.data_len
        }) {
            group.push(rev);
        } else {
            groups.push(vec![rev]);
        }
    }
    let revs = groups
        .into_iter()
        .max_by_key(|g| g.len())
        .ok_or_else(|| RarError::RecoveryFailed("no consistent recovery volumes".to_string()))?;
    let first = &revs[0].header;
    let data_count = first.data_count;
    let rec_count = first.rec_count;
    let volumes = first.volumes.clone();
    let data_len = first.data_len as usize;
    let max_size = volumes.iter().map(|v| v.size).max().unwrap_or(0);
    if data_len as u64 != round_up_even(max_size) {
        return Err(RarError::RecoveryFailed(
            "recovery volume data length mismatch".to_string(),
        ));
    }
    let mut data_paths = Vec::with_capacity(data_count as usize);
    for i in 1..=data_count as u64 {
        let p = data_paths_found
            .get(&i)
            .cloned()
            .unwrap_or_else(|| dir.join(format!("{prefix}{:0width$}.rar", i, width = width)));
        data_paths.push(p);
    }
    Ok(Some(RevSet {
        data_count,
        rec_count,
        volumes,
        data_len,
        data_paths,
        revs,
    }))
}

/// Report produced by [`reconstruct_rev_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevReconstructReport {
    pub data_count: u16,
    pub rec_count: u16,
    pub missing: Vec<usize>,
    pub reconstructed: Vec<PathBuf>,
    pub renamed_bad: Vec<PathBuf>,
}

/// Reconstruct missing or corrupt data volumes from `.rev` files (`rc`).
/// Corrupt existing volumes are renamed to `<name>.bad` before the reconstructed
/// volume is written.
pub fn reconstruct_rev_path(path: &Path) -> Result<RevReconstructReport> {
    if let Ok(bytes) = fs::read(path) {
        let is_rev = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("rev"));
        let is_rar4 = if is_rev {
            !bytes.starts_with(RAR5_REV_MAGIC)
        } else {
            bytes.starts_with(RAR4_MAGIC) || find_rar4_signature(&bytes).is_some()
        };
        if is_rar4 {
            return crate::rar4_recovery::reconstruct_rar4_rev_path(path);
        }
    }
    let set = load_rev_set(path)?
        .ok_or_else(|| RarError::RecoveryFailed("no recovery volume (.rev) found".to_string()))?;
    let n = set.data_count as usize;
    let mut existing: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
    let mut corrupt: Vec<bool> = vec![false; n];
    for (j, p) in set.data_paths.iter().enumerate() {
        match fs::read(p) {
            Ok(bytes) => {
                let valid = bytes.len() == set.volumes[j].size as usize
                    && crc32(&bytes) == set.volumes[j].crc32;
                if !valid {
                    corrupt[j] = true;
                }
                existing.push(Some(bytes));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => existing.push(None),
            Err(e) => return Err(RarError::Io(e)),
        }
    }
    let missing: Vec<usize> = (0..n)
        .filter(|&j| match &existing[j] {
            Some(bytes) => {
                bytes.len() != set.volumes[j].size as usize || crc32(bytes) != set.volumes[j].crc32
            }
            None => true,
        })
        .collect();
    let report = RevReconstructReport {
        data_count: set.data_count,
        rec_count: set.rec_count,
        missing: missing.clone(),
        reconstructed: Vec::new(),
        renamed_bad: Vec::new(),
    };
    if missing.is_empty() {
        return Ok(report);
    }
    let reconstructed = set.reconstruct_missing(&existing)?;
    let mut report = report;
    for j in 0..n {
        if corrupt[j] {
            let src = &set.data_paths[j];
            let mut bad_name = src.as_os_str().to_os_string();
            bad_name.push(".bad");
            let bad_path = PathBuf::from(bad_name);
            let _ = fs::remove_file(&bad_path);
            fs::rename(src, &bad_path)?;
            report.renamed_bad.push(bad_path);
        }
    }
    for (j, bytes) in reconstructed {
        let out_path = &set.data_paths[j];
        fs::write(out_path, &bytes)?;
        report.reconstructed.push(out_path.clone());
    }
    Ok(report)
}
