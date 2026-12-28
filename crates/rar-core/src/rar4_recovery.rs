//! RAR 1.5–4.x recovery: RR4 (XOR sectors) and `.rev` (RS GF(2^8)).

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use crate::crypto::crc::{crc32, crc32_update};
use crate::crypto::gf8;
use crate::error::{RarError, Result};
use crate::format::rar4::{Rar4Archive, Rar4Payload};
use crate::format::types::RAR4_MAGIC;
use crate::recovery::{RepairReport, RevReconstructReport};

fn le16(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

fn le32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn le64(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
}

fn rar4_sector_crc16(sector: &[u8]) -> u16 {
    (crc32_update(0xFFFF_FFFF, sector) & 0xFFFF) as u16
}

struct Rr4Info {
    block_offset: u64,
    data_offset: u64,
    data_size: u64,
    rec_sectors: u32,
    total_blocks: u32,
}

fn find_rr4_info(data: &[u8]) -> Result<Rr4Info> {
    if let Ok(ar) = Rar4Archive::open(Cursor::new(data.to_vec())) {
        for h in &ar.headers {
            match &h.payload {
                Rar4Payload::OldRecovery {
                    rec_sectors,
                    total_blocks,
                    ..
                } => {
                    return Ok(Rr4Info {
                        block_offset: h.offset,
                        data_offset: h.data_offset,
                        data_size: h.add_size as u64,
                        rec_sectors: *rec_sectors as u32,
                        total_blocks: *total_blocks,
                    });
                }
                Rar4Payload::Service(f) if f.name == "RR" => {
                    let start = h.offset as usize;
                    let end = h.data_offset as usize;
                    if end <= data.len() && start < end {
                        let hdr = &data[start..end];
                        if let Some(pos) = hdr.windows(8).position(|w| w == b"Protect+") {
                            let p = pos + 8;
                            if p + 12 <= hdr.len() {
                                let rec_sectors = le32(hdr, p);
                                let total_blocks = le64(hdr, p + 4) as u32;
                                return Ok(Rr4Info {
                                    block_offset: h.offset,
                                    data_offset: h.data_offset,
                                    data_size: h.add_size as u64,
                                    rec_sectors,
                                    total_blocks,
                                });
                            } else if p + 6 <= hdr.len() {
                                let rec_sectors = le16(hdr, p) as u32;
                                let total_blocks = le32(hdr, p + 2);
                                return Ok(Rr4Info {
                                    block_offset: h.offset,
                                    data_offset: h.data_offset,
                                    data_size: h.add_size as u64,
                                    rec_sectors,
                                    total_blocks,
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // Fallback: scan for old-style 0x78 RR block marker "Protect!".
    if let Some(pos) = data.windows(8).position(|w| w == b"Protect!") {
        if pos >= 18 {
            let block_offset = pos - 18;
            if block_offset + 26 <= data.len() && data[block_offset + 2] == 0x78 {
                let data_size = le32(data, block_offset + 7) as u64;
                let head_size = le16(data, block_offset + 5) as u64;
                let rec_sectors = le16(data, block_offset + 12) as u32;
                let total_blocks = le32(data, block_offset + 14);
                return Ok(Rr4Info {
                    block_offset: block_offset as u64,
                    data_offset: block_offset as u64 + head_size,
                    data_size,
                    rec_sectors,
                    total_blocks,
                });
            }
        }
    }
    Err(RarError::RecoveryFailed(
        "no RAR4 recovery record found".to_string(),
    ))
}

/// Repair a RAR4 archive using its RR4 block (XOR sector parity).
pub fn repair_archive_rar4(data: &[u8]) -> Result<(Vec<u8>, RepairReport)> {
    let info = find_rr4_info(data)?;
    let rec_sectors = info.rec_sectors as usize;
    let total_blocks = info.total_blocks as usize;
    if rec_sectors == 0 || rec_sectors > 524_288 {
        return Err(RarError::RecoveryFailed(
            "RAR4 RR RecSectors out of range".to_string(),
        ));
    }
    if total_blocks == 0 || total_blocks > 1 << 24 {
        return Err(RarError::RecoveryFailed(
            "RAR4 RR TotalBlocks out of range".to_string(),
        ));
    }
    let protected_len = info.block_offset as usize;
    if protected_len > total_blocks * 512 {
        return Err(RarError::RecoveryFailed(
            "RAR4 RR protected size exceeds TotalBlocks".to_string(),
        ));
    }
    let data_offset = info.data_offset as usize;
    let data_size = info.data_size as usize;
    let needed = total_blocks
        .checked_mul(2)
        .and_then(|n| n.checked_add(rec_sectors.checked_mul(512)?))
        .ok_or(RarError::LimitExceeded("RAR4 RR size"))?;
    if data_size < needed || data_offset + needed > data.len() {
        return Err(RarError::Truncated("RAR4 RR data area"));
    }
    let mut sectors: Vec<Vec<u8>> = vec![vec![0u8; 512]; total_blocks];
    for (j, sector) in sectors.iter_mut().enumerate() {
        let start = j * 512;
        if start >= protected_len {
            break;
        }
        let end = (start + 512).min(protected_len);
        sector[..end - start].copy_from_slice(&data[start..end]);
    }
    let mut stored_crc = Vec::with_capacity(total_blocks);
    for j in 0..total_blocks {
        stored_crc.push(le16(data, data_offset + 2 * j));
    }
    let parity_start = data_offset + 2 * total_blocks;
    let mut damaged = vec![false; total_blocks];
    for (j, sector) in sectors.iter().enumerate() {
        if rar4_sector_crc16(sector) != stored_crc[j] {
            damaged[j] = true;
        }
    }
    let damaged_indices: Vec<usize> = damaged
        .iter()
        .enumerate()
        .filter_map(|(j, &d)| if d { Some(j) } else { None })
        .collect();
    let report = RepairReport {
        protected_size: protected_len as u64,
        sector_size: 512,
        data_sectors: total_blocks.min(u16::MAX as usize) as u16,
        parity_sectors: rec_sectors.min(u16::MAX as usize) as u16,
        archive_id: [0u8; 8],
        damaged_sectors: damaged_indices
            .iter()
            .map(|&j| j.min(u16::MAX as usize) as u16)
            .collect(),
        repaired_sectors: damaged_indices.len(),
    };
    if damaged_indices.is_empty() {
        return Ok((data.to_vec(), report));
    }
    for g in 0..rec_sectors {
        let group: Vec<usize> = (0..total_blocks).filter(|s| s % rec_sectors == g).collect();
        let bad: Vec<usize> = group.iter().copied().filter(|&s| damaged[s]).collect();
        if bad.len() > 1 {
            return Err(RarError::RecoveryFailed(format!(
                "RAR4 RR: {} damaged sectors in parity group {}",
                bad.len(),
                g
            )));
        }
        if let Some(&lost) = bad.first() {
            let mut sector = vec![0u8; 512];
            sector.copy_from_slice(&data[parity_start + g * 512..parity_start + (g + 1) * 512]);
            for &s in &group {
                if s == lost {
                    continue;
                }
                for i in 0..512 {
                    sector[i] ^= sectors[s][i];
                }
            }
            if rar4_sector_crc16(&sector) != stored_crc[lost] {
                return Err(RarError::RecoveryFailed(
                    "RAR4 RR reconstructed sector CRC mismatch".to_string(),
                ));
            }
            sectors[lost] = sector;
            damaged[lost] = false;
        }
    }
    if damaged.iter().any(|&d| d) {
        return Err(RarError::RecoveryFailed(
            "RAR4 RR could not repair all sectors".to_string(),
        ));
    }
    let mut repaired = data.to_vec();
    for (j, sector) in sectors.iter().enumerate() {
        let start = j * 512;
        if start >= protected_len {
            break;
        }
        let end = (start + 512).min(protected_len);
        repaired[start..end].copy_from_slice(&sector[..end - start]);
    }
    Ok((repaired, report))
}

// ---------------------------------------------------------------------------
// RAR4 recovery volumes (.rev)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Rar4RevFile {
    p2: usize,
    p1: usize,
    p0: usize,
    parity: Vec<u8>,
    has_trailer: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct Rar4RevSet {
    p2: usize,
    p1: usize,
    parity_len: usize,
    has_trailer: bool,
    revs: Vec<Rar4RevFile>,
    data_paths: Vec<PathBuf>,
}

fn parse_rev_file(path: &Path, bytes: &[u8], prefix: &str, width: usize) -> Option<Rar4RevFile> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".rev") {
        return None;
    }
    let stem = &name[..name.len() - 4];
    // Old-style: prefix + P2_P1_P0.rev (no trailer).
    if let Some(rest) = stem.strip_prefix(prefix) {
        let parts: Vec<&str> = rest.split('_').collect();
        if parts.len() == 3
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            let p2 = parts[0].parse::<usize>().ok()?;
            let p1 = parts[1].parse::<usize>().ok()?;
            let p0 = parts[2].parse::<usize>().ok()?;
            if p2 > 0 && p1 > 0 && p0 >= 1 && p0 <= p1 {
                return Some(Rar4RevFile {
                    p2,
                    p1,
                    p0,
                    parity: bytes.to_vec(),
                    has_trailer: false,
                });
            }
        }
    }
    // New-style: prefix + digits.rev with 7-byte trailer.
    if let Some(rest) = stem.strip_prefix(prefix) {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) && bytes.len() >= 7 {
            let trailer = &bytes[bytes.len() - 7..];
            let p2 = trailer[0] as usize + 1;
            let p1 = trailer[1] as usize + 1;
            let p0 = trailer[2] as usize + 1;
            let stored_crc = le32(trailer, 3);
            // RAR 4.20 computes the trailer CRC-32 over the whole file except
            // the final 4 CRC bytes (thus including P2/P1/P0). Accept the
            // documented payload-only CRC too for compatibility.
            let crc_ok = crc32(&bytes[..bytes.len() - 4]) == stored_crc
                || crc32(&bytes[..bytes.len() - 7]) == stored_crc;
            if crc_ok && p2 > 0 && p1 > 0 && p0 <= p1 {
                return Some(Rar4RevFile {
                    p2,
                    p1,
                    p0,
                    parity: bytes[..bytes.len() - 7].to_vec(),
                    has_trailer: true,
                });
            }
        }
    }
    let _ = width;
    None
}

fn discover_rar4_rev_set(path: &Path) -> Result<Option<Rar4RevSet>> {
    let Some(name_os) = path.file_name() else {
        return Ok(None);
    };
    let name = name_os.to_string_lossy().into_owned();
    let lower = name.to_ascii_lowercase();
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (prefix, width) = if lower.ends_with(".rev") {
        let stem = &name[..name.len() - 4];
        // Old-style rev name: prefix + P2_P1_P0
        if let Some(pos) = stem.rfind('_') {
            if let Some(pos2) = stem[..pos].rfind('_') {
                let prefix = &stem[..pos2];
                let digits = &stem[pos2 + 1..];
                let first_digits = digits.split('_').next().unwrap_or("");
                if !prefix.is_empty()
                    && digits
                        .split('_')
                        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                {
                    (prefix.to_string(), first_digits.len())
                } else {
                    let stem2 = &stem[..stem.len()];
                    let digits_start = stem2
                        .rfind(|c: char| !c.is_ascii_digit())
                        .map(|i| i + 1)
                        .unwrap_or(0);
                    (
                        stem2[..digits_start].to_string(),
                        stem2.len() - digits_start,
                    )
                }
            } else {
                let digits_start = stem
                    .rfind(|c: char| !c.is_ascii_digit())
                    .map(|i| i + 1)
                    .unwrap_or(0);
                (stem[..digits_start].to_string(), stem.len() - digits_start)
            }
        } else {
            let digits_start = stem
                .rfind(|c: char| !c.is_ascii_digit())
                .map(|i| i + 1)
                .unwrap_or(0);
            (stem[..digits_start].to_string(), stem.len() - digits_start)
        }
    } else if lower.ends_with(".rar") {
        let stem = &name[..name.len() - 4];
        let digits_start = stem
            .rfind(|c: char| !c.is_ascii_digit())
            .map(|i| i + 1)
            .unwrap_or(0);
        let digits = &stem[digits_start..];
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            (stem[..digits_start].to_string(), digits.len())
        } else {
            (stem.to_string(), 1)
        }
    } else {
        return Ok(None);
    };
    if prefix.is_empty() {
        return Ok(None);
    }
    let mut revs: Vec<Rar4RevFile> = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if !fname.to_ascii_lowercase().ends_with(".rev") {
                continue;
            }
            if !fname.starts_with(&prefix) {
                continue;
            }
            let Ok(bytes) = fs::read(ent.path()) else {
                continue;
            };
            if let Some(rev) = parse_rev_file(&ent.path(), &bytes, &prefix, width) {
                revs.push(rev);
            }
        }
    }
    if revs.is_empty() {
        return Ok(None);
    }
    // Largest consistent group.
    let mut groups: Vec<Vec<Rar4RevFile>> = Vec::new();
    for rev in revs {
        if let Some(group) = groups.iter_mut().find(|g| {
            g[0].p2 == rev.p2
                && g[0].p1 == rev.p1
                && g[0].has_trailer == rev.has_trailer
                && g[0].parity.len() == rev.parity.len()
        }) {
            group.push(rev);
        } else {
            groups.push(vec![rev]);
        }
    }
    let revs = groups
        .into_iter()
        .max_by_key(|g| g.len())
        .ok_or_else(|| RarError::RecoveryFailed("no RAR4 .rev group".to_string()))?;
    let p2 = revs[0].p2;
    let p1 = revs[0].p1;
    let parity_len = revs[0].parity.len();
    let has_trailer = revs[0].has_trailer;
    let mut data_paths = Vec::with_capacity(p2);
    let mut found: BTreeMap<usize, PathBuf> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if !fname.to_ascii_lowercase().ends_with(".rar") || !fname.starts_with(&prefix) {
                continue;
            }
            let num_part = &fname[prefix.len()..fname.len() - 4];
            if !num_part.is_empty() && num_part.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = num_part.parse::<usize>() {
                    if n >= 1 && n <= p2 {
                        found.insert(n, ent.path());
                    }
                }
            }
        }
    }
    for i in 1..=p2 {
        let p = found.get(&i).cloned().unwrap_or_else(|| {
            dir.join(format!("{}{:0width$}.rar", prefix, i, width = width.max(1)))
        });
        data_paths.push(p);
    }
    Ok(Some(Rar4RevSet {
        p2,
        p1,
        parity_len,
        has_trailer,
        revs,
        data_paths,
    }))
}

#[allow(clippy::needless_range_loop)]
fn build_parity_matrix(p2: usize, p1: usize) -> Vec<Vec<u8>> {
    // Generator polynomial g(x) = prod_{i=1..p1}(x + 2^i), low-to-high.
    let mut g = vec![1u8];
    for i in 1..=p1 {
        let root = gf8::pow2(i);
        let mut ng = vec![0u8; g.len() + 1];
        for (j, &c) in g.iter().enumerate() {
            ng[j] ^= gf8::mul(c, root);
            ng[j + 1] ^= c;
        }
        g = ng;
    }
    let mut matrix = vec![vec![0u8; p2]; p1];
    for j in 0..p2 {
        let mut state = vec![0u8; p1];
        for idx in 0..p2 {
            let byte = if idx == j { 1u8 } else { 0u8 };
            let fb = state[p1 - 1] ^ byte;
            let mut ns = vec![0u8; p1];
            ns[0] = gf8::mul(fb, g[0]);
            for k in 1..p1 {
                ns[k] = state[k - 1] ^ gf8::mul(fb, g[k]);
            }
            state = ns;
        }
        for row in 0..p1 {
            matrix[row][j] = state[p1 - 1 - row];
        }
    }
    matrix
}

fn build_rar4_rev_parity(
    volumes: &[Vec<u8>],
    rec_count: u16,
    trailer: bool,
) -> Result<Vec<Vec<u8>>> {
    let p2 = volumes.len();
    let p1 = rec_count as usize;
    if p2 < 2 || p1 == 0 || p1 >= p2 || p1 + p2 > 255 {
        return Err(RarError::InvalidHeader(
            "invalid RAR4 recovery volume count (need 0 < rv < data volumes, sum <= 255)",
        ));
    }
    let max_len = volumes.iter().map(Vec::len).max().unwrap_or(0);
    if trailer && max_len <= 7 {
        return Err(RarError::InvalidHeader("RAR4 volumes too small for .rev"));
    }
    let payload_len = if trailer { max_len - 7 } else { max_len };
    let matrix = build_parity_matrix(p2, p1);
    let mut out = Vec::with_capacity(p1);
    for (r, row) in matrix.iter().enumerate() {
        let mut parity = vec![0u8; payload_len];
        for (j, vol) in volumes.iter().enumerate() {
            let coeff = row[j];
            if coeff == 0 {
                continue;
            }
            for (c, slot) in parity.iter_mut().enumerate() {
                let Some(&b) = vol.get(c) else { break };
                if b != 0 {
                    *slot ^= gf8::mul(coeff, b);
                }
            }
        }
        if trailer {
            let mut file = Vec::with_capacity(max_len);
            file.extend_from_slice(&parity);
            file.push((p2 - 1) as u8);
            file.push((p1 - 1) as u8);
            file.push(r as u8);
            let crc = crc32(&file);
            file.extend_from_slice(&crc.to_le_bytes());
            out.push(file);
        } else {
            out.push(parity);
        }
    }
    Ok(out)
}

/// Build RAR4 recovery volumes (new numbering, 7-byte trailer, RS GF(2^8)).
pub fn build_rar4_rev_files(volumes: &[Vec<u8>], rec_count: u16) -> Result<Vec<Vec<u8>>> {
    build_rar4_rev_parity(volumes, rec_count, true)
}

/// Build old-style RAR4 recovery volumes (full-length parity, no trailer),
/// used for encrypted-header volumes where the reserved trailer is encrypted.
pub fn build_rar4_rev_files_old(volumes: &[Vec<u8>], rec_count: u16) -> Result<Vec<Vec<u8>>> {
    build_rar4_rev_parity(volumes, rec_count, false)
}

fn trim_rar4_volume(bytes: &[u8]) -> Vec<u8> {
    if let Ok(ar) = Rar4Archive::open(Cursor::new(bytes.to_vec())) {
        if let Some(end) = ar
            .headers
            .iter()
            .rev()
            .find(|h| h.block_type == crate::format::rar4::BLOCK_END)
        {
            let end_off = end.next_offset as usize;
            if end_off <= bytes.len() && bytes[end_off..].iter().all(|&b| b == 0) {
                return bytes[..end_off].to_vec();
            }
        }
    }
    bytes.to_vec()
}

impl Rar4RevSet {
    fn reconstruct_missing(&self, existing: &[Option<Vec<u8>>]) -> Result<Vec<(usize, Vec<u8>)>> {
        let p2 = self.p2;
        if existing.len() != p2 {
            return Err(RarError::RecoveryFailed(
                "RAR4 existing volume count mismatch".to_string(),
            ));
        }
        let mut known: Vec<Option<&[u8]>> = vec![None; p2];
        let mut missing: Vec<usize> = Vec::new();
        for j in 0..p2 {
            let valid = existing[j].as_ref().is_some_and(|b| {
                b.starts_with(RAR4_MAGIC) && Rar4Archive::open(Cursor::new(b.clone())).is_ok()
            });
            if valid {
                known[j] = existing[j].as_deref();
            } else {
                missing.push(j);
            }
        }
        if missing.is_empty() {
            return Ok(Vec::new());
        }
        let m = missing.len();
        let l = self.parity_len;
        let mut valid: BTreeMap<usize, &Rar4RevFile> = BTreeMap::new();
        for rev in &self.revs {
            if rev.parity.len() != l || rev.p0 == 0 || rev.p0 > self.p1 {
                continue;
            }
            valid.entry(rev.p0 - 1).or_insert(rev);
        }
        if valid.len() < m {
            return Err(RarError::RecoveryFailed(format!(
                "{} missing RAR4 volumes but only {} valid .rev files",
                m,
                valid.len()
            )));
        }
        let chosen: Vec<(usize, &Rar4RevFile)> = valid.into_iter().take(m).collect();
        let matrix = build_parity_matrix(p2, self.p1);
        let mut a = vec![vec![0u8; m]; m];
        for (row, &(r, _)) in chosen.iter().enumerate() {
            for (col, &j) in missing.iter().enumerate() {
                a[row][col] = matrix[r][j];
            }
        }
        let inv_a = gf8::invert_matrix(&a)
            .ok_or_else(|| RarError::RecoveryFailed("singular RAR4 .rev matrix".to_string()))?;
        let mut out: Vec<Vec<u8>> = vec![vec![0u8; l]; m];
        let mut rhs = vec![0u8; m];
        for c in 0..l {
            for (row, &(r, _)) in chosen.iter().enumerate() {
                let mut v = chosen[row].1.parity[c];
                for (j, bytes) in known.iter().enumerate() {
                    let Some(bytes) = bytes else { continue };
                    let coeff = matrix[r][j];
                    if coeff != 0 {
                        let b = bytes.get(c).copied().unwrap_or(0);
                        v ^= gf8::mul(coeff, b);
                    }
                }
                rhs[row] = v;
            }
            for col in 0..m {
                let mut v = 0u8;
                for row in 0..m {
                    let coeff = inv_a[col][row];
                    if coeff != 0 {
                        v ^= gf8::mul(coeff, rhs[row]);
                    }
                }
                out[col][c] = v;
            }
        }
        let mut result = Vec::with_capacity(m);
        for (col, &j) in missing.iter().enumerate() {
            let mut bytes = out[col].clone();
            if self.has_trailer {
                bytes.extend_from_slice(&[0u8; 7]);
            }
            let bytes = trim_rar4_volume(&bytes);
            result.push((j, bytes));
        }
        Ok(result)
    }
}

/// Reconstruct missing/corrupt RAR4 data volumes from `.rev` files (`rc`).
pub fn reconstruct_rar4_rev_path(path: &Path) -> Result<RevReconstructReport> {
    let set = discover_rar4_rev_set(path)?.ok_or_else(|| {
        RarError::RecoveryFailed("no RAR4 recovery volume (.rev) found".to_string())
    })?;
    let p2 = set.p2;
    let mut existing: Vec<Option<Vec<u8>>> = Vec::with_capacity(p2);
    let mut corrupt = vec![false; p2];
    for (j, p) in set.data_paths.iter().enumerate() {
        match fs::read(p) {
            Ok(bytes) => {
                let valid = bytes.starts_with(RAR4_MAGIC)
                    && Rar4Archive::open(Cursor::new(bytes.clone())).is_ok();
                if !valid {
                    corrupt[j] = true;
                }
                existing.push(Some(bytes));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => existing.push(None),
            Err(e) => return Err(RarError::Io(e)),
        }
    }
    let missing: Vec<usize> = (0..p2)
        .filter(|&j| {
            let valid = existing[j].as_ref().is_some_and(|b| {
                b.starts_with(RAR4_MAGIC) && Rar4Archive::open(Cursor::new(b.clone())).is_ok()
            });
            !valid
        })
        .collect();
    let mut report = RevReconstructReport {
        data_count: p2 as u16,
        rec_count: set.p1 as u16,
        missing: missing.clone(),
        reconstructed: Vec::new(),
        renamed_bad: Vec::new(),
    };
    if missing.is_empty() {
        return Ok(report);
    }
    let reconstructed = set.reconstruct_missing(&existing)?;
    for j in 0..p2 {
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

/// Create RAR4 `.rev` recovery volumes for an existing multi-volume archive.
pub fn create_rev_volumes_rar4(path: &Path, rec_count: u16) -> Result<Vec<PathBuf>> {
    let data_paths = crate::rar4_extract::discover_rar4_volume_paths(path)?;
    if data_paths.len() < 2 {
        return Err(RarError::InvalidHeader(
            "recovery volumes require a multi-volume archive",
        ));
    }
    let first = &data_paths[0];
    let name = first
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".rar") else {
        return Err(RarError::UnsupportedFeature(
            "RAR4 .rev creation requires name.partN.rar numbering".to_string(),
        ));
    };
    let Some(pos) = stem.rfind("part") else {
        return Err(RarError::UnsupportedFeature(
            "RAR4 .rev creation requires name.partN.rar numbering".to_string(),
        ));
    };
    let digits = &stem[pos + 4..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RarError::UnsupportedFeature(
            "RAR4 .rev creation requires name.partN.rar numbering".to_string(),
        ));
    }
    let width = digits.len();
    let prefix = name[..pos + 4].to_string();
    let dir = first
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut volumes = Vec::with_capacity(data_paths.len());
    let mut encrypted_headers = false;
    for p in &data_paths {
        let bytes = fs::read(p)?;
        let ar = Rar4Archive::open(Cursor::new(bytes.clone()))?;
        encrypted_headers |= ar.has_encrypted_headers;
        volumes.push(bytes);
    }
    let revs = if encrypted_headers {
        build_rar4_rev_files_old(&volumes, rec_count)?
    } else {
        build_rar4_rev_files(&volumes, rec_count)?
    };
    let mut out = Vec::with_capacity(revs.len());
    if encrypted_headers {
        let p2 = volumes.len();
        let p1 = rec_count as usize;
        let old_width = p2.to_string().len();
        for (i, rev) in revs.iter().enumerate() {
            let p = dir.join(format!(
                "{}{:0w$}_{:0w$}_{:0w$}.rev",
                prefix,
                p2,
                p1,
                i + 1,
                w = old_width
            ));
            fs::write(&p, rev)?;
            out.push(p);
        }
    } else {
        for (i, rev) in revs.iter().enumerate() {
            let p = dir.join(format!("{}{:0width$}.rev", prefix, i + 1, width = width));
            fs::write(&p, rev)?;
            out.push(p);
        }
    }
    Ok(out)
}

/// Load a RAR4 `.rev` set for automatic in-memory reconstruction.
pub(crate) fn load_rar4_rev_set(path: &Path) -> Result<Option<Rar4RevSet>> {
    discover_rar4_rev_set(path)
}

pub(crate) fn reconstruct_rar4_missing(
    set: &Rar4RevSet,
    existing: &[Option<Vec<u8>>],
) -> Result<Vec<(usize, Vec<u8>)>> {
    set.reconstruct_missing(existing)
}

pub(crate) fn rar4_rev_data_paths(set: &Rar4RevSet) -> &[PathBuf] {
    &set.data_paths
}

pub(crate) fn rar4_rev_counts(set: &Rar4RevSet) -> (usize, usize) {
    (set.p2, set.p1)
}
