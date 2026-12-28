//! Builders for RAR5 recovery records (`RR`) and recovery volumes (`.rev`).

use crate::crypto::crc::{crc32, crc64_xz, crc64_zero};
use crate::crypto::gf16;
use crate::error::{RarError, Result};
use crate::format::rar5::vint::write_vint;
use crate::format::types::RAR5_REV_MAGIC;

use super::{build_header, extra_record, random_bytes, round_up_even};

const RR_MAX_PIECE: u64 = 65536;

fn rr_sector_crc(sector: &[u8], offset: u64, piece_len: u64, actual_len: u64) -> u64 {
    if offset >= actual_len {
        return 0;
    }
    let end = (offset + piece_len).min(actual_len);
    if end <= offset {
        0
    } else {
        crc64_zero(&sector[offset as usize..end as usize])
    }
}

/// Build the RR service header (plaintext) and data area for `protected`.
pub fn build_rr_service(protected: &[u8], percent: u64) -> Result<(Vec<u8>, Vec<u8>)> {
    if percent == 0 || percent > 1000 {
        return Err(RarError::InvalidHeader("recovery percent out of range"));
    }
    let p = protected.len() as u64;
    if p == 0 {
        return Err(RarError::InvalidHeader("empty recovery protected region"));
    }
    let nd = p.div_ceil(1024).clamp(1, 200) as usize;
    let s = round_up_even(p.div_ceil(nd as u64));
    let np = ((nd as u64 * percent) / 100).max(1) as usize;
    if nd + np > 65535 {
        return Err(RarError::LimitExceeded("RR nd+np > 65535"));
    }
    let h = 72usize + 8 * nd;
    let pieces = s.div_ceil(RR_MAX_PIECE) as usize;
    let total_per_parity = s + (h as u64) * pieces as u64;

    // Data sectors, zero-padded to S.
    let mut sectors: Vec<Vec<u8>> = vec![vec![0u8; s as usize]; nd];
    for (j, sector) in sectors.iter_mut().enumerate() {
        let start = j as u64 * s;
        if start >= p {
            break;
        }
        let end = (start + s).min(p);
        sector[..(end - start) as usize].copy_from_slice(&protected[start as usize..end as usize]);
    }
    let actual_lens: Vec<u64> = (0..nd)
        .map(|j| {
            let start = j as u64 * s;
            if start >= p {
                0
            } else {
                (p - start).min(s)
            }
        })
        .collect();

    // Parity sectors using the Cauchy matrix over GF(2^16).
    let words = (s / 2) as usize;
    let mut parity: Vec<Vec<u8>> = vec![vec![0u8; s as usize]; np];
    for (i, parity_sector) in parity.iter_mut().enumerate() {
        let mut out_words = vec![0u16; words];
        for (j, sec) in sectors.iter().enumerate() {
            let coeff = gf16::cauchy_coeff(nd, i, j);
            if coeff == 0 {
                continue;
            }
            for (w, chunk) in sec.as_chunks::<2>().0.iter().enumerate() {
                let word = u16::from_le_bytes(*chunk);
                out_words[w] ^= gf16::mul(coeff, word);
            }
        }
        for (w, val) in out_words.iter().enumerate() {
            let b = val.to_le_bytes();
            parity_sector[2 * w] = b[0];
            parity_sector[2 * w + 1] = b[1];
        }
    }

    let archive_id = random_bytes(8)?;
    let mut data = Vec::new();
    for (i, parity_sector) in parity.iter().enumerate() {
        for piece_idx in 0..pieces {
            let offset = piece_idx as u64 * RR_MAX_PIECE;
            let piece_len = (s - offset).min(RR_MAX_PIECE);
            let last_actual = actual_lens[nd - 1];
            let last_part_size = if last_actual > offset {
                (last_actual - offset).min(RR_MAX_PIECE)
            } else {
                0
            };
            let record_size = h + piece_len as usize;
            let mut rec = Vec::with_capacity(record_size);
            rec.extend_from_slice(b"{RB}");
            rec.extend_from_slice(&[0u8; 8]); // CRC-64 placeholder
            rec.extend_from_slice(&(record_size as u32).to_le_bytes());
            rec.extend_from_slice(&(h as u32).to_le_bytes());
            rec.push(1); // record type
            rec.push(1); // record version
            rec.extend_from_slice(&offset.to_le_bytes());
            rec.extend_from_slice(&(last_part_size as u32).to_le_bytes());
            rec.extend_from_slice(&p.to_le_bytes());
            rec.extend_from_slice(&s.to_le_bytes());
            rec.extend_from_slice(&total_per_parity.to_le_bytes());
            rec.extend_from_slice(&(nd as u16).to_le_bytes());
            rec.extend_from_slice(&(np as u16).to_le_bytes());
            rec.extend_from_slice(&(i as u16).to_le_bytes());
            for j in 0..nd {
                let crc = rr_sector_crc(&sectors[j], offset, piece_len, actual_lens[j]);
                rec.extend_from_slice(&crc.to_le_bytes());
            }
            rec.extend_from_slice(&archive_id);
            rec.extend_from_slice(&parity_sector[offset as usize..(offset + piece_len) as usize]);
            debug_assert_eq!(rec.len(), record_size);
            let crc = crc64_xz(&rec[12..]);
            rec[4..12].copy_from_slice(&crc.to_le_bytes());
            data.extend_from_slice(&rec);
        }
    }

    let data_size = data.len() as u64;
    let header = build_rr_header_plain(data_size, percent)?;
    Ok((header, data))
}

fn build_rr_header_plain(data_size: u64, percent: u64) -> Result<Vec<u8>> {
    let mut specific = Vec::new();
    write_vint(&mut specific, 0); // file flags
    write_vint(&mut specific, data_size); // unpacked size
    write_vint(&mut specific, 0); // attributes
    write_vint(&mut specific, 0); // compression info
    write_vint(&mut specific, 1); // host OS Unix
    write_vint(&mut specific, 2); // name length
    specific.extend_from_slice(b"RR");
    let mut percent_bytes = Vec::new();
    write_vint(&mut percent_bytes, percent);
    let extra = extra_record(0x07, &percent_bytes);
    build_header(3, 0x4, &specific, &extra, Some(data_size))
}

/// Conservative upper bound of the RR data area size and plain header length
/// for any protected length in `1..=max_protected_len`.
///
/// The RR data size is not strictly monotonic in `P` (a sector-count jump can
/// halve `S`), so we maximize over every possible `nd` up to `max_protected_len`.
pub(crate) fn rr_size_upper_bound(max_protected_len: u64, percent: u64) -> Result<(u64, usize)> {
    if percent == 0 || percent > 1000 {
        return Err(RarError::InvalidHeader("recovery percent out of range"));
    }
    if max_protected_len == 0 {
        return Err(RarError::InvalidHeader("empty recovery protected region"));
    }
    let max_nd = max_protected_len.div_ceil(1024).clamp(1, 200);
    let mut max_data = 0u64;
    for nd in 1..=max_nd {
        let pmax = if nd == 200 {
            max_protected_len
        } else {
            (nd * 1024).min(max_protected_len)
        };
        if pmax == 0 {
            continue;
        }
        let s = round_up_even(pmax.div_ceil(nd));
        let np = ((nd * percent) / 100).max(1);
        if nd + np > 65535 {
            return Err(RarError::LimitExceeded("RR nd+np > 65535"));
        }
        let h = 72 + 8 * nd;
        let pieces = s.div_ceil(RR_MAX_PIECE);
        let per_parity = s
            .checked_add(
                h.checked_mul(pieces)
                    .ok_or(RarError::LimitExceeded("RR total per parity overflow"))?,
            )
            .ok_or(RarError::LimitExceeded("RR total per parity overflow"))?;
        let data = np
            .checked_mul(per_parity)
            .ok_or(RarError::LimitExceeded("RR data size overflow"))?;
        max_data = max_data.max(data);
    }
    let header = build_rr_header_plain(max_data, percent)?;
    Ok((max_data, header.len()))
}

/// Build `rec_count` RAR5 `.rev` files for the given data volumes.
pub fn build_rev_files(volumes: &[Vec<u8>], rec_count: u16) -> Result<Vec<Vec<u8>>> {
    let data_count = u16::try_from(volumes.len())
        .map_err(|_| RarError::LimitExceeded("too many volumes for .rev"))?;
    if data_count == 0 || rec_count == 0 || rec_count >= data_count {
        return Err(RarError::InvalidHeader(
            "invalid recovery volume count (need 0 < rv < data volumes)",
        ));
    }
    let max_size = volumes.iter().map(|v| v.len() as u64).max().unwrap_or(0);
    let l = round_up_even(max_size) as usize;
    if l == 0 || !l.is_multiple_of(2) {
        return Err(RarError::InvalidHeader("invalid .rev data length"));
    }
    let words = l / 2;
    let mut padded: Vec<Vec<u8>> = Vec::with_capacity(volumes.len());
    for v in volumes {
        let mut p = vec![0u8; l];
        p[..v.len()].copy_from_slice(v);
        padded.push(p);
    }
    let header_size = 11u32 + 12u32 * data_count as u32;
    let mut out = Vec::with_capacity(rec_count as usize);
    for r in 0..rec_count as usize {
        let mut parity = vec![0u8; l];
        let mut out_words = vec![0u16; words];
        for (j, vol) in padded.iter().enumerate() {
            let coeff = gf16::cauchy_coeff(data_count as usize, r, j);
            if coeff == 0 {
                continue;
            }
            for (w, chunk) in vol.as_chunks::<2>().0.iter().enumerate() {
                let word = u16::from_le_bytes(*chunk);
                out_words[w] ^= gf16::mul(coeff, word);
            }
        }
        for (w, val) in out_words.iter().enumerate() {
            let b = val.to_le_bytes();
            parity[2 * w] = b[0];
            parity[2 * w + 1] = b[1];
        }
        let data_crc = crc32(&parity);
        let mut body = Vec::new();
        body.push(1u8); // version
        body.extend_from_slice(&data_count.to_le_bytes());
        body.extend_from_slice(&rec_count.to_le_bytes());
        body.extend_from_slice(&((data_count as u32 + r as u32) as u16).to_le_bytes());
        body.extend_from_slice(&data_crc.to_le_bytes());
        for v in volumes {
            body.extend_from_slice(&(v.len() as u64).to_le_bytes());
            body.extend_from_slice(&crc32(v).to_le_bytes());
        }
        debug_assert_eq!(body.len(), header_size as usize);
        let mut crc_input = Vec::with_capacity(4 + body.len());
        crc_input.extend_from_slice(&header_size.to_le_bytes());
        crc_input.extend_from_slice(&body);
        let header_crc = crc32(&crc_input);
        let mut file = Vec::with_capacity(16 + body.len() + parity.len());
        file.extend_from_slice(RAR5_REV_MAGIC);
        file.extend_from_slice(&header_crc.to_le_bytes());
        file.extend_from_slice(&header_size.to_le_bytes());
        file.extend_from_slice(&body);
        file.extend_from_slice(&parity);
        out.push(file);
    }
    Ok(out)
}
