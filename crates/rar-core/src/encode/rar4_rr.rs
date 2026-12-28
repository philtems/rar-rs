//! RAR4 recovery record (`RR`, service block 0x7A) builder.

use crate::crypto::crc::{crc32, crc32_update};
use crate::error::{RarError, Result};

pub(crate) const RR_HEADER_SIZE: usize = 54;
pub(crate) const RR_MAX_SECTORS: u64 = 524_288;

fn le16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn rar4_sector_crc16(sector: &[u8]) -> u16 {
    (crc32_update(0xFFFF_FFFF, sector) & 0xFFFF) as u16
}

/// Compute `(total_blocks, rec_sectors, data_size)` for a protected length.
/// In RAR4, `-rrN` means N parity sectors; `-rrNp`/`N%` means a percentage.
pub(crate) fn rr4_layout(
    protected_len: u64,
    requested: u64,
    percent: bool,
) -> Result<(u64, u32, u64)> {
    if requested == 0 || (percent && requested > 1000) || (!percent && requested > RR_MAX_SECTORS) {
        return Err(RarError::InvalidHeader("RAR4 recovery amount out of range"));
    }
    let total_blocks = protected_len.div_ceil(512).max(1);
    let rec_sectors = if percent {
        // Matches RAR 4.20's observed rounding: at least 2 sectors when
        // available, with one extra sector over the strict percentage.
        (total_blocks
            .saturating_mul(requested)
            .div_ceil(100)
            .saturating_add(1))
        .max(2)
        .min(total_blocks)
    } else {
        requested.min(total_blocks).max(1)
    };
    if rec_sectors == 0 || rec_sectors > RR_MAX_SECTORS {
        return Err(RarError::LimitExceeded("RAR4 RR sectors out of range"));
    }
    let crc_len = total_blocks
        .checked_mul(2)
        .ok_or(RarError::LimitExceeded("RAR4 RR size overflow"))?;
    let data_size = crc_len
        .checked_add(
            rec_sectors
                .checked_mul(512)
                .ok_or(RarError::LimitExceeded("RAR4 RR size overflow"))?,
        )
        .ok_or(RarError::LimitExceeded("RAR4 RR size overflow"))?;
    if data_size > u32::MAX as u64 {
        return Err(RarError::LimitExceeded("RAR4 RR data > 4 GiB"));
    }
    Ok((total_blocks, rec_sectors as u32, data_size))
}

pub(crate) fn build_rr4_header_plain(
    data_size: u64,
    data_crc: u32,
    rec_sectors: u32,
    total_blocks: u64,
) -> Result<Vec<u8>> {
    if data_size > u32::MAX as u64 {
        return Err(RarError::LimitExceeded("RAR4 RR data > 4 GiB"));
    }
    let mut h = vec![0u8; RR_HEADER_SIZE];
    h[2] = 0x7A; // service block
    put_u16(&mut h, 3, 0xC000); // SKIP_IF_UNKNOWN | ADD_SIZE
    put_u16(&mut h, 5, RR_HEADER_SIZE as u16);
    put_u32(&mut h, 7, data_size as u32);
    put_u32(&mut h, 11, data_size as u32);
    h[15] = 3; // Unix host OS
    put_u32(&mut h, 16, data_crc);
    // ftime = 0
    h[24] = 29; // UNP_VER
    h[25] = 0x30; // stored
    put_u16(&mut h, 26, 2);
    // attr = 0
    h[32..34].copy_from_slice(b"RR");
    h[34..42].copy_from_slice(b"Protect+");
    put_u32(&mut h, 42, rec_sectors);
    h[46..54].copy_from_slice(&total_blocks.to_le_bytes());
    let crc = (crc32(&h[2..]) & 0xFFFF) as u16;
    put_u16(&mut h, 0, crc);
    Ok(h)
}

/// Build the RR data area: a CRC-16 per protected 512-byte sector followed by
/// `rec_sectors` XOR parity sectors.
pub(crate) fn build_rr4_data(
    protected: &[u8],
    rec_sectors: u32,
    total_blocks: u64,
) -> Result<Vec<u8>> {
    let rec = rec_sectors as usize;
    let tb = usize::try_from(total_blocks)
        .map_err(|_| RarError::LimitExceeded("RAR4 RR block count"))?;
    if rec == 0 || rec > RR_MAX_SECTORS as usize || tb == 0 {
        return Err(RarError::InvalidHeader("invalid RAR4 RR sector counts"));
    }
    let mut data = Vec::with_capacity(
        tb.checked_mul(2)
            .and_then(|n| n.checked_add(rec * 512))
            .ok_or(RarError::LimitExceeded("RAR4 RR size"))?,
    );
    let mut parity = vec![0u8; rec * 512];
    for s in 0..tb {
        let start = s * 512;
        let mut sector = [0u8; 512];
        if start < protected.len() {
            let end = (start + 512).min(protected.len());
            sector[..end - start].copy_from_slice(&protected[start..end]);
        }
        let mut crc_bytes = Vec::with_capacity(2);
        le16(&mut crc_bytes, rar4_sector_crc16(&sector));
        data.extend_from_slice(&crc_bytes);
        let g = s % rec;
        let off = g * 512;
        for i in 0..512 {
            parity[off + i] ^= sector[i];
        }
    }
    data.extend_from_slice(&parity);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rr4_layout_matches_rar420_examples() {
        // RAR 4.20, P=3114 -> 7 sectors.
        let (tb, rec, size) = rr4_layout(3114, 3, false).unwrap();
        assert_eq!((tb, rec, size), (7, 3, 14 + 3 * 512));
        let (tb, rec, size) = rr4_layout(3114, 20, true).unwrap();
        assert_eq!((tb, rec, size), (7, 3, 14 + 3 * 512));
        let (tb, rec, _) = rr4_layout(447, 2, false).unwrap();
        assert_eq!((tb, rec), (1, 1));
        let (tb, rec, _) = rr4_layout(3114, 100, true).unwrap();
        assert_eq!((tb, rec), (7, 7));
    }
}
