//! Parsers for RAR5 service payloads: Quick Open and Recovery Record headers.

use std::io::{Read, Seek, SeekFrom};

use super::vint::read_vint;
use crate::crypto::crc::crc64_xz;
use crate::error::{RarError, Result};

/// One structure in the Quick Open (`QO`) service data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickOpenEntry {
    pub crc32: u32,
    pub crc_valid: bool,
    pub size: u64,
    pub flags: u64,
    pub offset: u64,
    pub data_size: u64,
    pub data: Vec<u8>,
}

/// Parse all Quick Open cache structures from the QO service data area.
pub fn parse_quick_open(data: &[u8]) -> Result<Vec<QuickOpenEntry>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < data.len() {
        // Encrypted QO services can be zero-padded to a 16-byte boundary.
        if data[p..].iter().all(|&b| b == 0) {
            break;
        }
        if p + 4 > data.len() {
            return Err(RarError::Truncated("QO crc"));
        }
        let crc = u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]);
        p += 4;
        let size_field_pos = p;
        let size = read_vint(data, &mut p)?;
        let size_usize =
            usize::try_from(size).map_err(|_| RarError::InvalidService("QO size overflow"))?;
        let end = p
            .checked_add(size_usize)
            .ok_or(RarError::InvalidService("QO end overflow"))?;
        if end > data.len() {
            return Err(RarError::Truncated("QO structure"));
        }
        let calc = crate::crypto::crc::crc32(&data[size_field_pos..end]);
        let flags = read_vint(data, &mut p)?;
        let offset = read_vint(data, &mut p)?;
        let data_size = read_vint(data, &mut p)?;
        let data_size_usize = usize::try_from(data_size)
            .map_err(|_| RarError::InvalidService("QO data size overflow"))?;
        let payload_end = p
            .checked_add(data_size_usize)
            .ok_or(RarError::InvalidService("QO data end overflow"))?;
        if payload_end != end {
            return Err(RarError::InvalidService("QO data size mismatch"));
        }
        out.push(QuickOpenEntry {
            crc32: crc,
            crc_valid: crc == calc,
            size,
            flags,
            offset,
            data_size,
            data: data[p..payload_end].to_vec(),
        });
        p = end;
    }
    Ok(out)
}

/// Parsed summary of the first record of a RAR5 recovery record service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryRecordHeader {
    pub crc64: u64,
    pub crc64_valid: bool,
    pub record_size: u32,
    pub header_size: u32,
    pub record_type: u8,
    pub record_version: u8,
    pub piece_offset: u64,
    pub last_part_size: u32,
    pub protected_size: u64,
    pub sector_size: u64,
    pub total_per_parity: u64,
    pub data_sector_count: u16,
    pub parity_sector_count: u16,
    pub parity_index: u16,
    pub sector_crc64: Vec<u64>,
    pub archive_id: [u8; 8],
    pub parity_piece: Vec<u8>,
}

/// Parse the first record of a RAR5 RR data area and validate its CRC-64/XZ.
pub fn parse_recovery_record_header(data: &[u8]) -> Result<RecoveryRecordHeader> {
    if data.len() < 80 {
        return Err(RarError::Truncated("RR record header"));
    }
    if &data[0..4] != b"{RB}" {
        return Err(RarError::InvalidService("RR record mark"));
    }
    let crc64 = u64::from_le_bytes([
        data[4], data[5], data[6], data[7], data[8], data[9], data[10], data[11],
    ]);
    let record_size = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
    let header_size = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
    let record_type = data[20];
    let record_version = data[21];
    let piece_offset = u64::from_le_bytes(data[22..30].try_into().unwrap());
    let last_part_size = u32::from_le_bytes(data[30..34].try_into().unwrap());
    let protected_size = u64::from_le_bytes(data[34..42].try_into().unwrap());
    let sector_size = u64::from_le_bytes(data[42..50].try_into().unwrap());
    let total_per_parity = u64::from_le_bytes(data[50..58].try_into().unwrap());
    let data_sector_count = u16::from_le_bytes(data[58..60].try_into().unwrap());
    let parity_sector_count = u16::from_le_bytes(data[60..62].try_into().unwrap());
    let parity_index = u16::from_le_bytes(data[62..64].try_into().unwrap());

    let nd = data_sector_count as usize;
    let expected_header = 72usize
        .checked_add(
            8usize
                .checked_mul(nd)
                .ok_or(RarError::LimitExceeded("RR nd"))?,
        )
        .ok_or(RarError::LimitExceeded("RR header size"))?;
    if header_size as usize != expected_header {
        return Err(RarError::InvalidService("RR header size mismatch"));
    }
    if nd == 0 || nd > 200 || parity_sector_count == 0 {
        return Err(RarError::InvalidService("RR sector counts out of range"));
    }
    if (nd as u32) + (parity_sector_count as u32) > 65535 {
        return Err(RarError::InvalidService("RR nd+np > 65535"));
    }
    let record_size_usize = record_size as usize;
    if record_size_usize < expected_header || record_size_usize > data.len() {
        return Err(RarError::Truncated("RR record"));
    }
    if sector_size == 0 || sector_size > 64 * 1024 * 1024 {
        return Err(RarError::InvalidService("RR sector size out of range"));
    }
    let calc = crc64_xz(&data[12..record_size_usize]);
    let crc64_valid = calc == crc64;

    let crc_start = 64usize;
    let crc_end = crc_start + 8 * nd;
    let mut sector_crc64 = Vec::with_capacity(nd);
    for chunk in data[crc_start..crc_end].as_chunks::<8>().0 {
        sector_crc64.push(u64::from_le_bytes(*chunk));
    }
    let mut archive_id = [0u8; 8];
    archive_id.copy_from_slice(&data[crc_end..crc_end + 8]);
    let parity_start = expected_header;
    let parity_piece = data[parity_start..record_size_usize].to_vec();

    Ok(RecoveryRecordHeader {
        crc64,
        crc64_valid,
        record_size,
        header_size,
        record_type,
        record_version,
        piece_offset,
        last_part_size,
        protected_size,
        sector_size,
        total_per_parity,
        data_sector_count,
        parity_sector_count,
        parity_index,
        sector_crc64,
        archive_id,
        parity_piece,
    })
}

/// Parse the recovery percentage vint stored in RR extra record 0x07.
pub fn parse_recovery_percent(service_data: &[u8]) -> Result<u64> {
    let mut p = 0usize;
    let percent = read_vint(service_data, &mut p)?;
    if p != service_data.len() {
        return Err(RarError::InvalidExtra("trailing recovery percent bytes"));
    }
    if percent == 0 || percent > 1000 {
        return Err(RarError::InvalidService("recovery percent out of range"));
    }
    Ok(percent)
}

/// Read the data area of a header from any seekable source.
pub fn read_data_area<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    file_len: u64,
) -> Result<Vec<u8>> {
    let end = offset
        .checked_add(size)
        .ok_or(RarError::InvalidService("data area overflow"))?;
    if end > file_len {
        return Err(RarError::Truncated("service data area"));
    }
    let size_usize = usize::try_from(size)
        .map_err(|_| RarError::LimitExceeded("service data area too large"))?;
    reader.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; size_usize];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}
