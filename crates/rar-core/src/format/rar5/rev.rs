//! RAR5 recovery volume (`.rev`) header parser.

use crate::crypto::crc::crc32;
use crate::error::{RarError, Result};
use crate::format::types::RAR5_REV_MAGIC;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rev5Volume {
    pub size: u64,
    pub crc32: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rev5Header {
    pub header_crc32: u32,
    pub header_crc_valid: bool,
    pub header_size: u32,
    pub version: u8,
    pub data_count: u16,
    pub rec_count: u16,
    pub rec_num: u16,
    pub data_crc32: u32,
    pub volumes: Vec<Rev5Volume>,
    pub data_offset: u64,
    pub data_len: u64,
    pub data_crc_valid: Option<bool>,
}

impl Rev5Header {
    /// Parse and validate a RAR5 `.rev` file from its full contents.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 16 {
            return Err(RarError::Truncated("RAR5 rev header"));
        }
        if &data[0..8] != RAR5_REV_MAGIC {
            return Err(RarError::InvalidSignature);
        }
        let header_crc32 = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let header_size = u32::from_le_bytes(data[12..16].try_into().unwrap());
        let body_end = 16usize
            .checked_add(header_size as usize)
            .ok_or(RarError::InvalidHeader("rev header size overflow"))?;
        if body_end > data.len() {
            return Err(RarError::Truncated("rev header body"));
        }
        let calc = crc32(&data[12..body_end]);
        let header_crc_valid = calc == header_crc32;
        let version = data[16];
        if version != 1 {
            return Err(RarError::UnsupportedVersion(version as u64));
        }
        let data_count = u16::from_le_bytes(data[17..19].try_into().unwrap());
        let rec_count = u16::from_le_bytes(data[19..21].try_into().unwrap());
        let rec_num = u16::from_le_bytes(data[21..23].try_into().unwrap());
        let data_crc32 = u32::from_le_bytes(data[23..27].try_into().unwrap());

        let expected_hdr = 11u32
            .checked_add(
                12u32
                    .checked_mul(data_count as u32)
                    .ok_or(RarError::InvalidHeader("rev data count overflow"))?,
            )
            .ok_or(RarError::InvalidHeader("rev header size overflow"))?;
        if header_size != expected_hdr {
            return Err(RarError::InvalidHeader("rev header size mismatch"));
        }
        if data_count == 0 || rec_count == 0 {
            return Err(RarError::InvalidHeader("rev zero volumes"));
        }
        let mut volumes = Vec::with_capacity(data_count as usize);
        let mut p = 27usize;
        for _ in 0..data_count {
            if p + 12 > body_end {
                return Err(RarError::Truncated("rev volume record"));
            }
            let size = u64::from_le_bytes(data[p..p + 8].try_into().unwrap());
            let crc = u32::from_le_bytes(data[p + 8..p + 12].try_into().unwrap());
            volumes.push(Rev5Volume { size, crc32: crc });
            p += 12;
        }
        if p != body_end {
            return Err(RarError::InvalidHeader("rev trailing header bytes"));
        }
        let data_offset = body_end as u64;
        let data_len = (data.len() - body_end) as u64;
        let data_crc_valid = Some(crc32(&data[body_end..]) == data_crc32);
        Ok(Self {
            header_crc32,
            header_crc_valid,
            header_size,
            version,
            data_count,
            rec_count,
            rec_num,
            data_crc32,
            volumes,
            data_offset,
            data_len,
            data_crc_valid,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_fixture_rev() {
        let data = include_bytes!("../../../tests/fixtures/vol.part1.rev");
        let rev = Rev5Header::parse(data).unwrap();
        assert!(rev.header_crc_valid);
        assert_eq!(rev.version, 1);
        assert_eq!(rev.data_count, 3);
        assert_eq!(rev.rec_count, 1);
        assert_eq!(rev.rec_num, 3);
        assert_eq!(rev.volumes.len(), 3);
        assert_eq!(rev.data_offset, 63);
        assert_eq!(rev.data_len, data.len() as u64 - 63);
        assert_eq!(rev.data_crc_valid, Some(true));
    }
}
