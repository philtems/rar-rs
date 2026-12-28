//! RAR 1.3/1.4 (`RE~^`) legacy container parser.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::error::{RarError, Result};
use crate::format::types::RAR14_MAGIC;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rar13Member {
    pub offset: u64,
    pub pack_size: u32,
    pub unp_size: u32,
    pub checksum: u16,
    pub head_size: u16,
    pub file_time: u32,
    pub attrs: u8,
    pub flags: u8,
    pub version: u8,
    pub name: String,
    pub method: u8,
    pub data_offset: u64,
    pub next_offset: u64,
}

impl Rar13Member {
    pub fn is_directory(&self) -> bool {
        self.attrs & 0x10 != 0
    }
    pub fn split_before(&self) -> bool {
        self.flags & 0x01 != 0
    }
    pub fn split_after(&self) -> bool {
        self.flags & 0x02 != 0
    }
    pub fn encrypted(&self) -> bool {
        self.flags & 0x04 != 0
    }
    pub fn unp_ver(&self) -> u8 {
        if self.version == 2 {
            13
        } else {
            10
        }
    }
}

#[derive(Debug)]
pub struct Rar13Archive {
    pub signature_offset: u64,
    pub file_len: u64,
    pub main_head_size: u16,
    pub main_flags: u8,
    pub members: Vec<Rar13Member>,
}

impl Rar13Archive {
    pub fn open_path<P: AsRef<Path>>(path: P) -> Result<Self> {
        let file = File::open(path)?;
        Self::open(file)
    }

    pub fn open<R: Read + Seek>(mut reader: R) -> Result<Self> {
        let file_len = reader.seek(SeekFrom::End(0))?;
        if file_len < 7 {
            return Err(RarError::Truncated("RAR 1.3 archive too small"));
        }
        let probe_len = file_len.min(1024 * 1024) as usize;
        let mut probe = vec![0u8; probe_len];
        reader.seek(SeekFrom::Start(0))?;
        reader.read_exact(&mut probe)?;
        let sig_offset = probe
            .windows(RAR14_MAGIC.len())
            .position(|w| w == RAR14_MAGIC)
            .ok_or(RarError::InvalidSignature)? as u64;
        reader.seek(SeekFrom::Start(sig_offset))?;
        let mut main = [0u8; 7];
        reader.read_exact(&mut main)?;
        let main_head_size = u16::from_le_bytes([main[4], main[5]]);
        let main_flags = main[6];
        if main_head_size < 7 {
            return Err(RarError::InvalidHeader("RAR 1.3 main head size < 7"));
        }
        let mut offset = sig_offset + main_head_size as u64;
        let mut members = Vec::new();
        let mut count = 0usize;
        while offset + 21 <= file_len {
            if count >= 1_000_000 {
                return Err(RarError::LimitExceeded("too many RAR 1.3 members"));
            }
            reader.seek(SeekFrom::Start(offset))?;
            let mut h = [0u8; 21];
            reader.read_exact(&mut h)?;
            let pack_size = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
            let unp_size = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
            let checksum = u16::from_le_bytes([h[8], h[9]]);
            let head_size = u16::from_le_bytes([h[10], h[11]]);
            let file_time = u32::from_le_bytes([h[12], h[13], h[14], h[15]]);
            let attrs = h[16];
            let flags = h[17];
            let version = h[18];
            let name_size = h[19] as usize;
            let method = h[20];
            if head_size < 21 || head_size as usize != 21 + name_size {
                return Err(RarError::InvalidHeader("RAR 1.3 member head size"));
            }
            let data_offset = offset + head_size as u64;
            let next_offset = data_offset
                .checked_add(pack_size as u64)
                .ok_or(RarError::InvalidHeader("RAR 1.3 next offset overflow"))?;
            if next_offset > file_len {
                return Err(RarError::Truncated("RAR 1.3 member data"));
            }
            let mut name_bytes = vec![0u8; name_size];
            reader.read_exact(&mut name_bytes)?;
            let name = String::from_utf8_lossy(&name_bytes)
                .into_owned()
                .replace('\\', "/");
            members.push(Rar13Member {
                offset,
                pack_size,
                unp_size,
                checksum,
                head_size,
                file_time,
                attrs,
                flags,
                version,
                name,
                method,
                data_offset,
                next_offset,
            });
            offset = next_offset;
            count += 1;
        }
        Ok(Self {
            signature_offset: sig_offset,
            file_len,
            main_head_size,
            main_flags,
            members,
        })
    }
}
