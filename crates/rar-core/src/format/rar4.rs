//! RAR 1.5–4.x ("RAR4") container parser.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::crypto::aes::Aes128;
use crate::crypto::crc::crc32;
use crate::crypto::rar4::Rar4Keys;
use crate::error::{RarError, Result};
use crate::format::types::{find_rar4_signature, RAR4_MAGIC};

pub const BLOCK_MARKER: u8 = 0x72;
pub const BLOCK_MAIN: u8 = 0x73;
pub const BLOCK_FILE: u8 = 0x74;
pub const BLOCK_COMMENT: u8 = 0x75;
pub const BLOCK_OLD_AUTH: u8 = 0x76;
pub const BLOCK_OLD_SUBBLOCK: u8 = 0x77;
pub const BLOCK_OLD_RR: u8 = 0x78;
pub const BLOCK_OLD_AUTH2: u8 = 0x79;
pub const BLOCK_SUBBLOCK: u8 = 0x7A;
pub const BLOCK_END: u8 = 0x7B;

pub mod main_flags {
    pub const VOLUME: u16 = 0x0001;
    pub const COMMENT: u16 = 0x0002;
    pub const LOCK: u16 = 0x0004;
    pub const SOLID: u16 = 0x0008;
    pub const NEWNUMBERING: u16 = 0x0010;
    pub const AV: u16 = 0x0020;
    pub const PROTECT: u16 = 0x0040;
    pub const PASSWORD: u16 = 0x0080;
    pub const FIRSTVOLUME: u16 = 0x0100;
    pub const ENCRYPTVER: u16 = 0x0200;
}

pub mod file_flags {
    pub const SPLIT_BEFORE: u16 = 0x0001;
    pub const SPLIT_AFTER: u16 = 0x0002;
    pub const PASSWORD: u16 = 0x0004;
    pub const COMMENT: u16 = 0x0008;
    pub const SOLID: u16 = 0x0010;
    pub const WINDOW_MASK: u16 = 0x00E0;
    pub const DIRECTORY: u16 = 0x00E0;
    pub const LARGE: u16 = 0x0100;
    pub const UNICODE: u16 = 0x0200;
    pub const SALT: u16 = 0x0400;
    pub const VERSION: u16 = 0x0800;
    pub const EXTTIME: u16 = 0x1000;
    pub const EXTFLAGS: u16 = 0x2000;
    pub const ADD_SIZE: u16 = 0x8000;
}

pub mod end_flags {
    pub const NEXT_VOLUME: u16 = 0x0001;
    pub const DATACRC: u16 = 0x0002;
    pub const REVSPACE: u16 = 0x0004;
    pub const VOLNUMBER: u16 = 0x0008;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rar4FileHeader {
    pub flags: u16,
    pub pack_size: u64,
    pub unp_size: u64,
    pub host_os: u8,
    pub file_crc: u32,
    pub ftime: u32,
    pub unp_ver: u8,
    pub method: u8,
    pub name: String,
    pub attr: u32,
    pub salt: Option<[u8; 8]>,
    pub split_before: bool,
    pub split_after: bool,
    pub encrypted: bool,
    pub solid: bool,
    pub is_directory: bool,
    pub window_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rar4MainHeader {
    pub flags: u16,
    pub reserved1: u16,
    pub reserved2: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rar4EndHeader {
    pub flags: u16,
    pub data_crc: Option<u32>,
    pub volume_number: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rar4Payload {
    Marker,
    Main(Rar4MainHeader),
    File(Rar4FileHeader),
    Service(Rar4FileHeader),
    End(Rar4EndHeader),
    OldComment {
        unp_size: u16,
        unp_ver: u8,
        method: u8,
        crc16: u16,
    },
    OldRecovery {
        version: u8,
        rec_sectors: u16,
        total_blocks: u32,
    },
    OldAuth,
    OldSubblock {
        sub_type: u16,
        level: u8,
    },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rar4Header {
    pub offset: u64,
    pub head_crc: u16,
    pub crc_valid: bool,
    pub block_type: u8,
    pub flags: u16,
    pub head_size: u16,
    pub add_size: u32,
    pub data_offset: u64,
    pub next_offset: u64,
    pub payload: Rar4Payload,
}

impl Rar4Header {
    pub fn file_header(&self) -> Option<&Rar4FileHeader> {
        match &self.payload {
            Rar4Payload::File(f) => Some(f),
            _ => None,
        }
    }

    pub fn service_header(&self) -> Option<&Rar4FileHeader> {
        match &self.payload {
            Rar4Payload::Service(f) => Some(f),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct Rar4Archive {
    pub signature_offset: u64,
    pub file_len: u64,
    pub headers: Vec<Rar4Header>,
    pub main_flags: u16,
    pub has_encrypted_headers: bool,
    pub headers_decrypted: bool,
}

fn le16(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

fn le32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn round_up_16(n: usize) -> usize {
    (n + 15) & !15
}

/// Decode RAR4 Unicode name encoding (see docs/02 §7).
pub fn decode_rar4_unicode_name(ordinary: &[u8], encoded: &[u8]) -> String {
    if encoded.is_empty() {
        return String::from_utf8_lossy(ordinary).into_owned();
    }
    let high_byte = encoded[0];
    let mut pos = 1usize;
    let mut out: Vec<u16> = Vec::new();
    let mut flags = 0u8;
    let mut flag_count = 0u8;
    while pos < encoded.len() {
        if flag_count == 0 {
            flags = encoded[pos];
            pos += 1;
            flag_count = 4;
        }
        let code = (flags >> 6) & 3;
        flags <<= 2;
        flag_count -= 1;
        match code {
            0 => {
                if pos >= encoded.len() {
                    break;
                }
                let b = encoded[pos];
                pos += 1;
                out.push(b as u16);
            }
            1 => {
                if pos >= encoded.len() {
                    break;
                }
                let b = encoded[pos];
                pos += 1;
                out.push(((high_byte as u16) << 8) | b as u16);
            }
            2 => {
                if pos + 2 > encoded.len() {
                    break;
                }
                out.push(u16::from_le_bytes([encoded[pos], encoded[pos + 1]]));
                pos += 2;
            }
            3 => {
                if pos >= encoded.len() {
                    break;
                }
                let l = encoded[pos];
                pos += 1;
                let count = (l & 0x7F) as usize + 2;
                let correction = if l & 0x80 != 0 {
                    if pos >= encoded.len() {
                        break;
                    }
                    let c = encoded[pos];
                    pos += 1;
                    Some(c)
                } else {
                    None
                };
                let start = out.len();
                for k in 0..count {
                    let ob = ordinary.get(start + k).copied().unwrap_or(0);
                    match correction {
                        Some(c) => {
                            let low = ob.wrapping_add(c);
                            out.push(((high_byte as u16) << 8) | low as u16);
                        }
                        None => out.push(ob as u16),
                    }
                }
            }
            _ => unreachable!(),
        }
    }
    String::from_utf16_lossy(&out)
}

fn decode_rar4_name(raw: &[u8], flags: u16) -> String {
    let mut name = if flags & file_flags::UNICODE != 0 {
        if let Some(zero) = raw.iter().position(|&b| b == 0) {
            let ordinary = &raw[..zero];
            let encoded = &raw[zero + 1..];
            decode_rar4_unicode_name(ordinary, encoded)
        } else {
            String::from_utf8_lossy(raw).into_owned()
        }
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    if flags & file_flags::VERSION != 0 {
        if let Some(pos) = name.rfind(';') {
            if pos + 1 < name.len() && name[pos + 1..].bytes().all(|b| b.is_ascii_digit()) {
                name.truncate(pos);
            }
        }
    }
    name.replace('\\', "/")
}

fn parse_file_header(clear: &[u8], flags: u16, head_size: usize) -> Result<Rar4FileHeader> {
    if clear.len() < 32 || head_size < 32 {
        return Err(RarError::Truncated("RAR4 file header"));
    }
    let pack_low = le32(clear, 7) as u64;
    let unp_low = le32(clear, 11) as u64;
    let host_os = clear[15];
    let file_crc = le32(clear, 16);
    let ftime = le32(clear, 20);
    let unp_ver = clear[24];
    let method = clear[25];
    let name_size = le16(clear, 26) as usize;
    let attr = le32(clear, 28);
    let mut p = 32usize;
    let (pack_high, unp_high) = if flags & file_flags::LARGE != 0 {
        if p + 8 > head_size {
            return Err(RarError::Truncated("RAR4 large sizes"));
        }
        let ph = le32(clear, p) as u64;
        let uh = le32(clear, p + 4) as u64;
        p += 8;
        (ph, uh)
    } else {
        (0, 0)
    };
    if p + name_size > head_size {
        return Err(RarError::Truncated("RAR4 file name"));
    }
    let raw_name = &clear[p..p + name_size];
    p += name_size;
    let name = decode_rar4_name(raw_name, flags);
    let salt = if flags & file_flags::SALT != 0 {
        if p + 8 > head_size {
            return Err(RarError::Truncated("RAR4 salt"));
        }
        let mut s = [0u8; 8];
        s.copy_from_slice(&clear[p..p + 8]);
        p += 8;
        Some(s)
    } else {
        None
    };
    // EXT_TIME and old comments are not needed for extraction metadata here;
    // HEAD_SIZE bounds the rest.
    let _ = p;
    let pack_size = pack_low | (pack_high << 32);
    let unp_size = unp_low | (unp_high << 32);
    let is_directory = flags & file_flags::WINDOW_MASK == file_flags::DIRECTORY;
    let window_size = if is_directory {
        0
    } else {
        0x10000u64 << ((flags & file_flags::WINDOW_MASK) >> 5)
    };
    Ok(Rar4FileHeader {
        flags,
        pack_size,
        unp_size,
        host_os,
        file_crc,
        ftime,
        unp_ver,
        method,
        name,
        attr,
        salt,
        split_before: flags & file_flags::SPLIT_BEFORE != 0,
        split_after: flags & file_flags::SPLIT_AFTER != 0,
        encrypted: flags & file_flags::PASSWORD != 0,
        solid: flags & file_flags::SOLID != 0,
        is_directory,
        window_size,
    })
}

fn parse_block(clear: &[u8], offset: u64, data_offset: u64, encrypted: bool) -> Result<Rar4Header> {
    if clear.len() < 7 {
        return Err(RarError::Truncated("RAR4 header"));
    }
    let head_crc = le16(clear, 0);
    let block_type = clear[2];
    let flags = le16(clear, 3);
    let head_size = le16(clear, 5);
    let hs = head_size as usize;
    if hs < 7 || hs > clear.len() {
        return Err(RarError::Truncated("RAR4 header body"));
    }
    let add_size = if flags & 0x8000 != 0 {
        if hs < 11 {
            return Err(RarError::Truncated("RAR4 ADD_SIZE"));
        }
        le32(clear, 7)
    } else {
        0
    };
    let crc_valid = if block_type == BLOCK_MARKER {
        head_crc == 0x6152
    } else if block_type == BLOCK_OLD_AUTH2 {
        true
    } else if block_type == BLOCK_MAIN {
        let end = hs.min(13);
        if end < 13 {
            false
        } else {
            (crc32(&clear[2..13]) & 0xFFFF) as u16 == head_crc
        }
    } else {
        (crc32(&clear[2..hs]) & 0xFFFF) as u16 == head_crc
    };
    let payload = match block_type {
        BLOCK_MARKER => Rar4Payload::Marker,
        BLOCK_MAIN => {
            if hs < 13 {
                return Err(RarError::Truncated("RAR4 main header"));
            }
            Rar4Payload::Main(Rar4MainHeader {
                flags,
                reserved1: le16(clear, 7),
                reserved2: le32(clear, 9),
            })
        }
        BLOCK_FILE => Rar4Payload::File(parse_file_header(clear, flags, hs)?),
        BLOCK_SUBBLOCK => Rar4Payload::Service(parse_file_header(clear, flags, hs)?),
        BLOCK_END => {
            let mut p = 7usize;
            let mut data_crc = None;
            let mut volume_number = None;
            if flags & end_flags::DATACRC != 0 {
                if p + 4 > hs {
                    return Err(RarError::Truncated("RAR4 end DATACRC"));
                }
                data_crc = Some(le32(clear, p));
                p += 4;
            }
            if flags & end_flags::VOLNUMBER != 0 {
                if p + 2 > hs {
                    return Err(RarError::Truncated("RAR4 end VOLNUMBER"));
                }
                volume_number = Some(le16(clear, p));
            }
            Rar4Payload::End(Rar4EndHeader {
                flags,
                data_crc,
                volume_number,
            })
        }
        BLOCK_COMMENT => {
            if hs < 11 {
                Rar4Payload::Unknown
            } else {
                Rar4Payload::OldComment {
                    unp_size: le16(clear, 7),
                    unp_ver: clear[9],
                    method: clear[10],
                    crc16: le16(clear, 11),
                }
            }
        }
        BLOCK_OLD_RR => {
            if hs < 26 {
                Rar4Payload::Unknown
            } else {
                Rar4Payload::OldRecovery {
                    version: clear[11],
                    rec_sectors: le16(clear, 12),
                    total_blocks: le32(clear, 14),
                }
            }
        }
        BLOCK_OLD_AUTH | BLOCK_OLD_AUTH2 => Rar4Payload::OldAuth,
        BLOCK_OLD_SUBBLOCK => {
            if hs < 14 {
                Rar4Payload::Unknown
            } else {
                Rar4Payload::OldSubblock {
                    sub_type: le16(clear, 11),
                    level: clear[13],
                }
            }
        }
        _ => Rar4Payload::Unknown,
    };
    let next_offset = data_offset
        .checked_add(if flags & 0x8000 != 0 {
            add_size as u64
        } else {
            0
        })
        .ok_or(RarError::InvalidHeader("RAR4 next offset overflow"))?;
    let _ = encrypted;
    Ok(Rar4Header {
        offset,
        head_crc,
        crc_valid,
        block_type,
        flags,
        head_size,
        add_size,
        data_offset,
        next_offset,
        payload,
    })
}

impl Rar4Archive {
    pub fn open_path<P: AsRef<Path>>(path: P) -> Result<Self> {
        let file = File::open(path)?;
        Self::open(file)
    }

    pub fn open_path_with_password<P: AsRef<Path>>(
        path: P,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        let file = File::open(path)?;
        Self::open_with_password(file, password)
    }

    pub fn open<R: Read + Seek>(reader: R) -> Result<Self> {
        Self::open_with_password(reader, None)
    }

    pub fn open_with_password<R: Read + Seek>(
        mut reader: R,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        let file_len = reader.seek(SeekFrom::End(0))?;
        if file_len < 7 {
            return Err(RarError::Truncated("archive too small"));
        }
        let probe_len = file_len.min(1024 * 1024) as usize;
        let mut probe = vec![0u8; probe_len];
        reader.seek(SeekFrom::Start(0))?;
        reader.read_exact(&mut probe)?;
        let sig_offset = find_rar4_signature(&probe).ok_or(RarError::InvalidSignature)? as u64;
        let mut offset = sig_offset + RAR4_MAGIC.len() as u64;
        let mut headers = Vec::new();
        let mut main_flags = 0u16;
        let mut has_encrypted_headers = false;
        let mut headers_decrypted = false;
        let mut header_keys: Option<Rar4Keys> = None;
        let mut cached_header_keys: Option<([u8; 8], Rar4Keys)> = None;
        let mut count = 0usize;
        while offset < file_len {
            if count >= 1_000_000 {
                return Err(RarError::LimitExceeded("too many RAR4 headers"));
            }
            let header = if header_keys.is_some() {
                // Encrypted header: 8-byte salt + AES-128-CBC encrypted header.
                if offset + 8 + 16 > file_len {
                    return Err(RarError::Truncated("RAR4 encrypted header"));
                }
                reader.seek(SeekFrom::Start(offset))?;
                let mut salt = [0u8; 8];
                reader.read_exact(&mut salt)?;
                let mut c0 = [0u8; 16];
                reader.read_exact(&mut c0)?;
                let keys = match &cached_header_keys {
                    Some((cached_salt, keys)) if *cached_salt == salt => keys.clone(),
                    _ => {
                        let keys = Rar4Keys::derive(password.unwrap_or(&[]), Some(&salt))?;
                        cached_header_keys = Some((salt, keys.clone()));
                        keys
                    }
                };
                let aes = Aes128::new(&keys.key);
                let mut p0 = c0;
                aes.decrypt_block(&mut p0);
                for i in 0..16 {
                    p0[i] ^= keys.iv[i];
                }
                let head_size = le16(&p0, 5) as usize;
                if !(7..=0x10000).contains(&head_size) {
                    return Err(RarError::InvalidHeader("RAR4 encrypted header size"));
                }
                let enc_len = round_up_16(head_size);
                if offset + 8 + enc_len as u64 > file_len {
                    return Err(RarError::Truncated("RAR4 encrypted header body"));
                }
                let mut rest = vec![0u8; enc_len - 16];
                reader.read_exact(&mut rest)?;
                let mut plain = vec![0u8; enc_len];
                plain[..16].copy_from_slice(&p0);
                let mut prev = c0;
                let (chunks, _) = rest.as_chunks::<16>();
                for (i, chunk) in chunks.iter().enumerate() {
                    let mut block = *chunk;
                    let cipher_block = block;
                    aes.decrypt_block(&mut block);
                    for j in 0..16 {
                        block[j] ^= prev[j];
                    }
                    plain[16 + i * 16..32 + i * 16].copy_from_slice(&block);
                    prev = cipher_block;
                }
                let data_offset = offset + 8 + enc_len as u64;
                parse_block(&plain[..head_size], offset, data_offset, true)?
            } else {
                if offset + 7 > file_len {
                    return Err(RarError::Truncated("RAR4 header"));
                }
                reader.seek(SeekFrom::Start(offset))?;
                let mut first = [0u8; 7];
                reader.read_exact(&mut first)?;
                let head_size = le16(&first, 5) as usize;
                if head_size < 7 {
                    return Err(RarError::InvalidHeader("RAR4 header size < 7"));
                }
                if offset + head_size as u64 > file_len {
                    return Err(RarError::Truncated("RAR4 header body"));
                }
                let mut clear = vec![0u8; head_size];
                clear[..7].copy_from_slice(&first);
                if head_size > 7 {
                    reader.read_exact(&mut clear[7..])?;
                }
                let data_offset = offset + head_size as u64;
                parse_block(&clear, offset, data_offset, false)?
            };
            let block_type = header.block_type;
            let next = header.next_offset;
            if let Rar4Payload::Main(m) = &header.payload {
                main_flags = m.flags;
                if m.flags & main_flags::PASSWORD != 0 {
                    has_encrypted_headers = true;
                    if let Some(pw) = password {
                        headers_decrypted = true;
                        header_keys = Some(Rar4Keys::derive(pw, Some(&[0u8; 8]))?);
                    }
                }
            }
            headers.push(header);
            count += 1;
            if block_type == BLOCK_END {
                break;
            }
            if has_encrypted_headers && !headers_decrypted {
                break;
            }
            if next <= offset {
                return Err(RarError::InvalidHeader(
                    "RAR4 header chain does not advance",
                ));
            }
            if next > file_len {
                return Err(RarError::Truncated("RAR4 data area exceeds file"));
            }
            offset = next;
        }
        Ok(Self {
            signature_offset: sig_offset,
            file_len,
            headers,
            main_flags,
            has_encrypted_headers,
            headers_decrypted,
        })
    }

    pub fn headers(&self) -> &[Rar4Header] {
        &self.headers
    }

    pub fn files(&self) -> impl Iterator<Item = &Rar4Header> {
        self.headers.iter().filter(|h| h.file_header().is_some())
    }

    pub fn services(&self) -> impl Iterator<Item = &Rar4Header> {
        self.headers.iter().filter(|h| h.service_header().is_some())
    }

    pub fn main_header(&self) -> Option<&Rar4Header> {
        self.headers.iter().find(|h| h.block_type == BLOCK_MAIN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_name_observed_rar4_archives() {
        // Real RAR 3.x/4.x names from the Greats/Polyfonisk archives.
        let ordinary = b"Polyfonisk musik\\siemens\\V\x94gel\\buchfink.mp3";
        let encoded = [0x01, 0xcc, 0x18, 0xf6, 0x0e];
        assert_eq!(
            decode_rar4_unicode_name(ordinary, &encoded),
            "Polyfonisk musik\\siemens\\Vögel\\buchfink.mp3"
        );
        let ordinary = b"Greats\\Classical Archives - The Greats (MIDI)\\Classical Piano Midis\\Varios - Titulo desconocido\\a_h\\beet52s.mid";
        let encoded = [0x01, 0xcc, 0x4c, 0xed, 0x1e];
        assert_eq!(
            decode_rar4_unicode_name(ordinary, &encoded),
            "Greats\\Classical Archives - The Greats (MIDI)\\Classical Piano Midis\\Varios - Título desconocido\\a_h\\beet52s.mid"
        );
        // Code 1 uses highByte; code 3 with correction uses highByte too.
        assert_eq!(
            decode_rar4_unicode_name(b"AB", &[0x01, 0x40, 0x41, 0x42, 0x43]),
            "ŁBC"
        );
        assert_eq!(
            decode_rar4_unicode_name(b"ABCDE", &[0x01, 0xcc, 0x80, 0x01, 0x44, 0x00]),
            "łŃDDE"
        );
    }
}
