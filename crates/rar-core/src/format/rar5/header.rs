//! RAR5/RAR7 header parsing.

use std::io::{Read, Seek, SeekFrom};

use super::extra::{
    parse_file_extra, parse_main_extra, take_u16_pub, FileExtraRecord, MainExtraRecord,
};
use super::vint::{read_vint, read_vint_stream};
use crate::crypto::crc::crc32;
use crate::error::{RarError, Result};
use crate::format::types::{CompressionInfo, HostOs};

pub const MAX_HEADER_SIZE: u64 = 2 * 1024 * 1024; // 3-byte vint max

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderType {
    Main,
    File,
    Service,
    ArchiveEncryption,
    EndOfArchive,
    Unknown(u64),
}

impl HeaderType {
    pub fn from_code(code: u64) -> Self {
        match code {
            1 => Self::Main,
            2 => Self::File,
            3 => Self::Service,
            4 => Self::ArchiveEncryption,
            5 => Self::EndOfArchive,
            other => Self::Unknown(other),
        }
    }

    pub fn code(self) -> Option<u64> {
        match self {
            Self::Main => Some(1),
            Self::File => Some(2),
            Self::Service => Some(3),
            Self::ArchiveEncryption => Some(4),
            Self::EndOfArchive => Some(5),
            Self::Unknown(_) => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Main => "Main archive header",
            Self::File => "File header",
            Self::Service => "Service header",
            Self::ArchiveEncryption => "Archive encryption header",
            Self::EndOfArchive => "End of archive header",
            Self::Unknown(_) => "Unknown header",
        }
    }
}

/// Common header flags.
pub mod header_flags {
    pub const EXTRA_AREA: u64 = 0x0001;
    pub const DATA_AREA: u64 = 0x0002;
    pub const SKIP_IF_UNKNOWN: u64 = 0x0004;
    pub const DATA_CONTINUES_FROM_PREVIOUS: u64 = 0x0008;
    pub const DATA_CONTINUES_IN_NEXT: u64 = 0x0010;
    pub const DEPENDS_ON_PRECEDING_FILE: u64 = 0x0020;
    pub const PRESERVE_CHILD: u64 = 0x0040;
}

/// Main archive flags.
pub mod archive_flags {
    pub const VOLUME: u64 = 0x0001;
    pub const VOLUME_NUMBER_PRESENT: u64 = 0x0002;
    pub const SOLID: u64 = 0x0004;
    pub const RECOVERY_RECORD: u64 = 0x0008;
    pub const LOCKED: u64 = 0x0010;
}

/// File flags.
pub mod file_flags {
    pub const DIRECTORY: u64 = 0x0001;
    pub const MTIME_PRESENT: u64 = 0x0002;
    pub const DATA_CRC32_PRESENT: u64 = 0x0004;
    pub const UNPACKED_SIZE_UNKNOWN: u64 = 0x0008;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEncryptionHeader {
    pub version: u64,
    pub flags: u64,
    pub kdf_count: u8,
    pub salt: [u8; 16],
    pub check_value: Option<[u8; 12]>,
}

impl ArchiveEncryptionHeader {
    pub const CHECK_VALUE_PRESENT: u64 = 0x0001;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHeader {
    pub file_flags: u64,
    pub unpacked_size: u64,
    pub attributes: u64,
    pub mtime: Option<u32>,
    pub data_crc32: Option<u32>,
    pub compression: CompressionInfo,
    pub host_os: HostOs,
    pub name: String,
    pub extra_records: Vec<FileExtraRecord>,
}

impl FileHeader {
    pub fn is_directory(&self) -> bool {
        self.file_flags & file_flags::DIRECTORY != 0
    }

    pub fn unpacked_size_unknown(&self) -> bool {
        self.file_flags & file_flags::UNPACKED_SIZE_UNKNOWN != 0
    }

    pub fn encryption(&self) -> Option<&super::extra::FileEncryption> {
        self.extra_records.iter().find_map(|r| match r {
            FileExtraRecord::Encryption(e) => Some(e),
            _ => None,
        })
    }

    pub fn file_hash(&self) -> Option<&super::extra::FileHashRecord> {
        self.extra_records.iter().find_map(|r| match r {
            FileExtraRecord::Hash(h) => Some(h),
            _ => None,
        })
    }

    pub fn file_time(&self) -> Option<&super::extra::FileTimeRecord> {
        self.extra_records.iter().find_map(|r| match r {
            FileExtraRecord::Time(t) => Some(t),
            _ => None,
        })
    }

    pub fn redirection(&self) -> Option<&super::extra::Redirection> {
        self.extra_records.iter().find_map(|r| match r {
            FileExtraRecord::Redirection(r) => Some(r),
            _ => None,
        })
    }

    pub fn unix_owner(&self) -> Option<&super::extra::UnixOwner> {
        self.extra_records.iter().find_map(|r| match r {
            FileExtraRecord::UnixOwner(o) => Some(o),
            _ => None,
        })
    }

    pub fn service_data(&self) -> Option<&[u8]> {
        self.extra_records.iter().find_map(|r| match r {
            FileExtraRecord::ServiceData(d) => Some(d.as_slice()),
            _ => None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderPayload {
    Main {
        archive_flags: u64,
        volume_number: Option<u64>,
        extra_records: Vec<MainExtraRecord>,
    },
    File {
        file: FileHeader,
    },
    Service {
        service: FileHeader,
    },
    ArchiveEncryption(ArchiveEncryptionHeader),
    EndOfArchive {
        flags: u64,
    },
    Unknown {
        raw: Vec<u8>,
    },
}

impl HeaderPayload {
    pub fn main(&self) -> Option<(u64, Option<u64>, &[MainExtraRecord])> {
        match self {
            HeaderPayload::Main {
                archive_flags,
                volume_number,
                extra_records,
            } => Some((*archive_flags, *volume_number, extra_records)),
            _ => None,
        }
    }

    pub fn file(&self) -> Option<&FileHeader> {
        match self {
            HeaderPayload::File { file } => Some(file),
            _ => None,
        }
    }

    pub fn service(&self) -> Option<&FileHeader> {
        match self {
            HeaderPayload::Service { service } => Some(service),
            _ => None,
        }
    }

    pub fn encryption(&self) -> Option<&ArchiveEncryptionHeader> {
        match self {
            HeaderPayload::ArchiveEncryption(e) => Some(e),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rar5Header {
    /// Offset of the Header CRC32 field in the archive.
    pub offset: u64,
    pub crc32: u32,
    /// Value of the Header size vint (bytes from type through end of extra).
    pub header_size: u64,
    pub header_type: HeaderType,
    pub flags: u64,
    pub extra_size: u64,
    pub data_size: u64,
    pub payload: HeaderPayload,
    /// Offset of the data area (end of header).
    pub data_offset: u64,
    /// Offset of the next header (data_offset + data_size).
    pub next_offset: u64,
    /// Total bytes occupied by this header from `offset` through data_offset.
    pub total_header_len: u64,
}

impl Rar5Header {
    pub fn file_header(&self) -> Option<&FileHeader> {
        self.payload.file()
    }

    pub fn service_header(&self) -> Option<&FileHeader> {
        self.payload.service()
    }

    pub fn main_header(&self) -> Option<(u64, Option<u64>, &[MainExtraRecord])> {
        self.payload.main()
    }
}

fn vint_slice(data: &[u8], pos: &mut usize, what: &'static str) -> Result<u64> {
    read_vint(data, pos).map_err(|e| match e {
        RarError::Truncated(_) => RarError::Truncated(what),
        other => other,
    })
}

fn take<'a>(data: &'a [u8], pos: &mut usize, n: usize, what: &'static str) -> Result<&'a [u8]> {
    let end = pos.checked_add(n).ok_or(RarError::Truncated(what))?;
    if end > data.len() {
        return Err(RarError::Truncated(what));
    }
    let s = &data[*pos..end];
    *pos = end;
    Ok(s)
}

fn read_u32_slice(data: &[u8], pos: &mut usize, what: &'static str) -> Result<u32> {
    let s = take(data, pos, 4, what)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn parse_file_specific(specific: &[u8], extra: &[u8]) -> Result<FileHeader> {
    let mut p = 0usize;
    let file_flags = vint_slice(specific, &mut p, "file flags")?;
    let unpacked_size = vint_slice(specific, &mut p, "unpacked size")?;
    let attributes = vint_slice(specific, &mut p, "attributes")?;
    let mtime = if file_flags & file_flags::MTIME_PRESENT != 0 {
        Some(read_u32_slice(specific, &mut p, "mtime")?)
    } else {
        None
    };
    let data_crc32 = if file_flags & file_flags::DATA_CRC32_PRESENT != 0 {
        Some(read_u32_slice(specific, &mut p, "data crc32")?)
    } else {
        None
    };
    let ci_raw = vint_slice(specific, &mut p, "compression info")?;
    let compression = CompressionInfo::from_raw(ci_raw)?;
    let host_os_raw = vint_slice(specific, &mut p, "host os")?;
    let host_os = HostOs::from(host_os_raw);
    let name_len = vint_slice(specific, &mut p, "name length")?;
    let name_len =
        usize::try_from(name_len).map_err(|_| RarError::InvalidHeader("name length overflow"))?;
    let name_bytes = take(specific, &mut p, name_len, "name")?;
    let name = String::from_utf8_lossy(name_bytes).into_owned();
    let extra_records = parse_file_extra(extra)?;
    Ok(FileHeader {
        file_flags,
        unpacked_size,
        attributes,
        mtime,
        data_crc32,
        compression,
        host_os,
        name,
        extra_records,
    })
}

fn parse_main_specific(
    specific: &[u8],
    extra: &[u8],
) -> Result<(u64, Option<u64>, Vec<MainExtraRecord>)> {
    let mut p = 0usize;
    let archive_flags = vint_slice(specific, &mut p, "archive flags")?;
    let volume_number = if archive_flags & archive_flags::VOLUME_NUMBER_PRESENT != 0 {
        Some(vint_slice(specific, &mut p, "volume number")?)
    } else {
        None
    };
    let records = parse_main_extra(extra)?;
    Ok((archive_flags, volume_number, records))
}

fn parse_encryption_specific(specific: &[u8]) -> Result<ArchiveEncryptionHeader> {
    let mut p = 0usize;
    let version = vint_slice(specific, &mut p, "encryption version")?;
    let flags = vint_slice(specific, &mut p, "encryption flags")?;
    let kdf_count = take(specific, &mut p, 1, "kdf count")?[0];
    let salt = take(specific, &mut p, 16, "encryption salt")?;
    let mut salt_arr = [0u8; 16];
    salt_arr.copy_from_slice(salt);
    let check_value = if flags & ArchiveEncryptionHeader::CHECK_VALUE_PRESENT != 0 {
        let c = take(specific, &mut p, 12, "encryption check value")?;
        let mut arr = [0u8; 12];
        arr.copy_from_slice(c);
        Some(arr)
    } else {
        None
    };
    if p != specific.len() {
        return Err(RarError::InvalidHeader("trailing encryption header bytes"));
    }
    Ok(ArchiveEncryptionHeader {
        version,
        flags,
        kdf_count,
        salt: salt_arr,
        check_value,
    })
}

struct HeaderFields {
    header_type: HeaderType,
    flags: u64,
    extra_size: u64,
    data_size: u64,
    payload: HeaderPayload,
}

fn parse_header_body(data: &[u8]) -> Result<HeaderFields> {
    let mut p = 0usize;
    let type_code = vint_slice(data, &mut p, "header type")?;
    let header_type = HeaderType::from_code(type_code);
    let flags = vint_slice(data, &mut p, "header flags")?;
    let extra_size = if flags & header_flags::EXTRA_AREA != 0 {
        vint_slice(data, &mut p, "extra area size")?
    } else {
        0
    };
    let data_size = if flags & header_flags::DATA_AREA != 0 {
        vint_slice(data, &mut p, "data size")?
    } else {
        0
    };
    let extra_size_usize =
        usize::try_from(extra_size).map_err(|_| RarError::InvalidHeader("extra size overflow"))?;
    if extra_size_usize > data.len().saturating_sub(p) {
        return Err(RarError::InvalidHeader("extra area exceeds header"));
    }
    let specific_end = data.len() - extra_size_usize;
    let specific = &data[p..specific_end];
    let extra = &data[specific_end..];

    let payload = match header_type {
        HeaderType::Main => {
            let (archive_flags, volume_number, extra_records) =
                parse_main_specific(specific, extra)?;
            HeaderPayload::Main {
                archive_flags,
                volume_number,
                extra_records,
            }
        }
        HeaderType::File => {
            let file = parse_file_specific(specific, extra)?;
            HeaderPayload::File { file }
        }
        HeaderType::Service => {
            let service = parse_file_specific(specific, extra)?;
            HeaderPayload::Service { service }
        }
        HeaderType::ArchiveEncryption => {
            if extra_size != 0 || data_size != 0 {
                return Err(RarError::InvalidHeader("encryption header with extra/data"));
            }
            let enc = parse_encryption_specific(specific)?;
            HeaderPayload::ArchiveEncryption(enc)
        }
        HeaderType::EndOfArchive => {
            let mut q = 0usize;
            let end_flags = vint_slice(specific, &mut q, "end flags")?;
            HeaderPayload::EndOfArchive { flags: end_flags }
        }
        HeaderType::Unknown(_) => HeaderPayload::Unknown {
            raw: specific.to_vec(),
        },
    };
    Ok(HeaderFields {
        header_type,
        flags,
        extra_size,
        data_size,
        payload,
    })
}

/// Read and parse one RAR5 header at `offset`.
pub fn read_header<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    file_len: u64,
) -> Result<Rar5Header> {
    if offset.checked_add(4).is_none_or(|e| e > file_len) {
        return Err(RarError::Truncated("header crc"));
    }
    reader.seek(SeekFrom::Start(offset))?;
    let mut crc_bytes = [0u8; 4];
    reader.read_exact(&mut crc_bytes)?;
    let stored_crc = u32::from_le_bytes(crc_bytes);

    let (header_size, size_raw) = read_vint_stream(reader)?;
    if size_raw.len() > 3 {
        return Err(RarError::LimitExceeded(
            "RAR5 header size vint longer than 3 bytes",
        ));
    }
    if header_size > MAX_HEADER_SIZE {
        return Err(RarError::LimitExceeded("RAR5 header size > 2 MiB"));
    }
    let header_size_usize = usize::try_from(header_size)
        .map_err(|_| RarError::InvalidHeader("header size overflow"))?;
    let hdr_start = offset + 4 + size_raw.len() as u64;
    let end = hdr_start
        .checked_add(header_size)
        .ok_or(RarError::InvalidHeader("header end overflow"))?;
    if end > file_len {
        return Err(RarError::Truncated("RAR5 header body"));
    }

    let mut header_bytes = vec![0u8; header_size_usize];
    reader.read_exact(&mut header_bytes)?;

    // Header CRC covers the Header size vint bytes and everything up to end extra.
    let mut crc_input = Vec::with_capacity(size_raw.len() + header_bytes.len());
    crc_input.extend_from_slice(&size_raw);
    crc_input.extend_from_slice(&header_bytes);
    let calc_crc = crc32(&crc_input);
    if calc_crc != stored_crc {
        return Err(RarError::HeaderCrcMismatch {
            offset,
            expected: stored_crc,
            actual: calc_crc,
        });
    }

    let fields = parse_header_body(&header_bytes)?;
    let HeaderFields {
        header_type,
        flags,
        extra_size,
        data_size,
        payload,
    } = fields;

    let data_offset = end;
    let next_offset = data_offset
        .checked_add(data_size)
        .ok_or(RarError::InvalidHeader("next header offset overflow"))?;
    let total_header_len = data_offset - offset;

    Ok(Rar5Header {
        offset,
        crc32: stored_crc,
        header_size,
        header_type,
        flags,
        extra_size,
        data_size,
        payload,
        data_offset,
        next_offset,
        total_header_len,
    })
}

/// Parse a complete plaintext RAR5 header (CRC32, size vint, body) from a
/// buffer. `offset` is the archive offset of the header start and
/// `header_area_len` is the number of archive bytes occupied by the header
/// before its data area (including IV and padding for encrypted headers).
pub fn parse_header_clear(clear: &[u8], offset: u64, header_area_len: u64) -> Result<Rar5Header> {
    if clear.len() < 5 {
        return Err(RarError::Truncated("header crc"));
    }
    let stored_crc = u32::from_le_bytes([clear[0], clear[1], clear[2], clear[3]]);
    let mut pos = 4usize;
    let header_size = read_vint(clear, &mut pos)?;
    let size_raw_len = pos - 4;
    if size_raw_len > 3 {
        return Err(RarError::LimitExceeded(
            "RAR5 header size vint longer than 3 bytes",
        ));
    }
    if header_size > MAX_HEADER_SIZE {
        return Err(RarError::LimitExceeded("RAR5 header size > 2 MiB"));
    }
    let header_size_usize = usize::try_from(header_size)
        .map_err(|_| RarError::InvalidHeader("header size overflow"))?;
    let actual_end = pos
        .checked_add(header_size_usize)
        .ok_or(RarError::InvalidHeader("header end overflow"))?;
    if actual_end > clear.len() {
        return Err(RarError::Truncated("RAR5 header body"));
    }
    let calc_crc = crc32(&clear[4..actual_end]);
    if calc_crc != stored_crc {
        return Err(RarError::HeaderCrcMismatch {
            offset,
            expected: stored_crc,
            actual: calc_crc,
        });
    }
    let fields = parse_header_body(&clear[pos..actual_end])?;
    let data_offset = offset
        .checked_add(header_area_len)
        .ok_or(RarError::InvalidHeader("header end overflow"))?;
    let next_offset = data_offset
        .checked_add(fields.data_size)
        .ok_or(RarError::InvalidHeader("next header offset overflow"))?;
    Ok(Rar5Header {
        offset,
        crc32: stored_crc,
        header_size,
        header_type: fields.header_type,
        flags: fields.flags,
        extra_size: fields.extra_size,
        data_size: fields.data_size,
        payload: fields.payload,
        data_offset,
        next_offset,
        total_header_len: header_area_len,
    })
}

// Keep take_u16_pub referenced so extra helpers remain available for future services.
#[allow(dead_code)]
fn _assert_take_u16() {
    let mut p = 0usize;
    let _ = take_u16_pub(&[0u8; 2], &mut p, "u16");
}
