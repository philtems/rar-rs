//! RAR5 extra area records (main header and file/service headers).

use super::vint::read_vint;
use crate::error::{RarError, Result};

/// Split an extra area into (record_type, payload_bytes) pairs.
///
/// Record `size` counts bytes from the type field through the end of record.
pub fn split_extra(extra: &[u8]) -> Result<Vec<(u64, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < extra.len() {
        let size_start = pos;
        let size = read_vint(extra, &mut pos)?;
        let type_start = pos;
        let typ = read_vint(extra, &mut pos)?;
        let payload_len = size
            .checked_sub((pos - type_start) as u64)
            .ok_or(RarError::InvalidExtra("record size smaller than type"))?;
        let payload_len = usize::try_from(payload_len)
            .map_err(|_| RarError::InvalidExtra("payload size overflow"))?;
        let end = pos
            .checked_add(payload_len)
            .ok_or(RarError::InvalidExtra("record end overflow"))?;
        if end > extra.len() || end < type_start || size_start > type_start {
            return Err(RarError::InvalidExtra("record exceeds extra area"));
        }
        out.push((typ, extra[pos..end].to_vec()));
        pos = end;
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MainExtraRecord {
    Locator {
        flags: u64,
        quick_open_offset: Option<u64>,
        recovery_record_offset: Option<u64>,
    },
    Metadata {
        flags: u64,
        name: Option<String>,
        time_raw: Option<u64>,
        time_bytes: Option<u8>,
    },
    Unknown {
        type_id: u64,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEncryption {
    pub version: u64,
    pub flags: u64,
    pub kdf_count: u8,
    pub salt: [u8; 16],
    pub iv: [u8; 16],
    pub check_value: Option<[u8; 12]>,
}

impl FileEncryption {
    pub const CHECK_VALUE_PRESENT: u64 = 0x0001;
    pub const TWEAKED_CHECKSUMS: u64 = 0x0002;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHashRecord {
    pub hash_type: u64,
    pub digest: Vec<u8>,
}

impl FileHashRecord {
    /// Returns the BLAKE2sp digest if this is a type-0 32-byte record.
    pub fn as_blake2sp(&self) -> Option<[u8; 32]> {
        if self.hash_type == 0 && self.digest.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&self.digest);
            Some(out)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTimeRecord {
    pub flags: u64,
    pub mtime: Option<u64>,
    pub ctime: Option<u64>,
    pub atime: Option<u64>,
    pub mtime_ns: Option<u32>,
    pub ctime_ns: Option<u32>,
    pub atime_ns: Option<u32>,
}

impl FileTimeRecord {
    pub const UNIX_TIME: u64 = 0x0001;
    pub const MTIME_PRESENT: u64 = 0x0002;
    pub const CTIME_PRESENT: u64 = 0x0004;
    pub const ATIME_PRESENT: u64 = 0x0008;
    pub const UNIX_NANOSECONDS: u64 = 0x0010;

    pub fn is_unix(&self) -> bool {
        self.flags & Self::UNIX_TIME != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirection {
    pub redir_type: u64,
    pub flags: u64,
    pub target: String,
}

impl Redirection {
    pub const TARGET_IS_DIRECTORY: u64 = 0x0001;
    pub const TYPE_UNIX_SYMLINK: u64 = 1;
    pub const TYPE_WINDOWS_SYMLINK: u64 = 2;
    pub const TYPE_WINDOWS_JUNCTION: u64 = 3;
    pub const TYPE_HARD_LINK: u64 = 4;
    pub const TYPE_FILE_COPY: u64 = 5;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixOwner {
    pub flags: u64,
    pub user_name: Option<Vec<u8>>,
    pub group_name: Option<Vec<u8>>,
    pub uid: Option<u64>,
    pub gid: Option<u64>,
}

impl UnixOwner {
    pub const USER_NAME: u64 = 0x0001;
    pub const GROUP_NAME: u64 = 0x0002;
    pub const UID: u64 = 0x0004;
    pub const GID: u64 = 0x0008;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileExtraRecord {
    Encryption(FileEncryption),
    Hash(FileHashRecord),
    Time(FileTimeRecord),
    Version { flags: u64, version: u64 },
    Redirection(Redirection),
    UnixOwner(UnixOwner),
    ServiceData(Vec<u8>),
    Unknown { type_id: u64, data: Vec<u8> },
}

fn take<'a>(data: &'a [u8], pos: &mut usize, n: usize, what: &'static str) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(n)
        .ok_or(RarError::InvalidExtra("offset overflow"))?;
    if end > data.len() {
        return Err(RarError::Truncated(what));
    }
    let s = &data[*pos..end];
    *pos = end;
    Ok(s)
}

fn take_u32(data: &[u8], pos: &mut usize, what: &'static str) -> Result<u32> {
    let s = take(data, pos, 4, what)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn take_u64(data: &[u8], pos: &mut usize, what: &'static str) -> Result<u64> {
    let s = take(data, pos, 8, what)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn take_u16(data: &[u8], pos: &mut usize, what: &'static str) -> Result<u16> {
    let s = take(data, pos, 2, what)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

/// Parse extra records of the main archive header.
pub fn parse_main_extra(extra: &[u8]) -> Result<Vec<MainExtraRecord>> {
    let mut out = Vec::new();
    for (typ, data) in split_extra(extra)? {
        let rec = match typ {
            0x01 => {
                let mut p = 0usize;
                let flags = read_vint(&data, &mut p)?;
                let quick_open_offset = if flags & 0x0001 != 0 {
                    Some(read_vint(&data, &mut p)?)
                } else {
                    None
                };
                let recovery_record_offset = if flags & 0x0002 != 0 {
                    Some(read_vint(&data, &mut p)?)
                } else {
                    None
                };
                if p != data.len() {
                    return Err(RarError::InvalidExtra("trailing locator bytes"));
                }
                MainExtraRecord::Locator {
                    flags,
                    quick_open_offset,
                    recovery_record_offset,
                }
            }
            0x02 => {
                let mut p = 0usize;
                let flags = read_vint(&data, &mut p)?;
                let name = if flags & 0x0001 != 0 {
                    let n = read_vint(&data, &mut p)?;
                    let n = usize::try_from(n)
                        .map_err(|_| RarError::InvalidExtra("metadata name too long"))?;
                    let raw = take(&data, &mut p, n, "metadata name")?;
                    let raw = match raw.iter().position(|&b| b == 0) {
                        Some(0) => &[][..],
                        Some(z) => &raw[..z],
                        None => raw,
                    };
                    if raw.is_empty() {
                        None
                    } else {
                        Some(String::from_utf8_lossy(raw).into_owned())
                    }
                } else {
                    None
                };
                let (time_raw, time_bytes) = if flags & 0x0002 != 0 {
                    let is_unix = flags & 0x0004 != 0;
                    let has_ns = flags & 0x0008 != 0;
                    let n = if is_unix && !has_ns { 4 } else { 8 };
                    if n == 4 {
                        (
                            Some(take_u32(&data, &mut p, "metadata time")? as u64),
                            Some(4),
                        )
                    } else {
                        (Some(take_u64(&data, &mut p, "metadata time")?), Some(8))
                    }
                } else {
                    (None, None)
                };
                if p != data.len() {
                    return Err(RarError::InvalidExtra("trailing metadata bytes"));
                }
                MainExtraRecord::Metadata {
                    flags,
                    name,
                    time_raw,
                    time_bytes,
                }
            }
            other => MainExtraRecord::Unknown {
                type_id: other,
                data,
            },
        };
        out.push(rec);
    }
    Ok(out)
}

/// Parse extra records of a file/service header.
pub fn parse_file_extra(extra: &[u8]) -> Result<Vec<FileExtraRecord>> {
    let mut out = Vec::new();
    for (typ, data) in split_extra(extra)? {
        let rec = match typ {
            0x01 => {
                let mut p = 0usize;
                let version = read_vint(&data, &mut p)?;
                let flags = read_vint(&data, &mut p)?;
                let kdf_count = take(&data, &mut p, 1, "encryption kdf")?[0];
                let salt = take(&data, &mut p, 16, "encryption salt")?;
                let iv = take(&data, &mut p, 16, "encryption iv")?;
                let mut salt_arr = [0u8; 16];
                salt_arr.copy_from_slice(salt);
                let mut iv_arr = [0u8; 16];
                iv_arr.copy_from_slice(iv);
                let check_value = if flags & FileEncryption::CHECK_VALUE_PRESENT != 0 {
                    let c = take(&data, &mut p, 12, "encryption check value")?;
                    let mut arr = [0u8; 12];
                    arr.copy_from_slice(c);
                    Some(arr)
                } else {
                    None
                };
                if p != data.len() {
                    return Err(RarError::InvalidExtra("trailing encryption record bytes"));
                }
                FileExtraRecord::Encryption(FileEncryption {
                    version,
                    flags,
                    kdf_count,
                    salt: salt_arr,
                    iv: iv_arr,
                    check_value,
                })
            }
            0x02 => {
                let mut p = 0usize;
                let hash_type = read_vint(&data, &mut p)?;
                let digest = data[p..].to_vec();
                p = data.len();
                let _ = p;
                FileExtraRecord::Hash(FileHashRecord { hash_type, digest })
            }
            0x03 => {
                let mut p = 0usize;
                let flags = read_vint(&data, &mut p)?;
                let unix = flags & FileTimeRecord::UNIX_TIME != 0;
                let time_size = if unix { 4 } else { 8 };
                let read_time = |p: &mut usize| -> Result<u64> {
                    if time_size == 4 {
                        Ok(take_u32(&data, p, "file time")? as u64)
                    } else {
                        take_u64(&data, p, "file time")
                    }
                };
                let mtime = if flags & FileTimeRecord::MTIME_PRESENT != 0 {
                    Some(read_time(&mut p)?)
                } else {
                    None
                };
                let ctime = if flags & FileTimeRecord::CTIME_PRESENT != 0 {
                    Some(read_time(&mut p)?)
                } else {
                    None
                };
                let atime = if flags & FileTimeRecord::ATIME_PRESENT != 0 {
                    Some(read_time(&mut p)?)
                } else {
                    None
                };
                let has_ns = unix && flags & FileTimeRecord::UNIX_NANOSECONDS != 0;
                let read_ns =
                    |p: &mut usize| -> Result<u32> { take_u32(&data, p, "file time nanoseconds") };
                let mtime_ns = if has_ns && flags & FileTimeRecord::MTIME_PRESENT != 0 {
                    Some(read_ns(&mut p)?)
                } else {
                    None
                };
                let ctime_ns = if has_ns && flags & FileTimeRecord::CTIME_PRESENT != 0 {
                    Some(read_ns(&mut p)?)
                } else {
                    None
                };
                let atime_ns = if has_ns && flags & FileTimeRecord::ATIME_PRESENT != 0 {
                    Some(read_ns(&mut p)?)
                } else {
                    None
                };
                if p != data.len() {
                    return Err(RarError::InvalidExtra("trailing file time bytes"));
                }
                FileExtraRecord::Time(FileTimeRecord {
                    flags,
                    mtime,
                    ctime,
                    atime,
                    mtime_ns,
                    ctime_ns,
                    atime_ns,
                })
            }
            0x04 => {
                let mut p = 0usize;
                let flags = read_vint(&data, &mut p)?;
                let version = read_vint(&data, &mut p)?;
                if p != data.len() {
                    return Err(RarError::InvalidExtra("trailing version bytes"));
                }
                FileExtraRecord::Version { flags, version }
            }
            0x05 => {
                let mut p = 0usize;
                let redir_type = read_vint(&data, &mut p)?;
                let flags = read_vint(&data, &mut p)?;
                let n = read_vint(&data, &mut p)?;
                let n = usize::try_from(n)
                    .map_err(|_| RarError::InvalidExtra("redirection name too long"))?;
                let name = take(&data, &mut p, n, "redirection target")?;
                if p != data.len() {
                    return Err(RarError::InvalidExtra("trailing redirection bytes"));
                }
                FileExtraRecord::Redirection(Redirection {
                    redir_type,
                    flags,
                    target: String::from_utf8_lossy(name).into_owned(),
                })
            }
            0x06 => {
                let mut p = 0usize;
                let flags = read_vint(&data, &mut p)?;
                let user_name = if flags & UnixOwner::USER_NAME != 0 {
                    let n = read_vint(&data, &mut p)?;
                    let n = usize::try_from(n)
                        .map_err(|_| RarError::InvalidExtra("owner name too long"))?;
                    Some(take(&data, &mut p, n, "owner user name")?.to_vec())
                } else {
                    None
                };
                let group_name = if flags & UnixOwner::GROUP_NAME != 0 {
                    let n = read_vint(&data, &mut p)?;
                    let n = usize::try_from(n)
                        .map_err(|_| RarError::InvalidExtra("group name too long"))?;
                    Some(take(&data, &mut p, n, "owner group name")?.to_vec())
                } else {
                    None
                };
                let uid = if flags & UnixOwner::UID != 0 {
                    Some(read_vint(&data, &mut p)?)
                } else {
                    None
                };
                let gid = if flags & UnixOwner::GID != 0 {
                    Some(read_vint(&data, &mut p)?)
                } else {
                    None
                };
                if p != data.len() {
                    return Err(RarError::InvalidExtra("trailing unix owner bytes"));
                }
                FileExtraRecord::UnixOwner(UnixOwner {
                    flags,
                    user_name,
                    group_name,
                    uid,
                    gid,
                })
            }
            0x07 => FileExtraRecord::ServiceData(data),
            other => FileExtraRecord::Unknown {
                type_id: other,
                data,
            },
        };
        out.push(rec);
    }
    Ok(out)
}

// This helper is also used by header parsing and rev parsing.
pub(crate) fn take_u16_pub(data: &[u8], pos: &mut usize, what: &'static str) -> Result<u16> {
    take_u16(data, pos, what)
}
