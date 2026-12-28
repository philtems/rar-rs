//! Common RAR format types.

use crate::error::{RarError, Result};

/// Signatures and detected archive kind.
pub const RAR14_MAGIC: &[u8] = &[0x52, 0x45, 0x7E, 0x5E];
pub const RAR4_MAGIC: &[u8] = &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];
pub const RAR5_MAGIC: &[u8] = &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
pub const RAR5_REV_MAGIC: &[u8] = &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x52, 0x65, 0x76];

/// Maximum SFX prefix size searched for a signature (1 MiB).
pub const MAX_SFX_SIZE: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Rar13_14,
    Rar4,
    Rar5,
    Rar5Rev,
    Unknown,
}

/// Detect a signature at the beginning of `data`.
pub fn detect_signature(data: &[u8]) -> ArchiveKind {
    if data.starts_with(RAR5_REV_MAGIC) {
        ArchiveKind::Rar5Rev
    } else if data.starts_with(RAR5_MAGIC) {
        ArchiveKind::Rar5
    } else if data.starts_with(RAR4_MAGIC) {
        ArchiveKind::Rar4
    } else if data.starts_with(RAR14_MAGIC) {
        ArchiveKind::Rar13_14
    } else {
        ArchiveKind::Unknown
    }
}

/// Find the RAR5 signature within the SFX search window.
pub fn find_rar5_signature(data: &[u8]) -> Option<usize> {
    let limit = data.len().min(MAX_SFX_SIZE);
    data[..limit]
        .windows(RAR5_MAGIC.len())
        .position(|w| w == RAR5_MAGIC)
}

/// Find the RAR4 signature within the SFX search window.
pub fn find_rar4_signature(data: &[u8]) -> Option<usize> {
    let limit = data.len().min(MAX_SFX_SIZE);
    data[..limit]
        .windows(RAR4_MAGIC.len())
        .position(|w| w == RAR4_MAGIC)
}

/// Compression method (0 = store, 1..5 = effort levels for the same codec).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionMethod {
    Store,
    Fastest,
    Fast,
    Normal,
    Good,
    Best,
}

impl CompressionMethod {
    pub fn from_code(code: u64) -> Result<Self> {
        Ok(match code {
            0 => Self::Store,
            1 => Self::Fastest,
            2 => Self::Fast,
            3 => Self::Normal,
            4 => Self::Good,
            5 => Self::Best,
            _ => return Err(RarError::InvalidHeader("invalid compression method")),
        })
    }

    pub fn code(self) -> u8 {
        match self {
            Self::Store => 0,
            Self::Fastest => 1,
            Self::Fast => 2,
            Self::Normal => 3,
            Self::Good => 4,
            Self::Best => 5,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Fastest => "fastest",
            Self::Fast => "fast",
            Self::Normal => "normal",
            Self::Good => "good",
            Self::Best => "best",
        }
    }
}

/// Compression algorithm version: 0 = RAR 5.0+ (Unpack50), 1 = RAR 7.0+ (Unpack70).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmVersion {
    Unpack50,
    Unpack70,
}

/// Decoded RAR5/RAR7 `Compression information` vint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionInfo {
    pub raw: u64,
    /// Version stored in bits 0..5 (0 or 1; other values unsupported).
    pub version: u64,
    pub solid: bool,
    pub method: CompressionMethod,
    pub dictionary_power: u8,
    pub dictionary_fraction: u8,
    pub rar5_compat: bool,
    /// Effective dictionary size in bytes.
    pub dictionary_size: u64,
    /// Effective algorithm (accounts for rar5_compat).
    pub algorithm: AlgorithmVersion,
}

impl CompressionInfo {
    pub fn from_raw(raw: u64) -> Result<Self> {
        let version = raw & 0x3F;
        let solid = (raw & 0x40) != 0;
        let method = CompressionMethod::from_code((raw >> 7) & 0x7)?;
        let rar5_compat = version == 1 && (raw & 0x10_0000) != 0;

        let algorithm = match version {
            0 => AlgorithmVersion::Unpack50,
            1 => {
                if rar5_compat {
                    AlgorithmVersion::Unpack50
                } else {
                    AlgorithmVersion::Unpack70
                }
            }
            other => return Err(RarError::UnsupportedVersion(other)),
        };

        let (dictionary_power, dictionary_fraction, dictionary_size) = if version == 1 {
            let power = ((raw >> 10) & 0x1F) as u8;
            let fraction = ((raw >> 15) & 0x1F) as u8;
            let base = 131_072u64
                .checked_shl(power as u32)
                .ok_or(RarError::InvalidHeader("dictionary power overflow"))?;
            let size = base + (base / 32) * fraction as u64;
            (power, fraction, size)
        } else {
            let power = ((raw >> 10) & 0x0F) as u8;
            let base = 131_072u64
                .checked_shl(power as u32)
                .ok_or(RarError::InvalidHeader("dictionary power overflow"))?;
            (power, 0, base)
        };

        // RAR7 practical limit and theoretical wire limit for v1: 64 GiB accepted.
        if dictionary_size > 0x10_0000_0000 {
            return Err(RarError::UnsupportedVersion(version));
        }

        Ok(Self {
            raw,
            version,
            solid,
            method,
            dictionary_power,
            dictionary_fraction,
            rar5_compat,
            dictionary_size,
            algorithm,
        })
    }
}

/// RAR5 host OS values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    Windows,
    Unix,
    Other(u64),
}

impl From<u64> for HostOs {
    fn from(value: u64) -> Self {
        match value {
            0 => Self::Windows,
            1 => Self::Unix,
            other => Self::Other(other),
        }
    }
}

impl HostOs {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "Windows",
            Self::Unix => "Unix",
            Self::Other(_) => "Other",
        }
    }
}

/// Hash algorithm used by a RAR5 file/service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileHash {
    Crc32(u32),
    Blake2sp([u8; 32]),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_info_v0() {
        // 0x180: method 3, dict power 0 => 128 KiB
        let ci = CompressionInfo::from_raw(0x180).unwrap();
        assert_eq!(ci.version, 0);
        assert!(!ci.solid);
        assert_eq!(ci.method, CompressionMethod::Normal);
        assert_eq!(ci.dictionary_size, 131_072);
        assert_eq!(ci.algorithm, AlgorithmVersion::Unpack50);
    }

    #[test]
    fn compression_info_v0_4m() {
        // 0x1680: method 5, dict power 5 => 4 MiB
        let ci = CompressionInfo::from_raw(0x1680).unwrap();
        assert_eq!(ci.method, CompressionMethod::Best);
        assert_eq!(ci.method.code(), 5);
        assert_eq!(ci.dictionary_size, 4 * 1024 * 1024);
    }

    #[test]
    fn compression_info_solid() {
        // 0xEC0 = 0xE80 + 0x40: solid, method 5, dict 1 MiB
        let ci = CompressionInfo::from_raw(0xEC0).unwrap();
        assert!(ci.solid);
        assert_eq!(ci.method, CompressionMethod::Best);
        assert_eq!(ci.dictionary_size, 1024 * 1024);
    }

    #[test]
    fn compression_info_v1_fraction_and_compat() {
        // version=1, method=5, power=15 (4 GiB), fraction=16 (5 GiB)
        let raw = 1u64 | (5 << 7) | (15 << 10) | (16 << 15);
        let ci = CompressionInfo::from_raw(raw).unwrap();
        assert_eq!(ci.version, 1);
        assert_eq!(ci.algorithm, AlgorithmVersion::Unpack70);
        assert_eq!(
            ci.dictionary_size,
            4 * 1024 * 1024 * 1024 + (4 * 1024 * 1024 * 1024 / 32) * 16
        );

        let raw_compat = raw | (1 << 20);
        let ci2 = CompressionInfo::from_raw(raw_compat).unwrap();
        assert_eq!(ci2.algorithm, AlgorithmVersion::Unpack50);
    }

    #[test]
    fn signature_detection() {
        assert_eq!(detect_signature(RAR5_MAGIC), ArchiveKind::Rar5);
        assert_eq!(detect_signature(RAR4_MAGIC), ArchiveKind::Rar4);
        assert_eq!(detect_signature(RAR5_REV_MAGIC), ArchiveKind::Rar5Rev);
        assert_eq!(detect_signature(RAR14_MAGIC), ArchiveKind::Rar13_14);
        assert_eq!(detect_signature(b"nope"), ArchiveKind::Unknown);
    }
}
