use std::fmt;
use std::io;

/// Errors returned by the RAR parser/decoder.
#[derive(Debug)]
pub enum RarError {
    Io(io::Error),
    InvalidSignature,
    UnsupportedFormat(&'static str),
    Truncated(&'static str),
    InvalidVint(&'static str),
    HeaderCrcMismatch {
        offset: u64,
        expected: u32,
        actual: u32,
    },
    InvalidHeader(&'static str),
    InvalidStream(&'static str),
    InvalidExtra(&'static str),
    InvalidService(&'static str),
    UnsupportedVersion(u64),
    UnsupportedFeature(String),
    LimitExceeded(&'static str),
    PathNotSafe(String),
    PasswordRequired,
    WrongPassword,
    Crypto(&'static str),
    RecoveryFailed(String),
    Locked,
    NoFiles,
    ChecksumMismatch {
        name: String,
        kind: &'static str,
        expected: String,
        actual: String,
    },
}

impl fmt::Display for RarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RarError::Io(e) => write!(f, "I/O error: {e}"),
            RarError::InvalidSignature => write!(f, "invalid RAR signature"),
            RarError::UnsupportedFormat(what) => write!(f, "unsupported format: {what}"),
            RarError::Truncated(what) => write!(f, "truncated data: {what}"),
            RarError::InvalidVint(what) => write!(f, "invalid vint: {what}"),
            RarError::HeaderCrcMismatch {
                offset,
                expected,
                actual,
            } => write!(
                f,
                "header CRC32 mismatch at offset {offset}: stored {expected:08x}, computed {actual:08x}"
            ),
            RarError::InvalidHeader(what) => write!(f, "invalid header: {what}"),
            RarError::InvalidStream(what) => write!(f, "invalid compressed stream: {what}"),
            RarError::InvalidExtra(what) => write!(f, "invalid extra record: {what}"),
            RarError::InvalidService(what) => write!(f, "invalid service data: {what}"),
            RarError::UnsupportedVersion(v) => write!(f, "unsupported format/algorithm version: {v}"),
            RarError::UnsupportedFeature(what) => write!(f, "unsupported feature: {what}"),
            RarError::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            RarError::PathNotSafe(p) => write!(f, "unsafe archive path: {p:?}"),
            RarError::PasswordRequired => write!(f, "password required"),
            RarError::WrongPassword => write!(f, "wrong password or invalid password check value"),
            RarError::Crypto(what) => write!(f, "crypto error: {what}"),
            RarError::RecoveryFailed(what) => write!(f, "recovery failed: {what}"),
            RarError::Locked => write!(f, "archive is locked"),
            RarError::NoFiles => write!(f, "no files matching"),
            RarError::ChecksumMismatch {
                name,
                kind,
                expected,
                actual,
            } => write!(
                f,
                "{kind} mismatch for {name}: expected {expected}, got {actual}"
            ),
        }
    }
}

impl std::error::Error for RarError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RarError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for RarError {
    fn from(value: io::Error) -> Self {
        RarError::Io(value)
    }
}

pub type Result<T> = std::result::Result<T, RarError>;
