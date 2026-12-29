#![forbid(unsafe_code)]
//! Pure Rust implementation of the RAR archive format.
//!
//! Current milestone: RAR5/RAR7 container parsing (headers, extra records,
//! services, recovery record headers, `.rev` headers) with strict bounds and
//! CRC checks. Compression codecs and RAR4 are planned next (see docs/12).

/// Crate/package version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Project author.
pub const AUTHOR: &str = "Philippe TEMESI";
/// Publication year.
pub const YEAR: &str = "2026";
/// Project website.
pub const WEBSITE: &str = "https://www.tems.be";

pub mod archive;
pub mod archive_ops;
pub mod codec;
pub mod crypto;
pub mod encode;
pub mod error;
pub mod extract;
pub mod format;
pub mod profile;
pub mod progress;
pub mod rar13_extract;
pub mod rar4_extract;
pub mod rar4_recovery;
pub mod recovery;
pub mod volume;

pub use archive::*;
pub use archive_ops::*;
pub use encode::*;
pub use error::{RarError, Result};
pub use extract::*;
pub use format::rar13::{Rar13Archive, Rar13Member};
pub use format::rar4::{Rar4Archive, Rar4FileHeader, Rar4Header, Rar4Payload};
pub use format::rar5::*;
pub use format::types::*;
pub use profile::ProfileStats;
pub use progress::{Progress, ProgressCallback};
pub use rar13_extract::*;
pub use rar4_extract::*;
pub use rar4_recovery::*;
pub use recovery::*;
pub use volume::*;
