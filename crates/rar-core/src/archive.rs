//! RAR5 archive reader (single volume, plaintext or encrypted headers).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::crypto::aes::{cbc_decrypt, Aes256};
use crate::crypto::crc::crc32;
use crate::crypto::rar5::Rar5Keys;
use crate::error::{RarError, Result};
use crate::format::rar5::extra::FileEncryption;
use crate::format::rar5::header::{
    parse_header_clear, read_header, ArchiveEncryptionHeader, HeaderPayload, HeaderType,
    Rar5Header, MAX_HEADER_SIZE,
};
use crate::format::rar5::service::{parse_quick_open, read_data_area, QuickOpenEntry};
use crate::format::rar5::vint::read_vint;
use crate::format::types::{detect_signature, find_rar5_signature, ArchiveKind, RAR5_MAGIC};

/// A parsed RAR5/RAR7 archive volume (headers only).
#[derive(Debug)]
pub struct Rar5Archive {
    pub signature_offset: u64,
    pub file_len: u64,
    pub headers: Vec<Rar5Header>,
    pub has_encrypted_headers: bool,
    /// True when encrypted headers were successfully decrypted with a password.
    pub headers_decrypted: bool,
}

impl Rar5Archive {
    /// Open and parse all plaintext headers from a file. For archives with
    /// encrypted headers, parsing stops at the type-4 encryption header.
    pub fn open_path<P: AsRef<Path>>(path: P) -> Result<Self> {
        let file = File::open(path)?;
        Self::open(file)
    }

    /// Like [`open_path`], but decrypts `-hp` headers when `password` is given.
    pub fn open_path_with_password<P: AsRef<Path>>(
        path: P,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        let file = File::open(path)?;
        Self::open_with_password(file, password)
    }

    /// Parse all plaintext headers from a seekable reader.
    pub fn open<R: Read + Seek>(reader: R) -> Result<Self> {
        Self::open_with_password(reader, None)
    }

    /// Parse headers from a seekable reader, optionally decrypting encrypted
    /// headers (`-hp`) with `password`.
    pub fn open_with_password<R: Read + Seek>(
        mut reader: R,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        let file_len = reader.seek(SeekFrom::End(0))?;
        if file_len < 8 {
            return Err(RarError::Truncated("archive too small"));
        }
        // Search signature within the first 1 MiB (SFX support).
        let probe_len = file_len.min(1024 * 1024) as usize;
        let mut probe = vec![0u8; probe_len];
        reader.seek(SeekFrom::Start(0))?;
        reader.read_exact(&mut probe)?;
        let sig_offset = match find_rar5_signature(&probe) {
            Some(pos) => pos as u64,
            None => {
                return match detect_signature(&probe) {
                    ArchiveKind::Rar4 => Err(RarError::UnsupportedFormat(
                        "RAR 1.5-4.x (RAR4) support not implemented yet",
                    )),
                    ArchiveKind::Rar13_14 => Err(RarError::UnsupportedFormat(
                        "RAR 1.3-1.4 support not implemented yet",
                    )),
                    ArchiveKind::Rar5Rev => Err(RarError::UnsupportedFormat(
                        "recovery volume .rev, use Rev5Header",
                    )),
                    _ => Err(RarError::InvalidSignature),
                };
            }
        };
        let sig_end = sig_offset + RAR5_MAGIC.len() as u64;
        let mut offset = sig_end;
        let mut headers = Vec::new();
        let mut has_encrypted_headers = false;
        let mut headers_decrypted = false;
        // Hard bound to prevent infinite loops on malformed chains.
        let mut count = 0usize;
        while offset < file_len {
            if count >= 1_000_000 {
                return Err(RarError::LimitExceeded("too many archive headers"));
            }
            let header = read_header(&mut reader, offset, file_len)?;
            let header_type = header.header_type;
            let next = header.next_offset;
            headers.push(header);
            count += 1;
            if matches!(header_type, HeaderType::EndOfArchive) {
                break;
            }
            if matches!(header_type, HeaderType::ArchiveEncryption) {
                has_encrypted_headers = true;
                if let Some(password) = password {
                    let enc_header = headers.last().unwrap();
                    let enc = match &enc_header.payload {
                        HeaderPayload::ArchiveEncryption(e) => e.clone(),
                        _ => return Err(RarError::InvalidHeader("missing encryption payload")),
                    };
                    let keys = derive_archive_keys(&enc, password)?;
                    let mut decrypted =
                        decrypt_encrypted_headers(&mut reader, next, file_len, &keys, count)?;
                    headers.append(&mut decrypted);
                    headers_decrypted = true;
                }
                break;
            }
            if next <= offset {
                return Err(RarError::InvalidHeader("header chain does not advance"));
            }
            if next > file_len {
                return Err(RarError::Truncated("data area exceeds file length"));
            }
            offset = next;
        }
        Ok(Self {
            signature_offset: sig_offset,
            file_len,
            headers,
            has_encrypted_headers,
            headers_decrypted,
        })
    }

    pub fn headers(&self) -> &[Rar5Header] {
        &self.headers
    }

    /// Iterate over file header entries (excluding service headers).
    pub fn files(&self) -> impl Iterator<Item = &Rar5Header> {
        self.headers.iter().filter(|h| h.file_header().is_some())
    }

    /// Iterate over service headers.
    pub fn services(&self) -> impl Iterator<Item = &Rar5Header> {
        self.headers.iter().filter(|h| h.service_header().is_some())
    }

    /// Read and decrypt (if needed) the data area of a service header.
    pub fn service_data<R: Read + Seek>(
        &self,
        header: &Rar5Header,
        reader: &mut R,
        password: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let service = header
            .service_header()
            .ok_or(RarError::InvalidHeader("not a service header"))?;
        let raw = read_data_area(reader, header.data_offset, header.data_size, self.file_len)?;
        if let Some(enc) = service.encryption() {
            if enc.version != 0 {
                return Err(RarError::UnsupportedVersion(enc.version));
            }
            let pw = password.ok_or(RarError::PasswordRequired)?;
            let keys = Rar5Keys::derive(pw, &enc.salt, enc.kdf_count)?;
            if let Some(check) = &enc.check_value {
                keys.verify_check_value(check)?;
            }
            let mut plain = cbc_decrypt(&keys.key, &enc.iv, &raw)?;
            if !service.unpacked_size_unknown() && (service.unpacked_size as usize) <= plain.len() {
                plain.truncate(service.unpacked_size as usize);
            }
            if let Some(expected) = service.data_crc32 {
                let actual = crc32(&plain);
                let actual = if enc.flags & FileEncryption::TWEAKED_CHECKSUMS != 0 {
                    keys.tweak_crc32(actual)
                } else {
                    actual
                };
                if actual != expected {
                    return Err(RarError::ChecksumMismatch {
                        name: service.name.clone(),
                        kind: "CRC32",
                        expected: format!("{expected:08X}"),
                        actual: format!("{actual:08X}"),
                    });
                }
            }
            Ok(plain)
        } else {
            if let Some(expected) = service.data_crc32 {
                let actual = crc32(&raw);
                if actual != expected {
                    return Err(RarError::ChecksumMismatch {
                        name: service.name.clone(),
                        kind: "CRC32",
                        expected: format!("{expected:08X}"),
                        actual: format!("{actual:08X}"),
                    });
                }
            }
            Ok(raw)
        }
    }

    /// Service headers (`ACL`, `STM`) attached to `file` via the
    /// `depends_on_preceding_file` header flag (0x0020).
    pub fn file_attached_services<'a>(&'a self, file: &Rar5Header) -> Vec<&'a Rar5Header> {
        let Some(pos) = self.headers.iter().position(|h| h.offset == file.offset) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for h in self.headers.iter().skip(pos + 1) {
            if h.header_type != HeaderType::Service {
                break;
            }
            if h.flags & 0x0020 == 0 {
                break;
            }
            if h.service_header()
                .is_some_and(|s| s.name == "ACL" || s.name == "STM")
            {
                out.push(h);
            }
        }
        out
    }

    /// Return the UTF-8 stream name stored in a `STM` service's `Service data`
    /// extra record (for example `:Zone.Identifier`).
    pub fn stream_name<'a>(&self, service: &'a Rar5Header) -> Option<&'a str> {
        let h = service.service_header()?;
        if h.name != "STM" {
            return None;
        }
        std::str::from_utf8(h.service_data()?).ok()
    }

    /// Parse the Quick Open (`QO`) service cache, if present.
    pub fn quick_open<R: Read + Seek>(&self, reader: &mut R) -> Result<Vec<QuickOpenEntry>> {
        self.quick_open_with_password(reader, None)
    }

    /// Like [`quick_open`], decrypting the QO service data when needed.
    pub fn quick_open_with_password<R: Read + Seek>(
        &self,
        reader: &mut R,
        password: Option<&[u8]>,
    ) -> Result<Vec<QuickOpenEntry>> {
        let header = self
            .services()
            .find(|h| h.service_header().is_some_and(|s| s.name == "QO"))
            .ok_or(RarError::InvalidService("no QO service"))?;
        let data = self.service_data(header, reader, password)?;
        parse_quick_open(&data)
    }

    /// Return the archive comment (`CMT` service), if present.
    pub fn comment<R: Read + Seek>(&self, reader: &mut R) -> Result<Option<String>> {
        self.comment_with_password(reader, None)
    }

    /// Like [`comment`], decrypting the CMT service data when needed (`-hp`).
    pub fn comment_with_password<R: Read + Seek>(
        &self,
        reader: &mut R,
        password: Option<&[u8]>,
    ) -> Result<Option<String>> {
        let Some(header) = self
            .services()
            .find(|h| h.service_header().is_some_and(|s| s.name == "CMT"))
        else {
            return Ok(None);
        };
        let data = self.service_data(header, reader, password)?;
        let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
        Ok(Some(
            String::from_utf8_lossy(&data[..end]).trim_end().to_string(),
        ))
    }

    /// Return the main archive header, if this archive was parsed far enough.
    pub fn main_header(&self) -> Option<&Rar5Header> {
        self.headers
            .iter()
            .find(|h| h.header_type == HeaderType::Main)
    }
}

fn derive_archive_keys(enc: &ArchiveEncryptionHeader, password: &[u8]) -> Result<Rar5Keys> {
    if enc.version != 0 {
        return Err(RarError::UnsupportedVersion(enc.version));
    }
    // Only the check-value flag is defined for the archive encryption header.
    let keys = Rar5Keys::derive(password, &enc.salt, enc.kdf_count)?;
    if let Some(check) = &enc.check_value {
        keys.verify_check_value(check)?;
    }
    Ok(keys)
}

fn decrypt_encrypted_headers<R: Read + Seek>(
    reader: &mut R,
    mut offset: u64,
    file_len: u64,
    keys: &Rar5Keys,
    mut count: usize,
) -> Result<Vec<Rar5Header>> {
    let cipher = Aes256::new(&keys.key);
    let mut headers = Vec::new();
    loop {
        if count >= 1_000_000 {
            return Err(RarError::LimitExceeded("too many archive headers"));
        }
        if offset.checked_add(32).is_none_or(|end| end > file_len) {
            return Err(RarError::Truncated("encrypted header IV/first block"));
        }
        reader.seek(SeekFrom::Start(offset))?;
        let mut iv = [0u8; 16];
        reader.read_exact(&mut iv)?;
        let mut c0 = [0u8; 16];
        reader.read_exact(&mut c0)?;
        let mut p0 = c0;
        cipher.decrypt_block(&mut p0);
        for i in 0..16 {
            p0[i] ^= iv[i];
        }

        // Decrypting the first 16-byte block reveals CRC32 + Header size vint.
        let mut vpos = 0usize;
        let header_size = read_vint(&p0[4..], &mut vpos)
            .map_err(|_| RarError::InvalidHeader("invalid encrypted header size"))?;
        if vpos > 3 {
            return Err(RarError::LimitExceeded(
                "RAR5 header size vint longer than 3 bytes",
            ));
        }
        if header_size > MAX_HEADER_SIZE {
            return Err(RarError::LimitExceeded("RAR5 header size > 2 MiB"));
        }
        let actual_len = 4usize
            .checked_add(vpos)
            .and_then(|n| n.checked_add(usize::try_from(header_size).ok()?))
            .ok_or(RarError::InvalidHeader("header size overflow"))?;
        if actual_len > MAX_HEADER_SIZE as usize + 8 {
            return Err(RarError::LimitExceeded("RAR5 header size > 2 MiB"));
        }
        let encrypted_len = (actual_len + 15) & !15;
        let header_area_len = 16u64 + encrypted_len as u64;
        if offset
            .checked_add(header_area_len)
            .is_none_or(|end| end > file_len)
        {
            return Err(RarError::Truncated("encrypted header body"));
        }

        let mut plain = vec![0u8; encrypted_len];
        plain[..16].copy_from_slice(&p0);
        if encrypted_len > 16 {
            let mut rest = vec![0u8; encrypted_len - 16];
            reader.read_exact(&mut rest)?;
            let mut prev = c0;
            let (chunks, _) = rest.as_chunks::<16>();
            for (i, chunk) in chunks.iter().enumerate() {
                let mut block = *chunk;
                let cipher_block = block;
                cipher.decrypt_block(&mut block);
                for j in 0..16 {
                    block[j] ^= prev[j];
                }
                plain[16 + i * 16..32 + i * 16].copy_from_slice(&block);
                prev = cipher_block;
            }
        }

        let hdr = parse_header_clear(&plain[..actual_len], offset, header_area_len)?;
        let header_type = hdr.header_type;
        let next = hdr.next_offset;
        headers.push(hdr);
        count += 1;
        if matches!(header_type, HeaderType::EndOfArchive) {
            break;
        }
        if next <= offset {
            return Err(RarError::InvalidHeader("header chain does not advance"));
        }
        if next > file_len {
            return Err(RarError::Truncated("data area exceeds file length"));
        }
        offset = next;
    }
    Ok(headers)
}
