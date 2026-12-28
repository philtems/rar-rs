//! RAR 4.x (`UNP_VER` 29) archive writer: container, stored members,
//! optional AES-128 encryption (`-p` / `-hp`) and multi-volume splitting.
//!
//! R0/R1 scope: stored files/directories/symlinks, archive comment (`CMT`),
//! volumes and RAR3-style AES-128 encryption. Compression, solid archives,
//! RR4 and `.rev` are added by later milestones.

use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};

use crate::crypto::aes::cbc_encrypt128;
use crate::crypto::crc::crc32;
use crate::crypto::rar4::Rar4Keys;
use crate::error::{RarError, Result};
use crate::format::rar4::{
    end_flags, file_flags, main_flags, BLOCK_END, BLOCK_FILE, BLOCK_MAIN, BLOCK_SUBBLOCK,
};

use super::rar4_lz::Rar29Encoder;
use super::rar4_rr::{build_rr4_data, build_rr4_header_plain, rr4_layout, RR_HEADER_SIZE};
use super::{
    collect_inputs, ensure_rar_extension, extension_of, load_rarfiles_list, random_bytes,
    sort_regular_files, split_archive_base, EntryKind, InputEntry, WriteOptions, WriteReport,
};

const RAR4_MARKER: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];
const RAR4_HEAD_SKIP: u16 = 0x4000;
const RAR4_HEAD_ADD_SIZE: u16 = 0x8000;

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn round_up_16(n: usize) -> usize {
    (n + 15) & !15
}

fn finish_head_crc(buf: &mut [u8], crc_start: usize) {
    let crc = (crc32(&buf[crc_start..]) & 0xFFFF) as u16;
    put_u16(buf, 0, crc);
}

fn random_salt() -> Result<[u8; 8]> {
    let bytes = random_bytes(8)?;
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&bytes);
    Ok(salt)
}

fn header_disk_len(plain_len: usize, header_encrypted: bool) -> usize {
    if header_encrypted {
        8 + round_up_16(plain_len)
    } else {
        plain_len
    }
}

fn encrypt_header_block(
    plain: &[u8],
    header_ctx: Option<(&Rar4Keys, &[u8; 8])>,
) -> Result<Vec<u8>> {
    let Some((keys, salt)) = header_ctx else {
        return Ok(plain.to_vec());
    };
    let mut padded = plain.to_vec();
    let rem = padded.len() % 16;
    if rem != 0 {
        padded.resize(padded.len() + 16 - rem, 0);
    }
    let cipher = cbc_encrypt128(&keys.key, &keys.iv, &padded)?;
    let mut out = Vec::with_capacity(8 + cipher.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&cipher);
    Ok(out)
}

fn encrypt_data(plain: &[u8], keys: &Rar4Keys) -> Result<Vec<u8>> {
    let mut padded = plain.to_vec();
    let rem = padded.len() % 16;
    if rem != 0 {
        padded.resize(padded.len() + 16 - rem, 0);
    }
    cbc_encrypt128(&keys.key, &keys.iv, &padded)
}

/// Convert Unix seconds (UTC) to a DOS date/time value.
fn unix_to_dos_time(secs: u32) -> u32 {
    let days = (secs / 86400) as i64;
    let sod = secs % 86400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let (year, month, day) = if !(1980..=2107).contains(&year) {
        (1980u32, 1u32, 1u32)
    } else {
        (year as u32, m as u32, d as u32)
    };
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = (sod % 60) / 2;
    ((year - 1980) << 25) | (month << 21) | (day << 16) | (hour << 11) | (min << 5) | sec
}

fn rar4_name(name: &str) -> (Vec<u8>, bool) {
    // RAR4 stores path components separated by backslashes. Non-ASCII names
    // are written as UTF-8 with LHD_UNICODE and no NUL separator, which RAR
    // 4.x/UnRAR interpret as a full UTF-8 name.
    let dos_name = name.replace('/', "\\");
    let bytes = dos_name.into_bytes();
    let needs_unicode = !bytes.is_ascii();
    (bytes, needs_unicode)
}

fn file_header_len(name: &[u8], unp_size: u64, pack_size: u64, salt: bool) -> Result<usize> {
    let large = unp_size > u32::MAX as u64 || pack_size > u32::MAX as u64;
    let len = 32usize
        .checked_add(if large { 8 } else { 0 })
        .and_then(|n| n.checked_add(name.len()))
        .and_then(|n| n.checked_add(if salt { 8 } else { 0 }))
        .ok_or(RarError::LimitExceeded("RAR4 file header size"))?;
    if len > u16::MAX as usize || name.len() > u16::MAX as usize {
        return Err(RarError::LimitExceeded("RAR4 file header/name too large"));
    }
    Ok(len)
}

#[allow(clippy::too_many_arguments)]
fn build_file_header(
    block_type: u8,
    name: &str,
    pack_size: u64,
    unp_size: u64,
    file_crc: u32,
    ftime: u32,
    unp_ver: u8,
    method: u8,
    mode: u32,
    base_flags: u16,
    salt: Option<&[u8; 8]>,
) -> Result<Vec<u8>> {
    let (name_bytes, needs_unicode) = rar4_name(name);
    let mut flags = RAR4_HEAD_ADD_SIZE | base_flags;
    if needs_unicode {
        flags |= file_flags::UNICODE;
    }
    if salt.is_some() {
        flags |= file_flags::PASSWORD | file_flags::SALT;
    }
    let large = pack_size > u32::MAX as u64 || unp_size > u32::MAX as u64;
    if large {
        flags |= file_flags::LARGE;
    }
    let head_size = file_header_len(&name_bytes, unp_size, pack_size, salt.is_some())?;
    let mut buf = vec![0u8; head_size];
    buf[2] = block_type;
    put_u16(&mut buf, 3, flags);
    put_u16(&mut buf, 5, head_size as u16);
    put_u32(&mut buf, 7, pack_size as u32);
    put_u32(&mut buf, 11, unp_size as u32);
    buf[15] = 3; // Unix host OS (same convention as our RAR5 writer)
    put_u32(&mut buf, 16, file_crc);
    put_u32(&mut buf, 20, ftime);
    buf[24] = unp_ver;
    buf[25] = method;
    put_u16(&mut buf, 26, name_bytes.len() as u16);
    put_u32(&mut buf, 28, mode);
    let mut p = 32usize;
    if large {
        put_u32(&mut buf, p, (pack_size >> 32) as u32);
        put_u32(&mut buf, p + 4, (unp_size >> 32) as u32);
        p += 8;
    }
    buf[p..p + name_bytes.len()].copy_from_slice(&name_bytes);
    p += name_bytes.len();
    if let Some(s) = salt {
        buf[p..p + 8].copy_from_slice(s);
    }
    finish_head_crc(&mut buf, 2);
    Ok(buf)
}

fn build_dir_header(entry: &InputEntry, ftime: u32, unp_ver: u8) -> Result<Vec<u8>> {
    build_file_header(
        BLOCK_FILE,
        &entry.name,
        0,
        0,
        0,
        ftime,
        unp_ver,
        0x30,
        entry.mode as u32,
        file_flags::DIRECTORY,
        None,
    )
}

struct StoredMeta<'a> {
    name: &'a str,
    /// Full unpacked size (plaintext), stored in UNP_SIZE on every part.
    full_size: u64,
    ftime: u32,
    mode: u32,
    unp_ver: u8,
    method: u8,
    solid: bool,
    salt: Option<[u8; 8]>,
}

impl StoredMeta<'_> {
    fn header_disk_len(&self, stream_len: u64, header_encrypted: bool) -> Result<usize> {
        let plain = file_header_len(
            &rar4_name(self.name).0,
            self.full_size,
            stream_len,
            self.salt.is_some(),
        )?;
        Ok(header_disk_len(plain, header_encrypted))
    }

    fn build_header(
        &self,
        part_len: u64,
        crc: u32,
        split_before: bool,
        split_after: bool,
    ) -> Result<Vec<u8>> {
        let mut flags = 0x20u16; // 128 KiB window marker, as written by RAR 4.20
        if self.solid {
            flags |= file_flags::SOLID;
        }
        if split_before {
            flags |= file_flags::SPLIT_BEFORE;
        }
        if split_after {
            flags |= file_flags::SPLIT_AFTER;
        }
        build_file_header(
            BLOCK_FILE,
            self.name,
            part_len,
            self.full_size,
            crc,
            self.ftime,
            self.unp_ver,
            self.method,
            self.mode,
            flags,
            self.salt.as_ref(),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn build_comment_block(
    comment: &[u8],
    unp_ver: u8,
    keys: Option<&Rar4Keys>,
    salt: Option<&[u8; 8]>,
    header_ctx: Option<(&Rar4Keys, &[u8; 8])>,
) -> Result<Vec<u8>> {
    let (data, crc) = if let Some(keys) = keys {
        (encrypt_data(comment, keys)?, crc32(comment))
    } else {
        (comment.to_vec(), crc32(comment))
    };
    let header_plain = build_file_header(
        BLOCK_SUBBLOCK,
        "CMT",
        data.len() as u64,
        comment.len() as u64,
        crc,
        0,
        unp_ver,
        0x30,
        0,
        0,
        salt,
    )?;
    let mut block = encrypt_header_block(&header_plain, header_ctx)?;
    block.extend_from_slice(&data);
    Ok(block)
}

fn build_main_header(flags: u16) -> Vec<u8> {
    let mut buf = vec![0u8; 13];
    buf[2] = BLOCK_MAIN;
    put_u16(&mut buf, 3, flags);
    put_u16(&mut buf, 5, 13);
    // reserved1/reserved2 are zero
    let crc = (crc32(&buf[2..13]) & 0xFFFF) as u16;
    put_u16(&mut buf, 0, crc);
    buf
}

fn build_end_header(
    data_crc: Option<u32>,
    volume_number: Option<u16>,
    next: bool,
    multi: bool,
) -> Vec<u8> {
    let mut flags = RAR4_HEAD_SKIP;
    if next {
        flags |= end_flags::NEXT_VOLUME;
    }
    if data_crc.is_some() {
        flags |= end_flags::DATACRC;
    }
    if multi {
        // RAR 4.20 reserves seven zero bytes for the .rev trailer in volumes.
        flags |= end_flags::REVSPACE;
    }
    if volume_number.is_some() {
        flags |= end_flags::VOLNUMBER;
    }
    let head_size = 7
        + if data_crc.is_some() { 4 } else { 0 }
        + if volume_number.is_some() { 2 } else { 0 }
        + if multi { 7 } else { 0 };
    let mut buf = vec![0u8; head_size];
    buf[2] = BLOCK_END;
    put_u16(&mut buf, 3, flags);
    put_u16(&mut buf, 5, head_size as u16);
    let mut p = 7usize;
    if let Some(crc) = data_crc {
        put_u32(&mut buf, p, crc);
        p += 4;
    }
    if let Some(v) = volume_number {
        put_u16(&mut buf, p, v);
    }
    finish_head_crc(&mut buf, 2);
    buf
}

struct Rar4VolumeWriter<'a> {
    options: &'a WriteOptions,
    header_encrypted: bool,
    header_keys: Option<Rar4Keys>,
    header_salt: Option<[u8; 8]>,
    comment_block: Option<Vec<u8>>,
    completed: Vec<Vec<u8>>,
    body: Vec<u8>,
    /// Prefix length of the current volume (marker + main + optional CMT).
    prefix_len: usize,
}

impl<'a> Rar4VolumeWriter<'a> {
    fn new(
        options: &'a WriteOptions,
        header_encrypted: bool,
        header_keys: Option<Rar4Keys>,
        header_salt: Option<[u8; 8]>,
        comment_block: Option<Vec<u8>>,
    ) -> Self {
        let prefix_len = 7 + 13 + comment_block.as_ref().map_or(0, Vec::len);
        Self {
            options,
            header_encrypted,
            header_keys,
            header_salt,
            comment_block,
            completed: Vec::new(),
            body: Vec::new(),
            prefix_len,
        }
    }

    fn header_ctx(&self) -> Option<(&Rar4Keys, &[u8; 8])> {
        match (&self.header_keys, &self.header_salt) {
            (Some(keys), Some(salt)) => Some((keys, salt)),
            _ => None,
        }
    }

    fn volume_index(&self) -> usize {
        self.completed.len()
    }

    fn emit_header(&self, plain: Vec<u8>) -> Result<Vec<u8>> {
        encrypt_header_block(&plain, self.header_ctx())
    }

    fn recovery_amount(&self) -> Option<(u64, bool)> {
        self.options
            .recovery_percent
            .map(|v| (v, self.options.recovery_is_percent))
    }

    fn body_capacity(&self) -> Result<Option<usize>> {
        match self.options.volume_size {
            None => Ok(None),
            Some(v) => {
                let v = usize::try_from(v)
                    .map_err(|_| RarError::LimitExceeded("RAR4 volume size too large"))?;
                // Reserve the multi-volume end header (20 plaintext bytes,
                // possibly wrapped in an encrypted header block).
                let end_len = header_disk_len(20, self.header_encrypted);
                let overhead = self.prefix_len + end_len;
                let mut cap = v.saturating_sub(overhead);
                if cap == 0 {
                    return Err(RarError::LimitExceeded(
                        "RAR4 volume size too small for headers/comment",
                    ));
                }
                if let Some((req, pct)) = self.recovery_amount() {
                    // Reserve the worst-case RR block for a protected length up
                    // to the maximum volume size minus the end header.
                    let max_protected = (v as u64).saturating_sub(end_len as u64).max(1);
                    let (_, _, data_size) = rr4_layout(max_protected, req, pct)?;
                    let reserve = header_disk_len(RR_HEADER_SIZE, self.header_encrypted)
                        .saturating_add(data_size as usize);
                    let with_rr = cap.saturating_sub(reserve);
                    if with_rr > 0 {
                        cap = with_rr;
                    }
                }
                Ok(Some(cap))
            }
        }
    }

    fn start_new_volume(&mut self) -> Result<()> {
        if self.body.is_empty() {
            return Err(RarError::LimitExceeded("RAR4 empty volume"));
        }
        self.completed.push(std::mem::take(&mut self.body));
        self.prefix_len = 7 + 13; // comment is only stored in volume 1
        Ok(())
    }

    fn write_dir(&mut self, entry: &InputEntry, ftime: u32, unp_ver: u8) -> Result<()> {
        let header_plain = build_dir_header(entry, ftime, unp_ver)?;
        let header_len = header_disk_len(header_plain.len(), self.header_encrypted);
        loop {
            let cap = self.body_capacity()?;
            let Some(cap) = cap else {
                let disk = self.emit_header(header_plain)?;
                self.body.extend_from_slice(&disk);
                return Ok(());
            };
            let available = cap.saturating_sub(self.body.len());
            if header_len <= available {
                let disk = self.emit_header(header_plain)?;
                self.body.extend_from_slice(&disk);
                return Ok(());
            }
            if self.body.is_empty() {
                return Err(RarError::LimitExceeded(
                    "RAR4 directory header too large for volume",
                ));
            }
            self.start_new_volume()?;
        }
    }

    fn append_stored_part(
        &mut self,
        meta: &StoredMeta,
        part: &[u8],
        crc: u32,
        split_before: bool,
        split_after: bool,
    ) -> Result<()> {
        let header_plain = meta.build_header(part.len() as u64, crc, split_before, split_after)?;
        let disk = self.emit_header(header_plain)?;
        self.body.extend_from_slice(&disk);
        self.body.extend_from_slice(part);
        Ok(())
    }

    fn write_stored(&mut self, meta: &StoredMeta, stream: &[u8], final_crc: u32) -> Result<()> {
        let header_len = meta.header_disk_len(stream.len() as u64, self.header_encrypted)?;
        let mut offset = 0usize;
        let mut first_part = true;
        loop {
            let cap = self.body_capacity()?;
            let Some(cap) = cap else {
                let part = &stream[offset..];
                self.append_stored_part(meta, part, final_crc, !first_part, false)?;
                return Ok(());
            };
            let remaining = stream.len() - offset;
            let available = cap.saturating_sub(self.body.len());
            if remaining == 0 {
                if header_len <= available {
                    self.append_stored_part(meta, &[], final_crc, !first_part, false)?;
                    return Ok(());
                }
                if self.body.is_empty() {
                    return Err(RarError::LimitExceeded(
                        "RAR4 volume size too small for file header",
                    ));
                }
                self.start_new_volume()?;
                continue;
            }
            if header_len + remaining <= available {
                let part = &stream[offset..];
                self.append_stored_part(meta, part, final_crc, !first_part, false)?;
                return Ok(());
            }
            if available > header_len {
                let chunk = remaining.min(available - header_len);
                let part = &stream[offset..offset + chunk];
                self.append_stored_part(meta, part, crc32(part), !first_part, true)?;
                offset += chunk;
                first_part = false;
                self.start_new_volume()?;
                continue;
            }
            if self.body.is_empty() {
                return Err(RarError::LimitExceeded(
                    "RAR4 volume size too small for file header and data",
                ));
            }
            self.start_new_volume()?;
        }
    }

    fn finish(self) -> Result<Vec<Vec<u8>>> {
        let Rar4VolumeWriter {
            options,
            header_encrypted,
            header_keys,
            header_salt,
            comment_block,
            mut completed,
            body,
            prefix_len: _,
        } = self;
        let header_ctx = match (&header_keys, &header_salt) {
            (Some(keys), Some(salt)) => Some((keys, salt)),
            _ => None,
        };
        completed.push(body);
        let count = completed.len();
        if count > u16::MAX as usize {
            return Err(RarError::LimitExceeded("too many RAR4 volumes"));
        }
        let multi = count > 1;
        let mut volumes = Vec::with_capacity(count);
        for (i, body) in completed.into_iter().enumerate() {
            let mut vol = Vec::new();
            vol.extend_from_slice(&RAR4_MARKER);
            let mut flags = if header_encrypted {
                main_flags::PASSWORD
            } else {
                0
            };
            if options.solid && options.method != 0 {
                flags |= main_flags::SOLID;
            }
            if options.recovery_percent.is_some() {
                flags |= main_flags::PROTECT;
            }
            if multi {
                flags |= main_flags::VOLUME
                    | main_flags::NEWNUMBERING
                    | if i == 0 { main_flags::FIRSTVOLUME } else { 0 };
            }
            vol.extend_from_slice(&build_main_header(flags));
            if i == 0 {
                if let Some(cmt) = &comment_block {
                    vol.extend_from_slice(cmt);
                }
            }
            vol.extend_from_slice(&body);
            if let Some((req, pct)) = options
                .recovery_percent
                .map(|v| (v, options.recovery_is_percent))
            {
                let (total_blocks, rec_sectors, data_size) =
                    rr4_layout(vol.len() as u64, req, pct)?;
                let rr_data = build_rr4_data(&vol, rec_sectors, total_blocks)?;
                if rr_data.len() as u64 != data_size {
                    return Err(RarError::InvalidHeader("RAR4 RR data size mismatch"));
                }
                let rr_header_plain =
                    build_rr4_header_plain(data_size, crc32(&rr_data), rec_sectors, total_blocks)?;
                let rr_header = encrypt_header_block(&rr_header_plain, header_ctx)?;
                vol.extend_from_slice(&rr_header);
                vol.extend_from_slice(&rr_data);
            }
            let end_plain = if multi {
                let crc = crc32(&vol);
                let next = i + 1 < count;
                build_end_header(Some(crc), Some(i as u16), next, true)
            } else {
                build_end_header(None, None, false, false)
            };
            let end = encrypt_header_block(&end_plain, header_ctx)?;
            vol.extend_from_slice(&end);
            if let Some(limit) = options.volume_size {
                if vol.len() as u64 > limit {
                    return Err(RarError::LimitExceeded(
                        "RAR4 generated volume exceeds requested volume size",
                    ));
                }
            }
            volumes.push(vol);
        }
        Ok(volumes)
    }
}

#[allow(clippy::too_many_arguments)]
fn write_regular_entry(
    writer: &mut Rar4VolumeWriter,
    encoder: &mut Rar29Encoder,
    options: &WriteOptions,
    file_keys: Option<&Rar4Keys>,
    file_salt: Option<[u8; 8]>,
    unp_ver: u8,
    entry: &InputEntry,
    data: &[u8],
    solid_continue: bool,
    progress_base: u64,
    progress_total: u64,
) -> Result<()> {
    let ftime = unix_to_dos_time(entry.mtime.unwrap_or(0));
    let solid_archive = options.solid && options.method != 0;
    let progress_cb = options.progress.as_ref();
    let report_partial = |produced: u64| {
        if let Some(cb) = progress_cb {
            let current = progress_base.saturating_add(produced);
            cb.report(current, progress_total.max(current));
        }
    };
    let (packed, method_byte, header_solid): (Cow<'_, [u8]>, u8, bool) =
        if data.is_empty() || options.method == 0 {
            (Cow::Borrowed(data), 0x30u8, false)
        } else if solid_archive {
            let compressed = encoder.encode_with_filters_progress(
                data,
                solid_continue,
                &options.filters,
                Some(&report_partial),
            )?;
            (Cow::Owned(compressed), 0x30 + options.method, solid_continue)
        } else {
            let compressed = encoder.encode_with_filters_progress(
                data,
                false,
                &options.filters,
                Some(&report_partial),
            )?;
            if compressed.len() < data.len() {
                (Cow::Owned(compressed), 0x30 + options.method, false)
            } else {
                (Cow::Borrowed(data), 0x30, false)
            }
        };
    let crc = crc32(data);
    let stream: Cow<'_, [u8]> = if let Some(keys) = file_keys {
        Cow::Owned(encrypt_data(packed.as_ref(), keys)?)
    } else {
        packed
    };
    let meta = StoredMeta {
        name: &entry.name,
        full_size: data.len() as u64,
        ftime,
        mode: entry.mode as u32,
        unp_ver,
        method: method_byte,
        solid: header_solid,
        salt: file_salt,
    };
    writer.write_stored(&meta, stream.as_ref(), crc)
}

fn write_symlink_entry(
    writer: &mut Rar4VolumeWriter,
    file_keys: Option<&Rar4Keys>,
    file_salt: Option<[u8; 8]>,
    unp_ver: u8,
    entry: &InputEntry,
) -> Result<()> {
    let EntryKind::Symlink { target } = &entry.kind else {
        unreachable!()
    };
    let ftime = unix_to_dos_time(entry.mtime.unwrap_or(0));
    // RAR4/Unix stores symlinks as a regular stored member holding the target
    // path, with the Unix symlink mode in attributes.
    let plain = target.as_bytes();
    let crc = crc32(plain);
    let stream = if let Some(keys) = file_keys {
        encrypt_data(plain, keys)?
    } else {
        plain.to_vec()
    };
    let meta = StoredMeta {
        name: &entry.name,
        full_size: plain.len() as u64,
        ftime,
        mode: entry.mode as u32,
        unp_ver,
        method: 0x30,
        solid: false,
        salt: file_salt,
    };
    writer.write_stored(&meta, &stream, crc)
}

/// Build a complete on-disk CMT service block for in-place comment insertion.
pub(crate) fn build_comment_block_for_ops(
    comment: &[u8],
    password: Option<&[u8]>,
    encrypt_headers: bool,
) -> Result<Vec<u8>> {
    if encrypt_headers {
        let pw = password.ok_or(RarError::PasswordRequired)?;
        let inner_salt = random_salt()?;
        let inner_keys = Rar4Keys::derive(pw, Some(&inner_salt))?;
        let outer_salt = random_salt()?;
        let outer_keys = Rar4Keys::derive(pw, Some(&outer_salt))?;
        build_comment_block(
            comment,
            29,
            Some(&inner_keys),
            Some(&inner_salt),
            Some((&outer_keys, &outer_salt)),
        )
    } else {
        build_comment_block(comment, 29, None, None, None)
    }
}

/// Encrypt one RAR4 header block with a fresh outer salt (for in-place ops).
pub(crate) fn encrypt_rar4_header_for_ops(plain: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    let salt = random_salt()?;
    let keys = Rar4Keys::derive(password, Some(&salt))?;
    encrypt_header_block(plain, Some((&keys, &salt)))
}

/// Create a RAR4 archive (RAR 4.20-style container with stored/compressed members).
pub fn create_archive_rar4(
    archive_path: &Path,
    inputs: &[PathBuf],
    options: &WriteOptions,
) -> Result<WriteReport> {
    if options.method > 5 {
        return Err(RarError::UnsupportedVersion(options.method as u64));
    }
    if options.encrypt_headers && options.password.is_none() {
        return Err(RarError::PasswordRequired);
    }
    if options.recovery_volumes > 0 && options.volume_size.is_none() {
        return Err(RarError::InvalidHeader(
            "recovery volumes require multi-volume archive (-v)",
        ));
    }
    if let Some(v) = options.recovery_percent {
        if v == 0 || (options.recovery_is_percent && v > 1000) {
            return Err(RarError::InvalidHeader("RAR4 recovery amount out of range"));
        }
    }
    if options.hash_blake2sp {
        return Err(RarError::UnsupportedFeature(
            "BLAKE2sp is not part of RAR4".to_string(),
        ));
    }
    if let Some(comment) = &options.comment {
        if comment.len() > u16::MAX as usize {
            return Err(RarError::LimitExceeded("RAR4 comment too large"));
        }
    }
    let solid_archive = options.solid && options.method != 0;

    let password = options.password.as_ref().map(|p| p.as_bytes().to_vec());
    let header_encrypted = options.encrypt_headers;
    let unp_ver = if password.is_some() || options.method > 0 {
        29
    } else {
        20
    };

    // RAR 4.x derives keys once per operation and reuses one 8-byte salt for
    // all encrypted headers, one for all file data entries and a separate one
    // for the encrypted archive comment (CBC restarts per block/member).
    let (file_salt, file_keys) = if let Some(pw) = password.as_deref() {
        let salt = random_salt()?;
        let keys = Rar4Keys::derive(pw, Some(&salt))?;
        (Some(salt), Some(keys))
    } else {
        (None, None)
    };
    let (header_salt, header_keys) = if header_encrypted {
        let pw = password.as_deref().ok_or(RarError::PasswordRequired)?;
        let salt = random_salt()?;
        let keys = Rar4Keys::derive(pw, Some(&salt))?;
        (Some(salt), Some(keys))
    } else {
        (None, None)
    };

    let entries = collect_inputs(inputs)?;
    let total_bytes: u64 = entries
        .iter()
        .map(|entry| match &entry.kind {
            EntryKind::File { .. } => entry.size,
            _ => 0,
        })
        .fold(0u64, u64::saturating_add);
    if let Some(cb) = &options.progress {
        cb.report(0, total_bytes);
    }
    let mut done_bytes: u64 = 0;
    let comment_block = match &options.comment {
        Some(c) => {
            // With -p only the comment stays in clear; -hp encrypts it too.
            let (salt, keys) = if header_encrypted {
                let pw = password.as_deref().ok_or(RarError::PasswordRequired)?;
                let salt = random_salt()?;
                let keys = Rar4Keys::derive(pw, Some(&salt))?;
                (Some(salt), Some(keys))
            } else {
                (None, None)
            };
            let header_ctx = match (&header_keys, &header_salt) {
                (Some(k), Some(s)) => Some((k, s)),
                _ => None,
            };
            Some(build_comment_block(
                c.as_bytes(),
                unp_ver,
                keys.as_ref(),
                salt.as_ref(),
                header_ctx,
            )?)
        }
        None => None,
    };
    let mut writer = Rar4VolumeWriter::new(
        options,
        header_encrypted,
        header_keys,
        header_salt,
        comment_block,
    );
    let mut report = WriteReport::default();
    let mut encoder = Rar29Encoder::with_method(if options.method == 0 {
        1
    } else {
        options.method
    });

    if solid_archive {
        let mut regular = Vec::new();
        let mut symlinks = Vec::new();
        let mut dirs = Vec::new();
        for entry in entries {
            match &entry.kind {
                EntryKind::File { .. } => regular.push(entry),
                EntryKind::Symlink { .. } => symlinks.push(entry),
                EntryKind::Dir => dirs.push(entry),
            }
        }
        let list = if options.sort_solid {
            load_rarfiles_list(options.rarfiles_list.as_deref())
        } else {
            None
        };
        if options.sort_solid {
            sort_regular_files(&mut regular, list.as_ref());
        }
        let mut solid_state_active = false;
        let mut group_files = 0usize;
        let mut group_bytes = 0u64;
        let mut group_ext: Option<String> = None;
        let mut solid_groups = 0usize;
        let mut crossed_volume = false;
        for entry in &regular {
            let file_data = entry.read_file_data()?;
            let data = file_data.as_slice();
            if options.solid_reset_per_volume && crossed_volume && solid_state_active {
                solid_state_active = false;
                group_files = 0;
                group_bytes = 0;
                group_ext = None;
            }
            let mut solid_continue = false;
            if solid_state_active {
                let mut reset = false;
                if let Some(n) = options.solid_reset_files {
                    if group_files >= n {
                        reset = true;
                    }
                }
                if options.solid_reset_on_ext_change {
                    let ext = extension_of(&entry.name);
                    if group_ext.as_deref() != Some(ext) {
                        reset = true;
                    }
                }
                if let Some(b) = options.solid_reset_bytes {
                    if group_bytes >= b {
                        reset = true;
                    }
                }
                solid_continue = !reset;
            }
            let start_vol = writer.volume_index();
            write_regular_entry(
                &mut writer,
                &mut encoder,
                options,
                file_keys.as_ref(),
                file_salt,
                unp_ver,
                entry,
                data,
                solid_continue,
                done_bytes,
                total_bytes,
            )?;
            report.files += 1;
            done_bytes = done_bytes.saturating_add(data.len() as u64);
            if let Some(cb) = &options.progress {
                cb.report(done_bytes, total_bytes.max(done_bytes));
            }
            crossed_volume = writer.volume_index() > start_vol;
            if data.is_empty() {
                solid_state_active = false;
                group_files = 0;
                group_bytes = 0;
                group_ext = None;
            } else {
                if !solid_continue {
                    solid_groups += 1;
                    group_files = 0;
                    group_bytes = 0;
                    group_ext = None;
                }
                group_files += 1;
                group_bytes += data.len() as u64;
                if group_ext.is_none() {
                    group_ext = Some(extension_of(&entry.name).to_string());
                }
                solid_state_active = true;
            }
        }
        for entry in &symlinks {
            write_symlink_entry(&mut writer, file_keys.as_ref(), file_salt, unp_ver, entry)?;
            report.links += 1;
        }
        for entry in &dirs {
            let ftime = unix_to_dos_time(entry.mtime.unwrap_or(0));
            writer.write_dir(entry, ftime, unp_ver)?;
            report.directories += 1;
        }
        report.solid_groups = solid_groups;
    } else {
        for entry in &entries {
            let ftime = unix_to_dos_time(entry.mtime.unwrap_or(0));
            match &entry.kind {
                EntryKind::Dir => {
                    writer.write_dir(entry, ftime, unp_ver)?;
                    report.directories += 1;
                }
                EntryKind::File { .. } => {
                    let file_data = entry.read_file_data()?;
                    let data = file_data.as_slice();
                    write_regular_entry(
                        &mut writer,
                        &mut encoder,
                        options,
                        file_keys.as_ref(),
                        file_salt,
                        unp_ver,
                        entry,
                        data,
                        false,
                        done_bytes,
                        total_bytes,
                    )?;
                    report.files += 1;
                    done_bytes = done_bytes.saturating_add(data.len() as u64);
                    if let Some(cb) = &options.progress {
                        cb.report(done_bytes, total_bytes.max(done_bytes));
                    }
                }
                EntryKind::Symlink { .. } => {
                    write_symlink_entry(
                        &mut writer,
                        file_keys.as_ref(),
                        file_salt,
                        unp_ver,
                        entry,
                    )?;
                    report.links += 1;
                }
            }
        }
    }

    let volumes = writer.finish()?;
    let archive_path = ensure_rar_extension(archive_path);
    let mut archive_paths = Vec::new();
    let mut bytes_written = 0u64;
    if volumes.len() == 1 {
        fs::write(&archive_path, &volumes[0])?;
        bytes_written += volumes[0].len() as u64;
        archive_paths.push(archive_path.clone());
    } else {
        let (dir, base) = split_archive_base(&archive_path);
        let width = volumes.len().to_string().len();
        for (i, vol) in volumes.iter().enumerate() {
            let name = format!("{}.part{:0width$}.rar", base, i + 1, width = width);
            let p = dir.join(name);
            fs::write(&p, vol)?;
            bytes_written += vol.len() as u64;
            archive_paths.push(p);
        }
    }
    let mut rev_paths = Vec::new();
    if options.recovery_volumes > 0 {
        let (dir, base) = split_archive_base(&archive_path);
        let width = volumes.len().to_string().len();
        if header_encrypted {
            // Encrypted-header volumes cannot use the 7-byte clear trailer:
            // RAR 4.20 falls back to old-style full-length `.rev` files.
            let revs =
                crate::rar4_recovery::build_rar4_rev_files_old(&volumes, options.recovery_volumes)?;
            let p2 = volumes.len();
            let p1 = options.recovery_volumes;
            for (i, rev) in revs.iter().enumerate() {
                let name = format!(
                    "{}.part{:0w$}_{:0w$}_{:0w$}.rev",
                    base,
                    p2,
                    p1,
                    i + 1,
                    w = width
                );
                let p = dir.join(name);
                fs::write(&p, rev)?;
                bytes_written += rev.len() as u64;
                rev_paths.push(p);
            }
        } else {
            let revs =
                crate::rar4_recovery::build_rar4_rev_files(&volumes, options.recovery_volumes)?;
            for (i, rev) in revs.iter().enumerate() {
                let name = format!("{}.part{:0width$}.rev", base, i + 1, width = width);
                let p = dir.join(name);
                fs::write(&p, rev)?;
                bytes_written += rev.len() as u64;
                rev_paths.push(p);
            }
        }
    }
    report.archive_paths = archive_paths;
    report.rev_paths = rev_paths;
    report.bytes_written = bytes_written;
    if let Some(cb) = &options.progress {
        let total = total_bytes.max(done_bytes);
        cb.report(total, total);
    }
    Ok(report)
}
