//! In-place archive operations used by the CLI (`c`, `k`, `rr`, `rv`, `d`, ...).

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use crate::archive::Rar5Archive;
use crate::codec::rar4::Rar29Decoder;
use crate::crypto::aes::{cbc_decrypt128, cbc_encrypt};
use crate::crypto::crc::crc32;
use crate::crypto::legacy::{LegacyCipher, LegacyMethod};
use crate::crypto::rar4::Rar4Keys;
use crate::crypto::rar5::Rar5Keys;
use crate::encode::rr::{build_rev_files, build_rr_service};
use crate::encode::{
    build_header, build_service_header_plain, encode_header_disk, extra_record, random_bytes,
    write_vint_fixed,
};
use crate::error::{RarError, Result};
use crate::format::rar13::Rar13Archive;
use crate::format::rar4::Rar4Archive;
use crate::format::rar5::extra::{FileExtraRecord, MainExtraRecord};
use crate::format::rar5::header::{FileHeader, HeaderPayload, HeaderType, Rar5Header};
use crate::format::rar5::vint::write_vint;
use crate::format::types::{
    detect_signature, find_rar4_signature, find_rar5_signature, ArchiveKind, HostOs, RAR14_MAGIC,
    RAR4_MAGIC, RAR5_MAGIC,
};
use crate::volume::discover_volume_paths;

fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn name_matches(patterns: &[String], name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    patterns.iter().any(|p| {
        wildcard_match(p.as_bytes(), name.as_bytes())
            || wildcard_match(p.as_bytes(), base.as_bytes())
    })
}

/// Offset of the first RAR signature (RAR5, RAR4 or RAR 1.3/1.4) within the
/// 1 MiB SFX search window.
pub fn sfx_payload_offset(data: &[u8]) -> Option<usize> {
    let limit = data.len().min(crate::format::types::MAX_SFX_SIZE);
    let probe = &data[..limit];
    let mut best = find_rar5_signature(probe);
    let candidates = [
        find_rar4_signature(probe),
        probe
            .windows(RAR14_MAGIC.len())
            .position(|w| w == RAR14_MAGIC),
    ];
    for p in candidates.into_iter().flatten() {
        best = Some(best.map_or(p, |b| b.min(p)));
    }
    best
}

/// Concatenate an SFX module and an archive payload.
pub fn build_sfx_bytes(archive: &[u8], module: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(module.len() + archive.len());
    out.extend_from_slice(module);
    out.extend_from_slice(archive);
    out
}

/// Strip an SFX prefix: returns the archive bytes and the prefix length.
pub fn strip_sfx_bytes(data: &[u8]) -> Result<(Vec<u8>, usize)> {
    let off = sfx_payload_offset(data).ok_or(RarError::InvalidSignature)?;
    Ok((data[off..].to_vec(), off))
}

/// Return true if the archive main header carries the lock flag.
pub fn is_archive_locked(path: &Path) -> Result<bool> {
    let data = fs::read(path)?;
    match detect_signature(&data) {
        ArchiveKind::Rar5 => {
            let ar = Rar5Archive::open(Cursor::new(data))?;
            Ok(ar
                .main_header()
                .and_then(|h| h.main_header())
                .is_some_and(|(flags, _, _)| flags & 0x10 != 0))
        }
        ArchiveKind::Rar4 => {
            let ar = Rar4Archive::open(Cursor::new(data))?;
            Ok(ar.main_flags & 0x0004 != 0)
        }
        ArchiveKind::Rar13_14 => {
            let ar = Rar13Archive::open(Cursor::new(data))?;
            Ok(ar.main_flags & 0x04 != 0)
        }
        _ => Ok(false),
    }
}

/// Lock an archive (`k`): set the lock flag in the main header.
pub fn lock_archive(path: &Path) -> Result<()> {
    lock_archive_with_password(path, None)
}

/// Like [`lock_archive`], supporting `-hp` encrypted-header RAR5 archives when
/// the password is supplied. RR (if present) is rebuilt for the modified main
/// header and QO locator offsets stay valid.
pub fn lock_archive_with_password(path: &Path, password: Option<&[u8]>) -> Result<()> {
    let mut data = fs::read(path)?;
    match detect_signature(&data) {
        ArchiveKind::Rar5 => {
            let ar = Rar5Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
            if ar.has_encrypted_headers && !ar.headers_decrypted {
                return Err(RarError::PasswordRequired);
            }
            let ctx = rar5_header_ctx(&ar, password)?;
            let parts = parse_rar5_parts(&data, &ar)?;
            if parts.main_flags & 0x10 != 0 {
                return Ok(());
            }
            let body = parts.body_bytes();
            let has_qo = !parts.qo_block.is_empty();
            let has_rr = !parts.rr_block.is_empty();
            let new_flags = parts.main_flags | 0x10;
            let sample = rar5_build_main(
                &parts,
                new_flags,
                has_qo.then_some(0),
                has_rr.then_some(0),
                &ctx,
            )?;
            let main_len = sample.len();
            let qo_rel = has_qo.then_some((main_len + parts.cmt_block.len() + body.len()) as u64);
            let rr_rel = has_rr.then_some(
                (main_len + parts.cmt_block.len() + body.len() + parts.qo_block.len()) as u64,
            );
            let new_main = rar5_build_main(&parts, new_flags, qo_rel, rr_rel, &ctx)?;
            if new_main.len() != main_len {
                return Err(RarError::InvalidHeader("main header length changed"));
            }
            let mut protected = Vec::new();
            protected.extend_from_slice(&parts.prefix);
            protected.extend_from_slice(&new_main);
            protected.extend_from_slice(&parts.cmt_block);
            protected.extend_from_slice(&body);
            protected.extend_from_slice(&parts.qo_block);
            let mut out = protected.clone();
            if has_rr {
                let percent = parts.rr_percent.unwrap_or(3);
                out.extend_from_slice(&rar5_build_rr_block(&protected, percent, &ctx)?);
            }
            out.extend_from_slice(&parts.end_tail);
            fs::write(path, out)?;
            Ok(())
        }
        ArchiveKind::Rar4 => {
            let ar = Rar4Archive::open(Cursor::new(data.as_slice()))?;
            let main = ar
                .main_header()
                .ok_or(RarError::InvalidHeader("missing main header"))?;
            let off = main.offset as usize;
            if off + 13 > data.len() {
                return Err(RarError::Truncated("RAR4 main header"));
            }
            let flags = u16::from_le_bytes([data[off + 3], data[off + 4]]) | 0x0004;
            data[off + 3..off + 5].copy_from_slice(&flags.to_le_bytes());
            let crc = (crc32(&data[off + 2..off + 13]) & 0xFFFF) as u16;
            data[off..off + 2].copy_from_slice(&crc.to_le_bytes());
            fs::write(path, data)?;
            Ok(())
        }
        ArchiveKind::Rar13_14 => {
            let ar = Rar13Archive::open(Cursor::new(data.as_slice()))?;
            let off = ar.signature_offset as usize;
            if off + 7 > data.len() {
                return Err(RarError::Truncated("RAR 1.3 main header"));
            }
            data[off + 6] |= 0x04;
            fs::write(path, data)?;
            Ok(())
        }
        _ => Err(RarError::InvalidSignature),
    }
}

fn build_main_extra(
    records: &[MainExtraRecord],
    quick_open_offset: Option<u64>,
    recovery_offset: Option<u64>,
) -> Vec<u8> {
    let mut extra = Vec::new();
    if quick_open_offset.is_some() || recovery_offset.is_some() {
        let mut flags = 0u64;
        if quick_open_offset.is_some() {
            flags |= 0x1;
        }
        if recovery_offset.is_some() {
            flags |= 0x2;
        }
        let mut payload = Vec::new();
        write_vint(&mut payload, flags);
        if let Some(off) = quick_open_offset {
            write_vint_fixed(&mut payload, off, 4);
        }
        if let Some(off) = recovery_offset {
            write_vint_fixed(&mut payload, off, 4);
        }
        extra.extend_from_slice(&extra_record(0x01, &payload));
    }
    for rec in records {
        match rec {
            MainExtraRecord::Locator { .. } => {}
            MainExtraRecord::Metadata {
                flags,
                name,
                time_raw,
                time_bytes,
            } => {
                let mut payload = Vec::new();
                write_vint(&mut payload, *flags);
                if let Some(n) = name {
                    write_vint(&mut payload, n.len() as u64);
                    payload.extend_from_slice(n.as_bytes());
                }
                if let Some(t) = time_raw {
                    if *time_bytes == Some(4) {
                        payload.extend_from_slice(&(*t as u32).to_le_bytes());
                    } else {
                        payload.extend_from_slice(&t.to_le_bytes());
                    }
                }
                extra.extend_from_slice(&extra_record(0x02, &payload));
            }
            MainExtraRecord::Unknown { type_id, data } => {
                extra.extend_from_slice(&extra_record(*type_id, data));
            }
        }
    }
    extra
}

fn build_main_header_custom(
    archive_flags: u64,
    volume_number: Option<u64>,
    records: &[MainExtraRecord],
    quick_open_offset: Option<u64>,
    recovery_offset: Option<u64>,
) -> Result<Vec<u8>> {
    let mut specific = Vec::new();
    write_vint(&mut specific, archive_flags);
    if archive_flags & 0x2 != 0 {
        write_vint_fixed(&mut specific, volume_number.unwrap_or(0), 2);
    }
    let extra = build_main_extra(records, quick_open_offset, recovery_offset);
    build_header(1, 0, &specific, &extra, None)
}

#[derive(Clone)]
struct Rar5HeaderCtx {
    key: [u8; 32],
    keys: Rar5Keys,
    salt: [u8; 16],
    kdf_count: u8,
    check: [u8; 12],
}

fn rar5_header_ctx(ar: &Rar5Archive, password: Option<&[u8]>) -> Result<Option<Rar5HeaderCtx>> {
    if !ar.has_encrypted_headers {
        return Ok(None);
    }
    if !ar.headers_decrypted {
        return Err(RarError::PasswordRequired);
    }
    let enc = ar
        .headers
        .iter()
        .find_map(|h| match &h.payload {
            HeaderPayload::ArchiveEncryption(e) => Some(e),
            _ => None,
        })
        .ok_or(RarError::InvalidHeader("missing archive encryption header"))?;
    let pw = password.ok_or(RarError::PasswordRequired)?;
    let keys = Rar5Keys::derive(pw, &enc.salt, enc.kdf_count)?;
    if let Some(c) = &enc.check_value {
        keys.verify_check_value(c)?;
    }
    let check = enc.check_value.ok_or_else(|| {
        RarError::UnsupportedFeature(
            "encrypted headers without check value cannot be rewritten".to_string(),
        )
    })?;
    Ok(Some(Rar5HeaderCtx {
        key: keys.key,
        keys,
        salt: enc.salt,
        kdf_count: enc.kdf_count,
        check,
    }))
}

fn rar5_encode_header(plain: Vec<u8>, ctx: &Option<Rar5HeaderCtx>) -> Result<Vec<u8>> {
    encode_header_disk(plain, ctx.as_ref().map(|c| &c.key))
}

struct Rar5Parts {
    /// SFX prefix + signature + optional type-4 encryption header.
    prefix: Vec<u8>,
    main_flags: u64,
    volume_number: Option<u64>,
    extras: Vec<MainExtraRecord>,
    cmt_block: Vec<u8>,
    body: Vec<(Rar5Header, Vec<u8>)>,
    qo_block: Vec<u8>,
    rr_block: Vec<u8>,
    rr_percent: Option<u64>,
    end_tail: Vec<u8>,
}

impl Rar5Parts {
    fn body_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (_, raw) in &self.body {
            out.extend_from_slice(raw);
        }
        out
    }
}

fn parse_rar5_parts(data: &[u8], ar: &Rar5Archive) -> Result<Rar5Parts> {
    let main = ar
        .main_header()
        .ok_or(RarError::InvalidHeader("missing main header"))?;
    let (main_flags, volume_number, extras) = main
        .main_header()
        .ok_or(RarError::InvalidHeader("invalid main header"))?;
    let main_off = main.offset as usize;
    if main_off > data.len() {
        return Err(RarError::Truncated("main header offset"));
    }
    let prefix = data[..main_off].to_vec();
    let mut cmt_block = Vec::new();
    let mut body = Vec::new();
    let mut qo_block = Vec::new();
    let mut rr_block = Vec::new();
    let mut rr_percent = None;
    let mut end_off: Option<usize> = None;
    for h in &ar.headers {
        if h.offset <= main.offset {
            continue;
        }
        let start = h.offset as usize;
        let end = h.next_offset as usize;
        if start > end || end > data.len() {
            return Err(RarError::Truncated("archive header range"));
        }
        let raw = data[start..end].to_vec();
        match h.header_type {
            HeaderType::EndOfArchive => {
                end_off = Some(start);
            }
            HeaderType::Service => {
                if let Some(s) = h.service_header() {
                    match s.name.as_str() {
                        "CMT" => {
                            if cmt_block.is_empty() {
                                cmt_block = raw;
                            }
                        }
                        "QO" => {
                            qo_block = raw;
                        }
                        "RR" => {
                            rr_percent = s.service_data().and_then(|d| {
                                crate::format::rar5::service::parse_recovery_percent(d).ok()
                            });
                            rr_block = raw;
                        }
                        _ => body.push((h.clone(), raw)),
                    }
                } else {
                    body.push((h.clone(), raw));
                }
            }
            _ => body.push((h.clone(), raw)),
        }
    }
    let end_off = end_off.ok_or(RarError::InvalidHeader("missing end of archive header"))?;
    let end_tail = data[end_off..].to_vec();
    Ok(Rar5Parts {
        prefix,
        main_flags,
        volume_number,
        extras: extras.to_vec(),
        cmt_block,
        body,
        qo_block,
        rr_block,
        rr_percent,
        end_tail,
    })
}

fn rar5_build_main(
    parts: &Rar5Parts,
    flags: u64,
    qo_rel: Option<u64>,
    rr_rel: Option<u64>,
    ctx: &Option<Rar5HeaderCtx>,
) -> Result<Vec<u8>> {
    let plain =
        build_main_header_custom(flags, parts.volume_number, &parts.extras, qo_rel, rr_rel)?;
    rar5_encode_header(plain, ctx)
}

fn rar5_build_rr_block(
    protected: &[u8],
    percent: u64,
    ctx: &Option<Rar5HeaderCtx>,
) -> Result<Vec<u8>> {
    let (plain, data) = build_rr_service(protected, percent)?;
    let mut out = rar5_encode_header(plain, ctx)?;
    out.extend_from_slice(&data);
    Ok(out)
}

fn rar5_build_service_block(
    name: &[u8],
    data: &[u8],
    ctx: &Option<Rar5HeaderCtx>,
    base_flags: u64,
    with_crc: bool,
) -> Result<Vec<u8>> {
    if let Some(c) = ctx {
        let mut padded = data.to_vec();
        let rem = padded.len() % 16;
        if rem != 0 {
            padded.resize(padded.len() + 16 - rem, 0);
        }
        let iv_vec = random_bytes(16)?;
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv_vec);
        let cipher = cbc_encrypt(&c.keys.key, &iv, &padded)?;
        let crc = crc32(&padded);
        let mut payload = Vec::new();
        write_vint(&mut payload, 0);
        write_vint(&mut payload, 1);
        payload.push(c.kdf_count);
        payload.extend_from_slice(&c.salt);
        payload.extend_from_slice(&iv);
        payload.extend_from_slice(&c.check);
        let extra = extra_record(0x01, &payload);
        let plain = build_service_header_plain(
            name,
            cipher.len() as u64,
            cipher.len() as u64,
            if with_crc { Some(crc) } else { None },
            base_flags,
            &extra,
        )?;
        let mut out = rar5_encode_header(plain, ctx)?;
        out.extend_from_slice(&cipher);
        Ok(out)
    } else {
        let plain = build_service_header_plain(
            name,
            data.len() as u64,
            data.len() as u64,
            if with_crc { Some(crc32(data)) } else { None },
            base_flags,
            &[],
        )?;
        let mut out = plain;
        out.extend_from_slice(data);
        Ok(out)
    }
}

fn rar5_build_qo_block(
    entries: &[(usize, Vec<u8>)],
    qo_abs: usize,
    ctx: &Option<Rar5HeaderCtx>,
) -> Result<Vec<u8>> {
    let mut qo_plain = Vec::new();
    for (offset, header) in entries {
        let backward = qo_abs
            .checked_sub(*offset)
            .ok_or(RarError::InvalidHeader("QO entry offset exceeds QO header"))?
            as u64;
        let mut rest = Vec::new();
        write_vint(&mut rest, 0);
        write_vint(&mut rest, backward);
        write_vint(&mut rest, header.len() as u64);
        rest.extend_from_slice(header);
        let mut size_bytes = Vec::new();
        write_vint(&mut size_bytes, rest.len() as u64);
        let mut crc_input = Vec::with_capacity(size_bytes.len() + rest.len());
        crc_input.extend_from_slice(&size_bytes);
        crc_input.extend_from_slice(&rest);
        let crc = crc32(&crc_input);
        qo_plain.extend_from_slice(&crc.to_le_bytes());
        qo_plain.extend_from_slice(&size_bytes);
        qo_plain.extend_from_slice(&rest);
    }
    rar5_build_service_block(b"QO", &qo_plain, ctx, 0x4, false)
}

/// Add or replace the archive comment (`c`) in a RAR5 archive.
pub fn add_comment_rar5(path: &Path, comment: &str) -> Result<()> {
    add_comment_rar5_with_password(path, comment, None)
}

/// Like [`add_comment_rar5`], supporting `-hp` encrypted-header archives when
/// the password is supplied. Rebuilds RR if present and keeps QO in sync.
pub fn add_comment_rar5_with_password(
    path: &Path,
    comment: &str,
    password: Option<&[u8]>,
) -> Result<()> {
    if comment.len() > 62_000 {
        return Err(RarError::LimitExceeded("archive comment > 62000 bytes"));
    }
    let data = fs::read(path)?;
    let ar = Rar5Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
    if ar.has_encrypted_headers && !ar.headers_decrypted {
        return Err(RarError::PasswordRequired);
    }
    let ctx = rar5_header_ctx(&ar, password)?;
    let parts = parse_rar5_parts(&data, &ar)?;
    if parts.main_flags & 0x10 != 0 {
        return Err(RarError::Locked);
    }
    if parts.main_flags & 0x1 != 0 {
        return Err(RarError::UnsupportedFeature(
            "comment insertion in multi-volume RAR5 archives is not supported".to_string(),
        ));
    }
    let new_cmt = rar5_build_service_block(b"CMT", comment.as_bytes(), &ctx, 0, true)?;
    let body = parts.body_bytes();
    let has_qo = !parts.qo_block.is_empty();
    let has_rr = !parts.rr_block.is_empty();
    let new_flags = (parts.main_flags & !0x8) | if has_rr { 0x8 } else { 0 };
    let sample = rar5_build_main(
        &parts,
        new_flags,
        has_qo.then_some(0),
        has_rr.then_some(0),
        &ctx,
    )?;
    let main_len = sample.len();
    let qo_rel = has_qo.then_some((main_len + new_cmt.len() + body.len()) as u64);
    let rr_rel =
        has_rr.then_some((main_len + new_cmt.len() + body.len() + parts.qo_block.len()) as u64);
    let new_main = rar5_build_main(&parts, new_flags, qo_rel, rr_rel, &ctx)?;
    if new_main.len() != main_len {
        return Err(RarError::InvalidHeader("main header length changed"));
    }
    let mut protected = Vec::new();
    protected.extend_from_slice(&parts.prefix);
    protected.extend_from_slice(&new_main);
    protected.extend_from_slice(&new_cmt);
    protected.extend_from_slice(&body);
    protected.extend_from_slice(&parts.qo_block);
    let mut out = protected.clone();
    if has_rr {
        let percent = parts.rr_percent.unwrap_or(3);
        out.extend_from_slice(&rar5_build_rr_block(&protected, percent, &ctx)?);
    }
    out.extend_from_slice(&parts.end_tail);
    fs::write(path, out)?;
    Ok(())
}

fn host_os_code(host: HostOs) -> u64 {
    match host {
        HostOs::Windows => 0,
        HostOs::Unix => 1,
        HostOs::Other(v) => v,
    }
}

fn encode_file_extra_records(records: &[FileExtraRecord]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for rec in records {
        let encoded = match rec {
            FileExtraRecord::Encryption(e) => {
                let mut p = Vec::new();
                write_vint(&mut p, e.version);
                write_vint(&mut p, e.flags);
                p.push(e.kdf_count);
                p.extend_from_slice(&e.salt);
                p.extend_from_slice(&e.iv);
                if e.flags & 0x1 != 0 {
                    p.extend_from_slice(&e.check_value.unwrap_or([0u8; 12]));
                }
                extra_record(0x01, &p)
            }
            FileExtraRecord::Hash(h) => {
                let mut p = Vec::new();
                write_vint(&mut p, h.hash_type);
                p.extend_from_slice(&h.digest);
                extra_record(0x02, &p)
            }
            FileExtraRecord::Time(t) => {
                let mut p = Vec::new();
                write_vint(&mut p, t.flags);
                let unix = t.is_unix();
                let write_time = |p: &mut Vec<u8>, v: u64| {
                    if unix {
                        p.extend_from_slice(&(v as u32).to_le_bytes());
                    } else {
                        p.extend_from_slice(&v.to_le_bytes());
                    }
                };
                if t.flags & 0x2 != 0 {
                    write_time(&mut p, t.mtime.unwrap_or(0));
                }
                if t.flags & 0x4 != 0 {
                    write_time(&mut p, t.ctime.unwrap_or(0));
                }
                if t.flags & 0x8 != 0 {
                    write_time(&mut p, t.atime.unwrap_or(0));
                }
                if unix && t.flags & 0x10 != 0 {
                    if t.flags & 0x2 != 0 {
                        p.extend_from_slice(&t.mtime_ns.unwrap_or(0).to_le_bytes());
                    }
                    if t.flags & 0x4 != 0 {
                        p.extend_from_slice(&t.ctime_ns.unwrap_or(0).to_le_bytes());
                    }
                    if t.flags & 0x8 != 0 {
                        p.extend_from_slice(&t.atime_ns.unwrap_or(0).to_le_bytes());
                    }
                }
                extra_record(0x03, &p)
            }
            FileExtraRecord::Version { flags, version } => {
                let mut p = Vec::new();
                write_vint(&mut p, *flags);
                write_vint(&mut p, *version);
                extra_record(0x04, &p)
            }
            FileExtraRecord::Redirection(r) => {
                let mut p = Vec::new();
                write_vint(&mut p, r.redir_type);
                write_vint(&mut p, r.flags);
                write_vint(&mut p, r.target.len() as u64);
                p.extend_from_slice(r.target.as_bytes());
                extra_record(0x05, &p)
            }
            FileExtraRecord::UnixOwner(o) => {
                let mut p = Vec::new();
                write_vint(&mut p, o.flags);
                if let Some(name) = &o.user_name {
                    write_vint(&mut p, name.len() as u64);
                    p.extend_from_slice(name);
                }
                if let Some(name) = &o.group_name {
                    write_vint(&mut p, name.len() as u64);
                    p.extend_from_slice(name);
                }
                if let Some(uid) = o.uid {
                    write_vint(&mut p, uid);
                }
                if let Some(gid) = o.gid {
                    write_vint(&mut p, gid);
                }
                extra_record(0x06, &p)
            }
            FileExtraRecord::ServiceData(d) => extra_record(0x07, d),
            FileExtraRecord::Unknown { type_id, data } => extra_record(*type_id, data),
        };
        out.extend_from_slice(&encoded);
    }
    Ok(out)
}

fn build_file_header_with_name(
    header: &Rar5Header,
    file: &FileHeader,
    new_name: &str,
) -> Result<Vec<u8>> {
    let mut specific = Vec::new();
    write_vint(&mut specific, file.file_flags);
    write_vint(&mut specific, file.unpacked_size);
    write_vint(&mut specific, file.attributes);
    if let Some(m) = file.mtime {
        specific.extend_from_slice(&m.to_le_bytes());
    }
    if let Some(crc) = file.data_crc32 {
        specific.extend_from_slice(&crc.to_le_bytes());
    }
    write_vint(&mut specific, file.compression.raw);
    write_vint(&mut specific, host_os_code(file.host_os));
    write_vint(&mut specific, new_name.len() as u64);
    specific.extend_from_slice(new_name.as_bytes());
    let extra = encode_file_extra_records(&file.extra_records)?;
    let data_size = if header.flags & 0x2 != 0 {
        Some(header.data_size)
    } else {
        None
    };
    build_header(2, header.flags & !0x3, &specific, &extra, data_size)
}

/// `ch` metadata/name update for a single-volume RAR5 archive: optionally
/// lowercases/uppercases member names and/or stores the current archive name
/// and time in the main `Metadata` record. QO and RR are rebuilt; encrypted
/// headers (`-hp`) require `password`.
pub fn ch_update_rar5_with_password(
    path: &Path,
    lowercase: bool,
    uppercase: bool,
    save_metadata: bool,
    password: Option<&[u8]>,
) -> Result<usize> {
    let data = fs::read(path)?;
    let ar = Rar5Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
    if ar.has_encrypted_headers && !ar.headers_decrypted {
        return Err(RarError::PasswordRequired);
    }
    let ctx = rar5_header_ctx(&ar, password)?;
    let mut parts = parse_rar5_parts(&data, &ar)?;
    if parts.main_flags & 0x10 != 0 {
        return Err(RarError::Locked);
    }
    if parts.main_flags & 0x1 != 0 {
        return Err(RarError::UnsupportedFeature(
            "ch on multi-volume RAR5 archives is not supported".to_string(),
        ));
    }
    if !lowercase && !uppercase && !save_metadata {
        return Ok(0);
    }
    if save_metadata {
        let archive_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive.rar".to_string());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let rec = MainExtraRecord::Metadata {
            flags: 0x0f,
            name: Some(archive_name),
            time_raw: Some(nanos),
            time_bytes: Some(8),
        };
        if let Some(pos) = parts
            .extras
            .iter()
            .position(|r| matches!(r, MainExtraRecord::Metadata { .. }))
        {
            parts.extras[pos] = rec;
        } else {
            parts.extras.push(rec);
        }
    }
    let mut blocks: Vec<(HeaderType, Vec<u8>, Vec<u8>)> = Vec::new();
    let mut changed = 0usize;
    for (h, raw) in parts.body.drain(..) {
        let header_len = (h.data_offset - h.offset) as usize;
        if header_len > raw.len() {
            return Err(RarError::InvalidHeader("header length exceeds block"));
        }
        let data_area = raw[header_len..].to_vec();
        if h.header_type == HeaderType::File {
            let f = h
                .file_header()
                .ok_or(RarError::InvalidHeader("missing file header"))?
                .clone();
            let new_name = if lowercase {
                f.name.to_lowercase()
            } else if uppercase {
                f.name.to_uppercase()
            } else {
                f.name.clone()
            };
            if new_name != f.name {
                let plain = build_file_header_with_name(&h, &f, &new_name)?;
                let disk = rar5_encode_header(plain, &ctx)?;
                blocks.push((HeaderType::File, disk, data_area));
                changed += 1;
            } else {
                blocks.push((HeaderType::File, raw[..header_len].to_vec(), data_area));
            }
        } else {
            blocks.push((h.header_type, raw[..header_len].to_vec(), data_area));
        }
    }
    let body_len: usize = blocks.iter().map(|(_, h, d)| h.len() + d.len()).sum();
    let has_qo = !parts.qo_block.is_empty();
    let has_rr = !parts.rr_block.is_empty();
    let new_flags = (parts.main_flags & !0x8) | if has_rr { 0x8 } else { 0 };
    let sample = rar5_build_main(
        &parts,
        new_flags,
        has_qo.then_some(0),
        has_rr.then_some(0),
        &ctx,
    )?;
    let main_len = sample.len();
    let base_abs = main_len + parts.cmt_block.len();
    let qo_abs = base_abs + body_len;
    let qo_block = if has_qo {
        let mut entries = Vec::new();
        let mut off = base_abs;
        for (typ, hd, da) in &blocks {
            if *typ == HeaderType::File {
                entries.push((off, hd.clone()));
            }
            off += hd.len() + da.len();
        }
        rar5_build_qo_block(&entries, qo_abs, &ctx)?
    } else {
        Vec::new()
    };
    let qo_rel = has_qo.then_some(qo_abs as u64);
    let rr_abs = qo_abs + qo_block.len();
    let rr_rel = has_rr.then_some(rr_abs as u64);
    let new_main = rar5_build_main(&parts, new_flags, qo_rel, rr_rel, &ctx)?;
    if new_main.len() != main_len {
        return Err(RarError::InvalidHeader("main header length changed"));
    }
    let mut protected = Vec::new();
    protected.extend_from_slice(&parts.prefix);
    protected.extend_from_slice(&new_main);
    protected.extend_from_slice(&parts.cmt_block);
    for (_, hd, da) in &blocks {
        protected.extend_from_slice(hd);
        protected.extend_from_slice(da);
    }
    protected.extend_from_slice(&qo_block);
    let mut out = protected.clone();
    if has_rr {
        let percent = parts.rr_percent.unwrap_or(3);
        out.extend_from_slice(&rar5_build_rr_block(&protected, percent, &ctx)?);
    }
    out.extend_from_slice(&parts.end_tail);
    fs::write(path, out)?;
    Ok(changed)
}

/// `ch -amr` for RAR5: restore the archive file name and modification time
/// from the main header `Metadata` extra record (`-ams`). Returns the final
/// archive path and whether anything was renamed.
pub fn restore_archive_metadata_rar5(path: &Path) -> Result<(PathBuf, bool)> {
    let data = fs::read(path)?;
    let ar = Rar5Archive::open(Cursor::new(data))?;
    if ar.has_encrypted_headers {
        return Err(RarError::UnsupportedFeature(
            "restoring archive metadata requires plaintext headers (use `cw`/manual for -hp)"
                .to_string(),
        ));
    }
    let main = ar
        .main_header()
        .ok_or(RarError::InvalidHeader("missing main header"))?;
    let (_, _, extras) = main
        .main_header()
        .ok_or(RarError::InvalidHeader("invalid main header"))?;
    let mut original_name = None;
    let mut original_time = None;
    for rec in extras {
        if let MainExtraRecord::Metadata {
            name,
            time_raw,
            time_bytes,
            ..
        } = rec
        {
            original_name = name.clone();
            original_time = time_raw.and_then(|t| match time_bytes {
                Some(4) => Some(t as u32 as u64),
                _ => Some(t),
            });
        }
    }
    let Some(orig) = original_name else {
        return Err(RarError::NoFiles);
    };
    if orig.is_empty() || orig.contains(['/', '\\']) || orig == "." || orig == ".." {
        return Err(RarError::InvalidHeader("invalid original archive name"));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let target = parent.join(&orig);
    let mut final_path = path.to_path_buf();
    let mut renamed = false;
    if target != path {
        if target.exists() {
            return Err(RarError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("target archive already exists: {}", target.display()),
            )));
        }
        fs::rename(path, &target)?;
        final_path = target;
        renamed = true;
    }
    if let Some(ft) = original_time {
        let secs = if ft > 1_000_000_000_000_000_000 {
            ft / 1_000_000_000
        } else {
            ft
        };
        let when = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        let file = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&final_path)?;
        file.set_times(fs::FileTimes::new().set_modified(when))?;
    }
    Ok((final_path, renamed))
}

/// Add or replace the archive comment in a plaintext-header RAR4 archive.
pub fn add_comment_rar4(path: &Path, comment: &str) -> Result<()> {
    add_comment_rar4_with_password(path, comment, None)
}

/// Like [`add_comment_rar4`], supporting `-hp` encrypted-header archives when
/// the password is supplied.
pub fn add_comment_rar4_with_password(
    path: &Path,
    comment: &str,
    password: Option<&[u8]>,
) -> Result<()> {
    use crate::encode::rar4::build_comment_block_for_ops;
    use crate::format::rar4::main_flags;
    if comment.len() > 62_000 {
        return Err(RarError::LimitExceeded("archive comment > 62000 bytes"));
    }
    let mut data = fs::read(path)?;
    let ar = Rar4Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
    if ar.has_encrypted_headers && !ar.headers_decrypted {
        return Err(RarError::PasswordRequired);
    }
    if ar.main_flags & main_flags::LOCK != 0 {
        return Err(RarError::Locked);
    }
    if ar.main_flags & main_flags::VOLUME != 0 {
        return Err(RarError::UnsupportedFeature(
            "comment insertion in multi-volume RAR4 archives is not supported".to_string(),
        ));
    }
    if ar.headers.iter().any(|h| {
        matches!(
            &h.payload,
            crate::format::rar4::Rar4Payload::Service(f) if f.name == "RR"
        ) || matches!(
            &h.payload,
            crate::format::rar4::Rar4Payload::OldRecovery { .. }
        )
    }) {
        return Err(RarError::UnsupportedFeature(
            "comment insertion in RAR4 archives with RR is not supported".to_string(),
        ));
    }
    let main = ar
        .main_header()
        .ok_or(RarError::InvalidHeader("missing main header"))?;
    let main_end = main.next_offset as usize;
    let old_cmt = ar
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "CMT"))
        .map(|h| (h.offset as usize, h.next_offset as usize));
    if let Some((start, end)) = old_cmt {
        if start >= main_end && end <= data.len() && start < end {
            data.drain(start..end);
        }
    }
    let block =
        build_comment_block_for_ops(comment.as_bytes(), password, ar.has_encrypted_headers)?;
    if main_end > data.len() {
        return Err(RarError::Truncated("RAR4 main header"));
    }
    data.splice(main_end..main_end, block);
    fs::write(path, data)?;
    Ok(())
}

/// Read the archive comment from RAR4/RAR5 (plaintext or encrypted headers).
pub fn read_archive_comment(path: &Path, password: Option<&[u8]>) -> Result<Option<String>> {
    let data = fs::read(path)?;
    match detect_signature(&data) {
        ArchiveKind::Rar5 => {
            let ar = Rar5Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
            let mut cur = Cursor::new(data);
            ar.comment_with_password(&mut cur, password)
        }
        ArchiveKind::Rar4 => {
            let ar = Rar4Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
            let Some(cmt) = ar
                .services()
                .find(|h| h.service_header().is_some_and(|s| s.name == "CMT"))
            else {
                return Ok(None);
            };
            let start = cmt.data_offset as usize;
            let end = start + cmt.add_size as usize;
            if end > data.len() {
                return Err(RarError::Truncated("RAR4 CMT data"));
            }
            let f = cmt.service_header().unwrap();
            let raw = &data[start..end];
            let mut plain = if f.encrypted {
                let pw = password.ok_or(RarError::PasswordRequired)?;
                if let Some(method) = LegacyMethod::for_unp_ver(f.unp_ver) {
                    let mut cipher = LegacyCipher::from_password(method, pw);
                    let mut buf = raw.to_vec();
                    cipher.decrypt(&mut buf)?;
                    buf
                } else {
                    let keys = Rar4Keys::derive(pw, f.salt.as_ref())?;
                    cbc_decrypt128(&keys.key, &keys.iv, raw)?
                }
            } else {
                raw.to_vec()
            };
            let unpacked = if f.method == 0x30 || f.method == 0 {
                let n = usize::try_from(f.unp_size)
                    .map_err(|_| RarError::LimitExceeded("RAR4 CMT size"))?;
                if plain.len() < n {
                    return Err(RarError::Truncated("RAR4 CMT stored data"));
                }
                plain.truncate(n);
                plain
            } else if matches!(f.unp_ver, 29 | 36) {
                Rar29Decoder::new().decode_file(&plain, f.unp_size, false)?
            } else {
                return Err(RarError::UnsupportedVersion(f.unp_ver as u64));
            };
            if f.file_crc != 0xFFFF_FFFF {
                let actual = crc32(&unpacked);
                if actual != f.file_crc {
                    return Err(RarError::ChecksumMismatch {
                        name: "CMT".to_string(),
                        kind: "CRC32",
                        expected: format!("{:08X}", f.file_crc),
                        actual: format!("{actual:08X}"),
                    });
                }
            }
            let end_pos = unpacked
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(unpacked.len());
            Ok(Some(
                String::from_utf8_lossy(&unpacked[..end_pos])
                    .trim_end()
                    .to_string(),
            ))
        }
        _ => Ok(None),
    }
}

/// Add or replace the RAR4 recovery record (`rr`) in a plaintext-header
/// single-volume archive.
pub fn add_recovery_record_rar4(path: &Path, amount: u64, is_percent: bool) -> Result<()> {
    update_recovery_record_rar4(path, amount, is_percent, None).map(|_| ())
}

/// Add or replace the RAR4 recovery record on every volume of the archive set.
/// Encrypted-header volumes require `password`; the new RR header is encrypted
/// with the header key while its data area stays in clear.
pub fn update_recovery_record_rar4(
    path: &Path,
    amount: u64,
    is_percent: bool,
    password: Option<&[u8]>,
) -> Result<Vec<PathBuf>> {
    use crate::encode::rar4::encrypt_rar4_header_for_ops;
    use crate::encode::rar4_rr::{build_rr4_data, build_rr4_header_plain, rr4_layout};
    use crate::format::rar4::{main_flags, Rar4Header, Rar4Payload};
    let paths = crate::rar4_extract::discover_rar4_volume_paths(path)?;
    let mut updates: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(paths.len());
    for p in &paths {
        let data = fs::read(p)?;
        if detect_signature(&data) != ArchiveKind::Rar4 {
            return Err(RarError::UnsupportedFormat("not a RAR4 archive"));
        }
        let ar = Rar4Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
        if ar.has_encrypted_headers && !ar.headers_decrypted {
            return Err(RarError::PasswordRequired);
        }
        if ar.main_flags & main_flags::LOCK != 0 {
            return Err(RarError::Locked);
        }
        let main = ar
            .main_header()
            .ok_or(RarError::InvalidHeader("missing RAR4 main header"))?;
        let end = ar
            .headers
            .iter()
            .rev()
            .find(|h| h.block_type == crate::format::rar4::BLOCK_END)
            .ok_or(RarError::InvalidHeader("missing RAR4 end header"))?;
        let is_rr = |h: &Rar4Header| match &h.payload {
            Rar4Payload::Service(f) => f.name == "RR",
            Rar4Payload::OldRecovery { .. } => true,
            _ => false,
        };
        let old_rr = ar.headers.iter().find(|h| is_rr(h));
        let body_end = old_rr
            .filter(|h| h.offset < end.offset)
            .map(|h| h.offset as usize)
            .unwrap_or(end.offset as usize);
        if body_end > data.len() || end.offset as usize > data.len() {
            return Err(RarError::Truncated("RAR4 archive layout"));
        }
        let mut protected = data[..body_end].to_vec();
        let mo = main.offset as usize;
        if mo + 13 > protected.len() {
            return Err(RarError::Truncated("RAR4 main header"));
        }
        let flags = ar.main_flags | main_flags::PROTECT;
        protected[mo + 3..mo + 5].copy_from_slice(&flags.to_le_bytes());
        let crc = (crc32(&protected[mo + 2..mo + 13]) & 0xFFFF) as u16;
        protected[mo..mo + 2].copy_from_slice(&crc.to_le_bytes());
        let (total_blocks, rec_sectors, data_size) =
            rr4_layout(protected.len() as u64, amount, is_percent)?;
        let rr_data = build_rr4_data(&protected, rec_sectors, total_blocks)?;
        if rr_data.len() as u64 != data_size {
            return Err(RarError::InvalidHeader("RAR4 RR data size mismatch"));
        }
        let rr_header_plain =
            build_rr4_header_plain(data_size, crc32(&rr_data), rec_sectors, total_blocks)?;
        let rr_header = if ar.has_encrypted_headers {
            let pw = password.ok_or(RarError::PasswordRequired)?;
            encrypt_rar4_header_for_ops(&rr_header_plain, pw)?
        } else {
            rr_header_plain
        };
        let mut out = protected;
        out.extend_from_slice(&rr_header);
        out.extend_from_slice(&rr_data);
        out.extend_from_slice(&data[end.offset as usize..]);
        updates.push((p.clone(), out));
    }
    for (p, bytes) in &updates {
        fs::write(p, bytes)?;
    }
    Ok(paths)
}

/// Add or replace the RAR5 recovery record (`rr`).
pub fn add_recovery_record_rar5(path: &Path, percent: u64) -> Result<()> {
    add_recovery_record_rar5_with_password(path, percent, None)
}

/// Like [`add_recovery_record_rar5`], supporting `-hp` encrypted headers when
/// the password is supplied. The RR header is encrypted with the header key;
/// its parity data area stays in clear, matching `rar 7.30`.
pub fn add_recovery_record_rar5_with_password(
    path: &Path,
    percent: u64,
    password: Option<&[u8]>,
) -> Result<()> {
    if percent == 0 || percent > 1000 {
        return Err(RarError::InvalidHeader("recovery percent out of range"));
    }
    let data = fs::read(path)?;
    let ar = Rar5Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
    if ar.has_encrypted_headers && !ar.headers_decrypted {
        return Err(RarError::PasswordRequired);
    }
    let ctx = rar5_header_ctx(&ar, password)?;
    let parts = parse_rar5_parts(&data, &ar)?;
    if parts.main_flags & 0x10 != 0 {
        return Err(RarError::Locked);
    }
    if parts.main_flags & 0x1 != 0 {
        return Err(RarError::UnsupportedFeature(
            "adding RR to multi-volume RAR5 archives in place is not supported".to_string(),
        ));
    }
    let body = parts.body_bytes();
    let has_qo = !parts.qo_block.is_empty();
    let new_flags = parts.main_flags | 0x8;
    let sample = rar5_build_main(&parts, new_flags, has_qo.then_some(0), Some(0), &ctx)?;
    let main_len = sample.len();
    let qo_rel = has_qo.then_some((main_len + parts.cmt_block.len() + body.len()) as u64);
    let rr_abs = main_len + parts.cmt_block.len() + body.len() + parts.qo_block.len();
    let new_main = rar5_build_main(&parts, new_flags, qo_rel, Some(rr_abs as u64), &ctx)?;
    if new_main.len() != main_len {
        return Err(RarError::InvalidHeader("main header length changed"));
    }
    let mut protected = Vec::new();
    protected.extend_from_slice(&parts.prefix);
    protected.extend_from_slice(&new_main);
    protected.extend_from_slice(&parts.cmt_block);
    protected.extend_from_slice(&body);
    protected.extend_from_slice(&parts.qo_block);
    let rr_block = rar5_build_rr_block(&protected, percent, &ctx)?;
    let mut out = protected;
    out.extend_from_slice(&rr_block);
    out.extend_from_slice(&parts.end_tail);
    fs::write(path, out)?;
    Ok(())
}

/// Create `.rev` recovery volumes for an existing multi-volume RAR5 archive.
pub fn create_rev_volumes_rar5(path: &Path, rec_count: u16) -> Result<Vec<PathBuf>> {
    let paths = discover_volume_paths(path)?;
    if paths.len() < 2 {
        return Err(RarError::InvalidHeader(
            "recovery volumes require a multi-volume archive",
        ));
    }
    let mut volumes = Vec::with_capacity(paths.len());
    for p in &paths {
        let data = fs::read(p)?;
        Rar5Archive::open(Cursor::new(data.as_slice()))?;
        volumes.push(data);
    }
    let revs = build_rev_files(&volumes, rec_count)?;
    let first = &paths[0];
    let dir = first
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = first
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive.part1.rar".to_string());
    let lower = name.to_ascii_lowercase();
    let (prefix, width) = if let Some(stem) = lower.strip_suffix(".rar") {
        if let Some(pos) = stem.rfind("part") {
            let digits = &stem[pos + 4..];
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                (name[..pos + 4].to_string(), digits.len())
            } else {
                (name[..name.len() - 4].to_string(), 1)
            }
        } else {
            (name[..name.len() - 4].to_string(), 1)
        }
    } else {
        (name.clone(), 1)
    };
    let mut out_paths = Vec::new();
    for (i, rev) in revs.iter().enumerate() {
        let p = dir.join(format!("{}{:0width$}.rev", prefix, i + 1, width = width));
        fs::write(&p, rev)?;
        out_paths.push(p);
    }
    Ok(out_paths)
}

/// Delete matching entries from a non-solid, non-RR, single-volume RAR4
/// archive (`d`). Supports encrypted headers when `password` is supplied.
pub fn delete_entries_rar4_with_password(
    path: &Path,
    patterns: &[String],
    password: Option<&[u8]>,
) -> Result<usize> {
    use crate::format::rar4::{main_flags, Rar4Payload, BLOCK_END};
    let data = fs::read(path)?;
    if detect_signature(&data) != ArchiveKind::Rar4 {
        return Err(RarError::UnsupportedFormat("not a RAR4 archive"));
    }
    let ar = Rar4Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
    if ar.has_encrypted_headers && !ar.headers_decrypted {
        return Err(RarError::PasswordRequired);
    }
    if ar.main_flags & main_flags::LOCK != 0 {
        return Err(RarError::Locked);
    }
    if ar.main_flags & main_flags::SOLID != 0 {
        return Err(RarError::UnsupportedFeature(
            "deleting from solid RAR4 archives is not supported".to_string(),
        ));
    }
    if ar.main_flags & main_flags::VOLUME != 0 {
        return Err(RarError::UnsupportedFeature(
            "deleting from multi-volume RAR4 archives is not supported".to_string(),
        ));
    }
    if ar.headers.iter().any(|h| match &h.payload {
        Rar4Payload::Service(f) => f.name == "RR",
        Rar4Payload::OldRecovery { .. } => true,
        _ => false,
    }) {
        return Err(RarError::UnsupportedFeature(
            "deleting from RAR4 archives with RR is not supported".to_string(),
        ));
    }
    let main = ar
        .main_header()
        .ok_or(RarError::InvalidHeader("missing RAR4 main header"))?;
    let end = ar
        .headers
        .iter()
        .rev()
        .find(|h| h.block_type == BLOCK_END)
        .ok_or(RarError::InvalidHeader("missing RAR4 end header"))?;
    let main_end = main.next_offset as usize;
    if main_end > data.len() || end.offset as usize > data.len() {
        return Err(RarError::Truncated("RAR4 archive layout"));
    }
    let mut kept = Vec::new();
    let mut deleted = 0usize;
    let mut kept_files = 0usize;
    for h in &ar.headers {
        if h.offset < main.next_offset || h.block_type == BLOCK_END {
            continue;
        }
        match &h.payload {
            Rar4Payload::File(f) => {
                if name_matches(patterns, &f.name) {
                    deleted += 1;
                    continue;
                }
                kept_files += 1;
                kept.extend_from_slice(&data[h.offset as usize..h.next_offset as usize]);
            }
            Rar4Payload::Service(f) if f.name == "CMT" => {
                kept.extend_from_slice(&data[h.offset as usize..h.next_offset as usize]);
            }
            _ => {}
        }
    }
    if deleted == 0 {
        return Ok(0);
    }
    if kept_files == 0 {
        fs::remove_file(path)?;
        return Ok(deleted);
    }
    let mut out = Vec::with_capacity(main_end + kept.len() + (data.len() - end.offset as usize));
    out.extend_from_slice(&data[..main_end]);
    out.extend_from_slice(&kept);
    out.extend_from_slice(&data[end.offset as usize..]);
    fs::write(path, out)?;
    Ok(deleted)
}

/// Delete matching entries from a non-solid plaintext-header RAR4 archive.
pub fn delete_entries_rar4(path: &Path, patterns: &[String]) -> Result<usize> {
    delete_entries_rar4_with_password(path, patterns, None)
}

/// Delete matching entries from a RAR5 archive (`d`).
pub fn delete_entries_rar5(path: &Path, patterns: &[String]) -> Result<usize> {
    delete_entries_rar5_with_password(path, patterns, None)
}

fn rar5_temp_path(root: &Path, name: &str) -> Option<PathBuf> {
    let mut out = root.to_path_buf();
    for part in name.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        out.push(part);
    }
    Some(out)
}

static SOLID_DELETE_CWD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn delete_solid_rar5_with_password(
    path: &Path,
    data: &[u8],
    ar: &Rar5Archive,
    patterns: &[String],
    password: Option<&[u8]>,
) -> Result<usize> {
    let mut deleted = 0usize;
    let mut matched: Vec<(String, bool)> = Vec::new();
    let mut remaining: Vec<(String, bool)> = Vec::new();
    for h in ar.files() {
        let Some(f) = h.file_header() else {
            continue;
        };
        if name_matches(patterns, &f.name) {
            deleted += 1;
            matched.push((f.name.clone(), f.is_directory()));
        } else {
            remaining.push((f.name.clone(), f.is_directory()));
        }
    }
    if deleted == 0 {
        return Ok(0);
    }
    if remaining.is_empty() {
        let _ = fs::remove_file(path);
        return Ok(deleted);
    }
    let comment = ar.comment_with_password(&mut Cursor::new(data), password)?;
    let any_encrypted = ar.has_encrypted_headers
        || ar
            .files()
            .any(|h| h.file_header().is_some_and(|f| f.encryption().is_some()));
    let mut method = 0u8;
    for h in ar.files() {
        if let Some(f) = h.file_header() {
            method = method.max(f.compression.method.code());
        }
    }
    let hash_blake = ar
        .files()
        .any(|h| h.file_header().is_some_and(|f| f.file_hash().is_some()));
    let has_qo = ar
        .services()
        .any(|h| h.service_header().is_some_and(|s| s.name == "QO"));
    let rr_percent = ar
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "RR"))
        .and_then(|h| h.service_header())
        .and_then(|s| s.service_data())
        .and_then(|d| crate::format::rar5::service::parse_recovery_percent(d).ok());
    let solid_flag = ar
        .main_header()
        .and_then(|h| h.main_header())
        .is_some_and(|(f, _, _)| f & 0x4 != 0);

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!(
        "rar-rs-solid-delete-{}-{stamp}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    let result = (|| -> Result<usize> {
        let set = crate::volume::Rar5VolumeSet::open_path(path, password)?;
        let extract_opts = crate::extract::ExtractOptions {
            overwrite: true,
            password: password.map(|p| String::from_utf8_lossy(p).into_owned()),
            ..crate::extract::ExtractOptions::default()
        };
        set.extract(&tmp, &extract_opts)?;
        for (name, is_dir) in &matched {
            let Some(target) = rar5_temp_path(&tmp, name) else {
                continue;
            };
            if *is_dir {
                let _ = fs::remove_dir(&target);
            } else {
                let _ = fs::remove_file(&target);
            }
        }
        let dir_set: std::collections::HashSet<&str> = remaining
            .iter()
            .filter(|(_, is_dir)| *is_dir)
            .map(|(n, _)| n.as_str())
            .collect();
        let mut inputs: Vec<PathBuf> = Vec::new();
        for (name, _) in &remaining {
            let mut covered_by_dir = false;
            let mut cur = name.as_str();
            while let Some(pos) = cur.rfind('/') {
                cur = &cur[..pos];
                if dir_set.contains(cur) {
                    covered_by_dir = true;
                    break;
                }
            }
            if !covered_by_dir {
                inputs.push(PathBuf::from(name));
            }
        }
        if inputs.is_empty() {
            let _ = fs::remove_file(path);
            return Ok(deleted);
        }
        let abs_archive = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        let (password_str, encrypt_headers) = if any_encrypted {
            let pw = password.ok_or(RarError::PasswordRequired)?;
            let s = std::str::from_utf8(pw)
                .map_err(|_| RarError::UnsupportedFeature("non-UTF-8 password".to_string()))?;
            (Some(s.to_string()), ar.has_encrypted_headers)
        } else {
            (None, false)
        };
        let opts = crate::encode::WriteOptions {
            method,
            solid: solid_flag,
            sort_solid: false,
            comment,
            hash_blake2sp: hash_blake,
            quick_open: if has_qo {
                crate::encode::QuickOpenMode::Enabled
            } else {
                crate::encode::QuickOpenMode::Disabled
            },
            recovery_percent: rr_percent,
            password: password_str,
            encrypt_headers,
            ..crate::encode::WriteOptions::default()
        };
        let _guard = SOLID_DELETE_CWD_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let old_cwd = std::env::current_dir()?;
        std::env::set_current_dir(&tmp)?;
        let created = crate::encode::create_archive(&abs_archive, &inputs, &opts);
        let _ = std::env::set_current_dir(&old_cwd);
        created?;
        Ok(deleted)
    })();
    let _ = fs::remove_dir_all(&tmp);
    result
}

/// Delete matching entries from a RAR5 archive. Supports `-hp` encrypted
/// headers and encrypted file data (with `password`), plus solid archives
/// (which are decoded and recreated). QO and RR services are rebuilt.
pub fn delete_entries_rar5_with_password(
    path: &Path,
    patterns: &[String],
    password: Option<&[u8]>,
) -> Result<usize> {
    let data = fs::read(path)?;
    let ar = Rar5Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
    if ar.has_encrypted_headers && !ar.headers_decrypted {
        return Err(RarError::PasswordRequired);
    }
    let main = ar
        .main_header()
        .ok_or(RarError::InvalidHeader("missing main header"))?;
    let (old_flags, _, _) = main
        .main_header()
        .ok_or(RarError::InvalidHeader("invalid main header"))?;
    if old_flags & 0x10 != 0 {
        return Err(RarError::Locked);
    }
    if old_flags & 0x1 != 0 {
        return Err(RarError::UnsupportedFeature(
            "deleting from multi-volume RAR5 archives is not supported".to_string(),
        ));
    }
    if old_flags & 0x4 != 0 {
        return delete_solid_rar5_with_password(path, &data, &ar, patterns, password);
    }
    let ctx = rar5_header_ctx(&ar, password)?;
    let mut parts = parse_rar5_parts(&data, &ar)?;

    let mut deleted = 0usize;
    let mut kept_blocks: Vec<(Rar5Header, Vec<u8>)> = Vec::new();
    let mut kept_files = 0usize;
    let mut drop_dependents = false;
    let old_body = std::mem::take(&mut parts.body);
    for (h, raw) in old_body {
        match h.header_type {
            HeaderType::File => {
                let name = h.file_header().map(|f| f.name.clone()).unwrap_or_default();
                if name_matches(patterns, &name) {
                    deleted += 1;
                    drop_dependents = true;
                } else {
                    kept_files += 1;
                    drop_dependents = false;
                    kept_blocks.push((h, raw));
                }
            }
            HeaderType::Service if h.flags & 0x20 != 0 && drop_dependents => {}
            _ => {
                drop_dependents = false;
                kept_blocks.push((h, raw));
            }
        }
    }
    if deleted == 0 {
        return Ok(0);
    }
    if kept_files == 0 {
        fs::remove_file(path)?;
        return Ok(deleted);
    }
    let mut body_bytes = Vec::new();
    for (_, raw) in &kept_blocks {
        body_bytes.extend_from_slice(raw);
    }
    let has_qo = !parts.qo_block.is_empty();
    let has_rr = !parts.rr_block.is_empty();
    let new_flags = (parts.main_flags & !0x8) | if has_rr { 0x8 } else { 0 };
    let sample = rar5_build_main(
        &parts,
        new_flags,
        has_qo.then_some(0),
        has_rr.then_some(0),
        &ctx,
    )?;
    let main_len = sample.len();
    let base_abs = main_len + parts.cmt_block.len();
    let qo_abs = base_abs + body_bytes.len();
    let qo_block = if has_qo {
        let mut entries = Vec::new();
        let mut off = base_abs;
        for (h, raw) in &kept_blocks {
            if h.header_type == HeaderType::File {
                let hdr_len = (h.data_offset - h.offset) as usize;
                if hdr_len > raw.len() {
                    return Err(RarError::InvalidHeader("invalid file header length"));
                }
                entries.push((off, raw[..hdr_len].to_vec()));
            }
            off += raw.len();
        }
        rar5_build_qo_block(&entries, qo_abs, &ctx)?
    } else {
        Vec::new()
    };
    let qo_rel = has_qo.then_some(qo_abs as u64);
    let rr_abs = qo_abs + qo_block.len();
    let rr_rel = has_rr.then_some(rr_abs as u64);
    let new_main = rar5_build_main(&parts, new_flags, qo_rel, rr_rel, &ctx)?;
    if new_main.len() != main_len {
        return Err(RarError::InvalidHeader("main header length changed"));
    }
    let mut protected = Vec::new();
    protected.extend_from_slice(&parts.prefix);
    protected.extend_from_slice(&new_main);
    protected.extend_from_slice(&parts.cmt_block);
    protected.extend_from_slice(&body_bytes);
    protected.extend_from_slice(&qo_block);
    let mut out = protected.clone();
    if has_rr {
        let percent = parts.rr_percent.unwrap_or(3);
        out.extend_from_slice(&rar5_build_rr_block(&protected, percent, &ctx)?);
    }
    out.extend_from_slice(&parts.end_tail);
    fs::write(path, out)?;
    Ok(deleted)
}

/// Return true if the archive has encrypted headers.
pub fn archive_has_encrypted_headers(path: &Path) -> Result<bool> {
    let data = fs::read(path)?;
    match detect_signature(&data) {
        ArchiveKind::Rar5 => Ok(Rar5Archive::open(Cursor::new(data))?.has_encrypted_headers),
        ArchiveKind::Rar4 => Ok(Rar4Archive::open(Cursor::new(data))?.has_encrypted_headers),
        _ => Ok(false),
    }
}

/// Return the archive main flags (RAR5 archive flags, RAR4 main flags, RAR13 flags).
pub fn archive_main_flags(path: &Path) -> Result<u64> {
    let data = fs::read(path)?;
    match detect_signature(&data) {
        ArchiveKind::Rar5 => Ok(Rar5Archive::open(Cursor::new(data))?
            .main_header()
            .and_then(|h| h.main_header())
            .map(|(f, _, _)| f)
            .unwrap_or(0)),
        ArchiveKind::Rar4 => Ok(Rar4Archive::open(Cursor::new(data))?.main_flags as u64),
        ArchiveKind::Rar13_14 => Ok(Rar13Archive::open(Cursor::new(data))?.main_flags as u64),
        _ => Ok(0),
    }
}

/// Detect archive kind from bytes (helper for CLI).
pub fn detect_archive_kind(data: &[u8]) -> ArchiveKind {
    detect_signature(data)
}

#[allow(dead_code)]
fn _keep_consts() -> (&'static [u8], &'static [u8]) {
    (RAR4_MAGIC, RAR5_MAGIC)
}
