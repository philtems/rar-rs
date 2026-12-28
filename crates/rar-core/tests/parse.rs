use std::io::Cursor;

use rar_core::format::rar5::extra::{FileExtraRecord, MainExtraRecord};
use rar_core::format::rar5::header::{
    archive_flags, file_flags, header_flags, HeaderPayload, HeaderType,
};
use rar_core::format::rar5::service::{
    parse_quick_open, parse_recovery_percent, parse_recovery_record_header,
};
use rar_core::format::types::ArchiveKind;
use rar_core::{Rar5Archive, RarError};

const BASIC: &[u8] = include_bytes!("fixtures/basic.rar");
const COMMENT: &[u8] = include_bytes!("fixtures/comment.rar");
const SOLID: &[u8] = include_bytes!("fixtures/solid.rar");
const RR: &[u8] = include_bytes!("fixtures/rr.rar");
const ENCHEAD: &[u8] = include_bytes!("fixtures/enchead.rar");
const VOL1: &[u8] = include_bytes!("fixtures/vol.part1.rar");
const VOL2: &[u8] = include_bytes!("fixtures/vol.part2.rar");
const VOL3: &[u8] = include_bytes!("fixtures/vol.part3.rar");

fn open(data: &[u8]) -> Rar5Archive {
    Rar5Archive::open(Cursor::new(data.to_vec())).expect("archive parse")
}

#[test]
fn basic_archive_structure() {
    let ar = open(BASIC);
    assert!(!ar.has_encrypted_headers);
    assert_eq!(ar.signature_offset, 0);
    let types: Vec<_> = ar.headers().iter().map(|h| h.header_type).collect();
    assert_eq!(types.first(), Some(&HeaderType::Main));
    assert_eq!(types.last(), Some(&HeaderType::EndOfArchive));

    let files: Vec<_> = ar
        .files()
        .map(|h| h.file_header().unwrap().name.clone())
        .collect();
    assert_eq!(files, vec!["a.txt".to_string(), "big.txt".to_string()]);

    // Chain consistency: each next header starts at previous data end.
    for pair in ar.headers().windows(2) {
        assert_eq!(pair[0].next_offset, pair[1].offset);
        assert_eq!(
            pair[0].data_offset,
            pair[0].offset + pair[0].total_header_len
        );
    }

    // a.txt created with -htb: BLAKE2sp hash record, no CRC32 field.
    let a = ar.files().next().unwrap();
    let af = a.file_header().unwrap();
    assert_eq!(af.unpacked_size, 12);
    assert_eq!(af.file_flags & file_flags::DATA_CRC32_PRESENT, 0);
    assert!(af.data_crc32.is_none());
    let hash = af
        .file_hash()
        .and_then(|h| h.as_blake2sp())
        .expect("BLAKE2sp");
    assert_eq!(hash.len(), 32);

    // big.txt is compressed (not stored).
    let big = ar.files().nth(1).unwrap();
    let bigf = big.file_header().unwrap();
    assert_ne!(bigf.compression.method, rar_core::CompressionMethod::Store);
    assert!(big.data_size < bigf.unpacked_size);
    assert_eq!(bigf.unpacked_size, 3300);
}

#[test]
fn main_header_locator_present() {
    let ar = open(BASIC);
    let (archive_flags, volume, extras) = ar.headers()[0].main_header().unwrap();
    assert_eq!(archive_flags, 0);
    assert!(volume.is_none());
    assert!(extras
        .iter()
        .any(|r| matches!(r, MainExtraRecord::Locator { .. })));
}

#[test]
fn comment_service() {
    let ar = open(COMMENT);
    let cmt = ar
        .services()
        .find(|h| h.service_header().unwrap().name == "CMT")
        .expect("CMT service");
    let f = cmt.service_header().unwrap();
    assert_eq!(f.compression.method, rar_core::CompressionMethod::Store);
    let mut file = Cursor::new(COMMENT);
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(cmt.data_offset)).unwrap();
    let mut data = vec![0u8; cmt.data_size as usize];
    file.read_exact(&mut data).unwrap();
    let text = String::from_utf8(data).unwrap();
    assert!(text.contains("archive comment line 1"));
    assert_eq!(
        f.data_crc32,
        Some(rar_core::crypto::crc::crc32(text.as_bytes()))
    );
}

#[test]
fn solid_archive_flags() {
    let ar = open(SOLID);
    let (af, _, _) = ar.headers()[0].main_header().unwrap();
    assert_ne!(af & archive_flags::SOLID, 0);
    let solid_bits: Vec<bool> = ar
        .files()
        .map(|h| h.file_header().unwrap().compression.solid)
        .collect();
    assert_eq!(solid_bits.len(), 3);
    // -s2: reset every 2 files after sorting => some non-solid, some solid.
    assert!(!solid_bits[0]);
    assert!(solid_bits.iter().any(|&b| b));
}

#[test]
fn recovery_record_service() {
    let ar = open(RR);
    let (af, _, _) = ar.headers()[0].main_header().unwrap();
    assert_ne!(af & archive_flags::RECOVERY_RECORD, 0);
    let qo = ar
        .services()
        .find(|h| h.service_header().unwrap().name == "QO")
        .unwrap();
    let mut file = Cursor::new(RR);
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(qo.data_offset)).unwrap();
    let mut qo_data = vec![0u8; qo.data_size as usize];
    file.read_exact(&mut qo_data).unwrap();
    let entries = parse_quick_open(&qo_data).unwrap();
    assert!(!entries.is_empty());
    assert!(entries.iter().all(|e| e.crc_valid));

    let rr_hdr = ar
        .services()
        .find(|h| h.service_header().unwrap().name == "RR")
        .unwrap();
    let rrf = rr_hdr.service_header().unwrap();
    let percent = parse_recovery_percent(rrf.service_data().expect("RR service data")).unwrap();
    assert_eq!(percent, 10);

    file.seek(SeekFrom::Start(rr_hdr.data_offset)).unwrap();
    let mut rr_data = vec![0u8; rr_hdr.data_size as usize];
    file.read_exact(&mut rr_data).unwrap();
    let rec = parse_recovery_record_header(&rr_data).unwrap();
    assert!(rec.crc64_valid);
    assert_eq!(rec.parity_sector_count, 1);
    assert_eq!(rec.data_sector_count, 1);
    assert_eq!(rec.protected_size, 314);
    assert_eq!(rec.sector_size, 314);
    assert_eq!(rec.header_size, 80);
    assert_eq!(rec.record_size as usize, rr_data.len());
    assert_eq!(rec.parity_piece.len(), 314);
}

#[test]
fn encrypted_headers_stop_at_type4() {
    let ar = open(ENCHEAD);
    assert!(ar.has_encrypted_headers);
    assert_eq!(ar.headers.len(), 1);
    let h = &ar.headers[0];
    assert_eq!(h.header_type, HeaderType::ArchiveEncryption);
    let enc = match &h.payload {
        HeaderPayload::ArchiveEncryption(e) => e,
        _ => panic!("expected encryption header"),
    };
    assert_eq!(enc.version, 0);
    assert_eq!(enc.flags & 1, 1);
    assert!(enc.kdf_count > 0);
    assert_ne!(enc.salt, [0u8; 16]);
    assert!(enc.check_value.is_some());
}

#[test]
fn multi_volume_headers() {
    let v1 = open(VOL1);
    let (af1, vol1, _) = v1.headers()[0].main_header().unwrap();
    assert_ne!(af1 & archive_flags::VOLUME, 0);
    assert!(vol1.is_none());
    let f1 = v1.files().next().unwrap();
    assert_ne!(f1.flags & header_flags::DATA_CONTINUES_IN_NEXT, 0);
    assert_eq!(f1.flags & header_flags::DATA_CONTINUES_FROM_PREVIOUS, 0);

    let v2 = open(VOL2);
    let (af2, vol2, _) = v2.headers()[0].main_header().unwrap();
    assert_ne!(af2 & archive_flags::VOLUME_NUMBER_PRESENT, 0);
    assert_eq!(vol2, Some(1));
    let f2 = v2.files().next().unwrap();
    assert_ne!(f2.flags & header_flags::DATA_CONTINUES_FROM_PREVIOUS, 0);
    assert_ne!(f2.flags & header_flags::DATA_CONTINUES_IN_NEXT, 0);

    let v3 = open(VOL3);
    let f3 = v3.files().next().unwrap();
    assert_ne!(f3.flags & header_flags::DATA_CONTINUES_FROM_PREVIOUS, 0);
    assert_eq!(f3.flags & header_flags::DATA_CONTINUES_IN_NEXT, 0);

    // Stored file split across 3 volumes: sum of data sizes equals file size.
    let total_payload: u64 = [&v1, &v2, &v3]
        .iter()
        .map(|a| a.files().next().unwrap().data_size)
        .sum();
    assert_eq!(total_payload, 3000);
}

#[test]
fn extra_records_parsed() {
    let data = include_bytes!("fixtures/basic.rar");
    let ar = open(data);
    let a = ar.files().next().unwrap();
    let af = a.file_header().unwrap();
    assert!(af
        .extra_records
        .iter()
        .any(|r| matches!(r, FileExtraRecord::Hash(_))));
}

#[test]
fn corrupt_header_crc_is_rejected() {
    let mut data = BASIC.to_vec();
    // Flip a byte inside the first file header name area (after signature and main header).
    let ar = open(&data);
    let file_off = ar.files().next().unwrap().offset as usize;
    data[file_off + 8] ^= 0x01;
    let err = Rar5Archive::open(Cursor::new(data)).unwrap_err();
    assert!(matches!(err, RarError::HeaderCrcMismatch { .. }));
}

#[test]
fn truncated_archive_is_rejected() {
    let ar = open(BASIC);
    let cut = ar.files().next().unwrap().offset as usize + 5;
    let err = Rar5Archive::open(Cursor::new(BASIC[..cut].to_vec())).unwrap_err();
    assert!(matches!(
        err,
        RarError::Truncated(_) | RarError::HeaderCrcMismatch { .. }
    ));
}

#[test]
fn sfx_prefix_signature_detection() {
    let mut sfx = vec![0x7Fu8; 1000];
    sfx.extend_from_slice(BASIC);
    // The probe is limited to 1 MiB; 1000 bytes of SFX prefix are accepted.
    let ar = open(&sfx);
    assert_eq!(ar.signature_offset, 1000);
    assert_eq!(ar.files().count(), 2);
}

#[test]
fn rar4_signature_is_detected_as_unsupported() {
    let rar4 = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0x00, 0x00];
    assert_eq!(rar_core::detect_signature(&rar4), ArchiveKind::Rar4);
    let err = Rar5Archive::open(Cursor::new(rar4.to_vec())).unwrap_err();
    assert!(matches!(err, RarError::UnsupportedFormat(_)));
}

const ENCHEAD_CRC: &[u8] = include_bytes!("fixtures/enchead_crc.rar");

#[test]
fn encrypted_headers_decrypt_with_password() {
    // Without password parsing stops at the type-4 encryption header.
    let stopped = open(ENCHEAD_CRC);
    assert!(stopped.has_encrypted_headers);
    assert!(!stopped.headers_decrypted);
    assert_eq!(stopped.headers.len(), 1);
    assert_eq!(
        stopped.headers[0].header_type,
        HeaderType::ArchiveEncryption
    );

    // Missing password is not an error while opening headers, but extraction
    // will request one.
    let ar = Rar5Archive::open_with_password(Cursor::new(ENCHEAD_CRC.to_vec()), Some(b"secret"))
        .unwrap();
    assert!(ar.has_encrypted_headers);
    assert!(ar.headers_decrypted);
    let types: Vec<_> = ar.headers.iter().map(|h| h.header_type).collect();
    assert_eq!(
        types,
        [
            HeaderType::ArchiveEncryption,
            HeaderType::Main,
            HeaderType::File,
            HeaderType::File,
            HeaderType::File,
            HeaderType::File,
            HeaderType::File,
            HeaderType::EndOfArchive
        ]
    );
    let files: Vec<_> = ar
        .files()
        .map(|h| h.file_header().unwrap().name.clone())
        .collect();
    assert_eq!(
        files,
        [
            "src/sub/b.bin",
            "src/a.txt",
            "src/big.txt",
            "src/sub",
            "src"
        ]
    );
    // Header chain does not overlap and advances across IVs/data areas.
    for pair in ar.headers.windows(2) {
        assert_eq!(pair[0].next_offset, pair[1].offset);
        assert!(pair[1].offset > pair[0].offset);
    }
    let enc = match &ar.headers[0].payload {
        HeaderPayload::ArchiveEncryption(e) => e,
        _ => panic!("expected encryption header"),
    };
    assert_eq!(enc.version, 0);
    assert!(enc.check_value.is_some());

    // Existing fixture enchead.rar (m2 compressed, encrypted headers).
    let old =
        Rar5Archive::open_with_password(Cursor::new(ENCHEAD.to_vec()), Some(b"secret")).unwrap();
    assert!(old.headers_decrypted);
    assert_eq!(old.files().count(), 1);
    assert_eq!(
        old.files().next().unwrap().file_header().unwrap().name,
        "a.txt"
    );
}

#[test]
fn encrypted_headers_wrong_or_missing_password() {
    let err = Rar5Archive::open_with_password(Cursor::new(ENCHEAD_CRC.to_vec()), Some(b"wrong"))
        .unwrap_err();
    assert!(matches!(err, RarError::WrongPassword), "unexpected: {err}");
    // Missing password stops at type4 without error.
    let stopped = Rar5Archive::open_with_password(Cursor::new(ENCHEAD_CRC.to_vec()), None).unwrap();
    assert!(!stopped.headers_decrypted);
    assert_eq!(stopped.headers.len(), 1);
}

const META: &[u8] = include_bytes!("fixtures/meta.rar");
const ENCHEAD_COMMENT: &[u8] = include_bytes!("fixtures/enchead_comment.rar");

#[test]
fn quick_open_and_comment_helpers() {
    let ar = open(RR);
    let mut cur = Cursor::new(RR.to_vec());
    let qo = ar.quick_open(&mut cur).unwrap();
    assert_eq!(qo.len(), 2);
    assert!(qo.iter().all(|e| e.crc_valid));
    assert!(qo.iter().all(|e| !e.data.is_empty()));
    assert!(qo.iter().all(|e| e.offset > 0));

    let ar = open(COMMENT);
    let mut cur = Cursor::new(COMMENT.to_vec());
    let comment = ar.comment(&mut cur).unwrap().expect("comment");
    assert!(comment.contains("archive comment line 1"));

    // Encrypted CMT service under -hp.
    let ar =
        Rar5Archive::open_with_password(Cursor::new(ENCHEAD_COMMENT.to_vec()), Some(b"secret"))
            .unwrap();
    let mut cur = Cursor::new(ENCHEAD_COMMENT.to_vec());
    let comment = ar
        .comment_with_password(&mut cur, Some(b"secret"))
        .unwrap()
        .expect("encrypted comment");
    assert_eq!(comment, "encrypted comment line");
    let mut cur = Cursor::new(ENCHEAD_COMMENT.to_vec());
    let err = ar.comment_with_password(&mut cur, None).unwrap_err();
    assert!(
        matches!(err, RarError::PasswordRequired),
        "unexpected: {err}"
    );
}

#[test]
fn metadata_record_parsed() {
    let ar = open(META);
    let (_, _, extras) = ar.headers()[0].main_header().unwrap();
    let meta = extras
        .iter()
        .find_map(|r| match r {
            MainExtraRecord::Metadata {
                flags,
                name,
                time_raw,
                time_bytes,
            } => Some((*flags, name.clone(), *time_raw, *time_bytes)),
            _ => None,
        })
        .expect("metadata record");
    assert_eq!(meta.0 & 0x0f, 0x0f);
    assert_eq!(meta.1.as_deref(), Some("meta.rar"));
    assert!(meta.2.is_some());
    assert_eq!(meta.3, Some(8));
}
