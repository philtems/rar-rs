use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rar_core::crypto::crc::crc32;
use rar_core::crypto::legacy::{LegacyCipher, LegacyMethod};
use rar_core::{
    reconstruct_rev_path, repair_archive, ExtractOptions, Rar13Archive, Rar13VolumeSet,
    Rar4Archive, Rar4VolumeSet, Rar5Archive, RarError,
};

const STORE: &[u8] = include_bytes!("fixtures/rar4_store.rar");
const LZ: &[u8] = include_bytes!("fixtures/rar4_lz.rar");
const LZ_MATCH: &[u8] = include_bytes!("fixtures/rar4_lz_match.rar");
const SOLID: &[u8] = include_bytes!("fixtures/rar4_solid.rar");
const SPLIT1: &[u8] = include_bytes!("fixtures/rar4_split.part1.rar");
const SPLIT2: &[u8] = include_bytes!("fixtures/rar4_split.part2.rar");
const SPLIT_REV: &[u8] = include_bytes!("fixtures/rar4_split.part2_1_1.rev");
const ENC: &[u8] = include_bytes!("fixtures/rar4_enc.rar");
const ENCHEAD: &[u8] = include_bytes!("fixtures/rar4_enchead.rar");
const ENC_LONG: &[u8] = include_bytes!("fixtures/rar4_enc_longpw.rar");
const ENCHEAD_LONG: &[u8] = include_bytes!("fixtures/rar4_enchead_longpw.rar");
const RR: &[u8] = include_bytes!("fixtures/rar4_rr.rar");
const RAR13: &[u8] = include_bytes!("fixtures/rar13.rar");
const R15_TEXT: &[u8] = include_bytes!("fixtures/rar15_text.rar");
const R15_SOLID: &[u8] = include_bytes!("fixtures/rar15_solid.rar");
const R15_BIG: &[u8] = include_bytes!("fixtures/rar15_big.rar");
const R20_TEXT: &[u8] = include_bytes!("fixtures/rar20_text.rar");
const R20_SOLID: &[u8] = include_bytes!("fixtures/rar20_solid.rar");
const R20_AUDIO: &[u8] = include_bytes!("fixtures/rar20_audio.rar");
const R20_BIG: &[u8] = include_bytes!("fixtures/rar20_big.rar");
const R29_PPM: &[u8] = include_bytes!("fixtures/rar29_ppm.rar");
const R29_PPM_SOLID: &[u8] = include_bytes!("fixtures/rar29_ppm_solid.rar");
const R29_PPM_BIG: &[u8] = include_bytes!("fixtures/rar29_ppm_big.rar");
const R29_DELTA: &[u8] = include_bytes!("fixtures/rar29_delta.rar");
const R29_DELTA_WRAP: &[u8] = include_bytes!("fixtures/rar29_delta_wrap.rar");
const R29_AUDIO: &[u8] = include_bytes!("fixtures/rar29_audio.rar");
const R29_RGB: &[u8] = include_bytes!("fixtures/rar29_rgb.rar");
const R29_E8: &[u8] = include_bytes!("fixtures/rar29_e8.rar");
const R29_ITANIUM: &[u8] = include_bytes!("fixtures/rar29_itanium.rar");
const RAR13_ENC: &[u8] = include_bytes!("fixtures/rar13_enc.rar");
const R15_ENC_STORE: &[u8] = include_bytes!("fixtures/rar15_enc_store.rar");
const R15_ENC_LZ: &[u8] = include_bytes!("fixtures/rar15_enc_lz.rar");
const R15_ENC_SOLID: &[u8] = include_bytes!("fixtures/rar15_enc_solid.rar");
const R20_ENC_STORE: &[u8] = include_bytes!("fixtures/rar20_enc_store.rar");
const R20_ENC_LZ: &[u8] = include_bytes!("fixtures/rar20_enc_lz.rar");
const R20_ENC_AUDIO: &[u8] = include_bytes!("fixtures/rar20_enc_audio.rar");
const R20_ENC_SOLID: &[u8] = include_bytes!("fixtures/rar20_enc_solid.rar");

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rar-rs-rar4-test-{}-{}-{id}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn extract_rar4(
    data: &[u8],
    dest: &Path,
    password: Option<&str>,
) -> rar_core::Result<rar_core::ExtractReport> {
    let set = Rar4VolumeSet::from_bytes(vec![data.to_vec()], password.map(str::as_bytes))?;
    let options = ExtractOptions {
        password: password.map(str::to_string),
        ..ExtractOptions::default()
    };
    set.extract(dest, &options)
}

#[test]
fn rar4_store_parse_and_extract() {
    let ar = Rar4Archive::open(Cursor::new(STORE.to_vec())).unwrap();
    assert_eq!(ar.main_flags, 0);
    assert!(ar.headers.iter().all(|h| h.crc_valid));
    let names: Vec<_> = ar
        .files()
        .filter_map(|h| h.file_header())
        .map(|f| f.name.clone())
        .collect();
    assert_eq!(names, ["dir", "a.txt", "dir/b.bin", "big.txt"]);
    let dir = ar.files().next().unwrap().file_header().unwrap();
    assert!(dir.is_directory);

    let tmp = TempDir::new("store");
    let dest = tmp.path().join("out");
    let report = extract_rar4(STORE, &dest, None).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(report.directories, 1);
    assert_eq!(report.crc_verified, 3);
    assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"hello rar4 world\n");
    let b = fs::read(dest.join("dir/b.bin")).unwrap();
    assert_eq!(b.len(), 500);
    assert!(b
        .iter()
        .enumerate()
        .all(|(i, &v)| v == ((i * 37) % 256) as u8));
    assert_eq!(
        fs::read(dest.join("big.txt")).unwrap(),
        "The quick brown fox jumps over the lazy dog 0123456789\n"
            .repeat(40)
            .as_bytes()
    );
}

#[test]
fn rar4_rar29_lz_literal_and_matches() {
    let tmp = TempDir::new("lz");
    let dest = tmp.path().join("lit");
    let report = extract_rar4(LZ, &dest, None).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(report.crc_verified, 1);
    assert_eq!(
        fs::read(dest.join("text.txt")).unwrap(),
        b"RAR 2.9 compressed literal test\n".repeat(20)
    );

    let dest = tmp.path().join("match");
    let report = extract_rar4(LZ_MATCH, &dest, None).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(report.crc_verified, 1);
    let mut expected = b"The quick brown fox jumps over the lazy dog 0123456789\n".repeat(30);
    expected.extend(b"RAR 2.9 LZ test: abcabcabcabcabcabcabcabc\n".repeat(20));
    expected.extend((0..300u32).map(|i| ((i * 37) % 256) as u8));
    assert_eq!(fs::read(dest.join("lzmatch.txt")).unwrap(), expected);
}

#[test]
fn rar4_solid_archive() {
    let tmp = TempDir::new("solid");
    let dest = tmp.path().join("out");
    let report = extract_rar4(SOLID, &dest, None).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(report.crc_verified, 2);
    assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"hello rar4 world\n");
    assert_eq!(fs::read(dest.join("b.txt")).unwrap(), b"hello rar4 world\n");
}

#[test]
fn rar4_split_volumes_and_rev_reconstruction() {
    let tmp = TempDir::new("split");
    let dest = tmp.path().join("out");
    let set = Rar4VolumeSet::from_bytes(vec![SPLIT1.to_vec(), SPLIT2.to_vec()], None).unwrap();
    let report = set.extract(&dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(report.crc_verified, 1);
    let data = fs::read(dest.join("rand.bin")).unwrap();
    assert_eq!(data.len(), 3000);
    assert_eq!(crc32(&data), 0xbeb9_7051);

    // Missing continuation volume is rejected.
    let set = Rar4VolumeSet::from_bytes(vec![SPLIT1.to_vec()], None).unwrap();
    let err = set
        .extract(&tmp.path().join("missing"), &ExtractOptions::default())
        .unwrap_err();
    assert!(
        matches!(err, RarError::Truncated(_) | RarError::InvalidHeader(_)),
        "unexpected: {err}"
    );

    // Reconstruct missing part 2 using the RAR-generated .rev.
    let dir = tmp.path().join("rev");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("rar4_split.part1.rar"), SPLIT1).unwrap();
    fs::write(dir.join("rar4_split.part2_1_1.rev"), SPLIT_REV).unwrap();
    let report = reconstruct_rev_path(&dir.join("rar4_split.part1.rar")).unwrap();
    assert_eq!(report.missing, vec![1]);
    assert_eq!(fs::read(dir.join("rar4_split.part2.rar")).unwrap(), SPLIT2);

    // Automatic extraction with missing part 2 (in-memory reconstruction).
    fs::remove_file(dir.join("rar4_split.part2.rar")).unwrap();
    let dest = tmp.path().join("auto");
    let set = Rar4VolumeSet::open_path(dir.join("rar4_split.part1.rar"), None).unwrap();
    let report = set.extract(&dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(
        crc32(&fs::read(dest.join("rand.bin")).unwrap()),
        0xbeb9_7051
    );
    assert!(!dir.join("rar4_split.part2.rar").exists());
}

#[test]
fn rar4_aes128_file_and_header_encryption() {
    for (data, header_enc) in [(ENC, false), (ENCHEAD, true)] {
        let tmp = TempDir::new("enc");
        let dest = tmp.path().join("out");
        let report = extract_rar4(data, &dest, Some("secret")).unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.crc_verified, 1);
        assert_eq!(
            fs::read(dest.join("secret.txt")).unwrap(),
            b"encrypted rar4 content\n"
        );
        let ar =
            Rar4Archive::open_with_password(Cursor::new(data.to_vec()), Some(b"secret")).unwrap();
        assert_eq!(ar.has_encrypted_headers, header_enc);
        assert_eq!(ar.headers_decrypted, header_enc);

        let err = extract_rar4(data, &tmp.path().join("bad"), Some("wrong")).unwrap_err();
        assert!(
            matches!(
                err,
                RarError::ChecksumMismatch { .. }
                    | RarError::InvalidHeader(_)
                    | RarError::HeaderCrcMismatch { .. }
                    | RarError::Truncated(_)
            ),
            "unexpected: {err}"
        );
        let err = extract_rar4(data, &tmp.path().join("nopw"), None).unwrap_err();
        assert!(
            matches!(err, RarError::PasswordRequired),
            "unexpected: {err}"
        );
    }
}

#[test]
#[ignore = "slow RAR29 KDF in debug builds; run with --ignored"]
fn rar4_aes128_long_password_rar29_kdf() {
    // Generated by RAR 4.20: UNP_VER=29 with a 40-character password.
    const LONG_PW: &str = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    for (data, header_enc) in [(ENC_LONG, false), (ENCHEAD_LONG, true)] {
        let tmp = TempDir::new("enclong");
        let dest = tmp.path().join("out");
        let report = extract_rar4(data, &dest, Some(LONG_PW)).unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.crc_verified, 1);
        assert_eq!(
            fs::read(dest.join("a.txt")).unwrap(),
            b"long password test\n"
        );
        let ar =
            Rar4Archive::open_with_password(Cursor::new(data.to_vec()), Some(LONG_PW.as_bytes()))
                .unwrap();
        assert_eq!(ar.has_encrypted_headers, header_enc);
        assert_eq!(ar.headers_decrypted, header_enc);
    }
    let tmp = TempDir::new("enclongcmt");
    fs::write(tmp.path().join("x.rar"), ENCHEAD_LONG).unwrap();
    assert_eq!(
        rar_core::read_archive_comment(&tmp.path().join("x.rar"), Some(LONG_PW.as_bytes()))
            .unwrap()
            .as_deref(),
        Some("long hp comment")
    );
}

#[test]
fn rar4_rr_repair() {
    let mut damaged = RR.to_vec();
    damaged[100] ^= 0x55;
    let (repaired, report) = repair_archive(&damaged).unwrap();
    assert_eq!(report.sector_size, 512);
    assert_eq!(report.data_sectors, 5);
    assert_eq!(report.parity_sectors, 1);
    assert_eq!(report.damaged_sectors, vec![0]);
    assert_eq!(report.repaired_sectors, 1);
    assert_eq!(repaired, RR);

    let (same, report) = repair_archive(RR).unwrap();
    assert_eq!(same, RR);
    assert_eq!(report.repaired_sectors, 0);
}

#[test]
fn rar13_stored_archive() {
    let ar = Rar13Archive::open(Cursor::new(RAR13.to_vec())).unwrap();
    assert_eq!(ar.members.len(), 3);
    assert_eq!(ar.members[0].name, "a.txt");
    assert!(ar.members[1].is_directory());
    let tmp = TempDir::new("rar13");
    let dest = tmp.path().join("out");
    let set = Rar13VolumeSet::from_bytes(vec![RAR13.to_vec()]).unwrap();
    let report = set.extract(&dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(report.directories, 1);
    assert_eq!(report.crc_verified, 2);
    assert_eq!(
        fs::read(dest.join("a.txt")).unwrap(),
        b"hello rar13 world\n"
    );
    let b = fs::read(dest.join("dir/b.bin")).unwrap();
    assert_eq!(b.len(), 300);
    assert!(b
        .iter()
        .enumerate()
        .all(|(i, &v)| v == ((i * 37) % 256) as u8));
    // Ensure RAR5 parser still rejects RAR4/RAR13 signatures cleanly.
    assert!(Rar5Archive::open(Cursor::new(STORE.to_vec())).is_err());
}

fn expected_text() -> Vec<u8> {
    let mut v = b"The quick brown fox jumps over the lazy dog. 0123456789\n".repeat(400);
    for _ in 0..50 {
        v.extend(32u8..127);
    }
    v
}

fn expected_bin() -> Vec<u8> {
    (0..30000u32)
        .map(|i| ((i * 37 + (i / 7) * 13) % 256) as u8)
        .collect()
}

fn extract_ok(data: &[u8], files: usize, crc: usize) -> (TempDir, PathBuf) {
    let tmp = TempDir::new("codec");
    let dest = tmp.path().join("out");
    let report = extract_rar4(data, &dest, None).unwrap();
    assert_eq!(report.files, files);
    assert_eq!(report.crc_verified, crc);
    (tmp, dest)
}

#[test]
fn rar15_text_solid_and_big() {
    let (_tmp, dest) = extract_ok(R15_TEXT, 1, 1);
    assert_eq!(fs::read(dest.join("TEXT.TXT")).unwrap(), expected_text());

    let (_tmp, dest) = extract_ok(R15_SOLID, 3, 3);
    assert_eq!(
        fs::read(dest.join("A.TXT")).unwrap(),
        b"hello rar15 world\nhello rar15 world\nhello rar15 world\n"
    );
    assert_eq!(fs::read(dest.join("B.BIN")).unwrap(), expected_bin());
    assert_eq!(fs::read(dest.join("TEXT.TXT")).unwrap(), expected_text());

    let (_tmp, dest) = extract_ok(R15_BIG, 1, 1);
    assert_eq!(fs::read(dest.join("BIG.DAT")).unwrap().len(), 334000);
}

#[test]
fn rar20_text_solid_audio_and_big() {
    let (_tmp, dest) = extract_ok(R20_TEXT, 1, 1);
    assert_eq!(fs::read(dest.join("TEXT.TXT")).unwrap(), expected_text());

    let (_tmp, dest) = extract_ok(R20_SOLID, 3, 3);
    assert_eq!(
        fs::read(dest.join("A.TXT")).unwrap(),
        b"hello rar15 world\nhello rar15 world\nhello rar15 world\n"
    );
    assert_eq!(fs::read(dest.join("B.BIN")).unwrap(), expected_bin());
    assert_eq!(fs::read(dest.join("TEXT.TXT")).unwrap(), expected_text());

    let (_tmp, dest) = extract_ok(R20_AUDIO, 1, 1);
    let wav = fs::read(dest.join("AUDIO.WAV")).unwrap();
    assert_eq!(wav.len(), 16044);
    assert_eq!(&wav[..4], b"RIFF");

    let (_tmp, dest) = extract_ok(R20_BIG, 1, 1);
    assert_eq!(fs::read(dest.join("BIG.DAT")).unwrap().len(), 334000);
}

#[test]
fn rar29_ppmd_blocks_solid_and_big() {
    let (_tmp, dest) = extract_ok(R29_PPM, 1, 1);
    assert_eq!(fs::read(dest.join("text.txt")).unwrap(), expected_text());

    let (_tmp, dest) = extract_ok(R29_PPM_SOLID, 2, 2);
    assert_eq!(fs::read(dest.join("text.txt")).unwrap(), expected_text());
    assert_eq!(
        fs::read(dest.join("text2.txt")).unwrap(),
        b"Second file for solid PPM test. The quick brown fox jumps over the lazy dog.\n"
            .repeat(300)
    );

    let (_tmp, dest) = extract_ok(R29_PPM_BIG, 1, 1);
    assert_eq!(fs::read(dest.join("text_big.txt")).unwrap().len(), 200118);
}

#[test]
fn rar29_vm_filters_standard_and_window_wrap() {
    let (_tmp, dest) = extract_ok(R29_DELTA, 1, 1);
    assert_eq!(fs::read(dest.join("bin.dat")).unwrap(), expected_bin());

    let (_tmp, dest) = extract_ok(R29_DELTA_WRAP, 1, 1);
    assert_eq!(fs::read(dest.join("delta_wrap.dat")).unwrap().len(), 400000);

    let (_tmp, dest) = extract_ok(R29_AUDIO, 1, 1);
    let wav = fs::read(dest.join("audio.wav")).unwrap();
    assert_eq!(wav.len(), 16044);
    assert_eq!(&wav[..4], b"RIFF");

    let (_tmp, dest) = extract_ok(R29_RGB, 1, 1);
    let bmp = fs::read(dest.join("img.bmp")).unwrap();
    assert_eq!(bmp.len(), 12342);
    assert_eq!(&bmp[..2], b"BM");

    let (_tmp, _dest) = extract_ok(R29_E8, 1, 1);
    let (_tmp, _dest) = extract_ok(R29_ITANIUM, 1, 1);
}

fn raw_rar4_packed(data: &[u8]) -> Vec<u8> {
    let ar = Rar4Archive::open(Cursor::new(data.to_vec())).unwrap();
    let h = ar.files().next().unwrap();
    let off = h.data_offset as usize;
    let len = h.add_size as usize;
    data[off..off + len].to_vec()
}

#[test]
fn legacy_encryption_exact_vectors_and_roundtrip() {
    let plain = b"hello rar15 world\n".repeat(3);
    assert_eq!(plain.len(), 54);

    // RAR 1.54 stored encrypted member: ciphertext must match RAR byte for byte.
    let raw15 = raw_rar4_packed(R15_ENC_STORE);
    assert_eq!(raw15.len(), plain.len());
    let mut c15 = LegacyCipher::from_password(LegacyMethod::Rar15, b"secret");
    let mut enc15 = plain.to_vec();
    c15.encrypt(&mut enc15).unwrap();
    assert_eq!(enc15, raw15);
    let mut d15 = LegacyCipher::from_password(LegacyMethod::Rar15, b"secret");
    d15.decrypt(&mut enc15).unwrap();
    assert_eq!(enc15, plain);

    // RAR 2.06 stored encrypted member: block cipher with zero padding to 16 bytes.
    let raw20 = raw_rar4_packed(R20_ENC_STORE);
    assert_eq!(raw20.len(), 64);
    let mut c20 = LegacyCipher::from_password(LegacyMethod::Rar20, b"secret");
    let enc20 = c20.encrypt_padded(&plain).unwrap();
    assert_eq!(enc20, raw20);
    let mut dec20 = LegacyCipher::from_password(LegacyMethod::Rar20, b"secret");
    let mut dec = enc20.clone();
    dec20.decrypt(&mut dec).unwrap();
    assert_eq!(&dec[..plain.len()], plain.as_slice());
    assert!(dec[plain.len()..].iter().all(|&b| b == 0));

    // RAR 1.3 cipher fixed comment-state helper is invertible.
    let mut cmt = b"comment data 123".to_vec();
    let mut ec = LegacyCipher::rar13_comment();
    ec.encrypt(&mut cmt).unwrap();
    let mut dc = LegacyCipher::rar13_comment();
    dc.decrypt(&mut cmt).unwrap();
    assert_eq!(cmt, b"comment data 123");
}

#[test]
fn rar4_legacy_encryption_extracts() {
    let plain = b"hello rar15 world\n".repeat(3);

    {
        let tmp = TempDir::new("enc15s");
        let dest = tmp.path().join("out");
        let report = extract_rar4(R15_ENC_STORE, &dest, Some("secret")).unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.crc_verified, 1);
        assert_eq!(fs::read(dest.join("A.TXT")).unwrap(), plain);
    }

    for (data, password) in [(R15_ENC_LZ, "secret"), (R20_ENC_STORE, "secret")] {
        let tmp = TempDir::new("encst");
        let dest = tmp.path().join("out");
        let report = extract_rar4(data, &dest, Some(password)).unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.crc_verified, 1);
        let expected_file = if data == R15_ENC_LZ {
            dest.join("TEXT.TXT")
        } else {
            dest.join("A.TXT")
        };
        let got = fs::read(&expected_file).unwrap();
        if data == R15_ENC_LZ {
            assert_eq!(got, expected_text());
        } else {
            assert_eq!(got.len(), 54);
            assert_eq!(&got[..], plain.as_slice());
        }
    }

    // RAR 2.0 encrypted compressed + audio blocks and solid archives.
    for (data, expected_name) in [(R20_ENC_LZ, "TEXT.TXT"), (R20_ENC_AUDIO, "AUDIO.WAV")] {
        let tmp = TempDir::new("enc20");
        let dest = tmp.path().join("out");
        let report = extract_rar4(data, &dest, Some("secret")).unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.crc_verified, 1);
        let got = fs::read(dest.join(expected_name)).unwrap();
        if expected_name == "TEXT.TXT" {
            assert_eq!(got, expected_text());
        } else {
            assert_eq!(got.len(), 16044);
            assert_eq!(&got[..4], b"RIFF");
        }
    }
    for (data, tmp_tag) in [(R15_ENC_SOLID, "enc15solid"), (R20_ENC_SOLID, "enc20solid")] {
        let tmp = TempDir::new(tmp_tag);
        let dest = tmp.path().join("out");
        let report = extract_rar4(data, &dest, Some("secret")).unwrap();
        assert_eq!(report.files, 3);
        assert_eq!(report.crc_verified, 3);
        assert_eq!(fs::read(dest.join("A.TXT")).unwrap(), plain);
        assert_eq!(fs::read(dest.join("B.BIN")).unwrap(), expected_bin());
        assert_eq!(fs::read(dest.join("TEXT.TXT")).unwrap(), expected_text());
    }

    // Missing/wrong password.
    for data in [R15_ENC_LZ, R20_ENC_LZ, R20_ENC_STORE] {
        let tmp = TempDir::new("encbad");
        let dest = tmp.path().join("out");
        let err = extract_rar4(data, &dest, None).unwrap_err();
        assert!(
            matches!(err, RarError::PasswordRequired),
            "unexpected: {err}"
        );
        let err = extract_rar4(data, &dest, Some("wrong")).unwrap_err();
        assert!(
            matches!(
                err,
                RarError::ChecksumMismatch { .. }
                    | RarError::InvalidStream(_)
                    | RarError::InvalidHeader(_)
                    | RarError::Truncated(_)
            ),
            "unexpected: {err}"
        );
    }
}

#[test]
fn rar13_encrypted_member_extracts() {
    let tmp = TempDir::new("rar13enc");
    let dest = tmp.path().join("out");
    let set = Rar13VolumeSet::from_bytes(vec![RAR13_ENC.to_vec()]).unwrap();
    let options = ExtractOptions {
        password: Some("secret".to_string()),
        ..ExtractOptions::default()
    };
    let report = set.extract(&dest, &options).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(report.directories, 1);
    assert_eq!(report.crc_verified, 2);
    assert_eq!(
        fs::read(dest.join("a.txt")).unwrap(),
        b"hello rar13 world\n"
    );
    let b = fs::read(dest.join("dir/b.bin")).unwrap();
    assert_eq!(b.len(), 300);
    assert!(b
        .iter()
        .enumerate()
        .all(|(i, &v)| v == ((i * 37) % 256) as u8));

    let set = Rar13VolumeSet::from_bytes(vec![RAR13_ENC.to_vec()]).unwrap();
    let err = set
        .extract(&tmp.path().join("nopw"), &ExtractOptions::default())
        .unwrap_err();
    assert!(
        matches!(err, RarError::PasswordRequired),
        "unexpected: {err}"
    );
    let set = Rar13VolumeSet::from_bytes(vec![RAR13_ENC.to_vec()]).unwrap();
    let wrong = ExtractOptions {
        password: Some("wrong".to_string()),
        ..ExtractOptions::default()
    };
    let err = set.extract(&tmp.path().join("wrong"), &wrong).unwrap_err();
    assert!(
        matches!(err, RarError::ChecksumMismatch { .. }),
        "unexpected: {err}"
    );
}
