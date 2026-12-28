use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rar_core::crypto::crc::crc32;
use rar_core::extract::{extract_archive, sanitize_archive_path, ExtractOptions};
use rar_core::format::rar5::vint::write_vint;
use rar_core::format::types::RAR5_MAGIC;
use rar_core::{Rar5Archive, Rar5VolumeSet, RarError};

const STORE: &[u8] = include_bytes!("fixtures/store.rar");
const LINKS: &[u8] = include_bytes!("fixtures/links.rar");

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rar-rs-test-{}-{}-{id}", std::process::id(), tag));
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

fn extract(
    data: &[u8],
    dest: &Path,
    options: &ExtractOptions,
) -> rar_core::Result<rar_core::ExtractReport> {
    let archive = Rar5Archive::open(Cursor::new(data.to_vec()))?;
    let mut reader = Cursor::new(data.to_vec());
    extract_archive(&mut reader, &archive, dest, options)
}

#[test]
fn extract_store_fixture() {
    let tmp = TempDir::new("store");
    let dest = tmp.path().join("out");
    let report = extract(STORE, &dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 5);
    assert_eq!(report.blake2sp_verified, 5);
    assert_eq!(report.crc_verified, 0);
    assert_eq!(report.directories, 2);
    assert_eq!(report.bytes_written, 10 + 11 + 2100 + 11 + 11);
    assert_eq!(
        fs::read_to_string(dest.join("tree/a.txt")).unwrap(),
        "alpha file\n"
    );
    assert_eq!(
        fs::read(dest.join("tree/sub/b.bin")).unwrap(),
        b"beta file\n"
    );
    assert_eq!(fs::read(dest.join("tree/big.txt")).unwrap().len(), 2100);
    assert_eq!(
        fs::read_to_string(dest.join("tree/link.txt")).unwrap(),
        "alpha file\n"
    );
    assert_eq!(
        fs::read_to_string(dest.join("tree/hard.txt")).unwrap(),
        "alpha file\n"
    );
    assert!(dest.join("tree/sub").is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dest.join("tree/a.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o664);
        let dmode = fs::metadata(dest.join("tree"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dmode, 0o775);
    }
}

#[test]
fn extract_links_fixture() {
    let tmp = TempDir::new("links");
    let dest = tmp.path().join("out");
    let report = extract(LINKS, &dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(report.links, 2);
    assert_eq!(report.crc_verified, 3);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let link = dest.join("tree/link.txt");
        let meta = fs::symlink_metadata(&link).unwrap();
        assert!(meta.file_type().is_symlink());
        assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from("a.txt"));
        assert_eq!(fs::read_to_string(&link).unwrap(), "alpha file\n");

        let a_ino = fs::metadata(dest.join("tree/a.txt")).unwrap().ino();
        let hard_ino = fs::metadata(dest.join("tree/hard.txt")).unwrap().ino();
        assert_eq!(a_ino, hard_ino, "hard link should share inode");
    }
}

#[test]
fn extract_flatten_e_mode() {
    let tmp = TempDir::new("flatten");
    let dest = tmp.path().join("flat");
    let options = ExtractOptions {
        flatten_paths: true,
        ..ExtractOptions::default()
    };
    let report = extract(STORE, &dest, &options).unwrap();
    assert_eq!(report.files, 5);
    assert_eq!(report.directories, 0);
    assert!(dest.join("a.txt").is_file());
    assert!(dest.join("b.bin").is_file());
    assert!(dest.join("big.txt").is_file());
    assert!(dest.join("link.txt").is_file());
    assert!(!dest.join("tree").exists());
}

#[test]
fn dry_run_test_command_does_not_write() {
    let tmp = TempDir::new("dryrun");
    let dest = tmp.path().join("not_created");
    let options = ExtractOptions {
        dry_run: true,
        ..ExtractOptions::default()
    };
    let report = extract(STORE, &dest, &options).unwrap();
    assert_eq!(report.files, 5);
    assert_eq!(report.blake2sp_verified, 5);
    assert_eq!(report.bytes_written, 10 + 11 + 2100 + 11 + 11);
    assert!(!dest.exists());
}

#[test]
fn checksum_mismatch_is_detected_and_partial_file_removed() {
    let archive = Rar5Archive::open(Cursor::new(STORE.to_vec())).unwrap();
    let target = archive
        .files()
        .find(|h| h.file_header().unwrap().name == "tree/sub/b.bin")
        .unwrap();
    let mut corrupted = STORE.to_vec();
    corrupted[target.data_offset as usize] ^= 0x01;
    let tmp = TempDir::new("corrupt");
    let dest = tmp.path().join("out");
    let err = extract(&corrupted, &dest, &ExtractOptions::default()).unwrap_err();
    assert!(matches!(
        err,
        RarError::ChecksumMismatch {
            kind: "BLAKE2sp",
            ..
        }
    ));
    assert!(!dest.join("tree/sub/b.bin").exists());
}

#[test]
fn overwrite_false_skips_existing() {
    let tmp = TempDir::new("skip");
    let dest = tmp.path().join("out");
    fs::create_dir_all(dest.join("tree/sub")).unwrap();
    fs::write(dest.join("tree/a.txt"), b"keep me").unwrap();
    let options = ExtractOptions {
        overwrite: false,
        ..ExtractOptions::default()
    };
    let report = extract(STORE, &dest, &options).unwrap();
    assert_eq!(report.skipped, 1);
    assert_eq!(
        fs::read_to_string(dest.join("tree/a.txt")).unwrap(),
        "keep me"
    );
}

#[test]
fn extract_compressed_basic_fixture() {
    const BASIC: &[u8] = include_bytes!("fixtures/basic.rar");
    let tmp = TempDir::new("compressed");
    let dest = tmp.path().join("out");
    let report = extract(BASIC, &dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(report.crc_verified, 0);
    assert_eq!(report.blake2sp_verified, 2);
    assert_eq!(
        fs::read_to_string(dest.join("a.txt")).unwrap(),
        "hello world\n"
    );
    let big = fs::read_to_string(dest.join("big.txt")).unwrap();
    assert_eq!(big.len(), 3300);
    assert!(big.starts_with("The quick brown fox"));
}

#[test]
fn extract_solid_fixture() {
    const SOLID: &[u8] = include_bytes!("fixtures/solid.rar");
    let tmp = TempDir::new("solid");
    let dest = tmp.path().join("out");
    let report = extract(SOLID, &dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(report.crc_verified, 3);
    assert_eq!(fs::read(dest.join("bin.dat")).unwrap().len(), 512);
    assert_eq!(
        fs::read_to_string(dest.join("a.txt")).unwrap(),
        "hello world\n"
    );
    let big = fs::read_to_string(dest.join("big.txt")).unwrap();
    assert_eq!(big.len(), 3300);
    assert!(big.starts_with("The quick brown fox"));
}

// --- Crafted archive helper for path traversal tests ---

fn build_header(typ: u64, specific: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut flags = 0u64;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if !data.is_empty() {
        flags |= 0x0002;
    }
    let mut body = Vec::new();
    write_vint(&mut body, typ);
    write_vint(&mut body, flags);
    if !extra.is_empty() {
        write_vint(&mut body, extra.len() as u64);
    }
    if !data.is_empty() {
        write_vint(&mut body, data.len() as u64);
    }
    body.extend_from_slice(specific);
    body.extend_from_slice(extra);
    let mut size_vint = Vec::new();
    write_vint(&mut size_vint, body.len() as u64);
    let mut crc_input = size_vint.clone();
    crc_input.extend_from_slice(&body);
    let crc = crc32(&crc_input);
    let mut out = Vec::new();
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size_vint);
    out.extend_from_slice(&body);
    out.extend_from_slice(data);
    out
}

fn build_stored_archive(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(RAR5_MAGIC);
    // Main header: archive_flags = 0.
    out.extend_from_slice(&build_header(1, &[0], &[], &[]));
    // File header.
    let mut fh = Vec::new();
    write_vint(&mut fh, 0x4); // file flags: CRC present
    write_vint(&mut fh, data.len() as u64);
    write_vint(&mut fh, 0o100644); // Unix attrs
    fh.extend_from_slice(&crc32(data).to_le_bytes());
    write_vint(&mut fh, 0); // compression info: store, v0
    write_vint(&mut fh, 1); // host OS Unix
    write_vint(&mut fh, name.len() as u64);
    fh.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&build_header(2, &fh, &[], data));
    // End of archive header.
    out.extend_from_slice(&build_header(5, &[0], &[], &[]));
    out
}

#[test]
fn traversal_name_is_rejected_without_writing_outside() {
    let tmp = TempDir::new("traversal");
    let dest = tmp.path().join("out");
    let archive = build_stored_archive("../evil.txt", b"pwned");
    let err = extract(&archive, &dest, &ExtractOptions::default()).unwrap_err();
    assert!(matches!(err, RarError::PathNotSafe(_)));
    assert!(!tmp.path().join("evil.txt").exists());
    assert!(!dest.join("evil.txt").exists());

    // A safe dotted filename works.
    let ok_archive = build_stored_archive("ok.txt", b"safe");
    let report = extract(&ok_archive, &dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(report.crc_verified, 1);
    assert_eq!(fs::read(dest.join("ok.txt")).unwrap(), b"safe");
}

#[test]
fn absolute_path_is_rejected() {
    assert!(sanitize_archive_path("/tmp/evil").is_err());
    let tmp = TempDir::new("abs");
    let archive = build_stored_archive("/tmp/evil-rar-rs-test", b"x");
    let err = extract(
        &archive,
        &tmp.path().join("out"),
        &ExtractOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(err, RarError::PathNotSafe(_)));
    assert!(!Path::new("/tmp/evil-rar-rs-test").exists());
}

#[test]
fn extract_m5_fixture_verifies_hashes_and_filters() {
    const M5: &[u8] = include_bytes!("fixtures/m5.rar");
    let tmp = TempDir::new("m5");
    let dest = tmp.path().join("out");
    let report = extract(M5, &dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 6);
    assert_eq!(report.blake2sp_verified, 6);
    assert_eq!(report.crc_verified, 0);
    assert_eq!(report.bytes_written, 593_244);
    for (name, size) in [
        ("big_text.txt", 216_750usize),
        ("dup_text.txt", 60_014),
        ("pattern.bin", 80_000),
        ("runs.bin", 56_480),
        ("audio.raw", 80_000),
        ("code.bin", 100_000),
    ] {
        assert_eq!(
            fs::metadata(dest.join("src").join(name)).unwrap().len() as usize,
            size,
            "{name}"
        );
    }
}

#[test]
fn extract_solid_m3_fixture_verifies_crc() {
    const SOLID_M3: &[u8] = include_bytes!("fixtures/solid_m3.rar");
    let tmp = TempDir::new("solid_m3");
    let dest = tmp.path().join("out");
    let report = extract(SOLID_M3, &dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 6);
    assert_eq!(report.crc_verified, 6);
    assert_eq!(report.directories, 1);
    assert_eq!(report.bytes_written, 593_244);
    let dup = fs::read(dest.join("src/dup_text.txt")).unwrap();
    let big = fs::read(dest.join("src/big_text.txt")).unwrap();
    assert_eq!(&dup[..60_000], &big[..60_000]);
    assert!(dup.ends_with(b"modified tail\n"));
}

#[test]
fn solid_skipped_file_still_advances_state() {
    const SOLID_M3: &[u8] = include_bytes!("fixtures/solid_m3.rar");
    let tmp = TempDir::new("solid_skip");
    let dest = tmp.path().join("out");
    fs::create_dir_all(dest.join("src")).unwrap();
    // First solid member (code.bin) is pre-existing and skipped with -o-.
    // Big/dup files later in the solid chain must still decode correctly.
    fs::write(dest.join("src/code.bin"), b"keep me").unwrap();
    let options = ExtractOptions {
        overwrite: false,
        ..ExtractOptions::default()
    };
    let report = extract(SOLID_M3, &dest, &options).unwrap();
    assert_eq!(report.skipped, 1);
    assert_eq!(report.files, 5);
    assert_eq!(report.crc_verified, 5);
    assert_eq!(fs::read(dest.join("src/code.bin")).unwrap(), b"keep me");
    assert_eq!(
        fs::metadata(dest.join("src/big_text.txt")).unwrap().len(),
        216_750
    );
    assert_eq!(
        fs::metadata(dest.join("src/dup_text.txt")).unwrap().len(),
        60_014
    );
}

#[test]
fn corrupt_compressed_member_is_detected_without_partial_file() {
    const M5: &[u8] = include_bytes!("fixtures/m5.rar");
    let archive = Rar5Archive::open(Cursor::new(M5.to_vec())).unwrap();
    let target = archive
        .files()
        .find(|h| h.file_header().unwrap().name == "src/pattern.bin")
        .unwrap();
    // Flip a bit in the packed payload (near the end, away from block headers).
    let mut corrupted = M5.to_vec();
    let idx = (target.data_offset + target.data_size - 3) as usize;
    corrupted[idx] ^= 0x01;
    let tmp = TempDir::new("corrupt_m5");
    let dest = tmp.path().join("out");
    let err = extract(&corrupted, &dest, &ExtractOptions::default()).unwrap_err();
    assert!(
        matches!(
            err,
            RarError::ChecksumMismatch { .. } | RarError::InvalidStream(_) | RarError::Truncated(_)
        ),
        "unexpected error: {err}"
    );
    assert!(!dest.join("src/pattern.bin").exists());
    // Files decoded before the damaged member were written and verified; the
    // damaged member and everything after it must not leave output files.
    assert!(dest.join("src/big_text.txt").is_file());
    assert!(dest.join("src/dup_text.txt").is_file());
    assert!(!dest.join("src/runs.bin").exists());
    assert!(!dest.join("src/audio.raw").exists());
    assert!(!dest.join("src/code.bin").exists());
}

const ENC_CRC: &[u8] = include_bytes!("fixtures/enc_crc.rar");
const ENC_HTB: &[u8] = include_bytes!("fixtures/enc_htb.rar");
const ENC_SOLID: &[u8] = include_bytes!("fixtures/enc_solid.rar");
const ENC_STORE: &[u8] = include_bytes!("fixtures/enc_store.rar");
const ENCHEAD_CRC: &[u8] = include_bytes!("fixtures/enchead_crc.rar");
const ENCHEAD_HTB: &[u8] = include_bytes!("fixtures/enchead_htb.rar");
const SP_ENC1: &[u8] = include_bytes!("fixtures/sp_enc.part1.rar");
const SP_ENC2: &[u8] = include_bytes!("fixtures/sp_enc.part2.rar");
const SP_HP1: &[u8] = include_bytes!("fixtures/sp_hp.part1.rar");
const SP_HP2: &[u8] = include_bytes!("fixtures/sp_hp.part2.rar");
const SP_HP3: &[u8] = include_bytes!("fixtures/sp_hp.part3.rar");
const VOL1: &[u8] = include_bytes!("fixtures/vol.part1.rar");
const VOL2: &[u8] = include_bytes!("fixtures/vol.part2.rar");
const VOL3: &[u8] = include_bytes!("fixtures/vol.part3.rar");

fn extract_with_password(
    data: &[u8],
    dest: &Path,
    password: Option<&str>,
) -> rar_core::Result<rar_core::ExtractReport> {
    let archive =
        Rar5Archive::open_with_password(Cursor::new(data.to_vec()), password.map(str::as_bytes))?;
    let mut reader = Cursor::new(data.to_vec());
    let options = ExtractOptions {
        password: password.map(str::to_string),
        ..ExtractOptions::default()
    };
    extract_archive(&mut reader, &archive, dest, &options)
}

fn check_encrypted_src(dest: &Path) {
    assert_eq!(
        fs::read_to_string(dest.join("src/a.txt")).unwrap(),
        "alpha secret file\n"
    );
    let big = fs::read_to_string(dest.join("src/big.txt")).unwrap();
    assert_eq!(big.len(), 4400);
    assert!(big.starts_with("The quick brown fox"));
    let b = fs::read(dest.join("src/sub/b.bin")).unwrap();
    assert_eq!(b.len(), 5000);
    assert!(b
        .iter()
        .enumerate()
        .all(|(i, &v)| v == ((i * 37) % 256) as u8));
}

#[test]
fn extract_encrypted_crc_fixture_and_wrong_password() {
    let tmp = TempDir::new("enc_crc");
    let dest = tmp.path().join("out");
    let report = extract_with_password(ENC_CRC, &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(report.crc_verified, 3);
    assert_eq!(report.blake2sp_verified, 0);
    assert_eq!(report.directories, 2);
    check_encrypted_src(&dest);

    // Wrong password is detected by the check value before writing anything.
    let bad = tmp.path().join("bad");
    let err = extract_with_password(ENC_CRC, &bad, Some("wrong")).unwrap_err();
    assert!(matches!(err, RarError::WrongPassword), "unexpected: {err}");
    assert!(!bad.join("src/a.txt").exists());

    // Missing password.
    let err = extract_with_password(ENC_CRC, &bad, None).unwrap_err();
    assert!(
        matches!(err, RarError::PasswordRequired),
        "unexpected: {err}"
    );
}

#[test]
fn extract_encrypted_htb_and_solid_fixtures() {
    let tmp = TempDir::new("enc_htb");
    let dest = tmp.path().join("htb");
    let report = extract_with_password(ENC_HTB, &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(report.blake2sp_verified, 3);
    assert_eq!(report.crc_verified, 0);
    check_encrypted_src(&dest);

    let dest = tmp.path().join("solid");
    let report = extract_with_password(ENC_SOLID, &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(report.blake2sp_verified, 3);
    check_encrypted_src(&dest);
}

#[test]
fn extract_encrypted_stored_file_is_truncated_to_unpacked_size() {
    let tmp = TempDir::new("enc_store");
    let dest = tmp.path().join("out");
    let report = extract_with_password(ENC_STORE, &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(report.crc_verified, 2);
    assert_eq!(
        fs::read_to_string(dest.join("src/a.txt")).unwrap(),
        "alpha secret file\n"
    );
    let small = fs::read(dest.join("src/small.bin")).unwrap();
    assert_eq!(small.len(), 50);
    assert!(small
        .iter()
        .enumerate()
        .all(|(i, &v)| v == ((i * 11 + 3) % 256) as u8));
}

#[test]
fn extract_header_encrypted_fixtures() {
    let tmp = TempDir::new("enchead");
    let dest = tmp.path().join("crc");
    let report = extract_with_password(ENCHEAD_CRC, &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(report.crc_verified, 3);
    check_encrypted_src(&dest);

    let dest = tmp.path().join("htb");
    let report = extract_with_password(ENCHEAD_HTB, &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(report.blake2sp_verified, 3);
    check_encrypted_src(&dest);

    // Header-encrypted archive opened without decrypting headers needs a password.
    let stopped = Rar5Archive::open(Cursor::new(ENCHEAD_CRC.to_vec())).unwrap();
    assert!(stopped.has_encrypted_headers && !stopped.headers_decrypted);
    let mut reader = Cursor::new(ENCHEAD_CRC.to_vec());
    let options = ExtractOptions {
        password: Some("secret".into()),
        ..ExtractOptions::default()
    };
    let err = extract_archive(&mut reader, &stopped, &tmp.path().join("no"), &options).unwrap_err();
    assert!(matches!(err, RarError::PasswordRequired));
}

#[test]
fn extract_unencrypted_split_volumes() {
    let tmp = TempDir::new("vol_split");
    let dest = tmp.path().join("out");
    let set =
        Rar5VolumeSet::from_bytes(vec![VOL1.to_vec(), VOL2.to_vec(), VOL3.to_vec()], None).unwrap();
    let report = set.extract(&dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(report.crc_verified, 1);
    assert_eq!(report.bytes_written, 3000);
    let data = fs::read(dest.join("rand.bin")).unwrap();
    assert_eq!(data.len(), 3000);
    assert_eq!(crc32(&data), 0xca9c_85db);

    // Missing continuation volumes must be rejected.
    let set = Rar5VolumeSet::from_bytes(vec![VOL1.to_vec()], None).unwrap();
    let err = set
        .extract(&tmp.path().join("missing"), &ExtractOptions::default())
        .unwrap_err();
    assert!(
        matches!(err, RarError::Truncated(_) | RarError::InvalidHeader(_)),
        "unexpected: {err}"
    );
}

#[test]
fn extract_encrypted_split_volumes() {
    let tmp = TempDir::new("sp_enc");
    let dest = tmp.path().join("out");
    let set = Rar5VolumeSet::from_bytes(vec![SP_ENC1.to_vec(), SP_ENC2.to_vec()], Some(b"secret"))
        .unwrap();
    let options = ExtractOptions {
        password: Some("secret".into()),
        ..ExtractOptions::default()
    };
    let report = set.extract(&dest, &options).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(report.crc_verified, 2);
    let rand = fs::read(dest.join("src/rand.bin")).unwrap();
    let rand2 = fs::read(dest.join("src/rand2.bin")).unwrap();
    assert_eq!(rand.len(), 6000);
    assert_eq!(rand2.len(), 3000);
    assert_eq!(crc32(&rand), 0xc63f_4893);
    assert_eq!(crc32(&rand2), 0xec80_1d42);

    // Wrong / missing password (headers are plaintext here; the file check
    // value is verified during extraction).
    let set = Rar5VolumeSet::from_bytes(vec![SP_ENC1.to_vec(), SP_ENC2.to_vec()], Some(b"wrong"))
        .unwrap();
    let wrong_options = ExtractOptions {
        password: Some("wrong".into()),
        ..ExtractOptions::default()
    };
    let err = set
        .extract(&tmp.path().join("wrong"), &wrong_options)
        .unwrap_err();
    assert!(matches!(err, RarError::WrongPassword), "unexpected: {err}");
    let set = Rar5VolumeSet::from_bytes(vec![SP_ENC1.to_vec(), SP_ENC2.to_vec()], None).unwrap();
    let err = set
        .extract(&tmp.path().join("nopw"), &ExtractOptions::default())
        .unwrap_err();
    assert!(
        matches!(err, RarError::PasswordRequired),
        "unexpected: {err}"
    );
}

#[test]
fn extract_header_encrypted_split_volumes() {
    let tmp = TempDir::new("sp_hp");
    let dest = tmp.path().join("out");
    let set = Rar5VolumeSet::from_bytes(
        vec![SP_HP1.to_vec(), SP_HP2.to_vec(), SP_HP3.to_vec()],
        Some(b"secret"),
    )
    .unwrap();
    let options = ExtractOptions {
        password: Some("secret".into()),
        ..ExtractOptions::default()
    };
    let report = set.extract(&dest, &options).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(report.crc_verified, 2);
    let rand = fs::read(dest.join("src/rand.bin")).unwrap();
    let rand2 = fs::read(dest.join("src/rand2.bin")).unwrap();
    assert_eq!(rand.len(), 6000);
    assert_eq!(rand2.len(), 3000);
    assert_eq!(crc32(&rand), 0xc63f_4893);
    assert_eq!(crc32(&rand2), 0xec80_1d42);

    let err = Rar5VolumeSet::from_bytes(
        vec![SP_HP1.to_vec(), SP_HP2.to_vec(), SP_HP3.to_vec()],
        Some(b"wrong"),
    )
    .unwrap_err();
    assert!(matches!(err, RarError::WrongPassword), "unexpected: {err}");
}

#[test]
fn corrupt_intermediate_split_part_is_detected() {
    // Flip a byte in the packed data of part 1 (non-final part CRC32 covers the
    // packed bytes of this volume and must be verified).
    let archive = Rar5Archive::open(Cursor::new(SP_ENC1.to_vec())).unwrap();
    let part = archive.files().next().unwrap();
    let mut corrupted = SP_ENC1.to_vec();
    corrupted[(part.data_offset + part.data_size - 3) as usize] ^= 0x01;
    let tmp = TempDir::new("sp_corrupt");
    let set =
        Rar5VolumeSet::from_bytes(vec![corrupted, SP_ENC2.to_vec()], Some(b"secret")).unwrap();
    let options = ExtractOptions {
        password: Some("secret".into()),
        ..ExtractOptions::default()
    };
    let dest = tmp.path().join("out");
    let err = set.extract(&dest, &options).unwrap_err();
    assert!(
        matches!(err, RarError::ChecksumMismatch { .. } | RarError::Crypto(_)),
        "unexpected: {err}"
    );
    assert!(!dest.join("src/rand.bin").exists());
}
