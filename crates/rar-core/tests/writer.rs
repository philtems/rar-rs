use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rar_core::crypto::crc::crc32;
use rar_core::{
    add_comment_rar5_with_password, add_recovery_record_rar5_with_password,
    ch_update_rar5_with_password, create_archive, delete_entries_rar5_with_password,
    extract_archive, lock_archive_with_password, reconstruct_rev_path, repair_archive,
    AttachedServices, ExtractOptions, MetadataOptions, QuickOpenMode, Rar5Archive, Rar5VolumeSet,
    WriteOptions,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rar-rs-writer-test-{}-{}-{id}",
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

fn make_tree(dir: &Path) {
    fs::create_dir_all(dir.join("src/sub")).unwrap();
    fs::write(dir.join("src/a.txt"), b"alpha file\n").unwrap();
    fs::write(
        dir.join("src/big.txt"),
        "The quick brown fox jumps over the lazy dog 0123456789\n".repeat(80),
    )
    .unwrap();
    let b: Vec<u8> = (0..5000u32).map(|i| (i * 37 % 256) as u8).collect();
    fs::write(dir.join("src/sub/b.bin"), b).unwrap();
}

fn stored_name(root: &Path, rel: &str) -> String {
    format!("{}/{}", root.to_string_lossy().trim_start_matches('/'), rel)
}

fn out_path(dest: &Path, root: &Path, rel: &str) -> PathBuf {
    dest.join(stored_name(root, rel))
}

fn extract_with_password(
    archive_path: &Path,
    dest: &Path,
    password: Option<&str>,
) -> rar_core::Result<rar_core::ExtractReport> {
    let set = Rar5VolumeSet::open_path(archive_path, password.map(str::as_bytes))?;
    let options = ExtractOptions {
        password: password.map(str::to_string),
        ..ExtractOptions::default()
    };
    set.extract(dest, &options)
}

#[test]
fn write_store_and_compressed_archives() {
    let tmp = TempDir::new("basic");
    let root = tmp.path();
    make_tree(root);
    let inputs = vec![root.join("src")];

    let store_path = root.join("store.rar");
    let opts = WriteOptions {
        method: 0,
        ..WriteOptions::default()
    };
    let report = create_archive(&store_path, &inputs, &opts).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(report.directories, 2);
    let store_size = fs::metadata(&store_path).unwrap().len();

    let comp_path = root.join("comp.rar");
    let opts = WriteOptions {
        method: 3,
        ..WriteOptions::default()
    };
    let report = create_archive(&comp_path, &inputs, &opts).unwrap();
    assert_eq!(report.files, 3);
    let comp_size = fs::metadata(&comp_path).unwrap().len();
    assert!(
        comp_size < store_size / 2,
        "compressed={comp_size} store={store_size}"
    );

    let archive = Rar5Archive::open_path(&comp_path).unwrap();
    let methods: Vec<_> = archive
        .files()
        .filter_map(|h| h.file_header())
        .filter(|f| !f.is_directory())
        .map(|f| f.compression.method)
        .collect();
    assert!(methods
        .iter()
        .any(|m| *m != rar_core::CompressionMethod::Store));

    for (path, expect_comp) in [(&store_path, false), (&comp_path, true)] {
        let dest = root.join(format!(
            "out-{}",
            path.file_stem().unwrap().to_string_lossy()
        ));
        let report = extract_with_password(path, &dest, None).unwrap();
        assert_eq!(report.files, 3);
        assert_eq!(report.directories, 2);
        assert_eq!(
            fs::read(out_path(&dest, root, "src/a.txt")).unwrap(),
            fs::read(root.join("src/a.txt")).unwrap()
        );
        assert_eq!(
            fs::read(out_path(&dest, root, "src/big.txt")).unwrap(),
            fs::read(root.join("src/big.txt")).unwrap()
        );
        assert_eq!(
            fs::read(out_path(&dest, root, "src/sub/b.bin")).unwrap(),
            fs::read(root.join("src/sub/b.bin")).unwrap()
        );
        if expect_comp {
            assert_eq!(report.crc_verified, 3);
        }
    }
}

#[test]
fn write_blake2sp_hash_and_symlink() {
    let tmp = TempDir::new("htb");
    let root = tmp.path();
    make_tree(root);
    #[cfg(unix)]
    std::os::unix::fs::symlink("a.txt", root.join("src/link.txt")).unwrap();
    let archive_path = root.join("htb.rar");
    let opts = WriteOptions {
        method: 3,
        hash_blake2sp: true,
        ..WriteOptions::default()
    };
    let report = create_archive(&archive_path, &[root.join("src")], &opts).unwrap();
    assert_eq!(report.files, 3);
    #[cfg(unix)]
    assert_eq!(report.links, 1);
    let dest = root.join("out");
    let report = extract_with_password(&archive_path, &dest, None).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(report.blake2sp_verified, 3);
    #[cfg(unix)]
    {
        assert_eq!(report.links, 1);
        let link = out_path(&dest, root, "src/link.txt");
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from("a.txt"));
    }
}

#[test]
fn solid_sorting_with_rarfiles_list_and_groups() {
    let tmp = TempDir::new("solid");
    let root = tmp.path();
    let names = [
        "z.txt",
        "a.c",
        "m.bin",
        "q.mp3",
        "u.abc",
        "readme.md",
        "readme.txt",
    ];
    for name in names {
        fs::write(root.join(name), format!("content of {name}\n").repeat(200)).unwrap();
    }
    let list_path = root.join("rarfiles.lst");
    fs::write(
        &list_path,
        "; test list\nread.*\nreadme.*\n*.txt\n*.c\n*.bin\n$default\n*.mp3\n",
    )
    .unwrap();
    let inputs: Vec<PathBuf> = names.iter().map(|n| root.join(n)).collect();
    let archive_path = root.join("ord.rar");
    let opts = WriteOptions {
        method: 3,
        solid: true,
        rarfiles_list: Some(list_path.clone()),
        ..WriteOptions::default()
    };
    create_archive(&archive_path, &inputs, &opts).unwrap();
    let archive = Rar5Archive::open_path(&archive_path).unwrap();
    let files: Vec<_> = archive
        .files()
        .filter_map(|h| h.file_header())
        .map(|f| (f.name.clone(), f.compression.solid))
        .collect();
    let expected: Vec<String> = [
        "readme.md",
        "readme.txt",
        "z.txt",
        "a.c",
        "m.bin",
        "u.abc",
        "q.mp3",
    ]
    .iter()
    .map(|n| stored_name(root, n))
    .collect();
    assert_eq!(
        files.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        expected.iter().map(String::as_str).collect::<Vec<_>>()
    );
    assert!(!files[0].1);
    assert!(files[1..].iter().all(|(_, s)| *s));
    let dest = root.join("out");
    let report = extract_with_password(&archive_path, &dest, None).unwrap();
    assert_eq!(report.files, 7);
    for name in names {
        assert_eq!(
            fs::read(out_path(&dest, root, name)).unwrap(),
            fs::read(root.join(name)).unwrap()
        );
    }

    // -s2: reset every 2 files => solid bits 0,1,0,1,0,1,0.
    let archive_path = root.join("ord2.rar");
    let opts = WriteOptions {
        method: 3,
        solid: true,
        solid_reset_files: Some(2),
        rarfiles_list: Some(list_path),
        ..WriteOptions::default()
    };
    create_archive(&archive_path, &inputs, &opts).unwrap();
    let archive = Rar5Archive::open_path(&archive_path).unwrap();
    let bits: Vec<bool> = archive
        .files()
        .filter_map(|h| h.file_header())
        .map(|f| f.compression.solid)
        .collect();
    assert_eq!(bits, [false, true, false, true, false, true, false]);

    // -s -ds: input order preserved, all solid after first.
    let archive_path = root.join("ord3.rar");
    let opts = WriteOptions {
        method: 3,
        solid: true,
        sort_solid: false,
        rarfiles_list: Some(root.join("nonexistent.lst")),
        ..WriteOptions::default()
    };
    create_archive(&archive_path, &inputs, &opts).unwrap();
    let archive = Rar5Archive::open_path(&archive_path).unwrap();
    let order: Vec<String> = archive
        .files()
        .filter_map(|h| h.file_header())
        .map(|f| f.name.clone())
        .collect();
    let expected: Vec<String> = names.iter().map(|n| stored_name(root, n)).collect();
    assert_eq!(order, expected);
}

#[test]
fn default_solid_sort_without_list() {
    let tmp = TempDir::new("sort_default");
    let root = tmp.path();
    let names = ["a.txt", "a.c", "b.txt", "b.c", "c.txt", "d.bin"];
    for name in names {
        fs::write(root.join(name), format!("data {name}\n")).unwrap();
    }
    let inputs: Vec<PathBuf> = names.iter().map(|n| root.join(n)).collect();
    let archive_path = root.join("ord.rar");
    let opts = WriteOptions {
        method: 3,
        solid: true,
        rarfiles_list: Some(root.join("no-such-list.lst")),
        ..WriteOptions::default()
    };
    create_archive(&archive_path, &inputs, &opts).unwrap();
    let archive = Rar5Archive::open_path(&archive_path).unwrap();
    let order: Vec<String> = archive
        .files()
        .filter_map(|h| h.file_header())
        .map(|f| f.name.clone())
        .collect();
    let expected: Vec<String> = ["d.bin", "a.c", "b.c", "a.txt", "b.txt", "c.txt"]
        .iter()
        .map(|n| stored_name(root, n))
        .collect();
    assert_eq!(order, expected);
}

#[test]
fn write_volumes_and_recovery_volumes() {
    let tmp = TempDir::new("volumes");
    let root = tmp.path();
    let data: Vec<u8> = (0..3500u32).map(|i| ((i * 73 + 11) % 256) as u8).collect();
    fs::write(root.join("data.bin"), &data).unwrap();
    let archive_path = root.join("set.rar");
    let opts = WriteOptions {
        method: 0,
        volume_size: Some(1000),
        recovery_volumes: 1,
        ..WriteOptions::default()
    };
    let created = create_archive(&archive_path, &[root.join("data.bin")], &opts).unwrap();
    assert!(created.archive_paths.len() >= 4);
    assert_eq!(created.rev_paths.len(), 1);
    for p in &created.archive_paths {
        assert!(
            fs::metadata(p).unwrap().len() <= 1000,
            "{} too large",
            p.display()
        );
    }
    let first = &created.archive_paths[0];
    let dest = root.join("out");
    let report = extract_with_password(first, &dest, None).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(fs::read(out_path(&dest, root, "data.bin")).unwrap(), data);

    // Delete part 2 and reconstruct it via .rev.
    let part2 = created.archive_paths[1].clone();
    let original_part2 = fs::read(&part2).unwrap();
    fs::remove_file(&part2).unwrap();
    let rc = reconstruct_rev_path(first).unwrap();
    assert_eq!(rc.missing, vec![1]);
    assert_eq!(fs::read(&part2).unwrap(), original_part2);

    // Delete again and extract automatically (in-memory reconstruction).
    fs::remove_file(&part2).unwrap();
    let dest = root.join("auto");
    let report = extract_with_password(first, &dest, None).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(fs::read(out_path(&dest, root, "data.bin")).unwrap(), data);
    assert!(!part2.exists());
}

#[test]
fn write_recovery_record_and_repair() {
    let tmp = TempDir::new("rr");
    let root = tmp.path();
    let data: Vec<u8> = (0..5000u32).map(|i| ((i * 37 + 5) % 256) as u8).collect();
    fs::write(root.join("data.bin"), &data).unwrap();
    let archive_path = root.join("rr.rar");
    let opts = WriteOptions {
        method: 3,
        recovery_percent: Some(10),
        ..WriteOptions::default()
    };
    create_archive(&archive_path, &[root.join("data.bin")], &opts).unwrap();
    let original = fs::read(&archive_path).unwrap();
    let mut damaged = original.clone();
    damaged[100] ^= 0x5A;
    let (repaired, report) = repair_archive(&damaged).unwrap();
    assert!(report.repaired_sectors >= 1);
    assert_eq!(repaired, original);
    let dest = root.join("out");
    let report = extract_with_password(&archive_path, &dest, None).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(fs::read(out_path(&dest, root, "data.bin")).unwrap(), data);
}

#[test]
fn write_encrypted_archives_and_headers() {
    let tmp = TempDir::new("enc");
    let root = tmp.path();
    make_tree(root);
    let data = fs::read(root.join("src/big.txt")).unwrap();
    let inputs = vec![root.join("src")];

    for (name, encrypt_headers) in [("enc.rar", false), ("hp.rar", true)] {
        let archive_path = root.join(name);
        let opts = WriteOptions {
            method: 3,
            password: Some("secret".into()),
            encrypt_headers,
            ..WriteOptions::default()
        };
        create_archive(&archive_path, &inputs, &opts).unwrap();
        let archive = Rar5Archive::open_with_password(
            fs::File::open(&archive_path).unwrap(),
            Some(b"secret"),
        )
        .unwrap();
        assert_eq!(archive.has_encrypted_headers, encrypt_headers);
        assert_eq!(archive.headers_decrypted, encrypt_headers);
        let dest = root.join(format!("out-{name}"));
        let report = extract_with_password(&archive_path, &dest, Some("secret")).unwrap();
        assert_eq!(report.files, 3);
        assert_eq!(report.crc_verified, 3);
        assert_eq!(
            fs::read(out_path(&dest, root, "src/big.txt")).unwrap(),
            data
        );

        let err =
            extract_with_password(&archive_path, &root.join("bad"), Some("wrong")).unwrap_err();
        assert!(
            matches!(err, rar_core::RarError::WrongPassword),
            "unexpected: {err}"
        );
        let err = extract_with_password(&archive_path, &root.join("bad2"), None).unwrap_err();
        assert!(
            matches!(err, rar_core::RarError::PasswordRequired),
            "unexpected: {err}"
        );
    }

    // Encrypted multi-volume archive.
    let archive_path = root.join("encvol.rar");
    let opts = WriteOptions {
        method: 3,
        password: Some("secret".into()),
        volume_size: Some(1000),
        ..WriteOptions::default()
    };
    let report = create_archive(&archive_path, &inputs, &opts).unwrap();
    assert!(report.archive_paths.len() >= 2);
    let dest = root.join("out-encvol");
    let report = extract_with_password(&report.archive_paths[0], &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(
        fs::read(out_path(&dest, root, "src/big.txt")).unwrap(),
        data
    );
}

#[test]
fn write_solid_encrypted_archive() {
    let tmp = TempDir::new("solid_enc");
    let root = tmp.path();
    make_tree(root);
    let archive_path = root.join("solid_enc.rar");
    let opts = WriteOptions {
        method: 3,
        solid: true,
        password: Some("secret".into()),
        ..WriteOptions::default()
    };
    create_archive(&archive_path, &[root.join("src")], &opts).unwrap();
    let dest = root.join("out");
    let report = extract_with_password(&archive_path, &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(report.crc_verified, 3);
    assert_eq!(
        fs::read(out_path(&dest, root, "src/sub/b.bin")).unwrap(),
        fs::read(root.join("src/sub/b.bin")).unwrap()
    );
}

#[test]
fn single_volume_with_volume_option_uses_original_name() {
    let tmp = TempDir::new("smallvol");
    let root = tmp.path();
    fs::write(root.join("a.txt"), b"hello\n").unwrap();
    let archive_path = root.join("tiny.rar");
    let opts = WriteOptions {
        method: 0,
        volume_size: Some(1000),
        ..WriteOptions::default()
    };
    let report = create_archive(&archive_path, &[root.join("a.txt")], &opts).unwrap();
    assert_eq!(report.archive_paths, vec![archive_path.clone()]);
    assert!(archive_path.is_file());
    let archive = Rar5Archive::open_path(&archive_path).unwrap();
    let (flags, vol, _) = archive.headers()[0].main_header().unwrap();
    assert_eq!(flags & 0x1, 0);
    assert!(vol.is_none());
    let dest = root.join("out");
    let report = extract_with_password(&archive_path, &dest, None).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(
        fs::read(out_path(&dest, root, "a.txt")).unwrap(),
        b"hello\n"
    );
    // Also verify the archive is accepted by our own extract_archive API.
    let archive = Rar5Archive::open_path(&archive_path).unwrap();
    let mut reader = fs::File::open(&archive_path).unwrap();
    let report = extract_archive(
        &mut reader,
        &archive,
        &root.join("out2"),
        &ExtractOptions::default(),
    )
    .unwrap();
    assert_eq!(report.files, 1);
    let _ = crc32(b"hello\n");
}

#[test]
fn rev_builder_matches_rar_fixture() {
    const V1: &[u8] = include_bytes!("fixtures/vol.part1.rar");
    const V2: &[u8] = include_bytes!("fixtures/vol.part2.rar");
    const V3: &[u8] = include_bytes!("fixtures/vol.part3.rar");
    const REV: &[u8] = include_bytes!("fixtures/vol.part1.rev");
    let revs =
        rar_core::encode::rr::build_rev_files(&[V1.to_vec(), V2.to_vec(), V3.to_vec()], 1).unwrap();
    assert_eq!(revs.len(), 1);
    assert_eq!(revs[0], REV);
}

#[test]
fn write_qo_cmt_rr_services_plain_and_encrypted_headers() {
    const REAL_ENCRYPTED_SERVICES: &[u8] = include_bytes!("fixtures/rar5_hp_services.rar");
    let tmp = TempDir::new("services");
    let root = tmp.path();
    fs::write(root.join("a.txt"), b"alpha service file\n").unwrap();
    fs::write(
        root.join("b.bin"),
        (0..700u32).map(|i| (i * 13) as u8).collect::<Vec<_>>(),
    )
    .unwrap();
    let inputs = vec![root.join("a.txt"), root.join("b.bin")];

    let archive_path = root.join("svc_hp.rar");
    let opts = WriteOptions {
        method: 0,
        password: Some("secret".to_string()),
        encrypt_headers: true,
        comment: Some("encrypted services comment\n".to_string()),
        recovery_percent: Some(3),
        quick_open: QuickOpenMode::Enabled,
        ..WriteOptions::default()
    };
    create_archive(&archive_path, &inputs, &opts).unwrap();
    let raw = fs::read(&archive_path).unwrap();
    let arch = Rar5Archive::open_path_with_password(&archive_path, Some(b"secret")).unwrap();
    assert!(arch.has_encrypted_headers);
    assert!(arch.headers_decrypted);
    let names: Vec<String> = arch
        .services()
        .filter_map(|h| h.service_header().map(|s| s.name.clone()))
        .collect();
    assert_eq!(names, ["CMT", "QO", "RR"]);

    let cmt = arch
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "CMT"))
        .unwrap();
    let qo = arch
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "QO"))
        .unwrap();
    let rr = arch
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "RR"))
        .unwrap();
    assert!(cmt.service_header().unwrap().encryption().is_some());
    assert!(qo.service_header().unwrap().encryption().is_some());
    assert!(rr.service_header().unwrap().encryption().is_none());
    assert_eq!(cmt.service_header().unwrap().encryption().unwrap().flags, 1);
    assert_eq!(qo.service_header().unwrap().encryption().unwrap().flags, 1);
    assert_ne!(
        cmt.service_header().unwrap().encryption().unwrap().iv,
        qo.service_header().unwrap().encryption().unwrap().iv
    );
    assert_eq!(
        cmt.service_header().unwrap().encryption().unwrap().salt,
        qo.service_header().unwrap().encryption().unwrap().salt
    );
    assert_eq!(
        arch.comment_with_password(&mut Cursor::new(raw.clone()), Some(b"secret"))
            .unwrap()
            .as_deref(),
        Some("encrypted services comment")
    );
    let qentries = arch
        .quick_open_with_password(&mut Cursor::new(raw.clone()), Some(b"secret"))
        .unwrap();
    let file_headers: Vec<_> = arch
        .files()
        .filter(|h| h.file_header().is_some_and(|f| !f.is_directory()))
        .collect();
    assert_eq!(qentries.len(), file_headers.len());
    for (entry, fh) in qentries.iter().zip(file_headers.iter()) {
        assert!(entry.crc_valid);
        assert_eq!(entry.flags, 0);
        assert_eq!(entry.data.len(), fh.total_header_len as usize);
        assert_eq!(
            entry.data,
            raw[fh.offset as usize..(fh.offset + fh.total_header_len) as usize]
        );
        assert_eq!(entry.offset, qo.offset - fh.offset);
    }
    // Locator offsets are relative to the start of the main header.
    let main = arch.main_header().unwrap();
    let (_, _, extras) = main.main_header().unwrap();
    let locator = extras
        .iter()
        .find_map(|r| match r {
            rar_core::MainExtraRecord::Locator {
                quick_open_offset,
                recovery_record_offset,
                ..
            } => Some((*quick_open_offset, *recovery_record_offset)),
            _ => None,
        })
        .unwrap();
    assert_eq!(locator.0, Some(qo.offset - main.offset));
    assert_eq!(locator.1, Some(rr.offset - main.offset));
    // Encrypted service headers use RAR's convention: unpacked_size is the
    // AES-padded size, and the CMT CRC covers the padded plaintext.
    let cmt_data = arch
        .service_data(cmt, &mut Cursor::new(raw.clone()), Some(b"secret"))
        .unwrap();
    assert_eq!(cmt_data.len(), cmt.data_size as usize);
    assert_eq!(cmt.service_header().unwrap().unpacked_size, cmt.data_size);
    assert_eq!(
        &cmt_data[.."encrypted services comment\n".len()],
        b"encrypted services comment\n"
    );
    assert_eq!(
        cmt.service_header().unwrap().data_crc32,
        Some(rar_core::crypto::crc::crc32(&cmt_data))
    );
    assert_eq!(qo.service_header().unwrap().unpacked_size, qo.data_size);
    assert_eq!(qo.data_size % 16, 0);
    // RR data is stored in clear, matching `rar 7.30 -hp`.
    let mut cur = Cursor::new(raw.clone());
    assert!(arch.service_data(rr, &mut cur, Some(b"secret")).is_ok());
    // Archive extracts with the right password.
    let dest = root.join("out-hp");
    let report = extract_with_password(&archive_path, &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(
        fs::read(out_path(&dest, root, "a.txt")).unwrap(),
        b"alpha service file\n"
    );
    assert_eq!(
        fs::read(out_path(&dest, root, "b.bin")).unwrap(),
        (0..700u32).map(|i| (i * 13) as u8).collect::<Vec<_>>()
    );

    // Real RAR 7.30 fixture with encrypted CMT/QO and plaintext RR data.
    let real = Rar5Archive::open_with_password(
        Cursor::new(REAL_ENCRYPTED_SERVICES.to_vec()),
        Some(b"secret"),
    )
    .unwrap();
    assert!(real.headers_decrypted);
    let rcmt = real
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "CMT"))
        .unwrap();
    let rqo = real
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "QO"))
        .unwrap();
    let rrr = real
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "RR"))
        .unwrap();
    assert!(rcmt.service_header().unwrap().encryption().is_some());
    assert!(rqo.service_header().unwrap().encryption().is_some());
    assert!(rrr.service_header().unwrap().encryption().is_none());
    assert_eq!(
        real.comment_with_password(
            &mut Cursor::new(REAL_ENCRYPTED_SERVICES.to_vec()),
            Some(b"secret")
        )
        .unwrap()
        .as_deref(),
        Some("fixture encrypted services comment")
    );
    let rq = real
        .quick_open_with_password(
            &mut Cursor::new(REAL_ENCRYPTED_SERVICES.to_vec()),
            Some(b"secret"),
        )
        .unwrap();
    assert_eq!(rq.len(), 2);
    assert!(rq.iter().all(|e| e.crc_valid));
    assert_eq!(
        real.comment_with_password(&mut Cursor::new(REAL_ENCRYPTED_SERVICES.to_vec()), None)
            .unwrap_err()
            .to_string(),
        "password required"
    );

    // -p alone: files encrypted, CMT/QO services stay plaintext.
    let p_path = root.join("svc_p.rar");
    let p_opts = WriteOptions {
        method: 0,
        password: Some("secret".to_string()),
        comment: Some("plain comment\n".to_string()),
        quick_open: QuickOpenMode::Enabled,
        ..WriteOptions::default()
    };
    create_archive(&p_path, &inputs, &p_opts).unwrap();
    let p_arch = Rar5Archive::open_path(&p_path).unwrap();
    for svc in p_arch.services() {
        let s = svc.service_header().unwrap();
        if s.name == "CMT" || s.name == "QO" {
            assert!(s.encryption().is_none(), "{} should be plain", s.name);
        }
    }
    assert!(p_arch
        .files()
        .all(|h| h.file_header().is_some_and(|f| f.encryption().is_some())));

    // -qo- disables QO even when files are present.
    let noqo_path = root.join("svc_noqo.rar");
    let noqo_opts = WriteOptions {
        method: 0,
        quick_open: QuickOpenMode::Disabled,
        ..WriteOptions::default()
    };
    create_archive(&noqo_path, &inputs, &noqo_opts).unwrap();
    let noqo = Rar5Archive::open_path(&noqo_path).unwrap();
    assert!(noqo
        .services()
        .all(|h| h.service_header().is_none_or(|s| s.name != "QO")));
}

#[test]
fn write_qo_cmt_rr_services_multivolume_encrypted() {
    let tmp = TempDir::new("services_vol");
    let root = tmp.path();
    let a: Vec<u8> = (0..5000u32).map(|i| ((i * 131 + 17) % 251) as u8).collect();
    let b: Vec<u8> = (0..3200u32).map(|i| ((i * 197 + 41) % 239) as u8).collect();
    fs::write(root.join("a.bin"), &a).unwrap();
    fs::write(root.join("b.bin"), &b).unwrap();
    let archive_path = root.join("vol.rar");
    let opts = WriteOptions {
        method: 0,
        volume_size: Some(4096),
        password: Some("secret".to_string()),
        encrypt_headers: true,
        comment: Some("multi-volume comment\n".to_string()),
        recovery_percent: Some(3),
        quick_open: QuickOpenMode::Enabled,
        ..WriteOptions::default()
    };
    let created = create_archive(
        &archive_path,
        &[root.join("a.bin"), root.join("b.bin")],
        &opts,
    )
    .unwrap();
    assert!(created.archive_paths.len() >= 2);
    let mut saw_qo_entries = 0usize;
    for (idx, path) in created.archive_paths.iter().enumerate() {
        let raw = fs::read(path).unwrap();
        assert!(
            raw.len() <= 4096,
            "volume {} exceeds -v size: {}",
            path.display(),
            raw.len()
        );
        let arch =
            Rar5Archive::open_with_password(Cursor::new(raw.clone()), Some(b"secret")).unwrap();
        assert!(arch.has_encrypted_headers);
        assert!(arch.headers_decrypted);
        let cmt_count = arch
            .services()
            .filter(|h| h.service_header().is_some_and(|s| s.name == "CMT"))
            .count();
        assert_eq!(cmt_count, usize::from(idx == 0), "CMT only on volume 1");
        if idx == 0 {
            assert_eq!(
                arch.comment_with_password(&mut Cursor::new(raw.clone()), Some(b"secret"))
                    .unwrap()
                    .as_deref(),
                Some("multi-volume comment")
            );
        }
        let qo = arch
            .services()
            .find(|h| h.service_header().is_some_and(|s| s.name == "QO"))
            .expect("QO per volume");
        let rr = arch
            .services()
            .find(|h| h.service_header().is_some_and(|s| s.name == "RR"))
            .expect("RR per volume");
        assert!(qo.service_header().unwrap().encryption().is_some());
        assert!(rr.service_header().unwrap().encryption().is_none());
        let qentries = arch
            .quick_open_with_password(&mut Cursor::new(raw.clone()), Some(b"secret"))
            .unwrap();
        let local_file_headers: Vec<_> = arch.files().collect();
        assert_eq!(qentries.len(), local_file_headers.len());
        for (entry, fh) in qentries.iter().zip(local_file_headers.iter()) {
            assert!(entry.crc_valid);
            assert!(qo.offset >= entry.offset);
            let target = (qo.offset - entry.offset) as usize;
            assert_eq!(entry.data, raw[target..target + entry.data_size as usize]);
            assert_eq!(entry.offset, qo.offset - fh.offset);
            assert_eq!(
                entry.data,
                raw[fh.offset as usize..(fh.offset + fh.total_header_len) as usize]
            );
        }
        saw_qo_entries += qentries.len();
        let main = arch.main_header().unwrap();
        let (_, _, extras) = main.main_header().unwrap();
        let locator = extras
            .iter()
            .find_map(|r| match r {
                rar_core::MainExtraRecord::Locator {
                    quick_open_offset,
                    recovery_record_offset,
                    ..
                } => Some((*quick_open_offset, *recovery_record_offset)),
                _ => None,
            })
            .unwrap();
        assert_eq!(locator.0, Some(qo.offset - main.offset));
        assert_eq!(locator.1, Some(rr.offset - main.offset));
    }
    // 2 files, possibly split into several parts across the volumes.
    assert!(saw_qo_entries >= 4);
    let dest = root.join("out");
    let report = extract_with_password(&created.archive_paths[0], &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(fs::read(out_path(&dest, root, "a.bin")).unwrap(), a);
    assert_eq!(fs::read(out_path(&dest, root, "b.bin")).unwrap(), b);
}

#[test]
fn write_advanced_metadata_records_and_restore_times() {
    let tmp = TempDir::new("metadata");
    let root = tmp.path();
    fs::write(root.join("a.txt"), b"metadata payload\n").unwrap();
    let archive_path = root.join("meta.rar");
    let opts = WriteOptions {
        method: 0,
        metadata: MetadataOptions {
            mtime_extra: true,
            extra_ctime: true,
            extra_atime: true,
            owner: true,
            save_archive_metadata: true,
            ..MetadataOptions::default()
        },
        ..WriteOptions::default()
    };
    create_archive(&archive_path, &[root.join("a.txt")], &opts).unwrap();
    let archive = Rar5Archive::open_path(&archive_path).unwrap();
    let main = archive.main_header().unwrap();
    let meta = main
        .main_header()
        .unwrap()
        .2
        .iter()
        .find_map(|r| match r {
            rar_core::MainExtraRecord::Metadata { name, time_raw, .. } => {
                Some((name.clone(), *time_raw))
            }
            _ => None,
        })
        .expect("metadata extra");
    assert_eq!(meta.0.as_deref(), Some("meta.rar"));
    assert!(meta.1.is_some());
    let stored = stored_name(root, "a.txt");
    let fh = archive
        .files()
        .find(|h| h.file_header().is_some_and(|f| f.name == stored))
        .unwrap()
        .file_header()
        .unwrap();
    assert!(fh.mtime.is_none(), "mtime should live in FileTime extra");
    let ft = fh.file_time().expect("FileTime record");
    assert!(ft.is_unix());
    assert!(ft.mtime.is_some() && ft.ctime.is_some() && ft.atime.is_some());
    assert!(ft.mtime_ns.is_some() && ft.ctime_ns.is_some() && ft.atime_ns.is_some());
    let owner = fh.unix_owner().expect("UnixOwner record");
    assert!(
        owner.user_name.is_some() || owner.uid.is_some(),
        "owner should contain user name or uid"
    );
    let mtime_secs = ft.mtime.unwrap();
    let mtime_ns = ft.mtime_ns.unwrap();
    let dest = root.join("out");
    extract_with_password(&archive_path, &dest, None).unwrap();
    let out_meta = fs::metadata(out_path(&dest, root, "a.txt")).unwrap();
    let modified = out_meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    assert_eq!(modified.as_secs(), mtime_secs);
    // Filesystem timestamp granularity may be coarser than nanoseconds.
    assert!(modified.subsec_nanos().abs_diff(mtime_ns) <= 1_000_000);

    // `-ts-` stores no timestamp at all.
    let bare = root.join("bare.rar");
    let opts = WriteOptions {
        method: 0,
        metadata: MetadataOptions {
            store_mtime: false,
            ..MetadataOptions::default()
        },
        ..WriteOptions::default()
    };
    create_archive(&bare, &[root.join("a.txt")], &opts).unwrap();
    let archive = Rar5Archive::open_path(&bare).unwrap();
    let fh = archive.files().next().unwrap().file_header().unwrap();
    assert!(fh.mtime.is_none());
    assert!(fh.file_time().is_none());
}

fn synthetic_security_descriptor() -> Vec<u8> {
    // Minimal self-relative SECURITY_DESCRIPTOR with owner+group LOCAL SYSTEM
    // SIDs and an empty DACL.
    let mut sd = Vec::new();
    sd.extend_from_slice(&[1, 0]); // Revision, Sbz1
    sd.extend_from_slice(&0x8004u16.to_le_bytes()); // SELF_RELATIVE | DACL_PRESENT
    sd.extend_from_slice(&20u32.to_le_bytes()); // Owner offset
    sd.extend_from_slice(&32u32.to_le_bytes()); // Group offset
    sd.extend_from_slice(&0u32.to_le_bytes()); // Sacl offset
    sd.extend_from_slice(&44u32.to_le_bytes()); // Dacl offset
    let sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    sd.extend_from_slice(&sid);
    sd.extend_from_slice(&sid);
    sd.extend_from_slice(&[2, 0, 8, 0, 0, 0, 0, 0]); // empty ACL
    sd
}

#[test]
fn write_acl_and_stm_services_plain_and_encrypted() {
    let tmp = TempDir::new("aclstm");
    let root = tmp.path();
    fs::write(root.join("a.txt"), b"host file\n").unwrap();
    let acl = synthetic_security_descriptor();
    let stream_data = b"Zone.Identifier content\n".to_vec();
    for (name, password, encrypt_headers) in [
        ("plain.rar", None, false),
        ("enc.rar", Some("secret"), false),
        ("hp.rar", Some("secret"), true),
    ] {
        let path = root.join(name);
        let mut attached = std::collections::BTreeMap::new();
        attached.insert(
            stored_name(root, "a.txt"),
            AttachedServices {
                acl: Some(acl.clone()),
                streams: vec![(":Zone.Identifier".to_string(), stream_data.clone())],
            },
        );
        let opts = WriteOptions {
            method: 0,
            password: password.map(str::to_string),
            encrypt_headers,
            attached_services: attached,
            ..WriteOptions::default()
        };
        create_archive(&path, &[root.join("a.txt")], &opts).unwrap();
        let pw = password.map(str::as_bytes);
        let archive = Rar5Archive::open_path_with_password(&path, pw).unwrap();
        let stored = stored_name(root, "a.txt");
        let file_h = archive
            .files()
            .find(|h| h.file_header().is_some_and(|f| f.name == stored))
            .unwrap();
        let services = archive.file_attached_services(file_h);
        assert_eq!(services.len(), 2, "{name}");
        assert_eq!(services[0].service_header().unwrap().name, "ACL");
        assert_eq!(services[1].service_header().unwrap().name, "STM");
        assert!(services.iter().all(|s| s.flags & 0x20 != 0));
        assert!(services[0].service_header().unwrap().encryption().is_some() == password.is_some());
        assert!(services[1].service_header().unwrap().encryption().is_some() == password.is_some());
        assert_eq!(archive.stream_name(services[1]), Some(":Zone.Identifier"));
        let mut cur = Cursor::new(fs::read(&path).unwrap());
        let acl_data = archive.service_data(services[0], &mut cur, pw).unwrap();
        assert_eq!(acl_data, acl, "{name} ACL");
        let stm_data = archive.service_data(services[1], &mut cur, pw).unwrap();
        assert_eq!(stm_data, stream_data, "{name} STM");
        // Host file itself still extracts normally.
        let dest = root.join(format!("out-{name}"));
        let report = extract_with_password(&path, &dest, password).unwrap();
        assert_eq!(report.files, 1, "{name}");
        assert_eq!(
            fs::read(out_path(&dest, root, "a.txt")).unwrap(),
            b"host file\n"
        );
    }

    // Invalid STM names are rejected by the writer.
    let bad = root.join("bad.rar");
    let mut attached = std::collections::BTreeMap::new();
    attached.insert(
        "a.txt".to_string(),
        AttachedServices {
            acl: None,
            streams: vec![("bad/name".to_string(), b"x".to_vec())],
        },
    );
    let opts = WriteOptions {
        method: 0,
        attached_services: attached,
        ..WriteOptions::default()
    };
    assert!(create_archive(&bad, &[root.join("a.txt")], &opts).is_err());
}

#[test]
fn rar5_inplace_encrypted_headers_comment_rr_lock_delete() {
    let tmp = TempDir::new("ops_hp");
    let root = tmp.path();
    let data: Vec<u8> = (0..1200u32).map(|i| ((i * 37 + 9) % 256) as u8).collect();
    fs::write(root.join("a.bin"), &data).unwrap();
    fs::write(root.join("b.txt"), b"beta content\n").unwrap();
    let path = root.join("ops.rar");
    let opts = WriteOptions {
        method: 0,
        password: Some("secret".into()),
        encrypt_headers: true,
        comment: Some("old comment\n".into()),
        recovery_percent: Some(10),
        quick_open: QuickOpenMode::Enabled,
        ..WriteOptions::default()
    };
    create_archive(&path, &[root.join("a.bin"), root.join("b.txt")], &opts).unwrap();

    // Comment replacement on encrypted headers, preserving QO and rebuilding RR.
    add_comment_rar5_with_password(&path, "new comment\n", Some(b"secret")).unwrap();
    let archive = Rar5Archive::open_path_with_password(&path, Some(b"secret")).unwrap();
    let mut cur = Cursor::new(fs::read(&path).unwrap());
    assert_eq!(
        archive
            .comment_with_password(&mut cur, Some(b"secret"))
            .unwrap()
            .as_deref(),
        Some("new comment")
    );
    assert_eq!(
        archive
            .quick_open_with_password(&mut cur, Some(b"secret"))
            .unwrap()
            .len(),
        2
    );
    let rr = archive
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "RR"))
        .expect("RR after comment");
    assert!(rr.service_header().unwrap().encryption().is_none());

    // RR rebuilt over new bytes must repair a single-byte corruption.
    let good = fs::read(&path).unwrap();
    let mut damaged = good.clone();
    let a_stored = stored_name(root, "a.bin");
    let a_off = archive
        .files()
        .find(|h| h.file_header().is_some_and(|f| f.name == a_stored))
        .unwrap()
        .data_offset as usize;
    damaged[a_off + 5] ^= 0x40;
    let (repaired, report) = repair_archive(&damaged).unwrap();
    assert!(report.repaired_sectors >= 1);
    assert_eq!(repaired, good);

    // Replace RR amount with a password.
    add_recovery_record_rar5_with_password(&path, 20, Some(b"secret")).unwrap();
    let archive = Rar5Archive::open_path_with_password(&path, Some(b"secret")).unwrap();
    let rr = archive
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "RR"))
        .unwrap();
    let percent = rar_core::format::rar5::service::parse_recovery_percent(
        rr.service_header().unwrap().service_data().unwrap(),
    )
    .unwrap();
    assert_eq!(percent, 20);
    let good = fs::read(&path).unwrap();
    let mut damaged = good.clone();
    let a_off = archive
        .files()
        .find(|h| h.file_header().is_some_and(|f| f.name == a_stored))
        .unwrap()
        .data_offset as usize;
    damaged[a_off + 10] ^= 0x80;
    let (repaired, report) = repair_archive(&damaged).unwrap();
    assert!(report.repaired_sectors >= 1);
    assert_eq!(repaired, good);

    // Locking requires the password and prevents deletion with exit-safe error.
    lock_archive_with_password(&path, Some(b"secret")).unwrap();
    let archive = Rar5Archive::open_path_with_password(&path, Some(b"secret")).unwrap();
    assert!(archive.main_header().unwrap().main_header().unwrap().0 & 0x10 != 0);
    let err =
        delete_entries_rar5_with_password(&path, &["b.txt".into()], Some(b"secret")).unwrap_err();
    assert!(matches!(err, rar_core::RarError::Locked), "{err}");

    // Fresh archive for delete on encrypted headers.
    let del_path = root.join("del.rar");
    create_archive(&del_path, &[root.join("a.bin"), root.join("b.txt")], &opts).unwrap();
    let deleted =
        delete_entries_rar5_with_password(&del_path, &["b.txt".into()], Some(b"secret")).unwrap();
    assert_eq!(deleted, 1);
    let archive = Rar5Archive::open_path_with_password(&del_path, Some(b"secret")).unwrap();
    let mut cur = Cursor::new(fs::read(&del_path).unwrap());
    assert_eq!(
        archive
            .comment_with_password(&mut cur, Some(b"secret"))
            .unwrap()
            .as_deref(),
        Some("old comment")
    );
    assert_eq!(
        archive
            .quick_open_with_password(&mut cur, Some(b"secret"))
            .unwrap()
            .len(),
        1
    );
    let dest = root.join("out-del");
    let report = extract_with_password(&del_path, &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(fs::read(out_path(&dest, root, "a.bin")).unwrap(), data);
    assert!(!out_path(&dest, root, "b.txt").exists());
    // RR still repairs the rewritten archive.
    let good = fs::read(&del_path).unwrap();
    let fh = archive.files().next().unwrap();
    let mut damaged = good.clone();
    damaged[fh.data_offset as usize + 3] ^= 0x11;
    let (repaired, report) = repair_archive(&damaged).unwrap();
    assert!(report.repaired_sectors >= 1);
    assert_eq!(repaired, good);
}

#[test]
fn rar5_solid_delete_plain_and_encrypted_headers() {
    let tmp = TempDir::new("solid_del");
    let root = tmp.path();
    let a = b"alpha solid text\n".repeat(20);
    let b = b"beta solid text\n".repeat(20);
    let c = b"gamma solid text\n".repeat(20);
    fs::write(root.join("a.txt"), &a).unwrap();
    fs::write(root.join("b.txt"), &b).unwrap();
    fs::write(root.join("c.txt"), &c).unwrap();
    for (name, password, encrypt_headers) in [
        ("solid.rar", None, false),
        ("solid_p.rar", Some("secret"), false),
        ("solid_hp.rar", Some("secret"), true),
    ] {
        let path = root.join(name);
        let opts = WriteOptions {
            method: 3,
            solid: true,
            password: password.map(str::to_string),
            encrypt_headers,
            comment: Some("solid comment\n".into()),
            recovery_percent: Some(10),
            quick_open: QuickOpenMode::Enabled,
            ..WriteOptions::default()
        };
        create_archive(
            &path,
            &[root.join("a.txt"), root.join("b.txt"), root.join("c.txt")],
            &opts,
        )
        .unwrap();
        let pw = password.map(str::as_bytes);
        // Delete the first file in the solid chain, forcing recompression.
        let deleted = delete_entries_rar5_with_password(&path, &["a.txt".into()], pw).unwrap();
        assert_eq!(deleted, 1, "{name}");
        let archive = Rar5Archive::open_path_with_password(&path, pw).unwrap();
        let mut cur = Cursor::new(fs::read(&path).unwrap());
        assert_eq!(
            archive
                .comment_with_password(&mut cur, pw)
                .unwrap()
                .as_deref(),
            Some("solid comment"),
            "{name}"
        );
        let names: Vec<String> = archive
            .files()
            .filter_map(|h| h.file_header())
            .map(|f| f.name.clone())
            .collect();
        let expected_names = [stored_name(root, "b.txt"), stored_name(root, "c.txt")];
        assert_eq!(names, expected_names, "{name}");
        let dest = root.join(format!("out-{name}"));
        let report = extract_with_password(&path, &dest, password).unwrap();
        assert_eq!(report.files, 2, "{name}");
        assert_eq!(
            fs::read(out_path(&dest, root, "b.txt")).unwrap(),
            b,
            "{name}"
        );
        assert_eq!(
            fs::read(out_path(&dest, root, "c.txt")).unwrap(),
            c,
            "{name}"
        );
        assert!(!out_path(&dest, root, "a.txt").exists(), "{name}");
    }
}

#[test]
fn rar5_ch_names_metadata_and_encrypted_headers() {
    let tmp = TempDir::new("ch_update");
    let root = tmp.path();
    fs::create_dir_all(root.join("Sub")).unwrap();
    fs::write(root.join("FileA.TXT"), b"alpha ch\n").unwrap();
    fs::write(root.join("Sub/FileB.TXT"), b"beta ch\n").unwrap();
    let path = root.join("ch.rar");
    let opts = WriteOptions {
        method: 0,
        password: Some("secret".into()),
        encrypt_headers: true,
        comment: Some("ch comment\n".into()),
        recovery_percent: Some(10),
        quick_open: QuickOpenMode::Enabled,
        ..WriteOptions::default()
    };
    create_archive(
        &path,
        &[root.join("FileA.TXT"), root.join("Sub/FileB.TXT")],
        &opts,
    )
    .unwrap();
    // Wrong/missing password is rejected.
    assert!(matches!(
        ch_update_rar5_with_password(&path, true, false, false, None),
        Err(rar_core::RarError::PasswordRequired)
    ));
    let changed = ch_update_rar5_with_password(&path, true, false, false, Some(b"secret")).unwrap();
    assert_eq!(changed, 2);
    let archive = Rar5Archive::open_path_with_password(&path, Some(b"secret")).unwrap();
    let names: Vec<String> = archive
        .files()
        .filter_map(|h| h.file_header())
        .filter(|f| !f.is_directory())
        .map(|f| f.name.clone())
        .collect();
    assert_eq!(
        names,
        [
            stored_name(root, "FileA.TXT").to_lowercase(),
            stored_name(root, "Sub/FileB.TXT").to_lowercase()
        ]
    );
    let mut cur = Cursor::new(fs::read(&path).unwrap());
    assert_eq!(
        archive
            .comment_with_password(&mut cur, Some(b"secret"))
            .unwrap()
            .as_deref(),
        Some("ch comment")
    );
    assert_eq!(
        archive
            .quick_open_with_password(&mut cur, Some(b"secret"))
            .unwrap()
            .len(),
        2
    );
    let rr = archive
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "RR"))
        .expect("RR preserved after ch");
    assert!(rr.service_header().unwrap().encryption().is_none());
    // Uppercase + save archive Metadata, preserving QO/RR.
    ch_update_rar5_with_password(&path, false, true, true, Some(b"secret")).unwrap();
    let archive = Rar5Archive::open_path_with_password(&path, Some(b"secret")).unwrap();
    let names: Vec<String> = archive
        .files()
        .filter_map(|h| h.file_header())
        .filter(|f| !f.is_directory())
        .map(|f| f.name.clone())
        .collect();
    assert_eq!(
        names,
        [
            stored_name(root, "FileA.TXT").to_uppercase(),
            stored_name(root, "Sub/FileB.TXT").to_uppercase()
        ]
    );
    assert!(archive
        .main_header()
        .unwrap()
        .main_header()
        .unwrap()
        .2
        .iter()
        .any(|r| matches!(
            r,
            rar_core::MainExtraRecord::Metadata { name: Some(n), .. } if n == "ch.rar"
        )));
    let dest = root.join("out");
    let report = extract_with_password(&path, &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 2);
    let upper_a = stored_name(root, "FileA.TXT").to_uppercase();
    let upper_b = stored_name(root, "Sub/FileB.TXT").to_uppercase();
    assert_eq!(fs::read(dest.join(upper_a)).unwrap(), b"alpha ch\n");
    assert_eq!(fs::read(dest.join(upper_b)).unwrap(), b"beta ch\n");
    let good = fs::read(&path).unwrap();
    let fh = archive
        .files()
        .find(|h| h.file_header().is_some_and(|f| !f.is_directory()))
        .unwrap();
    let mut damaged = good.clone();
    damaged[fh.data_offset as usize + 1] ^= 0x22;
    let (repaired, report) = repair_archive(&damaged).unwrap();
    assert!(report.repaired_sectors >= 1);
    assert_eq!(repaired, good);
}

#[test]
fn write_dictionary_size_defaults_and_override() {
    let tmp = TempDir::new("dict");
    let root = tmp.path();
    let data = "The quick brown fox jumps over the lazy dog 0123456789\n".repeat(200);
    fs::write(root.join("text.txt"), &data).unwrap();
    let inputs = vec![root.join("text.txt")];

    for method in 1..=5u8 {
        let path = root.join(format!("m{method}.rar"));
        let opts = WriteOptions {
            method,
            ..WriteOptions::default()
        };
        create_archive(&path, &inputs, &opts).unwrap();
        let archive = Rar5Archive::open_path(&path).unwrap();
        let fh = archive
            .files()
            .find_map(|h| h.file_header())
            .filter(|f| !f.is_directory())
            .expect("file header");
        assert_eq!(fh.compression.method.code(), method);
        assert_eq!(
            fh.compression.dictionary_size,
            rar_core::default_dictionary_size(method),
            "method m{method}"
        );
    }

    for (requested, expected, expected_power) in [
        (128 * 1024u64, 128 * 1024u64, 0u8),
        (5 * 1024 * 1024, 8 * 1024 * 1024, 6),
        (16 * 1024 * 1024, 16 * 1024 * 1024, 7),
        (64 * 1024 * 1024, 64 * 1024 * 1024, 9),
    ] {
        let path = root.join(format!("md-{requested}.rar"));
        let opts = WriteOptions {
            method: 3,
            dictionary_size: Some(requested),
            ..WriteOptions::default()
        };
        create_archive(&path, &inputs, &opts).unwrap();
        let archive = Rar5Archive::open_path(&path).unwrap();
        let fh = archive
            .files()
            .find_map(|h| h.file_header())
            .filter(|f| !f.is_directory())
            .expect("file header");
        assert_eq!(fh.compression.dictionary_size, expected);
        assert_eq!(fh.compression.dictionary_power, expected_power);
        let dest = root.join(format!("out-{requested}"));
        let report = extract_with_password(&path, &dest, None).unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(
            fs::read(out_path(&dest, root, "text.txt")).unwrap(),
            data.as_bytes()
        );
    }
}

#[test]
fn write_solid_stores_incompressible_files_without_breaking_state() {
    use rar_core::CompressionMethod;

    let tmp = TempDir::new("solid-store");
    let root = tmp.path();

    // Semi-random lowercase: entropy-coded well by Huffman, few long self-matches.
    let mut x = 0x1234_5678u32;
    let mut semi = Vec::with_capacity(100_000);
    for _ in 0..100_000 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        semi.push(b'a' + (x % 26) as u8);
    }
    let mut r = 0x9988_7766u32;
    let mut random = Vec::with_capacity(50_000);
    for _ in 0..50_000 {
        r = r.wrapping_mul(1664525).wrapping_add(1013904223);
        random.push((r >> 24) as u8);
    }
    fs::write(root.join("a.txt"), &semi).unwrap();
    fs::write(root.join("rand.bin"), &random).unwrap();
    fs::write(root.join("c.txt"), &semi).unwrap();
    let inputs = vec![
        root.join("a.txt"),
        root.join("rand.bin"),
        root.join("c.txt"),
    ];

    let path = root.join("solid-mixed.rar");
    let opts = WriteOptions {
        method: 3,
        solid: true,
        sort_solid: false,
        ..WriteOptions::default()
    };
    create_archive(&path, &inputs, &opts).unwrap();
    let archive = Rar5Archive::open_path(&path).unwrap();
    let entries: Vec<_> = archive
        .files()
        .filter_map(|h| {
            h.file_header()
                .map(|f| (f.name.clone(), h.data_size, f.compression))
        })
        .collect();
    assert_eq!(entries.len(), 3);
    assert_ne!(entries[0].2.method, CompressionMethod::Store);
    assert!(!entries[0].2.solid);
    assert_eq!(entries[1].2.method, CompressionMethod::Store);
    assert!(entries[1].2.solid, "stored member should keep solid flag");
    assert_eq!(entries[1].1 as usize, random.len());
    assert_ne!(entries[2].2.method, CompressionMethod::Store);
    assert!(entries[2].2.solid);
    assert!(
        entries[2].1 < entries[0].1 / 4,
        "c.txt should reuse the solid state from a.txt: a={} c={}",
        entries[0].1,
        entries[2].1
    );

    let dest = root.join("out-mixed");
    let report = extract_with_password(&path, &dest, None).unwrap();
    assert_eq!(report.files, 3);
    assert_eq!(fs::read(out_path(&dest, root, "a.txt")).unwrap(), semi);
    assert_eq!(fs::read(out_path(&dest, root, "rand.bin")).unwrap(), random);
    assert_eq!(fs::read(out_path(&dest, root, "c.txt")).unwrap(), semi);

    // Stored member as the very first file: it has no solid flag and creates
    // no compressed state; the next compressed file starts a new group.
    let path2 = root.join("solid-first-store.rar");
    let inputs2 = vec![root.join("rand.bin"), root.join("c.txt")];
    create_archive(&path2, &inputs2, &opts).unwrap();
    let archive2 = Rar5Archive::open_path(&path2).unwrap();
    let entries2: Vec<_> = archive2
        .files()
        .filter_map(|h| h.file_header().map(|f| (h.data_size, f.compression)))
        .collect();
    assert_eq!(entries2.len(), 2);
    assert_eq!(entries2[0].1.method, CompressionMethod::Store);
    assert!(!entries2[0].1.solid);
    assert_ne!(entries2[1].1.method, CompressionMethod::Store);
    assert!(!entries2[1].1.solid);
    let dest2 = root.join("out-first");
    extract_with_password(&path2, &dest2, None).unwrap();
    assert_eq!(
        fs::read(out_path(&dest2, root, "rand.bin")).unwrap(),
        random
    );
    assert_eq!(fs::read(out_path(&dest2, root, "c.txt")).unwrap(), semi);
}

#[test]
fn parallel_non_solid_matches_sequential_output() {
    let tmp = TempDir::new("parallel");
    let root = tmp.path();
    make_tree(root);
    fs::write(
        root.join("src/more.txt"),
        "parallel worker file\n".repeat(2000),
    )
    .unwrap();
    fs::write(root.join("src/sub/c.bin"), vec![0x5Au8; 4096]).unwrap();
    let inputs = vec![root.join("src")];
    for method in [0u8, 3, 5] {
        let seq = root.join(format!("seq-m{method}.rar"));
        let par = root.join(format!("par-m{method}.rar"));
        let seq_report = create_archive(
            &seq,
            &inputs,
            &WriteOptions {
                method,
                threads: 1,
                ..WriteOptions::default()
            },
        )
        .unwrap();
        let par_report = create_archive(
            &par,
            &inputs,
            &WriteOptions {
                method,
                threads: 4,
                ..WriteOptions::default()
            },
        )
        .unwrap();
        assert_eq!(seq_report.files, par_report.files);
        assert_eq!(fs::read(&seq).unwrap(), fs::read(&par).unwrap());
        let dest = root.join(format!("out-m{method}"));
        let report = extract_with_password(&par, &dest, None).unwrap();
        assert_eq!(report.files, 5);
    }
}

#[test]
fn parallel_extract_matches_sequential_and_hashes() {
    let tmp = TempDir::new("extract-parallel");
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let pattern: Vec<u8> = (0..4096u32)
        .map(|i| {
            if i % 3 == 0 {
                b'a'
            } else {
                (i * 37 % 251) as u8
            }
        })
        .collect();
    let mut data = Vec::with_capacity(2_500_000);
    for i in 0..610u32 {
        data.extend_from_slice(&pattern);
        data.push((i & 0xff) as u8);
    }
    fs::write(root.join("src/big.dat"), &data).unwrap();
    let inputs = vec![root.join("src")];
    for (name, hash_blake) in [("crc", false), ("blake", true)] {
        let archive = root.join(format!("mt-{name}.rar"));
        create_archive(
            &archive,
            &inputs,
            &WriteOptions {
                method: 3,
                dictionary_size: Some(256 * 1024),
                hash_blake2sp: hash_blake,
                ..WriteOptions::default()
            },
        )
        .unwrap();
        let out1 = root.join(format!("out1-{name}"));
        let out4 = root.join(format!("out4-{name}"));
        let set = Rar5VolumeSet::open_path(&archive, None).unwrap();
        let r1 = set
            .extract(
                &out1,
                &ExtractOptions {
                    threads: 1,
                    ..ExtractOptions::default()
                },
            )
            .unwrap();
        let r4 = set
            .extract(
                &out4,
                &ExtractOptions {
                    threads: 4,
                    ..ExtractOptions::default()
                },
            )
            .unwrap();
        assert_eq!(r1.files, r4.files);
        assert_eq!(r1.crc_verified, r4.crc_verified);
        assert_eq!(r1.blake2sp_verified, r4.blake2sp_verified);
        let a = fs::read(out_path(&out1, root, "src/big.dat")).unwrap();
        let b = fs::read(out_path(&out4, root, "src/big.dat")).unwrap();
        assert_eq!(a, data);
        assert_eq!(b, data);
    }
}

#[test]
fn streaming_encrypted_compressed_spans_chunks_and_volumes() {
    let tmp = TempDir::new("stream-enc");
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let mut data = Vec::with_capacity(360_000);
    let pattern: Vec<u8> = (0..4096u32)
        .map(|i| {
            if i % 5 == 0 {
                b'\n'
            } else {
                b'a' + (i % 23) as u8
            }
        })
        .collect();
    for i in 0..90u32 {
        data.extend_from_slice(&pattern);
        data.extend_from_slice(format!("block {i:04}\n").as_bytes());
    }
    fs::write(root.join("src/large.txt"), &data).unwrap();
    let inputs = vec![root.join("src")];

    for (tag, volume_size) in [("single", None), ("split", Some(50_000))] {
        let archive = root.join(format!("{tag}.rar"));
        let opts = WriteOptions {
            method: 3,
            dictionary_size: Some(256 * 1024),
            password: Some("secret".into()),
            volume_size,
            ..WriteOptions::default()
        };
        let created = create_archive(&archive, &inputs, &opts).unwrap();
        let first = created.archive_paths[0].clone();
        for threads in [1usize, 4] {
            let dest = root.join(format!("out-{tag}-{threads}"));
            let set = Rar5VolumeSet::open_path(&first, Some(b"secret")).unwrap();
            let options = ExtractOptions {
                password: Some("secret".into()),
                threads,
                ..ExtractOptions::default()
            };
            let report = set.extract(&dest, &options).unwrap();
            assert_eq!(report.files, 1);
            assert_eq!(report.crc_verified, 1);
            let out = out_path(&dest, root, "src/large.txt");
            assert_eq!(fs::read(out).unwrap(), data);
        }
    }
}
