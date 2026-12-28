use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rar_core::crypto::crc::crc32;
use rar_core::format::rar4::{end_flags, main_flags, Rar4Payload};
use rar_core::{
    add_comment_rar4_with_password, add_recovery_record_rar4, create_archive,
    create_rev_volumes_rar4, delete_entries_rar4_with_password, read_archive_comment,
    reconstruct_rev_path, repair_archive, update_recovery_record_rar4, ArchiveFormat,
    EncoderFilterOptions, ExtractOptions, FilterMode, Rar4Archive, Rar4VolumeSet, RarError,
    WriteOptions,
};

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

fn stored_name(root: &Path, rel: &str) -> String {
    format!("{}/{}", root.to_string_lossy().trim_start_matches('/'), rel)
}

fn extract(archive: &Path, dest: &Path) -> rar_core::Result<rar_core::ExtractReport> {
    let set = Rar4VolumeSet::open_path(archive, None)?;
    set.extract(dest, &ExtractOptions::default())
}

fn extract_with_password(
    archive: &Path,
    dest: &Path,
    password: Option<&str>,
) -> rar_core::Result<rar_core::ExtractReport> {
    let set = Rar4VolumeSet::open_path(archive, password.map(str::as_bytes))?;
    let options = ExtractOptions {
        password: password.map(str::to_string),
        ..ExtractOptions::default()
    };
    set.extract(dest, &options)
}

#[test]
fn write_rar4_store_single_with_comment_dirs_and_symlink() {
    let tmp = TempDir::new("single");
    let root = tmp.path();
    fs::create_dir_all(root.join("src/sub/empty")).unwrap();
    fs::write(root.join("src/a.txt"), b"hello rar4 from rust\n").unwrap();
    let data: Vec<u8> = (0..3000u32).map(|i| ((i * 73 + 19) % 256) as u8).collect();
    fs::write(root.join("b.bin"), &data).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("a.txt", root.join("src/link")).unwrap();

    let archive_path = root.join("stored.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 0,
        comment: Some("archive comment by rar-rs\n".to_string()),
        ..WriteOptions::default()
    };
    let report = create_archive(
        &archive_path,
        &[root.join("src"), root.join("b.bin")],
        &opts,
    )
    .unwrap();
    assert_eq!(report.archive_paths, std::slice::from_ref(&archive_path));
    assert_eq!(report.files, 2);
    assert_eq!(report.directories, 3);
    #[cfg(unix)]
    assert_eq!(report.links, 1);
    let raw = fs::read(&archive_path).unwrap();
    assert_eq!(&raw[..7], b"Rar!\x1a\x07\x00");

    let ar = Rar4Archive::open_path(&archive_path).unwrap();
    assert_eq!(ar.main_flags, 0);
    let names: Vec<String> = ar
        .files()
        .filter_map(|h| h.file_header().map(|f| f.name.clone()))
        .collect();
    assert_eq!(
        names,
        [
            stored_name(root, "src"),
            stored_name(root, "src/a.txt"),
            stored_name(root, "src/link"),
            stored_name(root, "src/sub"),
            stored_name(root, "src/sub/empty"),
            stored_name(root, "b.bin"),
        ]
    );
    for h in ar.files() {
        let f = h.file_header().unwrap();
        assert_eq!(f.method, 0x30);
        assert_eq!(f.unp_ver, 20);
        assert_eq!(f.host_os, 3);
        assert!(!f.encrypted && !f.split_before && !f.split_after && !f.solid);
        assert!(h.crc_valid);
    }
    assert_eq!(
        read_archive_comment(&archive_path, None)
            .unwrap()
            .as_deref(),
        Some("archive comment by rar-rs")
    );

    let dest = root.join("out");
    let extracted = extract(&archive_path, &dest).unwrap();
    assert_eq!(extracted.files, 2);
    assert_eq!(extracted.directories, 3);
    assert_eq!(
        fs::read(dest.join(stored_name(root, "src/a.txt"))).unwrap(),
        b"hello rar4 from rust\n"
    );
    assert_eq!(
        fs::read(dest.join(stored_name(root, "b.bin"))).unwrap(),
        data
    );
    assert!(dest.join(stored_name(root, "src/sub/empty")).is_dir());
    #[cfg(unix)]
    {
        assert_eq!(extracted.links, 1);
        assert_eq!(
            fs::read_link(dest.join(stored_name(root, "src/link"))).unwrap(),
            PathBuf::from("a.txt")
        );
    }
}

#[test]
fn write_rar4_store_multivolume_roundtrip() {
    let tmp = TempDir::new("volumes");
    let root = tmp.path();
    let a: Vec<u8> = (0..5000u32).map(|i| ((i * 37 + 11) % 256) as u8).collect();
    let b = b"last volume file\n";
    fs::write(root.join("a.bin"), &a).unwrap();
    fs::write(root.join("b.txt"), b).unwrap();
    let archive_path = root.join("vol.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 0,
        volume_size: Some(1500),
        comment: Some("multi-volume comment\n".to_string()),
        ..WriteOptions::default()
    };
    let created = create_archive(
        &archive_path,
        &[root.join("a.bin"), root.join("b.txt")],
        &opts,
    )
    .unwrap();
    assert!(created.archive_paths.len() >= 3);
    let count = created.archive_paths.len();
    let mut seen_a_parts = 0usize;
    let mut a_pack_total = 0u64;
    for (i, path) in created.archive_paths.iter().enumerate() {
        let raw = fs::read(path).unwrap();
        assert!(raw.len() <= 1500, "{} is too large", path.display());
        assert_eq!(
            path.file_name().unwrap().to_string_lossy(),
            format!("vol.part{}.rar", i + 1)
        );
        let ar = Rar4Archive::open_path(path).unwrap();
        let expected_main = main_flags::VOLUME
            | main_flags::NEWNUMBERING
            | if i == 0 { main_flags::FIRSTVOLUME } else { 0 };
        assert_eq!(ar.main_flags, expected_main);
        let cmt_count = ar
            .services()
            .filter(|h| h.service_header().is_some_and(|s| s.name == "CMT"))
            .count();
        assert_eq!(cmt_count, usize::from(i == 0));
        let end = ar
            .headers
            .iter()
            .find_map(|h| match &h.payload {
                Rar4Payload::End(e) => Some((h, e)),
                _ => None,
            })
            .unwrap();
        let (end_header, end) = end;
        assert!(end_header.crc_valid);
        assert_eq!(end.volume_number, Some(i as u16));
        assert_eq!(
            end.data_crc,
            Some(crc32(&raw[..end_header.offset as usize]))
        );
        assert_eq!(end.flags & end_flags::NEXT_VOLUME != 0, i + 1 < count);
        for h in ar.files() {
            let f = h.file_header().unwrap();
            assert!(h.crc_valid);
            if f.name == stored_name(root, "a.bin") {
                seen_a_parts += 1;
                a_pack_total += f.pack_size;
                assert_eq!(f.unp_size, a.len() as u64);
                assert_eq!(f.method, 0x30);
                let data =
                    &raw[h.data_offset as usize..(h.data_offset + h.add_size as u64) as usize];
                if f.split_after {
                    assert!(i + 1 < count);
                    assert_eq!(f.file_crc, crc32(data));
                } else {
                    assert_eq!(i + 1, count);
                    assert_eq!(f.file_crc, crc32(&a));
                }
                assert_eq!(f.split_before, i > 0 || seen_a_parts > 1);
            }
        }
    }
    assert!(seen_a_parts >= 3);
    assert_eq!(a_pack_total, a.len() as u64);

    let dest = root.join("out");
    let extracted = extract(&created.archive_paths[0], &dest).unwrap();
    assert_eq!(extracted.files, 2);
    assert_eq!(fs::read(dest.join(stored_name(root, "a.bin"))).unwrap(), a);
    assert_eq!(fs::read(dest.join(stored_name(root, "b.txt"))).unwrap(), b);
}

#[test]
fn write_rar4_store_rejects_unimplemented_milestones() {
    let tmp = TempDir::new("unsupported");
    let root = tmp.path();
    fs::write(root.join("a.txt"), b"x").unwrap();
    let path = root.join("x.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        hash_blake2sp: true,
        ..WriteOptions::default()
    };
    let err = create_archive(&path, &[root.join("a.txt")], &opts).unwrap_err();
    assert!(matches!(err, RarError::UnsupportedFeature(_)), "{err}");
}

#[test]
fn write_rar4_encryption_p_and_hp() {
    let tmp = TempDir::new("enc");
    let root = tmp.path();
    fs::create_dir_all(root.join("src/sub/empty")).unwrap();
    fs::write(root.join("src/a.txt"), b"hello encrypted rar4\n").unwrap();
    let data: Vec<u8> = (0..500u32).map(|i| ((i * 37) % 256) as u8).collect();
    fs::write(root.join("b.bin"), &data).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("a.txt", root.join("src/link")).unwrap();
    let comment = "secret rust comment\n";

    for encrypt_headers in [false, true] {
        let path = root.join(if encrypt_headers { "hp.rar" } else { "p.rar" });
        let opts = WriteOptions {
            format: ArchiveFormat::Rar4,
            method: 0,
            password: Some("secret".to_string()),
            encrypt_headers,
            comment: Some(comment.to_string()),
            ..WriteOptions::default()
        };
        let report = create_archive(&path, &[root.join("src"), root.join("b.bin")], &opts).unwrap();
        assert_eq!(report.files, 2);
        assert_eq!(report.directories, 3);
        assert_eq!(report.links, 1);

        let ar = Rar4Archive::open_path_with_password(&path, Some(b"secret")).unwrap();
        assert_eq!(ar.main_flags & main_flags::PASSWORD != 0, encrypt_headers);
        assert_eq!(ar.has_encrypted_headers, encrypt_headers);
        assert_eq!(ar.headers_decrypted, encrypt_headers);
        assert!(ar.headers.iter().all(|h| h.crc_valid));

        let cmt = ar
            .services()
            .find(|h| h.service_header().is_some_and(|s| s.name == "CMT"))
            .unwrap();
        let cmt_h = cmt.service_header().unwrap();
        assert_eq!(cmt_h.encrypted, encrypt_headers);
        assert_eq!(cmt_h.salt.is_some(), encrypt_headers);
        assert_eq!(cmt_h.unp_ver, 29);
        assert_eq!(cmt_h.method, 0x30);

        let mut file_salts = Vec::new();
        for h in ar.files() {
            let f = h.file_header().unwrap();
            assert!(h.crc_valid);
            assert_eq!(f.unp_ver, 29);
            assert_eq!(f.method, 0x30);
            if f.is_directory {
                assert!(!f.encrypted && f.salt.is_none());
            } else {
                assert!(f.encrypted);
                assert!(f.salt.is_some());
                assert_eq!(f.pack_size, f.unp_size.div_ceil(16) * 16);
                if f.name.ends_with("b.bin") {
                    assert_eq!(f.file_crc, crc32(&data));
                }
                file_salts.push(f.salt);
            }
        }
        assert!(file_salts.len() >= 2);
        assert!(file_salts.windows(2).all(|w| w[0] == w[1]));
        assert_eq!(
            read_archive_comment(&path, Some(b"secret"))
                .unwrap()
                .as_deref(),
            Some("secret rust comment")
        );
        if !encrypt_headers {
            // Under -p the comment and its CMT header are not encrypted.
            assert_eq!(
                read_archive_comment(&path, None).unwrap().as_deref(),
                Some("secret rust comment")
            );
        }

        let dest = root.join(if encrypt_headers { "out-hp" } else { "out-p" });
        let report = extract_with_password(&path, &dest, Some("secret")).unwrap();
        assert_eq!(report.files, 2);
        assert_eq!(report.directories, 3);
        assert_eq!(report.links, 1);
        assert_eq!(
            fs::read(dest.join(stored_name(root, "src/a.txt"))).unwrap(),
            b"hello encrypted rar4\n"
        );
        assert_eq!(
            fs::read(dest.join(stored_name(root, "b.bin"))).unwrap(),
            data
        );
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(dest.join(stored_name(root, "src/link"))).unwrap(),
            PathBuf::from("a.txt")
        );

        let err = extract_with_password(&path, &root.join("nopw"), None).unwrap_err();
        assert!(
            matches!(err, RarError::PasswordRequired),
            "unexpected: {err}"
        );
        let err = extract_with_password(&path, &root.join("bad"), Some("wrong")).unwrap_err();
        assert!(
            matches!(
                err,
                RarError::ChecksumMismatch { .. }
                    | RarError::InvalidHeader(_)
                    | RarError::HeaderCrcMismatch { .. }
                    | RarError::Truncated(_)
                    | RarError::Crypto(_)
            ),
            "unexpected: {err}"
        );
    }
    assert!(matches!(
        create_archive(
            &root.join("nopw.rar"),
            &[root.join("b.bin")],
            &WriteOptions {
                format: ArchiveFormat::Rar4,
                encrypt_headers: true,
                ..WriteOptions::default()
            }
        )
        .unwrap_err(),
        RarError::PasswordRequired
    ));
}

#[test]
fn write_rar4_encryption_multivolume_split() {
    let tmp = TempDir::new("encvol");
    let root = tmp.path();
    let data: Vec<u8> = (0..5000u32).map(|i| ((i * 37 + 11) % 256) as u8).collect();
    fs::write(root.join("a.bin"), &data).unwrap();
    fs::write(root.join("b.txt"), b"encrypted volume tail\n").unwrap();

    for encrypt_headers in [false, true] {
        let path = root.join(if encrypt_headers {
            "hpvol.rar"
        } else {
            "pvol.rar"
        });
        let opts = WriteOptions {
            format: ArchiveFormat::Rar4,
            method: 0,
            volume_size: Some(1500),
            password: Some("secret".to_string()),
            encrypt_headers,
            comment: Some("volume comment\n".to_string()),
            ..WriteOptions::default()
        };
        let created =
            create_archive(&path, &[root.join("a.bin"), root.join("b.txt")], &opts).unwrap();
        assert!(created.archive_paths.len() >= 3);
        let count = created.archive_paths.len();
        let mut a_parts = 0usize;
        let mut cipher_total = 0u64;
        let mut part_salts = Vec::new();
        for (i, p) in created.archive_paths.iter().enumerate() {
            let raw = fs::read(p).unwrap();
            assert!(raw.len() <= 1500, "{} too large", p.display());
            let ar = Rar4Archive::open_path_with_password(p, Some(b"secret")).unwrap();
            assert_eq!(ar.has_encrypted_headers, encrypt_headers);
            assert_eq!(ar.headers_decrypted, encrypt_headers);
            let cmt_count = ar
                .services()
                .filter(|h| h.service_header().is_some_and(|s| s.name == "CMT"))
                .count();
            assert_eq!(cmt_count, usize::from(i == 0));
            for h in ar.files() {
                let f = h.file_header().unwrap();
                assert_eq!(f.unp_ver, 29);
                if f.name == stored_name(root, "a.bin") {
                    a_parts += 1;
                    cipher_total += f.pack_size;
                    assert_eq!(f.unp_size, data.len() as u64);
                    assert!(f.encrypted);
                    part_salts.push(f.salt);
                    let chunk =
                        &raw[h.data_offset as usize..(h.data_offset + h.add_size as u64) as usize];
                    if f.split_after {
                        assert_eq!(f.file_crc, crc32(chunk));
                        assert!(i < count);
                    } else {
                        assert_eq!(f.file_crc, crc32(&data));
                        assert_eq!(i + 1, count);
                    }
                } else {
                    assert!(f.encrypted);
                }
            }
        }
        assert!(a_parts >= 3);
        assert_eq!(cipher_total, (data.len() as u64).div_ceil(16) * 16);
        assert!(part_salts.windows(2).all(|w| w[0] == w[1]));
        let dest = root.join(if encrypt_headers {
            "out-hpvol"
        } else {
            "out-pvol"
        });
        let report =
            extract_with_password(&created.archive_paths[0], &dest, Some("secret")).unwrap();
        assert_eq!(report.files, 2);
        assert_eq!(
            fs::read(dest.join(stored_name(root, "a.bin"))).unwrap(),
            data
        );
        assert_eq!(
            fs::read(dest.join(stored_name(root, "b.txt"))).unwrap(),
            b"encrypted volume tail\n"
        );
    }
}

fn pseudo_random(len: usize, mut seed: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        out.push((seed >> 24) as u8);
    }
    out
}

#[test]
fn write_rar4_compression_methods_and_store_fallback() {
    let tmp = TempDir::new("compress");
    let root = tmp.path();
    let text = b"The quick brown fox jumps over the lazy dog 0123456789\n".repeat(200);
    let bin: Vec<u8> = (0..5000u32).map(|i| ((i * 37) % 251) as u8).collect();
    let rand = pseudo_random(3000, 0x1234_5678);
    fs::write(root.join("text.txt"), &text).unwrap();
    fs::write(root.join("bin.bin"), &bin).unwrap();
    fs::write(root.join("rand.bin"), &rand).unwrap();
    fs::write(root.join("empty.txt"), b"").unwrap();

    for method in 1..=5u8 {
        let path = root.join(format!("m{method}.rar"));
        let opts = WriteOptions {
            format: ArchiveFormat::Rar4,
            method,
            ..WriteOptions::default()
        };
        create_archive(
            &path,
            &[
                root.join("text.txt"),
                root.join("bin.bin"),
                root.join("rand.bin"),
                root.join("empty.txt"),
            ],
            &opts,
        )
        .unwrap();
        let ar = Rar4Archive::open_path(&path).unwrap();
        for h in ar.files() {
            let f = h.file_header().unwrap();
            assert!(h.crc_valid);
            assert_eq!(f.unp_ver, 29);
            if f.name.ends_with("text.txt") {
                assert_eq!(f.method, 0x30 + method);
                assert!(f.pack_size < f.unp_size, "text not compressed m{method}");
                assert_eq!(f.file_crc, crc32(&text));
            } else if f.name.ends_with("bin.bin") {
                assert_eq!(f.method, 0x30 + method);
                assert!(f.pack_size < f.unp_size, "bin not compressed m{method}");
                assert_eq!(f.file_crc, crc32(&bin));
            } else if f.name.ends_with("rand.bin") {
                // Incompressible data falls back to storing, outside solid mode.
                assert_eq!(f.method, 0x30);
                assert_eq!(f.pack_size, f.unp_size);
                assert_eq!(f.file_crc, crc32(&rand));
            } else {
                assert_eq!(f.method, 0x30);
                assert_eq!(f.pack_size, 0);
                assert_eq!(f.unp_size, 0);
            }
        }
        let dest = root.join(format!("out-m{method}"));
        let report = extract(&path, &dest).unwrap();
        assert_eq!(report.files, 4);
        assert_eq!(report.crc_verified, 4);
        assert_eq!(
            fs::read(dest.join(stored_name(root, "text.txt"))).unwrap(),
            text
        );
        assert_eq!(
            fs::read(dest.join(stored_name(root, "bin.bin"))).unwrap(),
            bin
        );
        assert_eq!(
            fs::read(dest.join(stored_name(root, "rand.bin"))).unwrap(),
            rand
        );
        assert_eq!(
            fs::read(dest.join(stored_name(root, "empty.txt"))).unwrap(),
            b""
        );
    }
}

#[test]
fn write_rar4_solid_sorting_groups_and_rarfiles_list() {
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
        fs::write(
            root.join(name),
            format!("content of {name}\n").repeat(10).into_bytes(),
        )
        .unwrap();
    }
    let list_path = root.join("rarfiles.lst");
    fs::write(
        &list_path,
        "; test list\nread.*\nreadme.*\n*.txt\n*.c\n*.bin\n$default\n*.mp3\n",
    )
    .unwrap();
    let inputs: Vec<PathBuf> = names.iter().map(|n| root.join(n)).collect();

    let path = root.join("ord.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 3,
        solid: true,
        rarfiles_list: Some(list_path.clone()),
        ..WriteOptions::default()
    };
    let report = create_archive(&path, &inputs, &opts).unwrap();
    assert!(report.solid_groups >= 1);
    let ar = Rar4Archive::open_path(&path).unwrap();
    assert!(ar.main_flags & main_flags::SOLID != 0);
    let files: Vec<_> = ar
        .files()
        .filter_map(|h| h.file_header())
        .map(|f| (f.name.clone(), f.solid, f.method))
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
        files.iter().map(|(n, _, _)| n.as_str()).collect::<Vec<_>>(),
        expected.iter().map(String::as_str).collect::<Vec<_>>()
    );
    assert!(!files[0].1);
    assert!(files[1..].iter().all(|(_, s, _)| *s));
    assert!(files.iter().all(|(_, _, m)| *m == 0x33));
    let dest = root.join("out");
    let report = extract(&path, &dest).unwrap();
    assert_eq!(report.files, 7);
    for name in names {
        let expected_data = format!("content of {name}\n").repeat(10);
        assert_eq!(
            fs::read(dest.join(stored_name(root, name))).unwrap(),
            expected_data.as_bytes()
        );
    }

    // -s2: reset every 2 files => solid bits 0,1,0,1,0,1,0.
    let path = root.join("ord2.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 3,
        solid: true,
        solid_reset_files: Some(2),
        rarfiles_list: Some(list_path),
        ..WriteOptions::default()
    };
    create_archive(&path, &inputs, &opts).unwrap();
    let ar = Rar4Archive::open_path(&path).unwrap();
    let bits: Vec<bool> = ar
        .files()
        .filter_map(|h| h.file_header())
        .map(|f| f.solid)
        .collect();
    assert_eq!(bits, [false, true, false, true, false, true, false]);
    let dest = root.join("out2");
    extract(&path, &dest).unwrap();
    for name in names {
        assert_eq!(
            fs::read(dest.join(stored_name(root, name))).unwrap(),
            format!("content of {name}\n").repeat(10).as_bytes()
        );
    }

    // -s -ds: input order preserved, all solid after first.
    let path = root.join("ord3.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 3,
        solid: true,
        sort_solid: false,
        rarfiles_list: Some(root.join("nonexistent.lst")),
        ..WriteOptions::default()
    };
    create_archive(&path, &inputs, &opts).unwrap();
    let ar = Rar4Archive::open_path(&path).unwrap();
    let rows: Vec<_> = ar
        .files()
        .filter_map(|h| h.file_header())
        .map(|f| (f.name.clone(), f.solid))
        .collect();
    let expected_names: Vec<String> = names.iter().map(|n| stored_name(root, n)).collect();
    assert_eq!(
        rows.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        expected_names
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
    );
    assert!(!rows[0].1);
    assert!(rows[1..].iter().all(|(_, s)| *s));
}

#[test]
fn write_rar4_compressed_encrypted_roundtrip() {
    let tmp = TempDir::new("compenc");
    let root = tmp.path();
    let text = b"compressed then encrypted rar4 content 0123456789\n".repeat(150);
    fs::write(root.join("text.txt"), &text).unwrap();
    for encrypt_headers in [false, true] {
        let path = root.join(if encrypt_headers { "hp.rar" } else { "p.rar" });
        let opts = WriteOptions {
            format: ArchiveFormat::Rar4,
            method: 3,
            password: Some("secret".to_string()),
            encrypt_headers,
            ..WriteOptions::default()
        };
        create_archive(&path, &[root.join("text.txt")], &opts).unwrap();
        let ar = Rar4Archive::open_path_with_password(&path, Some(b"secret")).unwrap();
        let f = ar.files().next().unwrap().file_header().unwrap();
        assert_eq!(f.method, 0x33);
        assert_eq!(f.unp_size, text.len() as u64);
        assert!(f.pack_size < text.len() as u64);
        let dest = root.join(if encrypt_headers { "out-hp" } else { "out-p" });
        let report = extract_with_password(&path, &dest, Some("secret")).unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(
            fs::read(dest.join(stored_name(root, "text.txt"))).unwrap(),
            text
        );
    }
}

#[test]
fn write_rar4_encoder_filters_roundtrip() {
    let tmp = TempDir::new("filters");
    let root = tmp.path();

    // 4-lane Delta forced on smooth data.
    let mut delta = Vec::new();
    for i in 0..9000u32 {
        for c in 0..4u32 {
            delta.push((i * 3 + c * 17 + i / 10) as u8);
        }
    }
    fs::write(root.join("delta.bin"), &delta).unwrap();
    // x86-like stream with E8/E9 operands.
    let mut x86 = b"MZ".to_vec();
    x86.extend_from_slice(&[0u8; 58]);
    x86.extend_from_slice(&64u32.to_le_bytes());
    x86.extend_from_slice(b"PE\0\0");
    for i in 0..2000u32 {
        x86.push(((i * 37) & 0xFF) as u8);
        x86.push(0xE8);
        x86.extend_from_slice(&(0x0040_1000u32 + i * 11).to_le_bytes());
        x86.push(0x90);
        x86.push(0xE9);
        x86.extend_from_slice(&(0x0040_2000u32 + i * 13).to_le_bytes());
    }
    fs::write(root.join("fake.exe"), &x86).unwrap();
    // WAV 8-bit mono.
    let samples: Vec<u8> = (0..6000u32).map(|i| ((i * 13) & 0xFF) as u8).collect();
    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + samples.len() as u32).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&8000u32.to_le_bytes());
    wav.extend_from_slice(&8000u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&8u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&(samples.len() as u32).to_le_bytes());
    wav.extend_from_slice(&samples);
    fs::write(root.join("samples.wav"), &wav).unwrap();
    // 24-bit BMP.
    let (w, h) = (32usize, 16usize);
    let pixels_len = w * h * 3;
    let mut bmp = Vec::new();
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&((54 + pixels_len) as u32).to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&54u32.to_le_bytes());
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&(w as i32).to_le_bytes());
    bmp.extend_from_slice(&(h as i32).to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&24u16.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&(pixels_len as u32).to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    for y in 0..h {
        for x in 0..w {
            bmp.push((x * 3 + y) as u8);
            bmp.push((x * 2 + y * 3) as u8);
            bmp.push((x + y * 5) as u8);
        }
    }
    fs::write(root.join("img.bmp"), &bmp).unwrap();

    let delta_opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 3,
        filters: EncoderFilterOptions {
            executable: FilterMode::Disabled,
            delta: FilterMode::Force,
            delta_channels: Some(4),
        },
        ..WriteOptions::default()
    };
    let delta_path = root.join("delta.rar");
    create_archive(&delta_path, &[root.join("delta.bin")], &delta_opts).unwrap();
    let delta_raw = fs::metadata(&delta_path).unwrap().len();
    assert!(
        delta_raw < 5000,
        "forced delta should compress: {delta_raw}"
    );
    let dest = root.join("out-delta");
    extract(&delta_path, &dest).unwrap();
    assert_eq!(
        fs::read(dest.join(stored_name(root, "delta.bin"))).unwrap(),
        delta
    );

    let auto_opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 3,
        ..WriteOptions::default()
    };
    let inputs = [
        root.join("fake.exe"),
        root.join("samples.wav"),
        root.join("img.bmp"),
    ];
    let auto_path = root.join("auto.rar");
    create_archive(&auto_path, &inputs, &auto_opts).unwrap();
    let auto_raw = fs::metadata(&auto_path).unwrap().len();
    assert!(auto_raw < ((x86.len() + wav.len() + bmp.len()) / 2) as u64);
    let dest = root.join("out-auto");
    extract(&auto_path, &dest).unwrap();
    assert_eq!(
        fs::read(dest.join(stored_name(root, "fake.exe"))).unwrap(),
        x86
    );
    assert_eq!(
        fs::read(dest.join(stored_name(root, "samples.wav"))).unwrap(),
        wav
    );
    assert_eq!(
        fs::read(dest.join(stored_name(root, "img.bmp"))).unwrap(),
        bmp
    );

    // -mc- disables all filters but the archive remains valid.
    let no_opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 3,
        filters: {
            let mut f = EncoderFilterOptions::default();
            f.disable_all();
            f
        },
        ..WriteOptions::default()
    };
    let no_path = root.join("nofilter.rar");
    create_archive(&no_path, &inputs, &no_opts).unwrap();
    let dest = root.join("out-no");
    extract(&no_path, &dest).unwrap();
    assert_eq!(
        fs::read(dest.join(stored_name(root, "fake.exe"))).unwrap(),
        x86
    );
    assert_eq!(
        fs::read(dest.join(stored_name(root, "img.bmp"))).unwrap(),
        bmp
    );

    // Solid archive with filtered members (tables and slots reset per member).
    let solid_opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 3,
        solid: true,
        ..WriteOptions::default()
    };
    let solid_path = root.join("solid.rar");
    create_archive(&solid_path, &inputs, &solid_opts).unwrap();
    let dest = root.join("out-solid");
    extract(&solid_path, &dest).unwrap();
    assert_eq!(
        fs::read(dest.join(stored_name(root, "fake.exe"))).unwrap(),
        x86
    );
    assert_eq!(
        fs::read(dest.join(stored_name(root, "samples.wav"))).unwrap(),
        wav
    );
    assert_eq!(
        fs::read(dest.join(stored_name(root, "img.bmp"))).unwrap(),
        bmp
    );
}

#[test]
fn write_rar4_recovery_record_repair_and_inplace() {
    let tmp = TempDir::new("rr4");
    let root = tmp.path();
    let data: Vec<u8> = (0..4000u32).map(|i| ((i * 37 + 5) % 256) as u8).collect();
    fs::write(root.join("data.bin"), &data).unwrap();
    let path = root.join("rr.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 3,
        recovery_percent: Some(3),
        ..WriteOptions::default()
    };
    create_archive(&path, &[root.join("data.bin")], &opts).unwrap();
    let original = fs::read(&path).unwrap();
    let ar = Rar4Archive::open_path(&path).unwrap();
    assert!(ar.main_flags & main_flags::PROTECT != 0);
    let rr = ar
        .services()
        .find(|h| h.service_header().is_some_and(|s| s.name == "RR"))
        .unwrap();
    let rr_h = rr.service_header().unwrap();
    assert_eq!(rr.flags & 0xC000, 0xC000);
    assert_eq!(rr.head_size, 54);
    assert_eq!(rr.add_size as u64, rr_h.pack_size);
    assert_eq!(rr_h.unp_ver, 29);
    assert_eq!(rr_h.method, 0x30);
    // Data area: TotalBlocks CRC-16 entries + RecSectors * 512 parity bytes.
    let total_blocks = rr.offset.div_ceil(512);
    let rec_sectors = 3.min(total_blocks);
    assert_eq!(rr.add_size as u64, total_blocks * 2 + rec_sectors * 512);
    let dest = root.join("out");
    extract(&path, &dest).unwrap();
    assert_eq!(
        fs::read(dest.join(stored_name(root, "data.bin"))).unwrap(),
        data
    );

    // Damage a protected byte and repair via RR.
    let mut damaged = original.clone();
    damaged[100] ^= 0x5A;
    let (repaired, report) = repair_archive(&damaged).unwrap();
    assert!(report.repaired_sectors >= 1);
    assert_eq!(repaired, original);

    // In-place `rr` command on an archive without RR.
    let ipath = root.join("inplace.rar");
    let plain_opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 0,
        ..WriteOptions::default()
    };
    create_archive(&ipath, &[root.join("data.bin")], &plain_opts).unwrap();
    add_recovery_record_rar4(&ipath, 2, false).unwrap();
    let with_rr = fs::read(&ipath).unwrap();
    let ar = Rar4Archive::open_path(&ipath).unwrap();
    assert!(ar.main_flags & main_flags::PROTECT != 0);
    assert_eq!(
        ar.services()
            .filter(|h| h.service_header().is_some_and(|s| s.name == "RR"))
            .count(),
        1
    );
    let mut damaged = with_rr.clone();
    damaged[120] ^= 0x33;
    let (repaired, report) = repair_archive(&damaged).unwrap();
    assert_eq!(report.repaired_sectors, 1);
    assert_eq!(repaired, with_rr);
    // Replacing an existing RR must not duplicate it.
    add_recovery_record_rar4(&ipath, 1, true).unwrap();
    let ar = Rar4Archive::open_path(&ipath).unwrap();
    assert_eq!(
        ar.services()
            .filter(|h| h.service_header().is_some_and(|s| s.name == "RR"))
            .count(),
        1
    );
    extract(&ipath, &root.join("out2")).unwrap();
}

#[test]
fn write_rar4_recovery_volumes_and_reconstruct() {
    let tmp = TempDir::new("rev4");
    let root = tmp.path();
    let a: Vec<u8> = (0..5000u32).map(|i| ((i * 37 + 11) % 256) as u8).collect();
    fs::write(root.join("a.bin"), &a).unwrap();
    fs::write(root.join("b.txt"), b"rev tail\n").unwrap();
    let path = root.join("vol.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 0,
        volume_size: Some(1500),
        recovery_percent: Some(2),
        recovery_volumes: 1,
        ..WriteOptions::default()
    };
    let created = create_archive(&path, &[root.join("a.bin"), root.join("b.txt")], &opts).unwrap();
    assert!(created.archive_paths.len() >= 3);
    assert_eq!(created.rev_paths.len(), 1);
    let expected_rev = created.archive_paths[0]
        .with_extension("rev")
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        created.rev_paths[0].file_name().unwrap().to_string_lossy(),
        expected_rev
    );
    for p in &created.archive_paths {
        let raw = fs::read(p).unwrap();
        assert!(raw.len() <= 1500, "{} too big", p.display());
        let ar = Rar4Archive::open_path(p).unwrap();
        assert!(ar.main_flags & main_flags::PROTECT != 0);
        assert!(ar
            .services()
            .any(|h| h.service_header().is_some_and(|s| s.name == "RR")));
    }
    // `.rev` size is the longest data volume and ends with the 7-byte trailer.
    let rev = fs::read(&created.rev_paths[0]).unwrap();
    let max_len = created
        .archive_paths
        .iter()
        .map(|p| fs::metadata(p).unwrap().len())
        .max()
        .unwrap() as usize;
    assert_eq!(rev.len(), max_len);
    assert_eq!(
        &rev[rev.len() - 7..rev.len() - 4],
        &[created.archive_paths.len() as u8 - 1, 0, 0]
    );

    // Delete a data volume and reconstruct from `.rev`.
    let part2 = created.archive_paths[1].clone();
    let original_part2 = fs::read(&part2).unwrap();
    fs::remove_file(&part2).unwrap();
    let report = reconstruct_rev_path(&created.archive_paths[0]).unwrap();
    assert_eq!(report.missing, vec![1]);
    assert_eq!(report.reconstructed, vec![part2.clone()]);
    assert_eq!(fs::read(&part2).unwrap(), original_part2);
    let dest = root.join("out");
    let report = extract(&created.archive_paths[0], &dest).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(fs::read(dest.join(stored_name(root, "a.bin"))).unwrap(), a);
    assert_eq!(
        fs::read(dest.join(stored_name(root, "b.txt"))).unwrap(),
        b"rev tail\n"
    );

    // `rv` on an existing multi-volume archive without `.rev`.
    let path = root.join("vol2.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 0,
        volume_size: Some(1000),
        ..WriteOptions::default()
    };
    let created = create_archive(&path, &[root.join("a.bin"), root.join("b.txt")], &opts).unwrap();
    assert!(created.rev_paths.is_empty());
    let revs = create_rev_volumes_rar4(&created.archive_paths[0], 1).unwrap();
    assert_eq!(revs.len(), 1);
    assert!(revs[0].is_file());
}

#[test]
fn rar4_operations_comment_encrypted_headers_and_delete() {
    let tmp = TempDir::new("ops_cmtdel");
    let root = tmp.path();
    fs::write(root.join("a.txt"), b"alpha file\n").unwrap();
    fs::write(root.join("b.txt"), b"beta file\n").unwrap();
    fs::write(root.join("c.txt"), b"gamma file\n").unwrap();
    let path = root.join("arc.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 3,
        password: Some("secret".to_string()),
        encrypt_headers: true,
        comment: Some("old comment\n".to_string()),
        ..WriteOptions::default()
    };
    create_archive(
        &path,
        &[root.join("a.txt"), root.join("b.txt"), root.join("c.txt")],
        &opts,
    )
    .unwrap();
    // Replace the comment in an encrypted-header archive.
    add_comment_rar4_with_password(&path, "new secret comment", Some(b"secret")).unwrap();
    assert_eq!(
        read_archive_comment(&path, Some(b"secret"))
            .unwrap()
            .as_deref(),
        Some("new secret comment")
    );
    assert_eq!(read_archive_comment(&path, None).unwrap(), None);
    let ar = Rar4Archive::open_path_with_password(&path, Some(b"secret")).unwrap();
    assert_eq!(ar.files().count(), 3);
    assert_eq!(
        ar.services()
            .filter(|h| h.service_header().is_some_and(|s| s.name == "CMT"))
            .count(),
        1
    );
    // Replace again.
    add_comment_rar4_with_password(&path, "final comment", Some(b"secret")).unwrap();
    assert_eq!(
        read_archive_comment(&path, Some(b"secret"))
            .unwrap()
            .as_deref(),
        Some("final comment")
    );

    // Delete one entry from the encrypted-header archive; the comment survives.
    let deleted =
        delete_entries_rar4_with_password(&path, &["b.txt".to_string()], Some(b"secret")).unwrap();
    assert_eq!(deleted, 1);
    let ar = Rar4Archive::open_path_with_password(&path, Some(b"secret")).unwrap();
    let names: Vec<_> = ar
        .files()
        .filter_map(|h| h.file_header().map(|f| f.name.clone()))
        .collect();
    assert_eq!(
        names,
        [stored_name(root, "a.txt"), stored_name(root, "c.txt")]
    );
    assert_eq!(
        read_archive_comment(&path, Some(b"secret"))
            .unwrap()
            .as_deref(),
        Some("final comment")
    );
    let dest = root.join("out");
    let report = extract_with_password(&path, &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(
        fs::read(dest.join(stored_name(root, "a.txt"))).unwrap(),
        b"alpha file\n"
    );
    assert!(!dest.join(stored_name(root, "b.txt")).exists());

    // Reject deleting from a solid archive.
    let solid = root.join("solid.rar");
    let solid_opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 3,
        solid: true,
        ..WriteOptions::default()
    };
    create_archive(
        &solid,
        &[root.join("a.txt"), root.join("b.txt")],
        &solid_opts,
    )
    .unwrap();
    let err = delete_entries_rar4_with_password(&solid, &["a.txt".to_string()], None).unwrap_err();
    assert!(matches!(err, RarError::UnsupportedFeature(_)), "{err}");

    // Deleting all members removes the archive file.
    let all = root.join("all.rar");
    let plain_opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 0,
        ..WriteOptions::default()
    };
    create_archive(&all, &[root.join("a.txt"), root.join("b.txt")], &plain_opts).unwrap();
    let deleted =
        delete_entries_rar4_with_password(&all, &["a.txt".to_string(), "b.txt".to_string()], None)
            .unwrap();
    assert_eq!(deleted, 2);
    assert!(!all.exists());
}

#[test]
fn rar4_operations_rr_multivolume_encrypted() {
    let tmp = TempDir::new("ops_rrvol");
    let root = tmp.path();
    let data: Vec<u8> = (0..4000u32).map(|i| ((i * 37 + 7) % 256) as u8).collect();
    fs::write(root.join("big.bin"), &data).unwrap();
    fs::write(root.join("a.txt"), b"small\n").unwrap();

    // Plaintext multi-volume set: add RR to all volumes, repair each.
    let path = root.join("plain.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 0,
        volume_size: Some(1500),
        ..WriteOptions::default()
    };
    let created =
        create_archive(&path, &[root.join("big.bin"), root.join("a.txt")], &opts).unwrap();
    assert!(created.archive_paths.len() >= 2);
    let updated = update_recovery_record_rar4(&created.archive_paths[0], 2, false, None).unwrap();
    assert_eq!(updated.len(), created.archive_paths.len());
    for p in &created.archive_paths {
        let original = fs::read(p).unwrap();
        let ar = Rar4Archive::open_path(p).unwrap();
        assert!(ar.main_flags & main_flags::PROTECT != 0);
        assert_eq!(
            ar.services()
                .filter(|h| h.service_header().is_some_and(|s| s.name == "RR"))
                .count(),
            1
        );
        let mut damaged = original.clone();
        damaged[100] ^= 0x5A;
        let (repaired, report) = repair_archive(&damaged).unwrap();
        assert!(report.repaired_sectors >= 1);
        assert_eq!(repaired, original);
    }
    let dest = root.join("out-plain");
    let report = extract(&created.archive_paths[0], &dest).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(
        fs::read(dest.join(stored_name(root, "big.bin"))).unwrap(),
        data
    );

    // Encrypted headers multi-volume set: add RR with password, verify headers.
    let path = root.join("hp.rar");
    let opts = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 0,
        volume_size: Some(1500),
        password: Some("secret".to_string()),
        encrypt_headers: true,
        ..WriteOptions::default()
    };
    let created =
        create_archive(&path, &[root.join("big.bin"), root.join("a.txt")], &opts).unwrap();
    assert!(created.archive_paths.len() >= 2);
    // Without a password the encrypted-header set cannot be updated in place.
    assert!(matches!(
        update_recovery_record_rar4(&created.archive_paths[0], 2, false, None).unwrap_err(),
        RarError::PasswordRequired
    ));
    update_recovery_record_rar4(&created.archive_paths[0], 2, false, Some(b"secret")).unwrap();
    for p in &created.archive_paths {
        let raw = fs::read(p).unwrap();
        let ar = Rar4Archive::open_path(p).unwrap();
        assert!(ar.has_encrypted_headers);
        assert!(ar.main_flags & main_flags::PROTECT != 0);
        let ar = Rar4Archive::open_path_with_password(p, Some(b"secret")).unwrap();
        assert!(ar.headers_decrypted);
        assert_eq!(
            ar.services()
                .filter(|h| h.service_header().is_some_and(|s| s.name == "RR"))
                .count(),
            1
        );
        // Replacing RR must not duplicate it.
        let _ = raw;
    }
    update_recovery_record_rar4(&created.archive_paths[0], 1, true, Some(b"secret")).unwrap();
    for p in &created.archive_paths {
        let ar = Rar4Archive::open_path_with_password(p, Some(b"secret")).unwrap();
        assert_eq!(
            ar.services()
                .filter(|h| h.service_header().is_some_and(|s| s.name == "RR"))
                .count(),
            1
        );
    }
    let dest = root.join("out-hp");
    let report = extract_with_password(&created.archive_paths[0], &dest, Some("secret")).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(
        fs::read(dest.join(stored_name(root, "big.bin"))).unwrap(),
        data
    );
}
