//! Deterministic property/fuzz-style tests: no external fuzzing dependency is
//! required, so they run everywhere with `cargo test --offline`.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rar_core::format::rar5::extra::split_extra;
use rar_core::format::rar5::rev::Rev5Header;
use rar_core::format::rar5::service::{
    parse_quick_open, parse_recovery_percent, parse_recovery_record_header,
};
use rar_core::format::rar5::vint::{read_vint, write_vint};
use rar_core::{
    create_archive, extract_archive, repair_archive, ExtractOptions, Rar13Archive, Rar13VolumeSet,
    Rar4Archive, Rar4VolumeSet, Rar5Archive, Rar5VolumeSet, WriteOptions,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rar-rs-fuzz-test-{}-{}-{id}",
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

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() as usize) % n
        }
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    fs::read(path).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

#[test]
fn random_bytes_never_panic_in_parsers() {
    let magics: [&[u8]; 6] = [
        rar_core::format::types::RAR5_MAGIC,
        rar_core::RAR4_MAGIC,
        rar_core::RAR14_MAGIC,
        rar_core::RAR5_REV_MAGIC,
        b"{RB}",
        b"Rar!",
    ];
    let mut rng = Rng::new(0xC0FFEE);
    for case in 0..600usize {
        let len = rng.below(384);
        let mut data: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        if case % 5 == 0 && len >= 8 {
            let magic = magics[case % magics.len()];
            let at = rng.below(len - magic.len() + 1);
            data[at..at + magic.len()].copy_from_slice(magic);
        }
        let _ = rar_core::format::types::detect_signature(&data);
        let _ = rar_core::sfx_payload_offset(&data);
        let _ = Rar5Archive::open(Cursor::new(data.clone()));
        let _ = Rar4Archive::open(Cursor::new(data.clone()));
        let _ = Rar13Archive::open(Cursor::new(data.clone()));
        let _ = Rev5Header::parse(&data);
        let _ = split_extra(&data);
        let _ = parse_quick_open(&data);
        let _ = parse_recovery_percent(&data);
        let _ = parse_recovery_record_header(&data);
        let _ = repair_archive(&data);
        // Also exercise VFS-like volume-set construction.
        let _ = Rar5VolumeSet::from_bytes(vec![data.clone()], None);
        let _ = Rar4VolumeSet::from_bytes(vec![data.clone()], None);
        let _ = Rar13VolumeSet::from_bytes(vec![data]);
    }
}

#[test]
fn mutated_valid_archives_never_panic() {
    let cases: [(&str, Option<&str>); 10] = [
        ("store.rar", None),
        ("meta.rar", None),
        ("rar5_hp_services.rar", Some("secret")),
        ("rar5_acl_stm.rar", None),
        ("rar5_acl_stm_hp.rar", Some("secret")),
        ("rr.rar", None),
        ("rar4_store.rar", None),
        ("rar4_enc.rar", Some("secret")),
        ("rar13.rar", None),
        ("vol.part1.rar", None),
    ];
    let mut rng = Rng::new(0x5EED_1234);
    for (name, _password) in cases {
        let base = fixture(name);
        let make_data = |rng: &mut Rng, kind: usize, base: &[u8]| -> Vec<u8> {
            let mut data = base.to_vec();
            match kind % 4 {
                0 => {
                    // truncation
                    let keep = rng.below(data.len() + 1);
                    data.truncate(keep);
                }
                1 => {
                    // byte flips
                    let flips = 1 + rng.below(4);
                    for _ in 0..flips {
                        if data.is_empty() {
                            break;
                        }
                        let pos = rng.below(data.len());
                        data[pos] ^= rng.byte() | 1;
                    }
                }
                2 => {
                    // insertion/deletion
                    if !data.is_empty() {
                        let pos = rng.below(data.len());
                        data.remove(pos);
                    }
                    let pos = rng.below(data.len() + 1);
                    data.insert(pos, rng.byte());
                }
                _ => {
                    // append junk
                    let n = 1 + rng.below(32);
                    for _ in 0..n {
                        data.push(rng.byte());
                    }
                }
            }
            data
        };
        for k in 0..12usize {
            let mutated = make_data(&mut rng, k, &base);
            let _ = repair_archive(&mutated);
            let options = ExtractOptions {
                dry_run: true,
                verify_checksums: true,
                ..ExtractOptions::default()
            };
            // Open/extract without supplying a password here: this avoids
            // repeatedly running the expensive PBKDF2 KDF while still
            // exercising decryption-free parsing and corrupted data paths.
            let _ = Rar5VolumeSet::from_bytes(vec![mutated.clone()], None).map(|set| {
                let _ = set.extract(Path::new("."), &options);
            });
            let _ = Rar4VolumeSet::from_bytes(vec![mutated.clone()], None).map(|set| {
                let _ = set.extract(Path::new("."), &options);
            });
            let _ = Rar13VolumeSet::from_bytes(vec![mutated]).map(|set| {
                let _ = set.extract(Path::new("."), &options);
            });
        }
    }
}

#[test]
fn vint_property_roundtrip_and_non_minimal() {
    let mut rng = Rng::new(0xABCD_EF01);
    for v in [
        0u64,
        1,
        127,
        128,
        255,
        256,
        16_383,
        16_384,
        0xFFFF_FFFF,
        u64::MAX,
    ] {
        let mut buf = Vec::new();
        write_vint(&mut buf, v);
        let mut pos = 0usize;
        assert_eq!(read_vint(&buf, &mut pos).unwrap(), v);
        assert_eq!(pos, buf.len());
        // Same value encoded with an extra zero continuation group (only when
        // the result still fits the 10-byte vint limit).
        if buf.len() + 2 <= 10 {
            let mut non_min = buf.clone();
            let last = non_min.len() - 1;
            non_min[last] |= 0x80;
            non_min.push(0x80);
            non_min.push(0x00);
            let mut pos = 0usize;
            assert_eq!(read_vint(&non_min, &mut pos).unwrap(), v);
            assert_eq!(pos, non_min.len());
        }
    }
    for _ in 0..1000 {
        let v = rng.next() >> (rng.below(64));
        let mut buf = Vec::new();
        write_vint(&mut buf, v);
        let mut pos = 0;
        assert_eq!(read_vint(&buf, &mut pos).unwrap(), v);
        assert!(buf.len() <= 10);
    }
}

#[test]
fn archive_roundtrip_property_for_many_payloads() {
    let tmp = TempDir::new("roundtrip");
    let root = tmp.path();
    let mut rng = Rng::new(0x1234_5678);
    let mut cases: Vec<(String, u8)> = Vec::new();
    for case in 0..18usize {
        let name = format!("payload_{case:02}.bin");
        let len = match case % 6 {
            0 => 0,
            1 => 1,
            2 => 17,
            3 => 255,
            4 => 1021,
            _ => 2048,
        };
        let kind = case % 4;
        let mut data = Vec::with_capacity(len);
        match kind {
            0 => data.resize(len, 0),
            1 => {
                let pat = b"RAR5 property payload 0123456789\n";
                while data.len() < len {
                    let take = (len - data.len()).min(pat.len());
                    data.extend_from_slice(&pat[..take]);
                }
            }
            2 => {
                for _ in 0..len {
                    data.push(rng.byte());
                }
            }
            _ => {
                let mut byte = 0x20u8;
                for i in 0..len {
                    if i % 7 == 0 {
                        byte = byte.wrapping_add(3);
                    }
                    data.push(byte);
                }
            }
        }
        fs::write(root.join(&name), &data).unwrap();
        cases.push((name, data.len() as u8));
    }
    for (method, archive_name) in [(0u8, "store.rar"), (3u8, "comp.rar"), (5u8, "best.rar")] {
        let archive_path = root.join(archive_name);
        let mut inputs = Vec::new();
        for (name, _) in &cases {
            inputs.push(root.join(name));
        }
        let opts = WriteOptions {
            method,
            quick_open: rar_core::QuickOpenMode::Auto,
            ..WriteOptions::default()
        };
        create_archive(&archive_path, &inputs, &opts).unwrap();
        let dest = root.join(format!("out_m{method}"));
        let set = Rar5VolumeSet::open_path(&archive_path, None).unwrap();
        let report = set.extract(&dest, &ExtractOptions::default()).unwrap();
        assert_eq!(report.files, cases.len());
        for (name, _) in &cases {
            let stored = format!(
                "{}/{}",
                root.to_string_lossy().trim_start_matches('/'),
                name
            );
            assert_eq!(
                fs::read(dest.join(stored)).unwrap(),
                fs::read(root.join(name)).unwrap(),
                "method {method} file {name}"
            );
        }
        // Single-file extract_archive API as well.
        let archive = Rar5Archive::open_path(&archive_path).unwrap();
        let mut reader = fs::File::open(&archive_path).unwrap();
        let dry = extract_archive(
            &mut reader,
            &archive,
            Path::new("."),
            &ExtractOptions {
                dry_run: true,
                ..ExtractOptions::default()
            },
        )
        .unwrap();
        assert_eq!(dry.files, cases.len());
    }
}

#[test]
fn synthetic_windows_fixtures_parse_without_writing() {
    for (name, password) in [
        ("rar5_acl_stm.rar", None),
        ("rar5_acl_stm_hp.rar", Some("secret")),
        ("rar5_metadata_owner.rar", None),
    ] {
        let data = fixture(name);
        let pw = password.map(str::as_bytes);
        let archive = Rar5Archive::open_with_password(Cursor::new(data.clone()), pw).unwrap();
        for h in archive.files() {
            let services = archive.file_attached_services(h);
            let _ = services.len();
        }
        let set = Rar5VolumeSet::from_bytes(vec![data], pw).unwrap();
        let report = set
            .extract(
                Path::new("."),
                &ExtractOptions {
                    dry_run: true,
                    password: password.map(str::to_string),
                    ..ExtractOptions::default()
                },
            )
            .unwrap();
        assert_eq!(report.files, 1, "{name}");
    }
}
