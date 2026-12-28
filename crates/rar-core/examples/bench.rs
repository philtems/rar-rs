//! Dependency-free micro/throughput benchmarks for rar-rs.
//!
//! Run with:
//!   cargo run --release --offline -p rar-core --example bench
//! Optional environment variables:
//!   RAR_BENCH_MB=<MiB per dataset, default 2>
//!   RAR_BENCH_ITERS=<iterations for crypto loops, default 5>

use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rar_core::crypto::aes::{cbc_decrypt, cbc_encrypt};
use rar_core::crypto::blake2sp::blake2sp;
use rar_core::crypto::crc::crc32;
use rar_core::{
    create_archive, repair_archive, ArchiveFormat, ExtractOptions, Rar4VolumeSet, Rar5VolumeSet,
    WriteOptions,
};

fn rng_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push((x >> 24) as u8);
    }
    out
}

fn text_bytes(len: usize) -> Vec<u8> {
    let pat = b"The quick brown fox jumps over the lazy dog 0123456789\n";
    let mut out = Vec::with_capacity(len + pat.len());
    while out.len() < len {
        out.extend_from_slice(pat);
    }
    out.truncate(len);
    out
}

fn bench<F: FnMut()>(name: &str, bytes: u64, iters: usize, mut f: F) {
    // Warm up once to avoid first-touch/page-fault skew.
    f();
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let total = bytes.saturating_mul(iters as u64);
    let secs = elapsed.as_secs_f64().max(1e-9);
    let mib_s = total as f64 / (1024.0 * 1024.0) / secs;
    let ms = elapsed.as_secs_f64() * 1000.0 / iters as f64;
    println!("{name:<38} {ms:10.2} ms   {mib_s:10.2} MiB/s");
}

fn bench_archive(
    label: &str,
    format: ArchiveFormat,
    method: u8,
    solid: bool,
    recovery_percent: Option<u64>,
    input: &[u8],
) {
    let tmp = std::env::temp_dir().join(format!(
        "rar-rs-bench-{}-{}-{}",
        std::process::id(),
        label.replace([' ', '/', '='], "_"),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(tmp.join("bench.bin"), input).unwrap();
    let old_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&tmp).unwrap();
    let opts = WriteOptions {
        format,
        method,
        solid,
        recovery_percent,
        quick_open: rar_core::QuickOpenMode::Enabled,
        ..WriteOptions::default()
    };
    let start = Instant::now();
    let report = create_archive(Path::new("bench.rar"), &[PathBuf::from("bench.bin")], &opts)
        .expect("create archive");
    let create_ms = start.elapsed().as_secs_f64() * 1000.0;
    let archive_bytes = std::fs::metadata("bench.rar").map(|m| m.len()).unwrap_or(0);
    let _ = &report;

    let start = Instant::now();
    let extract_result = match format {
        ArchiveFormat::Rar5 => {
            let set = Rar5VolumeSet::open_path("bench.rar", None).expect("open rar5");
            set.extract(
                Path::new("out"),
                &ExtractOptions {
                    overwrite: true,
                    ..ExtractOptions::default()
                },
            )
            .map(|_| ())
        }
        ArchiveFormat::Rar4 => {
            let set = Rar4VolumeSet::open_path("bench.rar", None).expect("open rar4");
            set.extract(
                Path::new("out"),
                &ExtractOptions {
                    overwrite: true,
                    ..ExtractOptions::default()
                },
            )
            .map(|_| ())
        }
    };
    extract_result.expect("extract archive");
    let extract_ms = start.elapsed().as_secs_f64() * 1000.0;
    let in_mib = input.len() as f64 / (1024.0 * 1024.0);
    let create_speed = in_mib / (create_ms / 1000.0).max(1e-9);
    let extract_speed = in_mib / (extract_ms / 1000.0).max(1e-9);
    println!(
        "{label:<38} create {create_ms:8.2} ms ({create_speed:7.2} MiB/s)  extract {extract_ms:8.2} ms ({extract_speed:7.2} MiB/s)  archive {archive_bytes} bytes"
    );
    std::env::set_current_dir(&old_cwd).unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
}

fn main() {
    let mb: usize = std::env::var("RAR_BENCH_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(2);
    let iters: usize = std::env::var("RAR_BENCH_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(5);
    let size = mb * 1024 * 1024;
    let random = rng_bytes(size, 0x1234_5678_9ABC_DEF0);
    let text = text_bytes(size);
    println!("== rar-rs benchmarks (dataset {mb} MiB, crypto iters {iters}) ==");
    bench("CRC32", size as u64, iters, || {
        black_box(crc32(black_box(&text)));
    });
    bench("BLAKE2sp", size as u64, iters, || {
        black_box(blake2sp(black_box(&text)));
    });
    let key = [0x42u8; 32];
    let iv = [0x24u8; 16];
    bench("AES-256-CBC encrypt", size as u64, iters, || {
        let out = cbc_encrypt(&key, &iv, black_box(&random)).unwrap();
        black_box(out);
    });
    let cipher = cbc_encrypt(&key, &iv, &random).unwrap();
    bench("AES-256-CBC decrypt", size as u64, iters, || {
        let out = cbc_decrypt(&key, &iv, black_box(&cipher)).unwrap();
        black_box(out);
    });
    let sfx = vec![b'M'; 64 * 1024];
    let mut archive_like = rar_core::RAR5_MAGIC.to_vec();
    archive_like.extend_from_slice(&text);
    bench("SFX build+strip", size as u64, iters.max(10), || {
        let built = rar_core::build_sfx_bytes(black_box(&archive_like), black_box(&sfx));
        let (stripped, off) = rar_core::strip_sfx_bytes(&built).unwrap();
        assert_eq!(off, sfx.len());
        assert_eq!(stripped.len(), archive_like.len());
    });

    bench_archive(
        "RAR5 create/extract -m0 (text)",
        ArchiveFormat::Rar5,
        0,
        false,
        None,
        &text,
    );
    bench_archive(
        "RAR5 create/extract -m3 (text)",
        ArchiveFormat::Rar5,
        3,
        false,
        None,
        &text,
    );
    bench_archive(
        "RAR5 create/extract -m5 -s (text)",
        ArchiveFormat::Rar5,
        5,
        true,
        None,
        &text,
    );
    bench_archive(
        "RAR5 create/extract -m3 (random)",
        ArchiveFormat::Rar5,
        3,
        false,
        None,
        &random,
    );
    bench_archive(
        "RAR4 create/extract -m3 (text)",
        ArchiveFormat::Rar4,
        3,
        false,
        None,
        &text,
    );

    // Recovery record: creation overhead and single-sector repair throughput.
    let tmp = std::env::temp_dir().join(format!("rar-rs-bench-rr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let rr_file = tmp.join("bench.bin");
    std::fs::write(&rr_file, &text).unwrap();
    let old_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&tmp).unwrap();
    let start = Instant::now();
    create_archive(
        Path::new("rr.rar"),
        &[PathBuf::from("bench.bin")],
        &WriteOptions {
            method: 0,
            recovery_percent: Some(5),
            ..WriteOptions::default()
        },
    )
    .unwrap();
    let rr_create_ms = start.elapsed().as_secs_f64() * 1000.0;
    let good = std::fs::read("rr.rar").unwrap();
    let mut damaged = good.clone();
    let mid = damaged.len() / 2;
    damaged[mid] ^= 0x55;
    let start = Instant::now();
    let (repaired, report) = repair_archive(&damaged).unwrap();
    let repair_ms = start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(repaired, good);
    assert!(report.repaired_sectors >= 1);
    println!(
        "{:<38} create {rr_create_ms:8.2} ms  repair {repair_ms:8.2} ms  archive {} bytes",
        "RAR5 -m0 -rr5 + repair 1 sector",
        good.len()
    );
    std::env::set_current_dir(&old_cwd).unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
}
