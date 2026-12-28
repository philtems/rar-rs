use std::io::Cursor;

use rar_core::codec::rar5::{DecodeStats, Rar5Unpacker};
use rar_core::crypto::blake2sp::blake2sp;
use rar_core::crypto::crc::crc32;
use rar_core::format::types::CompressionMethod;
use rar_core::Rar5Archive;

fn decode_all(data: &[u8]) -> Vec<(String, Vec<u8>, DecodeStats)> {
    let archive = Rar5Archive::open(Cursor::new(data.to_vec())).unwrap();
    let mut reader = Cursor::new(data.to_vec());
    let mut unpacker = Rar5Unpacker::new();
    let mut result = Vec::new();
    for header in &archive.headers {
        let Some(file) = header.file_header() else {
            continue;
        };
        if file.is_directory() || file.redirection().is_some() {
            continue;
        }
        let mut packed = vec![0u8; header.data_size as usize];
        use std::io::{Read, Seek, SeekFrom};
        reader.seek(SeekFrom::Start(header.data_offset)).unwrap();
        reader.read_exact(&mut packed).unwrap();
        let (bytes, stats) = if file.compression.method == CompressionMethod::Store {
            (packed, DecodeStats::default())
        } else {
            let expected = if file.unpacked_size_unknown() {
                None
            } else {
                Some(file.unpacked_size)
            };
            unpacker
                .decode_file_with_stats(
                    &packed,
                    expected,
                    file.compression.solid,
                    file.compression.algorithm,
                    file.compression.dictionary_size,
                )
                .unwrap_or_else(|e| panic!("decode {} failed: {e}", file.name))
        };
        if let Some(expected) = file.data_crc32 {
            assert_eq!(crc32(&bytes), expected, "crc {}", file.name);
        }
        if let Some(hash) = file.file_hash().and_then(|h| h.as_blake2sp()) {
            assert_eq!(blake2sp(&bytes), hash, "hash {}", file.name);
        }
        result.push((file.name.clone(), bytes, stats));
    }
    result
}

#[test]
fn decode_basic_fixture() {
    const BASIC: &[u8] = include_bytes!("fixtures/basic.rar");
    let files = decode_all(BASIC);
    let names: Vec<_> = files.iter().map(|(n, _, _)| n.as_str()).collect();
    assert_eq!(names, ["a.txt", "big.txt"]);
    assert_eq!(files[0].1, b"hello world\n");
    assert_eq!(files[1].1.len(), 3300);
    check_big(&files[1].1);
}

fn check_big(data: &[u8]) {
    let text = std::str::from_utf8(data).unwrap();
    assert!(text.starts_with("The quick brown fox"));
    assert_eq!(text.len(), 3300);
}

#[test]
fn decode_solid_fixture() {
    const SOLID: &[u8] = include_bytes!("fixtures/solid.rar");
    let files = decode_all(SOLID);
    let names: Vec<_> = files.iter().map(|(n, _, _)| n.as_str()).collect();
    assert_eq!(names, ["bin.dat", "a.txt", "big.txt"]);
    assert_eq!(files[0].1.len(), 512);
    assert_eq!(files[1].1, b"hello world\n");
    assert_eq!(files[2].1.len(), 3300);
    check_big(&files[2].1);
}

#[test]
fn decode_m5_fixture_filters_and_hashes() {
    const M5: &[u8] = include_bytes!("fixtures/m5.rar");
    let files = decode_all(M5);
    let names: Vec<_> = files.iter().map(|(n, _, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "src/big_text.txt",
            "src/dup_text.txt",
            "src/pattern.bin",
            "src/runs.bin",
            "src/audio.raw",
            "src/code.bin"
        ]
    );
    let sizes: Vec<usize> = files.iter().map(|(_, d, _)| d.len()).collect();
    assert_eq!(sizes, [216750, 60014, 80000, 56480, 80000, 100000]);
    let total_filters: usize = files.iter().map(|(_, _, s)| s.filters).sum();
    assert!(
        total_filters >= 6,
        "expected delta/E8 filter records, got {total_filters}"
    );
    let names_with_filters: Vec<_> = files
        .iter()
        .filter(|(_, _, s)| s.filters > 0)
        .map(|(n, _, _)| n.as_str())
        .collect();
    assert_eq!(
        names_with_filters,
        ["src/pattern.bin", "src/audio.raw", "src/code.bin"]
    );
    // BLAKE2sp hashes are present in headers and were verified by decode_all.
}

#[test]
fn decode_solid_m3_fixture_continuous_solid() {
    const SOLID_M3: &[u8] = include_bytes!("fixtures/solid_m3.rar");
    let files = decode_all(SOLID_M3);
    let names: Vec<_> = files.iter().map(|(n, _, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "src/code.bin",
            "src/pattern.bin",
            "src/runs.bin",
            "src/audio.raw",
            "src/big_text.txt",
            "src/dup_text.txt"
        ]
    );
    let sizes: Vec<usize> = files.iter().map(|(_, d, _)| d.len()).collect();
    assert_eq!(sizes, [100000, 80000, 56480, 80000, 216750, 60014]);
    // All files carry CRC32 in the header and were verified by decode_all.
    let dup = &files[5].1;
    let big = &files[4].1;
    assert_eq!(&dup[..60000], &big[..60000]);
    assert!(dup.ends_with(b"modified tail\n"));
    let total_filters: usize = files.iter().map(|(_, _, s)| s.filters).sum();
    assert!(
        total_filters >= 6,
        "expected filter records, got {total_filters}"
    );
}
