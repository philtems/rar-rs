use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rar_core::crypto::crc::crc32;
use rar_core::{
    load_rev_set, reconstruct_rev_path, repair_archive, repair_archive_file, ExtractOptions,
    Rar5VolumeSet, RarError,
};

const RR: &[u8] = include_bytes!("fixtures/rr.rar");
const RR_MULTI: &[u8] = include_bytes!("fixtures/rr_multi.rar");
const VOL1: &[u8] = include_bytes!("fixtures/vol.part1.rar");
const VOL2: &[u8] = include_bytes!("fixtures/vol.part2.rar");
const VOL3: &[u8] = include_bytes!("fixtures/vol.part3.rar");
const VOL_REV: &[u8] = include_bytes!("fixtures/vol.part1.rev");
const SET1: &[u8] = include_bytes!("fixtures/set.part1.rar");
const SET2: &[u8] = include_bytes!("fixtures/set.part2.rar");
const SET3: &[u8] = include_bytes!("fixtures/set.part3.rar");
const SET4: &[u8] = include_bytes!("fixtures/set.part4.rar");
const SET5: &[u8] = include_bytes!("fixtures/set.part5.rar");
const SET_REV1: &[u8] = include_bytes!("fixtures/set.part1.rev");
const SET_REV2: &[u8] = include_bytes!("fixtures/set.part2.rev");

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rar-rs-recovery-test-{}-{}-{id}",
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

#[test]
fn repair_rr_single_sector() {
    // rr.rar: P=314, nd=1, np=1, S=314. Corrupt bytes in the protected region.
    let mut damaged = RR.to_vec();
    damaged[68] ^= 0x5A; // a.txt data
    damaged[100] ^= 0xFF; // big.txt header/data
    let (repaired, report) = repair_archive(&damaged).unwrap();
    assert_eq!(report.protected_size, 314);
    assert_eq!(report.sector_size, 314);
    assert_eq!(report.data_sectors, 1);
    assert_eq!(report.parity_sectors, 1);
    assert_eq!(report.damaged_sectors, vec![0]);
    assert_eq!(report.repaired_sectors, 1);
    assert_eq!(repaired, RR);

    // No damage: returns input unchanged and zero repaired sectors.
    let (same, report) = repair_archive(RR).unwrap();
    assert_eq!(same, RR);
    assert_eq!(report.repaired_sectors, 0);
    assert!(report.damaged_sectors.is_empty());
}

#[test]
fn repair_rr_multi_sector_and_too_many_damage() {
    // rr_multi.rar: P=5142, nd=6, np=3, S=858.
    let mut damaged = RR_MULTI.to_vec();
    // Corrupt sectors 0 and 4 (two sectors <= np=3).
    damaged[100] ^= 0x01;
    damaged[4 * 858 + 17] ^= 0x80;
    let (repaired, report) = repair_archive(&damaged).unwrap();
    assert_eq!(report.data_sectors, 6);
    assert_eq!(report.parity_sectors, 3);
    assert_eq!(report.damaged_sectors, vec![0, 4]);
    assert_eq!(report.repaired_sectors, 2);
    assert_eq!(repaired, RR_MULTI);

    // Corrupt the last (partially filled) sector too: 3 sectors <= np=3.
    let mut damaged = RR_MULTI.to_vec();
    damaged[10] ^= 0x01;
    damaged[2 * 858 + 5] ^= 0x02;
    damaged[5 * 858 + 800] ^= 0x04;
    let (repaired, report) = repair_archive(&damaged).unwrap();
    assert_eq!(report.damaged_sectors, vec![0, 2, 5]);
    assert_eq!(repaired, RR_MULTI);

    // Four damaged sectors exceed np=3.
    let mut damaged = RR_MULTI.to_vec();
    for s in [0usize, 1, 2, 3] {
        damaged[s * 858 + 10] ^= 0x10;
    }
    let err = repair_archive(&damaged).unwrap_err();
    assert!(
        matches!(err, RarError::RecoveryFailed(_)),
        "unexpected: {err}"
    );
}

#[test]
fn repair_rr_file_writes_fixed_archive() {
    let tmp = TempDir::new("rr_file");
    let src = tmp.path().join("damaged.rar");
    let mut damaged = RR.to_vec();
    damaged[68] ^= 0x01;
    fs::write(&src, &damaged).unwrap();
    let (out, report) = repair_archive_file(&src).unwrap();
    assert_eq!(report.repaired_sectors, 1);
    let out = out.expect("fixed archive path");
    assert_eq!(out.file_name().unwrap(), "fixed.damaged.rar");
    assert_eq!(fs::read(&out).unwrap(), RR);

    // Undamaged archive does not write a fixed file.
    let ok = tmp.path().join("ok.rar");
    fs::write(&ok, RR).unwrap();
    let (out, report) = repair_archive_file(&ok).unwrap();
    assert!(out.is_none());
    assert_eq!(report.repaired_sectors, 0);
}

#[test]
fn repair_without_rr_fails() {
    let err = repair_archive(VOL1).unwrap_err();
    assert!(
        matches!(err, RarError::RecoveryFailed(_)),
        "unexpected: {err}"
    );
}

fn write_vol_set(dir: &Path, files: &[(&str, &[u8])]) {
    for (name, data) in files {
        fs::write(dir.join(name), data).unwrap();
    }
}

#[test]
fn rev_reconstruct_single_missing_and_corrupt() {
    // Existing fixture: 3 data volumes + 1 recovery volume (RecCount=1).
    let tmp = TempDir::new("rev_single");
    let dir = tmp.path();
    write_vol_set(
        dir,
        &[
            ("vol.part1.rar", VOL1),
            ("vol.part3.rar", VOL3),
            ("vol.part1.rev", VOL_REV),
        ],
    );
    let report = reconstruct_rev_path(&dir.join("vol.part1.rar")).unwrap();
    assert_eq!(report.data_count, 3);
    assert_eq!(report.rec_count, 1);
    assert_eq!(report.missing, vec![1]);
    assert_eq!(report.reconstructed, vec![dir.join("vol.part2.rar")]);
    assert_eq!(fs::read(dir.join("vol.part2.rar")).unwrap(), VOL2);

    // Corrupt existing volume is renamed to .bad and reconstructed.
    let tmp = TempDir::new("rev_corrupt");
    let dir = tmp.path();
    let mut corrupt = VOL2.to_vec();
    corrupt[100] ^= 0xFF;
    write_vol_set(
        dir,
        &[
            ("vol.part1.rar", VOL1),
            ("vol.part2.rar", &corrupt),
            ("vol.part3.rar", VOL3),
            ("vol.part1.rev", VOL_REV),
        ],
    );
    let report = reconstruct_rev_path(&dir.join("vol.part1.rev")).unwrap();
    assert_eq!(report.missing, vec![1]);
    assert_eq!(report.renamed_bad, vec![dir.join("vol.part2.rar.bad")]);
    assert_eq!(report.reconstructed, vec![dir.join("vol.part2.rar")]);
    assert_eq!(fs::read(dir.join("vol.part2.rar")).unwrap(), VOL2);
    assert_eq!(fs::read(dir.join("vol.part2.rar.bad")).unwrap(), corrupt);

    // All volumes valid: nothing to do.
    let report = reconstruct_rev_path(&dir.join("vol.part1.rar")).unwrap();
    assert!(report.missing.is_empty());
    assert!(report.reconstructed.is_empty());
}

#[test]
fn rev_reconstruct_two_missing_volumes() {
    // set.part1..5.rar + 2 recovery volumes; lose part2 and part4.
    let tmp = TempDir::new("rev_two");
    let dir = tmp.path();
    write_vol_set(
        dir,
        &[
            ("set.part1.rar", SET1),
            ("set.part3.rar", SET3),
            ("set.part5.rar", SET5),
            ("set.part1.rev", SET_REV1),
            ("set.part2.rev", SET_REV2),
        ],
    );
    let report = reconstruct_rev_path(&dir.join("set.part1.rar")).unwrap();
    assert_eq!(report.data_count, 5);
    assert_eq!(report.rec_count, 2);
    assert_eq!(report.missing, vec![1, 3]);
    assert_eq!(
        report.reconstructed,
        vec![dir.join("set.part2.rar"), dir.join("set.part4.rar")]
    );
    assert_eq!(fs::read(dir.join("set.part2.rar")).unwrap(), SET2);
    assert_eq!(fs::read(dir.join("set.part4.rar")).unwrap(), SET4);

    // Three missing volumes cannot be reconstructed with 2 recovery volumes.
    let tmp = TempDir::new("rev_too_many");
    let dir = tmp.path();
    write_vol_set(
        dir,
        &[
            ("set.part1.rar", SET1),
            ("set.part4.rar", SET4),
            ("set.part1.rev", SET_REV1),
            ("set.part2.rev", SET_REV2),
        ],
    );
    let err = reconstruct_rev_path(&dir.join("set.part1.rar")).unwrap_err();
    assert!(
        matches!(err, RarError::RecoveryFailed(_)),
        "unexpected: {err}"
    );
}

#[test]
fn automatic_extraction_reconstructs_missing_volume_in_memory() {
    let tmp = TempDir::new("rev_auto");
    let dir = tmp.path();
    write_vol_set(
        dir,
        &[
            ("vol.part1.rar", VOL1),
            ("vol.part3.rar", VOL3),
            ("vol.part1.rev", VOL_REV),
        ],
    );
    let set = Rar5VolumeSet::open_path(dir.join("vol.part1.rar"), None).unwrap();
    assert_eq!(set.volumes.len(), 3);
    assert_eq!(set.volumes[1].data, VOL2);
    let dest = dir.join("out");
    let report = set.extract(&dest, &ExtractOptions::default()).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(report.crc_verified, 1);
    let data = fs::read(dest.join("rand.bin")).unwrap();
    assert_eq!(data.len(), 3000);
    assert_eq!(crc32(&data), 0xca9c_85db);
    // Automatic extraction does not create the missing volume on disk.
    assert!(!dir.join("vol.part2.rar").exists());
}

#[test]
fn rev_set_loader_validates_headers() {
    let tmp = TempDir::new("rev_loader");
    let dir = tmp.path();
    write_vol_set(dir, &[("vol.part1.rev", VOL_REV)]);
    let set = load_rev_set(&dir.join("vol.part1.rev")).unwrap().unwrap();
    assert_eq!(set.data_count, 3);
    assert_eq!(set.rec_count, 1);
    assert_eq!(set.data_len, 1500);
    assert_eq!(set.volumes.len(), 3);
    assert_eq!(set.revs.len(), 1);
    assert!(load_rev_set(&dir.join("other.part1.rar"))
        .unwrap()
        .is_none());

    // Corrupt the rev data area: no valid recovery volume remains.
    let mut bad = VOL_REV.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    fs::write(dir.join("bad.part1.rev"), &bad).unwrap();
    let err = load_rev_set(&dir.join("bad.part1.rar")).unwrap_err();
    assert!(
        matches!(err, RarError::RecoveryFailed(_)),
        "unexpected: {err}"
    );
}
