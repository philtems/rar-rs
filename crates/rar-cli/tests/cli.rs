use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rar-core/tests/fixtures")
        .join(name)
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rar-rs-cli-test-{}-{}-{id}",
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

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rar-rs")
}

#[test]
fn cli_extract_test_and_flatten() {
    let tmp = TempDir::new("extract");
    let out = tmp.path().join("out");
    let status = Command::new(bin())
        .args([
            "x",
            fixture("store.rar").to_str().unwrap(),
            out.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        fs::read_to_string(out.join("tree/a.txt")).unwrap(),
        "alpha file\n"
    );
    assert_eq!(fs::read(out.join("tree/big.txt")).unwrap().len(), 2100);

    let output = Command::new(bin())
        .args(["t", fixture("store.rar").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("All OK"), "stdout: {stdout}");
    assert!(stdout.contains("5 BLAKE2sp"), "stdout: {stdout}");

    let flat = tmp.path().join("flat");
    let status = Command::new(bin())
        .args([
            "e",
            fixture("store.rar").to_str().unwrap(),
            flat.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    assert!(flat.join("a.txt").is_file());
    assert!(flat.join("b.bin").is_file());
    assert!(!flat.join("tree").exists());
}

#[test]
fn cli_overwrite_minus_keeps_existing() {
    let tmp = TempDir::new("skip");
    let out = tmp.path().join("out");
    fs::create_dir_all(out.join("tree")).unwrap();
    fs::write(out.join("tree/a.txt"), b"keep me").unwrap();
    let status = Command::new(bin())
        .args([
            "x",
            "-o-",
            fixture("store.rar").to_str().unwrap(),
            out.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        fs::read_to_string(out.join("tree/a.txt")).unwrap(),
        "keep me"
    );
}

#[test]
fn cli_compressed_archive_extracts() {
    let tmp = TempDir::new("compressed");
    let out = tmp.path().join("out");
    let output = Command::new(bin())
        .args([
            "x",
            fixture("basic.rar").to_str().unwrap(),
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(out.join("a.txt")).unwrap(),
        "hello world\n"
    );
    assert_eq!(fs::read(out.join("big.txt")).unwrap().len(), 3300);
}

#[test]
fn cli_test_corrupt_archive_fails() {
    let tmp = TempDir::new("corrupt");
    let data = fs::read(fixture("store.rar")).unwrap();
    let archive = rar_core::Rar5Archive::open(std::io::Cursor::new(data.clone())).unwrap();
    let target = archive
        .files()
        .find(|h| h.file_header().unwrap().name == "tree/sub/b.bin")
        .unwrap();
    let mut corrupted = data;
    corrupted[target.data_offset as usize] ^= 1;
    let bad = tmp.path().join("bad.rar");
    fs::write(&bad, corrupted).unwrap();
    let output = Command::new(bin())
        .args(["t", bad.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("BLAKE2sp mismatch"), "stderr: {stderr}");
}

#[test]
fn cli_extract_m5_and_test_solid_m3() {
    let tmp = TempDir::new("m5");
    let out = tmp.path().join("out");
    let output = Command::new(bin())
        .args([
            "x",
            found_fixture("m5.rar").to_str().unwrap(),
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(out.join("src/code.bin")).unwrap().len(), 100_000);
    assert_eq!(fs::read(out.join("src/audio.raw")).unwrap().len(), 80_000);
    // Filtered files match the reference content captured in the m5 archive
    // (verified by BLAKE2sp in rar-core tests); compare against solid archive
    // extraction through the CLI.
    let solid_out = tmp.path().join("solid");
    let output = Command::new(bin())
        .args([
            "x",
            found_fixture("solid_m3.rar").to_str().unwrap(),
            solid_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    for name in [
        "big_text.txt",
        "dup_text.txt",
        "pattern.bin",
        "runs.bin",
        "audio.raw",
        "code.bin",
    ] {
        assert_eq!(
            fs::read(out.join("src").join(name)).unwrap(),
            fs::read(solid_out.join("src").join(name)).unwrap(),
            "{name} differs between m5 and solid m3 archives"
        );
    }

    let output = Command::new(bin())
        .args(["t", found_fixture("solid_m3.rar").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("6 CRC"), "stdout: {stdout}");
}

fn found_fixture(name: &str) -> PathBuf {
    fixture(name)
}

#[test]
fn cli_encrypted_extract_and_wrong_password() {
    let tmp = TempDir::new("enc");
    let out = tmp.path().join("out");
    let output = Command::new(bin())
        .args([
            "x",
            "-psecret",
            fixture("enchead_htb.rar").to_str().unwrap(),
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(out.join("src/a.txt")).unwrap(),
        "alpha secret file\n"
    );
    assert_eq!(fs::read(out.join("src/big.txt")).unwrap().len(), 4400);
    assert_eq!(fs::read(out.join("src/sub/b.bin")).unwrap().len(), 5000);

    // Wrong password fails cleanly.
    let bad = tmp.path().join("bad");
    let output = Command::new(bin())
        .args([
            "x",
            "-pwrong",
            fixture("enchead_htb.rar").to_str().unwrap(),
            bad.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("wrong password"), "stderr: {stderr}");

    // No password fails with a clear message.
    let output = Command::new(bin())
        .args(["t", fixture("enchead_htb.rar").to_str().unwrap(), "-idq"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("password required"), "stderr: {stderr}");
}

#[test]
fn cli_list_encrypted_headers_and_comment() {
    let output = Command::new(bin())
        .args([
            "lt",
            "-psecret",
            fixture("enchead_crc.rar").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("src/big.txt"), "stdout: {stdout}");
    assert!(stdout.contains("encrypted headers"), "stdout: {stdout}");
    assert!(stdout.contains("Encryption: AES-256"), "stdout: {stdout}");

    let output = Command::new(bin())
        .args([
            "lt",
            "-psecret",
            fixture("enchead_comment.rar").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Comment: encrypted comment line"),
        "stdout: {stdout}"
    );
}

#[test]
fn cli_split_volumes_discovery_and_extract() {
    let tmp = TempDir::new("split");
    let out = tmp.path().join("unenc");
    let output = Command::new(bin())
        .args([
            "x",
            fixture("vol.part1.rar").to_str().unwrap(),
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(out.join("rand.bin")).unwrap().len(), 3000);

    let out = tmp.path().join("hp");
    let output = Command::new(bin())
        .args([
            "x",
            "-psecret",
            "-idq",
            fixture("sp_hp.part1.rar").to_str().unwrap(),
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(out.join("src/rand.bin")).unwrap().len(), 6000);
    assert_eq!(fs::read(out.join("src/rand2.bin")).unwrap().len(), 3000);
}

#[test]
fn cli_repair_rr_and_reconstruct_rev() {
    let tmp = TempDir::new("recovery");
    // Repair a damaged RR archive.
    let damaged = tmp.path().join("damaged.rar");
    let mut bytes = fs::read(fixture("rr_multi.rar")).unwrap();
    bytes[100] ^= 0x01;
    bytes[4 * 858 + 17] ^= 0x80;
    fs::write(&damaged, &bytes).unwrap();
    let output = Command::new(bin())
        .args(["r", damaged.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("2 repaired"), "stdout: {stdout}");
    let fixed = tmp.path().join("fixed.damaged.rar");
    assert_eq!(
        fs::read(&fixed).unwrap(),
        fs::read(fixture("rr_multi.rar")).unwrap()
    );

    // Reconstruct missing volume via rc.
    let dir = tmp.path().join("vols");
    fs::create_dir_all(&dir).unwrap();
    for name in ["vol.part1.rar", "vol.part3.rar", "vol.part1.rev"] {
        fs::copy(fixture(name), dir.join(name)).unwrap();
    }
    let output = Command::new(bin())
        .args(["rc", dir.join("vol.part1.rar").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(dir.join("vol.part2.rar")).unwrap(),
        fs::read(fixture("vol.part2.rar")).unwrap()
    );

    // Automatic extraction with a missing volume and .rev present.
    let dir2 = tmp.path().join("auto");
    fs::create_dir_all(&dir2).unwrap();
    for name in ["vol.part1.rar", "vol.part3.rar", "vol.part1.rev"] {
        fs::copy(fixture(name), dir2.join(name)).unwrap();
    }
    let out = tmp.path().join("auto-out");
    let output = Command::new(bin())
        .args([
            "x",
            "-idq",
            dir2.join("vol.part1.rar").to_str().unwrap(),
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(out.join("rand.bin")).unwrap().len(), 3000);
    assert!(!dir2.join("vol.part2.rar").exists());
}

#[test]
fn cli_add_store_compress_solid_and_extract() {
    let tmp = TempDir::new("add");
    let dir = tmp.path();
    fs::create_dir_all(dir.join("src/sub")).unwrap();
    fs::write(dir.join("src/a.txt"), b"alpha file\n").unwrap();
    fs::write(
        dir.join("src/big.txt"),
        "The quick brown fox jumps over the lazy dog 0123456789\n".repeat(80),
    )
    .unwrap();
    let b: Vec<u8> = (0..5000u32).map(|i| (i * 37 % 256) as u8).collect();
    fs::write(dir.join("src/sub/b.bin"), b).unwrap();

    for (name, extra) in [
        ("store.rar", vec!["-m0"]),
        ("comp.rar", vec!["-m3"]),
        ("solid.rar", vec!["-m3", "-s", "-ds"]),
        ("dict.rar", vec!["-m3", "-md16m"]),
    ] {
        let mut args = vec!["a"];
        args.extend(extra);
        args.extend(["-idq", name, "src"]);
        let output = Command::new(bin())
            .current_dir(dir)
            .args(&args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name} stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let output = Command::new(bin())
            .current_dir(dir)
            .args(["t", "-idq", name])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name} t stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let out = format!("out-{name}");
        let output = Command::new(bin())
            .current_dir(dir)
            .args(["x", "-idq", name, &out])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name} x stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read(dir.join(&out).join("src/a.txt")).unwrap(),
            fs::read(dir.join("src/a.txt")).unwrap()
        );
        assert_eq!(
            fs::read(dir.join(&out).join("src/big.txt")).unwrap(),
            fs::read(dir.join("src/big.txt")).unwrap()
        );
        assert_eq!(
            fs::read(dir.join(&out).join("src/sub/b.bin")).unwrap(),
            fs::read(dir.join("src/sub/b.bin")).unwrap()
        );
    }
    let store_len = fs::metadata(dir.join("store.rar")).unwrap().len();
    let comp_len = fs::metadata(dir.join("comp.rar")).unwrap().len();
    assert!(
        comp_len < store_len / 2,
        "comp={comp_len} store={store_len}"
    );
    let lt = Command::new(bin())
        .current_dir(dir)
        .args(["lt", "dict.rar"])
        .output()
        .unwrap();
    assert!(lt.status.success());
    let lt_out = String::from_utf8_lossy(&lt.stdout);
    assert!(lt_out.contains("-md=16m"), "{lt_out}");
}

#[test]
fn cli_add_volumes_rev_rr_and_encryption() {
    let tmp = TempDir::new("add_adv");
    let dir = tmp.path();
    let data: Vec<u8> = (0..3500u32).map(|i| ((i * 73 + 11) % 256) as u8).collect();
    fs::write(dir.join("data.bin"), &data).unwrap();

    // Multi-volume + .rev.
    let output = Command::new(bin())
        .current_dir(dir)
        .args(["a", "-m0", "-v1000b", "-rv1", "-idq", "set.rar", "data.bin"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.join("set.part1.rar").is_file());
    assert!(dir.join("set.part2.rar").is_file());
    assert!(dir.join("set.part1.rev").is_file());
    let part2 = fs::read(dir.join("set.part2.rar")).unwrap();
    fs::remove_file(dir.join("set.part2.rar")).unwrap();
    let output = Command::new(bin())
        .current_dir(dir)
        .args(["rc", "set.part1.rar"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(dir.join("set.part2.rar")).unwrap(), part2);
    let output = Command::new(bin())
        .current_dir(dir)
        .args(["x", "-idq", "set.part1.rar", "out-set"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(fs::read(dir.join("out-set/data.bin")).unwrap(), data);

    // RR creation + repair.
    let output = Command::new(bin())
        .current_dir(dir)
        .args(["a", "-m3", "-rr10", "-idq", "rr.rar", "data.bin"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let mut damaged = fs::read(dir.join("rr.rar")).unwrap();
    damaged[100] ^= 0x55;
    fs::write(dir.join("damaged.rar"), &damaged).unwrap();
    let output = Command::new(bin())
        .current_dir(dir)
        .args(["r", "damaged.rar"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(dir.join("fixed.damaged.rar")).unwrap(),
        fs::read(dir.join("rr.rar")).unwrap()
    );

    // Encryption -p and -hp.
    for (name, switch) in [("enc.rar", "-psecret"), ("hp.rar", "-hpsecret")] {
        let output = Command::new(bin())
            .current_dir(dir)
            .args(["a", "-m3", switch, "-idq", name, "data.bin"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name} stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let out = format!("out-{name}");
        let output = Command::new(bin())
            .current_dir(dir)
            .args(["x", "-psecret", "-idq", name, &out])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name} x stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(fs::read(dir.join(&out).join("data.bin")).unwrap(), data);
        let output = Command::new(bin())
            .current_dir(dir)
            .args(["x", "-pwrong", "-idq", name, "bad"])
            .output()
            .unwrap();
        assert!(!output.status.success());
    }
    let output = Command::new(bin())
        .current_dir(dir)
        .args(["lt", "-psecret", "hp.rar"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("data.bin"), "stdout: {stdout}");
    assert!(stdout.contains("encrypted headers"), "stdout: {stdout}");
}

#[test]
fn cli_rar4_and_rar13_extract_list_repair_rev() {
    let tmp = TempDir::new("rar4");
    let dir = tmp.path();

    // Stored RAR4 extraction + list.
    let out = dir.join("store");
    let output = Command::new(bin())
        .args([
            "x",
            "-idq",
            fixture("rar4_store.rar").to_str().unwrap(),
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"hello rar4 world\n");
    let output = Command::new(bin())
        .args(["l", fixture("rar4_store.rar").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("a.txt") && stdout.contains("dir/b.bin"),
        "stdout: {stdout}"
    );

    // RAR 2.9 compressed + solid.
    for (name, file) in [
        ("rar4_lz_match.rar", "lzmatch.txt"),
        ("rar4_solid.rar", "b.txt"),
    ] {
        let out = dir.join(name);
        let output = Command::new(bin())
            .args([
                "x",
                "-idq",
                fixture(name).to_str().unwrap(),
                out.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(out.join(file).is_file());
    }

    // AES-128 encrypted file and encrypted headers.
    for name in ["rar4_enc.rar", "rar4_enchead.rar"] {
        let out = dir.join(name);
        let output = Command::new(bin())
            .args([
                "x",
                "-psecret",
                "-idq",
                fixture(name).to_str().unwrap(),
                out.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read(out.join("secret.txt")).unwrap(),
            b"encrypted rar4 content\n"
        );
    }

    // RR4 repair.
    let damaged = dir.join("damaged-rar4.rar");
    let mut bytes = fs::read(fixture("rar4_rr.rar")).unwrap();
    bytes[100] ^= 0x55;
    fs::write(&damaged, &bytes).unwrap();
    let output = Command::new(bin())
        .args(["r", damaged.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(dir.join("fixed.damaged-rar4.rar")).unwrap(),
        fs::read(fixture("rar4_rr.rar")).unwrap()
    );

    // RAR4 .rev reconstruction + automatic extraction.
    let revdir = dir.join("rev");
    fs::create_dir_all(&revdir).unwrap();
    fs::copy(
        fixture("rar4_split.part1.rar"),
        revdir.join("rar4_split.part1.rar"),
    )
    .unwrap();
    fs::copy(
        fixture("rar4_split.part2_1_1.rev"),
        revdir.join("rar4_split.part2_1_1.rev"),
    )
    .unwrap();
    let output = Command::new(bin())
        .args(["rc", revdir.join("rar4_split.part1.rar").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(revdir.join("rar4_split.part2.rar")).unwrap(),
        fs::read(fixture("rar4_split.part2.rar")).unwrap()
    );
    fs::remove_file(revdir.join("rar4_split.part2.rar")).unwrap();
    let out = dir.join("auto");
    let output = Command::new(bin())
        .args([
            "x",
            "-idq",
            revdir.join("rar4_split.part1.rar").to_str().unwrap(),
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(out.join("rand.bin")).unwrap().len(), 3000);

    // RAR 1.3/1.4 stored.
    let out = dir.join("rar13");
    let output = Command::new(bin())
        .args([
            "x",
            "-idq",
            fixture("rar13.rar").to_str().unwrap(),
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"hello rar13 world\n");
}

#[test]
fn cli_m7_comment_print_delete_update_lock_rr_rv() {
    let tmp = TempDir::new("m7");
    let dir = tmp.path();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/a.txt"), b"alpha\n").unwrap();
    fs::write(dir.join("src/b.txt"), b"beta\n").unwrap();
    fs::write(dir.join("cmt.txt"), b"comment from file\n").unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };

    // a -z, c, cw, p, v/i aliases.
    let out = run(&["a", "-m3", "-zcmt.txt", "-idq", "arc.rar", "src"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["lt", "arc.rar"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("comment from file"));
    let out = run(&["c", "arc.rar", "new comment"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["cw", "arc.rar"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "new comment");
    let out = run(&["p", "arc.rar", "src/a.txt"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"alpha\n");
    let out = run(&["v", "arc.rar"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("src/a.txt"));
    let out = run(&["i", "arc.rar"]);
    assert!(out.status.success());

    // d delete.
    let out = run(&["d", "arc.rar", "src/b.txt"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["l", "arc.rar"]);
    let list = String::from_utf8_lossy(&out.stdout);
    assert!(!list.contains("src/b.txt") && list.contains("src/a.txt"));

    // u update, f freshen, m move.
    fs::write(dir.join("src/a.txt"), b"alpha updated\n").unwrap();
    fs::write(dir.join("src/c.txt"), b"gamma\n").unwrap();
    let out = run(&["u", "-m3", "-idq", "arc.rar", "src"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["p", "arc.rar", "src/a.txt"]);
    assert_eq!(out.stdout, b"alpha updated\n");
    let out = run(&["p", "arc.rar", "src/c.txt"]);
    assert_eq!(out.stdout, b"gamma\n");

    fs::write(dir.join("src/a.txt"), b"alpha freshened\n").unwrap();
    let future = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    let f = fs::File::options()
        .write(true)
        .open(dir.join("src/a.txt"))
        .unwrap();
    f.set_modified(future).unwrap();
    fs::write(dir.join("src/new.txt"), b"new\n").unwrap();
    let out = run(&["f", "-m3", "-idq", "arc.rar", "src"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["p", "arc.rar", "src/a.txt"]);
    assert_eq!(out.stdout, b"alpha freshened\n");
    let out = run(&["p", "arc.rar", "src/new.txt"]);
    assert!(!out.status.success(), "freshen must not add new files");

    fs::write(dir.join("move.txt"), b"moved\n").unwrap();
    let out = run(&["m", "-m3", "-idq", "arc.rar", "move.txt"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dir.join("move.txt").exists());
    let out = run(&["p", "arc.rar", "move.txt"]);
    assert_eq!(out.stdout, b"moved\n");

    // k lock + exit code 4 on modification.
    let out = run(&["k", "arc.rar"]);
    assert!(out.status.success());
    let out = run(&["d", "arc.rar", "src/a.txt"]);
    assert_eq!(out.status.code(), Some(4));

    // rr + repair.
    let out = run(&["a", "-m3", "-idq", "rr.rar", "src"]);
    assert!(out.status.success());
    let out = run(&["rr10", "rr.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut damaged = fs::read(dir.join("rr.rar")).unwrap();
    damaged[100] ^= 0x55;
    fs::write(dir.join("dmg.rar"), &damaged).unwrap();
    let out = run(&["r", "dmg.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(dir.join("fixed.dmg.rar")).unwrap(),
        fs::read(dir.join("rr.rar")).unwrap()
    );

    // rv + rc.
    let data: Vec<u8> = (0..3500u32).map(|i| ((i * 73 + 11) % 256) as u8).collect();
    fs::write(dir.join("big.bin"), &data).unwrap();
    let out = run(&["a", "-m0", "-v1000b", "-idq", "set.rar", "big.bin"]);
    assert!(out.status.success());
    let out = run(&["rv1", "set.part1.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.join("set.part1.rev").is_file());
    let part2 = fs::read(dir.join("set.part2.rar")).unwrap();
    fs::remove_file(dir.join("set.part2.rar")).unwrap();
    let out = run(&["rc", "set.part1.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(dir.join("set.part2.rar")).unwrap(), part2);
}

#[test]
fn cli_encoder_filters_roundtrip_and_mc_switches() {
    let tmp = TempDir::new("encfilter");
    let dir = tmp.path();
    // Multi-channel periodic data (auto/explicit Delta).
    let pattern: Vec<u8> = (0..30000u32)
        .flat_map(|i| {
            let v = (i * 7) as u8;
            [
                v,
                v.wrapping_add(40),
                v.wrapping_add(80),
                v.wrapping_add(120),
            ]
        })
        .collect();
    fs::write(dir.join("pattern.bin"), &pattern).unwrap();
    // x86-like stream with E8/E9 opcodes.
    let mut x86 = Vec::new();
    let mut seed = 0x1357_9BDFu32;
    for i in 0..4000u32 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        if i % 3 == 0 {
            x86.push(if i % 2 == 0 { 0xE8 } else { 0xE9 });
            x86.extend_from_slice(&((seed as i32) % 0x1000).to_le_bytes());
        } else {
            x86.push(seed as u8);
        }
    }
    fs::write(dir.join("fake.exe"), &x86).unwrap();
    // ARM-like words.
    let mut arm = vec![0u8; 12000];
    for (i, w) in arm.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        w[0] = i as u8;
        w[1] = (i >> 8) as u8;
        w[2] = 0x40;
        w[3] = 0xEB;
    }
    fs::write(dir.join("arm.bin"), &arm).unwrap();
    // Minimal WAV with 16-bit stereo samples.
    let mut wav = Vec::new();
    let samples: Vec<u8> = (0..2000u32)
        .flat_map(|i| ((i * 19) as u16).to_le_bytes())
        .collect();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + samples.len() as u32).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&44100u32.to_le_bytes());
    wav.extend_from_slice(&176400u32.to_le_bytes());
    wav.extend_from_slice(&4u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&(samples.len() as u32).to_le_bytes());
    wav.extend_from_slice(&samples);
    fs::write(dir.join("samples.wav"), &wav).unwrap();

    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };

    for (archive, switches) in [
        ("auto.rar", vec!["-m5", "-s"]),
        ("nofilter.rar", vec!["-m5", "-mc-"]),
        ("delta.rar", vec!["-m5", "-mc4d+"]),
        ("x86only.rar", vec!["-m5", "-mce+"]),
    ] {
        let mut args = vec!["a"];
        args.extend(switches);
        args.extend([
            "-idq",
            archive,
            "pattern.bin",
            "fake.exe",
            "arm.bin",
            "samples.wav",
        ]);
        let out = run(&args);
        assert!(
            out.status.success(),
            "{archive}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = run(&["t", archive]);
        assert!(
            out.status.success(),
            "{archive}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // `p` reads each file through the filter decoder.
        for (name, expect) in [
            ("pattern.bin", &pattern),
            ("fake.exe", &x86),
            ("arm.bin", &arm),
            ("samples.wav", &wav),
        ] {
            let out = run(&["p", archive, name]);
            assert!(
                out.status.success(),
                "{archive}/{name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(&out.stdout, expect, "{archive}/{name}");
        }
    }
}

#[test]
fn cli_legacy_encrypted_fixtures() {
    for (name, password) in [
        ("rar13_enc.rar", "secret"),
        ("rar15_enc_store.rar", "secret"),
        ("rar15_enc_lz.rar", "secret"),
        ("rar15_enc_solid.rar", "secret"),
        ("rar20_enc_store.rar", "secret"),
        ("rar20_enc_lz.rar", "secret"),
        ("rar20_enc_audio.rar", "secret"),
        ("rar20_enc_solid.rar", "secret"),
    ] {
        let out = Command::new(bin())
            .args([
                "t",
                &format!("-p{password}"),
                fixture(name).to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = Command::new(bin())
            .args(["t", fixture(name).to_str().unwrap()])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{name} without password must fail");
    }
}

#[test]
fn cli_encoded_services_qo_cmt_rr_and_encrypted_fixture() {
    let tmp = TempDir::new("services");
    let dir = tmp.path();
    fs::write(dir.join("a.txt"), b"alpha service\n").unwrap();
    let b: Vec<u8> = (0..300u32).map(|i| (i * 17) as u8).collect();
    fs::write(dir.join("b.bin"), &b).unwrap();
    fs::write(dir.join("cmt.txt"), b"cli encrypted services comment\n").unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };

    // -hp encrypts CMT/QO data and all headers; RR data stays clear (rar 7.30).
    let out = run(&[
        "a",
        "-m0",
        "-hpsecret",
        "-zcmt.txt",
        "-rr3",
        "-qo+",
        "-idq",
        "arc.rar",
        "a.txt",
        "b.bin",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["lt", "-psecret", "arc.rar"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for needle in [
        "Comment: cli encrypted services comment",
        "Quick open offset",
        "Recovery offset",
        "Name: CMT",
        "Name: QO",
        "Name: RR",
        "QO[0]: crc=ok",
        "QO[1]: crc=ok",
        "encrypted headers",
    ] {
        assert!(stdout.contains(needle), "missing {needle:?} in {stdout}");
    }
    let out = run(&["t", "arc.rar"]);
    assert!(!out.status.success(), "encrypted headers need password");
    let out = run(&["t", "-psecret", "arc.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["x", "-psecret", "-idq", "arc.rar", "out"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(dir.join("out/a.txt")).unwrap(), b"alpha service\n");
    assert_eq!(fs::read(dir.join("out/b.bin")).unwrap(), b);

    // -qo- suppresses QO and its locator.
    let out = run(&["a", "-m0", "-qo-", "-idq", "noqo.rar", "a.txt"]);
    assert!(out.status.success());
    let out = run(&["lt", "noqo.rar"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("Name: QO"), "{stdout}");
    assert!(!stdout.contains("QO["), "{stdout}");
    assert!(!stdout.contains("Quick open offset"), "{stdout}");

    // With -p only, services remain readable without a password.
    let out = run(&[
        "a",
        "-m0",
        "-psecret",
        "-zcmt.txt",
        "-qo+",
        "-idq",
        "p.rar",
        "a.txt",
        "b.bin",
    ]);
    assert!(out.status.success());
    let out = run(&["lt", "p.rar"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Comment: cli encrypted services comment"),
        "{stdout}"
    );
    assert!(stdout.contains("QO[0]: crc=ok"), "{stdout}");
    assert!(stdout.contains("Encryption: AES-256"), "{stdout}");

    // Real RAR 7.30 -hp archive with encrypted CMT/QO data and clear RR data.
    let out = Command::new(bin())
        .current_dir(dir)
        .args([
            "lt",
            "-psecret",
            fixture("rar5_hp_services.rar").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for needle in [
        "Comment: fixture encrypted services comment",
        "Name: QO",
        "Name: RR",
        "QO[0]: crc=ok",
        "QO[1]: crc=ok",
        "Quick open offset",
        "Recovery offset",
    ] {
        assert!(stdout.contains(needle), "missing {needle:?} in {stdout}");
    }
    let out = Command::new(bin())
        .current_dir(dir)
        .args([
            "x",
            "-psecret",
            "-idq",
            fixture("rar5_hp_services.rar").to_str().unwrap(),
            "realout",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(dir.join("realout/a.txt")).unwrap(),
        b"hello services\n"
    );
    assert_eq!(
        fs::read(dir.join("realout/b.bin")).unwrap(),
        (0..300u32).map(|i| (i * 17) as u8).collect::<Vec<_>>()
    );
}

#[test]
fn cli_rar4_create_store_comment_and_volumes() {
    let tmp = TempDir::new("rar4_create");
    let dir = tmp.path();
    fs::create_dir_all(dir.join("src/sub/empty")).unwrap();
    fs::write(dir.join("src/a.txt"), b"hello cli rar4\n").unwrap();
    let data: Vec<u8> = (0..3000u32).map(|i| ((i * 73 + 19) % 256) as u8).collect();
    fs::write(dir.join("b.bin"), &data).unwrap();
    fs::write(dir.join("cmt.txt"), b"rar4 cli comment\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("a.txt", dir.join("src/link")).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };

    // Explicit -m0 stores members.
    let out = run(&[
        "a",
        "-ma4",
        "-m0",
        "-zcmt.txt",
        "-idq",
        "single.rar",
        "src",
        "b.bin",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["lt", "single.rar"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Archive RAR4"), "{stdout}");
    assert!(stdout.contains("rar4 cli comment"), "{stdout}");
    assert!(stdout.contains("src/a.txt"), "{stdout}");
    assert!(stdout.contains("method=0x30"), "{stdout}");
    let out = run(&["cw", "single.rar"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "rar4 cli comment");
    let out = run(&["t", "-idq", "single.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["x", "-idq", "single.rar", "out"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(dir.join("out/src/a.txt")).unwrap(),
        b"hello cli rar4\n"
    );
    assert_eq!(fs::read(dir.join("out/b.bin")).unwrap(), data);
    #[cfg(unix)]
    assert_eq!(
        fs::read_link(dir.join("out/src/link")).unwrap(),
        PathBuf::from("a.txt")
    );

    // Multi-volume creation and extraction from part1.
    let out = run(&[
        "a", "-ma4", "-m0", "-v2k", "-idq", "vol.rar", "src", "b.bin",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.join("vol.part1.rar").is_file());
    assert!(dir.join("vol.part2.rar").is_file());
    let part1 = fs::metadata(dir.join("vol.part1.rar")).unwrap().len();
    let part2 = fs::metadata(dir.join("vol.part2.rar")).unwrap().len();
    assert!(part1 <= 2048 && part2 <= 2048, "{part1} {part2}");
    let out = run(&["t", "-idq", "vol.part1.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["x", "-idq", "vol.part1.rar", "outv"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(dir.join("outv/src/a.txt")).unwrap(),
        b"hello cli rar4\n"
    );
    assert_eq!(fs::read(dir.join("outv/b.bin")).unwrap(), data);
}

#[test]
fn cli_rar4_encryption_p_and_hp() {
    let tmp = TempDir::new("rar4_enc");
    let dir = tmp.path();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/a.txt"), b"cli encrypted rar4\n").unwrap();
    let data: Vec<u8> = (0..500u32).map(|i| ((i * 37) % 256) as u8).collect();
    fs::write(dir.join("b.bin"), &data).unwrap();
    fs::write(dir.join("cmt.txt"), b"cli rar4 encrypted comment\n").unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };

    for (name, switch, headers_encrypted) in
        [("p.rar", "-psecret", false), ("hp.rar", "-hpsecret", true)]
    {
        let out = run(&[
            "a",
            "-ma4",
            "-m0",
            switch,
            "-zcmt.txt",
            "-idq",
            name,
            "src",
            "b.bin",
        ]);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = run(&["lt", "-psecret", name]);
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("cli rar4 encrypted comment"), "{stdout}");
        assert!(stdout.contains("Flags: encrypted"), "{stdout}");
        if headers_encrypted {
            assert!(stdout.contains("encrypted headers"), "{stdout}");
        }
        let out = run(&["cw", "-psecret", name]);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "cli rar4 encrypted comment"
        );
        let out = run(&["t", "-psecret", "-idq", name]);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let dest = format!("out-{name}");
        let out = run(&["x", "-psecret", "-idq", name, &dest]);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read(dir.join(&dest).join("src/a.txt")).unwrap(),
            b"cli encrypted rar4\n"
        );
        assert_eq!(fs::read(dir.join(&dest).join("b.bin")).unwrap(), data);

        let out = run(&["t", "-idq", name]);
        assert!(!out.status.success(), "{name} without password must fail");
        let out = run(&["t", "-pwrong", "-idq", name]);
        assert!(
            !out.status.success(),
            "{name} with wrong password must fail"
        );
    }
}

#[test]
fn cli_rar4_compression_and_solid() {
    let tmp = TempDir::new("rar4_comp");
    let dir = tmp.path();
    let text = "The quick brown fox jumps over the lazy dog 0123456789\n".repeat(200);
    let bin_data: Vec<u8> = (0..5000u32).map(|i| ((i * 37) % 251) as u8).collect();
    let mut seed = 0x1234_5678u32;
    let mut rand = Vec::new();
    for _ in 0..2000 {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        rand.push((seed >> 24) as u8);
    }
    fs::write(dir.join("text.txt"), text.as_bytes()).unwrap();
    fs::write(dir.join("bin.bin"), &bin_data).unwrap();
    fs::write(dir.join("rand.bin"), &rand).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };

    for (name, level) in [("m1.rar", 1), ("m3.rar", 3), ("m5.rar", 5)] {
        let method = format!("-m{level}");
        let out = run(&[
            "a", "-ma4", &method, "-idq", name, "text.txt", "bin.bin", "rand.bin",
        ]);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = run(&["lt", name]);
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let expected = format!("method=0x{:02x}", 0x30 + level);
        assert_eq!(stdout.matches(&expected).count(), 2, "{stdout}");
        assert!(stdout.contains("method=0x30"), "{stdout}");
        let out = run(&["t", "-idq", name]);
        assert!(out.status.success(), "{name}");
        let dest = format!("out-{name}");
        let out = run(&["x", "-idq", name, &dest]);
        assert!(out.status.success(), "{name}");
        assert_eq!(
            fs::read(dir.join(&dest).join("text.txt")).unwrap(),
            text.as_bytes()
        );
        assert_eq!(fs::read(dir.join(&dest).join("bin.bin")).unwrap(), bin_data);
        assert_eq!(fs::read(dir.join(&dest).join("rand.bin")).unwrap(), rand);
    }

    // Solid archive: sorting + solid flags + extraction.
    let out = run(&[
        "a",
        "-ma4",
        "-m3",
        "-s",
        "-idq",
        "solid.rar",
        "text.txt",
        "bin.bin",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["lt", "solid.rar"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Flags: solid"), "{stdout}");
    let out = run(&["t", "-idq", "solid.rar"]);
    assert!(out.status.success());
    let out = run(&["x", "-idq", "solid.rar", "out-solid"]);
    assert!(out.status.success());
    assert_eq!(fs::read(dir.join("out-solid/bin.bin")).unwrap(), bin_data);
    assert_eq!(
        fs::read(dir.join("out-solid/text.txt")).unwrap(),
        text.as_bytes()
    );
}

#[test]
fn cli_rar4_filters_and_mc_switches() {
    let tmp = TempDir::new("rar4_filters");
    let dir = tmp.path();
    let mut smooth = Vec::new();
    for i in 0..4000u32 {
        for c in 0..4u32 {
            smooth.push((i * 3 + c * 17 + i / 10) as u8);
        }
    }
    fs::write(dir.join("pattern.bin"), &smooth).unwrap();
    let mut x86 = b"MZ".to_vec();
    x86.extend_from_slice(&[0u8; 58]);
    x86.extend_from_slice(&64u32.to_le_bytes());
    x86.extend_from_slice(b"PE\0\0");
    for i in 0..1200u32 {
        x86.push(((i * 31) & 0xFF) as u8);
        x86.push(0xE8);
        x86.extend_from_slice(&(0x0040_1000u32 + i * 9).to_le_bytes());
        x86.push(0xE9);
        x86.extend_from_slice(&(0x0040_2000u32 + i * 13).to_le_bytes());
    }
    fs::write(dir.join("fake.exe"), &x86).unwrap();
    let samples: Vec<u8> = (0..5000u32).map(|i| ((i * 11) & 0xFF) as u8).collect();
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
    fs::write(dir.join("samples.wav"), &wav).unwrap();
    let (w, h) = (24usize, 12usize);
    let pix_len = w * h * 3;
    let mut bmp = Vec::new();
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&((54 + pix_len) as u32).to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&54u32.to_le_bytes());
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&(w as i32).to_le_bytes());
    bmp.extend_from_slice(&(h as i32).to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&24u16.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&(pix_len as u32).to_le_bytes());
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
    fs::write(dir.join("img.bmp"), &bmp).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };

    for (archive, switches) in [
        ("auto.rar", vec!["-m3"]),
        ("nofilter.rar", vec!["-m3", "-mc-"]),
        ("delta.rar", vec!["-m3", "-mc4d+"]),
        ("exec.rar", vec!["-m3", "-mce+"]),
        ("solid.rar", vec!["-m3", "-s"]),
    ] {
        let mut args = vec!["a", "-ma4"];
        args.extend(switches);
        args.extend([
            "-idq",
            archive,
            "pattern.bin",
            "fake.exe",
            "samples.wav",
            "img.bmp",
        ]);
        let out = run(&args);
        assert!(
            out.status.success(),
            "{archive}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = run(&["t", "-idq", archive]);
        assert!(
            out.status.success(),
            "{archive}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let dest = format!("out-{archive}");
        let out = run(&["x", "-idq", archive, &dest]);
        assert!(
            out.status.success(),
            "{archive}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        for name in ["pattern.bin", "fake.exe", "samples.wav", "img.bmp"] {
            assert_eq!(
                fs::read(dir.join(&dest).join(name)).unwrap(),
                fs::read(dir.join(name)).unwrap(),
                "{archive}/{name}"
            );
        }
    }
}

#[test]
fn cli_rar4_recovery_rr_and_rev() {
    let tmp = TempDir::new("rar4_recovery");
    let dir = tmp.path();
    let data: Vec<u8> = (0..4000u32).map(|i| ((i * 37 + 5) % 256) as u8).collect();
    fs::write(dir.join("a.bin"), &data).unwrap();
    fs::write(dir.join("b.txt"), b"tail\n").unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };

    // RR creation, repair and in-place rr command.
    let out = run(&[
        "a", "-ma4", "-m0", "-rr2", "-idq", "rr.rar", "a.bin", "b.txt",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut damaged = fs::read(dir.join("rr.rar")).unwrap();
    damaged[100] ^= 0x55;
    fs::write(dir.join("dmg.rar"), &damaged).unwrap();
    let out = run(&["r", "dmg.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(dir.join("fixed.dmg.rar")).unwrap(),
        fs::read(dir.join("rr.rar")).unwrap()
    );
    let out = run(&["t", "-idq", "rr.rar"]);
    assert!(out.status.success());

    let out = run(&["a", "-ma4", "-m0", "-idq", "ip.rar", "a.bin"]);
    assert!(out.status.success());
    let out = run(&["rr2", "ip.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut damaged = fs::read(dir.join("ip.rar")).unwrap();
    damaged[90] ^= 0x22;
    fs::write(dir.join("ipdmg.rar"), &damaged).unwrap();
    let out = run(&["r", "ipdmg.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(dir.join("fixed.ipdmg.rar")).unwrap(),
        fs::read(dir.join("ip.rar")).unwrap()
    );

    // Multi-volume with `.rev`, rc reconstruction, and in-place rv command.
    let out = run(&[
        "a", "-ma4", "-m0", "-v1500b", "-rv1", "-idq", "vol.rar", "a.bin", "b.txt",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let part1 = dir.join("vol.part1.rar");
    assert!(part1.is_file());
    let rev_path = {
        let mut found = None;
        for ent in fs::read_dir(dir).unwrap().flatten() {
            let n = ent.file_name().to_string_lossy().into_owned();
            if n.starts_with("vol.part") && n.ends_with(".rev") {
                found = Some(ent.path());
            }
        }
        found.expect("vol .rev")
    };
    let part2 = dir.join("vol.part2.rar");
    let original_part2 = fs::read(&part2).unwrap();
    fs::remove_file(&part2).unwrap();
    let out = run(&["rc", "vol.part1.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&part2).unwrap(), original_part2);
    let out = run(&["x", "-idq", "vol.part1.rar", "out-vol"]);
    assert!(out.status.success());
    assert_eq!(fs::read(dir.join("out-vol/a.bin")).unwrap(), data);
    assert!(rev_path.is_file());

    // rv command on a multi-volume archive created without -rv.
    let out = run(&[
        "a", "-ma4", "-m0", "-v1500b", "-idq", "vol2.rar", "a.bin", "b.txt",
    ]);
    assert!(out.status.success());
    let out = run(&["rv1", "vol2.part1.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(fs::read_dir(dir).unwrap().flatten().any(|e| e
        .file_name()
        .to_string_lossy()
        .starts_with("vol2.part")
        && e.file_name().to_string_lossy().ends_with(".rev")));
}

#[test]
fn cli_rar4_operations_comment_delete_rr_update() {
    let tmp = TempDir::new("rar4_ops");
    let dir = tmp.path();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/a.txt"), b"alpha\n").unwrap();
    fs::write(dir.join("src/b.txt"), b"beta\n").unwrap();
    fs::write(dir.join("cmt.txt"), b"old comment\n").unwrap();
    let big: Vec<u8> = (0..3000u32).map(|i| ((i * 37 + 11) % 256) as u8).collect();
    fs::write(dir.join("big.bin"), &big).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };

    // Encrypted-header comment insertion via `c`, replacement, readback via `cw`.
    let out = run(&[
        "a",
        "-ma4",
        "-m3",
        "-hpsecret",
        "-zcmt.txt",
        "-idq",
        "hp.rar",
        "src/a.txt",
        "src/b.txt",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["c", "-psecret", "hp.rar", "updated hp comment"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["cw", "-psecret", "hp.rar"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "updated hp comment");
    let out = run(&["t", "-psecret", "-idq", "hp.rar"]);
    assert!(out.status.success());

    // Delete one entry from the encrypted-header archive.
    let out = run(&["d", "-psecret", "hp.rar", "src/b.txt"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["lt", "-psecret", "hp.rar"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("src/a.txt"), "{stdout}");
    assert!(!stdout.contains("src/b.txt"), "{stdout}");
    let out = run(&["x", "-psecret", "-idq", "hp.rar", "out-hp"]);
    assert!(out.status.success());
    assert_eq!(fs::read(dir.join("out-hp/src/a.txt")).unwrap(), b"alpha\n");
    assert!(!dir.join("out-hp/src/b.txt").exists());

    // In-place RR on a single encrypted-header archive (password parsing) and
    // on every volume of a plaintext multi-volume set.
    let out = run(&["rr2", "-psecret", "hp.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Recovery record added"));
    let out = run(&["t", "-psecret", "-idq", "hp.rar"]);
    assert!(out.status.success());

    let out = run(&[
        "a",
        "-ma4",
        "-m0",
        "-v1200b",
        "-idq",
        "mvr.rar",
        "big.bin",
        "src/a.txt",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut volumes = 0usize;
    for ent in fs::read_dir(dir).unwrap().flatten() {
        let n = ent.file_name().to_string_lossy().into_owned();
        if n.starts_with("mvr.part") && n.ends_with(".rar") {
            volumes += 1;
        }
    }
    assert!(volumes >= 2);
    let out = run(&["rr2", "mvr.part1.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for ent in fs::read_dir(dir).unwrap().flatten() {
        let n = ent.file_name().to_string_lossy().into_owned();
        if n.starts_with("mvr.part") && n.ends_with(".rar") {
            let out = run(&["t", "-idq", &n]);
            assert!(
                out.status.success(),
                "{n}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    // u/f/m on a RAR4 archive.
    let out = run(&["a", "-ma4", "-m3", "-idq", "u.rar", "src"]);
    assert!(out.status.success());
    fs::write(dir.join("src/a.txt"), b"alpha updated\n").unwrap();
    fs::write(dir.join("src/c.txt"), b"gamma\n").unwrap();
    let out = run(&["u", "-ma4", "-m3", "-idq", "u.rar", "src"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["p", "u.rar", "src/a.txt"]);
    assert_eq!(out.stdout, b"alpha updated\n");
    let out = run(&["p", "u.rar", "src/c.txt"]);
    assert_eq!(out.stdout, b"gamma\n");

    fs::write(dir.join("src/a.txt"), b"alpha freshened\n").unwrap();
    let future = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    let f = fs::File::options()
        .write(true)
        .open(dir.join("src/a.txt"))
        .unwrap();
    f.set_modified(future).unwrap();
    fs::write(dir.join("src/new.txt"), b"new ignored\n").unwrap();
    let out = run(&["f", "-ma4", "-m3", "-idq", "u.rar", "src"]);
    assert!(out.status.success());
    let out = run(&["p", "u.rar", "src/a.txt"]);
    assert_eq!(out.stdout, b"alpha freshened\n");
    let out = run(&["p", "u.rar", "src/new.txt"]);
    assert!(!out.status.success());

    fs::write(dir.join("moved.txt"), b"moved RAR4\n").unwrap();
    let out = run(&["m", "-ma4", "-m0", "-idq", "u.rar", "moved.txt"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dir.join("moved.txt").exists());
    let out = run(&["p", "u.rar", "moved.txt"]);
    assert_eq!(out.stdout, b"moved RAR4\n");
    let out = run(&["t", "-idq", "u.rar"]);
    assert!(out.status.success());
}

#[test]
fn cli_sfx_and_metadata_switches() {
    let tmp = TempDir::new("sfxmeta");
    let dir = tmp.path();
    fs::write(dir.join("a.txt"), b"hello sfx and metadata\n").unwrap();
    let module_path = dir.join("module.sfx");
    fs::write(&module_path, b"FAKE-SFX-STUB\r\n").unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };

    // Advanced metadata switches: -ow, -tscam, -ams.
    let out = run(&[
        "a", "-ma5", "-m0", "-ow", "-tscam", "-ams", "-idq", "meta.rar", "a.txt",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["lt", "meta.rar"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for needle in ["Original name", "mtime:", "ctime:", "atime:", "Owner:"] {
        assert!(text.contains(needle), "missing {needle:?} in {text}");
    }
    let out = run(&["t", "-inul", "meta.rar"]);
    assert!(out.status.success());

    // `ch -amr` restores the original archive name from the Metadata record.
    fs::rename(dir.join("meta.rar"), dir.join("renamed.rar")).unwrap();
    let out = run(&["ch", "-amr", "renamed.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.join("meta.rar").is_file());
    assert!(!dir.join("renamed.rar").exists());

    // `a -sfx<module>` produces a single .sfx archive.
    let arg = format!("-sfx{}", module_path.display());
    let out = run(&["a", "-ma5", "-m0", &arg, "-idq", "built.rar", "a.txt"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.join("built.sfx").is_file());
    assert!(!dir.join("built.rar").exists());
    let out = run(&["p", "-inul", "built.sfx", "a.txt"]);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"hello sfx and metadata\n");

    // `a -sfx` uses RAR_SFX resolution.
    let out_cmd = Command::new(bin())
        .current_dir(dir)
        .env("RAR_SFX", &module_path)
        .args(["a", "-ma5", "-m0", "-sfx", "-idq", "env.rar", "a.txt"])
        .output()
        .unwrap();
    assert!(
        out_cmd.status.success(),
        "{}",
        String::from_utf8_lossy(&out_cmd.stderr)
    );
    assert!(dir.join("env.sfx").is_file());

    // `s<module>` creates a sidecar .sfx and keeps the .rar.
    let out = run(&["a", "-ma5", "-m0", "-inul", "side.rar", "a.txt"]);
    assert!(out.status.success());
    let mod_name = module_path.to_string_lossy().into_owned();
    let scmd = format!("s{mod_name}");
    let out = run(&[&scmd, "-inul", "side.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.join("side.rar").is_file());
    assert!(dir.join("side.sfx").is_file());

    // `s-` strips the prefix and recreates a valid .rar.
    fs::copy(dir.join("side.sfx"), dir.join("copy.sfx")).unwrap();
    let out = run(&["s-", "copy.sfx"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.join("copy.rar").is_file());
    let out = run(&["p", "-inul", "copy.rar", "a.txt"]);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"hello sfx and metadata\n");
}

#[test]
fn cli_rar5_encrypted_inplace_operations() {
    let tmp = TempDir::new("ops_hp_cli");
    let dir = tmp.path();
    fs::write(dir.join("a.txt"), b"alpha ops\n").unwrap();
    fs::write(dir.join("b.txt"), b"beta ops\n").unwrap();
    fs::write(dir.join("cmt.txt"), b"initial cli hp comment\n").unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&[
        "a",
        "-ma5",
        "-m0",
        "-hpsecret",
        "-zcmt.txt",
        "-rr10",
        "-qo+",
        "-idq",
        "hp.rar",
        "a.txt",
        "b.txt",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Wrong/missing password fails cleanly.
    let out = run(&["c", "hp.rar", "no password"]);
    assert!(!out.status.success());
    let out = run(&["c", "-psecret", "hp.rar", "updated cli hp comment"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["lt", "-psecret", "hp.rar"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("updated cli hp comment"), "{text}");
    assert!(text.contains("QO["), "{text}");
    assert!(text.contains("Name: RR"), "{text}");
    let out = run(&["rr20", "-psecret", "hp.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["lt", "-psecret", "hp.rar"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("RR%: 20"));
    let out = run(&["d", "-psecret", "hp.rar", "b.txt"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["lt", "-psecret", "hp.rar"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("a.txt") && !text.contains("b.txt"), "{text}");
    let out = run(&["t", "-inul", "-psecret", "hp.rar"]);
    assert!(out.status.success());
    let out = run(&["p", "-psecret", "hp.rar", "a.txt"]);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"alpha ops\n");
    let out = run(&["k", "-psecret", "hp.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["d", "-psecret", "hp.rar", "a.txt"]);
    assert_eq!(out.status.code(), Some(4));
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let data = if bytes.starts_with(&[0xFF, 0xFE]) {
        &bytes[2..]
    } else {
        bytes
    };
    let units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

#[test]
fn cli_config_env_precedence_and_cfg_disable() {
    let tmp = TempDir::new("config");
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::write(work.join("a.txt"), "hello config world ".repeat(4000)).unwrap();
    fs::write(
        home.join(".rarrc"),
        "; comment\nswitches=-m0 -idq\nswitches_a=-m3\n",
    )
    .unwrap();
    let run = |extra_env: &[(&str, &str)], args: &[&str]| -> std::process::Output {
        let mut cmd = Command::new(bin());
        cmd.current_dir(&work)
            .env("HOME", &home)
            .env_remove("RARINISWITCHES")
            .args(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    };
    let method_of = |name: &str| -> u8 {
        let ar = rar_core::Rar5Archive::open_path(work.join(name)).unwrap();
        let code = ar
            .files()
            .find_map(|h| h.file_header())
            .map(|f| f.compression.method.code())
            .unwrap();
        code
    };

    // switches_a=-m3 overrides global switches=-m0 in ~/.rarrc; -idq silences output.
    let out = run(&[], &["a", "arc_config.rar", "a.txt"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty(), "idq should suppress output");
    assert_eq!(method_of("arc_config.rar"), 3);

    // RARINISWITCHES overrides config.
    let out = run(
        &[("RARINISWITCHES", "-m5 -idq")],
        &["a", "arc_env.rar", "a.txt"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(method_of("arc_env.rar"), 5);

    // CLI overrides env/config, and -cfg- disables both config and env.
    let out = run(
        &[("RARINISWITCHES", "-m5")],
        &["a", "-cfg-", "-idq", "-m0", "arc_cfg.rar", "a.txt"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(method_of("arc_cfg.rar"), 0);
}

#[test]
fn cli_logs_and_error_log() {
    let tmp = TempDir::new("logs");
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::write(work.join("a.txt"), b"log payload\n").unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(&work)
            .env("HOME", &home)
            .env_remove("RARINISWITCHES")
            .args(args)
            .output()
            .unwrap()
    };

    let out = run(&["a", "-inul", "-log", "arc.rar", "a.txt"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(work.join("rarinfo.log")).unwrap(),
        "arc.rar\n"
    );

    let out = run(&["a", "-inul", "-logF=files.log", "arc2.rar", "a.txt"]);
    assert!(out.status.success());
    assert_eq!(
        fs::read_to_string(work.join("files.log")).unwrap(),
        "a.txt\n"
    );

    let out = run(&[
        "x",
        "-inul",
        "-o+",
        "-logF=ext.log",
        "-logA=alist.log",
        "arc.rar",
        "out/",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(work.join("ext.log")).unwrap(), "a.txt\n");
    assert_eq!(
        fs::read_to_string(work.join("alist.log")).unwrap(),
        "arc.rar\n"
    );

    // P appends archive names.
    for name in ["arc3.rar", "arc4.rar"] {
        let out = run(&["a", "-inul", "-logAP=append.log", name, "a.txt"]);
        assert!(out.status.success());
    }
    assert_eq!(
        fs::read_to_string(work.join("append.log")).unwrap(),
        "arc3.rar\narc4.rar\n"
    );

    // -ilog writes an error log relative to HOME in UTF-16LE with BOM.
    let out = run(&["t", "-inul", "missing.rar", "-ilogtrace.log"]);
    assert_eq!(out.status.code(), Some(6));
    let log_path = home.join("trace.log");
    assert!(log_path.is_file());
    let raw = fs::read(&log_path).unwrap();
    assert!(raw.starts_with(&[0xFF, 0xFE]));
    let text = decode_utf16le(&raw);
    assert!(text.contains("missing.rar"), "{text}");
    assert!(text.contains("error"), "{text}");

    // Default name is $HOME/.rarlog.
    let out = run(&["t", "-inul", "missing.rar", "-ilog"]);
    assert_eq!(out.status.code(), Some(6));
    assert!(home.join(".rarlog").is_file());
}

#[test]
fn cli_ierr_sends_messages_to_stderr() {
    let tmp = TempDir::new("ierr");
    let dir = tmp.path();
    fs::write(dir.join("a.txt"), b"ierr payload\n").unwrap();
    let out = Command::new(bin())
        .current_dir(dir)
        .args(["a", "-ma5", "-m0", "-inul", "arc.rar", "a.txt"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let out = Command::new(bin())
        .current_dir(dir)
        .args(["t", "-ierr", "arc.rar"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(out.stdout.is_empty(), "stdout: {:?}", out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("All OK"), "stderr: {stderr}");
}

#[test]
fn cli_ch_complete_names_times_metadata() {
    let tmp = TempDir::new("ch_full");
    let dir = tmp.path();
    fs::create_dir_all(dir.join("Sub")).unwrap();
    fs::write(dir.join("FileA.TXT"), b"alpha ch\n").unwrap();
    fs::write(dir.join("Sub/FileB.TXT"), b"beta ch\n").unwrap();
    let t1 = 1_577_934_245u64; // 2020-01-02 03:04:05 UTC
    let t2 = 1_717_740_550u64; // 2024-06-07 08:09:10 UTC
    for (name, secs) in [("FileA.TXT", t1), ("Sub/FileB.TXT", t2)] {
        let p = dir.join(name);
        let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
        let when = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        f.set_times(fs::FileTimes::new().set_modified(when).set_accessed(when))
            .unwrap();
    }
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .current_dir(dir)
            .env_remove("RARINISWITCHES")
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&[
        "a",
        "-ma5",
        "-m0",
        "-qo+",
        "-rr10",
        "-idq",
        "base.rar",
        "FileA.TXT",
        "Sub/FileB.TXT",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let names_of = |p: &Path| -> Vec<String> {
        let ar = rar_core::Rar5Archive::open_path(p).unwrap();
        ar.files()
            .filter_map(|h| h.file_header())
            .filter(|f| !f.is_directory())
            .map(|f| f.name.clone())
            .collect()
    };
    let mtime_of = |p: &Path| -> u64 {
        fs::metadata(p)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };

    for (name, extra, expect_names) in [
        ("lower.rar", "-cl", vec!["filea.txt", "sub/fileb.txt"]),
        ("upper.rar", "-cu", vec!["FILEA.TXT", "SUB/FILEB.TXT"]),
    ] {
        fs::copy(dir.join("base.rar"), dir.join(name)).unwrap();
        let out = run(&["ch", extra, "-idq", name]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let names = names_of(&dir.join(name));
        assert_eq!(names, expect_names, "{name}");
        let ar = rar_core::Rar5Archive::open_path(dir.join(name)).unwrap();
        let services: Vec<String> = ar
            .services()
            .filter_map(|h| h.service_header().map(|s| s.name.clone()))
            .collect();
        assert!(services.contains(&"QO".to_string()), "{services:?}");
        assert!(services.contains(&"RR".to_string()), "{services:?}");
        let out = run(&["t", "-inul", name]);
        assert!(out.status.success(), "{name} t failed");
    }

    // -tl sets archive mtime to the latest member mtime.
    fs::copy(dir.join("base.rar"), dir.join("tl.rar")).unwrap();
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_262_304_000);
    let f = fs::OpenOptions::new()
        .write(true)
        .open(dir.join("tl.rar"))
        .unwrap();
    f.set_times(fs::FileTimes::new().set_modified(old)).unwrap();
    drop(f);
    let out = run(&["ch", "-tl", "-idq", "tl.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(mtime_of(&dir.join("tl.rar")), t2);

    // -tk preserves archive mtime.
    fs::copy(dir.join("base.rar"), dir.join("tk.rar")).unwrap();
    let old_secs = 1_262_304_000u64;
    let f = fs::OpenOptions::new()
        .write(true)
        .open(dir.join("tk.rar"))
        .unwrap();
    f.set_times(fs::FileTimes::new().set_modified(old)).unwrap();
    drop(f);
    let out = run(&["ch", "-tk", "-idq", "tk.rar"]);
    assert!(out.status.success());
    assert_eq!(mtime_of(&dir.join("tk.rar")), old_secs);

    // Explicit -tkYYYYMMDDHHMMSS interpreted in local time (TZ=UTC here).
    fs::copy(dir.join("base.rar"), dir.join("tkdate.rar")).unwrap();
    let out = Command::new(bin())
        .current_dir(dir)
        .env("TZ", "UTC")
        .args(["ch", "-tk20200102030405", "-idq", "tkdate.rar"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(mtime_of(&dir.join("tkdate.rar")), t1);

    // -ams saves metadata; -amr restores original name/time later.
    fs::copy(dir.join("base.rar"), dir.join("ams.rar")).unwrap();
    let out = run(&["ch", "-ams", "-idq", "ams.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ar = rar_core::Rar5Archive::open_path(dir.join("ams.rar")).unwrap();
    assert!(ar
        .main_header()
        .unwrap()
        .main_header()
        .unwrap()
        .2
        .iter()
        .any(|r| matches!(
            r,
            rar_core::MainExtraRecord::Metadata { name: Some(n), .. } if n == "ams.rar"
        )));
    fs::rename(dir.join("ams.rar"), dir.join("other.rar")).unwrap();
    let out = run(&["ch", "-amr", "-idq", "other.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.join("ams.rar").is_file());
    assert!(!dir.join("other.rar").exists());

    // Encrypted headers: ch requires password and preserves QO/RR.
    let out = run(&[
        "a",
        "-ma5",
        "-m0",
        "-hpsecret",
        "-qo+",
        "-rr10",
        "-idq",
        "hp.rar",
        "FileA.TXT",
    ]);
    assert!(out.status.success());
    let out = run(&["ch", "-cl", "-idq", "hp.rar"]);
    assert!(!out.status.success());
    let out = run(&["ch", "-psecret", "-cl", "-idq", "hp.rar"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ar = rar_core::Rar5Archive::open_path_with_password(dir.join("hp.rar"), Some(b"secret"))
        .unwrap();
    let names: Vec<String> = ar
        .files()
        .filter_map(|h| h.file_header())
        .filter(|f| !f.is_directory())
        .map(|f| f.name.clone())
        .collect();
    assert_eq!(names, ["filea.txt"]);
    let services: Vec<String> = ar
        .services()
        .filter_map(|h| h.service_header().map(|s| s.name.clone()))
        .collect();
    assert!(services.contains(&"QO".to_string()));
    assert!(services.contains(&"RR".to_string()));
    let out = run(&["t", "-inul", "-psecret", "hp.rar"]);
    assert!(out.status.success());
}

#[test]
fn cli_reports_compression_and_decompression_progress() {
    let tmp = TempDir::new("progress");
    let dir = tmp.path();
    let payload = "progress test line\n".repeat(30_000);
    fs::write(dir.join("data.txt"), &payload).unwrap();

    let out = Command::new(bin())
        .current_dir(dir)
        .args(["a", "-m3", "prog.rar", "data.txt"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Compressing:"), "{stderr}");
    assert!(stderr.contains("100%"), "{stderr}");
    for label in ["elapsed", "estimated", "remaining"] {
        assert!(stderr.contains(label), "missing {label}: {stderr}");
    }

    let out = Command::new(bin())
        .current_dir(dir)
        .args(["x", "prog.rar", "out"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Decompressing:"), "{stderr}");
    assert!(stderr.contains("100%"), "{stderr}");
    for label in ["elapsed", "estimated", "remaining"] {
        assert!(stderr.contains(label), "missing {label}: {stderr}");
    }
    assert_eq!(fs::read_to_string(dir.join("out/data.txt")).unwrap(), payload);

    // Quiet mode suppresses both status output and progress.
    let out = Command::new(bin())
        .current_dir(dir)
        .args(["a", "-m3", "-idq", "quiet.rar", "data.txt"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(out.stdout.is_empty(), "stdout: {:?}", out.stdout);
    assert!(out.stderr.is_empty(), "stderr: {:?}", out.stderr);
}

#[test]
fn cli_displays_author_version_year_website() {
    for args in [
        vec![],
        vec!["-h"],
        vec!["--help"],
        vec!["help"],
        vec!["-?"],
        vec!["-iver"],
        vec!["--version"],
        vec!["-V"],
        vec!["-about"],
        vec!["--about"],
        vec!["about"],
    ] {
        let out = Command::new(bin()).args(&args).output().unwrap();
        assert!(out.status.success(), "args {args:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        for needle in ["2026.1.0", "Philippe TEMESI", "2026", "https://www.tems.be"] {
            assert!(
                text.contains(needle),
                "missing {needle:?} for args {args:?} in {text}"
            );
        }
    }
}
