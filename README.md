# rar-rs — pure Rust RAR implementation

`rar-rs` is a dependency-free Rust implementation of the RAR archive format.
It provides a reusable library crate (`rar-core`) and a command-line tool
(`rar-rs`) for inspecting, extracting, creating, repairing and managing RAR
archives.

The workspace contains two crates:

- **`rar-core`** — library for reading, extracting, compressing, repairing and
  editing RAR archives (RAR 1.3/1.4, RAR4 and RAR5/RAR7).
- **`rar-cli`** — the `rar-rs` command-line executable built on `rar-core`.

Both crates are written in pure Rust with **no external dependencies** and
`#![forbid(unsafe_code)]` in `rar-core`.

## Features

### Archive formats

- **RAR5/RAR7** parsing, compression and extraction:
  - files, directories, Unix symlinks, hard links and file copies,
  - stored and compressed files (including solid archives and Unicode names),
  - Quick Open (`QO`), comments (`CMT`), recovery records (`RR5`) and recovery
    volumes (`.rev`),
  - SFX archives with automatic signature detection,
  - multi-volume archive sets (`name.part1.rar`, `name.part2.rar`, ...).
- **RAR 1.5–4.x (RAR4)** parsing and extraction:
  - stored files, RAR 2.9/3.x/4.x LZ+Huffman, PPMd, audio/delta/executable
    filters and solid archives,
  - encrypted files and headers (AES-128 and legacy RAR 1.3/1.5/2.0 encryption),
  - split volumes, Unix symlinks and DOS/Unix metadata,
  - RR4 recovery records and `.rev` recovery volumes.
- **RAR 1.3/1.4** parsing and extraction of stored members, including split
  volumes and encrypted members.
- **Archive creation**:
  - RAR5/RAR7 writer with LZ77 + Huffman compression, automatic store/compress
    selection, solid groups, encoder filters (`Delta`, `E8`, `E8E9`, `ARM`),
    optional multi-threaded compression of independent files (`-mt<N>`),
    multi-volume splitting, RR5/recovery volumes and AES-256 encryption,
  - RAR4 writer (RAR 4.20-style container) with stored/compressed members,
    filters, multi-volume splitting, RR4/recovery volumes and encryption.

### Data protection and integrity

- CRC-32, RAR4 sector CRC-16, BLAKE2sp, CRC-64/XZ and CRC-64.
- AES-256-CBC with RAR5 chained PBKDF2-HMAC-SHA256 key derivation and check
  values; AES-128-CBC and legacy ciphers for older RAR formats.
- Password-protected files (`-p`) and encrypted headers (`-hp`).
- Encrypted header parsing and extraction with correct password validation.
- Recovery records and recovery volumes:
  - detect and repair damaged sectors,
  - reconstruct missing or corrupt volumes from `.rev` files,
  - automatic in-memory reconstruction during extraction when `.rev` files are
    present.

### Archive management

- Create, update, freshen and move files into archives.
- Delete selected entries.
- Print file contents to stdout.
- Read and write archive comments.
- Lock archives.
- Add or replace recovery records and create recovery volumes.
- Convert to/from SFX archives when an SFX module is available.
- Rename/lowercase members, save/restore archive metadata and timestamps.
- Create attached NTFS-style alternate stream (`STM`) and ACL service records
  when building archives.

### Safe extraction

- Rejects path traversal (`..`), absolute paths, NUL bytes, Windows drive
  prefixes and symlink components in the destination.
- Verifies checksums and removes partial files on failure.
- Restores Unix permissions and timestamps where supported.
- Supports overwrite control, flat extraction, dry-run/testing and optional
  unsafe symlink targets.

### Progress reporting

Compression and extraction can report progress through a callback in the
library and through a live progress line in the CLI:

```text
Compressing:    42% | elapsed 00:00:05 | estimated 00:00:12 | remaining 00:00:07
Decompressing:  73% | elapsed 00:00:09 | estimated 00:00:12 | remaining 00:00:03
```

The progress line shows percentage, elapsed time, estimated total duration and
estimated remaining time. It is written to `stderr` and is suppressed by
`-idq` / `-inul`.

## Building

```sh
git clone <repository-url> rar-rs
cd rar-rs
cargo build --release
```

The executable is produced at `target/release/rar-rs`.

Run the test suite:

```sh
cargo test --workspace
```

## CLI quick start

```sh
# List archive contents
rar-rs l archive.rar            # simple listing
rar-rs lt archive.rar           # technical listing (files + services)
rar-rs info archive.rar         # header summary

# Extract with paths, or flatten paths
rar-rs x archive.rar output/
rar-rs e archive.rar output/

# Test checksums without writing files
rar-rs t archive.rar

# Create archives
rar-rs a -m3 archive.rar file1.txt dir/
rar-rs a -m5 -s solid.rar dir/
rar-rs a -m3 -psecret enc.rar secret.txt
rar-rs a -m3 -hpsecret hp.rar secret.txt
rar-rs a -m0 -v100m -rv1 volumes.rar large-file.bin

# Print a member to stdout
rar-rs p archive.rar path/inside/archive.txt

# Comments, locking, repair and recovery volumes
rar-rs c archive.rar "Release build"
rar-rs cw archive.rar comment.txt
rar-rs k archive.rar
rar-rs r damaged.rar
rar-rs rc archive.part1.rar
rar-rs rv2 archive.rar
```

Main commands:

| Command | Purpose |
| --- | --- |
| `l`, `lt`, `info`, `v`, `vt`, `vta`, `vb`, `i` | List archives or show header information |
| `rev` | Inspect a RAR5 `.rev` recovery volume header |
| `x`, `e`, `t` | Extract with paths, extract without paths, test integrity |
| `p` | Print archive members to stdout |
| `a` | Create an archive |
| `u`, `f`, `m`, `mf` | Update, freshen, move or move-and-freshen files |
| `d` | Delete members |
| `c`, `cw` | Add/replace or write an archive comment |
| `k` | Lock an archive |
| `rr`, `rv` | Add/replace a recovery record or create `.rev` volumes |
| `r`, `rc` | Repair an archive or reconstruct missing volumes |
| `s`, `s-` | Convert to SFX or remove an SFX module |
| `ch` | Change member names, timestamps or archive metadata |

See the [CLI reference](doc/cli.md) for all switches and exit codes.

## Library quick start

Add `rar-core` as a path or git dependency in `Cargo.toml`:

```toml
[dependencies]
rar-core = { path = "../rar-rs/crates/rar-core" }
```

Extract an archive with progress reporting:

```rust
use std::path::Path;
use rar_core::{ExtractOptions, ProgressCallback, Rar5VolumeSet};

fn main() -> rar_core::Result<()> {
    let archive = Path::new("archive.rar");
    let dest = Path::new("output");

    let progress = ProgressCallback::new(|p| {
        println!(
            "{:3.0}% ({}/{} bytes)",
            p.percent(),
            p.done,
            p.total
        );
    });

    let options = ExtractOptions {
        progress: Some(progress),
        ..ExtractOptions::default()
    };

    let set = Rar5VolumeSet::open_path(archive, None)?;
    let report = set.extract(dest, &options)?;
    println!("Extracted {} files", report.files);
    Ok(())
}
```

Create an archive:

```rust
use std::path::{Path, PathBuf};
use rar_core::{create_archive, WriteOptions};

fn main() -> rar_core::Result<()> {
    let options = WriteOptions {
        method: 3,
        solid: true,
        ..WriteOptions::default()
    };
    let inputs = vec![PathBuf::from("src")];
    let report = create_archive(Path::new("backup.rar"), &inputs, &options)?;
    println!("Wrote {} bytes", report.bytes_written);
    Ok(())
}
```

See the [library API guide](doc/api.md) for extraction options, archive
creation, encryption, recovery, in-place operations and low-level parsing
APIs.

## Documentation

- [Documentation index](doc/README.md)
- [Library API guide](doc/api.md)
- [CLI reference](doc/cli.md)

Rustdoc API documentation can be generated locally:

```sh
cargo doc -p rar-core --no-deps --open
```

## Format support summary

| Capability | RAR 1.3/1.4 | RAR 1.5–4.x | RAR5/RAR7 |
| --- | --- | --- | --- |
| Parsing / listing | Yes | Yes | Yes |
| Extraction (stored) | Yes | Yes | Yes |
| Extraction (compressed) | Stored only | Yes | Yes |
| Multi-volume archives | Yes | Yes | Yes |
| Encrypted files / headers | Files | Files and headers | Files and headers |
| Recovery record repair | — | RR4 | RR5 |
| `.rev` volume reconstruction | — | Yes | Yes |
| Archive creation | — | Yes | Yes |

Some advanced in-place operations are restricted to single-volume or
plaintext-header archives; functions return `RarError::UnsupportedFeature`
when an operation cannot be applied safely. See the API guide for details.

## License

Licensed under either of MIT or Apache-2.0, at your option.
