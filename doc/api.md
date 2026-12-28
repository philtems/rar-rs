# rar-core library API guide

`rar-core` is the pure Rust library behind the `rar-rs` command-line tool. It
has no external dependencies and exposes high-level operations for inspecting,
extracting, creating, repairing and editing RAR archives, plus lower-level
parsers and codecs when you need direct access to the format.

The crate root re-exports the most commonly used types and functions, so most
applications only need:

```rust
use rar_core::{
    create_archive, ArchiveKind, ExtractOptions, ExtractReport, ProgressCallback,
    Rar4VolumeSet, Rar5Archive, Rar5VolumeSet, Rar13VolumeSet, RarError, Result,
    WriteOptions, WriteReport,
};
```

## Installation

Use a path dependency while working in a workspace checkout:

```toml
[dependencies]
rar-core = { path = "../rar-rs/crates/rar-core" }
```

Or a git dependency:

```toml
[dependencies]
rar-core = { git = "https://github.com/<owner>/rar-rs" }
```

The crate requires a Rust toolchain compatible with the workspace (edition
2021). Enable `cargo doc` for the full API reference:

```sh
cargo doc -p rar-core --no-deps --open
```

## Core concepts

### Archive kinds

`ArchiveKind` identifies the format detected from archive bytes:

| Variant | Meaning |
| --- | --- |
| `ArchiveKind::Rar13_14` | RAR 1.3/1.4 legacy format |
| `ArchiveKind::Rar4` | RAR 1.5–4.x format |
| `ArchiveKind::Rar5` | RAR5/RAR7 format |
| `ArchiveKind::Rar5Rev` | RAR5 recovery volume (`.rev`) |
| `ArchiveKind::Unknown` | Unrecognized signature |

For plain archive data, `detect_archive_kind(&data)` returns the kind. For SFX
archives, use `sfx_payload_offset(&data)` first:

```rust
use rar_core::{detect_archive_kind, sfx_payload_offset, ArchiveKind};

fn kind_of(data: &[u8]) -> ArchiveKind {
    let offset = sfx_payload_offset(data).unwrap_or(0);
    detect_archive_kind(&data[offset..])
}
```

`Rar5Archive::open_path` / `open_path_with_password`, `Rar4Archive`, and
`Rar13Archive` also locate the signature automatically within the SFX search
window (1 MiB).

### Single archives vs. volume sets

- **Rar5Archive** parses the headers of one RAR5/RAR7 volume (and can decrypt
  encrypted headers when given a password). Use it for listing and metadata.
- **Rar5VolumeSet**, **Rar4VolumeSet**, and **Rar13VolumeSet** load one or more
  volumes, discover sibling volumes such as `name.part1.rar`,
  `name.part2.rar`, and extract the complete archive. For RAR4/RAR5 sets they
  can also use neighboring `.rev` recovery volumes to reconstruct missing or
  corrupt data volumes in memory.
- **extract_archive** extracts a single RAR5 archive from an already opened
  reader and parsed `Rar5Archive`.

### Options and reports

- `ExtractOptions` controls extraction and holds an optional progress callback.
- `ExtractReport` summarizes files, directories, links, skipped entries,
  written bytes and verified checksums.
- `WriteOptions` controls archive creation and holds an optional progress
  callback.
- `WriteReport` lists created archive/recovery-volume paths and counts.

## Reading archive metadata

### RAR5/RAR7 headers

```rust
use std::fs::File;
use rar_core::{Rar5Archive, Result};

fn inspect_rar5(path: &str, password: Option<&str>) -> Result<()> {
    let archive = Rar5Archive::open_path_with_password(path, password.map(str::as_bytes))?;

    println!(
        "{} headers, encrypted headers: {} (decrypted: {})",
        archive.headers().len(),
        archive.has_encrypted_headers,
        archive.headers_decrypted
    );

    for header in archive.files() {
        if let Some(file) = header.file_header() {
            println!(
                "{}  size={}  packed={}  method={}  dictionary={}",
                file.name,
                file.unpacked_size,
                header.data_size,
                file.compression.method.as_str(),
                file.compression.dictionary_size
            );

            if let Some(enc) = file.encryption() {
                println!("  encrypted (kdf count {})", enc.kdf_count);
            }
            if let Some(time) = file.file_time() {
                println!("  mtime={:?}", time.mtime);
            }
            if let Some(hash) = file.file_hash() {
                println!("  hash type={} bytes={}", hash.hash_type, hash.digest.len());
            }
            if let Some(redir) = file.redirection() {
                println!("  link -> {} (type {})", redir.target, redir.redir_type);
            }
            if let Some(owner) = file.unix_owner() {
                println!("  owner uid={:?} gid={:?}", owner.uid, owner.gid);
            }
        }
    }

    // Services such as comments and Quick Open caches.
    for header in archive.services() {
        if let Some(service) = header.service_header() {
            println!("service {} ({} bytes)", service.name, header.data_size);
        }
    }

    let mut reader = File::open(path)?;
    if let Some(comment) =
        archive.comment_with_password(&mut reader, password.map(str::as_bytes))?
    {
        println!("comment: {comment}");
    }

    Ok(())
}
```

Useful `Rar5Header` accessors:

- `header.file_header()` — `FileHeader` for file entries.
- `header.service_header()` — `FileHeader` for service entries (`CMT`, `QO`,
  `RR`, `ACL`, `STM`, ...).
- `header.main_header()` — main archive flags, volume number and main extra
  records.
- `archive.main_header()` — first main header, if present.
- `archive.quick_open(&mut reader)` / `quick_open_with_password` — parse the
  Quick Open cache.
- `archive.file_attached_services(&header)` — attached `ACL`/`STM` service
  headers for a file.
- `archive.stream_name(&service)` — stored alternate-stream name.

### RAR4 and RAR 1.3/1.4 metadata

```rust
use rar_core::{Rar4Archive, Rar13Archive, Result};

fn inspect_legacy(path: &str, password: Option<&str>) -> Result<()> {
    let rar4 = Rar4Archive::open_path_with_password(path, password.map(str::as_bytes))?;
    for header in rar4.headers() {
        if let Some(file) = header.file_header() {
            println!(
                "RAR4 {} unpacked={} packed={} crc={:08X}",
                file.name, file.unp_size, file.pack_size, file.file_crc
            );
        }
    }

    let rar13 = Rar13Archive::open_path(path)?;
    for member in &rar13.members {
        println!("RAR13 {} size={}", member.name, member.unp_size);
    }
    Ok(())
}
```

### RAR5 recovery volume header

```rust
use rar_core::Rev5Header;

fn inspect_rev(data: &[u8]) -> rar_core::Result<()> {
    let rev = Rev5Header::parse(data)?;
    println!(
        "data volumes={} recovery volumes={} rec index={}",
        rev.data_count, rev.rec_count, rev.rec_num
    );
    Ok(())
}
```

## Extracting archives

### Extract a RAR5 volume set

```rust
use std::path::Path;
use rar_core::{ExtractOptions, Rar5VolumeSet};

fn extract_rar5(
    archive: &Path,
    destination: &Path,
    password: Option<&str>,
) -> rar_core::Result<()> {
    let set = Rar5VolumeSet::open_path(archive, password.map(str::as_bytes))?;
    let options = ExtractOptions {
        password: password.map(str::to_string),
        ..ExtractOptions::default()
    };
    let report = set.extract(destination, &options)?;
    println!(
        "extracted {} files, {} directories, {} links ({} bytes)",
        report.files, report.directories, report.links, report.bytes_written
    );
    Ok(())
}
```

`Rar4VolumeSet::open_path(archive, password)` and
`Rar13VolumeSet::open_path(archive)` provide the same `extract(destination,
&options)` method for the older formats. For RAR4, the password argument to
`open_path` decrypts encrypted headers; also set `ExtractOptions::password` to
decrypt encrypted file data. RAR 1.3/1.4 encrypted members use
`ExtractOptions::password` only.

### Auto-detect and extract any supported format

```rust
use std::path::Path;
use rar_core::{
    detect_signature, sfx_payload_offset, ArchiveKind, ExtractOptions, ExtractReport,
    Rar13VolumeSet, Rar4VolumeSet, Rar5VolumeSet, RarError,
};

fn extract_any(
    archive: &Path,
    destination: &Path,
    password: Option<&str>,
) -> rar_core::Result<ExtractReport> {
    let data = std::fs::read(archive)?;
    let payload = sfx_payload_offset(&data).unwrap_or(0);
    let options = ExtractOptions {
        password: password.map(str::to_string),
        ..ExtractOptions::default()
    };

    match detect_signature(&data[payload..]) {
        ArchiveKind::Rar5 => Rar5VolumeSet::open_path(archive, password.map(str::as_bytes))?
            .extract(destination, &options),
        ArchiveKind::Rar4 => Rar4VolumeSet::open_path(archive, password.map(str::as_bytes))?
            .extract(destination, &options),
        ArchiveKind::Rar13_14 => Rar13VolumeSet::open_path(archive)?
            .extract(destination, &options),
        ArchiveKind::Rar5Rev => Err(RarError::UnsupportedFormat(
            "recovery volume, not an archive",
        )),
        ArchiveKind::Unknown => Err(RarError::InvalidSignature),
    }
}
```

### Extract one RAR5 archive from memory

```rust
use std::io::Cursor;
use rar_core::{extract_archive, ExtractOptions, Rar5Archive};

fn extract_bytes(data: Vec<u8>, destination: &std::path::Path) -> rar_core::Result<()> {
    let archive = Rar5Archive::open(Cursor::new(data.clone()))?;
    let mut reader = Cursor::new(data);
    extract_archive(&mut reader, &archive, destination, &ExtractOptions::default())?;
    Ok(())
}
```

### ExtractOptions

| Field | Default | Purpose |
| --- | --- | --- |
| `overwrite: bool` | `true` | Overwrite existing files; when `false`, skip them |
| `verify_checksums: bool` | `true` | Verify CRC32 and BLAKE2sp hashes |
| `restore_attributes: bool` | `true` | Restore file permissions where supported |
| `restore_times: bool` | `true` | Restore modification/access times |
| `restore_owner: bool` | `false` | Request owner restoration (`-ow` metadata option) |
| `flatten_paths: bool` | `false` | Ignore stored directory paths (`e` command) |
| `dry_run: bool` | `false` | Test without touching the filesystem (`t` command) |
| `allow_unsafe_symlinks: bool` | `false` | Allow symlink targets that escape the destination |
| `password: Option<String>` | `None` | Password for encrypted file data |
| `progress: Option<ProgressCallback>` | `None` | Progress callback |

### Extraction safety

Extraction is designed to be safe against malicious archive paths:

- Member names are validated by `sanitize_archive_path`: absolute paths, `..`,
  NUL bytes, drive-like components (`C:`) and empty names are rejected with
  `RarError::PathNotSafe`.
- Parent components in the destination are checked to prevent traversal
  through symlinks.
- Symlink targets are validated to stay inside the destination unless
  `allow_unsafe_symlinks` is enabled.
- Corrupt or checksum-mismatched partial files are deleted on failure.

You can call `sanitize_archive_path(name)` directly if you need the same path
normalization in your own code.

### ExtractReport

| Field | Meaning |
| --- | --- |
| `files` | Regular files extracted |
| `directories` | Directories created/visited |
| `links` | Symlinks, hard links and file copies handled |
| `skipped` | Existing-file skips (`overwrite = false`) |
| `bytes_written` | Total bytes written |
| `crc_verified` | Entries whose CRC32 was verified |
| `blake2sp_verified` | Entries whose BLAKE2sp hash was verified |

## Progress reporting

Both extraction and archive creation accept a `ProgressCallback`. The callback
receives a `Progress` snapshot with cumulative `done` and expected `total`
bytes. `Progress::fraction()` returns `0.0..=1.0` and `Progress::percent()`
returns `0.0..=100.0`.

```rust
use std::path::Path;
use std::time::Instant;
use rar_core::{ExtractOptions, ProgressCallback, Rar5VolumeSet};

fn extract_with_progress(archive: &Path, dest: &Path) -> rar_core::Result<()> {
    let start = Instant::now();
    let progress = ProgressCallback::new(move |p| {
        let elapsed = start.elapsed().as_secs_f64();
        let estimate = if p.done > 0 {
            Some(elapsed * p.total as f64 / p.done as f64)
        } else {
            None
        };
        let remaining = estimate.map(|e| (e - elapsed).max(0.0));
        eprintln!(
            "{:3.0}%  elapsed={elapsed:.1}s  estimated={:.1}s  remaining={:.1}s",
            p.percent(),
            estimate.unwrap_or(0.0),
            remaining.unwrap_or(0.0),
        );
    });

    let options = ExtractOptions {
        progress: Some(progress),
        ..ExtractOptions::default()
    };
    Rar5VolumeSet::open_path(archive, None)?.extract(dest, &options)?;
    Ok(())
}
```

Pass the same kind of callback in `WriteOptions::progress` for compression.
The callback type is `Fn(Progress) + Send + Sync + 'static`, so it can update
shared UI state safely. Callbacks are invoked with `0, total` at the start,
periodically as bytes are processed, and with `total, total` on completion.
If `total == 0`, `fraction()` is `1.0` (an empty operation is complete).

For multi-volume or unknown-size archives where the header does not provide a
known total, `total` may grow with `done`; guard your display against a zero
total and against `done >= total`.

## Creating archives

`create_archive` selects the writer from `WriteOptions::format`
(`ArchiveFormat::Rar5` by default, or `ArchiveFormat::Rar4`). Inputs can be
files or directories; paths are stored relative to their provided paths. For
directory inputs the full directory tree is collected recursively.

```rust
use std::path::{Path, PathBuf};
use rar_core::{create_archive, ArchiveFormat, WriteOptions};

fn create_backup() -> rar_core::Result<()> {
    let options = WriteOptions {
        format: ArchiveFormat::Rar5,
        method: 3,           // 0 = store, 1..5 = compression levels
        solid: true,
        hash_blake2sp: true,
        comment: Some("nightly backup".to_string()),
        ..WriteOptions::default()
    };

    let inputs = vec![PathBuf::from("src"), PathBuf::from("Cargo.toml")];
    let report = create_archive(Path::new("backup.rar"), &inputs, &options)?;

    for path in &report.archive_paths {
        println!("created {}", path.display());
    }
    println!("{} files, {} bytes written", report.files, report.bytes_written);
    Ok(())
}
```

### WriteOptions

| Field | Default | Purpose |
| --- | --- | --- |
| `format: ArchiveFormat` | `Rar5` | Target format: `Rar5` or `Rar4` |
| `method: u8` | `3` | Compression level `0` (store) through `5` (best) |
| `dictionary_size: Option<u64>` | `None` | Explicit RAR5 dictionary size (128 KiB–2 GiB, rounded up to a power of two); `None` uses method defaults from `default_dictionary_size` |
| `solid: bool` | `false` | Enable solid compression |
| `solid_reset_files: Option<usize>` | `None` | Reset solid group after N files |
| `solid_reset_on_ext_change: bool` | `false` | Reset solid group when extension changes |
| `solid_reset_bytes: Option<u64>` | `None` | Reset solid group after approximately N bytes |
| `solid_reset_per_volume: bool` | `false` | Reset solid state at each volume |
| `sort_solid: bool` | `true` | Sort regular files for solid archives |
| `rarfiles_list: Option<PathBuf>` | `None` | Explicit `rarfiles.lst` path |
| `volume_size: Option<u64>` | `None` | Split into volumes of at most this size |
| `recovery_percent: Option<u64>` | `None` | Recovery record amount (`-rr`) |
| `recovery_is_percent: bool` | `false` | RAR4 `-rr` uses percent instead of sectors |
| `recovery_volumes: u16` | `0` | Number of `.rev` recovery volumes to create |
| `password: Option<String>` | `None` | File data or header+data password |
| `encrypt_headers: bool` | `false` | Encrypt headers too (`-hp`) |
| `hash_blake2sp: bool` | `false` | Store BLAKE2sp hashes instead of CRC32 |
| `kdf_count: u8` | `15` | PBKDF2 exponent for RAR5 encryption |
| `comment: Option<String>` | `None` | Archive comment (`CMT` service) |
| `filters: EncoderFilterOptions` | auto | Delta/executable filters |
| `quick_open: QuickOpenMode` | `Auto` | Quick Open service mode (`Auto`, `Enabled`, `Disabled`) |
| `metadata: MetadataOptions` | default | Timestamp, owner, archive metadata and stream options |
| `attached_services: BTreeMap<String, AttachedServices>` | empty | Synthetic `ACL`/`STM` services per stored name |
| `progress: Option<ProgressCallback>` | `None` | Progress callback |

`MetadataOptions` fields:

- `store_mtime` (default `true`), `mtime_extra`, `extra_ctime`, `extra_atime`.
- `owner` — store Unix owner/group records.
- `save_archive_metadata` — store original archive name/time in the main
  `Metadata` record.
- `store_streams` — request NTFS alternate streams (`-os`) in combination
  with `attached_services`.
- `store_acl` — request ACL/security metadata.

`EncoderFilterOptions` fields (`FilterMode::Auto`, `Disabled`, `Force`):

- `executable` — E8/E8E9/ARM executable filters.
- `delta` and optional `delta_channels` (`1..=32`).

`WriteReport` contains:

- `archive_paths: Vec<PathBuf>` — created archive file(s).
- `rev_paths: Vec<PathBuf>` — created `.rev` recovery volume(s).
- `files`, `directories`, `links`, `solid_groups`, `bytes_written`.

### Multi-volume archive with recovery volumes

```rust
use std::path::{Path, PathBuf};
use rar_core::{create_archive, WriteOptions};

fn create_volumes() -> rar_core::Result<()> {
    let options = WriteOptions {
        method: 5,
        volume_size: Some(100 * 1024 * 1024), // 100 MiB per volume
        recovery_percent: Some(5),
        recovery_volumes: 1,
        ..WriteOptions::default()
    };
    let report = create_archive(
        Path::new("dataset.rar"),
        &[PathBuf::from("dataset")],
        &options,
    )?;
    println!("archive volumes: {}", report.archive_paths.len());
    println!("recovery volumes: {}", report.rev_paths.len());
    Ok(())
}
```

Output files use the standard naming convention (`dataset.part1.rar`,
`dataset.part2.rar`, ..., and `dataset.part1.rev`, ...). `volume_size` is a
soft target: headers and recovery records are accounted for by the writer.

### Encryption

```rust
use std::path::{Path, PathBuf};
use rar_core::{create_archive, WriteOptions};

fn create_encrypted(password: &str) -> rar_core::Result<()> {
    let options = WriteOptions {
        method: 3,
        password: Some(password.to_string()),
        encrypt_headers: true, // also encrypt headers (-hp)
        ..WriteOptions::default()
    };
    create_archive(Path::new("secret.rar"), &[PathBuf::from("secret.txt")], &options)?;
    Ok(())
}
```

When `encrypt_headers` is `false`, only file data is encrypted (`-p`). When
`encrypt_headers` is `true`, the main headers are encrypted (`-hp`) and the
same password is needed to open/parse the archive. RAR4 supports both modes
with AES-128; RAR5 uses AES-256-CBC with chained PBKDF2-HMAC-SHA256.

### Creating a RAR4 archive

```rust
use std::path::{Path, PathBuf};
use rar_core::{create_archive, ArchiveFormat, WriteOptions};

fn create_rar4() -> rar_core::Result<()> {
    let options = WriteOptions {
        format: ArchiveFormat::Rar4,
        method: 3,
        ..WriteOptions::default()
    };
    create_archive(Path::new("legacy.rar"), &[PathBuf::from("legacy")], &options)?;
    Ok(())
}
```

`create_archive_rar4` is also exported for direct RAR4 creation. RAR4 creation
supports stored/compressed members, directories, symlinks, comments, filters,
multi-volume splitting, RR4/recovery volumes and password/header encryption
within the limits documented in the crate (`RarError::UnsupportedFeature` for
unsupported requests such as BLAKE2sp hashes in RAR4).

### Attached ACL and alternate-stream services (RAR5)

```rust
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use rar_core::{AttachedServices, create_archive, WriteOptions};

fn create_with_stream() -> rar_core::Result<()> {
    let mut attached = BTreeMap::new();
    attached.insert(
        "file.txt".to_string(),
        AttachedServices {
            acl: None,
            streams: vec![(":Zone.Identifier".to_string(), b"[ZoneTransfer]\r\n".to_vec())],
        },
    );
    let options = WriteOptions {
        attached_services: attached,
        ..WriteOptions::default()
    };
    create_archive(
        Path::new("streams.rar"),
        &[PathBuf::from("file.txt")],
        &options,
    )?;
    Ok(())
}
```

Keys match the stored archive name, or the basename when no exact path
matches. Stream names must start with `:` and contain neither `/` nor `\`.

## In-place archive operations

The crate provides high-level functions that edit an archive on disk. The CLI
commands are thin wrappers around these functions. Availability depends on the
format, for example deleting from solid or multi-volume RAR4 archives is not
supported, while RAR5 delete supports solid and encrypted archives. Functions
return `RarError::UnsupportedFeature` or `RarError::Locked` when an operation
cannot be applied safely.

| Function | Purpose |
| --- | --- |
| `read_archive_comment(path, password)` | Read a RAR4/RAR5 comment |
| `add_comment_rar5(path, comment)` / `add_comment_rar5_with_password(...)` | Replace a RAR5 comment |
| `add_comment_rar4(path, comment)` / `add_comment_rar4_with_password(...)` | Replace a RAR4 comment |
| `lock_archive(path)` / `lock_archive_with_password(path, password)` | Set the archive lock flag |
| `is_archive_locked(path)` | Query the lock flag |
| `delete_entries_rar5(path, patterns)` / `delete_entries_rar5_with_password(...)` | Delete matching members from RAR5 |
| `delete_entries_rar4(path, patterns)` / `delete_entries_rar4_with_password(...)` | Delete matching members from RAR4 |
| `add_recovery_record_rar5(path, percent)` / `add_recovery_record_rar5_with_password(...)` | Add/replace an RR5 record |
| `add_recovery_record_rar4(path, amount, is_percent)` / `update_recovery_record_rar4(...)` | Add/replace RR4 records |
| `create_rev_volumes_rar5(path, rec_count)` / `create_rev_volumes_rar4(path, rec_count)` | Create `.rev` recovery volumes |
| `ch_update_rar5_with_password(path, lowercase, uppercase, save_metadata, password)` | Rename/lowercase members and save main metadata |
| `restore_archive_metadata_rar5(path)` | Restore original name/time from RAR5 metadata |
| `archive_has_encrypted_headers(path)` / `archive_main_flags(path)` | Inspect archive properties |
| `sfx_payload_offset(data)` / `build_sfx_bytes(archive, module)` / `strip_sfx_bytes(data)` | SFX helpers |

Pattern matching in delete functions accepts archive member patterns with `*`
and `?`; matching is also attempted against the member basename.

Example: add a comment and a recovery record to a RAR5 archive:

```rust
use std::path::Path;
use rar_core::{add_comment_rar5, add_recovery_record_rar5};

fn update_archive(path: &Path) -> rar_core::Result<()> {
    add_comment_rar5(path, "verified release")?;
    add_recovery_record_rar5(path, 5)?; // 5% recovery record
    Ok(())
}
```

## Recovery and repair

### Repair a damaged archive using an embedded recovery record

```rust
use std::path::Path;
use rar_core::{repair_archive, repair_archive_file};

fn repair(path: &Path) -> rar_core::Result<()> {
    // In-memory: returns repaired bytes and a report.
    let data = std::fs::read(path)?;
    let (repaired, report) = repair_archive(&data)?;
    println!(
        "repaired {} sector(s); archive id {:02x?}",
        report.repaired_sectors, report.archive_id
    );
    if !report.damaged_sectors.is_empty() {
        std::fs::write("repaired.rar", &repaired)?;
    }

    // On disk: writes `fixed.<name>` next to the archive when repairs occur.
    let (fixed_path, report) = repair_archive_file(path)?;
    if let Some(p) = fixed_path {
        println!("repaired copy: {} ({} sectors)", p.display(), report.repaired_sectors);
    }
    Ok(())
}
```

`repair_archive` dispatches automatically for RAR5 and RAR4 data when the
format can be detected; `repair_archive_rar4` is also available directly.
`RepairReport` provides `protected_size`, `sector_size`, `data_sectors`,
`parity_sectors`, `archive_id`, `damaged_sectors` and `repaired_sectors`.

### Reconstruct missing or corrupt volumes from `.rev` files

```rust
use std::path::Path;
use rar_core::reconstruct_rev_path;

fn reconstruct(path: &Path) -> rar_core::Result<()> {
    let report = reconstruct_rev_path(path)?;
    for p in &report.reconstructed {
        println!("reconstructed {}", p.display());
    }
    for p in &report.renamed_bad {
        println!("renamed corrupt volume {}", p.display());
    }
    Ok(())
}
```

`reconstruct_rev_path` works for RAR5 and RAR4 volume sets. Corrupt existing
volumes are renamed to `*.bad` before the reconstructed volume is written.
`RevReconstructReport` fields are `data_count`, `rec_count`, `missing`,
`reconstructed`, and `renamed_bad`.

In addition, `Rar5VolumeSet::open_path` and `Rar4VolumeSet::open_path`
automatically load neighboring `.rev` files and reconstruct missing volumes in
memory during extraction when possible, without modifying the original files.
Lower-level `load_rev_set(path)` / `RevSet` are available for custom volume
reconstruction workflows.

## Error handling

All fallible operations return `rar_core::Result<T>`, i.e.
`std::result::Result<T, RarError>`. `RarError` implements `std::error::Error`,
`Display`, and is `Send + Sync`.

Important variants:

| Variant | When it occurs |
| --- | --- |
| `RarError::Io(io::Error)` | Filesystem/read/write failure |
| `RarError::InvalidSignature` | No recognized RAR signature |
| `RarError::UnsupportedFormat(&'static str)` | Wrong format or `.rev` used as archive |
| `RarError::UnsupportedVersion(u64)` | Unknown algorithm/container version |
| `RarError::UnsupportedFeature(String)` | Valid feature not available for this operation |
| `RarError::Truncated(&'static str)` | Unexpected end of data |
| `RarError::InvalidHeader(&'static str)` / `InvalidStream` / `InvalidExtra` / `InvalidService` | Malformed archive or compressed stream |
| `RarError::HeaderCrcMismatch { offset, expected, actual }` | Header checksum failure |
| `RarError::PathNotSafe(String)` | Unsafe extraction path or symlink target |
| `RarError::PasswordRequired` | Password needed for encrypted headers/data |
| `RarError::WrongPassword` | Password check value mismatch |
| `RarError::ChecksumMismatch { name, kind, expected, actual }` | File/service CRC or hash mismatch |
| `RarError::RecoveryFailed(String)` | Recovery record/volume repair failed |
| `RarError::LimitExceeded(&'static str)` | Size/header/resource bound exceeded |
| `RarError::Locked` | Archive is locked against modification |
| `RarError::NoFiles` | No input files or no members matched |

Typical handling:

```rust
use rar_core::{Rar13VolumeSet, ExtractOptions, RarError};

fn try_extract(path: &std::path::Path, password: Option<&str>) -> Result<(), String> {
    let options = ExtractOptions {
        password: password.map(str::to_string),
        ..ExtractOptions::default()
    };
    match Rar13VolumeSet::open_path(path).and_then(|set| set.extract(std::path::Path::new("out"), &options)) {
        Ok(report) => Ok(()),
        Err(RarError::WrongPassword) | Err(RarError::PasswordRequired) => {
            Err("a valid password is required".into())
        }
        Err(RarError::ChecksumMismatch { name, .. }) => Err(format!("corrupt entry: {name}")),
        Err(e) => Err(e.to_string()),
    }
}
```

## Low-level parsing and primitives

For tools that need format-level access, the crate exposes modules in addition
to high-level operations:

- `format::rar5::header` — `Rar5Header`, `HeaderType`, `HeaderPayload`,
  `FileHeader`, `parse_header_clear`, `read_header`.
- `format::rar5::extra` — main/file extra records (`File encryption`,
  `File hash`, `File time`, `Redirection`, `Unix owner`, `Service data`).
- `format::rar5::service` — `parse_quick_open`,
  `parse_recovery_record_header`, `parse_recovery_percent`, `read_data_area`.
- `format::rar5::rev` — `Rev5Header`, `Rev5Volume`.
- `format::rar4` — `Rar4Archive`, headers, payloads, `decode_rar4_unicode_name`.
- `format::rar13` — `Rar13Archive`, `Rar13Member`.
- `format::types` — `ArchiveKind`, `CompressionMethod`, `CompressionInfo`,
  `AlgorithmVersion`, `HostOs`, `FileHash`, signature helpers.
- `codec::rar5` — `Rar5Unpacker`, `DecodeStats`; `codec::rar4`,
  `codec::rar15`, `codec::rar20` — RAR4-family decoders.
- `encode` — `WriteOptions`, `create_archive`, filters, LZ encoders and
  recovery-record builders (`encode::rr`).
- `crypto` — `crc32`, `blake2sp`, AES/CBC helpers, RAR5 key derivation,
  RAR4 keys, legacy ciphers, GF(2^16)/GF(2^8) arithmetic.
- `archive_ops` — in-place operations, SFX helpers and detection helpers.

Example: inspect the main header and quick-open entries:

```rust
use std::fs::File;
use rar_core::{Rar5Archive, Result};

fn quick_open_summary(path: &str, password: Option<&str>) -> Result<()> {
    let archive = Rar5Archive::open_path_with_password(path, password.map(str::as_bytes))?;
    if let Some(main) = archive.main_header() {
        if let Some((flags, volume, _extras)) = main.main_header() {
            println!("main flags={flags:#x} volume={volume:?}");
        }
    }

    let mut reader = File::open(path)?;
    for entry in archive.quick_open_with_password(&mut reader, password.map(str::as_bytes))? {
        println!(
            "QO offset={} size={} data_size={} crc_ok={}",
            entry.offset, entry.size, entry.data_size, entry.crc_valid
        );
    }
    Ok(())
}
```

## Format support and limitations

Supported archive reading/extraction:

- **RAR5/RAR7**: methods 0..5, solid archives, BLAKE2sp/CRC32 verification,
  Delta/E8/E8E9/ARM filters, encrypted files and encrypted headers,
  multi-volume sets, `.rev` reconstruction, SFX, Unicode names, symlinks,
  hard links, file copies, Quick Open, comments, RR5.
- **RAR4**: stored and compressed members (RAR 2.9/3.x/4.x LZ+Huffman, PPMd,
  RAR 1.5/2.0 codecs, audio/filter codecs), solid archives, AES-128 and legacy
  encryption, split volumes, RR4 and `.rev` reconstruction, Unix symlinks,
  DOS/Unix metadata.
- **RAR 1.3/1.4**: stored members, directories, split/legacy volumes,
  encrypted members; compression methods other than store are not implemented
  for this format.

Archive creation:

- **RAR5** (`ArchiveFormat::Rar5`) is the default writer and supports
  compression levels 0..5, solid groups/sorting, encoder filters, multi-volume
  splitting, comments, Quick Open, BLAKE2sp/CRC32, RR5 and `.rev` volumes,
  AES-256 encryption for files and headers, metadata records and attached
  ACL/STM services.
- **RAR4** (`ArchiveFormat::Rar4`) writes a RAR 4.20-style container with
  stored/compressed members, directories, symlinks, comments, filters,
  multi-volume splitting, RR4/`.rev`, and AES-128 file/header encryption.
- Some in-place operations intentionally reject multi-volume, solid, locked or
  encrypted-header archives when rewriting would be unsafe or ambiguous. Check
  the function documentation or handle `RarError::UnsupportedFeature` and
  `RarError::Locked`.

For a list of CLI equivalents and supported switches, see the
[CLI reference](cli.md).
