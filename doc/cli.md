# rar-rs CLI reference

`rar-rs` is the command-line executable built on `rar-core`. It supports
listing, extracting, testing, creating, repairing and editing RAR archives
across RAR 1.3/1.4, RAR4 and RAR5/RAR7 formats.

```text
rar-rs <command> [switches] <archive> [paths...]
```

Run `rar-rs --help` (or `rar-rs -iver` / `rar-rs --version`) for the built-in
summary.

## Progress output

`x`, `e`, `t`, `p`, `a`, `u`, `f`, `m`, and `mf` display compression or
decompression progress on `stderr`:

```text
Compressing:    42% | elapsed 00:00:05 | estimated 00:00:12 | remaining 00:00:07
Decompressing:  73% | elapsed 00:00:09 | estimated 00:00:12 | remaining 00:00:03
Testing:       100% | elapsed 00:00:01 | estimated 00:00:01 | remaining 00:00:00
```

Each line reports:

- completion percentage,
- elapsed time,
- estimated total duration (shown as `--:--:--` until enough bytes have been
  processed to estimate it),
- estimated remaining time.

On an interactive terminal the line is redrawn in place; when output is
redirected it is emitted as periodic lines. Progress is suppressed along with
normal status output by `-idq` or `-inul`.

## Commands

### Listing and inspection

| Command | Description |
| --- | --- |
| `l <archive>` | Simple listing: size, packed size, ratio, name |
| `lt <archive>` | Technical listing: all file metadata and services |
| `info <archive>` | Header summary and header list |
| `v`, `vt`, `vta <archive>` | Aliases for `lt` |
| `vb <archive>` | Alias for `l` |
| `i <archive>` | Alias for `info` |
| `rev <file.rev>` | Inspect a RAR5 `.rev` recovery volume header |
| `r <archive>` | Repair damaged sectors using an embedded recovery record |
| `rc <volume.rar\|file.rev>` | Reconstruct missing/corrupt volumes from `.rev` files |

Notes:

- `l`, `lt`, and `info` accept `-p<pwd>` for encrypted headers/archives.
- `r` writes `fixed.<name>` next to the archive when repairs were needed.
- `rc` renames corrupt existing volumes to `*.bad` and writes reconstructed
  volumes.
- `lt`/`info` support RAR5, RAR4 and RAR 1.3/1.4 archives.

### Extraction and testing

```sh
rar-rs x [-o+|-o-] [-p<pwd>] <archive> [dest]   # extract with paths
rar-rs e [-o+|-o-] [-p<pwd>] <archive> [dest]   # extract without paths
rar-rs t [-p<pwd>] <archive>                    # test checksums (dry run)
rar-rs p [-p<pwd>] <archive> <pattern...>       # print matched files to stdout
```

Extraction switches:

| Switch | Description |
| --- | --- |
| `-o+`, `-o`, `-y` | Overwrite existing files (default) |
| `-o-` | Skip existing files |
| `-p<pwd>` | Password for encrypted headers/file data; bare `-p` prompts on stdin |
| `-idq`, `-inul` | Quiet mode: suppress status output and progress |
| `-ts-` | Do not restore file times |
| `-ts[m,c,a,p]` | Restore/select time metadata (default enabled) |
| `-ow` | Request owner restoration metadata where supported |
| `-mt<threads>` | RAR5 extraction/test worker threads (block-parallel decoding + parallel hashing) |
| `-ams`, `-amr`, `-am` | Accepted for compatibility |

Extraction behavior:

- Member paths are validated against traversal and absolute paths; `e`
  flattens directory components.
- Existing files are overwritten by default unless `-o-` is used.
- Checksums are verified; corrupt partial files are removed.
- `t` performs the complete decompression and verification without writing
  extracted files.
- `p` extracts to a temporary directory and writes matching file contents to
  `stdout`; patterns accept `*` and `?` and match full member names or
  basenames.

### Creating archives

```sh
rar-rs a [switches] <archive.rar> <files-or-dirs...>
```

Common creation switches:

| Switch | Description |
| --- | --- |
| `-ma5` | Create a RAR5/RAR7 archive (default) |
| `-ma4` | Create a RAR4 archive |
| `-m0` .. `-m5` | Compression method: store (0) through maximal (5); varies search depth, lazy (`m1–m3`) vs optimal (`m4–m5`) parsing, and automatic filters (`m1` none, `m2` executables only, `m3+` executables + delta) |
| `-md<size>[k/m/g]` | Dictionary size (128 KiB–2 GiB, rounded up to a power of two); defaults by method: m1 1 MiB, m2 2 MiB, m3 4 MiB, m4 16 MiB, m5 64 MiB |
| `-mt<threads>` | Number of worker threads for independent files of non-solid RAR5 archives (default 1; bare `-mt` uses available CPUs; solid archives stay sequential) |
| `-s` | Enable solid compression |
| `-s-`, `-s=-` | Disable solid compression |
| `-sNf` | Reset solid group after N files |
| `-s<size>[k\|m\|g]` | Reset solid group after approximately that many bytes |
| `-s=e` | Reset solid group when file extension changes |
| `-s=v` | Reset solid group at each new volume |
| `-ds` | Disable solid file sorting/`rarfiles.lst` ordering |
| `-mc...` | Encoder filters: `-mc-` disable all; `-mcD+`/`-mcD-` delta; `-mcE+`/`-mcE-` executables; optional channel count for delta (`-mc4D+`) |
| `-v<size>[b\|k\|m\|g]` | Split into volumes (for example `-v100m`, `-v1500b`) |
| `-rr[N]` | Add recovery record with N% (default 3) |
| `-rrN%`, `-rrNp` | Recovery record amount explicitly in percent |
| `-rrN` | For RAR4: recovery amount in sectors by default; percent with `%`/`p` |
| `-rv<N>` | Create N `.rev` recovery volumes (requires `-v`) |
| `-p<pwd>` | Encrypt file data |
| `-hp<pwd>` | Encrypt headers and file data; bare `-hp` reads from stdin |
| `-htb` / `-htc` | Use BLAKE2sp hash records / use CRC32 (default) |
| `-z<file>` / `-z` | Store archive comment from file / stdin |
| `-qo`, `-qo+`, `-qo-` | Quick Open service: auto (default), always, never |
| `-sfx[=module]` | Produce a single-file SFX archive using an SFX module |
| `-ts-`, `-ts[m,c,a,p]` | Timestamp metadata switches |
| `-mt<threads>` | Worker threads for RAR5 block-parallel decompression and parallel CRC/BLAKE2sp (extraction/test; default 1; bare `-mt` uses all CPUs) |
| `-ow` | Store Unix owner/group metadata |
| `-ams`, `-am` | Save original archive name/time in main metadata |
| `-amr` | Accepted metadata switch |
| `-os` | Request alternate streams; with `file:stream` inputs, stores the supplied stream data |
| `-o+`, `-o`, `-y` | Accepted for overwrite compatibility |
| `-idq`, `-inul` | Quiet mode: suppress status output and progress |

SFX module lookup order:

1. Explicit module path (an `.sfx` extension is tried if the path has none).
2. `RAR_SFX` environment variable.
3. `default.sfx` in the current directory.
4. `default.sfx` next to the executable or in its parent directories.

### Updating, freshening and moving

```sh
rar-rs u   [switches] <archive> <files...>  # add/update files
rar-rs f   [switches] <archive> <files...>  # update only newer files
rar-rs m   [switches] <archive> <files...>  # add/update then remove source files
rar-rs mf  [switches] <archive> <files...>  # freshen then remove source files
```

`u`/`f`/`m`/`mf` understand:

- `-ma4` / `-ma5`, `-m0..-m5`, `-md<size>`, `-mt<threads>`, `-s`, `-s-`/`-s=-`, `-s=...`, `-ds`, `-mc...`
- `-p<pwd>` / `-hp<pwd>`
- `-qo`, `-qo+`, `-qo-`
- `-htb` / `-htc`
- metadata switches `-ts...`, `-ow`, `-os`, `-ams`, `-amr`
- `-idq` / `-inul`, `-o+` / `-o` / `-y`

When the archive exists, it is extracted to a temporary directory, updated,
and recreated with its previous format, solid setting, header encryption and
comment preserved. If the archive does not exist, `u`/`m`/`mf` create it (and
`f` fails with "no files matching"). `m`/`mf` remove the source files only
after successful archive creation/update.

### Deleting, printing and comments

```sh
rar-rs d  [-p<pwd>] <archive> <pattern...>
rar-rs p  [-p<pwd>] <archive> <pattern...>
rar-rs c  [-p<pwd>] [-z<file>] <archive> [comment]
rar-rs cw [-p<pwd>] <archive> [out-file]
```

- `d` deletes members matching the supplied names/patterns. Supports RAR5
  (including solid and encrypted archives with `-p`) and RAR4 non-solid
  single-volume archives. Returns the count of deleted members.
- `p` prints matching member contents to stdout.
- `c` adds/replaces the archive comment for RAR4 or RAR5. The comment can be
  supplied as positional text (joined with spaces), read from `-z<file>`, or
  read from stdin when `-z` is given without a file or when no comment
  argument is supplied.
- `cw` writes the stored comment to stdout or to the given output file.

### Locking, recovery records and recovery volumes

```sh
rar-rs k      [-p<pwd>] <archive>
rar-rs rr[N]  [-p<pwd>] <archive>
rar-rs rv[N]  <archive>
```

- `k` sets the archive lock flag. Locked archives refuse modifications with
  exit code `4`. Works for RAR5, RAR4 and RAR 1.3/1.4; `-p` is needed for
  encrypted-header RAR5 archives.
- `rr` adds or replaces the recovery record. The default amount is 3%. For
  RAR5 the amount is always a percentage; for RAR4 append `%`/`p` to request a
  percentage instead of sectors.
- `rv` creates N `.rev` recovery volumes (default 1) for an existing
  multi-volume archive (RAR5 or RAR4).

### SFX conversion

```sh
rar-rs s[module] <archive>    # create <archive>.sfx next to the archive
rar-rs s- <archive.sfx|rar>   # remove the SFX module
```

`-sfx` and `-sfx=module` are accepted as switches as well. For conversion to
SFX, the source archive is preserved and a `.sfx` file is written next to it;
`a -sfx` produces a single `.sfx` archive instead of a separate `.rar`.
`-idq` / `-inul` suppress output where applicable.

### Metadata and timestamps (`ch`)

```sh
rar-rs ch [switches] <archive>
```

Without modification switches, `ch` behaves like `info`. Modification
switches (RAR5 only for name/metadata changes):

| Switch | Description |
| --- | --- |
| `-cl` | Lowercase member names |
| `-cu` | Uppercase member names |
| `-ams`, `-am` | Save current archive name/time in main metadata |
| `-amr` | Restore archive name/time from metadata (renames file) |
| `-tl` | Set archive mtime to the latest member mtime |
| `-tk` | Keep the archive's own mtime |
| `-tk<YYYYMMDDHHMMSS>` | Set archive mtime to an explicit local date/time |
| `-p<pwd>` | Password for encrypted-header RAR5 archives |
| `-z<file>` / `-z` | Comment shortcuts (delegates to `c`) |
| `-idq`, `-inul` | Quiet mode |

`-amr` requires plaintext headers; for encrypted headers the tool reports an
unsupported/missing-feature error.

## Configuration and logging

### Configuration files and environment

Unless `-cfg-` is present, `rar-rs` loads extra switches from:

- Windows: `%APPDATA%\rar\rar.ini`, then `rar.ini` next to the executable.
- Other platforms: `$XDG_CONFIG_HOME/rar/rar.conf`, `$HOME/.rarrc`, then
  `/etc/.rarrc`.

The first existing file is used. It may contain:

```ini
; comments start with # or ;
switches=-m3 -s
switches_a=-ma5 -idq
```

- `switches=...` applies to all supported commands.
- `switches_<cmd>=...` applies to a specific command (for example
  `switches_x`, `switches_a`, `switches_lt`).
- Only tokens beginning with `-` are kept; quoting and `#` comments are
  understood.
- `RARINISWITCHES` in the environment adds switches in the same syntax.
- `-cfg-` disables both config files and `RARINISWITCHES`.
- Switch precedence is: built-in defaults, config file, `RARINISWITCHES`,
  command-line arguments (later switches override earlier ones).

### Error log (`-ilog`)

```sh
rar-rs t missing.rar -ilog
rar-rs t missing.rar -ilog=errors.log
```

On error, `-ilog[=path]` appends an entry to a UTF-16LE file with BOM. The
default path is `$HOME/.rarlog` on Unix and `$HOME/rar.log` on Windows. Relative
paths are resolved against `$HOME`.

### Name log (`-log`)

```sh
rar-rs a -logAF=created.log arc.rar files/
rar-rs x -logF=extracted.log arc.rar out/
```

`-log[AFPU][=file]` writes archive/file names processed by the command:

- `A` — archive name(s),
- `F` — file names (input names for `a/u/f/m/mf`, member names otherwise),
- `P` — append instead of truncate,
- default file name: `rarinfo.log`.

### Redirect all output to stderr (`-ierr`)

`-ierr` re-runs the command and forwards both its normal output and errors to
`stderr`, leaving `stdout` empty. This is useful when `rar-rs` is invoked from
scripts that require error text on stderr (for example, while printing data
with `p`).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `2` | Other error (I/O, invalid archive/header, unsupported feature, ...) |
| `3` | Checksum mismatch |
| `4` | Archive is locked |
| `6` | File not found |
| `10` | Invalid signature, unsupported format, or no files matched |
| `11` | Password required or wrong password |

Error messages are printed as:

```text
rar-rs: error: <message>
```

## Examples

```sh
# Inspect
rar-rs l archive.rar
rar-rs lt -psecret encrypted-headers.rar
rar-rs info archive.rar
rar-rs rev archive.part1.rev

# Extract and test
rar-rs x archive.rar output/
rar-rs e -o- archive.rar output/
rar-rs t archive.rar
rar-rs p archive.rar docs/readme.txt > readme.txt

# Create
rar-rs a -m3 backup.rar src Cargo.toml
rar-rs a -ma4 -m3 legacy.rar docs/
rar-rs a -m5 -s -htb -rr5 solid.rar src/
rar-rs a -m3 -psecret -qo+ enc.rar secret/
rar-rs a -m0 -v100m -rv2 volumes.rar data/
rar-rs a -zcomment.txt -m3 release.rar dist/

# Update / delete / comments
rar-rs u -m3 backup.rar new-file.txt
rar-rs f archive.rar changed-files/
rar-rs m archive.rar files-to-move/
rar-rs d archive.rar temp/
rar-rs c archive.rar "Release 1.0"
rar-rs cw archive.rar comment-out.txt

# Recovery
rar-rs r damaged.rar
rar-rs rc archive.part1.rar
rar-rs rr10 archive.rar
rar-rs rv1 archive.part1.rar
```
