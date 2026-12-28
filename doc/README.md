# rar-rs documentation

This directory contains documentation for applications and tools built with
`rar-core`, as well as the `rar-rs` command-line reference.

- [Library API guide](api.md) — using `rar-core` from Rust applications:
  reading archives, extracting safely, progress callbacks, creating archives,
  encryption, recovery, in-place operations, errors and low-level APIs.
- [CLI reference](cli.md) — commands, switches, configuration, logging,
  progress output and exit codes for the `rar-rs` executable.

For an overview of the project, see the [README](../README.md).

## Generating rustdoc

The Rust API reference includes every public item of `rar-core`:

```sh
cargo doc -p rar-core --no-deps --open
```

## Documentation conventions

- All archive paths passed to the library are ordinary `std::path::Path`
  values; member paths inside an archive are always handled as relative,
  validated paths during extraction.
- `result` values use `rar_core::Result<T>`, an alias for
  `std::result::Result<T, rar_core::RarError>`.
- Optional passwords are `Option<&[u8]>` for opening encrypted headers and
  `Option<String>` in extraction/creation options where the API needs to own
  the password for the duration of the operation.
