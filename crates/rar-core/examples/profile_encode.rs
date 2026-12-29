//! Encoder phase/counter profiler for `rar-rs` (requires `--features profile`).
//!
//! Usage:
//!   cargo run --release --offline -p rar-core --features profile \
//!       --example profile_encode -- [--method N] [--dict-mib N] [--solid] \
//!       [--no-filters] <file-or-directory>...
//!
//! Directories are walked recursively (regular files only, sorted by path).
//! With profile disabled the tool still runs but all counters/timings are zero.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rar_core::encode::filter::{EncoderFilterOptions, FilterMode};
use rar_core::profile::{enabled, ProfileStats};
use rar_core::encode::lz::LzEncoder;

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let meta = fs::metadata(path)?;
    if meta.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    if meta.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(path)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        entries.sort();
        for entry in entries {
            collect_files(&entry, out)?;
        }
    }
    Ok(())
}

fn ns_to_s(ns: u64) -> f64 {
    ns as f64 / 1e9
}

fn phase_line(name: &str, ns: u64, total_ns: u64) {
    let pct = if total_ns > 0 {
        100.0 * ns as f64 / total_ns as f64
    } else {
        0.0
    };
    println!("  {name:<26} {:10.3} s  ({pct:5.1} %)", ns_to_s(ns));
}

fn rate(name: &str, count: u64, mib: f64, bytes: u64) {
    let per_mib = if mib > 0.0 { count as f64 / mib } else { 0.0 };
    let per_byte = if bytes > 0 {
        count as f64 / bytes as f64
    } else {
        0.0
    };
    println!("  {name:<26} {count:>14}  {per_mib:>12.2}/MiB  {per_byte:>8.3}/byte");
}

fn print_report(name: &str, p: &ProfileStats, wall_s: f64) {
    let mib = p.input_bytes as f64 / (1024.0 * 1024.0);
    let total_ns = p.total_ns.max(1);
    println!("\n=== {name} ===");
    println!(
        "files {} | input {:.2} MiB ({} o) | output {} o ({:.2} %) | wall example {:.3} s | encode total {:.3} s",
        p.files,
        mib,
        p.input_bytes,
        p.output_bytes,
        if p.input_bytes > 0 {
            100.0 * p.output_bytes as f64 / p.input_bytes as f64
        } else {
            0.0
        },
        wall_s,
        ns_to_s(p.total_ns)
    );
    println!("Phases (part du temps encode total) :");
    phase_line("filter (détection+transf.)", p.filter_ns, total_ns);
    phase_line("parse total", p.parse_ns, total_ns);
    phase_line("  precompute hints (tables)", p.precompute_ns, total_ns);
    phase_line("  parse loop (matcher+DP)", p.parse_loop_ns, total_ns);
    phase_line("  parse backtrack+émission", p.parse_emit_ns, total_ns);
    phase_line("huffman encode_block total", p.huffman_ns, total_ns);
    phase_line("  comptage fréquences", p.huffman_counts_ns, total_ns);
    phase_line("  tables + write_tables", p.huffman_tables_ns, total_ns);
    phase_line("  écriture symboles", p.huffman_symbols_ns, total_ns);
    phase_line("sink finish (dernier bloc)", p.sink_flush_ns, total_ns);
    phase_line("commit history", p.commit_ns, total_ns);
    let phase_sum = p.filter_ns
        + p.parse_ns
        + p.sink_flush_ns
        + p.commit_ns;
    let other = total_ns.saturating_sub(phase_sum);
    phase_line("autres (alloc/copies...)", other, total_ns);
    println!(
        "  (note: huffman_ns est un sous-ensemble de parse_emit_ns et sink_flush_ns ;\n   parse_ns inclut precompute+loop+emit)"
    );

    println!("Flux / blocs :");
    println!(
        "  filter_records={} blocks={} symbols={} (littéraux={} rep={} new={} filtre={}) parser_symbols={}",
        p.filter_records,
        p.blocks,
        p.symbols,
        p.literals,
        p.match_rep,
        p.match_new,
        p.filter_symbols,
        p.parser_symbols
    );
    if p.blocks > 0 {
        println!(
            "  symboles/bloc moy={:.1} | bytes/symbole={:.3}",
            p.symbols as f64 / p.blocks as f64,
            if p.symbols > 0 {
                p.input_bytes as f64 / p.symbols as f64
            } else {
                0.0
            }
        );
    }
    println!("Compteurs parseur (par MiB et par octet entré) :");
    rate("positions", p.positions, mib, p.input_bytes);
    rate("hash_inserts", p.hash_inserts, mib, p.input_bytes);
    rate("match_len_calls", p.match_len_calls, mib, p.input_bytes);
    rate("chain_steps", p.chain_steps, mib, p.input_bytes);
    rate("rep_checks", p.rep_checks, mib, p.input_bytes);
    rate("rep_hits", p.rep_hits, mib, p.input_bytes);
    rate("short_candidates", p.short_candidates, mib, p.input_bytes);
    rate("short_hits", p.short_hits, mib, p.input_bytes);
    rate("mid_candidates", p.mid_candidates, mib, p.input_bytes);
    rate("mid_hits", p.mid_hits, mib, p.input_bytes);
    rate("deep_candidates", p.deep_candidates, mib, p.input_bytes);
    rate("deep_hits", p.deep_hits, mib, p.input_bytes);
    rate("classic_candidates", p.classic_candidates, mib, p.input_bytes);
    rate("classic_hits", p.classic_hits, mib, p.input_bytes);
    rate("cache_hits", p.cache_hits, mib, p.input_bytes);
    rate("relax_calls", p.relax_calls, mib, p.input_bytes);
    rate("relax_iterations", p.relax_iterations, mib, p.input_bytes);
    rate("relax_updates", p.relax_updates, mib, p.input_bytes);
    rate(
        "rep_relax_iterations",
        p.rep_relax_iterations,
        mib,
        p.input_bytes,
    );
    rate("rep_relax_updates", p.rep_relax_updates, mib, p.input_bytes);
    rate(
        "literal_relax_updates",
        p.literal_relax_updates,
        mib,
        p.input_bytes,
    );
    if p.input_bytes > 0 {
        println!(
            "  débit encode total: {:.2} MiB/s | parse loop: {:.2} MiB/s | huffman: {:.2} MiB/s",
            mib / ns_to_s(total_ns).max(1e-9),
            if p.parse_loop_ns > 0 {
                mib / ns_to_s(p.parse_loop_ns).max(1e-9)
            } else {
                0.0
            },
            if p.huffman_ns > 0 {
                mib / ns_to_s(p.huffman_ns).max(1e-9)
            } else {
                0.0
            }
        );
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut method: u8 = 5;
    let mut dict_mib: u32 = 16;
    let mut solid = false;
    let mut no_filters = false;
    let mut threads: usize = 1;
    let mut paths: Vec<PathBuf> = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--method" => {
                method = args.next().and_then(|v| v.parse().ok()).unwrap_or(5);
            }
            "--dict-mib" => {
                dict_mib = args.next().and_then(|v| v.parse().ok()).unwrap_or(16);
            }
            "--solid" => solid = true,
            "--no-filters" => no_filters = true,
            "--threads" => {
                threads = args.next().and_then(|v| v.parse().ok()).unwrap_or(1);
            }
            other => paths.push(PathBuf::from(other)),
        }
    }
    if paths.is_empty() {
        eprintln!("usage: profile_encode [--method N] [--dict-mib N] [--solid] [--no-filters] <path>...");
        std::process::exit(2);
    }
    if !enabled() {
        eprintln!(
            "warning: built without `--features profile`; counters and timings will be zero"
        );
    }

    let mut files = Vec::new();
    for p in &paths {
        if let Err(e) = collect_files(p, &mut files) {
            eprintln!("cannot collect {}: {e}", p.display());
            std::process::exit(1);
        }
    }
    if files.is_empty() {
        eprintln!("no regular files found");
        std::process::exit(1);
    }

    let dict_size = dict_mib.saturating_mul(1024 * 1024);
    let filters = if no_filters {
        let mut f = EncoderFilterOptions::default();
        f.executable = FilterMode::Disabled;
        f.delta = FilterMode::Disabled;
        f
    } else {
        EncoderFilterOptions::default()
    };

    let mut encoder = if !solid && method >= 4 {
        LzEncoder::with_dictionary_method_and_key_table(dict_size, method)
    } else {
        LzEncoder::with_dictionary_and_method(dict_size, method)
    };
    encoder.set_threads(threads);

    let mut total = ProfileStats::default();
    let t_wall = Instant::now();
    let mut solid_next = false;
    for file in &files {
        let data = match fs::read(file) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("skip {}: {e}", file.display());
                continue;
            }
        };
        let packed = match encoder.encode_with_filters_progress(
            &data,
            solid && solid_next,
            &filters,
            None,
        ) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("encode {} failed: {e}", file.display());
                std::process::exit(1);
            }
        };
        if solid {
            solid_next = true;
        }
        let _ = &packed;
        total.merge(&encoder.take_profile());
    }
    let wall_s = t_wall.elapsed().as_secs_f64();
    let label = format!(
        "method m{method}, dict {dict_mib} MiB, {} fichier(s), threads={} {}",
        files.len(),
        threads,
        if solid { ", solide" } else { ", non solide" }
    );
    print_report(&label, &total, wall_s);
    if !enabled() {
        println!("\n(Relancer avec --features profile pour obtenir les compteurs/timings.)");
    }
}
