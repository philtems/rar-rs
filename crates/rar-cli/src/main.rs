use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::{Cursor, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rar_core::crypto::aes::cbc_decrypt;
use rar_core::crypto::crc::crc32;
use rar_core::crypto::rar5::Rar5Keys;
use rar_core::format::rar5::extra::{
    FileEncryption, FileExtraRecord, FileHashRecord, FileTimeRecord, MainExtraRecord,
};
use rar_core::format::rar5::header::{FileHeader, HeaderPayload, Rar5Header};
use rar_core::format::rar5::rev::Rev5Header;
use rar_core::format::rar5::service::{
    parse_quick_open, parse_recovery_percent, parse_recovery_record_header,
};
use rar_core::format::types::{ArchiveKind, CompressionMethod, HostOs};
use rar_core::{
    ExtractOptions, Rar13Archive, Rar13VolumeSet, Rar4Archive, Rar4VolumeSet, Rar5Archive,
    Rar5VolumeSet, RarError, WriteOptions,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const AUTHOR: &str = rar_core::AUTHOR;
const YEAR: &str = rar_core::YEAR;
const WEBSITE: &str = rar_core::WEBSITE;

fn print_version_info() {
    println!("rar-rs {VERSION}");
    println!("Author   : {AUTHOR}");
    println!("Year     : {YEAR}");
    println!("Website  : {WEBSITE}");
}

struct ProgressState {
    label: &'static str,
    enabled: bool,
    tty: bool,
    start: Instant,
    done: u64,
    total: u64,
    last_emit: Option<Instant>,
    last_done: u64,
    last_total: u64,
    last_line_len: usize,
    printed_any: bool,
    finished: bool,
}

/// Single-line progress display with percentage, elapsed time, estimated total
/// duration and estimated remaining time.
struct ProgressDisplay {
    state: Arc<Mutex<ProgressState>>,
}

impl ProgressDisplay {
    fn new(label: &'static str, quiet: bool) -> Self {
        let enabled = !quiet;
        let tty = enabled && std::io::stderr().is_terminal();
        Self {
            state: Arc::new(Mutex::new(ProgressState {
                label,
                enabled,
                tty,
                start: Instant::now(),
                done: 0,
                total: 0,
                last_emit: None,
                last_done: 0,
                last_total: 0,
                last_line_len: 0,
                printed_any: false,
                finished: false,
            })),
        }
    }

    fn callback(&self) -> rar_core::ProgressCallback {
        let state = Arc::clone(&self.state);
        rar_core::ProgressCallback::new(move |progress| update_progress(&state, progress))
    }

    fn finish(&self) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if !state.enabled || state.finished {
            state.finished = true;
            return;
        }
        let changed =
            !state.printed_any || state.done != state.last_done || state.total != state.last_total;
        let has_progress = state.printed_any || state.done != 0 || state.total != 0;
        if changed && has_progress {
            render_progress(&mut state, Instant::now());
        }
        if state.tty && state.printed_any {
            let mut err = std::io::stderr().lock();
            let _ = err.write_all(b"\n");
            let _ = err.flush();
        }
        state.finished = true;
    }
}

fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    let hours = secs / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

fn render_progress(state: &mut ProgressState, now: Instant) {
    let elapsed = now.saturating_duration_since(state.start);
    let percent = if state.total == 0 {
        100u64
    } else {
        ((state.done.min(state.total) as f64) * 100.0 / state.total as f64).floor() as u64
    };
    let (estimated, remaining): (Option<Duration>, Option<Duration>) = if state.total == 0 {
        (Some(elapsed), Some(Duration::ZERO))
    } else if state.done == 0 {
        (None, None)
    } else if state.done >= state.total {
        (Some(elapsed), Some(Duration::ZERO))
    } else {
        let est =
            Duration::from_secs_f64(elapsed.as_secs_f64() * state.total as f64 / state.done as f64);
        let rem = est.checked_sub(elapsed).unwrap_or(Duration::ZERO);
        (Some(est), Some(rem))
    };
    let unknown = || "--:--:--".to_string();
    let line = format!(
        "{:<14} {:>3}% | elapsed {} | estimated {} | remaining {}",
        format!("{}:", state.label),
        percent,
        format_duration(elapsed),
        estimated.map(format_duration).unwrap_or_else(unknown),
        remaining.map(format_duration).unwrap_or_else(unknown),
    );
    if state.tty {
        let mut err = std::io::stderr().lock();
        let mut out = format!("\r{line}");
        if state.last_line_len > line.len() {
            out.push_str(&" ".repeat(state.last_line_len - line.len()));
        }
        let _ = err.write_all(out.as_bytes());
        let _ = err.flush();
    } else {
        eprintln!("{line}");
    }
    state.last_line_len = line.len();
    state.last_done = state.done;
    state.last_total = state.total;
    state.last_emit = Some(now);
    state.printed_any = true;
}

fn update_progress(shared: &Arc<Mutex<ProgressState>>, progress: rar_core::Progress) {
    let Ok(mut state) = shared.lock() else {
        return;
    };
    if !state.enabled || state.finished {
        return;
    }
    state.done = progress.done;
    state.total = progress.total;
    let now = Instant::now();
    let complete = progress.total == 0 || progress.done >= progress.total;
    let interval = if state.tty {
        Duration::from_millis(80)
    } else {
        Duration::from_millis(400)
    };
    let due = state
        .last_emit
        .is_none_or(|last| now.duration_since(last) >= interval);
    let unchanged =
        state.printed_any && state.last_done == state.done && state.last_total == state.total;
    if (!state.printed_any || complete || due) && !unchanged {
        render_progress(&mut state, now);
    }
}

fn exit_code_for(e: &RarError) -> u8 {
    match e {
        RarError::InvalidSignature | RarError::UnsupportedFormat(_) | RarError::NoFiles => 10,
        RarError::WrongPassword | RarError::PasswordRequired => 11,
        RarError::ChecksumMismatch { .. } => 3,
        RarError::Locked => 4,
        RarError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound => 6,
        _ => 2,
    }
}

fn main() -> ExitCode {
    let raw: Vec<String> = env::args().skip(1).collect();
    if raw.iter().any(|a| a == "-ierr") && env::var_os("RAR_RS_IERR_CHILD").is_none() {
        let Ok(exe) = env::current_exe() else {
            return ExitCode::from(1);
        };
        let Ok(out) = Command::new(exe)
            .args(&raw)
            .env("RAR_RS_IERR_CHILD", "1")
            .output()
        else {
            return ExitCode::from(1);
        };
        let _ = std::io::stderr().write_all(&out.stdout);
        let _ = std::io::stderr().write_all(&out.stderr);
        return ExitCode::from(out.status.code().unwrap_or(1) as u8);
    }
    let prepared = prepare_args(raw);
    let result = run(&prepared.args);
    write_name_logs(&prepared.logs, &prepared.args);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let msg = format!("rar-rs: error: {e}");
            eprintln!("{msg}");
            if prepared.ilog.is_some() {
                let mut log_msg = msg.clone();
                if let Some(a) = positional_args(&prepared.args).first() {
                    if !log_msg.contains(a) {
                        log_msg.push_str(&format!(" [{a}]"));
                    }
                }
                write_error_log(prepared.ilog.as_deref(), &log_msg);
            }
            ExitCode::from(exit_code_for(&e))
        }
    }
}

#[derive(Debug, Clone)]
struct LogSpec {
    archives: bool,
    files: bool,
    append: bool,
    path: PathBuf,
}

struct Prepared {
    args: Vec<String>,
    logs: Vec<LogSpec>,
    ilog: Option<PathBuf>,
}

fn split_cfg_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                } else if c.is_whitespace() {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                } else if c == '#' && cur.is_empty() {
                    break;
                } else {
                    cur.push(c);
                }
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn config_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        if let Some(app) = env::var_os("APPDATA") {
            out.push(PathBuf::from(app).join("rar").join("rar.ini"));
        }
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                out.push(dir.join("rar.ini"));
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = env::var_os("XDG_CONFIG_HOME") {
            out.push(PathBuf::from(xdg).join("rar").join("rar.conf"));
        }
        if let Some(home) = env::var_os("HOME") {
            out.push(PathBuf::from(home).join(".rarrc"));
        }
        out.push(PathBuf::from("/etc/.rarrc"));
    }
    out
}

fn load_config_switches(cmd: &str) -> Vec<String> {
    for path in config_candidates() {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut global = Vec::new();
        let mut specific = Vec::new();
        let specific_key = format!("switches_{cmd}");
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let tokens: Vec<String> = split_cfg_tokens(value)
                .into_iter()
                .filter(|t| t.starts_with('-'))
                .collect();
            if key.eq_ignore_ascii_case("switches") {
                global.extend(tokens);
            } else if key.eq_ignore_ascii_case(&specific_key) {
                specific.extend(tokens);
            }
        }
        global.extend(specific);
        return global;
    }
    Vec::new()
}

fn command_accepts_config_switches(cmd: &str) -> bool {
    matches!(
        cmd,
        "x" | "e"
            | "t"
            | "l"
            | "lt"
            | "info"
            | "v"
            | "vt"
            | "vta"
            | "vb"
            | "i"
            | "a"
            | "u"
            | "f"
            | "m"
            | "mf"
            | "p"
            | "c"
            | "cw"
            | "k"
            | "d"
            | "ch"
    ) || cmd.starts_with('s')
        || cmd.starts_with("rr")
        || cmd.starts_with("rv")
}

fn resolve_ilog_path(name: Option<&str>) -> PathBuf {
    let default_name = if cfg!(windows) { "rar.log" } else { ".rarlog" };
    let file = name.filter(|s| !s.is_empty()).unwrap_or(default_name);
    let p = PathBuf::from(file);
    if p.is_absolute() {
        return p;
    }
    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home).join(p);
    }
    p
}

fn parse_log_spec(token: &str, logs: &mut Vec<LogSpec>) {
    let rest = &token[4..];
    let (fmt, name) = match rest.split_once('=') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let mut archives = false;
    let mut files = false;
    let mut append = false;
    for ch in fmt.chars() {
        match ch.to_ascii_uppercase() {
            'A' => archives = true,
            'F' => files = true,
            'P' => append = true,
            'U' => {}
            _ => {}
        }
    }
    if !archives && !files {
        archives = true;
    }
    let filename = name.filter(|s| !s.is_empty()).unwrap_or("rarinfo.log");
    logs.push(LogSpec {
        archives,
        files,
        append,
        path: PathBuf::from(filename),
    });
}

fn prepare_args(raw: Vec<String>) -> Prepared {
    if raw.is_empty() {
        return Prepared {
            args: raw,
            logs: Vec::new(),
            ilog: None,
        };
    }
    let cmd = raw[0].clone();
    if cmd.starts_with('-') || cmd == "help" {
        let args = raw
            .into_iter()
            .filter(|a| a != "-ierr" && a != "-cfg-")
            .collect();
        return Prepared {
            args,
            logs: Vec::new(),
            ilog: None,
        };
    }
    let cfg_disabled = raw[1..].iter().any(|a| a == "-cfg-");
    let mut config = Vec::new();
    let mut env_switches = Vec::new();
    if !cfg_disabled && command_accepts_config_switches(&cmd) {
        config = load_config_switches(&cmd);
        if let Ok(v) = env::var("RARINISWITCHES") {
            env_switches = split_cfg_tokens(&v)
                .into_iter()
                .filter(|t| t.starts_with('-'))
                .collect();
        }
    }
    let mut merged = Vec::new();
    merged.push(cmd);
    merged.extend(config);
    merged.extend(env_switches);
    merged.extend(raw.into_iter().skip(1));

    let mut args = vec![merged[0].clone()];
    let mut logs = Vec::new();
    let mut ilog = None;
    let mut stop = false;
    for tok in merged.into_iter().skip(1) {
        if !stop && tok == "--" {
            stop = true;
            args.push(tok);
            continue;
        }
        if !stop {
            if tok == "-cfg-" || tok == "-ierr" {
                continue;
            }
            if let Some(rest) = tok.strip_prefix("-ilog") {
                let rest = rest.strip_prefix('=').unwrap_or(rest);
                ilog = Some(resolve_ilog_path(if rest.is_empty() {
                    None
                } else {
                    Some(rest)
                }));
                continue;
            }
            if tok.starts_with("-log") {
                parse_log_spec(&tok, &mut logs);
                continue;
            }
        }
        args.push(tok);
    }
    Prepared { args, logs, ilog }
}

fn positional_args(args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut stop = false;
    for tok in args.iter().skip(1) {
        if !stop && tok == "--" {
            stop = true;
            continue;
        }
        if !stop && tok.starts_with('-') && tok.len() > 1 {
            continue;
        }
        out.push(tok.as_str());
    }
    out
}

fn extract_password_from_args(args: &[String]) -> Option<String> {
    let mut stop = false;
    let mut pw = None;
    for tok in args.iter().skip(1) {
        if !stop && tok == "--" {
            stop = true;
            continue;
        }
        if stop || !tok.starts_with('-') {
            continue;
        }
        if let Some(rest) = tok.strip_prefix("-hp") {
            if !rest.is_empty() {
                pw = Some(rest.to_string());
            }
        } else if let Some(rest) = tok.strip_prefix("-p") {
            if !rest.is_empty() {
                pw = Some(rest.to_string());
            }
        }
    }
    pw
}

fn archive_member_names(path: &Path, password: Option<&str>) -> Vec<String> {
    let Ok(data) = std::fs::read(path) else {
        return Vec::new();
    };
    let kind = detect_archive_kind(&data);
    let pw = password.map(str::as_bytes);
    match kind {
        ArchiveKind::Rar5 => Rar5Archive::open_with_password(Cursor::new(data), pw)
            .map(|ar| {
                ar.files()
                    .filter_map(|h| h.file_header().map(|f| f.name.clone()))
                    .collect()
            })
            .unwrap_or_default(),
        ArchiveKind::Rar4 => Rar4Archive::open_with_password(Cursor::new(data), pw)
            .map(|ar| {
                ar.headers
                    .iter()
                    .filter_map(|h| match &h.payload {
                        rar_core::format::rar4::Rar4Payload::File(f) => Some(f.name.clone()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        ArchiveKind::Rar13_14 => Rar13Archive::open(Cursor::new(data))
            .map(|ar| ar.members.iter().map(|m| m.name.clone()).collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn write_name_logs(logs: &[LogSpec], args: &[String]) {
    if logs.is_empty() {
        return;
    }
    let pos = positional_args(args);
    let archive = pos.first().copied();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    let password = extract_password_from_args(args);
    for spec in logs {
        let mut lines: Vec<String> = Vec::new();
        if spec.archives {
            if let Some(a) = archive {
                lines.push(a.to_string());
            }
        }
        if spec.files {
            if matches!(cmd, "a" | "u" | "f" | "m" | "mf") {
                for p in pos.iter().skip(1) {
                    lines.push((*p).to_string());
                }
            } else if let Some(a) = archive {
                let names = archive_member_names(Path::new(a), password.as_deref());
                if names.is_empty() {
                    lines.push(a.to_string());
                } else {
                    lines.extend(names);
                }
            }
        }
        if lines.is_empty() {
            continue;
        }
        let mut content = lines.join("\n");
        content.push('\n');
        let res = if spec.append {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&spec.path)
        } else {
            std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&spec.path)
        };
        if let Ok(mut f) = res {
            let _ = f.write_all(content.as_bytes());
        }
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    if m <= 2 {
        y += 1;
    }
    (y, m as u32, d as u32)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m as i64 - 3 } else { m as i64 + 9 };
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_tzif_offset(path: &Path, t: i64) -> Option<i64> {
    let data = std::fs::read(path).ok()?;
    if data.len() < 44 || &data[..4] != b"TZif" {
        return None;
    }
    let version = data[4];
    let read_counts = |off: usize| -> Option<(usize, usize, usize, usize, usize, usize)> {
        if off + 44 > data.len() {
            return None;
        }
        let u32_at = |p: usize| {
            u32::from_be_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]) as usize
        };
        Some((
            u32_at(off + 20), // isutcnt
            u32_at(off + 24), // isstdcnt
            u32_at(off + 28), // leapcnt
            u32_at(off + 32), // timecnt
            u32_at(off + 36), // typecnt
            u32_at(off + 40), // charcnt
        ))
    };
    let (mut isutcnt, mut isstdcnt, mut leapcnt, mut timecnt, mut typecnt, mut charcnt) =
        read_counts(0)?;
    let mut block = 44usize;
    let mut time_size = 4usize;
    if version == b'2' || version == b'3' {
        let skip = timecnt * 4 + timecnt + typecnt * 6 + charcnt + leapcnt * 8 + isstdcnt + isutcnt;
        block = 44 + skip;
        if block + 44 > data.len() || &data[block..block + 4] != b"TZif" {
            return None;
        }
        (isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt) = read_counts(block)?;
        let _ = (isutcnt, isstdcnt, leapcnt, charcnt);
        block += 44;
        time_size = 8;
    }
    let trans_bytes = timecnt.checked_mul(time_size)?;
    let types_off = block + trans_bytes + timecnt;
    if typecnt == 0 || types_off + typecnt * 6 > data.len() {
        return None;
    }
    let trans_idx_off = block + trans_bytes;
    let mut idx = 0usize;
    if timecnt > 0 {
        let mut chosen: Option<usize> = None;
        for i in 0..timecnt {
            let off = block + i * time_size;
            let tv = if time_size == 8 {
                i64::from_be_bytes(data[off..off + 8].try_into().ok()?)
            } else {
                i32::from_be_bytes(data[off..off + 4].try_into().ok()?) as i64
            };
            if tv <= t {
                chosen = Some(i);
            } else {
                break;
            }
        }
        if let Some(i) = chosen {
            idx = data[trans_idx_off + i] as usize;
        } else {
            for j in 0..typecnt {
                if data[types_off + j * 6 + 4] == 0 {
                    idx = j;
                    break;
                }
            }
        }
    }
    if idx >= typecnt {
        return None;
    }
    let off = types_off + idx * 6;
    Some(i32::from_be_bytes(data[off..off + 4].try_into().ok()?) as i64)
}

fn local_offset_seconds(unix: i64) -> i64 {
    if let Ok(tz) = env::var("TZ") {
        let tz = tz.trim();
        if tz.is_empty() {
            return 0;
        }
        if matches!(tz, "UTC" | "GMT" | "Z" | "UTC0" | "GMT0") {
            return 0;
        }
        if let Some(rest) = tz.strip_prefix("UTC").or_else(|| tz.strip_prefix("GMT")) {
            if let Some(off) = parse_fixed_tz(rest) {
                return -off;
            }
        }
        let path = if let Some(p) = tz.strip_prefix(':') {
            PathBuf::from(p)
        } else if Path::new(tz).exists() {
            PathBuf::from(tz)
        } else {
            PathBuf::from("/etc/localtime")
        };
        if let Some(off) = parse_tzif_offset(&path, unix) {
            return off;
        }
        return 0;
    }
    parse_tzif_offset(Path::new("/etc/localtime"), unix).unwrap_or(0)
}

fn parse_fixed_tz(s: &str) -> Option<i64> {
    if s.is_empty() {
        return Some(0);
    }
    let (sign, rest) = match s.as_bytes()[0] {
        b'+' => (1i64, &s[1..]),
        b'-' => (-1i64, &s[1..]),
        _ => return None,
    };
    let mut parts = rest.split(':');
    let h: i64 = parts.next()?.parse().ok()?;
    let m: i64 = match parts.next() {
        Some(v) => v.parse().ok()?,
        None => 0,
    };
    let sec: i64 = match parts.next() {
        Some(v) => v.parse().ok()?,
        None => 0,
    };
    Some(sign * (h * 3600 + m * 60 + sec))
}

fn local_from_unix(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let off = local_offset_seconds(unix);
    let local = unix + off;
    let days = local.div_euclid(86_400);
    let rem = local.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    (
        y,
        m,
        d,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

fn parse_local_datetime(s: &str) -> Option<i64> {
    if s.len() != 14 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let m: u32 = s[4..6].parse().ok()?;
    let d: u32 = s[6..8].parse().ok()?;
    let h: u32 = s[8..10].parse().ok()?;
    let mi: u32 = s[10..12].parse().ok()?;
    let se: u32 = s[12..14].parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let (cy, cm, cd) = civil_from_days(days_from_civil(y, m, d));
    if (cy, cm, cd) != (y, m, d) {
        return None;
    }
    let local_secs =
        days_from_civil(y, m, d) * 86_400 + h as i64 * 3600 + mi as i64 * 60 + se as i64;
    let mut unix = local_secs;
    for _ in 0..4 {
        let off = local_offset_seconds(unix);
        let next = local_secs - off;
        if next == unix {
            break;
        }
        unix = next;
    }
    Some(unix)
}

fn write_error_log(path: Option<&Path>, msg: &str) {
    let Some(path) = path else {
        return;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (y, m, d, hh, mm, ss) = local_from_unix(now);
    let months = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let month = months.get(m.saturating_sub(1) as usize).unwrap_or(&"");
    let text = format!("--------  {d} {month} {y}\n\n{hh:02}:{mm:02}:{ss:02}  {msg}\n");
    let mut bytes = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = f.write_all(&bytes);
    }
}

fn usage() {
    println!(
        "rar-rs {VERSION} — RAR5/RAR7 parser/inspector (pure Rust)\n\
         Author: {AUTHOR} — Year: {YEAR} — Website: {WEBSITE}\n\
         \nUsage:\n\
         \x20 rar-rs l  <archive.rar>               simple listing\n\
         \x20 rar-rs lt <archive.rar>               technical listing (files + services)\n\
         \x20 rar-rs info <archive.rar>             header summary\n\
         \x20 rar-rs rev <file.rev>                 RAR5 recovery volume header\n\
         \x20 rar-rs x  [-o+|-o-] [-p<pwd>] <archive> [dest]  extract with paths\n\
         \x20 rar-rs e  [-o+|-o-] [-p<pwd>] <archive> [dest]  extract without paths\n\
         \x20 rar-rs t  [-p<pwd>] <archive>                   test checksums\n\
         \x20 rar-rs l|lt|info [-p<pwd>] <archive.rar>        list (including -hp)\n\
         \x20 rar-rs r  <archive.rar>              repair via recovery record (RR5)\n\
         \x20 rar-rs rc <volume.rar|file.rev>      reconstruct volumes via .rev\n\
         \x20 rar-rs a  [switches] <archive.rar> <files...>  create RAR5/RAR4 archive\n\
         \x20   switches for a: -ma4|-ma5 -m0..-m5 -s[-|=params] -ds -v<size> -rr[N] -rv<N>\n\
         \x20                   -md<size> -p<pwd> -hp<pwd> -htb -z<file> -qo[-|+] -sfx[module] -idq\n\
         \x20                   -ts[m,c,a,p] -ow -ams -os (Unix stream file:stream)\n\
         \x20 rar-rs u|f|m[f] [switches] <archive> <files...>  update / freshen / move\n\
         \x20 rar-rs d  [-p<pwd>] <archive> <patterns...>  delete files (RAR5/RAR4)\n\
         \x20 rar-rs p  [-p<pwd>] <archive> <files...>  print file to stdout\n\
         \x20 rar-rs c  [-p<pwd>] [-z<file>] <archive> [comment]  add/edit comment\n\
         \x20 rar-rs cw [-p<pwd>] <archive> [file]  write comment\n\
         \x20 rar-rs k  [-p<pwd>] <archive>         lock archive\n\
         \x20 rar-rs rr[N] [-p<pwd>] <archive>      add/replace RAR5 recovery record\n\
         \x20 rar-rs s[name|-] <archive.sfx|rar>    convert to SFX / remove module\n\
         \x20 rar-rs ch -amr <archive>              restore original name/time (Metadata)\n\
         \x20 rar-rs rv[N] <archive>                create N .rev recovery volumes\n\
         \x20 rar-rs v|vt|vta|vb <archive>          verbose listing (aliases lt/l)\n\
         \x20 rar-rs i <archive>                    information (alias info)\n\
         \x20 rar-rs -iver | --version\n\
         \nM7: extended CLI (a/u/f/m/d/p/c/cw/k/rr/rv/v/i/r/rc/t/x/e/l/lt/info),\n\
         RAR5/RAR4/RAR 1.3-1.4. See docs/12-crate-rust.md."
    );
}

fn run(args: &[String]) -> rar_core::Result<()> {
    if args.is_empty() {
        usage();
        return Ok(());
    }
    let cmd = args[0].as_str();
    match cmd {
        "-?" | "-h" | "--help" | "help" => {
            usage();
            return Ok(());
        }
        "-iver" | "--version" | "-V" | "-about" | "--about" | "about" => {
            print_version_info();
            return Ok(());
        }
        _ => {}
    }
    if args.len() < 2 {
        usage();
        return Ok(());
    }
    match cmd {
        "x" | "e" | "t" => cmd_extract(cmd, &args[1..]),
        "l" | "lt" | "info" => cmd_list(cmd, &args[1..]),
        "v" | "vt" | "vta" => cmd_list("lt", &args[1..]),
        "vb" => cmd_list("l", &args[1..]),
        "i" => cmd_list("info", &args[1..]),
        "rev" => cmd_rev(&args[1]),
        "r" => cmd_repair(&args[1]),
        "rc" => cmd_rc(&args[1]),
        "a" => cmd_add(&args[1..]),
        "p" => cmd_print(&args[1..]),
        "c" => cmd_comment(&args[1..]),
        "cw" => cmd_comment_write(&args[1..]),
        "k" => cmd_lock(&args[1..]),
        "d" => cmd_delete(&args[1..]),
        "u" | "f" | "m" | "mf" => cmd_update(cmd, &args[1..]),
        "ch" => cmd_ch(&args[1..]),
        other if other.starts_with('s') && !other.starts_with("si") => cmd_sfx(other, &args[1..]),
        other if other.starts_with("rr") => cmd_rr(other, &args[1..]),
        other if other.starts_with("rv") => cmd_rv(other, &args[1..]),
        other => {
            eprintln!("unknown command: {other}");
            usage();
            Ok(())
        }
    }
}

fn read_password_stdin() -> rar_core::Result<String> {
    use std::io::BufRead;
    eprint!("Password: ");
    let stdin = std::io::stdin();
    let mut line = String::new();
    let n = stdin.lock().read_line(&mut line).map_err(RarError::Io)?;
    if n == 0 {
        return Err(RarError::PasswordRequired);
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Parse `-p<pwd>` (or bare `-p` to read from stdin). Returns `None` for other
/// arguments.
fn password_switch(arg: &str) -> rar_core::Result<Option<String>> {
    if arg == "-p" {
        Ok(Some(read_password_stdin()?))
    } else if let Some(rest) = arg.strip_prefix("-p") {
        Ok(Some(rest.to_string()))
    } else {
        Ok(None)
    }
}

fn read_archive_probe<P: AsRef<Path>>(path: P) -> std::io::Result<Vec<u8>> {
    let mut file = File::open(path.as_ref())?;
    let len = file.metadata()?.len().min(1024 * 1024) as usize;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn detect_archive_kind(data: &[u8]) -> ArchiveKind {
    let off = rar_core::sfx_payload_offset(data).unwrap_or(0);
    rar_core::format::types::detect_signature(&data[off..])
}

fn cmd_extract(cmd: &str, args: &[String]) -> rar_core::Result<()> {
    let mut overwrite = true;
    let mut threads = 1usize;
    let mut inul = false;
    let mut restore_times = true;
    let mut restore_owner = false;
    let mut password: Option<String> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut stop_switches = false;
    for a in args {
        if !stop_switches && a == "--" {
            stop_switches = true;
            continue;
        }
        if !stop_switches && a.starts_with('-') && a.len() > 1 {
            if let Some(pw) = password_switch(a)? {
                password = Some(pw);
                continue;
            }
            match a.as_str() {
                "-o+" | "-y" => overwrite = true,
                "-o-" => overwrite = false,
                "-inul" | "-idq" => inul = true,
                "-o" => overwrite = true,
                "-ts-" => restore_times = false,
                "-ow" => restore_owner = true,
                "-ams" | "-amr" | "-am" => {}
                other if parse_extract_threads(other).is_some() => {
                    threads = parse_extract_threads(other).unwrap();
                }
                other if parse_ts_switch(other, &mut rar_core::MetadataOptions::default()) => {
                    restore_times = true;
                }
                other => {
                    eprintln!("unsupported switch: {other}");
                }
            }
        } else {
            positional.push(a);
        }
    }
    let Some(archive_path) = positional.first().copied() else {
        eprintln!("missing archive");
        usage();
        return Ok(());
    };
    let dest = if cmd == "t" {
        std::path::Path::new(".")
    } else {
        std::path::Path::new(positional.get(1).copied().unwrap_or("."))
    };
    let probe = read_archive_probe(archive_path)?;
    if probe.len() >= 8 && probe[..8] == rar_core::format::types::RAR5_REV_MAGIC[..] {
        return Err(RarError::UnsupportedFormat(".rev file is not an archive"));
    }
    let kind = detect_archive_kind(&probe);
    let password_bytes = password.as_deref().map(str::as_bytes);
    let progress = ProgressDisplay::new(
        if cmd == "t" {
            "Testing"
        } else {
            "Decompressing"
        },
        inul,
    );
    let options = ExtractOptions {
        overwrite,
        flatten_paths: cmd == "e",
        dry_run: cmd == "t",
        restore_times,
        restore_owner,
        password: password.clone(),
        progress: Some(progress.callback()),
        threads,
        ..ExtractOptions::default()
    };
    if !inul {
        match cmd {
            "t" => println!("Testing archive {archive_path}"),
            "e" => println!(
                "Extracting (no paths) from {archive_path} to {}",
                dest.display()
            ),
            _ => println!("Extracting from {archive_path} to {}", dest.display()),
        }
    }
    let result = match kind {
        ArchiveKind::Rar4 => match Rar4VolumeSet::open_path(archive_path, password_bytes) {
            Ok(set) => set.extract(dest, &options),
            Err(e) => Err(e),
        },
        ArchiveKind::Rar13_14 => match Rar13VolumeSet::open_path(archive_path) {
            Ok(set) => set.extract(dest, &options),
            Err(e) => Err(e),
        },
        _ => match Rar5VolumeSet::open_path(archive_path, password_bytes) {
            Ok(set) => set.extract(dest, &options),
            Err(e) => Err(e),
        },
    };
    progress.finish();
    let report = result?;
    if !inul {
        if cmd == "t" {
            println!(
                "All OK: {} files, {} directories, {} links, {} bytes, {} CRC, {} BLAKE2sp",
                report.files,
                report.directories,
                report.links,
                report.bytes_written,
                report.crc_verified,
                report.blake2sp_verified
            );
        } else {
            println!(
                "Done: {} files, {} directories, {} links, {} skipped, {} bytes written",
                report.files,
                report.directories,
                report.links,
                report.skipped,
                report.bytes_written
            );
        }
    }
    Ok(())
}

fn parse_size_suffix(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let (digits, mult) = match lower.as_bytes().last().copied() {
        Some(b'b') => (&lower[..lower.len() - 1], 1u64),
        Some(b'k') => (&lower[..lower.len() - 1], 1024u64),
        Some(b'm') => (&lower[..lower.len() - 1], 1024 * 1024),
        Some(b'g') => (&lower[..lower.len() - 1], 1024 * 1024 * 1024),
        _ => (lower.as_str(), 1u64),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().map(|n| n.saturating_mul(mult))
}

fn parse_extract_threads(arg: &str) -> Option<usize> {
    if let Some(rest) = arg.strip_prefix("-mt") {
        if rest.is_empty() {
            return Some(
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1),
            );
        }
        if let Ok(n) = rest.parse::<usize>() {
            if (1..=256).contains(&n) {
                return Some(n);
            }
        }
    }
    None
}

fn apply_threads_switch(arg: &str, opts: &mut WriteOptions) -> bool {
    if let Some(rest) = arg.strip_prefix("-mt") {
        if rest.is_empty() {
            opts.threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1);
            return true;
        }
        if let Ok(n) = rest.parse::<usize>() {
            if (1..=256).contains(&n) {
                opts.threads = n;
                return true;
            }
        }
    }
    false
}

fn apply_dictionary_switch(arg: &str, opts: &mut WriteOptions) -> bool {
    let Some(rest) = arg.strip_prefix("-md") else {
        return false;
    };
    if rest.is_empty() {
        eprintln!("-md: missing dictionary size");
        return true;
    }
    if let Some(size) = parse_size_suffix(rest) {
        if size > 0 {
            opts.dictionary_size = Some(size);
            return true;
        }
    }
    eprintln!("-md: invalid dictionary size '{rest}'");
    true
}

fn parse_solid_params(rest: &str, opts: &mut WriteOptions) {
    if rest == "-" {
        opts.solid = false;
        return;
    }
    opts.solid = true;
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut num: Option<u64> = None;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            num = rest[start..i].parse::<u64>().ok();
            continue;
        }
        let ch = bytes[i] as char;
        i += 1;
        match ch {
            'f' => {
                if let Some(n) = num.take() {
                    if n > 0 {
                        opts.solid_reset_files = Some(n as usize);
                    }
                }
            }
            'k' => {
                if let Some(n) = num.take() {
                    opts.solid_reset_bytes = Some(n.saturating_mul(1024));
                }
            }
            'm' => {
                if let Some(n) = num.take() {
                    opts.solid_reset_bytes = Some(n.saturating_mul(1024 * 1024));
                }
            }
            'g' => {
                if let Some(n) = num.take() {
                    opts.solid_reset_bytes = Some(n.saturating_mul(1024 * 1024 * 1024));
                }
            }
            'e' => opts.solid_reset_on_ext_change = true,
            'v' => opts.solid_reset_per_volume = true,
            'd' | 'r' => {}
            '-' => opts.solid = false,
            other => eprintln!("ignored solid parameter: {other}"),
        }
    }
    if let Some(n) = num.take() {
        if n > 0 {
            opts.solid_reset_files = Some(n as usize);
        }
    }
}

fn parse_mc_params(rest: &str, opts: &mut rar_core::WriteOptions) {
    if rest.is_empty() {
        opts.filters = rar_core::EncoderFilterOptions::default();
        return;
    }
    if rest == "-" {
        opts.filters.disable_all();
        return;
    }
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let mut num: Option<u8> = None;
        if bytes[i].is_ascii_digit() {
            let mut n = 0u32;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                n = n
                    .saturating_mul(10)
                    .saturating_add((bytes[i] - b'0') as u32);
                i += 1;
            }
            if n == 0 || n > 32 {
                eprintln!("-mc: invalid channel count {n} (expected 1..=32)");
                return;
            }
            num = Some(n as u8);
        }
        if i < bytes.len() && bytes[i] == b':' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
        if i >= bytes.len() {
            eprintln!("-mc: incomplete parameter");
            return;
        }
        let module = (bytes[i] as char).to_ascii_uppercase();
        i += 1;
        let mode = if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            let m = if bytes[i] == b'+' {
                rar_core::FilterMode::Force
            } else {
                rar_core::FilterMode::Disabled
            };
            i += 1;
            m
        } else {
            rar_core::FilterMode::Auto
        };
        match module {
            'D' => {
                opts.filters.delta = mode;
                if let Some(n) = num {
                    opts.filters.delta_channels = Some(n);
                }
            }
            'E' => opts.filters.executable = mode,
            'A' | 'C' | 'I' | 'T' => {
                // Legacy RAR3 modules accepted for syntax compatibility.
            }
            other => eprintln!("-mc: ignored module: {other}"),
        }
    }
}

fn parse_ts_switch(arg: &str, md: &mut rar_core::MetadataOptions) -> bool {
    if arg == "-ts-" {
        md.store_mtime = false;
        md.mtime_extra = false;
        md.extra_ctime = false;
        md.extra_atime = false;
        return true;
    }
    if arg == "-ts" || arg == "-ts+" {
        md.store_mtime = true;
        md.mtime_extra = true;
        md.extra_ctime = true;
        md.extra_atime = true;
        return true;
    }
    if let Some(rest) = arg.strip_prefix("-ts") {
        if !rest.is_empty()
            && rest
                .bytes()
                .all(|b| matches!(b, b'm' | b'c' | b'a' | b'p' | b'M' | b'C' | b'A' | b'P'))
        {
            md.store_mtime = true;
            md.mtime_extra = true;
            md.extra_ctime = rest.contains(['c', 'C']);
            md.extra_atime = rest.contains(['a', 'A']);
            return true;
        }
    }
    false
}

fn apply_metadata_switch(arg: &str, opts: &mut WriteOptions) -> bool {
    if parse_ts_switch(arg, &mut opts.metadata) {
        return true;
    }
    match arg {
        "-ow" => {
            opts.metadata.owner = true;
            return true;
        }
        "-os" => {
            opts.metadata.store_streams = true;
            return true;
        }
        "-ams" | "-am" => {
            opts.metadata.save_archive_metadata = true;
            return true;
        }
        "-amr" => return true,
        _ => {}
    }
    false
}

fn cmd_add(args: &[String]) -> rar_core::Result<()> {
    let mut opts = WriteOptions::default();
    let mut sfx_module: Option<Option<String>> = None;
    let mut quiet = false;
    let mut positional: Vec<&str> = Vec::new();
    let mut stop_switches = false;
    for a in args {
        if !stop_switches && a == "--" {
            stop_switches = true;
            continue;
        }
        if !stop_switches && a.starts_with('-') && a.len() > 1 {
            if a == "-sfx" {
                sfx_module = Some(None);
                continue;
            }
            if let Some(rest) = a.strip_prefix("-sfx") {
                let rest = rest.strip_prefix('=').unwrap_or(rest);
                if !rest.is_empty() {
                    sfx_module = Some(Some(rest.to_string()));
                    continue;
                }
            }
            if apply_threads_switch(a, &mut opts) {
                continue;
            }
            if apply_metadata_switch(a, &mut opts) {
                continue;
            }
            if a == "-s" {
                opts.solid = true;
                continue;
            }
            if a == "-s-" || a == "-s=-" {
                opts.solid = false;
                continue;
            }
            if let Some(rest) = a.strip_prefix("-s=") {
                parse_solid_params(rest, &mut opts);
                continue;
            }
            if a.starts_with("-s") && a.len() > 2 && a[2..].bytes().all(|b| b.is_ascii_digit()) {
                parse_solid_params(&a[2..], &mut opts);
                continue;
            }
            if let Some(rest) = a.strip_prefix("-s") {
                if !rest.is_empty() {
                    parse_solid_params(rest, &mut opts);
                    continue;
                }
            }
            if a == "-ds" {
                opts.sort_solid = false;
                continue;
            }
            if let Some(rest) = a.strip_prefix("-mc") {
                parse_mc_params(rest, &mut opts);
                continue;
            }
            if apply_dictionary_switch(a, &mut opts) {
                continue;
            }
            if a == "-ma4" {
                opts.format = rar_core::ArchiveFormat::Rar4;
                continue;
            }
            if a == "-ma5" {
                opts.format = rar_core::ArchiveFormat::Rar5;
                continue;
            }
            if let Some(rest) = a.strip_prefix("-m") {
                if rest.len() == 1 && rest.as_bytes()[0].is_ascii_digit() {
                    let m = rest.as_bytes()[0] - b'0';
                    if m <= 5 {
                        opts.method = m;
                        continue;
                    }
                }
            }
            if let Some(rest) = a.strip_prefix("-v") {
                if let Some(sz) = parse_size_suffix(rest) {
                    if sz > 0 {
                        opts.volume_size = Some(sz);
                        continue;
                    }
                }
            }
            if a == "-rr" {
                opts.recovery_percent = Some(3);
                continue;
            }
            if let Some(rest) = a.strip_prefix("-rr") {
                let is_percent = rest.ends_with(['%', 'p', 'P']);
                let digits = rest.trim_end_matches(['%', 'p', 'P']);
                if let Ok(n) = digits.parse::<u64>() {
                    if (1..=1000).contains(&n) {
                        opts.recovery_percent = Some(n);
                        opts.recovery_is_percent = is_percent;
                        continue;
                    }
                }
            }
            if let Some(rest) = a.strip_prefix("-rv") {
                if let Ok(n) = rest.parse::<u16>() {
                    if n > 0 {
                        opts.recovery_volumes = n;
                        continue;
                    }
                }
            }
            if a == "-hp" {
                opts.encrypt_headers = true;
                opts.password = Some(read_password_stdin()?);
                continue;
            }
            if let Some(rest) = a.strip_prefix("-hp") {
                if !rest.is_empty() {
                    opts.encrypt_headers = true;
                    opts.password = Some(rest.to_string());
                    continue;
                }
            }
            if a == "-p" {
                opts.password = Some(read_password_stdin()?);
                continue;
            }
            if let Some(rest) = a.strip_prefix("-p") {
                if !rest.is_empty() {
                    opts.password = Some(rest.to_string());
                    continue;
                }
            }
            if a == "-qo" {
                opts.quick_open = rar_core::QuickOpenMode::Auto;
                continue;
            }
            if a == "-qo+" {
                opts.quick_open = rar_core::QuickOpenMode::Enabled;
                continue;
            }
            if a == "-qo-" {
                opts.quick_open = rar_core::QuickOpenMode::Disabled;
                continue;
            }
            if a == "-htb" {
                opts.hash_blake2sp = true;
                continue;
            }
            if a == "-htc" {
                opts.hash_blake2sp = false;
                continue;
            }
            if a == "-z" {
                let mut text = String::new();
                std::io::stdin().read_to_string(&mut text)?;
                opts.comment = Some(text);
                continue;
            }
            if let Some(rest) = a.strip_prefix("-z") {
                if !rest.is_empty() {
                    opts.comment = Some(std::fs::read_to_string(rest)?);
                    continue;
                }
            }
            if a == "-idq" || a == "-inul" {
                quiet = true;
                continue;
            }
            if a == "-o+" || a == "-o" || a == "-y" {
                continue;
            }
            eprintln!("unsupported switch for a: {a}");
        } else {
            positional.push(a);
        }
    }
    let Some(archive) = positional.first().copied() else {
        eprintln!("missing archive");
        usage();
        return Ok(());
    };
    let raw_inputs: Vec<PathBuf> = positional[1..].iter().map(PathBuf::from).collect();
    if raw_inputs.is_empty() {
        eprintln!("no files to add");
        return Ok(());
    }
    let mut inputs: Vec<PathBuf> = Vec::new();
    for input in raw_inputs {
        if opts.metadata.store_streams {
            if let Some((base_path, stream_suffix)) = split_stream_path(&input) {
                if base_path.is_file() && input.is_file() && !stream_suffix.is_empty() {
                    let base_name = archive_name_for_input(&base_path);
                    let stream_name = format!(":{stream_suffix}");
                    let data = std::fs::read(&input)?;
                    opts.attached_services
                        .entry(base_name)
                        .or_default()
                        .streams
                        .push((stream_name, data));
                    continue;
                }
            }
        }
        inputs.push(input);
    }
    if inputs.is_empty() {
        eprintln!("no files to add");
        return Ok(());
    }
    if Path::new(archive).exists() && rar_core::is_archive_locked(Path::new(archive))? {
        return Err(RarError::Locked);
    }
    let progress = ProgressDisplay::new("Compressing", quiet);
    opts.progress = Some(progress.callback());
    let create_result = rar_core::create_archive(Path::new(archive), &inputs, &opts);
    progress.finish();
    let mut report = create_result?;
    if let Some(module_opt) = sfx_module {
        let module_path = resolve_sfx_module(module_opt.as_deref())?;
        let module = std::fs::read(&module_path)?;
        if report.archive_paths.len() != 1 {
            return Err(RarError::UnsupportedFeature(
                "SFX is only supported for single-volume archives".to_string(),
            ));
        }
        if let Some(first) = report.archive_paths.first().cloned() {
            let archive_bytes = std::fs::read(&first)?;
            let out = first.with_extension("sfx");
            let sfx = rar_core::build_sfx_bytes(&archive_bytes, &module);
            std::fs::write(&out, sfx)?;
            let _ = std::fs::remove_file(&first);
            report.archive_paths[0] = out;
        }
    }
    if !quiet {
        for p in &report.archive_paths {
            println!("Created {}", p.display());
        }
        for p in &report.rev_paths {
            println!("Created {}", p.display());
        }
        println!(
            "Done: {} files, {} directories, {} links, {} solid groups, {} bytes",
            report.files,
            report.directories,
            report.links,
            report.solid_groups,
            report.bytes_written
        );
    }
    Ok(())
}

struct TempGuard(PathBuf);
impl TempGuard {
    fn new(tag: &str) -> rar_core::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("rar-rs-{}-{}-{}", std::process::id(), tag, nanos));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn extract_to_dir(
    archive_path: &Path,
    dest: &Path,
    password: Option<&str>,
    progress: Option<rar_core::ProgressCallback>,
) -> rar_core::Result<()> {
    let data = read_archive_probe(archive_path)?;
    let kind = detect_archive_kind(&data);
    let options = ExtractOptions {
        password: password.map(str::to_string),
        progress,
        ..ExtractOptions::default()
    };
    match kind {
        ArchiveKind::Rar5 => {
            let set = Rar5VolumeSet::open_path(archive_path, password.map(str::as_bytes))?;
            set.extract(dest, &options)?;
        }
        ArchiveKind::Rar4 => {
            let set = Rar4VolumeSet::open_path(archive_path, password.map(str::as_bytes))?;
            set.extract(dest, &options)?;
        }
        ArchiveKind::Rar13_14 => {
            let set = Rar13VolumeSet::open_path(archive_path)?;
            set.extract(dest, &options)?;
        }
        _ => return Err(RarError::InvalidSignature),
    }
    Ok(())
}

fn cli_wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn cli_name_matches(patterns: &[String], name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    patterns.iter().any(|p| {
        cli_wildcard_match(p.as_bytes(), name.as_bytes())
            || cli_wildcard_match(p.as_bytes(), base.as_bytes())
    })
}

fn collect_relative_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> rar_core::Result<()> {
    for ent in std::fs::read_dir(dir)? {
        let ent = ent?;
        let path = ent.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|_| RarError::PathNotSafe(path.display().to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            collect_relative_files(root, &path, out)?;
        } else {
            out.push(rel);
        }
    }
    Ok(())
}

fn cmd_print(args: &[String]) -> rar_core::Result<()> {
    let mut password: Option<String> = None;
    let mut quiet = false;
    let mut positional: Vec<&str> = Vec::new();
    let mut stop = false;
    for a in args {
        if !stop && a == "--" {
            stop = true;
            continue;
        }
        if !stop && a.starts_with('-') && a.len() > 1 {
            if let Some(pw) = password_switch(a)? {
                password = Some(pw);
                continue;
            }
            if a == "-inul" || a == "-idq" {
                quiet = true;
                continue;
            }
            eprintln!("unsupported switch for p: {a}");
        } else {
            positional.push(a);
        }
    }
    let Some(archive) = positional.first().copied() else {
        eprintln!("missing archive");
        return Ok(());
    };
    let patterns: Vec<String> = positional[1..].iter().map(|s| s.to_string()).collect();
    if patterns.is_empty() {
        return Err(RarError::NoFiles);
    }
    let tmp = TempGuard::new("print")?;
    let progress = ProgressDisplay::new("Decompressing", quiet);
    let extract_result = extract_to_dir(
        Path::new(archive),
        tmp.path(),
        password.as_deref(),
        Some(progress.callback()),
    );
    progress.finish();
    extract_result?;
    let mut files = Vec::new();
    collect_relative_files(tmp.path(), tmp.path(), &mut files)?;
    files.sort();
    let mut found = false;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for rel in files {
        if cli_name_matches(&patterns, &rel) {
            let bytes = std::fs::read(tmp.path().join(&rel))?;
            out.write_all(&bytes)?;
            found = true;
        }
    }
    if !found {
        return Err(RarError::NoFiles);
    }
    Ok(())
}

fn cmd_comment(args: &[String]) -> rar_core::Result<()> {
    let mut password: Option<String> = None;
    let mut z_file: Option<String> = None;
    let mut z_stdin = false;
    let mut positional: Vec<&str> = Vec::new();
    let mut stop = false;
    for a in args {
        if !stop && a == "--" {
            stop = true;
            continue;
        }
        if !stop && a.starts_with('-') && a.len() > 1 {
            if let Some(pw) = password_switch(a)? {
                password = Some(pw);
                continue;
            }
            if a == "-z" {
                z_stdin = true;
                continue;
            }
            if let Some(rest) = a.strip_prefix("-z") {
                if !rest.is_empty() {
                    z_file = Some(rest.to_string());
                    continue;
                }
            }
            if a == "-idq" || a == "-inul" {
                continue;
            }
            eprintln!("unsupported switch for c: {a}");
        } else {
            positional.push(a);
        }
    }
    let Some(archive) = positional.first().copied() else {
        eprintln!("missing archive");
        return Ok(());
    };
    let comment = if let Some(f) = z_file {
        std::fs::read_to_string(f)?
    } else if z_stdin {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s
    } else if positional.len() > 1 {
        positional[1..].join(" ")
    } else {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s
    };
    let data = std::fs::read(archive)?;
    match rar_core::format::types::detect_signature(&data) {
        ArchiveKind::Rar5 => rar_core::add_comment_rar5_with_password(
            Path::new(archive),
            &comment,
            password.as_deref().map(str::as_bytes),
        )?,
        ArchiveKind::Rar4 => {
            rar_core::add_comment_rar4_with_password(
                Path::new(archive),
                &comment,
                password.as_deref().map(str::as_bytes),
            )?;
        }
        _ => {
            return Err(RarError::UnsupportedFormat(
                "comments are not supported for this format",
            ))
        }
    }
    Ok(())
}

fn cmd_comment_write(args: &[String]) -> rar_core::Result<()> {
    let mut password: Option<String> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut stop = false;
    for a in args {
        if !stop && a == "--" {
            stop = true;
            continue;
        }
        if !stop && a.starts_with('-') && a.len() > 1 {
            if let Some(pw) = password_switch(a)? {
                password = Some(pw);
                continue;
            }
            if a == "-idq" || a == "-inul" {
                continue;
            }
            eprintln!("unsupported switch for cw: {a}");
        } else {
            positional.push(a);
        }
    }
    let Some(archive) = positional.first().copied() else {
        eprintln!("missing archive");
        return Ok(());
    };
    let comment =
        rar_core::read_archive_comment(Path::new(archive), password.as_deref().map(str::as_bytes))?
            .unwrap_or_default();
    if let Some(out) = positional.get(1) {
        std::fs::write(out, comment.as_bytes())?;
    } else {
        std::io::stdout().write_all(comment.as_bytes())?;
    }
    Ok(())
}

fn cmd_lock(args: &[String]) -> rar_core::Result<()> {
    let mut password: Option<String> = None;
    let mut archive: Option<&str> = None;
    for a in args {
        if let Some(pw) = password_switch(a)? {
            password = Some(pw);
            continue;
        }
        if a.starts_with('-') {
            continue;
        }
        if archive.is_none() {
            archive = Some(a);
        }
    }
    let Some(archive) = archive else {
        eprintln!("missing archive");
        return Ok(());
    };
    rar_core::lock_archive_with_password(
        Path::new(archive),
        password.as_deref().map(str::as_bytes),
    )?;
    println!("Archive locked: {archive}");
    Ok(())
}

fn cmd_rr(cmd: &str, args: &[String]) -> rar_core::Result<()> {
    let suffix = cmd.strip_prefix("rr").unwrap_or("");
    let is_percent = suffix.ends_with(['%', 'p', 'P']);
    let digits = suffix.trim_end_matches(['%', 'p', 'P']);
    let amount = if digits.is_empty() {
        3u64
    } else {
        digits.parse::<u64>().unwrap_or(3)
    };
    let mut password: Option<String> = None;
    let mut archive: Option<&str> = None;
    for a in args {
        if let Some(pw) = password_switch(a)? {
            password = Some(pw);
            continue;
        }
        if a.starts_with('-') {
            continue;
        }
        if archive.is_none() {
            archive = Some(a);
        }
    }
    let Some(archive) = archive else {
        eprintln!("missing archive");
        return Ok(());
    };
    let data = std::fs::read(archive)?;
    match rar_core::format::types::detect_signature(&data) {
        ArchiveKind::Rar4 => {
            rar_core::update_recovery_record_rar4(
                Path::new(archive),
                amount,
                is_percent,
                password.as_deref().map(str::as_bytes),
            )?;
            if is_percent {
                println!("Recovery record added ({amount}%) to {archive}");
            } else {
                println!("Recovery record added ({amount} sectors) to {archive}");
            }
        }
        ArchiveKind::Rar5 => {
            rar_core::add_recovery_record_rar5_with_password(
                Path::new(archive),
                amount,
                password.as_deref().map(str::as_bytes),
            )?;
            println!("Recovery record added ({amount}%) to {archive}");
        }
        _ => {
            return Err(RarError::UnsupportedFormat(
                "rr: unsupported archive format",
            ));
        }
    }
    Ok(())
}

fn cmd_rv(cmd: &str, args: &[String]) -> rar_core::Result<()> {
    let suffix = cmd.strip_prefix("rv").unwrap_or("");
    let digits = suffix.trim_end_matches(['%', 'p', 'P']);
    let count = if digits.is_empty() {
        1u16
    } else {
        digits.parse::<u16>().unwrap_or(1)
    };
    let Some(archive) = args.iter().find(|a| !a.starts_with('-')) else {
        eprintln!("missing archive");
        return Ok(());
    };
    let data = std::fs::read(archive)?;
    let paths = match rar_core::format::types::detect_signature(&data) {
        ArchiveKind::Rar4 => rar_core::create_rev_volumes_rar4(Path::new(archive), count)?,
        ArchiveKind::Rar5 => rar_core::create_rev_volumes_rar5(Path::new(archive), count)?,
        _ => {
            return Err(RarError::UnsupportedFormat(
                "rv: unsupported archive format",
            ));
        }
    };
    for p in paths {
        println!("Created {}", p.display());
    }
    Ok(())
}

fn cmd_delete(args: &[String]) -> rar_core::Result<()> {
    let mut password: Option<String> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut stop = false;
    for a in args {
        if !stop && a == "--" {
            stop = true;
            continue;
        }
        if !stop && a.starts_with('-') && a.len() > 1 {
            if let Some(pw) = password_switch(a)? {
                password = Some(pw);
                continue;
            }
            if a == "-idq" || a == "-inul" {
                continue;
            }
            eprintln!("unsupported switch for d: {a}");
        } else {
            positional.push(a);
        }
    }
    let Some(archive) = positional.first().copied() else {
        eprintln!("missing archive");
        return Ok(());
    };
    let patterns: Vec<String> = positional[1..].iter().map(|s| s.to_string()).collect();
    if patterns.is_empty() {
        return Err(RarError::NoFiles);
    }
    let data = std::fs::read(archive)?;
    let deleted = match rar_core::format::types::detect_signature(&data) {
        ArchiveKind::Rar4 => rar_core::delete_entries_rar4_with_password(
            Path::new(archive),
            &patterns,
            password.as_deref().map(str::as_bytes),
        )?,
        ArchiveKind::Rar5 => rar_core::delete_entries_rar5_with_password(
            Path::new(archive),
            &patterns,
            password.as_deref().map(str::as_bytes),
        )?,
        _ => {
            return Err(RarError::UnsupportedFormat("d: unsupported archive format"));
        }
    };
    println!("Deleted {deleted} file(s) from {archive}");
    Ok(())
}

fn split_stream_path(path: &Path) -> Option<(PathBuf, String)> {
    let text = path.to_string_lossy();
    let pos = text.rfind(':')?;
    if pos == 0 || pos + 1 >= text.len() {
        return None;
    }
    let base = PathBuf::from(&text[..pos]);
    let suffix = text[pos + 1..].to_string();
    Some((base, suffix))
}

fn archive_name_for_input(path: &Path) -> String {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            std::path::Component::ParentDir => parts.push("..".to_string()),
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
        }
    }
    parts.join("/")
}

fn copy_input_into(src: &Path, dest_root: &Path, freshen: bool) -> rar_core::Result<usize> {
    let meta = std::fs::symlink_metadata(src)?;
    let name = archive_name_for_input(src);
    if name.is_empty() {
        return Ok(0);
    }
    let target = dest_root.join(&name);
    if meta.is_dir() {
        std::fs::create_dir_all(&target)?;
        let mut changed = 0usize;
        let mut children: Vec<PathBuf> = std::fs::read_dir(src)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        children.sort();
        for child in children {
            changed += copy_input_into(&child, dest_root, freshen)?;
        }
        Ok(changed)
    } else if meta.is_file() {
        if freshen {
            let Ok(existing) = std::fs::metadata(&target) else {
                return Ok(0);
            };
            let src_m = meta.modified().ok();
            let dst_m = existing.modified().ok();
            if let (Some(s), Some(d)) = (src_m, dst_m) {
                if s <= d {
                    return Ok(0);
                }
            }
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(src, &target)?;
        Ok(1)
    } else {
        Ok(0)
    }
}

fn remove_input_after_move(src: &Path, keep_dirs: bool) -> rar_core::Result<()> {
    let meta = std::fs::symlink_metadata(src)?;
    if meta.is_dir() {
        if keep_dirs {
            for ent in std::fs::read_dir(src)? {
                let ent = ent?;
                remove_input_after_move(&ent.path(), true)?;
            }
            let _ = std::fs::remove_dir(src);
        } else {
            std::fs::remove_dir_all(src)?;
        }
    } else {
        std::fs::remove_file(src)?;
    }
    Ok(())
}

fn cmd_update(cmd: &str, args: &[String]) -> rar_core::Result<()> {
    let mut opts = WriteOptions::default();
    let mut quiet = false;
    let mut positional: Vec<&str> = Vec::new();
    let mut stop = false;
    for a in args {
        if !stop && a == "--" {
            stop = true;
            continue;
        }
        if !stop && a.starts_with('-') && a.len() > 1 {
            if apply_threads_switch(a, &mut opts) {
                continue;
            }
            if apply_metadata_switch(a, &mut opts) {
                continue;
            }
            if a == "-s" {
                opts.solid = true;
                continue;
            }
            if a == "-s-" || a == "-s=-" {
                opts.solid = false;
                continue;
            }
            if let Some(rest) = a.strip_prefix("-s=") {
                parse_solid_params(rest, &mut opts);
                continue;
            }
            if a == "-ds" {
                opts.sort_solid = false;
                continue;
            }
            if let Some(rest) = a.strip_prefix("-mc") {
                parse_mc_params(rest, &mut opts);
                continue;
            }
            if apply_dictionary_switch(a, &mut opts) {
                continue;
            }
            if a == "-ma4" {
                opts.format = rar_core::ArchiveFormat::Rar4;
                continue;
            }
            if a == "-ma5" {
                opts.format = rar_core::ArchiveFormat::Rar5;
                continue;
            }
            if let Some(rest) = a.strip_prefix("-m") {
                if rest.len() == 1 && rest.as_bytes()[0].is_ascii_digit() {
                    let m = rest.as_bytes()[0] - b'0';
                    if m <= 5 {
                        opts.method = m;
                        continue;
                    }
                }
            }
            if a == "-hp" {
                opts.encrypt_headers = true;
                opts.password = Some(read_password_stdin()?);
                continue;
            }
            if let Some(rest) = a.strip_prefix("-hp") {
                if !rest.is_empty() {
                    opts.encrypt_headers = true;
                    opts.password = Some(rest.to_string());
                    continue;
                }
            }
            if a == "-p" {
                opts.password = Some(read_password_stdin()?);
                continue;
            }
            if let Some(rest) = a.strip_prefix("-p") {
                if !rest.is_empty() {
                    opts.password = Some(rest.to_string());
                    continue;
                }
            }
            if a == "-qo" {
                opts.quick_open = rar_core::QuickOpenMode::Auto;
                continue;
            }
            if a == "-qo+" {
                opts.quick_open = rar_core::QuickOpenMode::Enabled;
                continue;
            }
            if a == "-qo-" {
                opts.quick_open = rar_core::QuickOpenMode::Disabled;
                continue;
            }
            if a == "-htb" {
                opts.hash_blake2sp = true;
                continue;
            }
            if a == "-htc" {
                opts.hash_blake2sp = false;
                continue;
            }
            if a == "-idq" || a == "-inul" {
                quiet = true;
                continue;
            }
            if a == "-o+" || a == "-o" || a == "-y" {
                continue;
            }
            eprintln!("unsupported switch for {cmd}: {a}");
        } else {
            positional.push(a);
        }
    }
    let Some(archive) = positional.first().copied() else {
        eprintln!("missing archive");
        return Ok(());
    };
    let inputs: Vec<PathBuf> = positional[1..].iter().map(PathBuf::from).collect();
    if inputs.is_empty() {
        return Err(RarError::NoFiles);
    }
    let archive_path = Path::new(archive);
    if !archive_path.exists() {
        if cmd == "f" {
            return Err(RarError::NoFiles);
        }
        let progress = ProgressDisplay::new("Compressing", quiet);
        opts.progress = Some(progress.callback());
        let create_result = rar_core::create_archive(archive_path, &inputs, &opts);
        progress.finish();
        let report = create_result?;
        if cmd == "m" || cmd == "mf" {
            for input in &inputs {
                remove_input_after_move(input, cmd == "mf")?;
            }
        }
        if !quiet {
            for p in &report.archive_paths {
                println!("Created {}", p.display());
            }
        }
        return Ok(());
    }
    if rar_core::is_archive_locked(archive_path)? {
        return Err(RarError::Locked);
    }
    let password = opts.password.clone();
    let tmp = TempGuard::new("update")?;
    let extract_progress = ProgressDisplay::new("Decompressing", quiet);
    let extract_result = extract_to_dir(
        archive_path,
        tmp.path(),
        password.as_deref(),
        Some(extract_progress.callback()),
    );
    extract_progress.finish();
    extract_result?;
    // Preserve solid / encryption / comment settings of the existing archive.
    let flags = rar_core::archive_main_flags(archive_path)?;
    let data = std::fs::read(archive_path)?;
    let kind = rar_core::format::types::detect_signature(&data);
    if kind == ArchiveKind::Rar4 {
        opts.format = rar_core::ArchiveFormat::Rar4;
    } else if kind == ArchiveKind::Rar5 {
        opts.format = rar_core::ArchiveFormat::Rar5;
    }
    let solid_bit = match kind {
        ArchiveKind::Rar5 => flags & 0x4 != 0,
        ArchiveKind::Rar4 | ArchiveKind::Rar13_14 => flags & 0x8 != 0,
        _ => false,
    };
    if solid_bit {
        opts.solid = true;
    }
    if rar_core::archive_has_encrypted_headers(archive_path)? && password.is_some() {
        opts.encrypt_headers = true;
    }
    if let Some(c) =
        rar_core::read_archive_comment(archive_path, password.as_deref().map(str::as_bytes))?
    {
        opts.comment = Some(c);
    }
    let freshen = cmd == "f";
    let mut changed = 0usize;
    for input in &inputs {
        changed += copy_input_into(input, tmp.path(), freshen)?;
    }
    if freshen && changed == 0 {
        if !quiet {
            println!("No files updated");
        }
        return Ok(());
    }
    let mut top: Vec<String> = std::fs::read_dir(tmp.path())?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    top.sort();
    if top.is_empty() {
        return Err(RarError::NoFiles);
    }
    let abs_archive = if archive_path.is_absolute() {
        archive_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(archive_path)
    };
    let old_cwd = std::env::current_dir()?;
    std::env::set_current_dir(tmp.path())?;
    let compress_progress = ProgressDisplay::new("Compressing", quiet);
    opts.progress = Some(compress_progress.callback());
    let result = rar_core::create_archive(
        &abs_archive,
        &top.iter().map(PathBuf::from).collect::<Vec<_>>(),
        &opts,
    );
    std::env::set_current_dir(&old_cwd)?;
    compress_progress.finish();
    let report = result?;
    if cmd == "m" || cmd == "mf" {
        for input in &inputs {
            remove_input_after_move(input, cmd == "mf")?;
        }
    }
    if !quiet {
        println!(
            "Updated {}: {} files, {} bytes",
            abs_archive.display(),
            report.files,
            report.bytes_written
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChTime {
    None,
    Latest,
    Keep,
    Explicit(SystemTime),
}

fn set_file_mtime(path: &Path, t: SystemTime) -> rar_core::Result<()> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    f.set_times(std::fs::FileTimes::new().set_modified(t))?;
    Ok(())
}

fn archive_latest_mtime(
    path: &Path,
    password: Option<&str>,
) -> rar_core::Result<Option<SystemTime>> {
    let data = std::fs::read(path)?;
    let kind = detect_archive_kind(&data);
    let pw = password.map(str::as_bytes);
    if kind == ArchiveKind::Rar4 {
        let ar = Rar4Archive::open_with_password(Cursor::new(data), pw)?;
        let mut best: Option<i64> = None;
        for h in &ar.headers {
            if let rar_core::format::rar4::Rar4Payload::File(f) = &h.payload {
                let date = f.ftime >> 16;
                let time = f.ftime & 0xFFFF;
                let y = 1980 + ((date >> 9) & 0x7F) as i64;
                let mo = ((date >> 5) & 0x0F).max(1);
                let d = (date & 0x1F).max(1);
                let hh = (time >> 11) & 0x1F;
                let mi = (time >> 5) & 0x3F;
                let ss = (time & 0x1F) * 2;
                let stamp = format!("{y:04}{mo:02}{d:02}{hh:02}{mi:02}{ss:02}");
                if let Some(t) = parse_local_datetime(&stamp) {
                    if best.is_none_or(|b| t > b) {
                        best = Some(t);
                    }
                }
            }
        }
        return Ok(best.map(|t| UNIX_EPOCH + std::time::Duration::from_secs(t as u64)));
    }
    if kind != ArchiveKind::Rar5 {
        return Ok(None);
    }
    let ar = Rar5Archive::open_with_password(Cursor::new(data), pw)?;
    let mut best: Option<(u64, u32)> = None;
    for h in ar.files() {
        let Some(f) = h.file_header() else {
            continue;
        };
        let stamp = if let Some(ft) = f.file_time() {
            if ft.is_unix() {
                ft.mtime.map(|s| (s, ft.mtime_ns.unwrap_or(0)))
            } else {
                ft.mtime.and_then(|v| {
                    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
                    let secs = v / 10_000_000;
                    if secs < EPOCH_DIFF_SECS {
                        None
                    } else {
                        let rem = (v % 10_000_000) as u32;
                        Some((secs - EPOCH_DIFF_SECS, rem * 100))
                    }
                })
            }
        } else {
            f.mtime.map(|s| (s as u64, 0))
        };
        if let Some(st) = stamp {
            if best.is_none_or(|b| st > b) {
                best = Some(st);
            }
        }
    }
    Ok(best.map(|(secs, ns)| UNIX_EPOCH + std::time::Duration::new(secs, ns)))
}

fn cmd_ch(args: &[String]) -> rar_core::Result<()> {
    let mut case_lower: Option<bool> = None;
    let mut save_metadata = false;
    let mut restore_metadata = false;
    let mut time_opt = ChTime::None;
    let mut quiet = false;
    let mut password: Option<String> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut stop = false;
    for a in args {
        if !stop && a == "--" {
            stop = true;
            continue;
        }
        if !stop && a.starts_with('-') && a.len() > 1 {
            if let Some(pw) = password_switch(a)? {
                password = Some(pw);
                continue;
            }
            match a.as_str() {
                "-cl" => case_lower = Some(true),
                "-cu" => case_lower = Some(false),
                "-ams" | "-am" => save_metadata = true,
                "-amr" => restore_metadata = true,
                "-tl" => time_opt = ChTime::Latest,
                "-tk" => time_opt = ChTime::Keep,
                "-idq" | "-inul" => quiet = true,
                other if other.starts_with("-z") => return cmd_comment(args),
                other if other.starts_with("-tk") => {
                    let rest = &other[3..];
                    let secs = parse_local_datetime(rest)
                        .ok_or(RarError::InvalidHeader("invalid -tk date (YYYYMMDDHHMMSS)"))?;
                    time_opt =
                        ChTime::Explicit(UNIX_EPOCH + std::time::Duration::from_secs(secs as u64));
                }
                other => eprintln!("unsupported switch for ch: {other}"),
            }
        } else {
            positional.push(a);
        }
    }
    let modifying =
        case_lower.is_some() || save_metadata || restore_metadata || time_opt != ChTime::None;
    if !modifying {
        return cmd_list("info", args);
    }
    let Some(archive) = positional.first().copied() else {
        eprintln!("missing archive");
        return Ok(());
    };
    let data = std::fs::read(archive)?;
    let kind = detect_archive_kind(&data);
    let old_mtime = std::fs::metadata(archive)
        .ok()
        .and_then(|m| m.modified().ok());
    let mut current = PathBuf::from(archive);
    if restore_metadata {
        if kind != ArchiveKind::Rar5 {
            return Err(RarError::UnsupportedFeature(
                "ch -amr is only supported for RAR5".to_string(),
            ));
        }
        let (new_path, renamed) = rar_core::restore_archive_metadata_rar5(&current)?;
        if renamed && !quiet {
            println!("{archive} is renamed to {}", new_path.display());
        }
        current = new_path;
    }
    if case_lower.is_some() || save_metadata {
        if kind != ArchiveKind::Rar5 {
            return Err(RarError::UnsupportedFeature(
                "ch -cl/-cu/-ams is only supported for RAR5".to_string(),
            ));
        }
        rar_core::ch_update_rar5_with_password(
            &current,
            case_lower == Some(true),
            case_lower == Some(false),
            save_metadata,
            password.as_deref().map(str::as_bytes),
        )?;
    }
    match time_opt {
        ChTime::Keep => {
            if let Some(t) = old_mtime {
                set_file_mtime(&current, t)?;
            }
        }
        ChTime::Explicit(t) => set_file_mtime(&current, t)?,
        ChTime::Latest => {
            if let Some(t) = archive_latest_mtime(&current, password.as_deref())? {
                set_file_mtime(&current, t)?;
            }
        }
        ChTime::None => {}
    }
    if !quiet {
        println!("Processing archive {archive}");
        println!("Done");
    }
    Ok(())
}

fn resolve_sfx_module(explicit: Option<&str>) -> rar_core::Result<PathBuf> {
    if let Some(p) = explicit {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
        let with_ext = PathBuf::from(format!("{p}.sfx"));
        if with_ext.is_file() {
            return Ok(with_ext);
        }
        return Err(RarError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("SFX module not found: {p}"),
        )));
    }
    if let Some(p) = std::env::var_os("RAR_SFX").map(PathBuf::from) {
        if p.is_file() {
            return Ok(p);
        }
    }
    let cwd = PathBuf::from("default.sfx");
    if cwd.is_file() {
        return Ok(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1) {
            let p = anc.join("default.sfx");
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    Err(RarError::UnsupportedFeature(
        "SFX module not found (set RAR_SFX, place default.sfx, or use s<module>)".to_string(),
    ))
}

fn cmd_sfx(cmd: &str, args: &[String]) -> rar_core::Result<()> {
    let mut module_switch: Option<Option<String>> = None;
    if let Some(rest) = cmd.strip_prefix("s-") {
        let _ = rest;
    } else if let Some(rest) = cmd.strip_prefix('s') {
        if !rest.is_empty() {
            module_switch = Some(Some(rest.to_string()));
        }
    }
    let mut quiet = false;
    let mut positional: Vec<&str> = Vec::new();
    for a in args {
        if a == "-idq" || a == "-inul" {
            quiet = true;
            continue;
        }
        if a == "-sfx" {
            module_switch = Some(None);
            continue;
        }
        if let Some(rest) = a.strip_prefix("-sfx") {
            let rest = rest.strip_prefix('=').unwrap_or(rest);
            module_switch = Some(if rest.is_empty() {
                None
            } else {
                Some(rest.to_string())
            });
            continue;
        }
        if a.starts_with('-') {
            eprintln!("unsupported switch for s: {a}");
            continue;
        }
        positional.push(a);
    }
    let Some(archive) = positional.first().copied() else {
        eprintln!("missing archive");
        return Ok(());
    };
    let path = Path::new(archive);
    if cmd.starts_with("s-") {
        let data = std::fs::read(path)?;
        let (stripped, off) = rar_core::strip_sfx_bytes(&data)?;
        if off == 0 {
            if !quiet {
                println!("{archive} is not SFX archive");
            }
            return Ok(());
        }
        let out = if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("sfx"))
            || path.extension().is_none()
        {
            path.with_extension("rar")
        } else {
            path.to_path_buf()
        };
        std::fs::write(&out, stripped)?;
        if !quiet {
            println!("Removed SFX module: {}", out.display());
        }
        return Ok(());
    }
    // `s`: produce a sidecar `.sfx` file next to the archive.
    if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("sfx"))
    {
        if !quiet {
            println!("Archive already has SFX module");
        }
        return Ok(());
    }
    let module_path = resolve_sfx_module(module_switch.flatten().as_deref())?;
    let module = std::fs::read(&module_path)?;
    let data = std::fs::read(path)?;
    let out = path.with_extension("sfx");
    let sfx = rar_core::build_sfx_bytes(&data, &module);
    std::fs::write(&out, sfx)?;
    if !quiet {
        println!("Created {}", out.display());
    }
    Ok(())
}

fn cmd_repair(path: &str) -> rar_core::Result<()> {
    let (out, report) = rar_core::repair_archive_file(std::path::Path::new(path))?;
    println!(
        "Recovery record: P={} S={} nd={} np={}",
        report.protected_size, report.sector_size, report.data_sectors, report.parity_sectors
    );
    println!(
        "  archive id        : {}",
        report
            .archive_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    if report.repaired_sectors == 0 {
        println!("Archive is OK: no damaged sectors");
    } else {
        println!(
            "  damaged sectors   : {:?} ({} repaired)",
            report.damaged_sectors, report.repaired_sectors
        );
        if let Some(p) = out {
            println!("Repaired archive written to {}", p.display());
        }
    }
    Ok(())
}

fn cmd_rc(path: &str) -> rar_core::Result<()> {
    let report = rar_core::reconstruct_rev_path(std::path::Path::new(path))?;
    println!(
        "Recovery volumes: DataCount={} RecCount={}",
        report.data_count, report.rec_count
    );
    if report.missing.is_empty() {
        println!("All data volumes are OK");
    } else {
        let missing: Vec<usize> = report.missing.iter().map(|i| i + 1).collect();
        println!("Missing/corrupt volumes: {missing:?}");
        for p in &report.renamed_bad {
            println!("Renamed corrupt volume to {}", p.display());
        }
        for p in &report.reconstructed {
            println!("Reconstructed {}", p.display());
        }
    }
    Ok(())
}

fn cmd_rev(path: &str) -> rar_core::Result<()> {
    let data = std::fs::read(path)?;
    let rev = Rev5Header::parse(&data)?;
    println!("RAR5 recovery volume: {path}");
    println!(
        "  header CRC32      : {:08x} ({})",
        rev.header_crc32,
        ok(rev.header_crc_valid)
    );
    println!(
        "  header size       : {} (version {}, data volumes {}, recovery volumes {})",
        rev.header_size, rev.version, rev.data_count, rev.rec_count
    );
    println!(
        "  recovery index    : RecNum={} (zero-based index {})",
        rev.rec_num,
        rev.rec_num.saturating_sub(rev.data_count)
    );
    println!(
        "  data CRC32        : {:08x} ({})",
        rev.data_crc32,
        rev.data_crc_valid.map(ok).unwrap_or("n/a")
    );
    println!("  volumes data      :");
    for (i, v) in rev.volumes.iter().enumerate() {
        println!("    [{i}] size={} crc32={:08x}", v.size, v.crc32);
    }
    println!(
        "  data offset       : {} (len {})",
        rev.data_offset, rev.data_len
    );
    Ok(())
}

fn ok(b: bool) -> &'static str {
    if b {
        "ok"
    } else {
        "BAD"
    }
}

fn cmd_list(cmd: &str, args: &[String]) -> rar_core::Result<()> {
    let mut password: Option<String> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut stop_switches = false;
    for a in args {
        if !stop_switches && a == "--" {
            stop_switches = true;
            continue;
        }
        if !stop_switches && a.starts_with('-') && a.len() > 1 {
            if let Some(pw) = password_switch(a)? {
                password = Some(pw);
                continue;
            }
            eprintln!("unsupported switch: {a}");
        } else {
            positional.push(a);
        }
    }
    let Some(path) = positional.first().copied() else {
        eprintln!("missing archive");
        usage();
        return Ok(());
    };
    let probe = read_archive_probe(path)?;
    if probe.len() >= 8 && probe[..8] == rar_core::format::types::RAR5_REV_MAGIC[..] {
        return cmd_rev(path);
    }
    if probe.len() >= 7 {
        match detect_archive_kind(&probe) {
            ArchiveKind::Rar4 => {
                let archive = Rar4Archive::open_path_with_password(
                    path,
                    password.as_deref().map(str::as_bytes),
                )?;
                if cmd == "info" {
                    print_rar4_info(&archive);
                } else {
                    let comment = rar_core::read_archive_comment(
                        Path::new(path),
                        password.as_deref().map(str::as_bytes),
                    )?;
                    print_rar4_list(&archive, cmd != "l", comment.as_deref());
                }
                return Ok(());
            }
            ArchiveKind::Rar13_14 => {
                let archive = Rar13Archive::open_path(path)?;
                if cmd == "info" {
                    println!(
                        "Archive RAR 1.3/1.4: {} members, {} bytes, flags={:#04x}",
                        archive.members.len(),
                        archive.file_len,
                        archive.main_flags
                    );
                    for (i, m) in archive.members.iter().enumerate() {
                        println!(
                            "  [{i:3}] @{:6} {} pack={} unp={} method={} ver={}",
                            m.offset,
                            m.name,
                            m.pack_size,
                            m.unp_size,
                            m.method,
                            m.unp_ver()
                        );
                    }
                } else {
                    println!(
                        "Archive RAR 1.3/1.4: {} members, {} bytes",
                        archive.members.len(),
                        archive.file_len
                    );
                    if !cmd.eq("l") {
                        println!("   Size   Packed  Name");
                    }
                    for m in &archive.members {
                        let dir = if m.is_directory() { "/" } else { "" };
                        if cmd == "l" {
                            println!("{:>8} {:>8}  {}{}", m.unp_size, m.pack_size, m.name, dir);
                        } else {
                            println!("        Name: {}{}", m.name, dir);
                            println!("        Size: {}", m.unp_size);
                            println!(" Packed size: {}", m.pack_size);
                            println!(
                                " Compression: RAR 1.3/1.4 UNP_VER={} method={}",
                                m.unp_ver(),
                                m.method
                            );
                            if m.encrypted() {
                                println!("       Flags: encrypted");
                            }
                            println!();
                        }
                    }
                }
                return Ok(());
            }
            _ => {}
        }
    }
    let archive =
        Rar5Archive::open_path_with_password(path, password.as_deref().map(str::as_bytes))?;
    if cmd == "info" {
        print_info(&archive);
        return Ok(());
    }
    if cmd == "l" {
        print_list_simple(&archive)?;
    } else {
        print_list_technical(path, &archive, password.as_deref())?;
    }
    Ok(())
}

fn print_rar4_info(archive: &Rar4Archive) {
    println!(
        "Archive RAR4: {} headers, {} bytes",
        archive.headers.len(),
        archive.file_len
    );
    println!("  signature offset : {}", archive.signature_offset);
    println!("  main flags       : {:#06x}", archive.main_flags);
    if archive.has_encrypted_headers {
        if archive.headers_decrypted {
            println!("  encrypted headers: yes (decrypted)");
        } else {
            println!("  encrypted headers: yes (password required)");
        }
    }
    for (i, h) in archive.headers.iter().enumerate() {
        let name = h
            .file_header()
            .or_else(|| h.service_header())
            .map(|f| format!(" name={:?}", f.name))
            .unwrap_or_default();
        println!(
            "  [{i:3}] @{:6} type={:#04x} flags={:#06x} head={} add={}{name}",
            h.offset, h.block_type, h.flags, h.head_size, h.add_size
        );
    }
}

fn print_rar4_list(archive: &Rar4Archive, technical: bool, comment: Option<&str>) {
    println!(
        "Archive RAR4: {} headers, {} bytes",
        archive.headers.len(),
        archive.file_len
    );
    if archive.has_encrypted_headers {
        println!("  encrypted headers");
    }
    if let Some(comment) = comment {
        println!("Archive comment:");
        println!("{}", comment.trim_end());
        println!();
    }
    if !technical {
        println!("   Size   Packed Ratio  Name");
    }
    for h in archive.files() {
        let Some(f) = h.file_header() else { continue };
        let dir = if f.is_directory { "/" } else { "" };
        if !technical {
            let ratio = if f.unp_size > 0 {
                (f.pack_size as f64 * 100.0 / f.unp_size as f64).min(999.0)
            } else {
                100.0
            };
            println!(
                "{:>8} {:>8} {:>4.0}%  {}{}",
                f.unp_size, f.pack_size, ratio, f.name, dir
            );
        } else {
            println!("        Name: {}{}", f.name, dir);
            println!("        Size: {}", f.unp_size);
            println!(" Packed size: {}", f.pack_size);
            if f.file_crc != 0xFFFF_FFFF {
                println!("       CRC32: {:08X}", f.file_crc);
            }
            println!(
                " Compression: RAR4 UNP_VER={} method={:#04x} host_os={}",
                f.unp_ver, f.method, f.host_os
            );
            if f.encrypted {
                println!("       Flags: encrypted");
            }
            if f.solid {
                println!("       Flags: solid");
            }
            if f.split_before || f.split_after {
                println!(
                    "       Flags: split before={} after={}",
                    f.split_before, f.split_after
                );
            }
            println!();
        }
    }
}

fn header_data(path: &str, offset: u64, size: u64) -> rar_core::Result<Vec<u8>> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; size as usize];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Read a service data area, decrypting it when the service header carries a
/// `File encryption` record (`-hp` encrypted archives). Returns the plaintext
/// and whether its header CRC32 (possibly tweaked) is valid.
fn read_service_data(
    path: &str,
    h: &Rar5Header,
    s: &FileHeader,
    password: Option<&str>,
    cache: &mut HashMap<([u8; 16], u8), Rar5Keys>,
) -> rar_core::Result<(Vec<u8>, bool)> {
    let raw = header_data(path, h.data_offset, h.data_size)?;
    if let Some(enc) = s.encryption() {
        let pw = password.ok_or(RarError::PasswordRequired)?;
        let cache_key = (enc.salt, enc.kdf_count);
        let keys = if let Some(keys) = cache.get(&cache_key) {
            keys.clone()
        } else {
            let keys = Rar5Keys::derive(pw.as_bytes(), &enc.salt, enc.kdf_count)?;
            cache.insert(cache_key, keys.clone());
            keys
        };
        if let Some(check) = &enc.check_value {
            keys.verify_check_value(check)?;
        }
        let mut plain = cbc_decrypt(&keys.key, &enc.iv, &raw)?;
        if !s.unpacked_size_unknown() && (s.unpacked_size as usize) <= plain.len() {
            plain.truncate(s.unpacked_size as usize);
        }
        let crc_ok = match s.data_crc32 {
            None => true,
            Some(expected) => {
                let actual = crc32(&plain);
                let actual = if enc.flags & FileEncryption::TWEAKED_CHECKSUMS != 0 {
                    keys.tweak_crc32(actual)
                } else {
                    actual
                };
                expected == actual
            }
        };
        Ok((plain, crc_ok))
    } else {
        let crc_ok = s.data_crc32.is_none_or(|c| c == crc32(&raw));
        Ok((raw, crc_ok))
    }
}

fn print_info(archive: &Rar5Archive) {
    println!("Archive: {}", archive.headers.len());
    println!("  file size           : {} bytes", archive.file_len);
    println!("  signature offset    : {}", archive.signature_offset);
    println!("  headers parsed      : {}", archive.headers.len());
    if archive.has_encrypted_headers {
        if archive.headers_decrypted {
            println!("  encrypted headers   : yes (decrypted with password)");
        } else {
            println!("  encrypted headers   : yes (parsing stopped at type 4 header)");
        }
    }
    for (i, h) in archive.headers.iter().enumerate() {
        let kind = h.header_type.as_str();
        let extra = if h.extra_size > 0 {
            format!(" extra={}", h.extra_size)
        } else {
            String::new()
        };
        let data = if h.data_size > 0 {
            format!(" data={}", h.data_size)
        } else {
            String::new()
        };
        let name = h
            .file_header()
            .or_else(|| h.service_header())
            .map(|f| format!(" name={:?}", f.name))
            .unwrap_or_default();
        println!(
            "  [{i:3}] @{:6} {:<28} flags={:#x}{extra}{data}{name}",
            h.offset, kind, h.flags
        );
    }
}

fn print_list_simple(archive: &Rar5Archive) -> rar_core::Result<()> {
    println!(
        " Archive: {} headers, {} bytes",
        archive.headers.len(),
        archive.file_len
    );
    println!("   Size   Packed Ratio  Name");
    for h in archive.files() {
        let f = h.file_header().unwrap();
        let ratio = if f.unpacked_size > 0 {
            (h.data_size as f64 * 100.0 / f.unpacked_size as f64).min(999.0)
        } else {
            100.0
        };
        let dir = if f.is_directory() { "/" } else { "" };
        println!(
            "{:>8} {:>8} {:>4.0}%  {}{}",
            f.unpacked_size, h.data_size, ratio, f.name, dir
        );
    }
    Ok(())
}

fn format_time(secs: u64, nanos: Option<u32>) -> String {
    // Convert Unix seconds to UTC YYYY-MM-DD HH:MM:SS (civil_from_days algorithm).
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    match nanos {
        Some(ns) => format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}.{ns:09}"),
        None => format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}"),
    }
}

fn format_attrs(mode: u64, host: HostOs) -> String {
    match host {
        HostOs::Unix => {
            let kind = match mode & 0o170000 {
                0o040000 => 'd',
                0o120000 => 'l',
                _ => '-',
            };
            let mut s = String::new();
            s.push(kind);
            for shift in [6, 3, 0] {
                let bits = (mode >> shift) & 7;
                s.push(if bits & 4 != 0 { 'r' } else { '-' });
                s.push(if bits & 2 != 0 { 'w' } else { '-' });
                s.push(if bits & 1 != 0 { 'x' } else { '-' });
            }
            format!("{s} ({mode:#o})")
        }
        _ => format!("{mode:#x}"),
    }
}

fn format_compression(ci: &rar_core::format::types::CompressionInfo) -> String {
    let (ver, name) = match ci.algorithm {
        rar_core::format::types::AlgorithmVersion::Unpack50 => ("v50", "RAR 5.0"),
        rar_core::format::types::AlgorithmVersion::Unpack70 => ("v70", "RAR 7.0"),
    };
    let dict = human_size(ci.dictionary_size);
    format!(
        "{name}({ver}) -m{} -md={dict}{}",
        ci.method.code(),
        if ci.solid { " solid" } else { "" }
    )
}

fn human_size(n: u64) -> String {
    if n >= 1024 * 1024 * 1024 && n.is_multiple_of(1024 * 1024 * 1024) {
        format!("{}g", n / (1024 * 1024 * 1024))
    } else if n >= 1024 * 1024 && n.is_multiple_of(1024 * 1024) {
        format!("{}m", n / (1024 * 1024))
    } else if n >= 1024 && n.is_multiple_of(1024) {
        format!("{}k", n / 1024)
    } else {
        n.to_string()
    }
}

fn print_hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn print_list_technical(
    path: &str,
    archive: &Rar5Archive,
    password: Option<&str>,
) -> rar_core::Result<()> {
    let mut service_key_cache: HashMap<([u8; 16], u8), Rar5Keys> = HashMap::new();
    println!("Archive: {path}");
    let mut details = vec!["RAR 5".to_string()];
    let mut solid = false;
    let mut locked = false;
    let mut volume = false;
    let mut has_rr = false;
    for h in &archive.headers {
        if let HeaderPayload::Main {
            archive_flags,
            volume_number,
            extra_records,
        } = &h.payload
        {
            solid = archive_flags & 0x4 != 0;
            locked = archive_flags & 0x10 != 0;
            volume = archive_flags & 0x1 != 0;
            has_rr = archive_flags & 0x8 != 0;
            if let Some(v) = volume_number {
                details.push(format!("volume {}", v + 1));
            }
            for rec in extra_records {
                match rec {
                    MainExtraRecord::Locator {
                        quick_open_offset,
                        recovery_record_offset,
                        ..
                    } => {
                        if let Some(o) = quick_open_offset {
                            if *o != 0 {
                                println!("Quick open offset : {o}");
                            }
                        }
                        if let Some(o) = recovery_record_offset {
                            if *o != 0 {
                                println!("Recovery offset   : {o}");
                            }
                        }
                    }
                    MainExtraRecord::Metadata {
                        name,
                        time_raw,
                        time_bytes,
                        ..
                    } => {
                        if let Some(n) = name {
                            println!("Original name     : {n}");
                        }
                        if let (Some(t), Some(sz)) = (time_raw, time_bytes) {
                            if *sz == 4 {
                                println!("Original time     : {}", format_time(*t, None));
                            } else {
                                println!("Original time raw : {t:016x}");
                            }
                        }
                    }
                    MainExtraRecord::Unknown { type_id, data } => {
                        println!("Unknown main extra type {type_id} ({} bytes)", data.len());
                    }
                }
            }
        }
    }
    if solid {
        details.push("solid".into());
    }
    if locked {
        details.push("locked".into());
    }
    if volume {
        details.push("volume".into());
    }
    if has_rr {
        details.push("recovery record".into());
    }
    if archive.has_encrypted_headers {
        details.push("encrypted headers".into());
    }
    println!("Details: {}", details.join(", "));
    println!();

    for h in &archive.headers {
        if let Some(f) = h.file_header() {
            println!("        Name: {}", f.name);
            println!(
                "        Type: {}",
                if f.is_directory() {
                    "Directory"
                } else {
                    "File"
                }
            );
            println!("        Size: {}", f.unpacked_size);
            println!(" Packed size: {}", h.data_size);
            if f.unpacked_size > 0 {
                println!(
                    "       Ratio: {:.0}%",
                    (h.data_size as f64 * 100.0 / f.unpacked_size as f64).min(999.0)
                );
            }
            if let Some(t) = f.mtime {
                println!("       mtime: {}", format_time(t as u64, None));
            }
            if let Some(ft) = f.file_time() {
                if ft.is_unix() {
                    if let Some(t) = ft.mtime {
                        println!("       mtime: {}", format_time(t, ft.mtime_ns));
                    }
                    if let Some(t) = ft.ctime {
                        println!("       ctime: {}", format_time(t, ft.ctime_ns));
                    }
                    if let Some(t) = ft.atime {
                        println!("       atime: {}", format_time(t, ft.atime_ns));
                    }
                } else {
                    if let Some(t) = ft.mtime {
                        println!("       mtime: FILETIME {t:016x}");
                    }
                    if let Some(t) = ft.ctime {
                        println!("       ctime: FILETIME {t:016x}");
                    }
                    if let Some(t) = ft.atime {
                        println!("       atime: FILETIME {t:016x}");
                    }
                }
            }
            println!("  Attributes: {}", format_attrs(f.attributes, f.host_os));
            if let Some(crc) = f.data_crc32 {
                let tweaked = f
                    .encryption()
                    .map(|e| e.flags & FileEncryption::TWEAKED_CHECKSUMS != 0)
                    .unwrap_or(false);
                if tweaked {
                    println!("       CRC32: {:08X} (tweaked)", crc);
                } else {
                    println!("       CRC32: {:08X}", crc);
                }
            }
            if let Some(rec) = f.file_hash() {
                if let Some(b2) = rec.as_blake2sp() {
                    println!("    BLAKE2sp: {}", print_hex_digest(&b2));
                } else {
                    println!(
                        "        Hash: type {} ({} bytes)",
                        rec.hash_type,
                        rec.digest.len()
                    );
                }
            }
            println!(" Original OS: {}", f.host_os.as_str());
            println!(" Compression: {}", format_compression(&f.compression));
            if f.compression.solid {
                println!("       Flags: solid");
            }
            if let Some(e) = f.encryption() {
                println!(
                    "   Encryption: AES-256 (kdf={}, flags={:#x}, check={})",
                    e.kdf_count,
                    e.flags,
                    if e.check_value.is_some() {
                        "present"
                    } else {
                        "none"
                    }
                );
            }
            if let Some(r) = f.redirection() {
                println!("   Redirection: type {} -> {}", r.redir_type, r.target);
            }
            if let Some(o) = f.unix_owner() {
                let user = o
                    .user_name
                    .as_ref()
                    .map(|v| String::from_utf8_lossy(v).into_owned());
                let group = o
                    .group_name
                    .as_ref()
                    .map(|v| String::from_utf8_lossy(v).into_owned());
                println!(
                    "         Owner: {} / {} (uid={:?}, gid={:?})",
                    user.unwrap_or_default(),
                    group.unwrap_or_default(),
                    o.uid,
                    o.gid
                );
            }
            for rec in &f.extra_records {
                if let FileExtraRecord::Version { version, .. } = rec {
                    println!("       Version: {version}");
                }
            }
            println!();
        } else if let Some(s) = h.service_header() {
            println!("        Name: {}", s.name);
            println!("        Type: Service");
            println!("        Size: {}", s.unpacked_size);
            println!(" Packed size: {}", h.data_size);
            if let Some(crc) = s.data_crc32 {
                println!("       CRC32: {:08X}", crc);
            }
            println!(" Original OS: {}", s.host_os.as_str());
            println!(" Compression: {}", format_compression(&s.compression));
            if s.name == "CMT" {
                match read_service_data(path, h, s, password, &mut service_key_cache) {
                    Ok((data, crc_ok)) => {
                        if crc_ok {
                            let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
                            let text = String::from_utf8_lossy(&data[..end]);
                            println!("     Comment: {}", text.trim_end());
                        } else {
                            println!("     Comment: <invalid CRC>");
                        }
                    }
                    Err(e) => println!("     Comment: <unreadable: {e}>"),
                }
            } else if s.name == "QO" {
                match read_service_data(path, h, s, password, &mut service_key_cache)
                    .and_then(|(d, _)| parse_quick_open(&d))
                {
                    Ok(entries) => {
                        for (i, q) in entries.iter().enumerate() {
                            println!(
                                "         QO[{i}]: crc={} size={} offset={} data_size={}",
                                ok(q.crc_valid),
                                q.size,
                                q.offset,
                                q.data_size
                            );
                        }
                    }
                    Err(e) => println!("         QO: <invalid: {e}>"),
                }
            } else if s.name == "ACL" || s.name == "STM" {
                if s.name == "STM" {
                    let stream = s
                        .service_data()
                        .and_then(|d| std::str::from_utf8(d).ok())
                        .unwrap_or("<invalid name>");
                    println!("       Stream: {stream}");
                }
                match read_service_data(path, h, s, password, &mut service_key_cache) {
                    Ok((data, crc_ok)) => {
                        println!(
                            "      Payload: {} bytes, CRC32 {}",
                            data.len(),
                            if crc_ok { "ok" } else { "invalid" }
                        );
                    }
                    Err(e) => println!("      Payload: <unreadable: {e}>"),
                }
            } else if s.name == "RR" {
                let percent = s
                    .service_data()
                    .and_then(|d| parse_recovery_percent(d).ok());
                if let Some(p) = percent {
                    println!("         RR%: {p}");
                }
                match read_service_data(path, h, s, password, &mut service_key_cache)
                    .and_then(|(d, _)| parse_recovery_record_header(&d))
                {
                    Ok(rr) => {
                        println!(
                            "         RR record: crc64={} P={} S={} nd={} np={} idx={}",
                            ok(rr.crc64_valid),
                            rr.protected_size,
                            rr.sector_size,
                            rr.data_sector_count,
                            rr.parity_sector_count,
                            rr.parity_index
                        );
                    }
                    Err(e) => println!("         RR: <invalid: {e}>"),
                }
            }
            println!();
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn compression_method_name(m: CompressionMethod) -> &'static str {
    m.as_str()
}

#[allow(dead_code)]
fn hash_record_bytes(_h: &FileHashRecord, _t: &FileTimeRecord) {}
