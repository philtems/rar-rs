//! RAR5 encoder-side post-processing filters.
//!
//! The transforms here are the exact inverses of the RAR5 decoder filters in
//! `codec::rar5::filter`: the encoder transforms data before LZ compression and
//! emits filter records; the decoder applies the forward transform after
//! decompression.

use std::borrow::Cow;

use crate::codec::rar5::filter::{FilterKind, FilterRecord};
use crate::error::{RarError, Result};

const FILTER_BLOCK_SIZE: usize = 1 << 20; // 1 MiB, below the 4 MiB decoder limit
const MAX_DELTA_CHANNELS: u8 = 32;

/// How an encoder filter module behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterMode {
    /// Detect suitable data automatically (default).
    Auto,
    /// Never emit this filter.
    Disabled,
    /// Force the filter on all data.
    Force,
}

/// Encoder filter configuration (`-mc` switches).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncoderFilterOptions {
    /// Executable filters (x86 E8/E8E9 and ARM).
    pub executable: FilterMode,
    /// Delta filter.
    pub delta: FilterMode,
    /// Optional channel count for Delta (1..=32).
    pub delta_channels: Option<u8>,
}

impl Default for EncoderFilterOptions {
    fn default() -> Self {
        Self {
            executable: FilterMode::Auto,
            delta: FilterMode::Auto,
            delta_channels: None,
        }
    }
}

impl EncoderFilterOptions {
    /// Disable all optional encoder filters (`-mc-`).
    pub fn disable_all(&mut self) {
        self.executable = FilterMode::Disabled;
        self.delta = FilterMode::Disabled;
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(ch) = self.delta_channels {
            if ch == 0 || ch > MAX_DELTA_CHANNELS {
                return Err(RarError::UnsupportedFeature(format!(
                    "delta channels must be 1..={MAX_DELTA_CHANNELS}, got {ch}"
                )));
            }
        }
        Ok(())
    }
}

pub(crate) fn kind_code(kind: FilterKind) -> u32 {
    match kind {
        FilterKind::Delta => 0,
        FilterKind::E8 => 1,
        FilterKind::E8E9 => 2,
        FilterKind::Arm => 3,
    }
}

/// Transform a contiguous block in place with the encoder-side inverse filter.
fn encode_block(block: &mut [u8], offset: u64, kind: FilterKind, channels: u8) {
    match kind {
        FilterKind::Delta => encode_delta(block, channels.max(1) as usize),
        FilterKind::E8 => encode_e8(block, offset, false),
        FilterKind::E8E9 => encode_e8(block, offset, true),
        FilterKind::Arm => encode_arm(block, offset),
    }
}

fn encode_delta(block: &mut [u8], channels: usize) {
    if channels == 0 || channels > MAX_DELTA_CHANNELS as usize || block.is_empty() {
        return;
    }
    let input = block.to_vec();
    let mut src = 0usize;
    for c in 0..channels {
        let mut prev = 0u8;
        let mut dest = c;
        while dest < input.len() {
            let current = input[dest];
            block[src] = prev.wrapping_sub(current);
            prev = current;
            src += 1;
            dest += channels;
        }
    }
}

fn inverse_e8_value(a: i32, pos: u32) -> i32 {
    const M: i32 = 0x0100_0000;
    let pos = pos as i32;
    if (0..M).contains(&a) {
        let sum = a + pos;
        if sum < M {
            sum
        } else {
            a - M
        }
    } else if a < 0 && a >= -pos {
        a + pos
    } else {
        a
    }
}

fn encode_e8(block: &mut [u8], offset: u64, include_e9: bool) {
    let len = block.len();
    if len < 5 {
        return;
    }
    let offset32 = offset as u32;
    let mut cur = 0usize;
    while cur + 4 < len {
        let opcode = block[cur];
        let cur_after = cur + 1;
        if opcode == 0xE8 || (include_e9 && opcode == 0xE9) {
            let pos = offset32.wrapping_add(cur_after as u32) & 0xFF_FFFF;
            let bytes: [u8; 4] = block[cur_after..cur_after + 4].try_into().unwrap();
            let a = i32::from_le_bytes(bytes);
            let new_a = inverse_e8_value(a, pos);
            if new_a != a {
                block[cur_after..cur_after + 4].copy_from_slice(&new_a.to_le_bytes());
            }
            cur += 5;
        } else {
            cur += 1;
        }
    }
}

fn encode_arm(block: &mut [u8], offset: u64) {
    let len = block.len();
    if len < 4 {
        return;
    }
    let offset32 = offset as u32;
    let mut p = 0usize;
    while p + 3 < len {
        if block[p + 3] == 0xEB {
            let v =
                (block[p] as u32) | ((block[p + 1] as u32) << 8) | ((block[p + 2] as u32) << 16);
            let add = offset32.wrapping_add(p as u32) >> 2;
            let nv = v.wrapping_add(add) & 0x00FF_FFFF;
            block[p] = nv as u8;
            block[p + 1] = (nv >> 8) as u8;
            block[p + 2] = (nv >> 16) as u8;
        }
        p += 4;
    }
}

fn push_chunked(
    data: &mut [u8],
    out: &mut Vec<FilterRecord>,
    start: usize,
    len: usize,
    kind: FilterKind,
    channels: u8,
) {
    if len == 0 {
        return;
    }
    let end = start + len;
    let mut pos = start;
    while pos < end {
        let mut block_len = (end - pos).min(FILTER_BLOCK_SIZE);
        if kind == FilterKind::Delta && block_len < end - pos {
            let ch = channels.max(1) as usize;
            if block_len >= ch {
                block_len -= block_len % ch;
            }
        }
        if kind == FilterKind::Arm {
            block_len -= block_len % 4;
            if block_len == 0 {
                break;
            }
        }
        let offset = pos as u64;
        encode_block(&mut data[pos..pos + block_len], offset, kind, channels);
        out.push(FilterRecord {
            start: offset,
            length: block_len as u64,
            kind,
            channels: if kind == FilterKind::Delta {
                channels.max(1)
            } else {
                0
            },
        });
        pos += block_len;
    }
}

fn is_elf(data: &[u8]) -> bool {
    data.len() >= 20 && &data[..4] == b"\x7fELF"
}

pub(crate) fn elf_machine(data: &[u8]) -> Option<u16> {
    if data.len() >= 20 && &data[..4] == b"\x7fELF" {
        Some(u16::from_le_bytes([data[18], data[19]]))
    } else {
        None
    }
}

fn is_pe(data: &[u8]) -> bool {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return false;
    }
    let lfanew = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    data.len() >= lfanew + 4 && &data[lfanew..lfanew + 4] == b"PE\0\0"
}

pub(crate) fn count_x86_opcodes(data: &[u8]) -> (usize, usize) {
    let sample = &data[..data.len().min(256 * 1024)];
    let mut e8 = 0usize;
    let mut e9 = 0usize;
    let mut cur = 0usize;
    while cur + 4 < sample.len() {
        let op = sample[cur];
        if op == 0xE8 || op == 0xE9 {
            if op == 0xE8 {
                e8 += 1;
            } else {
                e9 += 1;
            }
            cur += 5;
        } else {
            cur += 1;
        }
    }
    (e8, e9)
}

pub(crate) fn detect_x86(data: &[u8]) -> bool {
    if is_pe(data) {
        return true;
    }
    if is_elf(data) {
        return matches!(elf_machine(data), Some(3 | 6 | 62));
    }
    let (e8, e9) = count_x86_opcodes(data);
    let total = e8 + e9;
    let sample_len = data.len().clamp(1, 256 * 1024);
    total >= 8 && total * 200 >= sample_len // >= 0.5% opcodes
}

fn detect_arm(data: &[u8]) -> bool {
    if is_elf(data) {
        return elf_machine(data) == Some(40);
    }
    let sample = &data[..data.len().min(256 * 1024)];
    let words = sample.len() / 4;
    if words == 0 {
        return false;
    }
    let mut count = 0usize;
    let mut p = 0;
    while p + 3 < sample.len() {
        if sample[p + 3] == 0xEB {
            count += 1;
        }
        p += 4;
    }
    words >= 8 && count * 50 >= words // >= 2% branch-with-link words
}

pub(crate) fn detect_delta_range(data: &[u8]) -> Option<(usize, usize, u8)> {
    if data.len() >= 44 && &data[..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        let mut pos = 12usize;
        let mut channels = 0u16;
        let mut bits = 0u16;
        while pos + 8 <= data.len() {
            let id = &data[pos..pos + 4];
            let size =
                u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                    as usize;
            let body = pos + 8;
            if id == b"fmt " && size >= 16 && body + 16 <= data.len() {
                let format = u16::from_le_bytes([data[body], data[body + 1]]);
                channels = u16::from_le_bytes([data[body + 2], data[body + 3]]);
                bits = u16::from_le_bytes([data[body + 14], data[body + 15]]);
                if format != 1 {
                    return None;
                }
            } else if id == b"data" {
                let data_len = size.min(data.len().saturating_sub(body));
                let bytes_per_sample = (bits / 8) as usize;
                let ch_total = channels as usize * bytes_per_sample;
                if channels > 0
                    && bits >= 8
                    && bits.is_multiple_of(8)
                    && (1..=32).contains(&ch_total)
                {
                    return Some((body, data_len, ch_total as u8));
                }
                return None;
            }
            let next = body.checked_add(size)?;
            pos = next + (size & 1);
        }
        return None;
    }
    if data.len() >= 54 && &data[..2] == b"BM" {
        let pixel_offset = u32::from_le_bytes([data[10], data[11], data[12], data[13]]) as usize;
        let dib_size = u32::from_le_bytes([data[14], data[15], data[16], data[17]]) as usize;
        if dib_size >= 40 && data.len() >= 34 {
            let width = i32::from_le_bytes([data[18], data[19], data[20], data[21]]);
            let height = i32::from_le_bytes([data[22], data[23], data[24], data[25]]);
            let bpp = u16::from_le_bytes([data[28], data[29]]);
            let compression = u32::from_le_bytes([data[30], data[31], data[32], data[33]]);
            let bytes_per_pixel = bpp / 8;
            if width > 0
                && height != 0
                && bpp.is_multiple_of(8)
                && (1..=4).contains(&bytes_per_pixel)
                && compression == 0
                && pixel_offset < data.len()
            {
                let ch = bytes_per_pixel;
                let width_bytes = width as usize * ch as usize;
                let stride = (width_bytes + 3) & !3;
                if stride.is_multiple_of(ch as usize) {
                    let rows = height.unsigned_abs() as usize;
                    let available = data.len() - pixel_offset;
                    let len = (stride.saturating_mul(rows)).min(available);
                    if len > 0 {
                        return Some((pixel_offset, len, ch as u8));
                    }
                }
            }
        }
    }
    None
}

pub(crate) fn histogram_score_from_counts(counts: &[u32; 256]) -> u64 {
    counts.iter().map(|&c| (c as u64) * (c as u64)).sum::<u64>()
}

pub(crate) fn best_generic_delta(data: &[u8], forced_channels: Option<u8>) -> Option<u8> {
    let sample_len = data.len().min(128 * 1024);
    if sample_len < 64 {
        return None;
    }
    let sample = &data[..sample_len];
    let mut orig = [0u32; 256];
    for &b in sample {
        orig[b as usize] += 1;
    }
    let orig_score = histogram_score_from_counts(&orig);
    let candidates: Vec<u8> = match forced_channels {
        Some(ch) => vec![ch],
        None => (1..=8).collect(),
    };
    let mut best: Option<(u64, u8)> = None;
    for ch in candidates {
        if ch == 0 || ch > MAX_DELTA_CHANNELS {
            continue;
        }
        let ch = ch as usize;
        let mut counts = [0u32; 256];
        for c in 0..ch {
            let mut prev = 0u8;
            let mut i = c;
            while i < sample_len {
                let cur = sample[i];
                let enc = prev.wrapping_sub(cur);
                counts[enc as usize] += 1;
                prev = cur;
                i += ch;
            }
        }
        let score = histogram_score_from_counts(&counts);
        // Require a substantial concentration improvement to avoid filtering
        // ordinary text/random data.
        if score >= orig_score.saturating_mul(8) && best.is_none_or(|(bs, _)| score > bs) {
            best = Some((score, ch as u8));
        }
    }
    best.map(|(_, ch)| ch)
}

/// Choose and apply encoder filters to `data`.
///
/// Returns the transformed bytes (the data to feed to the LZ encoder) and the
/// list of filter records (absolute ranges in the original file) to emit in the
/// compressed stream.
pub(crate) fn apply_encoder_filters_for_method<'a>(
    data: &'a [u8],
    opts: &EncoderFilterOptions,
    method: u8,
) -> Result<(Cow<'a, [u8]>, Vec<FilterRecord>)> {
    let mut effective = opts.clone();
    if effective.executable == FilterMode::Auto && method <= 1 {
        effective.executable = FilterMode::Disabled;
    }
    if effective.delta == FilterMode::Auto && method <= 2 {
        effective.delta = FilterMode::Disabled;
    }
    apply_encoder_filters(data, &effective)
}

fn transform_range(
    data: &[u8],
    start: usize,
    len: usize,
    kind: FilterKind,
    channels: u8,
) -> (Vec<u8>, Vec<FilterRecord>) {
    let mut encoded = data.to_vec();
    let mut records = Vec::new();
    push_chunked(&mut encoded, &mut records, start, len, kind, channels);
    (encoded, records)
}

pub(crate) fn apply_encoder_filters<'a>(
    data: &'a [u8],
    opts: &EncoderFilterOptions,
) -> Result<(Cow<'a, [u8]>, Vec<FilterRecord>)> {
    opts.validate()?;
    if data.is_empty() {
        return Ok((Cow::Borrowed(data), Vec::new()));
    }

    let delta_force = opts.delta == FilterMode::Force;
    let exec_force = opts.executable == FilterMode::Force;
    if delta_force && !exec_force {
        let channels = opts
            .delta_channels
            .unwrap_or_else(|| best_generic_delta(data, None).unwrap_or(4));
        let (encoded, records) =
            transform_range(data, 0, data.len(), FilterKind::Delta, channels);
        return Ok((Cow::Owned(encoded), records));
    }

    let mut exec_kind: Option<FilterKind> = None;
    if exec_force {
        if detect_arm(data) {
            exec_kind = Some(FilterKind::Arm);
        } else {
            let (_, e9) = count_x86_opcodes(data);
            exec_kind = Some(if e9 > 0 {
                FilterKind::E8E9
            } else {
                FilterKind::E8
            });
        }
    } else if opts.executable == FilterMode::Auto {
        if detect_arm(data) {
            exec_kind = Some(FilterKind::Arm);
        } else if detect_x86(data) {
            let (_, e9) = count_x86_opcodes(data);
            exec_kind = Some(if e9 > 0 {
                FilterKind::E8E9
            } else {
                FilterKind::E8
            });
        }
    }
    if let Some(kind) = exec_kind {
        let (encoded, records) = transform_range(data, 0, data.len(), kind, 0);
        return Ok((Cow::Owned(encoded), records));
    }

    if opts.delta == FilterMode::Disabled {
        return Ok((Cow::Borrowed(data), Vec::new()));
    }

    if let Some((start, len, channels)) = detect_delta_range(data) {
        let channels = opts.delta_channels.unwrap_or(channels);
        let (encoded, records) =
            transform_range(data, start, len, FilterKind::Delta, channels);
        return Ok((Cow::Owned(encoded), records));
    }

    if opts.delta == FilterMode::Auto {
        if let Some(ch) = best_generic_delta(data, opts.delta_channels) {
            let (encoded, records) =
                transform_range(data, 0, data.len(), FilterKind::Delta, ch);
            return Ok((Cow::Owned(encoded), records));
        }
    }
    Ok((Cow::Borrowed(data), Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::rar5::filter::apply_filter;

    fn roundtrip_with_options(data: &[u8], opts: &EncoderFilterOptions) {
        let (encoded, records) = apply_encoder_filters(data, opts).unwrap();
        let mut out = encoded.into_owned();
        for rec in &records {
            assert!(rec.length > 0);
            assert!(rec.length <= 0x40_0000);
            let start = rec.start as usize;
            let end = start + rec.length as usize;
            assert!(end <= out.len());
            let mut block = out[start..end].to_vec();
            apply_filter(&mut block, rec.start, rec.kind, rec.channels);
            out[start..end].copy_from_slice(&block);
        }
        assert_eq!(out, data);
    }

    #[test]
    fn delta_force_roundtrip_and_grouping() {
        let data: Vec<u8> = (0..1000u32)
            .map(|i| ((i * 13 + i / 4 * 7) & 0xFF) as u8)
            .collect();
        let opts = EncoderFilterOptions {
            executable: FilterMode::Disabled,
            delta: FilterMode::Force,
            delta_channels: Some(4),
        };
        roundtrip_with_options(&data, &opts);
        let (encoded, records) = apply_encoder_filters(&data, &opts).unwrap();
        assert!(!records.is_empty());
        assert_eq!(records[0].kind, FilterKind::Delta);
        assert_eq!(records[0].channels, 4);
        assert_eq!(records[0].start, 0);
        assert_eq!(records[0].length as usize, data.len());
        // Differential stream grouped by channel: first channel first.
        let first = 0u8.wrapping_sub(data[0]);
        assert_eq!(encoded[0], first);
        let second = data[0].wrapping_sub(data[4]);
        assert_eq!(encoded[1], second);
    }

    #[test]
    fn e8_and_e8e9_roundtrip_various_operands() {
        let mut data = Vec::new();
        for &(op, a) in &[
            (0xE8u8, 0i32),
            (0xE8, 1),
            (0xE8, 0x00FF_FFFF),
            (0xE8, -1),
            (0xE8, -0x1234),
            (0xE8, i32::MIN),
            (0xE8, 0x1234_5678),
            (0xE9, 0x0000_0010),
            (0x90, 0),
        ] {
            data.push(op);
            data.extend_from_slice(&a.to_le_bytes());
        }
        for kind in [FilterKind::E8, FilterKind::E8E9] {
            let opts = EncoderFilterOptions {
                executable: FilterMode::Disabled,
                delta: FilterMode::Disabled,
                delta_channels: None,
            };
            // Direct block transform + decoder filter roundtrip.
            let mut block = data.clone();
            encode_block(&mut block, 0x234, kind, 0);
            let mut out = block.clone();
            apply_filter(&mut out, 0x234, kind, 0);
            assert_eq!(out, data);
            let _ = opts;
        }
    }

    #[test]
    fn arm_roundtrip_and_auto_detection() {
        let mut data = vec![0u8; 4096];
        for (i, chunk) in data.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            chunk[0] = i as u8;
            chunk[1] = (i >> 8) as u8;
            chunk[2] = 0x40;
            chunk[3] = 0xEB;
        }
        let opts = EncoderFilterOptions {
            executable: FilterMode::Auto,
            delta: FilterMode::Disabled,
            delta_channels: None,
        };
        let (_, records) = apply_encoder_filters(&data, &opts).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, FilterKind::Arm);
        roundtrip_with_options(&data, &opts);
    }

    #[test]
    fn detects_wav_and_bmp_delta_ranges() {
        // Minimal WAV header with 2 channels, 16-bit samples (4 bytes/frame).
        let samples: Vec<u8> = (0..4000u32)
            .flat_map(|i| ((i * 17) as u16).to_le_bytes())
            .collect();
        let mut wav = Vec::new();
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
        let data_offset = wav.len();
        wav.extend_from_slice(&samples);
        let opts = EncoderFilterOptions {
            executable: FilterMode::Disabled,
            delta: FilterMode::Auto,
            delta_channels: None,
        };
        let (_, records) = apply_encoder_filters(&wav, &opts).unwrap();
        assert!(!records.is_empty());
        assert_eq!(records[0].kind, FilterKind::Delta);
        assert_eq!(records[0].channels, 4);
        assert_eq!(records[0].start, data_offset as u64);
        assert_eq!(records[0].length, samples.len() as u64);
        roundtrip_with_options(&wav, &opts);

        // Minimal 24-bit BMP 4x4.
        let w = 4u32;
        let h = 4u32;
        let pixels = vec![0x5Au8; (w * h * 3) as usize];
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&(54 + pixels.len() as u32).to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&(w as i32).to_le_bytes());
        bmp.extend_from_slice(&(h as i32).to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&(pixels.len() as u32).to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&pixels);
        let (_, records) = apply_encoder_filters(&bmp, &opts).unwrap();
        assert!(!records.is_empty());
        assert_eq!(records[0].kind, FilterKind::Delta);
        assert_eq!(records[0].channels, 3);
        assert_eq!(records[0].start, 54);
        roundtrip_with_options(&bmp, &opts);
    }

    #[test]
    fn method_filter_effort_and_forced_override() {
        let mut data = Vec::new();
        let mut seed = 0xABCD_1234u32;
        for i in 0..3000u32 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            if i % 3 == 0 {
                data.push(if i % 2 == 0 { 0xE8 } else { 0xE9 });
                data.extend_from_slice(&((seed as i32) % 0x2000).to_le_bytes());
            } else {
                data.push(seed as u8);
            }
        }
        let auto = EncoderFilterOptions::default();
        let (_, rec_m1) = apply_encoder_filters_for_method(&data, &auto, 1).unwrap();
        assert!(rec_m1.is_empty(), "auto filters should be off for -m1");
        let (_, rec_m3) = apply_encoder_filters_for_method(&data, &auto, 3).unwrap();
        assert!(!rec_m3.is_empty(), "auto executable filter should run for -m3");
        let forced = EncoderFilterOptions {
            executable: FilterMode::Force,
            delta: FilterMode::Disabled,
            delta_channels: None,
        };
        let (_, rec_forced) = apply_encoder_filters_for_method(&data, &forced, 1).unwrap();
        assert!(!rec_forced.is_empty(), "-mc forces override method defaults");
    }

    #[test]
    fn x86_auto_detection_roundtrip() {
        let mut data = Vec::new();
        let mut seed = 0x1234_5678u32;
        for i in 0..4000u32 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            if i % 3 == 0 {
                data.push(if i % 2 == 0 { 0xE8 } else { 0xE9 });
                data.extend_from_slice(&((seed as i32) % 0x1000).to_le_bytes());
            } else {
                data.push(seed as u8);
            }
        }
        let opts = EncoderFilterOptions {
            executable: FilterMode::Auto,
            delta: FilterMode::Disabled,
            delta_channels: None,
        };
        let (_, records) = apply_encoder_filters(&data, &opts).unwrap();
        assert_eq!(records.len(), 1);
        assert!(matches!(records[0].kind, FilterKind::E8 | FilterKind::E8E9));
        roundtrip_with_options(&data, &opts);
    }
}
