//! RAR5 LZ + fixed-Huffman encoder (Unpack50-compatible stream).
//!
//! The encoder uses valid fixed canonical Huffman tables (NC: 306 symbols of
//! 9 bits, DC: 64 symbols of 7 bits, LDC: 16 symbols of 4 bits, RC: 44 symbols
//! of 7 bits) and a hash-chain LZ77 matcher with the four repeated distances
//! and length/distance slot encodings of the RAR5 format.

use std::collections::HashMap;

use crate::codec::bitwriter::BitWriter;
use crate::codec::rar5::filter::FilterKind;
use crate::encode::filter::{apply_encoder_filters, kind_code, EncoderFilterOptions};
use crate::error::Result;

pub const DICT_SIZE: u32 = 1 << 20; // 1 MiB (dictionary power 3)
pub const DICT_POWER: u64 = 3;
const MAX_MATCH: usize = 4097;
const HASH_DEPTH: usize = 32;
const HASH_KEEP: usize = 64;
const BLOCK_BITS_LIMIT: usize = 1 << 20; // 128 KiB per block

#[derive(Debug, Clone, Copy)]
enum Sym {
    Lit(u8),
    MatchRep {
        k: u8,
        len: u32,
    },
    MatchNew {
        len: u32,
        dist: u32,
    },
    Filter {
        block_start: u32,
        length: u32,
        kind: FilterKind,
        channels: u8,
    },
}

fn write_tables(bw: &mut BitWriter) {
    // BC lengths: symbols 0,4,7,9 get length 2 (codes 00,01,10,11).
    let bc_lengths: [u32; 20] = [2, 0, 0, 0, 2, 0, 0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for v in bc_lengths {
        bw.write_bits(v as u64, 4);
    }
    // Length values used: 9 (NC), 7 (DC/RC), 4 (LDC).
    let put = |bw: &mut BitWriter, code: u64, count: usize| {
        for _ in 0..count {
            bw.write_bits(code, 2);
        }
    };
    put(bw, 3, 306); // value 9 -> code 11
    put(bw, 2, 64); // value 7 -> code 10
    put(bw, 1, 16); // value 4 -> code 01
    put(bw, 2, 44); // value 7 -> code 10
}

fn length_slot(len: u32) -> (u32, u32, u32) {
    if len <= 9 {
        return (len - 2, 0, 0);
    }
    for k in 1..=9u32 {
        for j in 0..4u32 {
            let base = 2 + ((4 + j) << k);
            let range = 1u32 << k;
            if len >= base && len < base + range {
                return (4 * k + 4 + j, k, len - base);
            }
        }
    }
    unreachable!("length out of range: {len}")
}

fn distance_adjust(dist: u32) -> u32 {
    (dist > 256) as u32 + (dist > 8192) as u32 + (dist > 262_144) as u32
}

fn distance_slot(dist: u32) -> (u32, u32, u32, u32) {
    if dist <= 4 {
        return (dist - 1, 0, 0, 0);
    }
    for d in 4..64u32 {
        let bits = d / 2 - 1;
        let base = 1 + ((2 | (d & 1)) << bits);
        let range = 1u32 << bits;
        if dist >= base && dist < base + range {
            let extra = dist - base;
            if bits <= 3 {
                return (d, bits, extra, 0);
            } else {
                return (d, bits, extra >> 4, extra & 15);
            }
        }
    }
    unreachable!("distance out of range: {dist}")
}

fn write_compact_uint(bw: &mut BitWriter, value: u32) {
    let n = if value <= 0xFF {
        1usize
    } else if value <= 0xFFFF {
        2
    } else if value <= 0xFF_FFFF {
        3
    } else {
        4
    };
    bw.write_bits((n - 1) as u64, 2);
    for i in 0..n {
        bw.write_bits(((value >> (8 * i)) & 0xFF) as u64, 8);
    }
}

fn encode_symbol(bw: &mut BitWriter, sym: Sym) {
    match sym {
        Sym::Lit(b) => bw.write_bits(b as u64, 9),
        Sym::MatchRep { k, len } => {
            bw.write_bits(258 + k as u64, 9);
            let (slot, extra_bits, extra) = length_slot(len);
            bw.write_bits(slot as u64, 7);
            bw.write_bits(extra as u64, extra_bits);
        }
        Sym::MatchNew { len, dist } => {
            let base_len = len - distance_adjust(dist);
            let (slot, extra_bits, extra) = length_slot(base_len);
            bw.write_bits(262 + slot as u64, 9);
            bw.write_bits(extra as u64, extra_bits);
            let (d, bits, hi, low) = distance_slot(dist);
            bw.write_bits(d as u64, 7);
            if bits <= 3 {
                bw.write_bits(hi as u64, bits);
            } else {
                bw.write_bits(hi as u64, bits - 4);
                bw.write_bits(low as u64, 4);
            }
        }
        Sym::Filter {
            block_start,
            length,
            kind,
            channels,
        } => {
            bw.write_bits(256, 9);
            write_compact_uint(bw, block_start);
            write_compact_uint(bw, length);
            bw.write_bits(kind_code(kind) as u64, 3);
            if kind == FilterKind::Delta {
                bw.write_bits(channels.saturating_sub(1) as u64, 5);
            }
        }
    }
}

fn symbol_output_len(sym: Sym) -> u64 {
    match sym {
        Sym::Lit(_) => 1,
        Sym::MatchRep { len, .. } | Sym::MatchNew { len, .. } => len as u64,
        Sym::Filter { .. } => 0,
    }
}

fn inject_filter_records(
    symbols: Vec<Sym>,
    records: &[crate::codec::rar5::filter::FilterRecord],
) -> Vec<Sym> {
    if records.is_empty() {
        return symbols;
    }
    let mut out = Vec::with_capacity(symbols.len() + records.len());
    let mut out_pos = 0u64;
    let mut rec_idx = 0usize;
    for sym in symbols {
        let sym_len = symbol_output_len(sym);
        while rec_idx < records.len() && records[rec_idx].start <= out_pos + sym_len {
            let rec = &records[rec_idx];
            let delta = rec.start.saturating_sub(out_pos);
            debug_assert!(rec.start >= out_pos);
            out.push(Sym::Filter {
                block_start: delta.min(u32::MAX as u64) as u32,
                length: rec.length as u32,
                kind: rec.kind,
                channels: rec.channels,
            });
            rec_idx += 1;
        }
        out.push(sym);
        out_pos += sym_len;
    }
    while rec_idx < records.len() {
        let rec = &records[rec_idx];
        let delta = rec.start.saturating_sub(out_pos);
        out.push(Sym::Filter {
            block_start: delta.min(u32::MAX as u64) as u32,
            length: rec.length as u32,
            kind: rec.kind,
            channels: rec.channels,
        });
        rec_idx += 1;
    }
    out
}

fn build_block(data: Vec<u8>, used: u32, new_tables: bool, last: bool) -> Vec<u8> {
    let len = data.len();
    let size_bytes = if len <= 0xFF {
        1usize
    } else if len <= 0xFFFF {
        2
    } else {
        3
    };
    let used = if used == 0 { 1 } else { used };
    let mut flags = ((used - 1) & 7) as u8;
    flags |= ((size_bytes - 1) as u8) << 3;
    if new_tables {
        flags |= 0x80;
    }
    if last {
        flags |= 0x40;
    }
    let size_le = (len as u32).to_le_bytes();
    let mut checksum = 0x5Au8 ^ flags;
    for &b in &size_le[..size_bytes] {
        checksum ^= b;
    }
    let mut out = Vec::with_capacity(2 + size_bytes + len);
    out.push(flags);
    out.push(checksum);
    out.extend_from_slice(&size_le[..size_bytes]);
    out.extend_from_slice(&data);
    out
}

fn encode_symbols(symbols: &[Sym]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    let mut first_block = true;
    loop {
        let mut bw = BitWriter::new();
        if first_block {
            write_tables(&mut bw);
        }
        while idx < symbols.len() {
            encode_symbol(&mut bw, symbols[idx]);
            idx += 1;
            if bw.bit_len() >= BLOCK_BITS_LIMIT && idx < symbols.len() {
                break;
            }
        }
        let last = idx >= symbols.len();
        let (data, used) = bw.finish();
        out.extend_from_slice(&build_block(data, used, first_block, last));
        first_block = false;
        if last {
            break;
        }
    }
    out
}

fn hash_key(b0: u8, b1: u8, b2: u8) -> u32 {
    ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32)
}

/// Stateful LZ encoder. Keeps history/hash/repeated distances across solid files.
#[derive(Default)]
pub struct LzEncoder {
    history: Vec<u8>,
    head: HashMap<u32, Vec<usize>>,
    rep: [u32; 4],
    last_len: u32,
}

impl LzEncoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.history.clear();
        self.head.clear();
        self.rep = [0; 4];
        self.last_len = 0;
    }

    fn insert_pos(&mut self, pos: usize) {
        if pos + 3 > self.history.len() {
            return;
        }
        let key = hash_key(
            self.history[pos],
            self.history[pos + 1],
            self.history[pos + 2],
        );
        let list = self.head.entry(key).or_default();
        if list.len() >= HASH_KEEP {
            list.remove(0);
        }
        list.push(pos);
    }

    fn match_len(&self, p: usize, data: &[u8], cur: usize, max_len: usize) -> usize {
        let mut l = 0usize;
        while l < max_len && self.history[p + l] == data[cur + l] {
            l += 1;
        }
        l
    }

    /// Encode one file. `solid == false` resets the shared state first.
    pub fn encode(&mut self, data: &[u8], solid: bool) -> Vec<u8> {
        self.encode_with_filters(data, solid, &EncoderFilterOptions::default())
            .expect("default encoder filter options are valid")
    }

    /// Encode one file with explicit RAR5 encoder filter settings.
    pub fn encode_with_filters(
        &mut self,
        data: &[u8],
        solid: bool,
        filter_opts: &EncoderFilterOptions,
    ) -> Result<Vec<u8>> {
        self.encode_with_filters_progress(data, solid, filter_opts, None)
    }

    /// Encode one file and periodically report the number of input bytes consumed.
    pub fn encode_with_filters_progress(
        &mut self,
        data: &[u8],
        solid: bool,
        filter_opts: &EncoderFilterOptions,
        progress: Option<&dyn Fn(u64)>,
    ) -> Result<Vec<u8>> {
        if !solid {
            self.reset();
        }
        let (transformed, records) = apply_encoder_filters(data, filter_opts)?;
        let data = transformed.as_slice();
        let base = self.history.len();
        self.history.extend_from_slice(data);
        let len = data.len();
        let mut symbols: Vec<Sym> = Vec::new();
        let mut cur = 0usize;
        let mut last_progress = 0usize;
        while cur < len {
            if let Some(cb) = progress {
                if cur >= last_progress.saturating_add(65_536) {
                    last_progress = cur;
                    cb(cur as u64);
                }
            }
            let global_cur = base + cur;
            let max_len = (len - cur).min(MAX_MATCH);
            let mut best_rep: Option<(u8, u32)> = None;
            if max_len >= 2 {
                for k in 0..4usize {
                    let dist = self.rep[k];
                    if dist == 0 || dist > DICT_SIZE || dist as usize > global_cur {
                        continue;
                    }
                    let p = global_cur - dist as usize;
                    let l = self.match_len(p, data, cur, max_len);
                    if l >= 2 {
                        let l = l as u32;
                        if best_rep.is_none_or(|(_, bl)| l > bl) {
                            best_rep = Some((k as u8, l));
                        }
                    }
                }
            }
            let mut best_new: Option<(u32, u32)> = None;
            if max_len >= 3 && cur + 3 <= len {
                let key = hash_key(data[cur], data[cur + 1], data[cur + 2]);
                if let Some(list) = self.head.get(&key) {
                    for (checked, &p) in list.iter().rev().enumerate() {
                        if checked >= HASH_DEPTH {
                            break;
                        }
                        if p >= global_cur {
                            continue;
                        }
                        let dist = (global_cur - p) as u32;
                        if dist == 0 || dist > DICT_SIZE {
                            continue;
                        }
                        let l = self.match_len(p, data, cur, max_len);
                        if l < 3 {
                            continue;
                        }
                        let l = l as u32;
                        if l < 2 + distance_adjust(dist) {
                            continue;
                        }
                        if best_new.is_none_or(|(bl, bd)| l > bl || (l == bl && dist < bd)) {
                            best_new = Some((l, dist));
                        }
                        if l as usize == max_len {
                            break;
                        }
                    }
                }
            }

            let use_rep = match (best_rep, best_new) {
                (Some((k, rl)), Some((nl, _))) => {
                    if rl + 1 >= nl {
                        Some((k, rl))
                    } else {
                        None
                    }
                }
                (Some(r), None) => Some(r),
                (None, _) => None,
            };
            let advance;
            if let Some((k, l)) = use_rep {
                symbols.push(Sym::MatchRep { k, len: l });
                let dist = self.rep[k as usize];
                for i in (1..=k as usize).rev() {
                    self.rep[i] = self.rep[i - 1];
                }
                self.rep[0] = dist;
                self.last_len = l;
                advance = l as usize;
            } else if let Some((l, dist)) = best_new {
                symbols.push(Sym::MatchNew { len: l, dist });
                self.rep[3] = self.rep[2];
                self.rep[2] = self.rep[1];
                self.rep[1] = self.rep[0];
                self.rep[0] = dist;
                self.last_len = l;
                advance = l as usize;
            } else {
                symbols.push(Sym::Lit(data[cur]));
                advance = 1;
            }
            for pos in cur..cur + advance {
                self.insert_pos(base + pos);
            }
            cur += advance;
        }
        if let Some(cb) = progress {
            if last_progress != len {
                cb(len as u64);
            }
        }
        let _ = self.last_len;
        let symbols = inject_filter_records(symbols, &records);
        Ok(encode_symbols(&symbols))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::rar5::Rar5Unpacker;
    use crate::encode::filter::FilterMode;
    use crate::format::types::AlgorithmVersion;

    fn roundtrip(data: &[u8]) {
        let mut enc = LzEncoder::new();
        let packed = enc.encode(data, false);
        let mut dec = Rar5Unpacker::new();
        let out = dec
            .decode_file(
                &packed,
                Some(data.len() as u64),
                false,
                AlgorithmVersion::Unpack50,
                DICT_SIZE as u64,
            )
            .unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn roundtrip_small_and_repetitive() {
        roundtrip(b"hello world\n");
        roundtrip(&b"abcabcabcabcabcabc".repeat(100));
        let text: Vec<u8> = (0..5000)
            .flat_map(|i| {
                format!("line {i}: the quick brown fox jumps over the lazy dog\n").into_bytes()
            })
            .collect();
        roundtrip(&text);
        let data: Vec<u8> = (0..10000u32).map(|i| (i * 37 % 251) as u8).collect();
        roundtrip(&data);
    }

    #[test]
    fn compresses_repetitive_data() {
        let data = b"The quick brown fox jumps over the lazy dog 0123456789\n".repeat(100);
        let mut enc = LzEncoder::new();
        let packed = enc.encode(&data, false);
        assert!(
            packed.len() < data.len() / 4,
            "packed={} data={}",
            packed.len(),
            data.len()
        );
    }

    fn roundtrip_filters(data: &[u8], opts: &EncoderFilterOptions) -> usize {
        let mut enc = LzEncoder::new();
        let packed = enc.encode_with_filters(data, false, opts).unwrap();
        let mut dec = Rar5Unpacker::new();
        let (out, stats) = dec
            .decode_file_with_stats(
                &packed,
                Some(data.len() as u64),
                false,
                AlgorithmVersion::Unpack50,
                DICT_SIZE as u64,
            )
            .unwrap();
        assert_eq!(out, data);
        stats.filters
    }

    #[test]
    fn filtered_roundtrip_delta_e8_arm() {
        let delta_opts = EncoderFilterOptions {
            executable: FilterMode::Disabled,
            delta: FilterMode::Force,
            delta_channels: Some(4),
        };
        let data: Vec<u8> = (0..20000u32)
            .flat_map(|i| {
                let v = (i * 17) as u8;
                [v, v.wrapping_add(3), v.wrapping_add(7), v.wrapping_add(11)]
            })
            .collect();
        assert!(roundtrip_filters(&data, &delta_opts) >= 1);

        let exec_opts = EncoderFilterOptions {
            executable: FilterMode::Auto,
            delta: FilterMode::Disabled,
            delta_channels: None,
        };
        let mut x86 = Vec::new();
        let mut seed = 0xABCD_1234u32;
        for i in 0..3000u32 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            if i % 3 == 0 {
                x86.push(if i % 2 == 0 { 0xE8 } else { 0xE9 });
                x86.extend_from_slice(&((seed as i32) % 0x2000).to_le_bytes());
            } else if i % 5 == 0 {
                x86.extend_from_slice(&[0x01, 0x02, 0x03, 0xEB]);
            } else {
                x86.push(seed as u8);
            }
        }
        assert!(roundtrip_filters(&x86, &exec_opts) >= 1);

        let mut arm = vec![0u8; 16000];
        for (i, chunk) in arm.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            chunk[0] = i as u8;
            chunk[1] = (i >> 8) as u8;
            chunk[2] = 0x40;
            chunk[3] = 0xEB;
        }
        assert!(roundtrip_filters(&arm, &exec_opts) >= 1);
    }

    #[test]
    fn filtered_solid_roundtrip_across_files() {
        let opts = EncoderFilterOptions {
            executable: FilterMode::Auto,
            delta: FilterMode::Auto,
            delta_channels: None,
        };
        let a: Vec<u8> = (0..5000u32)
            .flat_map(|i| [(i * 3) as u8, (i * 3 + 1) as u8])
            .collect();
        let mut b = a.clone();
        for v in &mut b {
            *v = v.wrapping_add(1);
        }
        let mut enc = LzEncoder::new();
        let p1 = enc.encode_with_filters(&a, false, &opts).unwrap();
        let p2 = enc.encode_with_filters(&b, true, &opts).unwrap();
        let mut dec = Rar5Unpacker::new();
        let (o1, _) = dec
            .decode_file_with_stats(
                &p1,
                Some(a.len() as u64),
                false,
                AlgorithmVersion::Unpack50,
                DICT_SIZE as u64,
            )
            .unwrap();
        let (o2, _) = dec
            .decode_file_with_stats(
                &p2,
                Some(b.len() as u64),
                true,
                AlgorithmVersion::Unpack50,
                DICT_SIZE as u64,
            )
            .unwrap();
        assert_eq!(o1, a);
        assert_eq!(o2, b);
    }

    #[test]
    fn solid_roundtrip_across_files() {
        let mut enc = LzEncoder::new();
        let a = b"shared dictionary content line\n".repeat(50);
        let b = b"shared dictionary content line\n".repeat(50);
        let p1 = enc.encode(&a, false);
        let p2 = enc.encode(&b, true);
        let mut dec = Rar5Unpacker::new();
        let o1 = dec
            .decode_file(
                &p1,
                Some(a.len() as u64),
                false,
                AlgorithmVersion::Unpack50,
                DICT_SIZE as u64,
            )
            .unwrap();
        let o2 = dec
            .decode_file(
                &p2,
                Some(b.len() as u64),
                true,
                AlgorithmVersion::Unpack50,
                DICT_SIZE as u64,
            )
            .unwrap();
        assert_eq!(o1, a);
        assert_eq!(o2, b);
        assert!(p2.len() < p1.len());
    }
}
