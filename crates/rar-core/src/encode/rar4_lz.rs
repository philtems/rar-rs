//! RAR 2.9–4.x (UNP_VER 29) LZ + fixed-Huffman encoder.
//!
//! The stream is a single LZ block per member with the same fixed tables used
//! by our RAR5 encoder style: NC/9 bits, DC/6 bits, LDC/5 bits, RC/5 bits.
//! LZ matches use the new-distance symbols (and repeated distances), with the
//! RAR 2.9 distance/length adjustment and low-distance LDC coding.

use std::collections::HashMap;

use crate::codec::bitwriter::BitWriter;
use crate::codec::rar4::{build_distance_tables, DC, LDC, L_BITS, L_DECODE, NC, RC};
use crate::error::{RarError, Result};

use super::filter::EncoderFilterOptions;
use super::rar4_filter::{
    apply_encoder_filters4, build_filter_definition, Rar4FilterKind, Rar4FilterRecord,
};

/// RAR4 `LHD_WINDOWMASK` value 0x20 (128 KiB) used by the writer.
pub const RAR4_WINDOW_SIZE: usize = 128 * 1024;
const MAX_MATCH: usize = 258;
const DIST_ADJUST_1: u32 = 0x2000;
const DIST_ADJUST_2: u32 = 0x40000;

#[derive(Debug, Clone, Copy)]
enum Token {
    Lit(u8),
    New { len: u32, dist: u32 },
    Rep { k: u8, len: u32 },
    Filter(Rar4FilterRecord),
}

fn token_output_len(token: Token) -> usize {
    match token {
        Token::Lit(_) => 1,
        Token::New { len, .. } | Token::Rep { len, .. } => len as usize,
        Token::Filter(_) => 0,
    }
}

/// Length slot for decoder formula `len = base + L_DECODE[slot] + extra`.
fn length_slot(pre: u32) -> Option<(u8, u8, u32)> {
    // Find the slot whose contiguous range covers `pre`.
    for k in (0..L_DECODE.len()).rev() {
        let start = L_DECODE[k];
        if pre >= start {
            let extra = pre - start;
            let bits = L_BITS[k];
            if extra < (1u32 << bits) {
                return Some((k as u8, bits as u8, extra));
            }
            return None;
        }
    }
    None
}

fn distance_adjust(dist: u32) -> u32 {
    u32::from(dist >= DIST_ADJUST_1) + u32::from(dist >= DIST_ADJUST_2)
}

fn write_tables(bw: &mut BitWriter) {
    // PPM=0, KEEP=0 (old length table cleared).
    bw.write_bits(0, 2);
    // BC lengths: symbols 0, 5, 6 and 9 have length 2 (canonical codes 00,
    // 01, 10, 11 in symbol order 0,5,6,9), all others 0.
    let mut bc = [0u64; 20];
    bc[0] = 2;
    bc[5] = 2;
    bc[6] = 2;
    bc[9] = 2;
    for v in bc {
        bw.write_bits(v, 4);
    }
    // 404 new lengths with old_table = 0:
    // NC: 299 x 9 -> BC code 11, DC: 60 x 6 -> code 10,
    // LDC+RC: 45 x 5 -> code 01.
    for _ in 0..NC {
        bw.write_bits(3, 2);
    }
    for _ in 0..DC {
        bw.write_bits(2, 2);
    }
    for _ in 0..(LDC + RC) {
        bw.write_bits(1, 2);
    }
}

fn dist_extra_bits(slot: usize, bits: u32) -> u32 {
    if slot <= 9 {
        bits
    } else {
        bits.saturating_sub(4) + 5 // high bits + LDC symbol (fixed 5 bits)
    }
}

struct AppliedDistance {
    slot: u8,
    bits: u32,
    extra: u64,
    low: Option<u8>,
}

fn distance_slot(dist: u32, d_decode: &[u32; DC], d_bits: &[u32; DC]) -> Option<AppliedDistance> {
    for d in 0..DC {
        let base = d_decode[d] + 1;
        let bits = d_bits[d];
        let max = base + ((1u32 << bits) - 1);
        if dist >= base && dist <= max {
            let rem = dist - base;
            if d <= 9 {
                return Some(AppliedDistance {
                    slot: d as u8,
                    bits,
                    extra: rem as u64,
                    low: None,
                });
            }
            return Some(AppliedDistance {
                slot: d as u8,
                bits,
                extra: (rem >> 4) as u64,
                low: Some((rem & 0x0F) as u8),
            });
        }
    }
    None
}

fn hash_key(b0: u8, b1: u8, b2: u8) -> u32 {
    ((b0 as u32) << 16) | ((b1 as u32) << 8) | b2 as u32
}

/// Stateful RAR 2.9/4.x LZ+Huffman encoder. Keeps history and repeated
/// distances across solid members.
pub struct Rar29Encoder {
    history: Vec<u8>,
    head: HashMap<u32, Vec<usize>>,
    old_dist: [u32; 4],
    search_depth: usize,
    hash_keep: usize,
    method: u8,
    tables_ready: bool,
}

impl Default for Rar29Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar29Encoder {
    pub fn new() -> Self {
        Self::with_method(3)
    }

    pub fn with_method(method: u8) -> Self {
        let method = method.clamp(1, 5);
        let table: [(usize, usize); 6] = [(0, 0), (4, 8), (8, 16), (24, 48), (48, 96), (96, 160)];
        let (search_depth, hash_keep) = table[method as usize];
        Self {
            history: Vec::new(),
            head: HashMap::new(),
            old_dist: [0; 4],
            search_depth,
            hash_keep,
            method,
            tables_ready: false,
        }
    }

    pub fn reset(&mut self) {
        self.history.clear();
        self.head.clear();
        self.old_dist = [0; 4];
        self.tables_ready = false;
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
        if list.len() >= self.hash_keep {
            list.remove(0);
        }
        list.push(pos);
    }

    fn match_len(&self, p: usize, global_cur: usize, max_len: usize) -> usize {
        let mut l = 0usize;
        while l < max_len && self.history[p + l] == self.history[global_cur + l] {
            l += 1;
        }
        l
    }

    fn cost_new(len: u32, dist: u32, d_decode: &[u32; DC], d_bits: &[u32; DC]) -> Option<u32> {
        let adj = distance_adjust(dist);
        let base_len = len.checked_sub(adj)?;
        if base_len < 3 {
            return None;
        }
        let (_slot, l_bits, _) = length_slot(base_len - 3)?;
        let ds = distance_slot(dist, d_decode, d_bits)?;
        Some(9 + l_bits as u32 + 6 + dist_extra_bits(ds.slot as usize, ds.bits))
    }

    fn cost_rep(len: u32) -> Option<u32> {
        if !(2..=257).contains(&len) {
            return None;
        }
        let (_, l_bits, _) = length_slot(len - 2)?;
        Some(9 + 5 + l_bits as u32)
    }

    fn write_token(
        &self,
        bw: &mut BitWriter,
        token: Token,
        d_decode: &[u32; DC],
        d_bits: &[u32; DC],
    ) -> Result<()> {
        match token {
            Token::Lit(b) => bw.write_bits(b as u64, 9),
            Token::Rep { k, len } => {
                let (slot, bits, extra) = length_slot(len - 2).ok_or(
                    crate::error::RarError::InvalidStream("RAR4 rep length out of range"),
                )?;
                bw.write_bits(259u64 + k as u64, 9);
                bw.write_bits(slot as u64, 5); // RC: 28 symbols, fixed 5 bits
                bw.write_bits(extra as u64, bits as u32);
            }
            Token::New { len, dist } => {
                let adj = distance_adjust(dist);
                let base_len = len - adj;
                let (slot, l_bits, l_extra) = length_slot(base_len - 3).ok_or(
                    crate::error::RarError::InvalidStream("RAR4 match length out of range"),
                )?;
                bw.write_bits(271u64 + slot as u64, 9);
                bw.write_bits(l_extra as u64, l_bits as u32);
                let ds = distance_slot(dist, d_decode, d_bits).ok_or(
                    crate::error::RarError::InvalidStream("RAR4 distance out of range"),
                )?;
                bw.write_bits(ds.slot as u64, 6); // DC: 60 symbols, fixed 6 bits
                if ds.slot <= 9 {
                    bw.write_bits(ds.extra, ds.bits);
                } else {
                    bw.write_bits(ds.extra, ds.bits.saturating_sub(4));
                    // LDC: 17 symbols, fixed 5 bits; emit the literal low nibble.
                    bw.write_bits(ds.low.unwrap_or(0) as u64, 5);
                }
            }
            Token::Filter(_) => {
                return Err(RarError::InvalidStream("unexpected filtered token"));
            }
        }
        Ok(())
    }

    /// Compress one member with automatic encoder filters.
    pub fn encode(&mut self, data: &[u8], solid: bool) -> Result<Vec<u8>> {
        self.encode_with_filters(data, solid, &EncoderFilterOptions::default())
    }

    /// Compress one member with explicit filter settings. If `solid` is false
    /// the shared window/distances are reset first; solid members continue the
    /// previous history.
    pub fn encode_with_filters(
        &mut self,
        data: &[u8],
        solid: bool,
        filter_opts: &EncoderFilterOptions,
    ) -> Result<Vec<u8>> {
        self.encode_with_filters_progress(data, solid, filter_opts, None)
    }

    /// Compress one member and periodically report the number of input bytes consumed.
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
        let (transformed, filter_records) = apply_encoder_filters4(data, filter_opts)?;
        let filtered = transformed.as_slice();
        let (d_decode, d_bits) = build_distance_tables();
        let base = self.history.len();
        self.history.extend_from_slice(filtered);
        let len = filtered.len();
        let mut tokens: Vec<Token> = Vec::new();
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
            let mut best_rep: Option<(Token, u32)> = None; // (token, savings)
            if max_len >= 2 {
                for k in 0..4usize {
                    let dist = self.old_dist[k];
                    if dist == 0 || dist as usize > RAR4_WINDOW_SIZE || dist as usize > global_cur {
                        continue;
                    }
                    let p = global_cur - dist as usize;
                    let cap = max_len.min(257);
                    let l = self.match_len(p, global_cur, cap);
                    if l < 2 {
                        continue;
                    }
                    let l32 = l as u32;
                    let Some(cost) = Self::cost_rep(l32) else {
                        continue;
                    };
                    let savings = l32 * 9 - cost;
                    if savings == 0 {
                        continue;
                    }
                    if best_rep.is_none_or(|(_, bs)| savings > bs) {
                        best_rep = Some((
                            Token::Rep {
                                k: k as u8,
                                len: l32,
                            },
                            savings,
                        ));
                    }
                }
            }

            let mut best_new: Option<(u32, u32, u32)> = None; // len, dist, savings
            if max_len >= 3 {
                let key = hash_key(filtered[cur], filtered[cur + 1], filtered[cur + 2]);
                if let Some(list) = self.head.get(&key) {
                    for (checked, &p) in list.iter().rev().enumerate() {
                        if checked >= self.search_depth {
                            break;
                        }
                        if p >= global_cur {
                            continue;
                        }
                        let dist = (global_cur - p) as u32;
                        if dist == 0 || dist as usize > RAR4_WINDOW_SIZE {
                            continue;
                        }
                        let adj = distance_adjust(dist);
                        let min_len = 3 + adj;
                        if max_len < min_len as usize {
                            continue;
                        }
                        // Cap at 258 so the length code never exceeds its range.
                        let cap = max_len;
                        let l = self.match_len(p, global_cur, cap);
                        if l < min_len as usize {
                            continue;
                        }
                        let l32 = l as u32;
                        let Some(cost) = Self::cost_new(l32, dist, &d_decode, &d_bits) else {
                            continue;
                        };
                        let savings_i = l32 as i64 * 9 - cost as i64;
                        if savings_i <= 0 {
                            continue;
                        }
                        let savings = savings_i as u32;
                        if best_new.is_none_or(|(bl, bd, bs)| {
                            savings > bs
                                || (savings == bs && (l32 > bl || (l32 == bl && dist < bd)))
                        }) {
                            best_new = Some((l32, dist, savings));
                        }
                        if l == max_len {
                            break;
                        }
                    }
                }
            }

            let token = match (best_rep, best_new) {
                (Some((rep_tok, rs)), Some((nl, dist, ns))) => {
                    let rl = match rep_tok {
                        Token::Rep { len, .. } => len,
                        _ => 0,
                    };
                    if rs > ns || (rs == ns && rl >= nl) {
                        rep_tok
                    } else {
                        Token::New { len: nl, dist }
                    }
                }
                (Some((rep_tok, _)), None) => rep_tok,
                (None, Some((nl, dist, _))) => Token::New { len: nl, dist },
                (None, None) => Token::Lit(filtered[cur]),
            };
            let advance = match token {
                Token::Lit(_) => 1usize,
                Token::New { len, dist } => {
                    self.old_dist[3] = self.old_dist[2];
                    self.old_dist[2] = self.old_dist[1];
                    self.old_dist[1] = self.old_dist[0];
                    self.old_dist[0] = dist;
                    len as usize
                }
                Token::Rep { k, len } => {
                    let k = k as usize;
                    let dist = self.old_dist[k];
                    for i in (1..=k).rev() {
                        self.old_dist[i] = self.old_dist[i - 1];
                    }
                    self.old_dist[0] = dist;
                    len as usize
                }
                Token::Filter(_) => unreachable!(),
            };
            tokens.push(token);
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

        // Insert VM filter definitions before the first token covering each
        // filter block start (relative forward offset from the current output).
        let mut tokens_with_filters = Vec::with_capacity(tokens.len() + filter_records.len());
        let mut out_pos = 0usize;
        let mut ri = 0usize;
        for token in tokens {
            let tok_len = token_output_len(token);
            while ri < filter_records.len()
                && filter_records[ri].start <= out_pos.saturating_add(tok_len)
            {
                tokens_with_filters.push(Token::Filter(filter_records[ri]));
                ri += 1;
            }
            tokens_with_filters.push(token);
            out_pos += tok_len;
        }
        while ri < filter_records.len() {
            tokens_with_filters.push(Token::Filter(filter_records[ri]));
            ri += 1;
        }

        let mut bw = BitWriter::new();
        if !self.tables_ready {
            write_tables(&mut bw);
            self.tables_ready = true;
        }
        let mut slots: Vec<Rar4FilterKind> = Vec::new();
        let mut output_pos = 0usize;
        for token in tokens_with_filters {
            if let Token::Filter(rec) = token {
                let (slot_number, include_program) =
                    if let Some(i) = slots.iter().position(|k| *k == rec.kind) {
                        ((i + 1) as u32, false)
                    } else if slots.is_empty() {
                        slots.push(rec.kind);
                        (0u32, true)
                    } else {
                        slots.push(rec.kind);
                        (slots.len() as u32, true)
                    };
                if rec.start < output_pos {
                    return Err(RarError::InvalidStream("RAR4 filter start behind output"));
                }
                let rel = (rec.start - output_pos) as u32;
                let (_flags, payload) =
                    build_filter_definition(slot_number, rel, &rec, include_program)?;
                bw.write_bits(257, 9);
                for b in payload {
                    bw.write_bits(b as u64, 8);
                }
            } else {
                self.write_token(&mut bw, token, &d_decode, &d_bits)?;
                output_pos += token_output_len(token);
            }
        }
        // End of block symbol, then bits "00": end of file, current tables
        // reusable by an immediately following solid member.
        bw.write_bits(256, 9);
        bw.write_bits(0, 2);
        let (bytes, _used) = bw.finish();
        let _ = self.method;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::rar4::Rar29Decoder;

    fn roundtrip_opts(data: &[u8], method: u8, opts: &EncoderFilterOptions) {
        let mut enc = Rar29Encoder::with_method(method);
        let packed = enc.encode_with_filters(data, false, opts).unwrap();
        let mut dec = Rar29Decoder::new();
        let out = dec
            .decode_file_with_window(&packed, data.len() as u64, false, RAR4_WINDOW_SIZE as u64)
            .unwrap();
        assert_eq!(out, data);
    }

    fn roundtrip(data: &[u8], method: u8) {
        roundtrip_opts(data, method, &EncoderFilterOptions::default());
    }

    fn itanium_bundle(i: usize) -> [u8; 16] {
        const MASKS: [u8; 16] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
        let mut b = [0u8; 16];
        b[0] = 0x10 + (i & 15) as u8;
        let mask = MASKS[i & 15];
        for slot in 0..3u32 {
            if mask & (1 << slot) != 0 {
                let start = slot as usize * 41 + 5;
                let set = |buf: &mut [u8; 16], pos: usize, val: u32, count: u32| {
                    let mut tmp = [0u8; 20];
                    tmp[..16].copy_from_slice(buf);
                    let addr = pos / 8;
                    let shift = (pos & 7) as u32;
                    let mut w = u32::from_le_bytes(tmp[addr..addr + 4].try_into().unwrap());
                    let m = (u32::MAX >> (32 - count)) << shift;
                    w = (w & !m) | ((val << shift) & m);
                    tmp[addr..addr + 4].copy_from_slice(&w.to_le_bytes());
                    buf.copy_from_slice(&tmp[..16]);
                };
                set(&mut b, start + 37, 5, 4);
                set(&mut b, start + 13, (0x1234 + i as u32 * 7) & 0xF_FFFF, 20);
            }
        }
        b
    }

    #[test]
    fn rar29_encoder_roundtrips() {
        roundtrip(b"", 3);
        roundtrip(b"hello world\n", 3);
        roundtrip(&b"abcabcabcabcabcabc".repeat(100), 5);
        let text: Vec<u8> = (0..500)
            .flat_map(|i| {
                format!("line {i}: the quick brown fox jumps over the lazy dog\n").into_bytes()
            })
            .collect();
        roundtrip(&text, 3);
        let data: Vec<u8> = (0..10000u32).map(|i| (i * 37 % 251) as u8).collect();
        roundtrip(&data, 1);
        // Long-distance match (> 8 KiB, triggers the length adjustment).
        let mut long = Vec::with_capacity(20000);
        let block: Vec<u8> = (0..9000u32).map(|i| (i * 13 % 251) as u8).collect();
        long.extend_from_slice(&block);
        long.extend_from_slice(&block);
        roundtrip(&long, 3);
    }

    #[test]
    fn rar29_encoder_solid_roundtrip_and_compression() {
        let a = b"first solid file content abcabcabcabc\n".repeat(100);
        let b = b"second file repeats abcabcabcabc and more\n".repeat(100);
        let mut enc = Rar29Encoder::with_method(3);
        let pa = enc.encode(&a, false).unwrap();
        let pb = enc.encode(&b, true).unwrap();
        let mut dec = Rar29Decoder::new();
        let oa = dec
            .decode_file_with_window(&pa, a.len() as u64, false, RAR4_WINDOW_SIZE as u64)
            .unwrap();
        assert_eq!(oa, a);
        let ob = dec
            .decode_file_with_window(&pb, b.len() as u64, true, RAR4_WINDOW_SIZE as u64)
            .unwrap();
        assert_eq!(ob, b);
        assert!(pa.len() < a.len() / 2);
        assert!(pb.len() < b.len() / 2);
    }
    #[test]
    fn rar29_encoder_filter_roundtrips() {
        use crate::encode::filter::FilterMode;
        // Forced delta over several 64 KiB blocks and a non-channel tail.
        let mut delta = Vec::new();
        for i in 0..30000u32 {
            for c in 0..4u8 {
                delta.push((i * 3 + c as u32 * 17 + i / 10) as u8);
            }
        }
        delta.push(0xAA);
        let delta_opts = EncoderFilterOptions {
            executable: FilterMode::Disabled,
            delta: FilterMode::Force,
            delta_channels: Some(4),
        };
        let (_, recs) = apply_encoder_filters4(&delta, &delta_opts).unwrap();
        assert!(!recs.is_empty());
        assert!(recs.iter().all(|r| r.kind == Rar4FilterKind::Delta));
        roundtrip_opts(&delta, 3, &delta_opts);

        // x86 E8/E8E9 forced filter.
        let mut x86 = b"MZ".to_vec();
        x86.extend_from_slice(&[0u8; 58]);
        x86.extend_from_slice(&64u32.to_le_bytes());
        x86.extend_from_slice(b"PE\0\0");
        let mut seed = 0x1234_5678u32;
        for i in 0..6000u32 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            if i % 3 == 0 {
                x86.push(if i % 2 == 0 { 0xE8 } else { 0xE9 });
                x86.extend_from_slice(&(0x0040_1000u32 + i * 7).to_le_bytes());
            } else {
                x86.push((seed >> 24) as u8);
            }
        }
        let exec_opts = EncoderFilterOptions {
            executable: FilterMode::Force,
            delta: FilterMode::Disabled,
            delta_channels: None,
        };
        let (_, recs) = apply_encoder_filters4(&x86, &exec_opts).unwrap();
        assert!(recs
            .iter()
            .any(|r| matches!(r.kind, Rar4FilterKind::E8 | Rar4FilterKind::E8E9)));
        roundtrip_opts(&x86, 3, &exec_opts);

        // WAV/BMP auto Delta ranges.
        let mut wav = Vec::new();
        let samples: Vec<u8> = (0..4000u32)
            .flat_map(|i| [((i * 13) & 255) as u8, ((i * 7) & 255) as u8])
            .collect();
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
        let auto_opts = EncoderFilterOptions::default();
        let (_, recs) = apply_encoder_filters4(&wav, &auto_opts).unwrap();
        assert!(recs.iter().any(|r| r.kind == Rar4FilterKind::Audio));
        roundtrip_opts(&wav, 3, &auto_opts);

        // 24-bit BMP exercises the RGB standard filter.
        let w = 16usize;
        let h = 16usize;
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        let pixels_len = w * h * 3;
        bmp.extend_from_slice(&((54 + pixels_len) as u32).to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&(w as i32).to_le_bytes());
        bmp.extend_from_slice(&(h as i32).to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&(pixels_len as u32).to_le_bytes());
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
        let (_, recs) = apply_encoder_filters4(&bmp, &auto_opts).unwrap();
        assert!(recs.iter().any(|r| r.kind == Rar4FilterKind::Rgb));
        roundtrip_opts(&bmp, 3, &auto_opts);

        // Itanium bundles (valid ELF machine id 50) forced by auto detection.
        let mut ia = vec![0u8; 64];
        ia[..4].copy_from_slice(b"\x7fELF");
        ia[4] = 2;
        ia[5] = 1;
        ia[6] = 1;
        ia[18] = 50;
        ia[19] = 0;
        for i in 0..500 {
            ia.extend_from_slice(&itanium_bundle(i));
        }
        let (_, recs) = apply_encoder_filters4(&ia, &auto_opts).unwrap();
        assert!(recs.iter().any(|r| r.kind == Rar4FilterKind::Itanium));
        roundtrip_opts(&ia, 3, &auto_opts);
    }
}
