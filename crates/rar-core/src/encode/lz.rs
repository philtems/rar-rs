//! RAR5 LZ + adaptive-Huffman encoder (Unpack50-compatible stream).
//!
//! Each block builds canonical Huffman tables from the actual symbol
//! frequencies of that block (NC: 306 symbols, DC: 64 symbols, LDC: 16
//! symbols, RC: 44 symbols, code lengths limited to 15 bits) and uses a
//! hash-chain LZ77 matcher with the four repeated distances and
//! length/distance slot encodings of the RAR5 format.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use crate::codec::bitwriter::BitWriter;
use crate::codec::rar5::filter::{FilterKind, FilterRecord};
use crate::encode::filter::{apply_encoder_filters_for_method, kind_code, EncoderFilterOptions};
use crate::error::Result;

pub const DICT_SIZE: u32 = 1 << 20; // 1 MiB default for standalone encoder/tests
pub const MIN_DICT_SIZE: u32 = 128 * 1024;
pub const MAX_DICT_SIZE: u32 = 2 * 1024 * 1024 * 1024;
const MAX_MATCH: usize = 4097;
const HASH_BITS: usize = 22;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_DEPTH: usize = 128;
const HASH_KEEP: usize = 256;
const KEY_TABLE_BUCKETS_BITS: usize = 21;
const KEY_TABLE_SLOTS: usize = 1 << (KEY_TABLE_BUCKETS_BITS + 1);
const SHORT_TABLE_BUCKETS_BITS: usize = 19;
const SHORT_TABLE_SLOTS: usize = 1 << (SHORT_TABLE_BUCKETS_BITS + 1);
const MID_TABLE_BUCKETS_BITS: usize = 19;
const MID_TABLE_SLOTS: usize = 1 << (MID_TABLE_BUCKETS_BITS + 1);
const DEEP_LONG_BUCKETS_BITS: usize = 20;
const DEEP_LONG_SLOTS: usize = 1 << (DEEP_LONG_BUCKETS_BITS + 1);

#[inline(always)]
fn key_bucket(key: u32) -> usize {
    ((key.wrapping_mul(0x9E37_79B1) >> (32 - KEY_TABLE_BUCKETS_BITS)) as usize) << 1
}

#[inline(always)]
fn short_key_bucket(key: u32) -> usize {
    ((key.wrapping_mul(0x85EB_CA6B) >> (32 - SHORT_TABLE_BUCKETS_BITS)) as usize) << 1
}

#[inline(always)]
fn mid_key_bucket(key: u32) -> usize {
    ((key.wrapping_mul(0xC2B2_AE35) >> (32 - MID_TABLE_BUCKETS_BITS)) as usize) << 1
}

#[inline(always)]
fn long_key_bucket(key: u32) -> usize {
    ((key.wrapping_mul(0x27D4_EB2F) >> (32 - DEEP_LONG_BUCKETS_BITS)) as usize) << 1
}

#[inline(always)]
fn hash_key8(lo: u32, hi: u32) -> u32 {
    let v = ((lo as u64) | ((hi as u64) << 32)) ^ ((hi as u64) << 17);
    let v = v.wrapping_mul(0x9E37_79B1_85EB_CA87);
    (v >> 32) as u32
}
const PARSE_WINDOW: usize = 8192;
const PARSE_MASK: usize = PARSE_WINDOW - 1;
const BLOCK_BITS_LIMIT: usize = 1 << 20; // 128 KiB per block
                                         // Static bit-cost model used by the optimal parser. Costs are in bits.
const COST_LITERAL: u64 = 8;
const COST_NC: u64 = 7;
const COST_DC: u64 = 5;
const COST_LDC: u64 = 4;
const COST_RC: u64 = 5;
const NC_SIZE: usize = 306;
const DC_SIZE: usize = 64;
const LDC_SIZE: usize = 16;
const RC_SIZE: usize = 44;
const BC_SYMBOLS: usize = 20;
const MAX_CODE_LEN: usize = 15;

#[derive(Clone, Copy)]
struct LenSlotInfo {
    slot: u16,
    extra_bits: u8,
    extra: u16,
}

const fn build_length_slot_table() -> [LenSlotInfo; MAX_MATCH + 1] {
    let zero = LenSlotInfo {
        slot: 0,
        extra_bits: 0,
        extra: 0,
    };
    let mut table = [zero; MAX_MATCH + 1];
    let mut len = 2usize;
    while len <= MAX_MATCH {
        let l = len as u32;
        let mut slot = 0u32;
        let mut bits = 0u32;
        let mut extra = 0u32;
        if l <= 9 {
            slot = l - 2;
        } else {
            let mut k = 1u32;
            let mut done = false;
            while k <= 9 && !done {
                let mut j = 0u32;
                while j < 4 {
                    let base = 2 + ((4 + j) << k);
                    let range = 1u32 << k;
                    if l >= base && l < base + range {
                        slot = 4 * k + 4 + j;
                        bits = k;
                        extra = l - base;
                        done = true;
                        break;
                    }
                    j += 1;
                }
                k += 1;
            }
        }
        table[len] = LenSlotInfo {
            slot: slot as u16,
            extra_bits: bits as u8,
            extra: extra as u16,
        };
        len += 1;
    }
    table
}

const LEN_SLOT_TABLE: [LenSlotInfo; MAX_MATCH + 1] = build_length_slot_table();

const fn build_dist_cost_table() -> [u64; 32] {
    let mut table = [0u64; 32];
    let mut bits = 0usize;
    while bits < 32 {
        table[bits] = if bits <= 3 {
            bits as u64
        } else {
            (bits - 4) as u64 + COST_LDC
        };
        bits += 1;
    }
    table
}

const DIST_COST_BY_BITS: [u64; 32] = build_dist_cost_table();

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

#[derive(Debug, Clone)]
struct EncoderTable {
    lengths: Vec<u8>,
    codes: Vec<u16>,
}

impl EncoderTable {
    fn from_freqs(freqs: &[u64]) -> Self {
        let lengths = build_code_lengths(freqs, MAX_CODE_LEN);
        let codes = canonical_codes(&lengths);
        Self { lengths, codes }
    }

    fn write_symbol(&self, bw: &mut BitWriter, sym: usize) {
        let len = self.lengths[sym] as u32;
        debug_assert!(len > 0, "unused Huffman symbol {sym}");
        bw.write_bits(self.codes[sym] as u64, len);
    }
}

fn build_code_lengths(freqs: &[u64], max_len: usize) -> Vec<u8> {
    let mut lengths = vec![0u8; freqs.len()];
    let active: Vec<usize> = freqs
        .iter()
        .enumerate()
        .filter_map(|(i, &f)| (f > 0).then_some(i))
        .collect();
    if active.is_empty() {
        return lengths;
    }
    if active.len() == 1 {
        lengths[active[0]] = 1;
        return lengths;
    }
    // Standard Huffman lengths; if extreme skew exceeds the 15-bit format
    // limit, compress the frequencies (halving them) until the tree depth
    // fits. With all weights equal the tree depth is <= ceil(log2(306)) = 9,
    // so this loop always terminates.
    let mut work: Vec<u64> = active.iter().map(|&i| freqs[i]).collect();
    loop {
        let depths = huffman_depths(&work);
        let max = depths.iter().copied().max().unwrap_or(0);
        if max <= max_len {
            for (i, &sym) in active.iter().enumerate() {
                lengths[sym] = depths[i] as u8;
            }
            return lengths;
        }
        for w in &mut work {
            *w = (w.saturating_add(1) / 2).max(1);
        }
    }
}

fn huffman_depths(weights: &[u64]) -> Vec<usize> {
    #[derive(Clone, Copy)]
    struct Node {
        left: Option<usize>,
        right: Option<usize>,
        sym: Option<usize>,
    }
    if weights.is_empty() {
        return Vec::new();
    }
    let mut nodes: Vec<Node> = Vec::with_capacity(weights.len() * 2);
    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::new();
    for (sym, &w) in weights.iter().enumerate() {
        let id = nodes.len();
        nodes.push(Node {
            left: None,
            right: None,
            sym: Some(sym),
        });
        heap.push(Reverse((w, id)));
    }
    while heap.len() > 1 {
        let Reverse((w1, n1)) = heap.pop().expect("heap has two nodes");
        let Reverse((w2, n2)) = heap.pop().expect("heap has two nodes");
        let id = nodes.len();
        nodes.push(Node {
            left: Some(n1),
            right: Some(n2),
            sym: None,
        });
        heap.push(Reverse((w1.saturating_add(w2), id)));
    }
    let root = heap.pop().expect("non-empty heap").0 .1;
    let mut depths = vec![0usize; weights.len()];
    let mut stack = vec![(root, 0usize)];
    while let Some((idx, depth)) = stack.pop() {
        if let Some(sym) = nodes[idx].sym {
            depths[sym] = depth;
        } else {
            if let Some(left) = nodes[idx].left {
                stack.push((left, depth + 1));
            }
            if let Some(right) = nodes[idx].right {
                stack.push((right, depth + 1));
            }
        }
    }
    depths
}

fn canonical_codes(lengths: &[u8]) -> Vec<u16> {
    let mut count = [0u32; MAX_CODE_LEN + 1];
    for &len in lengths {
        if len > 0 {
            count[len as usize] += 1;
        }
    }
    let mut next_code = [0u32; MAX_CODE_LEN + 1];
    let mut code = 0u32;
    for bits in 1..=MAX_CODE_LEN {
        code = (code + count[bits - 1]) << 1;
        next_code[bits] = code;
    }
    let mut codes = vec![0u16; lengths.len()];
    for (sym, &len) in lengths.iter().enumerate() {
        if len > 0 {
            let len = len as usize;
            codes[sym] = next_code[len] as u16;
            next_code[len] += 1;
        }
    }
    codes
}

fn bc_extra_bits(sym: u8) -> u32 {
    match sym {
        16 | 18 => 3,
        17 | 19 => 7,
        _ => 0,
    }
}

fn append_length_tokens(tokens: &mut Vec<(u8, u32)>, lengths: &[u8]) {
    let mut i = 0usize;
    while i < lengths.len() {
        let value = lengths[i];
        let mut j = i + 1;
        while j < lengths.len() && lengths[j] == value {
            j += 1;
        }
        let mut run = j - i;
        if value == 0 {
            while run >= 11 {
                let count = run.min(138);
                tokens.push((19, (count - 11) as u32));
                run -= count;
            }
            if run >= 3 {
                tokens.push((18, (run - 3) as u32));
                run = 0;
            }
            for _ in 0..run {
                tokens.push((0, 0));
            }
        } else {
            tokens.push((value, 0));
            run -= 1;
            while run >= 11 {
                let count = run.min(138);
                tokens.push((17, (count - 11) as u32));
                run -= count;
            }
            if run >= 3 {
                tokens.push((16, (run - 3) as u32));
                run = 0;
            }
            for _ in 0..run {
                tokens.push((value, 0));
            }
        }
        i = j;
    }
}

fn write_tables(
    bw: &mut BitWriter,
    nc: &EncoderTable,
    dc: &EncoderTable,
    ldc: &EncoderTable,
    rc: &EncoderTable,
) {
    let mut lengths = Vec::with_capacity(NC_SIZE + DC_SIZE + LDC_SIZE + RC_SIZE);
    lengths.extend_from_slice(&nc.lengths);
    lengths.extend_from_slice(&dc.lengths);
    lengths.extend_from_slice(&ldc.lengths);
    lengths.extend_from_slice(&rc.lengths);
    let mut tokens = Vec::new();
    append_length_tokens(&mut tokens, &lengths);
    let mut bc_freqs = [0u64; BC_SYMBOLS];
    for &(sym, _) in &tokens {
        bc_freqs[sym as usize] += 1;
    }
    let bc = EncoderTable::from_freqs(&bc_freqs);
    for &len in &bc.lengths {
        bw.write_bits(len as u64, 4);
        if len == 15 {
            bw.write_bits(0, 4);
        }
    }
    for &(sym, extra) in &tokens {
        bc.write_symbol(bw, sym as usize);
        let extra_bits = bc_extra_bits(sym);
        if extra_bits > 0 {
            bw.write_bits(extra as u64, extra_bits);
        }
    }
}

fn count_symbol(
    sym: Sym,
    nc: &mut [u64; NC_SIZE],
    dc: &mut [u64; DC_SIZE],
    ldc: &mut [u64; LDC_SIZE],
    rc: &mut [u64; RC_SIZE],
) {
    match sym {
        Sym::Lit(b) => nc[b as usize] += 1,
        Sym::MatchRep { k, len } => {
            nc[258 + k as usize] += 1;
            let (slot, _, _) = length_slot(len);
            rc[slot as usize] += 1;
        }
        Sym::MatchNew { len, dist } => {
            let base_len = len - distance_adjust(dist);
            let (slot, _, _) = length_slot(base_len);
            nc[262 + slot as usize] += 1;
            let (d, bits, _, low) = distance_slot(dist);
            dc[d as usize] += 1;
            if bits > 3 {
                ldc[low as usize] += 1;
            }
        }
        Sym::Filter { .. } => nc[256] += 1,
    }
}

fn estimated_symbol_bits(sym: Sym) -> usize {
    match sym {
        Sym::Lit(_) => 9,
        Sym::MatchRep { len, .. } => {
            let (_, extra_bits, _) = length_slot(len);
            16 + extra_bits as usize
        }
        Sym::MatchNew { len, dist } => {
            let base_len = len - distance_adjust(dist);
            let (_, length_bits, _) = length_slot(base_len);
            let (_, dist_bits, _, _) = distance_slot(dist);
            24 + length_bits as usize + dist_bits as usize
        }
        Sym::Filter { .. } => 64,
    }
}

fn encode_symbol_adaptive(
    bw: &mut BitWriter,
    nc: &EncoderTable,
    dc: &EncoderTable,
    ldc: &EncoderTable,
    rc: &EncoderTable,
    sym: Sym,
) {
    match sym {
        Sym::Lit(b) => nc.write_symbol(bw, b as usize),
        Sym::MatchRep { k, len } => {
            nc.write_symbol(bw, 258 + k as usize);
            let (slot, extra_bits, extra) = length_slot(len);
            rc.write_symbol(bw, slot as usize);
            bw.write_bits(extra as u64, extra_bits);
        }
        Sym::MatchNew { len, dist } => {
            let base_len = len - distance_adjust(dist);
            let (slot, extra_bits, extra) = length_slot(base_len);
            nc.write_symbol(bw, 262 + slot as usize);
            bw.write_bits(extra as u64, extra_bits);
            let (d, bits, hi, low) = distance_slot(dist);
            dc.write_symbol(bw, d as usize);
            if bits <= 3 {
                bw.write_bits(hi as u64, bits);
            } else {
                bw.write_bits(hi as u64, bits - 4);
                ldc.write_symbol(bw, low as usize);
            }
        }
        Sym::Filter {
            block_start,
            length,
            kind,
            channels,
        } => {
            nc.write_symbol(bw, 256);
            write_compact_uint(bw, block_start);
            write_compact_uint(bw, length);
            bw.write_bits(kind_code(kind) as u64, 3);
            if kind == FilterKind::Delta {
                bw.write_bits(channels.saturating_sub(1) as u64, 5);
            }
        }
    }
}

fn encode_block(bw: &mut BitWriter, block: &[Sym]) {
    let mut nc_freqs = [0u64; NC_SIZE];
    let mut dc_freqs = [0u64; DC_SIZE];
    let mut ldc_freqs = [0u64; LDC_SIZE];
    let mut rc_freqs = [0u64; RC_SIZE];
    for &sym in block {
        count_symbol(
            sym,
            &mut nc_freqs,
            &mut dc_freqs,
            &mut ldc_freqs,
            &mut rc_freqs,
        );
    }
    let nc = EncoderTable::from_freqs(&nc_freqs);
    let dc = EncoderTable::from_freqs(&dc_freqs);
    let ldc = EncoderTable::from_freqs(&ldc_freqs);
    let rc = EncoderTable::from_freqs(&rc_freqs);
    write_tables(bw, &nc, &dc, &ldc, &rc);
    for &sym in block {
        encode_symbol_adaptive(bw, &nc, &dc, &ldc, &rc, sym);
    }
}

#[inline(always)]
fn length_slot(len: u32) -> (u32, u32, u32) {
    let idx = len as usize;
    if len >= 2 && idx <= MAX_MATCH {
        let info = LEN_SLOT_TABLE[idx];
        return (info.slot as u32, info.extra_bits as u32, info.extra as u32);
    }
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

#[inline(always)]
fn length_extra_bits(len: u32) -> u64 {
    let idx = len as usize;
    if len >= 2 && idx <= MAX_MATCH {
        LEN_SLOT_TABLE[idx].extra_bits as u64
    } else {
        length_slot(len).1 as u64
    }
}

#[inline(always)]
fn distance_adjust(dist: u32) -> u32 {
    (dist > 256) as u32 + (dist > 8192) as u32 + (dist > 262_144) as u32
}

#[inline(always)]
fn distance_slot(dist: u32) -> (u32, u32, u32, u32) {
    if dist <= 4 {
        return (dist - 1, 0, 0, 0);
    }
    let z = dist - 1;
    let bits = 31 - z.leading_zeros() - 1;
    let even_base = 1u32 + (2u32 << bits);
    let odd_base = 1u32 + (3u32 << bits);
    let (slot, base) = if dist < odd_base {
        (2 * (bits + 1), even_base)
    } else {
        (2 * (bits + 1) + 1, odd_base)
    };
    let extra = dist - base;
    if bits <= 3 {
        (slot, bits, extra, 0)
    } else {
        (slot, bits, extra >> 4, extra & 15)
    }
}

#[inline(always)]
fn distance_bits(dist: u32) -> u32 {
    if dist <= 4 {
        0
    } else {
        let z = dist - 1;
        31 - z.leading_zeros() - 1
    }
}

#[inline(always)]
fn match_new_cost(len: u32, dist: u32) -> u64 {
    let base_len = len - distance_adjust(dist);
    let length_bits = length_extra_bits(base_len);
    let dist_bits = distance_bits(dist) as usize;
    COST_NC + length_bits + COST_DC + DIST_COST_BY_BITS[dist_bits]
}

#[inline(always)]
fn match_rep_cost(len: u32) -> u64 {
    COST_NC + length_extra_bits(len) + COST_RC
}

#[derive(Clone, Copy, Debug)]
struct Choice {
    kind: u8, // 0 = literal, 1 = repeated distance, 2 = new distance
    k: u8,    // literal byte or repeated-distance index
    len: u16,
    dist: u32,
}

impl Choice {
    fn literal(byte: u8) -> Self {
        Self {
            kind: 0,
            k: byte,
            len: 1,
            dist: 0,
        }
    }
}

#[inline(always)]
fn candidate_lengths(lo: usize, hi: usize, out: &mut [usize]) -> usize {
    if lo > hi {
        return 0;
    }
    if hi - lo < 8 {
        let mut n = 0usize;
        let mut len = lo;
        while len <= hi {
            out[n] = len;
            n += 1;
            len += 1;
        }
        n
    } else {
        out[0] = lo;
        out[1] = lo + 1;
        out[2] = lo + 2;
        out[3] = hi - 4;
        out[4] = hi - 3;
        out[5] = hi - 2;
        out[6] = hi - 1;
        out[7] = hi;
        8
    }
}

/// Sparse length set used by the deep-key optimal parser: shortest useful
/// lengths and the longest ones give nearly identical ratios with half the
/// DP relaxations on long matches.
#[inline(always)]
fn candidate_lengths_sparse(lo: usize, hi: usize, out: &mut [usize]) -> usize {
    if lo > hi {
        return 0;
    }
    if hi - lo < 4 {
        let mut n = 0usize;
        let mut len = lo;
        while len <= hi {
            out[n] = len;
            n += 1;
            len += 1;
        }
        n
    } else {
        out[0] = lo;
        out[1] = lo + 1;
        out[2] = hi - 1;
        out[3] = hi;
        4
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn relax_new_match(
    cur_cost: u64,
    cur_reps: [u32; 4],
    i: usize,
    dist32: u32,
    l: usize,
    min_lo: usize,
    cost_ring: &mut [u64],
    reps_ring: &mut [[u32; 4]],
    choice_ring: &mut [Choice],
    lens: &mut [usize],
    sparse: bool,
) {
    let adjust = distance_adjust(dist32) as usize;
    let lo = min_lo.max(2 + adjust);
    if lo > l {
        return;
    }
    let next_reps = [dist32, cur_reps[0], cur_reps[1], cur_reps[2]];
    let dbits = distance_bits(dist32);
    let dist_cost = if dbits <= 3 {
        dbits as u64
    } else {
        (dbits - 4) as u64 + COST_LDC
    };
    let count = if sparse {
        candidate_lengths_sparse(lo, l, lens)
    } else {
        candidate_lengths(lo, l, lens)
    };
    for &match_len in &lens[..count] {
        let length_bits = LEN_SLOT_TABLE[match_len - adjust].extra_bits as u64;
        let cost = cur_cost.saturating_add(COST_NC + length_bits + COST_DC + dist_cost);
        let idx = (i + match_len) & PARSE_MASK;
        if cost < cost_ring[idx] {
            cost_ring[idx] = cost;
            reps_ring[idx] = next_reps;
            choice_ring[idx] = Choice {
                kind: 2,
                k: 0,
                len: match_len as u16,
                dist: dist32,
            };
        }
    }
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

fn symbol_output_len(sym: Sym) -> u64 {
    match sym {
        Sym::Lit(_) => 1,
        Sym::MatchRep { len, .. } | Sym::MatchNew { len, .. } => len as u64,
        Sym::Filter { .. } => 0,
    }
}

/// Compact storage for the optimal parser's per-position decisions.
/// 5 bytes/position when the dictionary fits in 25 bits (<= 32 MiB - 1),
/// 6 bytes/position otherwise (up to u32 distances).
struct PackedChoices {
    data: Vec<u8>,
    width: usize,
}

impl PackedChoices {
    fn new(capacity: usize, dict_size: usize) -> Self {
        let width = if dict_size <= ((1usize << 25) - 1) {
            5
        } else {
            6
        };
        Self {
            data: Vec::with_capacity(capacity.saturating_mul(width)),
            width,
        }
    }

    #[inline]
    fn push(&mut self, choice: Choice) {
        let value: u64 = match choice.kind {
            2 => choice.dist as u64,
            _ => choice.k as u64,
        };
        let packed = (choice.kind as u64) | (((choice.len as u64) & 0x1FFF) << 2) | (value << 15);
        let bytes = packed.to_le_bytes();
        self.data.extend_from_slice(&bytes[..self.width]);
    }

    #[inline]
    fn get(&self, index: usize) -> Choice {
        let off = index * self.width;
        let mut bytes = [0u8; 8];
        bytes[..self.width].copy_from_slice(&self.data[off..off + self.width]);
        let packed = u64::from_le_bytes(bytes);
        let kind = (packed & 3) as u8;
        let len = ((packed >> 2) & 0x1FFF) as u16;
        let value = (packed >> 15) as u32;
        match kind {
            0 => Choice::literal(value as u8),
            1 => Choice {
                kind: 1,
                k: value as u8,
                len,
                dist: 0,
            },
            _ => Choice {
                kind: 2,
                k: 0,
                len,
                dist: value,
            },
        }
    }
}

/// Streaming RAR5 symbol sink: injects filter records, splits blocks at the
/// exact same bit-cost boundaries as before and encodes each block as soon as
/// the next one starts (only one bounded block remains pending).
struct SymbolSink<'r> {
    out: Vec<u8>,
    block: Vec<Sym>,
    est_bits: usize,
    out_pos: u64,
    records: &'r [FilterRecord],
    rec_idx: usize,
}

impl<'r> SymbolSink<'r> {
    fn new(records: &'r [FilterRecord]) -> Self {
        Self {
            out: Vec::new(),
            block: Vec::new(),
            est_bits: 0,
            out_pos: 0,
            records,
            rec_idx: 0,
        }
    }

    fn push_raw(&mut self, sym: Sym) {
        let cost = estimated_symbol_bits(sym);
        if !self.block.is_empty() && self.est_bits.saturating_add(cost) > BLOCK_BITS_LIMIT {
            self.flush(false);
        }
        self.block.push(sym);
        self.est_bits = self.est_bits.saturating_add(cost);
    }

    fn flush(&mut self, last: bool) {
        let mut bw = BitWriter::new();
        encode_block(&mut bw, &self.block);
        let (data, used) = bw.finish();
        self.out
            .extend_from_slice(&build_block(data, used, true, last));
        self.block.clear();
        self.est_bits = 0;
    }

    fn emit(&mut self, sym: Sym) {
        let sym_len = symbol_output_len(sym);
        while self.rec_idx < self.records.len()
            && self.records[self.rec_idx].start <= self.out_pos + sym_len
        {
            let rec = &self.records[self.rec_idx];
            let delta = rec.start.saturating_sub(self.out_pos);
            debug_assert!(rec.start >= self.out_pos);
            self.push_raw(Sym::Filter {
                block_start: delta.min(u32::MAX as u64) as u32,
                length: rec.length as u32,
                kind: rec.kind,
                channels: rec.channels,
            });
            self.rec_idx += 1;
        }
        self.push_raw(sym);
        self.out_pos += sym_len;
    }

    fn finish(mut self) -> Vec<u8> {
        while self.rec_idx < self.records.len() {
            let rec = &self.records[self.rec_idx];
            let delta = rec.start.saturating_sub(self.out_pos);
            self.push_raw(Sym::Filter {
                block_start: delta.min(u32::MAX as u64) as u32,
                length: rec.length as u32,
                kind: rec.kind,
                channels: rec.channels,
            });
            self.rec_idx += 1;
        }
        if self.block.is_empty() && self.out.is_empty() {
            let mut bw = BitWriter::new();
            encode_block(&mut bw, &[]);
            let (data, used) = bw.finish();
            self.out
                .extend_from_slice(&build_block(data, used, true, true));
        } else {
            self.flush(true);
        }
        self.out
    }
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

#[derive(Debug, Clone, Copy)]
struct Effort {
    method: u8,
    hash_depth: usize,
    lazy: bool,
    nice_len: usize,
    soft_depth: usize,
    lazy_threshold: usize,
}

impl Effort {
    fn from_method(method: u8) -> Self {
        match method {
            0 | 1 => Self {
                method,
                hash_depth: 8,
                lazy: true,
                nice_len: 16,
                soft_depth: 8,
                lazy_threshold: 16,
            },
            2 => Self {
                method,
                hash_depth: 16,
                lazy: true,
                nice_len: 24,
                soft_depth: 16,
                lazy_threshold: 24,
            },
            3 => Self {
                method,
                hash_depth: 32,
                lazy: true,
                nice_len: 32,
                soft_depth: 24,
                lazy_threshold: 48,
            },
            4 => Self {
                method,
                hash_depth: 64,
                lazy: false,
                nice_len: 28,
                soft_depth: 20,
                lazy_threshold: 0,
            },
            _ => Self {
                method,
                hash_depth: HASH_DEPTH.min(HASH_KEEP),
                lazy: false,
                nice_len: 32,
                soft_depth: 32,
                lazy_threshold: 0,
            },
        }
    }
}

/// Small direct-mapped cache of previously measured matches: for a given
/// distance, an earlier match of length L at position p proves that every
/// following position j < p+L has a match of length at least p+L-j for the
/// same distance. This lets the optimal parser resume prefix comparisons where
/// the previous position stopped instead of rescanning the whole match.
struct MatchCache {
    slots: [(u32, usize); 32],
}

impl MatchCache {
    fn new() -> Self {
        Self {
            slots: [(0, 0); 32],
        }
    }

    #[inline(always)]
    fn slot(dist: u32) -> usize {
        ((dist.wrapping_mul(0x9E37_79B1)) >> 27) as usize
    }

    #[inline(always)]
    fn lower_bound(&self, dist: u32, pos: usize) -> usize {
        let (tag, end) = self.slots[Self::slot(dist)];
        if tag == dist && end > pos {
            end - pos
        } else {
            0
        }
    }

    #[inline(always)]
    fn record(&mut self, dist: u32, pos: usize, len: usize) {
        let slot = &mut self.slots[Self::slot(dist)];
        let end = pos + len;
        if slot.0 != dist || end > slot.1 {
            *slot = (dist, end);
        }
    }
}

#[derive(Clone, Copy)]
struct LazyToken {
    kind: u8,
    k: u8,
    len: usize,
    dist: u32,
    score: i64,
}

#[inline]
fn hash4_u32(v: u32) -> usize {
    (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
}

#[inline(always)]
fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    let max_len = a.len().min(b.len());
    let mut l = 0usize;
    while l + 16 <= max_len {
        let av = u128::from_le_bytes(a[l..l + 16].try_into().unwrap());
        let bv = u128::from_le_bytes(b[l..l + 16].try_into().unwrap());
        if av != bv {
            let diff = av ^ bv;
            return l + (diff.trailing_zeros() / 8) as usize;
        }
        l += 16;
    }
    while l + 8 <= max_len {
        let av = u64::from_le_bytes(a[l..l + 8].try_into().unwrap());
        let bv = u64::from_le_bytes(b[l..l + 8].try_into().unwrap());
        if av != bv {
            let diff = av ^ bv;
            return l + (diff.trailing_zeros() / 8) as usize;
        }
        l += 8;
    }
    while l < max_len && a[l] == b[l] {
        l += 1;
    }
    l
}

struct UndoState {
    history_len: usize,
    rep: [u32; 4],
    last_len: u32,
    generation: u32,
    touched_heads: Vec<(u32, u32, u32)>,
    prev_slots: Vec<(u32, u32)>,
}

/// Stateful LZ encoder. Keeps history/hash/repeated distances across solid files.
pub struct LzEncoder {
    /// Ring buffer of committed history bytes (absolute position & mask).
    history: Vec<u8>,
    head: Vec<u32>,
    head_keys: Vec<u32>,
    table_gen: Vec<u32>,
    current_gen: u32,
    /// Ring buffer of previous positions in hash chains (absolute position & mask).
    prev: Vec<u32>,
    use_key_table: bool,
    use_deep_key: bool,
    short_head: Vec<u32>,
    short_keys: Vec<u32>,
    short_gen: Vec<u32>,
    mid_head: Vec<u32>,
    mid_keys: Vec<u32>,
    mid_gen: Vec<u32>,
    rep: [u32; 4],
    last_len: u32,
    dict_size: usize,
    ring_size: usize,
    mask: usize,
    /// Total committed history length since the last reset (absolute positions).
    history_len: usize,
    /// Pending history tail when encoding under `undo` (committed only on success).
    pending_history: Option<(usize, Vec<u8>)>,
    effort: Effort,
    undo: Option<UndoState>,
    undo_generation: u32,
    undo_seen: Vec<u32>,
}

impl Default for LzEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl LzEncoder {
    pub fn new() -> Self {
        Self::with_dictionary_size(DICT_SIZE)
    }

    /// Create an encoder whose sliding window/distance limit is `dict_size`
    /// bytes (must be a power of two between 128 KiB and 2 GiB). Uses the
    /// highest effort profile (`-m5`).
    pub fn with_dictionary_size(dict_size: u32) -> Self {
        Self::with_dictionary_and_method(dict_size, 5)
    }

    /// Create an encoder with an explicit dictionary size and compression
    /// method (`0..=5`), selecting search depth, parser (lazy vs optimal) and
    /// filter effort accordingly.
    pub fn with_dictionary_and_method(dict_size: u32, method: u8) -> Self {
        Self::build(dict_size, method, false)
    }

    /// Encoder using a direct 2-way exact-key hash table instead of the hash
    /// chain bucket table (for non-solid compression; no undo state needed).
    pub(crate) fn with_dictionary_method_and_key_table(dict_size: u32, method: u8) -> Self {
        Self::build(dict_size, method, true)
    }

    fn build(dict_size: u32, method: u8, use_key_table: bool) -> Self {
        let dict_size = dict_size.clamp(MIN_DICT_SIZE, MAX_DICT_SIZE);
        let ring_size = (dict_size as usize).next_power_of_two();
        let use_deep_key = use_key_table && method >= 4;
        let head_len = if use_deep_key {
            DEEP_LONG_SLOTS
        } else if use_key_table {
            KEY_TABLE_SLOTS
        } else {
            HASH_SIZE
        };
        let head_keys = if use_key_table {
            vec![0u32; head_len]
        } else {
            Vec::new()
        };
        let (short_head, short_keys, short_gen) = if use_deep_key {
            (
                vec![0u32; SHORT_TABLE_SLOTS],
                vec![0u32; SHORT_TABLE_SLOTS],
                vec![0u32; SHORT_TABLE_SLOTS],
            )
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
        let (mid_head, mid_keys, mid_gen) = if use_deep_key {
            (
                vec![0u32; MID_TABLE_SLOTS],
                vec![0u32; MID_TABLE_SLOTS],
                vec![0u32; MID_TABLE_SLOTS],
            )
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
        Self {
            history: Vec::new(),
            head: vec![0u32; head_len],
            head_keys,
            table_gen: vec![0u32; head_len],
            current_gen: 1,
            prev: Vec::new(),
            use_key_table,
            use_deep_key,
            short_head,
            short_keys,
            short_gen,
            mid_head,
            mid_keys,
            mid_gen,
            rep: [0; 4],
            last_len: 0,
            dict_size: dict_size as usize,
            ring_size,
            mask: ring_size - 1,
            history_len: 0,
            pending_history: None,
            effort: Effort::from_method(method),
            undo: None,
            undo_generation: 0,
            undo_seen: Vec::new(),
        }
    }

    pub fn dictionary_size(&self) -> u32 {
        self.dict_size as u32
    }

    pub fn reset(&mut self) {
        self.history_len = 0;
        self.current_gen = self.current_gen.wrapping_add(1);
        if self.current_gen == 0 {
            self.table_gen.fill(0);
            self.short_gen.fill(0);
            self.mid_gen.fill(0);
            self.current_gen = 1;
        }
        self.rep = [0; 4];
        self.last_len = 0;
        self.pending_history = None;
        self.undo = None;
    }

    pub(crate) fn begin_undo(&mut self) {
        if self.undo_seen.len() != HASH_SIZE {
            self.undo_seen.resize(HASH_SIZE, 0);
        }
        self.undo_generation = self.undo_generation.wrapping_add(1);
        if self.undo_generation == 0 {
            self.undo_seen.fill(0);
            self.undo_generation = 1;
        }
        self.pending_history = None;
        self.undo = Some(UndoState {
            history_len: self.history_len,
            rep: self.rep,
            last_len: self.last_len,
            generation: self.undo_generation,
            touched_heads: Vec::new(),
            prev_slots: Vec::new(),
        });
    }

    pub(crate) fn commit_undo(&mut self) {
        let Some(undo) = self.undo.take() else {
            return;
        };
        if let Some((start, bytes)) = self.pending_history.take() {
            self.write_history_tail(start, &bytes);
            self.history_len = start + bytes.len();
        } else {
            self.history_len = undo.history_len;
        }
    }

    pub(crate) fn rollback_undo(&mut self) {
        let Some(undo) = self.undo.take() else {
            return;
        };
        self.pending_history = None;
        for (bucket, old_head, old_gen) in undo.touched_heads {
            self.head[bucket as usize] = old_head;
            self.table_gen[bucket as usize] = old_gen;
        }
        for (slot, old_prev) in undo.prev_slots {
            self.prev[slot as usize] = old_prev;
        }
        self.history_len = undo.history_len;
        self.rep = undo.rep;
        self.last_len = undo.last_len;
    }

    /// Write `src` into the history ring starting at absolute position `start_abs`.
    fn write_history_tail(&mut self, start_abs: usize, mut src: &[u8]) {
        let mut abs = start_abs;
        while !src.is_empty() {
            let slot = abs & self.mask;
            let chunk = src.len().min(self.ring_size - slot);
            let end = slot + chunk;
            if end > self.history.len() {
                self.history.resize(end, 0);
            }
            self.history[slot..end].copy_from_slice(&src[..chunk]);
            abs += chunk;
            src = &src[chunk..];
        }
    }

    /// Copy the tail of `data` (up to the ring capacity) into the history ring
    /// and advance the committed absolute length.
    fn commit_history(&mut self, base: usize, data: &[u8]) {
        let start_off = data.len().saturating_sub(self.ring_size);
        self.write_history_tail(base + start_off, &data[start_off..]);
        self.history_len = base + data.len();
    }

    #[inline(always)]
    fn prev_pos(&self, pos: usize) -> u32 {
        let slot = pos & self.mask;
        if slot < self.prev.len() {
            self.prev[slot]
        } else {
            u32::MAX
        }
    }

    #[inline(always)]
    fn history_byte(&self, abs: usize, data: &[u8], base: usize) -> u8 {
        if abs >= base {
            data[abs - base]
        } else {
            self.history[abs & self.mask]
        }
    }

    #[inline(always)]
    fn history_key4(&self, abs: usize, data: &[u8], base: usize) -> u32 {
        if abs >= base {
            let off = abs - base;
            return u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        }
        let slot = abs & self.mask;
        if abs + 4 <= base && slot + 4 <= self.history.len() {
            return u32::from_le_bytes(self.history[slot..slot + 4].try_into().unwrap());
        }
        let b0 = self.history_byte(abs, data, base);
        let b1 = self.history_byte(abs + 1, data, base);
        let b2 = self.history_byte(abs + 2, data, base);
        let b3 = self.history_byte(abs + 3, data, base);
        u32::from_le_bytes([b0, b1, b2, b3])
    }

    #[inline(always)]
    fn key_slot_matches(&self, slot: usize, key: u32) -> bool {
        self.table_gen[slot] == self.current_gen
            && self.head[slot] != u32::MAX
            && self.head_keys[slot] == key
    }

    #[inline(always)]
    fn key_slot_occupied(&self, slot: usize) -> bool {
        self.table_gen[slot] == self.current_gen && self.head[slot] != u32::MAX
    }

    #[inline(always)]
    fn table_head(&self, key: u32) -> u32 {
        let base = key_bucket(key);
        if self.key_slot_matches(base, key) {
            self.head[base]
        } else if self.key_slot_matches(base + 1, key) {
            self.head[base + 1]
        } else {
            u32::MAX
        }
    }

    #[inline(always)]
    fn short_slot_matches(&self, slot: usize, key: u32) -> bool {
        self.short_gen[slot] == self.current_gen
            && self.short_head[slot] != u32::MAX
            && self.short_keys[slot] == key
    }

    #[inline(always)]
    fn short_slot_occupied(&self, slot: usize) -> bool {
        self.short_gen[slot] == self.current_gen && self.short_head[slot] != u32::MAX
    }

    #[inline(always)]
    fn short_candidates(&self, key: u32) -> [u32; 2] {
        let base = short_key_bucket(key);
        let mut out = [u32::MAX; 2];
        if self.short_slot_matches(base, key) {
            out[0] = self.short_head[base];
        }
        if self.short_slot_matches(base + 1, key) {
            if out[0] == u32::MAX {
                out[0] = self.short_head[base + 1];
            } else {
                out[1] = self.short_head[base + 1];
            }
        }
        out
    }

    #[inline(always)]
    fn deep_slot_matches(&self, slot: usize, tag: u32) -> bool {
        self.table_gen[slot] == self.current_gen
            && self.head[slot] != u32::MAX
            && self.head_keys[slot] == tag
    }

    #[inline(always)]
    fn deep_slot_occupied(&self, slot: usize) -> bool {
        self.table_gen[slot] == self.current_gen && self.head[slot] != u32::MAX
    }

    #[inline(always)]
    fn deep_table_head(&self, tag: u32) -> u32 {
        let base = long_key_bucket(tag);
        if self.deep_slot_matches(base, tag) {
            self.head[base]
        } else if self.deep_slot_matches(base + 1, tag) {
            self.head[base + 1]
        } else {
            u32::MAX
        }
    }

    #[inline(always)]
    fn mid_slot_matches(&self, slot: usize, key: u32) -> bool {
        self.mid_gen[slot] == self.current_gen
            && self.mid_head[slot] != u32::MAX
            && self.mid_keys[slot] == key
    }

    #[inline(always)]
    fn mid_slot_occupied(&self, slot: usize) -> bool {
        self.mid_gen[slot] == self.current_gen && self.mid_head[slot] != u32::MAX
    }

    #[inline(always)]
    fn mid_candidates(&self, key: u32) -> [u32; 2] {
        let base = mid_key_bucket(key);
        let mut out = [u32::MAX; 2];
        if self.mid_slot_matches(base, key) {
            out[0] = self.mid_head[base];
        }
        if self.mid_slot_matches(base + 1, key) {
            if out[0] == u32::MAX {
                out[0] = self.mid_head[base + 1];
            } else {
                out[1] = self.mid_head[base + 1];
            }
        }
        out
    }

    fn insert_pos_deep(&mut self, pos: usize, off: usize, data: &[u8]) {
        let key4 = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        // Short 4-byte exact-key table (2-way, no chain) provides recent
        // candidates for lengths 4..7.
        let sbase = short_key_bucket(key4);
        let sslot = if self.short_slot_matches(sbase, key4) {
            sbase
        } else if self.short_slot_matches(sbase + 1, key4) {
            sbase + 1
        } else if !self.short_slot_occupied(sbase) {
            sbase
        } else if !self.short_slot_occupied(sbase + 1) {
            sbase + 1
        } else if self.short_head[sbase] <= self.short_head[sbase + 1] {
            sbase
        } else {
            sbase + 1
        };
        self.short_gen[sslot] = self.current_gen;
        self.short_head[sslot] = pos as u32;
        self.short_keys[sslot] = key4;
        if off + 8 > data.len() {
            return;
        }
        let key4_hi = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
        let tag8 = hash_key8(key4, key4_hi);
        let mbase = mid_key_bucket(tag8);
        let mslot = if self.mid_slot_matches(mbase, tag8) {
            mbase
        } else if self.mid_slot_matches(mbase + 1, tag8) {
            mbase + 1
        } else if !self.mid_slot_occupied(mbase) {
            mbase
        } else if !self.mid_slot_occupied(mbase + 1) {
            mbase + 1
        } else if self.mid_head[mbase] <= self.mid_head[mbase + 1] {
            mbase
        } else {
            mbase + 1
        };
        self.mid_gen[mslot] = self.current_gen;
        self.mid_head[mslot] = pos as u32;
        self.mid_keys[mslot] = tag8;
        if off + 16 > data.len() {
            return;
        }
        let key4_2 = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
        let key4_3 = u32::from_le_bytes(data[off + 12..off + 16].try_into().unwrap());
        let tag8b = hash_key8(key4_2, key4_3);
        let tag16 = hash_key8(tag8, tag8b);
        let base = long_key_bucket(tag16);
        let slot = if self.deep_slot_matches(base, tag16) {
            base
        } else if self.deep_slot_matches(base + 1, tag16) {
            base + 1
        } else if !self.deep_slot_occupied(base) {
            base
        } else if !self.deep_slot_occupied(base + 1) {
            base + 1
        } else if self.head[base] <= self.head[base + 1] {
            base
        } else {
            base + 1
        };
        let old_head = if self.deep_slot_matches(slot, tag16) {
            self.head[slot]
        } else {
            u32::MAX
        };
        let pslot = pos & self.mask;
        if pslot >= self.prev.len() {
            self.prev.resize(pslot + 1, u32::MAX);
        }
        self.prev[pslot] = old_head;
        self.table_gen[slot] = self.current_gen;
        self.head[slot] = pos as u32;
        self.head_keys[slot] = tag16;
    }

    fn insert_pos(&mut self, pos: usize, data: &[u8], base: usize) {
        if pos < base {
            return;
        }
        let off = pos - base;
        if off + 4 > data.len() || pos >= u32::MAX as usize {
            return;
        }
        if self.use_deep_key {
            self.insert_pos_deep(pos, off, data);
            return;
        }
        let key = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        if self.use_key_table {
            let base_slot = key_bucket(key);
            let slot = if self.key_slot_matches(base_slot, key) {
                base_slot
            } else if self.key_slot_matches(base_slot + 1, key) {
                base_slot + 1
            } else if !self.key_slot_occupied(base_slot) {
                base_slot
            } else if !self.key_slot_occupied(base_slot + 1) {
                base_slot + 1
            } else if self.head[base_slot] <= self.head[base_slot + 1] {
                base_slot
            } else {
                base_slot + 1
            };
            let old_head = if self.key_slot_matches(slot, key) {
                self.head[slot]
            } else {
                u32::MAX
            };
            let pslot = pos & self.mask;
            if pslot >= self.prev.len() {
                self.prev.resize(pslot + 1, u32::MAX);
            }
            self.prev[pslot] = old_head;
            self.table_gen[slot] = self.current_gen;
            self.head[slot] = pos as u32;
            self.head_keys[slot] = key;
            return;
        }
        let h = hash4_u32(key);
        let old_gen = self.table_gen[h];
        let old_head = if old_gen == self.current_gen {
            self.head[h]
        } else {
            u32::MAX
        };
        if let Some(generation) = self.undo.as_ref().map(|u| u.generation) {
            if self.undo_seen[h] != generation {
                self.undo_seen[h] = generation;
                if let Some(undo) = self.undo.as_mut() {
                    undo.touched_heads.push((h as u32, old_head, old_gen));
                }
            }
        }
        let slot = pos & self.mask;
        if slot >= self.prev.len() {
            self.prev.resize(slot + 1, u32::MAX);
        }
        if let Some(undo) = self.undo.as_mut() {
            if let Some(old_pos) = pos.checked_sub(self.ring_size) {
                if old_pos < undo.history_len {
                    undo.prev_slots.push((slot as u32, self.prev[slot]));
                }
            }
        }
        self.prev[slot] = old_head;
        self.table_gen[h] = self.current_gen;
        self.head[h] = pos as u32;
    }

    #[inline]
    fn match_len_from(
        &self,
        p: usize,
        data: &[u8],
        cur: usize,
        base: usize,
        start: usize,
        max_len: usize,
    ) -> usize {
        if start >= max_len {
            return max_len;
        }
        let b = &data[cur..cur + max_len];
        if p >= base {
            let off = p - base;
            return start + common_prefix_len(&data[off + start..off + max_len], &b[start..]);
        }
        let slot = p & self.mask;
        if p + max_len <= base && slot + max_len <= self.history.len() {
            return start
                + common_prefix_len(&self.history[slot + start..slot + max_len], &b[start..]);
        }
        let mut l = start;
        while l < max_len {
            let abs = p + l;
            let rem = max_len - l;
            let (a, seg_len) = if abs >= base {
                let off = abs - base;
                (&data[off..off + rem], rem)
            } else {
                let slot = abs & self.mask;
                let mut seg = rem.min(self.ring_size - slot);
                if abs + seg > base {
                    seg = base - abs;
                }
                (&self.history[slot..slot + seg], seg)
            };
            let eq = common_prefix_len(a, &b[l..l + seg_len]);
            l += eq;
            if eq < seg_len {
                return l;
            }
        }
        max_len
    }

    fn best_lazy_token(
        &self,
        data: &[u8],
        i: usize,
        global_cur: usize,
        base: usize,
        reps: [u32; 4],
        effort: Effort,
    ) -> Option<LazyToken> {
        let max_len = (data.len() - i).min(MAX_MATCH);
        let mut best: Option<LazyToken> = None;

        if max_len >= 2 {
            for k in 0..4usize {
                let dist = reps[k];
                if dist == 0 || dist as usize > self.dict_size || dist as usize > global_cur {
                    continue;
                }
                let p = global_cur - dist as usize;
                if self.history_byte(p, data, base) != data[i]
                    || self.history_byte(p + 1, data, base) != data[i + 1]
                {
                    continue;
                }
                let l = self.match_len_from(p, data, i, base, 2, max_len);
                if l < 2 {
                    continue;
                }
                let cost = match_rep_cost(l as u32);
                let score = l as i64 * COST_LITERAL as i64 - cost as i64;
                if score > 0 && best.is_none_or(|b| score > b.score) {
                    best = Some(LazyToken {
                        kind: 1,
                        k: k as u8,
                        len: l,
                        dist,
                        score,
                    });
                }
            }
        }
        if let Some(b) = best {
            if b.len >= effort.nice_len {
                return Some(b);
            }
        }

        if max_len >= 4 && i + 4 <= data.len() {
            let key = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
            let mut p = if self.use_key_table {
                self.table_head(key)
            } else {
                let h = hash4_u32(key);
                if self.table_gen[h] == self.current_gen {
                    self.head[h]
                } else {
                    u32::MAX
                }
            };
            let mut checked = 0usize;
            let mut best_len = 0usize;
            let max_chain = effort.hash_depth.min(HASH_KEEP);
            while p != u32::MAX && checked < max_chain {
                let pp = p as usize;
                let dist = global_cur - pp;
                if dist > self.dict_size {
                    break;
                }
                checked += 1;
                if !self.use_key_table && self.history_key4(pp, data, base) != key {
                    p = self.prev_pos(pp);
                    continue;
                }
                if best_len >= 4 {
                    if best_len >= max_len {
                        break;
                    }
                    if self.history_byte(pp + best_len, data, base) != data[i + best_len] {
                        p = self.prev_pos(pp);
                        continue;
                    }
                }
                let l = self.match_len_from(pp, data, i, base, 4, max_len);
                if l > best_len {
                    best_len = l;
                    let dist32 = dist as u32;
                    let min_len = 2 + distance_adjust(dist32) as usize;
                    if l >= min_len {
                        let cost = match_new_cost(l as u32, dist32);
                        let score = l as i64 * COST_LITERAL as i64 - cost as i64;
                        if score > 0 && best.is_none_or(|b| score > b.score) {
                            best = Some(LazyToken {
                                kind: 2,
                                k: 0,
                                len: l,
                                dist: dist32,
                                score,
                            });
                        }
                    }
                    if l >= max_len || l >= effort.nice_len {
                        break;
                    }
                }
                p = self.prev_pos(pp);
            }
        }
        best
    }

    fn parse_lazy(
        &mut self,
        data: &[u8],
        base: usize,
        sink: &mut SymbolSink<'_>,
        progress: Option<&dyn Fn(u64)>,
    ) {
        let len = data.len();
        let mut cur = 0usize;
        let mut inserted = 0usize;
        let mut last_progress = 0usize;
        while cur < len {
            while inserted < cur {
                self.insert_pos(base + inserted, data, base);
                inserted += 1;
            }
            if let Some(cb) = progress {
                if cur >= last_progress.saturating_add(65_536) {
                    last_progress = cur;
                    cb(cur as u64);
                }
            }
            let reps = self.rep;
            let mut token = self.best_lazy_token(data, cur, base + cur, base, reps, self.effort);
            if let Some(b) = token {
                if b.len < self.effort.lazy_threshold && cur + 1 < len {
                    while inserted < cur + 1 {
                        self.insert_pos(base + inserted, data, base);
                        inserted += 1;
                    }
                    if let Some(next) =
                        self.best_lazy_token(data, cur + 1, base + cur + 1, base, reps, self.effort)
                    {
                        if next.len > b.len && next.score > b.score + 2 {
                            token = None;
                        }
                    }
                }
            }
            match token {
                Some(t) if t.kind == 1 => {
                    let k = t.k as usize;
                    let dist = self.rep[k];
                    for j in (1..=k).rev() {
                        self.rep[j] = self.rep[j - 1];
                    }
                    self.rep[0] = dist;
                    self.last_len = t.len as u32;
                    sink.emit(Sym::MatchRep {
                        k: t.k,
                        len: t.len as u32,
                    });
                    cur += t.len;
                }
                Some(t) if t.kind == 2 => {
                    self.rep[3] = self.rep[2];
                    self.rep[2] = self.rep[1];
                    self.rep[1] = self.rep[0];
                    self.rep[0] = t.dist;
                    self.last_len = t.len as u32;
                    sink.emit(Sym::MatchNew {
                        len: t.len as u32,
                        dist: t.dist,
                    });
                    cur += t.len;
                }
                _ => {
                    sink.emit(Sym::Lit(data[cur]));
                    cur += 1;
                }
            }
        }
        while inserted < len {
            self.insert_pos(base + inserted, data, base);
            inserted += 1;
        }
        if let Some(cb) = progress {
            if last_progress != len {
                cb(len as u64);
            }
        }
        self.last_len = 0;
        let _ = self.last_len;
    }

    fn parse_optimal(
        &mut self,
        data: &[u8],
        base: usize,
        sink: &mut SymbolSink<'_>,
        progress: Option<&dyn Fn(u64)>,
    ) {
        let len = data.len();
        let mut choices = PackedChoices::new(len, self.dict_size);
        let mut cost_ring = vec![u64::MAX / 4; PARSE_WINDOW];
        let mut reps_ring = vec![[0u32; 4]; PARSE_WINDOW];
        let mut choice_ring = vec![Choice::literal(0); PARSE_WINDOW];
        cost_ring[0] = 0;
        reps_ring[0] = self.rep;
        let mut lens = [0usize; 8];
        let max_chain = self.effort.hash_depth.min(HASH_KEEP);
        let mut match_cache = MatchCache::new();
        let mut last_progress = 0usize;

        for i in 0..len {
            let slot = i & PARSE_MASK;
            let cur_cost = cost_ring[slot];
            let cur_reps = reps_ring[slot];
            let cur_choice = choice_ring[slot];
            cost_ring[slot] = u64::MAX / 4;
            if i > 0 {
                choices.push(cur_choice);
            }
            if let Some(cb) = progress {
                if i >= last_progress.saturating_add(65_536) {
                    last_progress = i;
                    cb(i as u64);
                }
            }

            let lit_cost = cur_cost.saturating_add(COST_LITERAL);
            let lit_idx = (i + 1) & PARSE_MASK;
            if lit_cost < cost_ring[lit_idx] {
                cost_ring[lit_idx] = lit_cost;
                reps_ring[lit_idx] = cur_reps;
                choice_ring[lit_idx] = Choice::literal(data[i]);
            }

            let global_cur = base + i;
            let max_len = (len - i).min(MAX_MATCH);

            if max_len >= 2 {
                for k in 0..4usize {
                    let dist = cur_reps[k];
                    if dist == 0 || dist as usize > self.dict_size || dist as usize > global_cur {
                        continue;
                    }
                    let p = global_cur - dist as usize;
                    if self.history_byte(p, data, base) != data[i]
                        || self.history_byte(p + 1, data, base) != data[i + 1]
                    {
                        continue;
                    }
                    let cached = match_cache.lower_bound(dist, global_cur);
                    let l = if cached >= max_len {
                        max_len
                    } else {
                        let start = cached.max(2);
                        self.match_len_from(p, data, i, base, start, max_len)
                    };
                    match_cache.record(dist, global_cur, l);
                    if l < 2 {
                        continue;
                    }
                    let mut next_reps = cur_reps;
                    for j in (1..=k).rev() {
                        next_reps[j] = next_reps[j - 1];
                    }
                    next_reps[0] = dist;
                    let count = if self.use_deep_key {
                        candidate_lengths_sparse(2, l, &mut lens)
                    } else {
                        candidate_lengths(2, l, &mut lens)
                    };
                    for &match_len in &lens[..count] {
                        let cost = cur_cost.saturating_add(
                            COST_NC + length_extra_bits(match_len as u32) + COST_RC,
                        );
                        let idx = (i + match_len) & PARSE_MASK;
                        if cost < cost_ring[idx] {
                            cost_ring[idx] = cost;
                            reps_ring[idx] = next_reps;
                            choice_ring[idx] = Choice {
                                kind: 1,
                                k: k as u8,
                                len: match_len as u16,
                                dist,
                            };
                        }
                    }
                }
            }

            if max_len >= 4 && i + 4 <= len {
                let key = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                if self.use_deep_key {
                    // Short matches (typically 4..7 bytes) come from the small
                    // exact 4-byte table with its two most recent candidates.
                    let mut short_cands = self.short_candidates(key);
                    if short_cands[0] != u32::MAX
                        && short_cands[1] != u32::MAX
                        && short_cands[0] < short_cands[1]
                    {
                        short_cands.swap(0, 1);
                    }
                    let mut short_covered = 0usize;
                    for cand in short_cands {
                        if cand == u32::MAX {
                            continue;
                        }
                        let pp = cand as usize;
                        if pp >= global_cur {
                            continue;
                        }
                        let dist = global_cur - pp;
                        if dist > self.dict_size {
                            continue;
                        }
                        let l = self.match_len_from(pp, data, i, base, 4, max_len);
                        if l < 4 || l <= short_covered {
                            continue;
                        }
                        let dist32 = dist as u32;
                        let min_len = 2 + distance_adjust(dist32) as usize;
                        let lo = (short_covered + 1).max(min_len).max(4);
                        if lo <= l {
                            relax_new_match(
                                cur_cost,
                                cur_reps,
                                i,
                                dist32,
                                l,
                                lo,
                                &mut cost_ring,
                                &mut reps_ring,
                                &mut choice_ring,
                                &mut lens,
                                true,
                            );
                        }
                        short_covered = l;
                    }
                    if max_len >= 8 && i + 8 <= len {
                        let key_hi = u32::from_le_bytes(data[i + 4..i + 8].try_into().unwrap());
                        let tag8 = hash_key8(key, key_hi);
                        // Mid matches (8..15 bytes) use the small 8-byte-key
                        // table with its two most recent candidates.
                        let mut mid_cands = self.mid_candidates(tag8);
                        if mid_cands[0] != u32::MAX
                            && mid_cands[1] != u32::MAX
                            && mid_cands[0] < mid_cands[1]
                        {
                            mid_cands.swap(0, 1);
                        }
                        let mut mid_covered = 0usize;
                        for cand in mid_cands {
                            if cand == u32::MAX {
                                continue;
                            }
                            let pp = cand as usize;
                            if pp >= global_cur {
                                continue;
                            }
                            let dist = global_cur - pp;
                            if dist > self.dict_size {
                                continue;
                            }
                            if self.history_key4(pp, data, base) != key
                                || self.history_key4(pp + 4, data, base) != key_hi
                            {
                                continue;
                            }
                            let l = self.match_len_from(pp, data, i, base, 8, max_len);
                            if l < 8 || l <= mid_covered {
                                continue;
                            }
                            let dist32 = dist as u32;
                            let min_len = 2 + distance_adjust(dist32) as usize;
                            let lo = (mid_covered + 1).max(min_len).max(4);
                            if lo <= l {
                                relax_new_match(
                                    cur_cost,
                                    cur_reps,
                                    i,
                                    dist32,
                                    l,
                                    lo,
                                    &mut cost_ring,
                                    &mut reps_ring,
                                    &mut choice_ring,
                                    &mut lens,
                                    true,
                                );
                            }
                            mid_covered = l;
                        }
                        // Long matches (16+ bytes) traverse the deep 16-byte-key
                        // chain, which is much shorter than a 4-byte chain.
                        if max_len >= 16 && i + 16 <= len {
                            let key4_2 =
                                u32::from_le_bytes(data[i + 8..i + 12].try_into().unwrap());
                            let key4_3 =
                                u32::from_le_bytes(data[i + 12..i + 16].try_into().unwrap());
                            let tag8b = hash_key8(key4_2, key4_3);
                            let tag16 = hash_key8(tag8, tag8b);
                            let mut p = self.deep_table_head(tag16);
                            let mut checked = 0usize;
                            let mut covered = 0usize;
                            while p != u32::MAX && checked < max_chain {
                                if covered >= max_len {
                                    break;
                                }
                                let pp = p as usize;
                                let dist = global_cur - pp;
                                if dist > self.dict_size {
                                    break;
                                }
                                checked += 1;
                                if self.history_key4(pp, data, base) != key
                                    || self.history_key4(pp + 4, data, base) != key_hi
                                    || self.history_key4(pp + 8, data, base) != key4_2
                                    || self.history_key4(pp + 12, data, base) != key4_3
                                {
                                    p = self.prev_pos(pp);
                                    continue;
                                }
                                let dist32 = dist as u32;
                                let cached = match_cache.lower_bound(dist32, global_cur);
                                if cached > 0 {}
                                let can_beat = if covered >= 16 && cached <= covered {
                                    self.history_byte(pp + covered, data, base) == data[i + covered]
                                } else {
                                    true
                                };
                                if can_beat {
                                    let l = if cached >= max_len {
                                        max_len
                                    } else {
                                        let start = cached.max(16);
                                        let r =
                                            self.match_len_from(pp, data, i, base, start, max_len);
                                        r
                                    };
                                    match_cache.record(dist32, global_cur, l);
                                    if l > covered {
                                        let min_len = 2 + distance_adjust(dist32) as usize;
                                        let lo = (covered + 1).max(min_len);
                                        if lo <= l {
                                            relax_new_match(
                                                cur_cost,
                                                cur_reps,
                                                i,
                                                dist32,
                                                l,
                                                lo,
                                                &mut cost_ring,
                                                &mut reps_ring,
                                                &mut choice_ring,
                                                &mut lens,
                                                true,
                                            );
                                        }
                                        covered = l;
                                    }
                                    if l >= max_len {
                                        break;
                                    }
                                }
                                if covered >= self.effort.nice_len
                                    || (checked >= self.effort.soft_depth && covered >= 8)
                                {
                                    break;
                                }
                                p = self.prev_pos(pp);
                            }
                        }
                    }
                } else {
                    let mut p = if self.use_key_table {
                        self.table_head(key)
                    } else {
                        let h = hash4_u32(key);
                        if self.table_gen[h] == self.current_gen {
                            self.head[h]
                        } else {
                            u32::MAX
                        }
                    };
                    let mut checked = 0usize;
                    let mut covered = 0usize;
                    while p != u32::MAX && checked < max_chain {
                        if covered >= max_len {
                            break;
                        }
                        let pp = p as usize;
                        let dist = global_cur - pp;
                        if dist > self.dict_size {
                            break;
                        }
                        checked += 1;
                        if !self.use_key_table && self.history_key4(pp, data, base) != key {
                            p = self.prev_pos(pp);
                            continue;
                        }
                        let dist32 = dist as u32;
                        let cached = match_cache.lower_bound(dist32, global_cur);
                        let can_beat = if covered >= 4 && cached <= covered {
                            self.history_byte(pp + covered, data, base) == data[i + covered]
                        } else {
                            true
                        };
                        if can_beat {
                            let l = if cached >= max_len {
                                max_len
                            } else {
                                let start = cached.max(4);
                                let r = self.match_len_from(pp, data, i, base, start, max_len);
                                r
                            };
                            match_cache.record(dist32, global_cur, l);
                            if l > covered {
                                let min_len = 2 + distance_adjust(dist32) as usize;
                                let lo = (covered + 1).max(min_len);
                                if lo <= l {
                                    relax_new_match(
                                        cur_cost,
                                        cur_reps,
                                        i,
                                        dist32,
                                        l,
                                        lo,
                                        &mut cost_ring,
                                        &mut reps_ring,
                                        &mut choice_ring,
                                        &mut lens,
                                        false,
                                    );
                                }
                                covered = l;
                            }
                            if l >= max_len {
                                break;
                            }
                        }
                        if covered >= self.effort.nice_len
                            || (checked >= self.effort.soft_depth && covered >= 8)
                        {
                            break;
                        }
                        p = self.prev_pos(pp);
                    }
                }
            }

            self.insert_pos(global_cur, data, base);
        }

        let final_slot = len & PARSE_MASK;
        choices.push(choice_ring[final_slot]);
        self.rep = reps_ring[final_slot];
        if let Some(cb) = progress {
            if last_progress != len {
                cb(len as u64);
            }
        }

        let mut path_bits = vec![0u8; (len + 8) / 8];
        let mut pos = len;
        while pos > 0 {
            let choice = choices.get(pos - 1);
            path_bits[pos >> 3] |= 1u8 << (pos & 7);
            match choice.kind {
                0 => pos -= 1,
                1 | 2 => {
                    let match_len = choice.len as usize;
                    debug_assert!(match_len >= 2 && match_len <= pos);
                    pos -= match_len;
                }
                _ => unreachable!("invalid parser choice"),
            }
        }
        for pos in 1..=len {
            if path_bits[pos >> 3] & (1u8 << (pos & 7)) == 0 {
                continue;
            }
            let choice = choices.get(pos - 1);
            let sym = match choice.kind {
                0 => Sym::Lit(choice.k),
                1 => Sym::MatchRep {
                    k: choice.k,
                    len: choice.len as u32,
                },
                2 => Sym::MatchNew {
                    len: choice.len as u32,
                    dist: choice.dist,
                },
                _ => unreachable!("invalid parser choice"),
            };
            sink.emit(sym);
        }
        self.last_len = 0;
        let _ = self.last_len;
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
        let (transformed, records) =
            apply_encoder_filters_for_method(data, filter_opts, self.effort.method)?;
        let data: &[u8] = transformed.as_ref();
        let base = self.history_len;
        let mut sink = SymbolSink::new(&records);
        if self.effort.lazy {
            self.parse_lazy(data, base, &mut sink, progress);
        } else {
            self.parse_optimal(data, base, &mut sink, progress);
        }
        let encoded = sink.finish();
        if self.undo.is_some() {
            let start_off = data.len().saturating_sub(self.ring_size);
            self.pending_history = Some((base + start_off, data[start_off..].to_vec()));
        } else {
            self.commit_history(base, data);
        }
        Ok(encoded)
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
    fn adaptive_huffman_lengths_are_bounded_and_valid() {
        let mut freqs = vec![0u64; 300];
        let (mut a, mut b) = (1u64, 1u64);
        for f in freqs.iter_mut() {
            *f = a;
            let next = a.saturating_add(b);
            a = b;
            b = next;
        }
        let lengths = build_code_lengths(&freqs, MAX_CODE_LEN);
        assert!(lengths.iter().all(|&l| l > 0 && l as usize <= MAX_CODE_LEN));
        let table = crate::codec::rar5::huffman::HuffmanCode::from_lengths(&lengths).unwrap();
        assert!(!table.is_empty());

        let lengths = build_code_lengths(&[1000, 1, 1, 1], MAX_CODE_LEN);
        assert_eq!(lengths[0], 1);
        assert!(lengths[1] > lengths[0]);
        let codes = canonical_codes(&lengths);
        assert_eq!(codes[0], 0);
    }

    #[test]
    fn roundtrip_multi_block_uses_new_tables_per_block() {
        let mut data = Vec::with_capacity(600_000);
        let mut x = 0x1234_5678u32;
        for _ in 0..600_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            data.push((x >> 24) as u8);
        }
        let mut enc = LzEncoder::new();
        let packed = enc.encode(&data, false);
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
        assert!(stats.blocks > 1, "blocks={}", stats.blocks);
    }

    #[test]
    fn method_efforts_vary_and_roundtrip() {
        let e1 = Effort::from_method(1);
        let e3 = Effort::from_method(3);
        let e4 = Effort::from_method(4);
        let e5 = Effort::from_method(5);
        assert!(e1.lazy && e3.lazy);
        assert!(!e4.lazy && !e5.lazy);
        assert!(e1.hash_depth < e3.hash_depth);
        assert!(e3.hash_depth < e4.hash_depth);
        assert!(e4.hash_depth < e5.hash_depth);
        assert!(e5.hash_depth >= HASH_DEPTH);

        let text: Vec<u8> = (0..3000)
            .flat_map(|i| format!("record {i}: repeated repeated value {}\n", i % 17).into_bytes())
            .collect();
        for method in 1..=5u8 {
            let mut enc = LzEncoder::with_dictionary_and_method(DICT_SIZE, method);
            let packed = enc.encode(&text, false);
            let mut dec = Rar5Unpacker::new();
            let out = dec
                .decode_file(
                    &packed,
                    Some(text.len() as u64),
                    false,
                    AlgorithmVersion::Unpack50,
                    DICT_SIZE as u64,
                )
                .unwrap();
            assert_eq!(out, text, "method m{method}");
        }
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

    #[test]
    fn precomputed_length_and_distance_slots_match_reference() {
        fn ref_length_slot(len: u32) -> (u32, u32, u32) {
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
            unreachable!()
        }
        fn ref_distance_slot(dist: u32) -> (u32, u32, u32, u32) {
            if dist <= 4 {
                return (dist - 1, 0, 0, 0);
            }
            for d in 4..64u32 {
                let bits = d / 2 - 1;
                let base = 1 + ((2 | (d & 1)) << bits);
                let range = 1u32 << bits;
                let end = base as u64 + range as u64;
                if dist >= base && (dist as u64) < end {
                    let extra = dist - base;
                    if bits <= 3 {
                        return (d, bits, extra, 0);
                    } else {
                        return (d, bits, extra >> 4, extra & 15);
                    }
                }
            }
            unreachable!()
        }
        for len in 2..=MAX_MATCH as u32 {
            assert_eq!(length_slot(len), ref_length_slot(len), "len={len}");
        }
        for dist in 1..=200_000u32 {
            assert_eq!(distance_slot(dist), ref_distance_slot(dist), "dist={dist}");
        }
        let mut x = 0x1234_5678u32;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let dist = x.max(1);
            assert_eq!(distance_slot(dist), ref_distance_slot(dist), "dist={dist}");
        }
        for &dist in &[
            262_144u32,
            262_145,
            1 << 20,
            (1 << 30) - 1,
            1 << 30,
            2_147_483_648,
            u32::MAX,
        ] {
            assert_eq!(distance_slot(dist), ref_distance_slot(dist), "dist={dist}");
        }
    }

    #[test]
    fn ring_buffer_wraps_and_undo_restores_large_solid_state() {
        let dict = MIN_DICT_SIZE;
        let make_text = |seed: u32, len: usize| -> Vec<u8> {
            let mut out = Vec::with_capacity(len);
            let mut x = seed;
            while out.len() < len {
                x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                let line = format!(
                    "record {}: shared solid dictionary text {} {}\n",
                    out.len(),
                    (x >> 16) % 97,
                    (x >> 8) % 251
                );
                out.extend_from_slice(line.as_bytes());
            }
            out.truncate(len);
            out
        };
        let a = make_text(1, dict as usize * 2 + 12_345);
        let b = make_text(2, dict as usize + 7_777);
        let mut random = Vec::with_capacity(dict as usize + 11_111);
        let mut x = 0x1234_5678u32;
        for _ in 0..(dict as usize + 11_111) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            random.push((x >> 24) as u8);
        }

        // Référence : a puis b en continu.
        let mut ref_enc = LzEncoder::with_dictionary_and_method(dict, 3);
        let pa = ref_enc.encode(&a, false);
        let pb_ref = ref_enc.encode(&b, true);
        assert!(ref_enc.history.len() <= ref_enc.ring_size);
        assert!(ref_enc.prev.len() <= ref_enc.ring_size);
        assert_eq!(ref_enc.history_len, a.len() + b.len());

        // Même chaîne, avec un fichier incompressible annulé au milieu.
        let mut enc = LzEncoder::with_dictionary_and_method(dict, 3);
        let pa2 = enc.encode(&a, false);
        assert_eq!(pa, pa2);
        enc.begin_undo();
        let _ = enc.encode(&random, true);
        enc.rollback_undo();
        assert_eq!(enc.history_len, a.len());
        assert!(enc.history.len() <= enc.ring_size);
        assert!(enc.prev.len() <= enc.ring_size);
        enc.begin_undo();
        let pb_after = enc.encode(&b, true);
        enc.commit_undo();
        assert_eq!(enc.history_len, a.len() + b.len());
        assert_eq!(pb_ref, pb_after);

        let mut dec = Rar5Unpacker::new();
        let oa = dec
            .decode_file(
                &pa,
                Some(a.len() as u64),
                false,
                AlgorithmVersion::Unpack50,
                dict as u64,
            )
            .unwrap();
        let ob = dec
            .decode_file(
                &pb_after,
                Some(b.len() as u64),
                true,
                AlgorithmVersion::Unpack50,
                dict as u64,
            )
            .unwrap();
        assert_eq!(oa, a);
        assert_eq!(ob, b);
    }
}
