//! RAR5 LZ + adaptive-Huffman encoder (Unpack50-compatible stream).
//!
//! Each block builds canonical Huffman tables from the actual symbol
//! frequencies of that block (NC: 306 symbols, DC: 64 symbols, LDC: 16
//! symbols, RC: 44 symbols, code lengths limited to 15 bits) and uses a
//! hash-chain LZ77 matcher with the four repeated distances and
//! length/distance slot encodings of the RAR5 format.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Barrier;

use crate::codec::bitwriter::BitWriter;
use crate::codec::rar5::filter::{FilterKind, FilterRecord};
use crate::encode::filter::{apply_encoder_filters_for_method, kind_code, EncoderFilterOptions};
use crate::error::Result;
use crate::profile::{prof_elapsed_ns, prof_now, ProfileStats};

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
const PARSE_CHUNK_SIZE: usize = 128 * 1024;
const MAX_PARALLEL_CHUNKS: usize = 8;
const BLOCK_BITS_LIMIT: usize = 1 << 20; // 128 KiB per block
                                         // Static bit-cost model used by the optimal parser. Costs are in bits.
const COST_INF: u32 = u32::MAX / 4;
const COST_LITERAL: u32 = 8;
const COST_NC: u32 = 7;
const COST_DC: u32 = 5;
const COST_LDC: u32 = 4;
const COST_RC: u32 = 5;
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

const fn build_dist_cost_table() -> [u32; 32] {
    let mut table = [0u32; 32];
    let mut bits = 0usize;
    while bits < 32 {
        table[bits] = if bits <= 3 {
            bits as u32
        } else {
            (bits - 4) as u32 + COST_LDC
        };
        bits += 1;
    }
    table
}

const DIST_COST_BY_BITS: [u32; 32] = build_dist_cost_table();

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

fn encode_block(bw: &mut BitWriter, block: &[Sym], prof: &mut ProfileStats) {
    let t_counts = prof_now();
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
    prof.add_huffman_counts_ns(prof_elapsed_ns(t_counts));
    prof.record_block(block.len() as u64, &nc_freqs);
    let t_tables = prof_now();
    let nc = EncoderTable::from_freqs(&nc_freqs);
    let dc = EncoderTable::from_freqs(&dc_freqs);
    let ldc = EncoderTable::from_freqs(&ldc_freqs);
    let rc = EncoderTable::from_freqs(&rc_freqs);
    write_tables(bw, &nc, &dc, &ldc, &rc);
    prof.add_huffman_tables_ns(prof_elapsed_ns(t_tables));
    let t_symbols = prof_now();
    for &sym in block {
        encode_symbol_adaptive(bw, &nc, &dc, &ldc, &rc, sym);
    }
    prof.add_huffman_symbols_ns(prof_elapsed_ns(t_symbols));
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
fn length_extra_bits(len: u32) -> u32 {
    let idx = len as usize;
    if len >= 2 && idx <= MAX_MATCH {
        LEN_SLOT_TABLE[idx].extra_bits as u32
    } else {
        length_slot(len).1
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
fn match_new_cost(len: u32, dist: u32) -> u32 {
    let base_len = len - distance_adjust(dist);
    let length_bits = length_extra_bits(base_len);
    let dist_bits = distance_bits(dist) as usize;
    COST_NC + length_bits + COST_DC + DIST_COST_BY_BITS[dist_bits]
}

#[inline(always)]
fn match_rep_cost(len: u32) -> u32 {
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
    if hi - lo < 2 {
        let mut n = 0usize;
        let mut len = lo;
        while len <= hi {
            out[n] = len;
            n += 1;
            len += 1;
        }
        n
    } else {
        out[0] = hi - 1;
        out[1] = hi;
        2
    }
}

#[inline(always)]
fn candidate_lengths_rep(lo: usize, hi: usize, out: &mut [usize]) -> usize {
    if lo > hi {
        return 0;
    }
    out[0] = hi;
    1
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn relax_new_match(
    cur_cost: u32,
    cur_reps: [u32; 4],
    i: usize,
    dist32: u32,
    l: usize,
    min_lo: usize,
    costs: &mut [u32],
    reps: &mut [[u32; 4]],
    choices: &mut [Choice],
    lens: &mut [usize],
    sparse: bool,
    prof: &mut ProfileStats,
) {
    let adjust = distance_adjust(dist32) as usize;
    let lo = min_lo.max(2 + adjust);
    if lo > l {
        return;
    }
    prof.inc_relax_call();
    let next_reps = [dist32, cur_reps[0], cur_reps[1], cur_reps[2]];
    let dbits = distance_bits(dist32);
    let dist_cost = if dbits <= 3 {
        dbits
    } else {
        (dbits - 4) + COST_LDC
    };
    let count = if sparse {
        candidate_lengths_sparse(lo, l, lens)
    } else {
        candidate_lengths(lo, l, lens)
    };
    let base_cost = cur_cost.saturating_add(COST_NC + COST_DC + dist_cost);
    for &match_len in &lens[..count] {
        prof.inc_relax_iteration();
        let length_bits = LEN_SLOT_TABLE[match_len - adjust].extra_bits as u32;
        let cost = base_cost.saturating_add(length_bits);
        let idx = i + match_len;
        if cost < costs[idx] {
            costs[idx] = cost;
            reps[idx] = next_reps;
            choices[idx] = Choice {
                kind: 2,
                k: 0,
                len: match_len as u16,
                dist: dist32,
            };
            prof.inc_relax_update();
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

/// Per-worker DP buffers for the deep-key optimal parser.
#[derive(Default)]
struct DpScratch {
    costs: Vec<u32>,
    reps: Vec<[u32; 4]>,
    choices: Vec<Choice>,
    path_bits: Vec<u8>,
    tokens: Vec<Sym>,
}

#[inline(always)]
fn pack_pair(a: u32, b: u32) -> u64 {
    (a as u64) | ((b as u64) << 32)
}

#[inline(always)]
fn unpack_pair(v: u64) -> [u32; 2] {
    [v as u32, (v >> 32) as u32]
}

const PACK_PAIR_MAX: u64 = (u32::MAX as u64) | ((u32::MAX as u64) << 32);

/// Precomputed candidate arrays for one batch of deep-key chunks. Atomics
/// allow the bucket-partitioned precompute workers to fill disjoint entries
/// concurrently without unsafe code (relaxed ordering is sufficient: each
/// index has a single writer, and join/barriers provide the ordering).
#[derive(Default)]
struct HintBuffer {
    short_cands: Vec<AtomicU64>,
    mid_cands: Vec<AtomicU64>,
    deep_heads: Vec<AtomicU32>,
    deep_links: Vec<AtomicU32>,
}

impl HintBuffer {
    fn ensure_len(&mut self, n: usize) {
        if self.short_cands.len() < n {
            self.short_cands
                .resize_with(n, || AtomicU64::new(PACK_PAIR_MAX));
            self.mid_cands
                .resize_with(n, || AtomicU64::new(PACK_PAIR_MAX));
            self.deep_heads
                .resize_with(n, || AtomicU32::new(u32::MAX));
            self.deep_links
                .resize_with(n, || AtomicU32::new(u32::MAX));
        }
    }
}

/// Shared bucket-index arrays for the bucket-partitioned parallel precompute.
#[derive(Default)]
struct PrecomputeScratch {
    short_buckets: Vec<AtomicU32>,
    mid_buckets: Vec<AtomicU32>,
    deep_buckets: Vec<AtomicU32>,
}

impl PrecomputeScratch {
    fn ensure_len(&mut self, n: usize) {
        if self.short_buckets.len() < n {
            self.short_buckets
                .resize_with(n, || AtomicU32::new(u32::MAX));
            self.mid_buckets
                .resize_with(n, || AtomicU32::new(u32::MAX));
            self.deep_buckets
                .resize_with(n, || AtomicU32::new(u32::MAX));
        }
    }
}

/// Reusable per-call scratch buffers for the chunked optimal parser.
#[derive(Default)]
struct ParseScratch {
    costs: Vec<u32>,
    reps: Vec<[u32; 4]>,
    choices: Vec<Choice>,
    path_bits: Vec<u8>,
    short_cands: Vec<[u32; 2]>,
    mid_cands: Vec<[u32; 2]>,
    deep_heads: Vec<u32>,
    deep_links: Vec<u32>,
    dp_pool: Vec<DpScratch>,
    hint_a: HintBuffer,
    hint_b: HintBuffer,
    pre: PrecomputeScratch,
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
    prof: ProfileStats,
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
            prof: ProfileStats::default(),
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
        let t_enc = prof_now();
        encode_block(&mut bw, &self.block, &mut self.prof);
        self.prof.add_huffman_ns(prof_elapsed_ns(t_enc));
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

    fn finish(mut self) -> (Vec<u8>, ProfileStats) {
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
            let t_enc = prof_now();
            encode_block(&mut bw, &[], &mut self.prof);
            self.prof.add_huffman_ns(prof_elapsed_ns(t_enc));
            let (data, used) = bw.finish();
            self.out
                .extend_from_slice(&build_block(data, used, true, true));
        } else {
            self.flush(true);
        }
        (self.out, self.prof)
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
    slots: [(u32, usize); 128],
}

impl MatchCache {
    fn new() -> Self {
        Self {
            slots: [(0, 0); 128],
        }
    }

    #[inline(always)]
    fn slot(dist: u32) -> usize {
        ((dist.wrapping_mul(0x9E37_79B1)) >> 25) as usize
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

/// One interleaved 2-way hash-table slot: head position, key/tag and
/// generation. Keeping the three words contiguous cuts the number of cache
/// lines touched by a table probe.
#[derive(Clone, Copy, Default)]
struct TableSlot {
    head: u32,
    key: u32,
    gen: u32,
}

/// Stateful LZ encoder. Keeps history/hash/repeated distances across solid files.
pub struct LzEncoder {
    /// Ring buffer of committed history bytes (absolute position & mask).
    history: Vec<u8>,
    head: Vec<TableSlot>,
    current_gen: u32,
    /// Ring buffer of previous positions in hash chains (absolute position & mask).
    prev: Vec<u32>,
    use_key_table: bool,
    use_deep_key: bool,
    short_tab: Vec<TableSlot>,
    mid_tab: Vec<TableSlot>,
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
    parse_scratch: ParseScratch,
    threads: usize,
    profile: ProfileStats,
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
    pub fn with_dictionary_method_and_key_table(dict_size: u32, method: u8) -> Self {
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
        let short_tab = if use_deep_key {
            vec![TableSlot::default(); SHORT_TABLE_SLOTS]
        } else {
            Vec::new()
        };
        let mid_tab = if use_deep_key {
            vec![TableSlot::default(); MID_TABLE_SLOTS]
        } else {
            Vec::new()
        };
        Self {
            history: Vec::new(),
            head: vec![TableSlot::default(); head_len],
            current_gen: 1,
            prev: Vec::new(),
            use_key_table,
            use_deep_key,
            short_tab,
            mid_tab,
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
            parse_scratch: ParseScratch::default(),
            threads: 1,
            profile: ProfileStats::default(),
        }
    }

    /// Configure the number of worker threads used inside a single file for
    /// the non-solid deep-key optimal parser (clamped to 1..=64).
    pub fn set_threads(&mut self, threads: usize) {
        self.threads = threads.clamp(1, 64);
    }

    /// Number of worker threads configured for intra-file parsing.
    pub fn threads(&self) -> usize {
        self.threads
    }

    /// Snapshot of accumulated encoder profiling counters (zeros unless built
    /// with the `profile` Cargo feature enabled).
    pub fn profile(&self) -> ProfileStats {
        self.profile.clone()
    }

    /// Take and reset the accumulated encoder profiling counters.
    pub fn take_profile(&mut self) -> ProfileStats {
        std::mem::take(&mut self.profile)
    }

    pub fn dictionary_size(&self) -> u32 {
        self.dict_size as u32
    }

    pub fn reset(&mut self) {
        self.history_len = 0;
        self.current_gen = self.current_gen.wrapping_add(1);
        if self.current_gen == 0 {
            self.head.fill(TableSlot::default());
            self.short_tab.fill(TableSlot::default());
            self.mid_tab.fill(TableSlot::default());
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
            let slot = &mut self.head[bucket as usize];
            slot.head = old_head;
            slot.gen = old_gen;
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
    fn history_key2_eq(&self, abs: usize, data: &[u8], base: usize, key: u16) -> bool {
        if abs >= base {
            let off = abs - base;
            if off + 2 <= data.len() {
                return u16::from_le_bytes(data[off..off + 2].try_into().unwrap()) == key;
            }
        }
        self.history_byte(abs, data, base) == key as u8
            && self.history_byte(abs + 1, data, base) == (key >> 8) as u8
    }

    #[inline(always)]
    fn history_key8_eq(&self, abs: usize, data: &[u8], base: usize, key: u64) -> bool {
        if abs >= base {
            let off = abs - base;
            if off + 8 <= data.len() {
                return u64::from_le_bytes(data[off..off + 8].try_into().unwrap()) == key;
            }
        }
        let lo = self.history_key4(abs, data, base) as u64
            | ((self.history_key4(abs + 4, data, base) as u64) << 32);
        lo == key
    }

    #[inline(always)]
    fn history_key16_eq(&self, abs: usize, data: &[u8], base: usize, key: u128) -> bool {
        if abs >= base {
            let off = abs - base;
            if off + 16 <= data.len() {
                return u128::from_le_bytes(data[off..off + 16].try_into().unwrap()) == key;
            }
        }
        let lo = self.history_key4(abs, data, base) as u64
            | ((self.history_key4(abs + 4, data, base) as u64) << 32);
        let hi = self.history_key4(abs + 8, data, base) as u64
            | ((self.history_key4(abs + 12, data, base) as u64) << 32);
        ((lo as u128) | ((hi as u128) << 64)) == key
    }

    #[inline(always)]
    fn key_slot_matches(&self, slot: usize, key: u32) -> bool {
        let e = &self.head[slot];
        e.gen == self.current_gen && e.head != u32::MAX && e.key == key
    }

    #[inline(always)]
    fn key_slot_occupied(&self, slot: usize) -> bool {
        let e = &self.head[slot];
        e.gen == self.current_gen && e.head != u32::MAX
    }

    #[inline(always)]
    fn table_head(&self, key: u32) -> u32 {
        let base = key_bucket(key);
        if self.key_slot_matches(base, key) {
            self.head[base].head
        } else if self.key_slot_matches(base + 1, key) {
            self.head[base + 1].head
        } else {
            u32::MAX
        }
    }

    #[inline(always)]
    fn short_slot_matches(&self, slot: usize, key: u32) -> bool {
        let e = &self.short_tab[slot];
        e.gen == self.current_gen && e.head != u32::MAX && e.key == key
    }

    #[inline(always)]
    fn short_slot_occupied(&self, slot: usize) -> bool {
        let e = &self.short_tab[slot];
        e.gen == self.current_gen && e.head != u32::MAX
    }

    #[inline(always)]
    fn deep_slot_matches(&self, slot: usize, tag: u32) -> bool {
        let e = &self.head[slot];
        e.gen == self.current_gen && e.head != u32::MAX && e.key == tag
    }

    #[inline(always)]
    fn deep_slot_occupied(&self, slot: usize) -> bool {
        let e = &self.head[slot];
        e.gen == self.current_gen && e.head != u32::MAX
    }

    #[inline(always)]
    fn mid_slot_matches(&self, slot: usize, key: u32) -> bool {
        let e = &self.mid_tab[slot];
        e.gen == self.current_gen && e.head != u32::MAX && e.key == key
    }

    #[inline(always)]
    fn mid_slot_occupied(&self, slot: usize) -> bool {
        let e = &self.mid_tab[slot];
        e.gen == self.current_gen && e.head != u32::MAX
    }

    /// Insert a position into the short/mid/deep tables and return the
    /// previous head of its deep-key chain when the position reaches the deep
    /// table (offsets with at least 16 bytes available).
    fn insert_pos_deep_hint(&mut self, pos: usize, off: usize, data: &[u8]) -> Option<u32> {
        let key4 = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let sbase = short_key_bucket(key4);
        let sslot = if self.short_slot_matches(sbase, key4) {
            sbase
        } else if self.short_slot_matches(sbase + 1, key4) {
            sbase + 1
        } else if !self.short_slot_occupied(sbase) {
            sbase
        } else if !self.short_slot_occupied(sbase + 1) {
            sbase + 1
        } else if self.short_tab[sbase].head <= self.short_tab[sbase + 1].head {
            sbase
        } else {
            sbase + 1
        };
        self.short_tab[sslot] = TableSlot {
            head: pos as u32,
            key: key4,
            gen: self.current_gen,
        };
        if off + 8 > data.len() {
            return None;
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
        } else if self.mid_tab[mbase].head <= self.mid_tab[mbase + 1].head {
            mbase
        } else {
            mbase + 1
        };
        self.mid_tab[mslot] = TableSlot {
            head: pos as u32,
            key: tag8,
            gen: self.current_gen,
        };
        if off + 16 > data.len() {
            return None;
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
        } else if self.head[base].head <= self.head[base + 1].head {
            base
        } else {
            base + 1
        };
        let old_head = if self.deep_slot_matches(slot, tag16) {
            self.head[slot].head
        } else {
            u32::MAX
        };
        self.head[slot] = TableSlot {
            head: pos as u32,
            key: tag16,
            gen: self.current_gen,
        };
        Some(old_head)
    }

    fn insert_pos_deep(&mut self, pos: usize, off: usize, data: &[u8]) {
        if let Some(old_head) = self.insert_pos_deep_hint(pos, off, data) {
            let pslot = pos & self.mask;
            if pslot >= self.prev.len() {
                self.prev.resize(pslot + 1, u32::MAX);
            }
            self.prev[pslot] = old_head;
        }
    }

    /// Linear pre-pass over one DP batch for the non-solid deep-key matcher:
    /// records all short/mid/deep candidates for each position and updates the
    /// persistent hash tables once per position. Takes the tables explicitly
    /// so the caller can run it concurrently with chunk parsing (workers only
    /// read hints/history/prev, never these tables).
    #[allow(clippy::too_many_arguments)]
    fn precompute_deep_tables(
        head: &mut [TableSlot],
        short_tab: &mut [TableSlot],
        mid_tab: &mut [TableSlot],
        current_gen: u32,
        data: &[u8],
        base: usize,
        chunk_start: usize,
        chunk_len: usize,
        hints: &HintBuffer,
        prof: &mut ProfileStats,
    ) {
        for i in 0..chunk_len {
            let off = chunk_start + i;
            let pos = base + off;
            let mut short = [u32::MAX; 2];
            let mut mid = [u32::MAX; 2];
            let mut deep = u32::MAX;
            let mut link = u32::MAX;
            if off + 4 <= data.len() {
                let can_insert = pos < u32::MAX as usize;
                let key4 = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
                if can_insert {
                    prof.inc_hash_insert();
                }

                let sbase = short_key_bucket(key4);
                let s0e = &short_tab[sbase];
                let s1e = &short_tab[sbase + 1];
                let s0 =
                    s0e.gen == current_gen && s0e.head != u32::MAX && s0e.key == key4;
                let s1 =
                    s1e.gen == current_gen && s1e.head != u32::MAX && s1e.key == key4;
                if s0 {
                    short[0] = s0e.head;
                }
                if s1 {
                    if short[0] == u32::MAX {
                        short[0] = s1e.head;
                    } else {
                        short[1] = s1e.head;
                    }
                }
                if can_insert {
                    let s0_occ =
                        s0e.gen == current_gen && s0e.head != u32::MAX;
                    let s1_occ =
                        s1e.gen == current_gen && s1e.head != u32::MAX;
                    let sslot = if s0 {
                        sbase
                    } else if s1 {
                        sbase + 1
                    } else if !s0_occ {
                        sbase
                    } else if !s1_occ {
                        sbase + 1
                    } else if s0e.head <= s1e.head {
                        sbase
                    } else {
                        sbase + 1
                    };
                    short_tab[sslot] = TableSlot {
                        head: pos as u32,
                        key: key4,
                        gen: current_gen,
                    };
                }

                if off + 8 <= data.len() {
                    let key4_hi =
                        u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
                    let tag8 = hash_key8(key4, key4_hi);
                    let mbase = mid_key_bucket(tag8);
                    let m0e = &mid_tab[mbase];
                    let m1e = &mid_tab[mbase + 1];
                    let m0 =
                        m0e.gen == current_gen && m0e.head != u32::MAX && m0e.key == tag8;
                    let m1 =
                        m1e.gen == current_gen && m1e.head != u32::MAX && m1e.key == tag8;
                    if m0 {
                        mid[0] = m0e.head;
                    }
                    if m1 {
                        if mid[0] == u32::MAX {
                            mid[0] = m1e.head;
                        } else {
                            mid[1] = m1e.head;
                        }
                    }
                    if can_insert {
                        let m0_occ =
                            m0e.gen == current_gen && m0e.head != u32::MAX;
                        let m1_occ =
                            m1e.gen == current_gen && m1e.head != u32::MAX;
                        let mslot = if m0 {
                            mbase
                        } else if m1 {
                            mbase + 1
                        } else if !m0_occ {
                            mbase
                        } else if !m1_occ {
                            mbase + 1
                        } else if m0e.head <= m1e.head {
                            mbase
                        } else {
                            mbase + 1
                        };
                        mid_tab[mslot] = TableSlot {
                            head: pos as u32,
                            key: tag8,
                            gen: current_gen,
                        };
                    }

                    if off + 16 <= data.len() {
                        let key4_2 =
                            u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
                        let key4_3 =
                            u32::from_le_bytes(data[off + 12..off + 16].try_into().unwrap());
                        let tag8b = hash_key8(key4_2, key4_3);
                        let tag16 = hash_key8(tag8, tag8b);
                        let dbase = long_key_bucket(tag16);
                        let d0e = &head[dbase];
                        let d1e = &head[dbase + 1];
                        let d0 =
                            d0e.gen == current_gen && d0e.head != u32::MAX && d0e.key == tag16;
                        let d1 =
                            d1e.gen == current_gen && d1e.head != u32::MAX && d1e.key == tag16;
                        if d0 {
                            deep = d0e.head;
                        } else if d1 {
                            deep = d1e.head;
                        }
                        if can_insert {
                            let d0_occ =
                                d0e.gen == current_gen && d0e.head != u32::MAX;
                            let d1_occ =
                                d1e.gen == current_gen && d1e.head != u32::MAX;
                            let dslot = if d0 {
                                dbase
                            } else if d1 {
                                dbase + 1
                            } else if !d0_occ {
                                dbase
                            } else if !d1_occ {
                                dbase + 1
                            } else if d0e.head <= d1e.head {
                                dbase
                            } else {
                                dbase + 1
                            };
                            if (dslot == dbase && d0) || (dslot == dbase + 1 && d1) {
                                link = if dslot == dbase {
                                    d0e.head
                                } else {
                                    d1e.head
                                };
                            }
                            head[dslot] = TableSlot {
                                head: pos as u32,
                                key: tag16,
                                gen: current_gen,
                            };
                        }
                    }
                }
            }
            hints.short_cands[i].store(pack_pair(short[0], short[1]), Ordering::Relaxed);
            hints.mid_cands[i].store(pack_pair(mid[0], mid[1]), Ordering::Relaxed);
            hints.deep_heads[i].store(deep, Ordering::Relaxed);
            hints.deep_links[i].store(link, Ordering::Relaxed);
        }
    }

    /// Bucket-partitioned parallel precompute: each worker owns a contiguous
    /// range of hash buckets for each table (so table updates are race-free
    /// and replay positions in order) and fills the candidate entries for its
    /// buckets. Bucket indices are computed in a first parallel phase.
    #[allow(clippy::too_many_arguments)]
    fn precompute_deep_tables_parallel(
        head: &mut [TableSlot],
        short_tab: &mut [TableSlot],
        mid_tab: &mut [TableSlot],
        current_gen: u32,
        data: &[u8],
        base: usize,
        chunk_start: usize,
        chunk_len: usize,
        hints: &HintBuffer,
        pre: &PrecomputeScratch,
        threads: usize,
        prof: &mut ProfileStats,
    ) {
        let n_threads = threads.min(4);
        if n_threads <= 1
            || chunk_len < 64 * 1024
            || head.len() < 8
            || short_tab.len() < 8
            || mid_tab.len() < 8
        {
            Self::precompute_deep_tables(
                head,
                short_tab,
                mid_tab,
                current_gen,
                data,
                base,
                chunk_start,
                chunk_len,
                hints,
                prof,
            );
            return;
        }

        // Count positions that would increment hash_inserts in the sequential
        // pre-pass: off + 4 <= data.len() and pos < u32::MAX.
        let off_lo = chunk_start;
        let off_hi = chunk_start + chunk_len;
        let valid_hi = off_hi
            .min(data.len().saturating_sub(3))
            .min((u32::MAX as usize).saturating_sub(base));
        if valid_hi > off_lo {
            prof.add_hash_insert((valid_hi - off_lo) as u64);
        }

        let short_buckets = short_tab.len() / 2;
        let mid_buckets = mid_tab.len() / 2;
        let deep_buckets = head.len() / 2;
        let barrier = Barrier::new(n_threads);

        std::thread::scope(|scope| {
            let mut short_rem = &mut *short_tab;
            let mut mid_rem = &mut *mid_tab;
            let mut deep_rem = &mut *head;
            for tid in 0..n_threads {
                let sb_start = tid * short_buckets / n_threads;
                let sb_end = (tid + 1) * short_buckets / n_threads;
                let mb_start = tid * mid_buckets / n_threads;
                let mb_end = (tid + 1) * mid_buckets / n_threads;
                let db_start = tid * deep_buckets / n_threads;
                let db_end = (tid + 1) * deep_buckets / n_threads;
                let (sc, sr) = short_rem.split_at_mut(2 * (sb_end - sb_start));
                short_rem = sr;
                let (mc, mr) = mid_rem.split_at_mut(2 * (mb_end - mb_start));
                mid_rem = mr;
                let (dc, dr) = deep_rem.split_at_mut(2 * (db_end - db_start));
                deep_rem = dr;
                let pos_lo = tid * chunk_len / n_threads;
                let pos_hi = (tid + 1) * chunk_len / n_threads;
                let barrier_ref = &barrier;
                scope.spawn(move || {
                    // Phase 1: compute bucket indices and initialise hints.
                    for i in pos_lo..pos_hi {
                        let off = chunk_start + i;
                        let mut sb = u32::MAX;
                        let mut mb = u32::MAX;
                        let mut db = u32::MAX;
                        if off + 4 <= data.len() {
                            let key4 =
                                u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
                            sb = (short_key_bucket(key4) >> 1) as u32;
                            if off + 8 <= data.len() {
                                let key_hi =
                                    u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
                                let tag8 = hash_key8(key4, key_hi);
                                mb = (mid_key_bucket(tag8) >> 1) as u32;
                                if off + 16 <= data.len() {
                                    let key4_2 = u32::from_le_bytes(
                                        data[off + 8..off + 12].try_into().unwrap(),
                                    );
                                    let key4_3 = u32::from_le_bytes(
                                        data[off + 12..off + 16].try_into().unwrap(),
                                    );
                                    let tag8b = hash_key8(key4_2, key4_3);
                                    let tag16 = hash_key8(tag8, tag8b);
                                    db = (long_key_bucket(tag16) >> 1) as u32;
                                }
                            }
                        }
                        pre.short_buckets[i].store(sb, Ordering::Release);
                        pre.mid_buckets[i].store(mb, Ordering::Release);
                        pre.deep_buckets[i].store(db, Ordering::Release);
                        hints.short_cands[i].store(PACK_PAIR_MAX, Ordering::Relaxed);
                        hints.mid_cands[i].store(PACK_PAIR_MAX, Ordering::Relaxed);
                        hints.deep_heads[i].store(u32::MAX, Ordering::Relaxed);
                        hints.deep_links[i].store(u32::MAX, Ordering::Relaxed);
                    }
                    barrier_ref.wait();

                    // Phase 2: replay positions in order for owned buckets.
                    for i in 0..chunk_len {
                        let off = chunk_start + i;
                        let pos = base + off;
                        let sb = pre.short_buckets[i].load(Ordering::Acquire) as usize;
                        let mb = pre.mid_buckets[i].load(Ordering::Acquire) as usize;
                        let db = pre.deep_buckets[i].load(Ordering::Acquire) as usize;
                        let own_s = sb != u32::MAX as usize && sb >= sb_start && sb < sb_end;
                        let own_m = mb != u32::MAX as usize && mb >= mb_start && mb < mb_end;
                        let own_d = db != u32::MAX as usize && db >= db_start && db < db_end;
                        if !own_s && !own_m && !own_d {
                            continue;
                        }
                        let can_insert = pos < u32::MAX as usize;
                        let key4 = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());

                        if own_s {
                            let lidx = (sb - sb_start) * 2;
                            let e0 = sc[lidx];
                            let e1 = sc[lidx + 1];
                            let s0 =
                                e0.gen == current_gen && e0.head != u32::MAX && e0.key == key4;
                            let s1 =
                                e1.gen == current_gen && e1.head != u32::MAX && e1.key == key4;
                            let mut c0 = u32::MAX;
                            let mut c1 = u32::MAX;
                            if s0 {
                                c0 = e0.head;
                            }
                            if s1 {
                                if c0 == u32::MAX {
                                    c0 = e1.head;
                                } else {
                                    c1 = e1.head;
                                }
                            }
                            hints.short_cands[i]
                                .store(pack_pair(c0, c1), Ordering::Relaxed);
                            if can_insert {
                                let s0_occ =
                                    e0.gen == current_gen && e0.head != u32::MAX;
                                let s1_occ =
                                    e1.gen == current_gen && e1.head != u32::MAX;
                                let slot_off = if s0 {
                                    0
                                } else if s1 {
                                    1
                                } else if !s0_occ {
                                    0
                                } else if !s1_occ {
                                    1
                                } else if e0.head <= e1.head {
                                    0
                                } else {
                                    1
                                };
                                sc[lidx + slot_off] = TableSlot {
                                    head: pos as u32,
                                    key: key4,
                                    gen: current_gen,
                                };
                            }
                        }

                        if own_m || own_d {
                            let key_hi =
                                u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
                            let tag8 = hash_key8(key4, key_hi);
                            if own_m {
                                let lidx = (mb - mb_start) * 2;
                                let e0 = mc[lidx];
                                let e1 = mc[lidx + 1];
                                let m0 =
                                    e0.gen == current_gen && e0.head != u32::MAX && e0.key == tag8;
                                let m1 =
                                    e1.gen == current_gen && e1.head != u32::MAX && e1.key == tag8;
                                let mut c0 = u32::MAX;
                                let mut c1 = u32::MAX;
                                if m0 {
                                    c0 = e0.head;
                                }
                                if m1 {
                                    if c0 == u32::MAX {
                                        c0 = e1.head;
                                    } else {
                                        c1 = e1.head;
                                    }
                                }
                                hints.mid_cands[i]
                                    .store(pack_pair(c0, c1), Ordering::Relaxed);
                                if can_insert {
                                    let m0_occ =
                                        e0.gen == current_gen && e0.head != u32::MAX;
                                    let m1_occ =
                                        e1.gen == current_gen && e1.head != u32::MAX;
                                    let slot_off = if m0 {
                                        0
                                    } else if m1 {
                                        1
                                    } else if !m0_occ {
                                        0
                                    } else if !m1_occ {
                                        1
                                    } else if e0.head <= e1.head {
                                        0
                                    } else {
                                        1
                                    };
                                    mc[lidx + slot_off] = TableSlot {
                                        head: pos as u32,
                                        key: tag8,
                                        gen: current_gen,
                                    };
                                }
                            }
                            if own_d {
                                let key4_2 = u32::from_le_bytes(
                                    data[off + 8..off + 12].try_into().unwrap(),
                                );
                                let key4_3 = u32::from_le_bytes(
                                    data[off + 12..off + 16].try_into().unwrap(),
                                );
                                let tag8b = hash_key8(key4_2, key4_3);
                                let tag16 = hash_key8(tag8, tag8b);
                                let lidx = (db - db_start) * 2;
                                let e0 = dc[lidx];
                                let e1 = dc[lidx + 1];
                                let d0 =
                                    e0.gen == current_gen && e0.head != u32::MAX && e0.key == tag16;
                                let d1 =
                                    e1.gen == current_gen && e1.head != u32::MAX && e1.key == tag16;
                                let deep = if d0 {
                                    e0.head
                                } else if d1 {
                                    e1.head
                                } else {
                                    u32::MAX
                                };
                                let mut link = u32::MAX;
                                if can_insert {
                                    let d0_occ =
                                        e0.gen == current_gen && e0.head != u32::MAX;
                                    let d1_occ =
                                        e1.gen == current_gen && e1.head != u32::MAX;
                                    let slot_off = if d0 {
                                        0
                                    } else if d1 {
                                        1
                                    } else if !d0_occ {
                                        0
                                    } else if !d1_occ {
                                        1
                                    } else if e0.head <= e1.head {
                                        0
                                    } else {
                                        1
                                    };
                                    if (slot_off == 0 && d0) || (slot_off == 1 && d1) {
                                        link = if slot_off == 0 { e0.head } else { e1.head };
                                    }
                                    dc[lidx + slot_off] = TableSlot {
                                        head: pos as u32,
                                        key: tag16,
                                        gen: current_gen,
                                    };
                                }
                                hints.deep_heads[i].store(deep, Ordering::Relaxed);
                                hints.deep_links[i].store(link, Ordering::Relaxed);
                            }
                        }
                    }
                });
            }
        });
    }

    /// Wrapper used by the sequential parser path.
    fn precompute_deep_hints(
        &mut self,
        data: &[u8],
        base: usize,
        chunk_start: usize,
        chunk_len: usize,
        scratch: &mut ParseScratch,
        prof: &mut ProfileStats,
    ) {
        Self::precompute_deep_tables(
            &mut self.head,
            &mut self.short_tab,
            &mut self.mid_tab,
            self.current_gen,
            data,
            base,
            chunk_start,
            chunk_len,
            &scratch.hint_a,
            prof,
        );
    }

    fn insert_pos(&mut self, pos: usize, data: &[u8], base: usize) {
        if pos < base {
            return;
        }
        let off = pos - base;
        if off + 4 > data.len() || pos >= u32::MAX as usize {
            return;
        }
        self.profile.inc_hash_insert();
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
            } else if self.head[base_slot].head <= self.head[base_slot + 1].head {
                base_slot
            } else {
                base_slot + 1
            };
            let old_head = if self.key_slot_matches(slot, key) {
                self.head[slot].head
            } else {
                u32::MAX
            };
            let pslot = pos & self.mask;
            if pslot >= self.prev.len() {
                self.prev.resize(pslot + 1, u32::MAX);
            }
            self.prev[pslot] = old_head;
            self.head[slot] = TableSlot {
                head: pos as u32,
                key,
                gen: self.current_gen,
            };
            return;
        }
        let h = hash4_u32(key);
        let old_gen = self.head[h].gen;
        let old_head = if old_gen == self.current_gen {
            self.head[h].head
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
        self.head[h].head = pos as u32;
        self.head[h].gen = self.current_gen;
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
        prof: &mut ProfileStats,
    ) -> Option<LazyToken> {
        let max_len = (data.len() - i).min(MAX_MATCH);
        let mut best: Option<LazyToken> = None;

        if max_len >= 2 {
            for k in 0..4usize {
                prof.inc_rep_check();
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
                prof.inc_match_len();
                let l = self.match_len_from(p, data, i, base, 2, max_len);
                if l < 2 {
                    continue;
                }
                prof.inc_rep_hit();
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
                let e = &self.head[h];
                if e.gen == self.current_gen {
                    e.head
                } else {
                    u32::MAX
                }
            };
            let mut checked = 0usize;
            let mut best_len = 0usize;
            let max_chain = effort.hash_depth.min(HASH_KEEP);
            while p != u32::MAX && checked < max_chain {
                prof.inc_chain_step();
                let pp = p as usize;
                let dist = global_cur - pp;
                if dist > self.dict_size {
                    break;
                }
                checked += 1;
                prof.inc_classic_candidate();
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
                prof.inc_match_len();
                let l = self.match_len_from(pp, data, i, base, 4, max_len);
                if l > best_len {
                    prof.inc_classic_hit();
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
        prof: &mut ProfileStats,
    ) {
        let len = data.len();
        prof.add_positions(len as u64);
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
            let mut token =
                self.best_lazy_token(data, cur, base + cur, base, reps, self.effort, prof);
            if let Some(b) = token {
                if b.len < self.effort.lazy_threshold && cur + 1 < len {
                    while inserted < cur + 1 {
                        self.insert_pos(base + inserted, data, base);
                        inserted += 1;
                    }
                    if let Some(next) = self.best_lazy_token(
                        data,
                        cur + 1,
                        base + cur + 1,
                        base,
                        reps,
                        self.effort,
                        prof,
                    )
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
                    prof.inc_parser_symbol();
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
                    prof.inc_parser_symbol();
                    sink.emit(Sym::MatchNew {
                        len: t.len as u32,
                        dist: t.dist,
                    });
                    cur += t.len;
                }
                _ => {
                    prof.inc_parser_symbol();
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

    /// Parse one chunk using the precomputed deep-key hints and produce its
    /// token list. Pure immutable access to the encoder tables; only `dp` and
    /// `prof` are mutated, so chunks can run in parallel.
    #[allow(clippy::too_many_arguments)]
    fn parse_deep_chunk_tokens(
        &self,
        data: &[u8],
        base: usize,
        chunk_start: usize,
        chunk_len: usize,
        batch_start_abs: usize,
        batch_end_abs: usize,
        short_cands: &[AtomicU64],
        mid_cands: &[AtomicU64],
        deep_heads: &[AtomicU32],
        deep_links: &[AtomicU32],
        hint_offset: usize,
        dp: &mut DpScratch,
        prof: &mut ProfileStats,
    ) -> [u32; 4] {
        if dp.costs.len() < chunk_len + 1 {
            dp.costs.resize(chunk_len + 1, COST_INF);
            dp.reps.resize(chunk_len + 1, [0u32; 4]);
            dp.choices.resize(chunk_len + 1, Choice::literal(0));
        }
        dp.costs[..=chunk_len].fill(COST_INF);
        dp.costs[0] = 0;
        // Deep-key chunks start with fresh repeated distances so that the
        // bitstream is identical whether chunks run sequentially or in
        // parallel.
        dp.reps[0] = [0u32; 4];
        let mut lens = [0usize; 8];
        let max_chain = self.effort.hash_depth.min(HASH_KEEP);
        let mut match_cache = MatchCache::new();
        prof.add_positions(chunk_len as u64);

        for i in 0..chunk_len {
            let abs_i = chunk_start + i;
            let hint_i = hint_offset + i;
            let cur_cost = dp.costs[i];
            let cur_reps = dp.reps[i];
            let global_cur = base + abs_i;

            let lit_cost = cur_cost.saturating_add(COST_LITERAL);
            let lit_idx = i + 1;
            if lit_cost < dp.costs[lit_idx] {
                dp.costs[lit_idx] = lit_cost;
                dp.reps[lit_idx] = cur_reps;
                dp.choices[lit_idx] = Choice::literal(data[abs_i]);
                prof.inc_literal_relax_update();
            }

            let max_len = (chunk_len - i).min(MAX_MATCH);

            if max_len >= 2 {
                for k in 0..4usize {
                    prof.inc_rep_check();
                    let dist = cur_reps[k];
                    if dist == 0
                        || dist as usize > self.dict_size
                        || dist as usize > global_cur
                    {
                        continue;
                    }
                    let p = global_cur - dist as usize;
                    let cur2 = u16::from_le_bytes([data[abs_i], data[abs_i + 1]]);
                    if !self.history_key2_eq(p, data, base, cur2) {
                        continue;
                    }
                    let cached = match_cache.lower_bound(dist, global_cur);
                    if cached > 0 {
                        prof.inc_cache_hit();
                    }
                    let l = if cached >= max_len {
                        max_len
                    } else {
                        let start = cached.max(2);
                        prof.inc_match_len();
                        self.match_len_from(p, data, abs_i, base, start, max_len)
                    };
                    match_cache.record(dist, global_cur, l);
                    if l < 2 {
                        continue;
                    }
                    prof.inc_rep_hit();
                    let mut next_reps = cur_reps;
                    for j in (1..=k).rev() {
                        next_reps[j] = next_reps[j - 1];
                    }
                    next_reps[0] = dist;
                    let count = candidate_lengths_rep(2, l, &mut lens);
                    for &match_len in &lens[..count] {
                        prof.inc_rep_relax_iteration();
                        let cost = cur_cost.saturating_add(
                            COST_NC + length_extra_bits(match_len as u32) + COST_RC,
                        );
                        let idx = i + match_len;
                        if cost < dp.costs[idx] {
                            dp.costs[idx] = cost;
                            dp.reps[idx] = next_reps;
                            dp.choices[idx] = Choice {
                                kind: 1,
                                k: k as u8,
                                len: match_len as u16,
                                dist,
                            };
                            prof.inc_rep_relax_update();
                        }
                    }
                }
            }

            if max_len >= 4 {
                let key = u32::from_le_bytes(data[abs_i..abs_i + 4].try_into().unwrap());
                let mut short_cands = unpack_pair(short_cands[hint_i].load(Ordering::Relaxed));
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
                    prof.inc_short_candidate();
                    prof.inc_match_len();
                    let l = self.match_len_from(pp, data, abs_i, base, 4, max_len);
                    if l < 4 || l <= short_covered {
                        continue;
                    }
                    prof.inc_short_hit();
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
                            &mut dp.costs,
                            &mut dp.reps,
                            &mut dp.choices,
                            &mut lens,
                            true,
                            prof,
                        );
                    }
                    short_covered = l;
                }
                if max_len >= 8 {
                    let key_hi = u32::from_le_bytes(
                        data[abs_i + 4..abs_i + 8].try_into().unwrap(),
                    );
                    let mut mid_cands = unpack_pair(mid_cands[hint_i].load(Ordering::Relaxed));
                    if mid_cands[0] != u32::MAX
                        && mid_cands[1] != u32::MAX
                        && mid_cands[0] < mid_cands[1]
                    {
                        mid_cands.swap(0, 1);
                    }
                    let mut mid_covered = 0usize;
                    let cur8 = key as u64 | ((key_hi as u64) << 32);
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
                        if !self.history_key8_eq(pp, data, base, cur8) {
                            continue;
                        }
                        prof.inc_mid_candidate();
                        prof.inc_match_len();
                        let l = self.match_len_from(pp, data, abs_i, base, 8, max_len);
                        if l < 8 || l <= mid_covered {
                            continue;
                        }
                        prof.inc_mid_hit();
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
                                &mut dp.costs,
                                &mut dp.reps,
                                &mut dp.choices,
                                &mut lens,
                                true,
                                prof,
                            );
                        }
                        mid_covered = l;
                    }
                    if max_len >= 16 {
                        let key4_2 = u32::from_le_bytes(
                            data[abs_i + 8..abs_i + 12].try_into().unwrap(),
                        );
                        let key4_3 = u32::from_le_bytes(
                            data[abs_i + 12..abs_i + 16].try_into().unwrap(),
                        );
                        let key16 = key as u128
                            | ((key_hi as u128) << 32)
                            | ((key4_2 as u128) << 64)
                            | ((key4_3 as u128) << 96);
                        let mut p = deep_heads[hint_i].load(Ordering::Relaxed);
                        let mut checked = 0usize;
                        let mut covered = 0usize;
                        while p != u32::MAX && checked < max_chain {
                            prof.inc_chain_step();
                            if covered >= max_len {
                                break;
                            }
                            let pp = p as usize;
                            let dist = global_cur - pp;
                            if dist > self.dict_size {
                                break;
                            }
                            checked += 1;
                            prof.inc_deep_candidate();
                            if !self.history_key16_eq(pp, data, base, key16) {
                                p = if pp >= batch_start_abs && pp < batch_end_abs {
                                    deep_links[pp - batch_start_abs].load(Ordering::Relaxed)
                                } else {
                                    self.prev_pos(pp)
                                };
                                continue;
                            }
                            let dist32 = dist as u32;
                            let cached = match_cache.lower_bound(dist32, global_cur);
                            if cached > 0 {
                                prof.inc_cache_hit();
                            }
                            let can_beat = if covered >= 16 && cached <= covered {
                                self.history_byte(pp + covered, data, base)
                                    == data[abs_i + covered]
                            } else {
                                true
                            };
                            if can_beat {
                                let l = if cached >= max_len {
                                    max_len
                                } else {
                                    let start = cached.max(16);
                                    prof.inc_match_len();
                                    self.match_len_from(pp, data, abs_i, base, start, max_len)
                                };
                                match_cache.record(dist32, global_cur, l);
                                if l > covered {
                                    prof.inc_deep_hit();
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
                                            &mut dp.costs,
                                            &mut dp.reps,
                                            &mut dp.choices,
                                            &mut lens,
                                            true,
                                            prof,
                                        );
                                    }
                                    covered = l;
                                }
                                if l >= max_len {
                                    break;
                                }
                            }
                            if covered >= 24 || (checked >= 16 && covered >= 8) {
                                break;
                            }
                            p = if pp >= batch_start_abs && pp < batch_end_abs {
                                deep_links[pp - batch_start_abs].load(Ordering::Relaxed)
                            } else {
                                self.prev_pos(pp)
                            };
                        }
                    }
                }
            }
        }

        let final_rep = dp.reps[chunk_len];
        let needed_bits = (chunk_len + 8) / 8;
        if dp.path_bits.len() < needed_bits {
            dp.path_bits.resize(needed_bits, 0);
        }
        dp.path_bits[..needed_bits].fill(0);
        let mut pos = chunk_len;
        while pos > 0 {
            let choice = dp.choices[pos];
            dp.path_bits[pos >> 3] |= 1u8 << (pos & 7);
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
        dp.tokens.clear();
        for pos in 1..=chunk_len {
            if dp.path_bits[pos >> 3] & (1u8 << (pos & 7)) == 0 {
                continue;
            }
            let choice = dp.choices[pos];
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
            prof.inc_parser_symbol();
            dp.tokens.push(sym);
        }
        final_rep
    }

    /// Chunked deep-key optimal parser.
    fn parse_optimal_deep(
        &mut self,
        data: &[u8],
        base: usize,
        sink: &mut SymbolSink<'_>,
        progress: Option<&dyn Fn(u64)>,
        prof: &mut ProfileStats,
    ) {
        let len = data.len();
        let threads = if self.threads > 1 && len > PARSE_CHUNK_SIZE {
            self.threads.min(MAX_PARALLEL_CHUNKS)
        } else {
            1
        };
        if threads <= 1 {
            self.parse_optimal_deep_sequential(data, base, sink, progress, prof);
        } else {
            self.parse_optimal_deep_pipelined(data, base, sink, progress, prof, threads);
        }
    }

    fn parse_optimal_deep_sequential(
        &mut self,
        data: &[u8],
        base: usize,
        sink: &mut SymbolSink<'_>,
        progress: Option<&dyn Fn(u64)>,
        prof: &mut ProfileStats,
    ) {
        let len = data.len();
        let mut scratch = std::mem::take(&mut self.parse_scratch);
        let mut chunk_start = 0usize;
        let mut last_progress = 0usize;
        while chunk_start < len {
            let chunk_len = (len - chunk_start).min(PARSE_CHUNK_SIZE);
            scratch.hint_a.ensure_len(chunk_len);
            if scratch.dp_pool.is_empty() {
                scratch.dp_pool.push(DpScratch::default());
            }
            let t_hints = prof_now();
            self.precompute_deep_hints(
                data,
                base,
                chunk_start,
                chunk_len,
                &mut scratch,
                prof,
            );
            prof.add_precompute_ns(prof_elapsed_ns(t_hints));

            let batch_start_abs = base + chunk_start;
            let batch_end_abs = batch_start_abs + chunk_len;
            let t_parse = prof_now();
            let ParseScratch {
                hint_a, dp_pool, ..
            } = &mut scratch;
            let mut wp = ProfileStats::default();
            let final_rep = self.parse_deep_chunk_tokens(
                data,
                base,
                chunk_start,
                chunk_len,
                batch_start_abs,
                batch_end_abs,
                &hint_a.short_cands,
                &hint_a.mid_cands,
                &hint_a.deep_heads,
                &hint_a.deep_links,
                0,
                &mut dp_pool[0],
                &mut wp,
            );
            prof.add_parse_loop_ns(prof_elapsed_ns(t_parse));

            let t_emit = prof_now();
            prof.merge(&wp);
            let tokens = &mut scratch.dp_pool[0].tokens;
            for &sym in tokens.iter() {
                sink.emit(sym);
            }
            tokens.clear();
            self.rep = final_rep;
            prof.add_parse_emit_ns(prof_elapsed_ns(t_emit));

            for i in 0..chunk_len {
                let off = chunk_start + i;
                let pos = base + off;
                if pos < u32::MAX as usize && off + 16 <= len {
                    let pslot = pos & self.mask;
                    if pslot >= self.prev.len() {
                        self.prev.resize(pslot + 1, u32::MAX);
                    }
                    self.prev[pslot] = scratch.hint_a.deep_links[i].load(Ordering::Relaxed);
                }
            }
            chunk_start += chunk_len;
            if let Some(cb) = progress {
                if chunk_start >= last_progress.saturating_add(65_536) {
                    last_progress = chunk_start;
                    cb(chunk_start as u64);
                }
            }
        }
        self.parse_scratch = scratch;
        if let Some(cb) = progress {
            if last_progress != len {
                cb(len as u64);
            }
        }
        self.last_len = 0;
    }

    fn parse_optimal_deep_pipelined(
        &mut self,
        data: &[u8],
        base: usize,
        sink: &mut SymbolSink<'_>,
        progress: Option<&dyn Fn(u64)>,
        prof: &mut ProfileStats,
        threads: usize,
    ) {
        let len = data.len();
        let mut scratch = std::mem::take(&mut self.parse_scratch);
        let batch_cap = threads.saturating_mul(PARSE_CHUNK_SIZE);
        let mut chunk_start = 0usize;
        let mut last_progress = 0usize;
        let mut cur_buf = 0u8;
        let cur_gen = self.current_gen;

        // Precompute the first batch before entering the pipeline loop.
        let first_bytes = len.min(batch_cap);
        scratch.hint_a.ensure_len(first_bytes);
        scratch.pre.ensure_len(len.min(batch_cap));
        let t_hints = prof_now();
        Self::precompute_deep_tables_parallel(
            &mut self.head,
            &mut self.short_tab,
            &mut self.mid_tab,
            cur_gen,
            data,
            base,
            0,
            first_bytes,
            &scratch.hint_a,
            &scratch.pre,
            threads,
            prof,
        );
        prof.add_precompute_ns(prof_elapsed_ns(t_hints));

        while chunk_start < len {
            let batch_bytes = (len - chunk_start).min(batch_cap);
            let n_chunks = (batch_bytes + PARSE_CHUNK_SIZE - 1) / PARSE_CHUNK_SIZE;
            let next_start = chunk_start + batch_bytes;
            let next_bytes = if next_start < len {
                (len - next_start).min(batch_cap)
            } else {
                0
            };
            if scratch.dp_pool.len() < n_chunks {
                scratch.dp_pool.resize_with(n_chunks, DpScratch::default);
            }
            if next_bytes > 0 {
                if cur_buf == 0 {
                    scratch.hint_b.ensure_len(next_bytes);
                } else {
                    scratch.hint_a.ensure_len(next_bytes);
                }
            }

            let batch_start_abs = base + chunk_start;
            let batch_end_abs = batch_start_abs + batch_bytes;

            // Move the hash tables out of `self` so chunk workers can keep an
            // immutable borrow of the matcher state while the main thread
            // updates the tables for the next batch.
            let mut head = std::mem::take(&mut self.head);
            let mut short_tab = std::mem::take(&mut self.short_tab);
            let mut mid_tab = std::mem::take(&mut self.mid_tab);

            let t_parse = prof_now();
            let results: Vec<(ProfileStats, [u32; 4])> = {
                let ParseScratch {
                    hint_a,
                    hint_b,
                    dp_pool,
                    pre,
                    ..
                } = &mut scratch;
                let hint_a_ref: &HintBuffer = hint_a;
                let hint_b_ref: &HintBuffer = hint_b;
                let (cur_hint, next_hint): (&HintBuffer, &HintBuffer) = if cur_buf == 0 {
                    (hint_a_ref, hint_b_ref)
                } else {
                    (hint_b_ref, hint_a_ref)
                };
                let pre_ref: &PrecomputeScratch = pre;
                let s_short: &[AtomicU64] = &cur_hint.short_cands;
                let s_mid: &[AtomicU64] = &cur_hint.mid_cands;
                let s_heads: &[AtomicU32] = &cur_hint.deep_heads;
                let s_links: &[AtomicU32] = &cur_hint.deep_links;
                let enc: &LzEncoder = &*self;
                std::thread::scope(|scope| {
                    let handles: Vec<_> = dp_pool
                        .iter_mut()
                        .take(n_chunks)
                        .enumerate()
                        .map(|(ci, dp)| {
                            let cs = chunk_start + ci * PARSE_CHUNK_SIZE;
                            let cl = (batch_bytes - ci * PARSE_CHUNK_SIZE)
                                .min(PARSE_CHUNK_SIZE);
                            let hint_off = ci * PARSE_CHUNK_SIZE;
                            scope.spawn(move || {
                                let mut wp = ProfileStats::default();
                                let frep = enc.parse_deep_chunk_tokens(
                                    data,
                                    base,
                                    cs,
                                    cl,
                                    batch_start_abs,
                                    batch_end_abs,
                                    s_short,
                                    s_mid,
                                    s_heads,
                                    s_links,
                                    hint_off,
                                    dp,
                                    &mut wp,
                                );
                                (wp, frep)
                            })
                        })
                        .collect();
                    // Overlap: precompute the next batch while workers parse
                    // the current one.
                    if next_bytes > 0 {
                        let t_hints = prof_now();
                        Self::precompute_deep_tables_parallel(
                            &mut head,
                            &mut short_tab,
                            &mut mid_tab,
                            cur_gen,
                            data,
                            base,
                            next_start,
                            next_bytes,
                            next_hint,
                            pre_ref,
                            threads,
                            prof,
                        );
                        prof.add_precompute_ns(prof_elapsed_ns(t_hints));
                    }
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("chunk parse worker panicked"))
                        .collect()
                })
            };
            prof.add_parse_loop_ns(prof_elapsed_ns(t_parse));

            self.head = head;
            self.short_tab = short_tab;
            self.mid_tab = mid_tab;

            let t_emit = prof_now();
            for (ci, (wp, final_rep)) in results.into_iter().enumerate() {
                prof.merge(&wp);
                let tokens = &mut scratch.dp_pool[ci].tokens;
                for &sym in tokens.iter() {
                    sink.emit(sym);
                }
                tokens.clear();
                self.rep = final_rep;
            }
            prof.add_parse_emit_ns(prof_elapsed_ns(t_emit));

            let cur_hints = if cur_buf == 0 {
                &scratch.hint_a
            } else {
                &scratch.hint_b
            };
            for i in 0..batch_bytes {
                let off = chunk_start + i;
                let pos = base + off;
                if pos < u32::MAX as usize && off + 16 <= len {
                    let pslot = pos & self.mask;
                    if pslot >= self.prev.len() {
                        self.prev.resize(pslot + 1, u32::MAX);
                    }
                    self.prev[pslot] = cur_hints.deep_links[i].load(Ordering::Relaxed);
                }
            }

            cur_buf ^= 1;
            chunk_start = next_start;
            if let Some(cb) = progress {
                if chunk_start >= last_progress.saturating_add(65_536) {
                    last_progress = chunk_start;
                    cb(chunk_start as u64);
                }
            }
        }

        self.parse_scratch = scratch;
        if let Some(cb) = progress {
            if last_progress != len {
                cb(len as u64);
            }
        }
        self.last_len = 0;
    }

    fn parse_optimal(
        &mut self,
        data: &[u8],
        base: usize,
        sink: &mut SymbolSink<'_>,
        progress: Option<&dyn Fn(u64)>,
        prof: &mut ProfileStats,
    ) {
        let len = data.len();
        if self.use_deep_key {
            return self.parse_optimal_deep(data, base, sink, progress, prof);
        }
        prof.add_positions(len as u64);
        let mut scratch = std::mem::take(&mut self.parse_scratch);
        let mut lens = [0usize; 8];
        let max_chain = self.effort.hash_depth.min(HASH_KEEP);
        let mut match_cache = MatchCache::new();
        let mut last_progress = 0usize;

        let mut chunk_start = 0usize;
        while chunk_start < len {
            let chunk_len = (len - chunk_start).min(PARSE_CHUNK_SIZE);

            if scratch.costs.len() < chunk_len + 1 {
                scratch.costs.resize(chunk_len + 1, COST_INF);
                scratch.reps.resize(chunk_len + 1, [0u32; 4]);
                scratch.choices.resize(chunk_len + 1, Choice::literal(0));
            }
            scratch.costs[..=chunk_len].fill(COST_INF);
            scratch.costs[0] = 0;
            scratch.reps[0] = if self.use_deep_key { [0u32; 4] } else { self.rep };
            if self.use_deep_key {
                if scratch.short_cands.len() < chunk_len {
                    scratch.short_cands.resize(chunk_len, [u32::MAX; 2]);
                    scratch.mid_cands.resize(chunk_len, [u32::MAX; 2]);
                    scratch.deep_heads.resize(chunk_len, u32::MAX);
                    scratch.deep_links.resize(chunk_len, u32::MAX);
                }
                let t_hints = prof_now();
                self.precompute_deep_hints(
                    data,
                    base,
                    chunk_start,
                    chunk_len,
                    &mut scratch,
                    prof,
                );
                prof.add_precompute_ns(prof_elapsed_ns(t_hints));
            }

            let region_start_abs = base + chunk_start;
            let region_end_abs = region_start_abs + chunk_len;
            let t_loop = prof_now();
            for i in 0..chunk_len {
                let abs_i = chunk_start + i;
                let cur_cost = scratch.costs[i];
                let cur_reps = scratch.reps[i];
                let global_cur = base + abs_i;

                let lit_cost = cur_cost.saturating_add(COST_LITERAL);
                let lit_idx = i + 1;
                if lit_cost < scratch.costs[lit_idx] {
                    scratch.costs[lit_idx] = lit_cost;
                    scratch.reps[lit_idx] = cur_reps;
                    scratch.choices[lit_idx] = Choice::literal(data[abs_i]);
                    prof.inc_literal_relax_update();
                }

                let max_len = (chunk_len - i).min(MAX_MATCH);

                if max_len >= 2 {
                    for k in 0..4usize {
                        prof.inc_rep_check();
                        let dist = cur_reps[k];
                        if dist == 0
                            || dist as usize > self.dict_size
                            || dist as usize > global_cur
                        {
                            continue;
                        }
                        let p = global_cur - dist as usize;
                        let cur2 = u16::from_le_bytes([data[abs_i], data[abs_i + 1]]);
                        if !self.history_key2_eq(p, data, base, cur2) {
                            continue;
                        }
                        let cached = match_cache.lower_bound(dist, global_cur);
                        if cached > 0 {
                            prof.inc_cache_hit();
                        }
                        let l = if cached >= max_len {
                            max_len
                        } else {
                            let start = cached.max(2);
                            prof.inc_match_len();
                            self.match_len_from(p, data, abs_i, base, start, max_len)
                        };
                        match_cache.record(dist, global_cur, l);
                        if l < 2 {
                            continue;
                        }
                        prof.inc_rep_hit();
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
                            prof.inc_rep_relax_iteration();
                            let cost = cur_cost.saturating_add(
                                COST_NC + length_extra_bits(match_len as u32) + COST_RC,
                            );
                            let idx = i + match_len;
                            if cost < scratch.costs[idx] {
                                scratch.costs[idx] = cost;
                                scratch.reps[idx] = next_reps;
                                scratch.choices[idx] = Choice {
                                    kind: 1,
                                    k: k as u8,
                                    len: match_len as u16,
                                    dist,
                                };
                                prof.inc_rep_relax_update();
                            }
                        }
                    }
                }

                if max_len >= 4 {
                    let key =
                        u32::from_le_bytes(data[abs_i..abs_i + 4].try_into().unwrap());
                    if self.use_deep_key {
                        // Short matches (typically 4..7 bytes) come from the small
                        // exact 4-byte table with its two most recent candidates.
                        let mut short_cands = scratch.short_cands[i];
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
                            prof.inc_short_candidate();
                            prof.inc_match_len();
                            let l =
                                self.match_len_from(pp, data, abs_i, base, 4, max_len);
                            if l < 4 || l <= short_covered {
                                continue;
                            }
                            prof.inc_short_hit();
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
                                    &mut scratch.costs,
                                    &mut scratch.reps,
                                    &mut scratch.choices,
                                    &mut lens,
                                    true,
                                    prof,
                                );
                            }
                            short_covered = l;
                        }
                        if max_len >= 8 {
                            let key_hi = u32::from_le_bytes(
                                data[abs_i + 4..abs_i + 8].try_into().unwrap(),
                            );
                            // Mid matches (8..15 bytes) use the small 8-byte-key
                            // table with its two most recent candidates.
                            let mut mid_cands = scratch.mid_cands[i];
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
                                let cur8 = key as u64 | ((key_hi as u64) << 32);
                                if !self.history_key8_eq(pp, data, base, cur8) {
                                    continue;
                                }
                                prof.inc_mid_candidate();
                                prof.inc_match_len();
                                let l =
                                    self.match_len_from(pp, data, abs_i, base, 8, max_len);
                                if l < 8 || l <= mid_covered {
                                    continue;
                                }
                                prof.inc_mid_hit();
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
                                        &mut scratch.costs,
                                        &mut scratch.reps,
                                        &mut scratch.choices,
                                        &mut lens,
                                        true,
                                        prof,
                                    );
                                }
                                mid_covered = l;
                            }
                            // Long matches (16+ bytes) traverse the deep 16-byte-key
                            // chain, which is much shorter than a 4-byte chain.
                            if max_len >= 16 {
                                let key4_2 = u32::from_le_bytes(
                                    data[abs_i + 8..abs_i + 12].try_into().unwrap(),
                                );
                                let key4_3 = u32::from_le_bytes(
                                    data[abs_i + 12..abs_i + 16].try_into().unwrap(),
                                );
                                let key16 = key as u128
                                    | ((key_hi as u128) << 32)
                                    | ((key4_2 as u128) << 64)
                                    | ((key4_3 as u128) << 96);
                                let mut p = scratch.deep_heads[i];
                                let mut checked = 0usize;
                                let mut covered = 0usize;
                                while p != u32::MAX && checked < max_chain {
                                    prof.inc_chain_step();
                                    if covered >= max_len {
                                        break;
                                    }
                                    let pp = p as usize;
                                    let dist = global_cur - pp;
                                    if dist > self.dict_size {
                                        break;
                                    }
                                    checked += 1;
                                    prof.inc_deep_candidate();
                                    if !self.history_key16_eq(pp, data, base, key16) {
                                        p = if pp >= region_start_abs && pp < region_end_abs {
                                            scratch.deep_links[pp - region_start_abs]
                                        } else {
                                            self.prev_pos(pp)
                                        };
                                        continue;
                                    }
                                    let dist32 = dist as u32;
                                    let cached =
                                        match_cache.lower_bound(dist32, global_cur);
                                    if cached > 0 {
                                        prof.inc_cache_hit();
                                    }
                                    let can_beat =
                                        if covered >= 16 && cached <= covered {
                                            self.history_byte(pp + covered, data, base)
                                                == data[abs_i + covered]
                                        } else {
                                            true
                                        };
                                    if can_beat {
                                        let l = if cached >= max_len {
                                            max_len
                                        } else {
                                            let start = cached.max(16);
                                            prof.inc_match_len();
                                            let r = self.match_len_from(
                                                pp, data, abs_i, base, start, max_len,
                                            );
                                            r
                                        };
                                        match_cache.record(dist32, global_cur, l);
                                        if l > covered {
                                            prof.inc_deep_hit();
                                            let min_len =
                                                2 + distance_adjust(dist32) as usize;
                                            let lo = (covered + 1).max(min_len);
                                            if lo <= l {
                                                relax_new_match(
                                                    cur_cost,
                                                    cur_reps,
                                                    i,
                                                    dist32,
                                                    l,
                                                    lo,
                                                    &mut scratch.costs,
                                                    &mut scratch.reps,
                                                    &mut scratch.choices,
                                                    &mut lens,
                                                    true,
                                                    prof,
                                                );
                                            }
                                            covered = l;
                                        }
                                        if l >= max_len {
                                            break;
                                        }
                                    }
                                    if covered >= self.effort.nice_len
                                        || (checked >= self.effort.soft_depth
                                            && covered >= 8)
                                    {
                                        break;
                                    }
                                    p = if pp >= region_start_abs && pp < region_end_abs {
                                        scratch.deep_links[pp - region_start_abs]
                                    } else {
                                        self.prev_pos(pp)
                                    };
                                }
                            }
                        }
                    } else {
                        let mut p = if self.use_key_table {
                            self.table_head(key)
                        } else {
                            let h = hash4_u32(key);
                            let e = &self.head[h];
                            if e.gen == self.current_gen {
                                e.head
                            } else {
                                u32::MAX
                            }
                        };
                        let mut checked = 0usize;
                        let mut covered = 0usize;
                        while p != u32::MAX && checked < max_chain {
                            prof.inc_chain_step();
                            if covered >= max_len {
                                break;
                            }
                            let pp = p as usize;
                            let dist = global_cur - pp;
                            if dist > self.dict_size {
                                break;
                            }
                            checked += 1;
                            prof.inc_classic_candidate();
                            if !self.use_key_table
                                && self.history_key4(pp, data, base) != key
                            {
                                p = self.prev_pos(pp);
                                continue;
                            }
                            let dist32 = dist as u32;
                            let cached = match_cache.lower_bound(dist32, global_cur);
                            if cached > 0 {
                                prof.inc_cache_hit();
                            }
                            let can_beat = if covered >= 4 && cached <= covered {
                                self.history_byte(pp + covered, data, base)
                                    == data[abs_i + covered]
                            } else {
                                true
                            };
                            if can_beat {
                                let l = if cached >= max_len {
                                    max_len
                                } else {
                                    let start = cached.max(4);
                                    prof.inc_match_len();
                                    let r = self.match_len_from(
                                        pp, data, abs_i, base, start, max_len,
                                    );
                                    r
                                };
                                match_cache.record(dist32, global_cur, l);
                                if l > covered {
                                    prof.inc_classic_hit();
                                    let min_len =
                                        2 + distance_adjust(dist32) as usize;
                                    let lo = (covered + 1).max(min_len);
                                    if lo <= l {
                                        relax_new_match(
                                            cur_cost,
                                            cur_reps,
                                            i,
                                            dist32,
                                            l,
                                            lo,
                                            &mut scratch.costs,
                                            &mut scratch.reps,
                                            &mut scratch.choices,
                                            &mut lens,
                                            false,
                                            prof,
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

                if !self.use_deep_key {
                    self.insert_pos(global_cur, data, base);
                }
            }
            prof.add_parse_loop_ns(prof_elapsed_ns(t_loop));

            if self.use_deep_key {
                for i in 0..chunk_len {
                    let off = chunk_start + i;
                    let pos = base + off;
                    if pos < u32::MAX as usize && off + 16 <= len {
                        let pslot = pos & self.mask;
                        if pslot >= self.prev.len() {
                            self.prev.resize(pslot + 1, u32::MAX);
                        }
                        self.prev[pslot] = scratch.deep_links[i];
                    }
                }
            }

            // Carry the repeated-distance state across chunk boundaries.
            self.rep = scratch.reps[chunk_len];

            let t_emit = prof_now();
            let needed_bits = (chunk_len + 8) / 8;
            if scratch.path_bits.len() < needed_bits {
                scratch.path_bits.resize(needed_bits, 0);
            }
            scratch.path_bits[..needed_bits].fill(0);
            let mut pos = chunk_len;
            while pos > 0 {
                let choice = scratch.choices[pos];
                scratch.path_bits[pos >> 3] |= 1u8 << (pos & 7);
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
            for pos in 1..=chunk_len {
                if scratch.path_bits[pos >> 3] & (1u8 << (pos & 7)) == 0 {
                    continue;
                }
                let choice = scratch.choices[pos];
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
                prof.inc_parser_symbol();
                sink.emit(sym);
            }
            prof.add_parse_emit_ns(prof_elapsed_ns(t_emit));

            chunk_start += chunk_len;
            if let Some(cb) = progress {
                if chunk_start >= last_progress.saturating_add(65_536) {
                    last_progress = chunk_start;
                    cb(chunk_start as u64);
                }
            }
        }

        self.parse_scratch = scratch;
        if let Some(cb) = progress {
            if last_progress != len {
                cb(len as u64);
            }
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
        let t_total = prof_now();
        let mut phase = ProfileStats::default();
        phase.add_files(1);
        phase.add_input_bytes(data.len() as u64);
        if !solid {
            self.reset();
        }
        let t_filter = prof_now();
        let (transformed, records) =
            apply_encoder_filters_for_method(data, filter_opts, self.effort.method)?;
        phase.add_filter_ns(prof_elapsed_ns(t_filter));
        phase.add_filter_records(records.len() as u64);
        let data: &[u8] = transformed.as_ref();
        let base = self.history_len;
        let mut sink = SymbolSink::new(&records);
        let t_parse = prof_now();
        if self.effort.lazy {
            self.parse_lazy(data, base, &mut sink, progress, &mut phase);
        } else {
            self.parse_optimal(data, base, &mut sink, progress, &mut phase);
        }
        phase.add_parse_ns(prof_elapsed_ns(t_parse));
        let t_sink = prof_now();
        let (encoded, sink_prof) = sink.finish();
        phase.add_sink_flush_ns(prof_elapsed_ns(t_sink));
        phase.merge(&sink_prof);
        phase.add_output_bytes(encoded.len() as u64);
        let t_commit = prof_now();
        if self.undo.is_some() {
            let start_off = data.len().saturating_sub(self.ring_size);
            self.pending_history = Some((base + start_off, data[start_off..].to_vec()));
        } else {
            self.commit_history(base, data);
        }
        phase.add_commit_ns(prof_elapsed_ns(t_commit));
        phase.add_total_ns(prof_elapsed_ns(t_total));
        self.profile.merge(&phase);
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
    #[ignore = "slow in debug builds (multi-chunk m5 roundtrip)"]
    fn roundtrip_optimal_across_chunk_boundaries() {
        // Long runs keep this multi-chunk test fast in debug builds while
        // still exercising the 128 KiB chunk cut and filter injection.
        let data = vec![0x5Au8; 2 * PARSE_CHUNK_SIZE + 137];
        let mut enc = LzEncoder::new();
        let packed = enc.encode(&data, false);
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

        // Force a filter across chunk boundaries as well.
        let delta_opts = EncoderFilterOptions {
            executable: FilterMode::Disabled,
            delta: FilterMode::Force,
            delta_channels: Some(1),
        };
        assert!(roundtrip_filters(&data, &delta_opts) >= 1);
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
