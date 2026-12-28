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
use crate::codec::rar5::filter::FilterKind;
use crate::encode::filter::{
    apply_encoder_filters_for_method, kind_code, EncoderFilterOptions,
};
use crate::error::Result;

pub const DICT_SIZE: u32 = 1 << 20; // 1 MiB default for standalone encoder/tests
pub const MIN_DICT_SIZE: u32 = 128 * 1024;
pub const MAX_DICT_SIZE: u32 = 2 * 1024 * 1024 * 1024;
const MAX_MATCH: usize = 4097;
const HASH_BITS: usize = 20;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_DEPTH: usize = 128;
const HASH_KEEP: usize = 256;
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

fn match_new_cost(len: u32, dist: u32) -> u64 {
    let base_len = len - distance_adjust(dist);
    let (_, length_bits, _) = length_slot(base_len);
    let (_, dist_bits, _, _) = distance_slot(dist);
    let dist_cost = if dist_bits <= 3 {
        dist_bits as u64
    } else {
        (dist_bits - 4) as u64 + COST_LDC
    };
    COST_NC + length_bits as u64 + COST_DC + dist_cost
}

fn match_rep_cost(len: u32) -> u64 {
    let (_, length_bits, _) = length_slot(len);
    COST_NC + length_bits as u64 + COST_RC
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

fn push_candidate_lengths(out: &mut Vec<usize>, lo: usize, hi: usize) {
    if lo > hi {
        return;
    }
    if hi - lo < 8 {
        for len in lo..=hi {
            out.push(len);
        }
    } else {
        out.push(lo);
        out.push(lo + 1);
        out.push(lo + 2);
        for len in (hi - 4)..=hi {
            out.push(len);
        }
    }
}

fn relax_state(
    cost_ring: &mut [u64],
    reps_ring: &mut [[u32; 4]],
    choice_ring: &mut [Choice],
    pos: usize,
    cost: u64,
    reps: [u32; 4],
    choice: Choice,
) {
    let idx = pos & PARSE_MASK;
    if cost < cost_ring[idx] {
        cost_ring[idx] = cost;
        reps_ring[idx] = reps;
        choice_ring[idx] = choice;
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
    if symbols.is_empty() {
        let mut bw = BitWriter::new();
        encode_block(&mut bw, &[]);
        let (data, used) = bw.finish();
        out.extend_from_slice(&build_block(data, used, true, true));
        return out;
    }
    let mut idx = 0usize;
    while idx < symbols.len() {
        let start = idx;
        let mut est_bits = 0usize;
        while idx < symbols.len() {
            let cost = estimated_symbol_bits(symbols[idx]);
            if idx > start && est_bits.saturating_add(cost) > BLOCK_BITS_LIMIT {
                break;
            }
            est_bits = est_bits.saturating_add(cost);
            idx += 1;
            if est_bits >= BLOCK_BITS_LIMIT {
                break;
            }
        }
        let last = idx >= symbols.len();
        let mut bw = BitWriter::new();
        encode_block(&mut bw, &symbols[start..idx]);
        let (data, used) = bw.finish();
        out.extend_from_slice(&build_block(data, used, true, last));
    }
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

#[derive(Clone, Copy)]
struct LazyToken {
    kind: u8,
    k: u8,
    len: usize,
    dist: u32,
    score: i64,
}

fn hash4(bytes: &[u8]) -> usize {
    let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
}

struct UndoState {
    history_len: usize,
    prev_len: usize,
    rep: [u32; 4],
    last_len: u32,
    generation: u32,
    touched_buckets: Vec<usize>,
}

/// Stateful LZ encoder. Keeps history/hash/repeated distances across solid files.
pub struct LzEncoder {
    history: Vec<u8>,
    head: Vec<u32>,
    prev: Vec<u32>,
    rep: [u32; 4],
    last_len: u32,
    dict_size: usize,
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
        let dict_size = dict_size.clamp(MIN_DICT_SIZE, MAX_DICT_SIZE);
        Self {
            history: Vec::new(),
            head: vec![u32::MAX; HASH_SIZE],
            prev: Vec::new(),
            rep: [0; 4],
            last_len: 0,
            dict_size: dict_size as usize,
            effort: Effort::from_method(method),
            undo: None,
            undo_generation: 0,
            undo_seen: vec![0; HASH_SIZE],
        }
    }

    pub fn dictionary_size(&self) -> u32 {
        self.dict_size as u32
    }

    pub fn reset(&mut self) {
        self.history.clear();
        self.head.fill(u32::MAX);
        self.prev.clear();
        self.rep = [0; 4];
        self.last_len = 0;
        self.undo = None;
    }

    pub(crate) fn begin_undo(&mut self) {
        self.undo_generation = self.undo_generation.wrapping_add(1);
        if self.undo_generation == 0 {
            self.undo_seen.fill(0);
            self.undo_generation = 1;
        }
        self.undo = Some(UndoState {
            history_len: self.history.len(),
            prev_len: self.prev.len(),
            rep: self.rep,
            last_len: self.last_len,
            generation: self.undo_generation,
            touched_buckets: Vec::new(),
        });
    }

    pub(crate) fn commit_undo(&mut self) {
        self.undo = None;
    }

    pub(crate) fn rollback_undo(&mut self) {
        let Some(undo) = self.undo.take() else {
            return;
        };
        let base = undo.history_len;
        for bucket in undo.touched_buckets {
            let mut cur = self.head[bucket];
            while cur != u32::MAX && cur as usize >= base {
                let node = cur as usize;
                cur = if node < self.prev.len() {
                    self.prev[node]
                } else {
                    u32::MAX
                };
            }
            self.head[bucket] = cur;
        }
        self.history.truncate(undo.history_len);
        self.prev.truncate(undo.prev_len);
        self.rep = undo.rep;
        self.last_len = undo.last_len;
    }

    fn insert_pos(&mut self, pos: usize) {
        if pos + 4 > self.history.len() || pos >= u32::MAX as usize {
            return;
        }
        let h = hash4(&self.history[pos..pos + 4]);
        let old_head = self.head[h];
        if let Some(generation) = self.undo.as_ref().map(|u| u.generation) {
            if self.undo_seen[h] != generation {
                self.undo_seen[h] = generation;
                if let Some(undo) = self.undo.as_mut() {
                    undo.touched_buckets.push(h);
                }
            }
        }
        self.prev[pos] = old_head;
        self.head[h] = pos as u32;
    }

    fn match_len_from(
        &self,
        p: usize,
        data: &[u8],
        cur: usize,
        start: usize,
        max_len: usize,
    ) -> usize {
        if start >= max_len {
            return max_len;
        }
        let a = &self.history[p..p + max_len];
        let b = &data[cur..cur + max_len];
        let mut l = start;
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

    fn best_lazy_token(
        &self,
        data: &[u8],
        i: usize,
        global_cur: usize,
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
                let l = self.match_len_from(p, data, i, 0, max_len);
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
            let h = hash4(&data[i..i + 4]);
            let mut p = self.head[h];
            let mut checked = 0usize;
            let mut best_len = 0usize;
            let max_chain = effort.hash_depth.min(HASH_KEEP);
            while p != u32::MAX && checked < max_chain {
                let pp = p as usize;
                if pp >= global_cur {
                    p = self.prev[pp];
                    continue;
                }
                let dist = global_cur - pp;
                if dist > self.dict_size {
                    break;
                }
                checked += 1;
                if self.history[pp..pp + 4] != data[i..i + 4] {
                    p = self.prev[pp];
                    continue;
                }
                if best_len >= 4 {
                    if best_len >= max_len {
                        break;
                    }
                    if self.history[pp + best_len] != data[i + best_len] {
                        p = self.prev[pp];
                        continue;
                    }
                }
                let l = self.match_len_from(pp, data, i, 4, max_len);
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
                p = self.prev[pp];
            }
        }
        best
    }

    fn parse_lazy(
        &mut self,
        data: &[u8],
        base: usize,
        progress: Option<&dyn Fn(u64)>,
    ) -> Vec<Sym> {
        let len = data.len();
        let mut symbols = Vec::new();
        let mut cur = 0usize;
        let mut inserted = 0usize;
        let mut last_progress = 0usize;
        while cur < len {
            while inserted < cur {
                self.insert_pos(base + inserted);
                inserted += 1;
            }
            if let Some(cb) = progress {
                if cur >= last_progress.saturating_add(65_536) {
                    last_progress = cur;
                    cb(cur as u64);
                }
            }
            let reps = self.rep;
            let mut token = self.best_lazy_token(data, cur, base + cur, reps, self.effort);
            if let Some(b) = token {
                if b.len < self.effort.lazy_threshold && cur + 1 < len {
                    while inserted < cur + 1 {
                        self.insert_pos(base + inserted);
                        inserted += 1;
                    }
                    if let Some(next) =
                        self.best_lazy_token(data, cur + 1, base + cur + 1, reps, self.effort)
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
                    symbols.push(Sym::MatchRep {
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
                    symbols.push(Sym::MatchNew {
                        len: t.len as u32,
                        dist: t.dist,
                    });
                    cur += t.len;
                }
                _ => {
                    symbols.push(Sym::Lit(data[cur]));
                    cur += 1;
                }
            }
        }
        while inserted < len {
            self.insert_pos(base + inserted);
            inserted += 1;
        }
        if let Some(cb) = progress {
            if last_progress != len {
                cb(len as u64);
            }
        }
        self.last_len = 0;
        let _ = self.last_len;
        symbols
    }

    fn parse_optimal(
        &mut self,
        data: &[u8],
        base: usize,
        progress: Option<&dyn Fn(u64)>,
    ) -> Vec<Sym> {
        let len = data.len();
        let mut choices = vec![Choice::literal(0); len + 1];
        let mut cost_ring = vec![u64::MAX / 4; PARSE_WINDOW];
        let mut reps_ring = vec![[0u32; 4]; PARSE_WINDOW];
        let mut choice_ring = vec![Choice::literal(0); PARSE_WINDOW];
        cost_ring[0] = 0;
        reps_ring[0] = self.rep;
        let mut lens: Vec<usize> = Vec::with_capacity(32);
        let max_chain = self.effort.hash_depth.min(HASH_KEEP);
        let mut last_progress = 0usize;

        for i in 0..len {
            let slot = i & PARSE_MASK;
            let cur_cost = cost_ring[slot];
            let cur_reps = reps_ring[slot];
            let cur_choice = choice_ring[slot];
            cost_ring[slot] = u64::MAX / 4;
            if i > 0 {
                choices[i] = cur_choice;
            }
            if let Some(cb) = progress {
                if i >= last_progress.saturating_add(65_536) {
                    last_progress = i;
                    cb(i as u64);
                }
            }

            relax_state(
                &mut cost_ring,
                &mut reps_ring,
                &mut choice_ring,
                i + 1,
                cur_cost.saturating_add(COST_LITERAL),
                cur_reps,
                Choice::literal(data[i]),
            );

            let global_cur = base + i;
            let max_len = (len - i).min(MAX_MATCH);

            if max_len >= 2 {
                for k in 0..4usize {
                    let dist = cur_reps[k];
                    if dist == 0 || dist as usize > self.dict_size || dist as usize > global_cur {
                        continue;
                    }
                    let p = global_cur - dist as usize;
                    let l = self.match_len_from(p, data, i, 0, max_len);
                    if l < 2 {
                        continue;
                    }
                    let mut next_reps = cur_reps;
                    for j in (1..=k).rev() {
                        next_reps[j] = next_reps[j - 1];
                    }
                    next_reps[0] = dist;
                    lens.clear();
                    push_candidate_lengths(&mut lens, 2, l);
                    for &match_len in &lens {
                        let choice = Choice {
                            kind: 1,
                            k: k as u8,
                            len: match_len as u16,
                            dist,
                        };
                        relax_state(
                            &mut cost_ring,
                            &mut reps_ring,
                            &mut choice_ring,
                            i + match_len,
                            cur_cost.saturating_add(match_rep_cost(match_len as u32)),
                            next_reps,
                            choice,
                        );
                    }
                }
            }

            if max_len >= 4 && i + 4 <= len {
                let h = hash4(&data[i..i + 4]);
                let mut p = self.head[h];
                let mut checked = 0usize;
                let mut covered = 0usize;
                while p != u32::MAX && checked < max_chain {
                    if covered >= max_len {
                        break;
                    }
                    let pp = p as usize;
                    if pp >= global_cur {
                        p = self.prev[pp];
                        continue;
                    }
                    let dist = global_cur - pp;
                    if dist > self.dict_size {
                        break;
                    }
                    checked += 1;
                    if self.history[pp..pp + 4] != data[i..i + 4] {
                        p = self.prev[pp];
                        continue;
                    }
                    let can_beat = if covered >= 4 {
                        self.history[pp + covered] == data[i + covered]
                    } else {
                        true
                    };
                    if can_beat {
                        let l = self.match_len_from(pp, data, i, 4, max_len);
                        if l > covered {
                            let dist32 = dist as u32;
                            let min_len = 2 + distance_adjust(dist32) as usize;
                            let lo = (covered + 1).max(min_len);
                            if lo <= l {
                                let next_reps = [dist32, cur_reps[0], cur_reps[1], cur_reps[2]];
                                lens.clear();
                                push_candidate_lengths(&mut lens, lo, l);
                                for &match_len in &lens {
                                    let choice = Choice {
                                        kind: 2,
                                        k: 0,
                                        len: match_len as u16,
                                        dist: dist32,
                                    };
                                    relax_state(
                                        &mut cost_ring,
                                        &mut reps_ring,
                                        &mut choice_ring,
                                        i + match_len,
                                        cur_cost.saturating_add(match_new_cost(
                                            match_len as u32,
                                            dist32,
                                        )),
                                        next_reps,
                                        choice,
                                    );
                                }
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
                    p = self.prev[pp];
                }
            }

            self.insert_pos(global_cur);
        }

        let final_slot = len & PARSE_MASK;
        choices[len] = choice_ring[final_slot];
        self.rep = reps_ring[final_slot];
        if let Some(cb) = progress {
            if last_progress != len {
                cb(len as u64);
            }
        }

        let mut symbols_rev: Vec<Sym> = Vec::new();
        let mut pos = len;
        while pos > 0 {
            let choice = choices[pos];
            match choice.kind {
                0 => {
                    symbols_rev.push(Sym::Lit(choice.k));
                    pos -= 1;
                }
                1 => {
                    let match_len = choice.len as usize;
                    debug_assert!(match_len >= 2 && match_len <= pos);
                    symbols_rev.push(Sym::MatchRep {
                        k: choice.k,
                        len: choice.len as u32,
                    });
                    pos -= match_len;
                }
                2 => {
                    let match_len = choice.len as usize;
                    debug_assert!(match_len >= 2 && match_len <= pos);
                    symbols_rev.push(Sym::MatchNew {
                        len: choice.len as u32,
                        dist: choice.dist,
                    });
                    pos -= match_len;
                }
                _ => unreachable!("invalid parser choice"),
            }
        }
        symbols_rev.reverse();
        self.last_len = 0;
        let _ = self.last_len;
        symbols_rev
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
        let data = transformed.as_slice();
        let base = self.history.len();
        self.history.extend_from_slice(data);
        self.prev.resize(self.history.len(), u32::MAX);
        let symbols = if self.effort.lazy {
            self.parse_lazy(data, base, progress)
        } else {
            self.parse_optimal(data, base, progress)
        };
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
}
