//! PPMd variant H model and range decoder used by RAR 2.9–4.x archives.
//!
//! Port of UnRAR's `model.cpp`, `suballoc.cpp` and `coder.cpp` using the
//! logical 12-byte heap units of the original PPMd H implementation.
//! Offsets into `heap` are 32-bit; offset 0 is the null pointer.

use crate::codec::rar4::Rar4BitReader;
use crate::error::{RarError, Result};

const UNIT_SIZE: u32 = 12;
const MAX_O: usize = 64;
const N1: usize = 4;
const N2: usize = 4;
const N3: usize = 4;
const N_INDEXES: usize = 38;
const SENTINEL: u32 = u32::MAX;

const INT_BITS: u32 = 7;
const PERIOD_BITS: u32 = 7;
const TOT_BITS: u32 = 14;
const INTERVAL: u32 = 1 << INT_BITS;
const BIN_SCALE: u32 = 1 << TOT_BITS;
const MAX_FREQ: u8 = 124;
const TOP: u32 = 1 << 24;
const BOT: u32 = 1 << 15;

const INIT_BIN_ESC: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];
const EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

#[derive(Clone, Copy, Default)]
struct State {
    symbol: u8,
    freq: u8,
    successor: u32,
}

#[derive(Clone, Copy, Default)]
struct See2Context {
    summ: u16,
    shift: u8,
    count: u8,
}

impl See2Context {
    fn init(&mut self, init_val: u32) {
        self.shift = (PERIOD_BITS - 4) as u8;
        self.summ = (init_val << self.shift) as u16;
        self.count = 4;
    }

    fn get_mean(&mut self) -> u32 {
        let ret = (self.summ as u32) >> (self.shift as u32);
        self.summ = self.summ.wrapping_sub(ret as u16);
        ret + if ret == 0 { 1 } else { 0 }
    }

    fn update(&mut self) {
        if self.shift < PERIOD_BITS as u8 {
            self.count = self.count.wrapping_sub(1);
            if self.count == 0 {
                self.summ = self.summ.wrapping_add(self.summ);
                self.count = 3u8 << self.shift;
                self.shift += 1;
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct RangeCoder {
    low: u32,
    code: u32,
    range: u32,
    low_count: u32,
    high_count: u32,
    scale: u32,
}

pub(crate) struct PpmModel {
    heap: Vec<u8>,
    allocated: usize,
    heap_end: u32,

    indx2units: [u8; N_INDEXES],
    units2indx: [u8; 128],
    free_list: [u32; N_INDEXES],
    lo_unit: u32,
    hi_unit: u32,
    units_start: u32,
    fake_units_start: u32,
    p_text: u32,
    glue_count: u8,

    coder: RangeCoder,

    min_context: u32,
    max_context: u32,
    found_state: u32,
    num_masked: u32,
    init_esc: u32,
    order_fall: i32,
    max_order: i32,
    run_length: i32,
    init_rl: i32,
    prev_success: u8,
    hi_bits_flag: u8,
    esc_count: u8,
    char_mask: [u8; 256],
    ns2_indx: [u8; 256],
    ns2_bs_indx: [u8; 256],
    hb2_flag: [u8; 256],
    bin_summ: [[u16; 64]; 128],
    see2_cont: [[See2Context; 16]; 25],
    dummy_see: See2Context,
    order_tables_init: bool,
}

impl Default for PpmModel {
    fn default() -> Self {
        Self::new()
    }
}

impl PpmModel {
    pub(crate) fn new() -> Self {
        Self {
            heap: Vec::new(),
            allocated: 0,
            heap_end: 0,
            indx2units: [0; N_INDEXES],
            units2indx: [0; 128],
            free_list: [0; N_INDEXES],
            lo_unit: 0,
            hi_unit: 0,
            units_start: 0,
            fake_units_start: 0,
            p_text: 0,
            glue_count: 0,
            coder: RangeCoder::default(),
            min_context: 0,
            max_context: 0,
            found_state: 0,
            num_masked: 0,
            init_esc: 0,
            order_fall: 0,
            max_order: 0,
            run_length: 0,
            init_rl: 0,
            prev_success: 0,
            hi_bits_flag: 0,
            esc_count: 0,
            char_mask: [0; 256],
            ns2_indx: [0; 256],
            ns2_bs_indx: [0; 256],
            hb2_flag: [0; 256],
            bin_summ: [[0; 64]; 128],
            see2_cont: [[See2Context::default(); 16]; 25],
            dummy_see: See2Context::default(),
            order_tables_init: false,
        }
    }

    // ---- safe heap accessors -------------------------------------------------

    #[inline]
    fn rb(&self, off: u32) -> u8 {
        self.heap.get(off as usize).copied().unwrap_or(0)
    }

    #[inline]
    fn wb(&mut self, off: u32, val: u8) {
        if let Some(slot) = self.heap.get_mut(off as usize) {
            *slot = val;
        }
    }

    #[inline]
    fn rw(&self, off: u32) -> u16 {
        u16::from_le_bytes([self.rb(off), self.rb(off.wrapping_add(1))])
    }

    #[inline]
    fn ww(&mut self, off: u32, val: u16) {
        let b = val.to_le_bytes();
        self.wb(off, b[0]);
        self.wb(off.wrapping_add(1), b[1]);
    }

    #[inline]
    fn rd(&self, off: u32) -> u32 {
        u32::from_le_bytes([
            self.rb(off),
            self.rb(off.wrapping_add(1)),
            self.rb(off.wrapping_add(2)),
            self.rb(off.wrapping_add(3)),
        ])
    }

    #[inline]
    fn wr(&mut self, off: u32, val: u32) {
        let b = val.to_le_bytes();
        self.wb(off, b[0]);
        self.wb(off.wrapping_add(1), b[1]);
        self.wb(off.wrapping_add(2), b[2]);
        self.wb(off.wrapping_add(3), b[3]);
    }

    #[inline]
    fn state_at(&self, off: u32) -> State {
        State {
            symbol: self.rb(off),
            freq: self.rb(off.wrapping_add(1)),
            successor: self.rd(off.wrapping_add(2)),
        }
    }

    #[inline]
    fn set_state(&mut self, off: u32, st: State) {
        self.wb(off, st.symbol);
        self.wb(off.wrapping_add(1), st.freq);
        self.wr(off.wrapping_add(2), st.successor);
    }

    #[inline]
    fn state_symbol(&self, off: u32) -> u8 {
        self.rb(off)
    }

    #[inline]
    fn state_freq(&self, off: u32) -> u8 {
        self.rb(off.wrapping_add(1))
    }

    #[inline]
    fn set_state_freq(&mut self, off: u32, f: u8) {
        self.wb(off.wrapping_add(1), f);
    }

    #[inline]
    fn state_successor(&self, off: u32) -> u32 {
        self.rd(off.wrapping_add(2))
    }

    #[inline]
    fn set_state_successor(&mut self, off: u32, succ: u32) {
        self.wr(off.wrapping_add(2), succ);
    }

    #[inline]
    fn ctx_num_stats(&self, ctx: u32) -> u16 {
        self.rw(ctx)
    }

    #[inline]
    fn set_ctx_num_stats(&mut self, ctx: u32, v: u16) {
        self.ww(ctx, v)
    }

    #[inline]
    fn ctx_summ_freq(&self, ctx: u32) -> u16 {
        self.rw(ctx.wrapping_add(2))
    }

    #[inline]
    fn set_ctx_summ_freq(&mut self, ctx: u32, v: u16) {
        self.ww(ctx.wrapping_add(2), v)
    }

    #[inline]
    fn ctx_stats(&self, ctx: u32) -> u32 {
        self.rd(ctx.wrapping_add(4))
    }

    #[inline]
    fn set_ctx_stats(&mut self, ctx: u32, v: u32) {
        self.wr(ctx.wrapping_add(4), v)
    }

    #[inline]
    fn ctx_suffix(&self, ctx: u32) -> u32 {
        self.rd(ctx.wrapping_add(8))
    }

    #[inline]
    fn set_ctx_suffix(&mut self, ctx: u32, v: u32) {
        self.wr(ctx.wrapping_add(8), v)
    }

    #[inline]
    fn ctx_one_state(&self, ctx: u32) -> State {
        self.state_at(ctx.wrapping_add(2))
    }

    #[inline]
    fn set_ctx_one_state(&mut self, ctx: u32, st: State) {
        self.set_state(ctx.wrapping_add(2), st);
    }

    // ---- range coder ---------------------------------------------------------

    fn coder_init(&mut self, r: &mut Rar4BitReader<'_>) {
        self.coder.low = 0;
        self.coder.code = 0;
        self.coder.range = 0xFFFF_FFFF;
        self.coder.low_count = 0;
        self.coder.high_count = 0;
        self.coder.scale = 0;
        for _ in 0..4 {
            self.coder.code = (self.coder.code << 8) | r.get_aligned_char() as u32;
        }
    }

    fn coder_normalize(&mut self, r: &mut Rar4BitReader<'_>) {
        loop {
            let cond1 = (self.coder.low ^ self.coder.low.wrapping_add(self.coder.range)) < TOP;
            let mut cond = cond1;
            if !cond && self.coder.range < BOT {
                self.coder.range = (self.coder.low.wrapping_neg()) & (BOT - 1);
                cond = true;
            }
            if !cond {
                break;
            }
            self.coder.code = (self.coder.code << 8) | r.get_aligned_char() as u32;
            self.coder.range <<= 8;
            self.coder.low <<= 8;
        }
    }

    fn coder_get_count(&mut self, scale: u32) -> Option<u32> {
        if scale == 0 {
            return None;
        }
        self.coder.range /= scale;
        if self.coder.range == 0 {
            return None;
        }
        Some(self.coder.code.wrapping_sub(self.coder.low) / self.coder.range)
    }

    fn coder_get_shift_count(&mut self, shift: u32) -> Option<u32> {
        self.coder.range >>= shift;
        if self.coder.range == 0 {
            return None;
        }
        Some(self.coder.code.wrapping_sub(self.coder.low) / self.coder.range)
    }

    fn coder_decode_update(&mut self) {
        self.coder.low = self
            .coder
            .low
            .wrapping_add(self.coder.range.wrapping_mul(self.coder.low_count));
        self.coder.range = self
            .coder
            .range
            .wrapping_mul(self.coder.high_count.wrapping_sub(self.coder.low_count));
    }

    // ---- allocator -----------------------------------------------------------

    fn stop_sub_allocator(&mut self) {
        self.allocated = 0;
        self.heap = Vec::new();
        self.heap_end = 0;
    }

    fn start_sub_allocator(&mut self, sa_size: usize) -> Result<()> {
        let t = sa_size.saturating_mul(1 << 20);
        if t > 256 * 1024 * 1024 {
            return Err(RarError::LimitExceeded("RAR PPMd model size"));
        }
        if self.allocated == t && !self.heap.is_empty() {
            return Ok(());
        }
        self.stop_sub_allocator();
        let alloc_len = t.saturating_add(64);
        let mut heap: Vec<u8> = Vec::new();
        heap.try_reserve_exact(alloc_len)
            .map_err(|_| RarError::LimitExceeded("RAR PPMd model allocation"))?;
        heap.resize(alloc_len, 0);
        self.heap = heap;
        self.allocated = t;
        self.heap_end = (t as u64 + 12).min(u32::MAX as u64) as u32;
        Ok(())
    }

    fn init_sub_allocator(&mut self) {
        self.free_list = [0; N_INDEXES];
        self.p_text = 0;
        let h = self.allocated as u64;
        let size2 = 12u64 * ((h / 8 / 12) * 7);
        let size1 = h - size2;
        self.units_start = size1 as u32;
        self.lo_unit = size1 as u32;
        self.fake_units_start = size1 as u32;
        self.hi_unit = (size1 + size2) as u32;
        self.glue_count = 0;

        let mut i = 0usize;
        let mut k = 1u8;
        while i < N1 {
            self.indx2units[i] = k;
            i += 1;
            k = k.wrapping_add(1);
        }
        k = k.wrapping_add(1); // 6
        while i < N1 + N2 {
            self.indx2units[i] = k;
            i += 1;
            k = k.wrapping_add(2);
        }
        k = k.wrapping_add(1); // 15
        while i < N1 + N2 + N3 {
            self.indx2units[i] = k;
            i += 1;
            k = k.wrapping_add(3);
        }
        k = k.wrapping_add(1); // 28
        while i < N_INDEXES {
            self.indx2units[i] = k;
            i += 1;
            k = k.wrapping_add(4);
        }

        let mut idx = 0usize;
        for kk in 0..128usize {
            while (self.indx2units[idx] as usize) < kk + 1 {
                idx += 1;
            }
            self.units2indx[kk] = idx as u8;
        }
    }

    #[inline]
    fn insert_node(&mut self, p: u32, indx: usize) {
        if indx >= N_INDEXES {
            return;
        }
        self.wr(p, self.free_list[indx]);
        self.free_list[indx] = p;
    }

    #[inline]
    fn remove_node(&mut self, indx: usize) -> u32 {
        let p = self.free_list[indx];
        if p == 0 {
            return 0;
        }
        self.free_list[indx] = self.rd(p);
        p
    }

    fn split_block(&mut self, pv: u32, old_indx: usize, new_indx: usize) {
        let mut udiff = self.indx2units[old_indx] as usize - self.indx2units[new_indx] as usize;
        let mut p = pv.wrapping_add(12 * self.indx2units[new_indx] as u32);
        let mut i = self.units2indx[udiff - 1] as usize;
        if self.indx2units[i] as usize != udiff {
            i -= 1;
            self.insert_node(p, i);
            let units = self.indx2units[i] as usize;
            p = p.wrapping_add(12 * units as u32);
            udiff -= units;
        }
        let idx = self.units2indx[udiff - 1] as usize;
        self.insert_node(p, idx);
    }

    fn glue_free_blocks(&mut self) {
        if self.lo_unit != self.hi_unit {
            self.wb(self.lo_unit, 0);
        }
        let mut s_next: u32 = SENTINEL;
        for i in 0..N_INDEXES {
            while self.free_list[i] != 0 {
                let p = self.remove_node(i);
                let old_next = s_next;
                self.wr(p.wrapping_add(4), old_next);
                self.wr(p.wrapping_add(8), SENTINEL);
                if old_next != SENTINEL {
                    self.wr(old_next.wrapping_add(8), p);
                }
                s_next = p;
                self.ww(p, 0xFFFF);
                self.ww(p.wrapping_add(2), self.indx2units[i] as u16);
            }
        }
        // Merge physically adjacent free blocks while keeping the temporary list.
        let mut p = s_next;
        while p != SENTINEL {
            loop {
                let nu = self.rw(p.wrapping_add(2)) as u32;
                let p1 = p.wrapping_add(12 * nu);
                if self.rw(p1) != 0xFFFF {
                    break;
                }
                let nu1 = self.rw(p1.wrapping_add(2)) as u32;
                if nu as usize + nu1 as usize >= 0x10000 {
                    break;
                }
                // Remove p1 from temporary list.
                let prev1 = self.rd(p1.wrapping_add(8));
                let next1 = self.rd(p1.wrapping_add(4));
                if prev1 == SENTINEL {
                    s_next = next1;
                } else {
                    self.wr(prev1.wrapping_add(4), next1);
                }
                if next1 != SENTINEL {
                    self.wr(next1.wrapping_add(8), prev1);
                }
                self.ww(p.wrapping_add(2), (nu + nu1) as u16);
            }
            p = self.rd(p.wrapping_add(4));
        }
        // Reinsert merged blocks split into pieces of at most 128 units.
        while s_next != SENTINEL {
            let p0 = s_next;
            let next0 = self.rd(p0.wrapping_add(4));
            let prev0 = self.rd(p0.wrapping_add(8));
            if prev0 == SENTINEL {
                s_next = next0;
            } else {
                self.wr(prev0.wrapping_add(4), next0);
            }
            if next0 != SENTINEL {
                self.wr(next0.wrapping_add(8), prev0);
            }
            let mut sz = self.rw(p0.wrapping_add(2)) as usize;
            let mut pcur = p0;
            while sz > 128 {
                self.insert_node(pcur, N_INDEXES - 1);
                sz -= 128;
                pcur = pcur.wrapping_add(12 * 128);
            }
            let mut i = self.units2indx[sz - 1] as usize;
            if self.indx2units[i] as usize != sz {
                i -= 1;
                let k = sz - self.indx2units[i] as usize;
                self.insert_node(pcur.wrapping_add(12 * (sz - k) as u32), k - 1);
            }
            self.insert_node(pcur, i);
        }
    }

    fn alloc_units_rare(&mut self, indx: usize) -> u32 {
        if self.glue_count == 0 {
            self.glue_count = 255;
            self.glue_free_blocks();
            if self.free_list[indx] != 0 {
                return self.remove_node(indx);
            }
        }
        let mut i = indx;
        loop {
            i += 1;
            if i == N_INDEXES {
                self.glue_count = self.glue_count.wrapping_sub(1);
                let j = 12u32 * self.indx2units[indx] as u32;
                let i_bytes = 12u32 * self.indx2units[indx] as u32;
                if self.fake_units_start > self.p_text && self.fake_units_start - self.p_text > j {
                    self.fake_units_start = self.fake_units_start.wrapping_sub(j);
                    self.units_start = self.units_start.wrapping_sub(i_bytes);
                    return self.units_start;
                }
                return 0;
            }
            if self.free_list[i] != 0 {
                let ret = self.remove_node(i);
                self.split_block(ret, i, indx);
                return ret;
            }
        }
    }

    fn alloc_units(&mut self, nu: u32) -> u32 {
        if nu == 0 || nu > 128 {
            return 0;
        }
        let indx = self.units2indx[(nu - 1) as usize] as usize;
        if self.free_list[indx] != 0 {
            return self.remove_node(indx);
        }
        let ret = self.lo_unit;
        let add = 12u32 * self.indx2units[indx] as u32;
        self.lo_unit = self.lo_unit.wrapping_add(add);
        if self.lo_unit <= self.hi_unit {
            return ret;
        }
        self.lo_unit = ret;
        self.alloc_units_rare(indx)
    }

    fn alloc_context(&mut self) -> u32 {
        if self.hi_unit != self.lo_unit {
            self.hi_unit = self.hi_unit.wrapping_sub(UNIT_SIZE);
            return self.hi_unit;
        }
        if self.free_list[0] != 0 {
            return self.remove_node(0);
        }
        self.alloc_units_rare(0)
    }

    fn copy_heap(&mut self, dst: u32, src: u32, bytes: usize) {
        let d = dst as usize;
        let s = src as usize;
        if s + bytes <= self.heap.len() && d + bytes <= self.heap.len() {
            self.heap.copy_within(s..s + bytes, d);
        }
    }

    fn expand_units(&mut self, old_ptr: u32, old_nu: u32) -> u32 {
        if old_nu == 0 || old_nu >= 128 {
            return 0;
        }
        let i0 = self.units2indx[(old_nu - 1) as usize] as usize;
        let i1 = self.units2indx[old_nu as usize] as usize;
        if i0 == i1 {
            return old_ptr;
        }
        let ptr = self.alloc_units(old_nu + 1);
        if ptr != 0 {
            self.copy_heap(ptr, old_ptr, 12 * old_nu as usize);
            self.insert_node(old_ptr, i0);
        }
        ptr
    }

    fn shrink_units(&mut self, old_ptr: u32, old_nu: u32, new_nu: u32) -> u32 {
        let i0 = self.units2indx[(old_nu - 1) as usize] as usize;
        let i1 = self.units2indx[(new_nu - 1) as usize] as usize;
        if i0 == i1 {
            return old_ptr;
        }
        if self.free_list[i1] != 0 {
            let ptr = self.remove_node(i1);
            self.copy_heap(ptr, old_ptr, 12 * new_nu as usize);
            self.insert_node(old_ptr, i0);
            ptr
        } else {
            self.split_block(old_ptr, i0, i1);
            old_ptr
        }
    }

    fn free_units(&mut self, ptr: u32, old_nu: u32) {
        if old_nu == 0 || old_nu > 128 {
            return;
        }
        let idx = self.units2indx[(old_nu - 1) as usize] as usize;
        self.insert_node(ptr, idx);
    }

    // ---- model initialization ------------------------------------------------

    fn restart_model_rare(&mut self) -> Result<()> {
        self.char_mask = [0; 256];
        self.init_sub_allocator();
        self.init_rl = -(if self.max_order < 12 {
            self.max_order
        } else {
            12
        }) - 1;
        let root = self.alloc_context();
        if root == 0 {
            return Err(RarError::LimitExceeded("RAR PPMd model"));
        }
        self.min_context = root;
        self.max_context = root;
        self.set_ctx_suffix(root, 0);
        self.order_fall = self.max_order;
        self.set_ctx_num_stats(root, 256);
        self.set_ctx_summ_freq(root, 257);
        let stats = self.alloc_units(128);
        if stats == 0 {
            return Err(RarError::LimitExceeded("RAR PPMd model"));
        }
        self.set_ctx_stats(root, stats);
        self.found_state = stats;
        self.run_length = self.init_rl;
        self.prev_success = 0;
        for i in 0..256u32 {
            self.set_state(
                stats + i * 6,
                State {
                    symbol: i as u8,
                    freq: 1,
                    successor: 0,
                },
            );
        }
        for (i, row) in self.bin_summ.iter_mut().enumerate() {
            for k in 0..8usize {
                for m in (0..64usize).step_by(8) {
                    row[k + m] = (BIN_SCALE as u16).wrapping_sub(INIT_BIN_ESC[k] / (i as u16 + 2));
                }
            }
        }
        for (i, row) in self.see2_cont.iter_mut().enumerate() {
            for item in row.iter_mut() {
                item.init((5 * i + 10) as u32);
            }
        }
        Ok(())
    }

    fn start_model(&mut self, max_order: i32) -> Result<()> {
        self.esc_count = 1;
        self.max_order = max_order;
        self.restart_model_rare()?;
        self.ns2_bs_indx[0] = 0;
        self.ns2_bs_indx[1] = 2;
        for v in self.ns2_bs_indx[2..11].iter_mut() {
            *v = 4;
        }
        for v in self.ns2_bs_indx[11..].iter_mut() {
            *v = 6;
        }
        self.ns2_indx[0] = 0;
        self.ns2_indx[1] = 1;
        self.ns2_indx[2] = 2;
        let mut i = 3usize;
        let mut m = 3u8;
        let mut step = 1usize;
        let mut k = step;
        while i < 256 {
            self.ns2_indx[i] = m;
            i += 1;
            k -= 1;
            if k == 0 {
                step += 1;
                k = step;
                m = m.wrapping_add(1);
            }
        }
        for v in self.hb2_flag[..0x40].iter_mut() {
            *v = 0;
        }
        for v in self.hb2_flag[0x40..].iter_mut() {
            *v = 8;
        }
        self.dummy_see.shift = PERIOD_BITS as u8;
        self.order_tables_init = true;
        Ok(())
    }

    pub(crate) fn decode_init(
        &mut self,
        r: &mut Rar4BitReader<'_>,
        esc_char: &mut u8,
    ) -> Result<()> {
        let p = r.get_aligned_char();
        let reset = (p & 0x20) != 0;
        let mut max_mb = 0u8;
        if reset {
            max_mb = r.get_aligned_char();
        } else if self.allocated == 0 {
            return Err(RarError::InvalidStream("RAR PPMd model is not initialized"));
        }
        if (p & 0x40) != 0 {
            *esc_char = r.get_aligned_char();
        }
        self.coder_init(r);
        if reset {
            let mut order = ((p & 0x1f) as i32) + 1;
            if order > 16 {
                order = 16 + (order - 16) * 3;
            }
            if order == 1 || order > MAX_O as i32 {
                self.stop_sub_allocator();
                return Err(RarError::InvalidStream("RAR PPMd invalid order"));
            }
            self.start_sub_allocator((max_mb as usize) + 1)?;
            self.start_model(order)?;
        }
        if self.min_context == 0 {
            return Err(RarError::InvalidStream("RAR PPMd model missing"));
        }
        Ok(())
    }

    // ---- context updates -----------------------------------------------------

    fn clear_mask(&mut self) {
        self.esc_count = 1;
        self.char_mask = [0; 256];
    }

    fn rescale(&mut self, ctx: u32) {
        let old_ns = self.ctx_num_stats(ctx) as i32;
        let stats = self.ctx_stats(ctx);
        let mut p = self.found_state;
        while p != stats {
            let prev = p.wrapping_sub(6);
            let a = self.state_at(p);
            let b = self.state_at(prev);
            self.set_state(p, b);
            self.set_state(prev, a);
            p = prev;
        }
        let mut first = self.state_at(stats);
        let first_freq = first.freq.wrapping_add(4);
        first.freq = first_freq;
        self.set_state(stats, first);
        let mut summ = self.ctx_summ_freq(ctx).wrapping_add(4) as i32;
        let mut esc_freq = summ - first_freq as i32;
        let adder = if self.order_fall != 0 { 1 } else { 0 };
        let new_first_freq = ((first_freq as i32 + adder) >> 1) as u8;
        self.set_state_freq(stats, new_first_freq);
        summ = new_first_freq as i32;
        let mut i = old_ns - 1;
        let mut p = stats;
        loop {
            p = p.wrapping_add(6);
            let old_freq = self.state_freq(p) as i32;
            esc_freq -= old_freq;
            let nf = ((old_freq + adder) >> 1) as u8;
            self.set_state_freq(p, nf);
            summ += nf as i32;
            if self.state_freq(p) > self.state_freq(p.wrapping_sub(6)) {
                let tmp = self.state_at(p);
                let mut p1 = p;
                loop {
                    let prev = self.state_at(p1.wrapping_sub(6));
                    self.set_state(p1, prev);
                    p1 = p1.wrapping_sub(6);
                    if p1 == stats || tmp.freq <= self.state_freq(p1.wrapping_sub(6)) {
                        break;
                    }
                }
                self.set_state(p1, tmp);
            }
            i -= 1;
            if i == 0 {
                break;
            }
        }
        let mut new_ns = old_ns;
        if self.state_freq(p) == 0 {
            loop {
                i += 1;
                p = p.wrapping_sub(6);
                if self.state_freq(p) != 0 {
                    break;
                }
            }
            esc_freq += i;
            new_ns = old_ns - i;
            self.set_ctx_num_stats(ctx, new_ns as u16);
            if new_ns == 1 {
                let mut tmp = self.state_at(stats);
                loop {
                    tmp.freq -= tmp.freq >> 1;
                    esc_freq >>= 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                self.free_units(stats, ((old_ns + 1) >> 1) as u32);
                self.set_ctx_one_state(ctx, tmp);
                self.found_state = ctx.wrapping_add(2);
                return;
            }
        }
        esc_freq -= esc_freq >> 1;
        summ += esc_freq;
        self.set_ctx_summ_freq(ctx, summ as u16);
        let n0 = ((old_ns + 1) >> 1) as u32;
        let n1 = ((new_ns + 1) >> 1) as u32;
        if n0 != n1 {
            let new_stats = self.shrink_units(stats, n0, n1);
            self.set_ctx_stats(ctx, new_stats);
        }
        self.found_state = self.ctx_stats(ctx);
    }

    fn update1(&mut self, ctx: u32, p: u32) {
        let stats = self.ctx_stats(ctx);
        self.found_state = p;
        let f = self.state_freq(p).wrapping_add(4);
        self.set_state_freq(p, f);
        self.set_ctx_summ_freq(ctx, self.ctx_summ_freq(ctx).wrapping_add(4));
        if p != stats && self.state_freq(p) > self.state_freq(p.wrapping_sub(6)) {
            let prev = p.wrapping_sub(6);
            let a = self.state_at(p);
            let b = self.state_at(prev);
            self.set_state(p, b);
            self.set_state(prev, a);
            self.found_state = prev;
            if self.state_freq(prev) > MAX_FREQ {
                self.rescale(ctx);
            }
        }
    }

    fn update2(&mut self, p: u32) {
        self.found_state = p;
        let f = self.state_freq(p).wrapping_add(4);
        self.set_state_freq(p, f);
        let ctx = self.min_context;
        self.set_ctx_summ_freq(ctx, self.ctx_summ_freq(ctx).wrapping_add(4));
        if self.state_freq(p) > MAX_FREQ {
            self.rescale(ctx);
        }
        self.esc_count = self.esc_count.wrapping_add(1);
        self.run_length = self.init_rl;
    }

    fn decode_bin_symbol(&mut self) -> Option<()> {
        let ctx = self.min_context;
        let rs_off = ctx.wrapping_add(2);
        let rs = self.state_at(rs_off);
        self.hi_bits_flag = self.hb2_flag[self.state_symbol(self.found_state) as usize];
        let suffix = self.ctx_suffix(ctx);
        if suffix == 0 {
            return None;
        }
        let suffix_ns = self.ctx_num_stats(suffix) as i32;
        if !(1..=256).contains(&suffix_ns) {
            return None;
        }
        let ix1 = rs.freq as i32 - 1;
        if !(0..128).contains(&ix1) {
            return None;
        }
        let run_term = ((self.run_length >> 26) as u32 & 0x20) as i32;
        let ix2 = self.prev_success as i32
            + self.ns2_bs_indx[(suffix_ns - 1) as usize] as i32
            + self.hi_bits_flag as i32
            + 2 * self.hb2_flag[rs.symbol as usize] as i32
            + run_term;
        if !(0..64).contains(&ix2) {
            return None;
        }
        let mut bs = self.bin_summ[ix1 as usize][ix2 as usize];
        let count = self.coder_get_shift_count(TOT_BITS)?;
        let mean = (bs as u32 + 32) >> PERIOD_BITS;
        if (count as i32) < bs as i32 {
            self.found_state = rs_off;
            let mut st = rs;
            if st.freq < 128 {
                st.freq += 1;
            }
            self.set_state(rs_off, st);
            self.coder.low_count = 0;
            self.coder.high_count = bs as u32;
            bs = (bs as u32 + INTERVAL - mean) as u16;
            self.bin_summ[ix1 as usize][ix2 as usize] = bs;
            self.prev_success = 1;
            self.run_length = self.run_length.wrapping_add(1);
        } else {
            self.coder.low_count = bs as u32;
            bs = (bs as u32).wrapping_sub(mean) as u16;
            self.bin_summ[ix1 as usize][ix2 as usize] = bs;
            self.coder.high_count = BIN_SCALE;
            self.init_esc = EXP_ESCAPE[(bs >> 10) as usize] as u32;
            self.num_masked = 1;
            self.char_mask[rs.symbol as usize] = self.esc_count;
            self.prev_success = 0;
            self.found_state = 0;
        }
        Some(())
    }

    fn decode_symbol1(&mut self) -> Option<()> {
        let ctx = self.min_context;
        let scale = self.ctx_summ_freq(ctx) as u32;
        self.coder.scale = scale;
        let stats = self.ctx_stats(ctx);
        let mut p = stats;
        let count = self.coder_get_count(scale)?;
        if count >= scale {
            return None;
        }
        let mut hi_cnt = self.state_freq(p) as i32;
        if (count as i32) < hi_cnt {
            self.coder.high_count = hi_cnt as u32;
            self.prev_success = (2 * hi_cnt > scale as i32) as u8;
            self.run_length = self.run_length.wrapping_add(self.prev_success as i32);
            self.found_state = p;
            let new_freq = (hi_cnt + 4) as u8;
            self.set_state_freq(p, new_freq);
            self.set_ctx_summ_freq(ctx, self.ctx_summ_freq(ctx).wrapping_add(4));
            if new_freq > MAX_FREQ {
                self.rescale(ctx);
            }
            self.coder.low_count = 0;
            return Some(());
        }
        if self.found_state == 0 {
            return None;
        }
        self.prev_success = 0;
        let num_stats = self.ctx_num_stats(ctx) as usize;
        let mut remaining = num_stats - 1;
        loop {
            p = p.wrapping_add(6);
            let f = self.state_freq(p) as i32;
            hi_cnt += f;
            if hi_cnt > count as i32 {
                let hi = hi_cnt as u32;
                self.coder.low_count = hi - f as u32;
                self.coder.high_count = hi;
                self.update1(ctx, p);
                return Some(());
            }
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
        let found_sym = self.state_symbol(self.found_state);
        self.hi_bits_flag = self.hb2_flag[found_sym as usize];
        self.coder.low_count = hi_cnt as u32;
        self.coder.high_count = scale;
        for idx in 0..num_stats {
            let sym = self.state_symbol(stats + (idx as u32) * 6);
            self.char_mask[sym as usize] = self.esc_count;
        }
        self.num_masked = num_stats as u32;
        self.found_state = 0;
        Some(())
    }

    fn make_esc_freq2(&mut self, diff: i32) -> Option<Option<(usize, usize)>> {
        let ctx = self.min_context;
        let num_stats = self.ctx_num_stats(ctx) as i32;
        if num_stats != 256 {
            let suffix = self.ctx_suffix(ctx);
            if suffix == 0 {
                return None;
            }
            let suffix_ns = self.ctx_num_stats(suffix) as i32;
            if diff <= 0 || diff > 256 {
                return None;
            }
            let row = self.ns2_indx[(diff - 1) as usize] as usize;
            let col = (((diff < suffix_ns - num_stats) as i32)
                + 2 * ((self.ctx_summ_freq(ctx) as i32) < 11 * num_stats) as i32
                + 4 * ((self.num_masked as i32) > diff) as i32
                + self.hi_bits_flag as i32) as usize;
            if row >= 25 || col >= 16 {
                return None;
            }
            let mean = self.see2_cont[row][col].get_mean();
            self.coder.scale = mean;
            Some(Some((row, col)))
        } else {
            self.coder.scale = 1;
            Some(None)
        }
    }

    fn decode_symbol2(&mut self) -> Option<()> {
        let ctx = self.min_context;
        let num_stats = self.ctx_num_stats(ctx) as u32;
        if self.num_masked > num_stats {
            return None;
        }
        let diff = num_stats - self.num_masked;
        let see_ref = self.make_esc_freq2(diff as i32)?;
        let stats_start = self.ctx_stats(ctx);
        let mut p = stats_start.wrapping_sub(6);
        let mut states: Vec<u32> = Vec::with_capacity(diff as usize);
        let mut hi_cnt = 0u32;
        let mut left = diff;
        while left > 0 {
            loop {
                p = p.wrapping_add(6);
                if p >= stats_start.wrapping_add(num_stats.wrapping_mul(6)) {
                    return None;
                }
                let sym = self.state_symbol(p);
                if self.char_mask[sym as usize] != self.esc_count {
                    break;
                }
            }
            hi_cnt = hi_cnt.wrapping_add(self.state_freq(p) as u32);
            if states.len() >= 256 {
                return None;
            }
            states.push(p);
            left -= 1;
        }
        let scale = self.coder.scale.wrapping_add(hi_cnt);
        self.coder.scale = scale;
        let count = self.coder_get_count(scale)?;
        if count >= scale {
            return None;
        }
        if count < hi_cnt {
            let mut acc = 0u32;
            let mut chosen = None;
            for &st in states.iter() {
                acc = acc.wrapping_add(self.state_freq(st) as u32);
                if acc > count {
                    chosen = Some((st, acc));
                    break;
                }
            }
            let (st, acc) = chosen?;
            let f = self.state_freq(st) as u32;
            self.coder.low_count = acc - f;
            self.coder.high_count = acc;
            if let Some((row, col)) = see_ref {
                self.see2_cont[row][col].update();
            } else {
                self.dummy_see.update();
            }
            self.update2(st);
            Some(())
        } else {
            self.coder.low_count = hi_cnt;
            self.coder.high_count = scale;
            for &st in states.iter() {
                let sym = self.state_symbol(st);
                self.char_mask[sym as usize] = self.esc_count;
            }
            if let Some((row, col)) = see_ref {
                self.see2_cont[row][col].summ =
                    self.see2_cont[row][col].summ.wrapping_add(scale as u16);
            } else {
                self.dummy_see.summ = self.dummy_see.summ.wrapping_add(scale as u16);
            }
            self.num_masked = num_stats;
            Some(())
        }
    }

    fn create_successors(&mut self, skip: bool, p1: Option<u32>) -> u32 {
        let up_branch = self.state_successor(self.found_state);
        let mut pc = self.min_context;
        let mut list: Vec<u32> = Vec::with_capacity(MAX_O);
        let mut p_opt: Option<u32>;

        if !skip {
            list.push(self.found_state);
            if self.ctx_suffix(pc) == 0 {
                return self.finish_create_successors(pc, &list, up_branch);
            }
        }
        if let Some(p1s) = p1 {
            p_opt = Some(p1s);
            pc = self.ctx_suffix(pc);
            if pc == 0 {
                return 0;
            }
            loop {
                let p = p_opt.unwrap();
                if self.state_successor(p) != up_branch {
                    pc = self.state_successor(p);
                    break;
                }
                if list.len() >= MAX_O {
                    return 0;
                }
                list.push(p);
                if self.ctx_suffix(pc) == 0 {
                    break;
                }
                pc = self.ctx_suffix(pc);
                p_opt = self.choose_successor_state(pc);
                if p_opt.is_none() {
                    return 0;
                }
            }
        } else {
            loop {
                pc = self.ctx_suffix(pc);
                if pc == 0 {
                    return 0;
                }
                p_opt = self.choose_successor_state(pc);
                let p = match p_opt {
                    Some(x) => x,
                    None => return 0,
                };
                if self.state_successor(p) != up_branch {
                    pc = self.state_successor(p);
                    break;
                }
                if list.len() >= MAX_O {
                    return 0;
                }
                list.push(p);
                if self.ctx_suffix(pc) == 0 {
                    break;
                }
            }
        }
        self.finish_create_successors(pc, &list, up_branch)
    }

    fn choose_successor_state(&self, pc: u32) -> Option<u32> {
        if self.ctx_num_stats(pc) != 1 {
            let stats = self.ctx_stats(pc);
            let num = self.ctx_num_stats(pc) as u32;
            let target = self.state_symbol(self.found_state);
            let mut p = stats;
            if self.state_symbol(p) != target {
                let mut found = false;
                for _ in 1..num {
                    p = p.wrapping_add(6);
                    if self.state_symbol(p) == target {
                        found = true;
                        break;
                    }
                }
                if !found {
                    return None;
                }
            }
            Some(p)
        } else {
            Some(pc.wrapping_add(2))
        }
    }

    fn finish_create_successors(&mut self, mut pc: u32, list: &[u32], up_branch: u32) -> u32 {
        if list.is_empty() {
            return pc;
        }
        let up_symbol = self.rb(up_branch);
        let up_successor = up_branch.wrapping_add(1);
        let up_freq: u8 = if self.ctx_num_stats(pc) != 1 {
            if pc <= self.p_text {
                return 0;
            }
            let stats = self.ctx_stats(pc);
            let num = self.ctx_num_stats(pc) as u32;
            let mut p = stats;
            if self.state_symbol(p) != up_symbol {
                let mut found = false;
                for _ in 1..num {
                    p = p.wrapping_add(6);
                    if self.state_symbol(p) == up_symbol {
                        found = true;
                        break;
                    }
                }
                if !found {
                    return 0;
                }
            }
            let cf = (self.state_freq(p) as u32).wrapping_sub(1);
            let s0 = (self.ctx_summ_freq(pc) as u32)
                .wrapping_sub(self.ctx_num_stats(pc) as u32)
                .wrapping_sub(cf);
            let v = if 2 * cf <= s0 {
                (5 * cf > s0) as u32
            } else if s0 == 0 {
                0
            } else {
                (2 * cf + 3 * s0 - 1) / (2 * s0)
            };
            (1 + v) as u8
        } else {
            self.ctx_one_state(pc).freq
        };
        let up_state = State {
            symbol: up_symbol,
            freq: up_freq,
            successor: up_successor,
        };
        for &state_off in list.iter().rev() {
            let new_ctx = self.alloc_context();
            if new_ctx == 0 {
                return 0;
            }
            self.set_ctx_num_stats(new_ctx, 1);
            self.set_ctx_one_state(new_ctx, up_state);
            self.set_ctx_suffix(new_ctx, pc);
            self.set_state_successor(state_off, new_ctx);
            pc = new_ctx;
        }
        pc
    }

    fn update_model(&mut self) -> Result<()> {
        let mut fs = self.state_at(self.found_state);
        let mut p_opt: Option<u32> = None;
        let suffix = self.ctx_suffix(self.min_context);
        if fs.freq < MAX_FREQ / 4 && suffix != 0 {
            let pc = suffix;
            if self.ctx_num_stats(pc) != 1 {
                let stats = self.ctx_stats(pc);
                let num = self.ctx_num_stats(pc) as u32;
                let mut p = stats;
                if self.state_symbol(p) != fs.symbol {
                    let mut found = false;
                    for _ in 1..num {
                        p = p.wrapping_add(6);
                        if self.state_symbol(p) == fs.symbol {
                            found = true;
                            break;
                        }
                    }
                    if !found {
                        p = stats;
                    } else if self.state_freq(p) >= self.state_freq(p.wrapping_sub(6)) {
                        let prev = p.wrapping_sub(6);
                        let a = self.state_at(p);
                        let b = self.state_at(prev);
                        self.set_state(p, b);
                        self.set_state(prev, a);
                        p = prev;
                    }
                }
                if self.state_freq(p) < MAX_FREQ - 9 {
                    let f = self.state_freq(p).wrapping_add(2);
                    self.set_state_freq(p, f);
                    self.set_ctx_summ_freq(pc, self.ctx_summ_freq(pc).wrapping_add(2));
                }
                p_opt = Some(p);
            } else {
                let p = pc.wrapping_add(2);
                let f = self.state_freq(p);
                if f < 32 {
                    self.set_state_freq(p, f + 1);
                }
                p_opt = Some(p);
            }
        }
        if self.order_fall == 0 {
            let succ = self.create_successors(true, p_opt);
            if succ == 0 {
                self.restart_model_rare()?;
                self.esc_count = 0;
                return Ok(());
            }
            self.set_state_successor(self.found_state, succ);
            self.min_context = succ;
            self.max_context = succ;
            return Ok(());
        }
        self.wb(self.p_text, fs.symbol);
        self.p_text = self.p_text.wrapping_add(1);
        let mut successor = self.p_text;
        if self.p_text >= self.fake_units_start {
            self.restart_model_rare()?;
            self.esc_count = 0;
            return Ok(());
        }
        if fs.successor != 0 {
            if fs.successor <= self.p_text {
                let cs = self.create_successors(false, p_opt);
                if cs == 0 {
                    self.restart_model_rare()?;
                    self.esc_count = 0;
                    return Ok(());
                }
                fs.successor = cs;
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                successor = fs.successor;
                if self.max_context != self.min_context {
                    self.p_text = self.p_text.wrapping_sub(1);
                }
            }
        } else {
            self.set_state_successor(self.found_state, successor);
            fs.successor = self.min_context;
        }

        let ns = self.ctx_num_stats(self.min_context) as u32;
        let s0 = (self.ctx_summ_freq(self.min_context) as u32)
            .wrapping_sub(ns)
            .wrapping_sub(fs.freq.wrapping_sub(1) as u32);
        let mut pc = self.max_context;
        while pc != self.min_context {
            let ns1 = self.ctx_num_stats(pc) as u32;
            let mut stats_pc = self.ctx_stats(pc);
            if ns1 != 1 {
                if ns1.is_multiple_of(2) {
                    let expanded = self.expand_units(stats_pc, ns1 >> 1);
                    if expanded == 0 {
                        self.restart_model_rare()?;
                        self.esc_count = 0;
                        return Ok(());
                    }
                    stats_pc = expanded;
                    self.set_ctx_stats(pc, stats_pc);
                }
                let add = (2 * ns1 < ns) as u16
                    + 2 * ((4 * ns1 <= ns && (self.ctx_summ_freq(pc) as u32) <= 8 * ns1) as u16);
                self.set_ctx_summ_freq(pc, self.ctx_summ_freq(pc).wrapping_add(add));
            } else {
                let p = self.alloc_units(1);
                if p == 0 {
                    self.restart_model_rare()?;
                    self.esc_count = 0;
                    return Ok(());
                }
                let one = self.ctx_one_state(pc);
                self.set_state(p, one);
                self.set_ctx_stats(pc, p);
                stats_pc = p;
                let mut f = one.freq as i32;
                if f < (MAX_FREQ as i32 / 4) - 1 {
                    f += f;
                } else {
                    f = MAX_FREQ as i32 - 4;
                }
                let f = f as u8;
                self.set_state_freq(p, f);
                let sf = (f as u32)
                    .wrapping_add(self.init_esc)
                    .wrapping_add((ns > 3) as u32);
                self.set_ctx_summ_freq(pc, sf as u16);
            }
            let mut cf = 2u32
                .wrapping_mul(fs.freq as u32)
                .wrapping_mul((self.ctx_summ_freq(pc) as u32).wrapping_add(6));
            let sf = s0.wrapping_add(self.ctx_summ_freq(pc) as u32);
            if cf < 6u32.wrapping_mul(sf) {
                cf = 1 + (cf > sf) as u32 + (cf >= 4u32.wrapping_mul(sf)) as u32;
                self.set_ctx_summ_freq(pc, self.ctx_summ_freq(pc).wrapping_add(3));
            } else {
                cf = 4
                    + (cf >= 9u32.wrapping_mul(sf)) as u32
                    + (cf >= 12u32.wrapping_mul(sf)) as u32
                    + (cf >= 15u32.wrapping_mul(sf)) as u32;
                self.set_ctx_summ_freq(pc, self.ctx_summ_freq(pc).wrapping_add(cf as u16));
            }
            let p = stats_pc.wrapping_add(ns1.wrapping_mul(6));
            self.set_state(
                p,
                State {
                    symbol: fs.symbol,
                    freq: cf as u8,
                    successor,
                },
            );
            self.set_ctx_num_stats(pc, (ns1 + 1) as u16);
            pc = self.ctx_suffix(pc);
        }
        self.max_context = fs.successor;
        self.min_context = fs.successor;
        Ok(())
    }

    pub(crate) fn decode_char(&mut self, r: &mut Rar4BitReader<'_>) -> Option<u8> {
        if self.min_context <= self.p_text || self.min_context > self.heap_end {
            return None;
        }
        if self.ctx_num_stats(self.min_context) != 1 {
            let stats = self.ctx_stats(self.min_context);
            if stats <= self.p_text || stats > self.heap_end {
                return None;
            }
            self.decode_symbol1()?;
        } else {
            self.decode_bin_symbol()?;
        }
        self.coder_decode_update();
        while self.found_state == 0 {
            self.coder_normalize(r);
            loop {
                self.order_fall += 1;
                self.min_context = self.ctx_suffix(self.min_context);
                if self.min_context <= self.p_text || self.min_context > self.heap_end {
                    return None;
                }
                if self.ctx_num_stats(self.min_context) != self.num_masked as u16 {
                    break;
                }
            }
            self.decode_symbol2()?;
            self.coder_decode_update();
        }
        let symbol = self.state_symbol(self.found_state);
        if self.order_fall == 0 && self.state_successor(self.found_state) > self.p_text {
            let succ = self.state_successor(self.found_state);
            self.min_context = succ;
            self.max_context = succ;
        } else {
            self.update_model().ok()?;
            if self.esc_count == 0 {
                self.clear_mask();
            }
        }
        self.coder_normalize(r);
        Some(symbol)
    }
}
