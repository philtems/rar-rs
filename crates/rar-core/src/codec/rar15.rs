//! RAR 1.3–1.5 (`UNP_VER` 10/13/15) adaptive LZ decoder.
//!
//! This is a faithful port of UnRAR's `Unpack15` (`unpack15.cpp`).
//! The state (window and all adaptive tables) persists across solid files.

use crate::codec::rar4::Rar4BitReader;
use crate::error::{RarError, Result};

const WIN_SIZE: usize = 0x10000;
const WIN_MASK: usize = WIN_SIZE - 1;

const START_L1: usize = 2;
const DEC_L1: &[u32] = &[
    0x8000, 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf200, 0xffff,
];
const POS_L1: &[u32] = &[0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32];

const START_L2: usize = 3;
const DEC_L2: &[u32] = &[
    0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf240, 0xffff,
];
const POS_L2: &[u32] = &[0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36];

const START_HF0: usize = 4;
const DEC_HF0: &[u32] = &[
    0x8000, 0xc000, 0xe000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xffff,
];
const POS_HF0: &[u32] = &[0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33];

const START_HF1: usize = 5;
const DEC_HF1: &[u32] = &[
    0x2000, 0xc000, 0xe000, 0xf000, 0xf200, 0xf200, 0xf7e0, 0xffff,
];
const POS_HF1: &[u32] = &[0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127];

const START_HF2: usize = 5;
const DEC_HF2: &[u32] = &[
    0x1000, 0x2400, 0x8000, 0xc000, 0xfa00, 0xffff, 0xffff, 0xffff,
];
const POS_HF2: &[u32] = &[0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0];

const START_HF3: usize = 6;
const DEC_HF3: &[u32] = &[0x800, 0x2400, 0xee00, 0xfe80, 0xffff, 0xffff, 0xffff];
const POS_HF3: &[u32] = &[0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0];

const START_HF4: usize = 8;
const DEC_HF4: &[u32] = &[0xff00, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff];
const POS_HF4: &[u32] = &[0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0];

const SHORT_LEN1: [u32; 16] = [1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0];
const SHORT_XOR1: [u32; 16] = [
    0, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0, 0,
];
const SHORT_LEN2: [u32; 16] = [2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0];
const SHORT_XOR2: [u32; 16] = [
    0, 0x40, 0x60, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0, 0,
];

pub struct Rar15Decoder {
    window: Vec<u8>,
    unp_ptr: usize,
    prev_ptr: usize,
    first_win_done: bool,

    ch_set: [u16; 256],
    ch_set_a: [u16; 256],
    ch_set_b: [u16; 256],
    ch_set_c: [u16; 256],
    n_to_pl: [u8; 256],
    n_to_pl_b: [u8; 256],
    n_to_pl_c: [u8; 256],

    flag_buf: u32,
    avr_plc: u32,
    avr_plc_b: u32,
    avr_ln1: u32,
    avr_ln2: u32,
    avr_ln3: u32,
    buf60: u32,
    num_huf: i32,
    st_mode: i32,
    l_count: i32,
    flags_cnt: i32,
    nhfb: u32,
    nlzb: u32,
    max_dist3: u32,

    old_dist: [u32; 4],
    old_dist_ptr: usize,
    last_dist: u32,
    last_len: u32,
}

impl Default for Rar15Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar15Decoder {
    pub fn new() -> Self {
        let mut d = Self {
            window: vec![0u8; WIN_SIZE],
            unp_ptr: 0,
            prev_ptr: 0,
            first_win_done: false,
            ch_set: [0; 256],
            ch_set_a: [0; 256],
            ch_set_b: [0; 256],
            ch_set_c: [0; 256],
            n_to_pl: [0; 256],
            n_to_pl_b: [0; 256],
            n_to_pl_c: [0; 256],
            flag_buf: 0,
            avr_plc: 0,
            avr_plc_b: 0,
            avr_ln1: 0,
            avr_ln2: 0,
            avr_ln3: 0,
            buf60: 0,
            num_huf: 0,
            st_mode: 0,
            l_count: 0,
            flags_cnt: 0,
            nhfb: 0,
            nlzb: 0,
            max_dist3: 0,
            old_dist: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_len: 0,
        };
        d.reset_state();
        d
    }

    fn reset_state(&mut self) {
        self.unp_ptr = 0;
        self.prev_ptr = 0;
        self.first_win_done = false;
        self.old_dist = [0; 4];
        self.old_dist_ptr = 0;
        self.last_dist = 0;
        self.last_len = 0;
        self.avr_plc_b = 0;
        self.avr_ln1 = 0;
        self.avr_ln2 = 0;
        self.avr_ln3 = 0;
        self.num_huf = 0;
        self.buf60 = 0;
        self.avr_plc = 0x3500;
        self.max_dist3 = 0x2001;
        self.nhfb = 0x80;
        self.nlzb = 0x80;
        self.flags_cnt = 0;
        self.flag_buf = 0;
        self.st_mode = 0;
        self.l_count = 0;
        self.init_huff();
    }

    fn init_huff(&mut self) {
        for i in 0..256usize {
            let iu = i as u32;
            self.ch_set[i] = (iu << 8) as u16;
            self.ch_set_b[i] = (iu << 8) as u16;
            self.ch_set_a[i] = i as u16;
            self.ch_set_c[i] = ((0u32.wrapping_sub(iu) & 0xff) << 8) as u16;
        }
        self.n_to_pl = [0; 256];
        self.n_to_pl_b = [0; 256];
        self.n_to_pl_c = [0; 256];
        Self::corr_huff(&mut self.ch_set_b, &mut self.n_to_pl_b);
    }

    fn corr_huff(set: &mut [u16; 256], num_to_place: &mut [u8; 256]) {
        for (i, group) in (0..8u8).rev().enumerate() {
            let start = i * 32;
            for entry in &mut set[start..start + 32] {
                *entry = (*entry & 0xff00) | group as u16;
            }
        }
        *num_to_place = [0; 256];
        for i in (0..7usize).rev() {
            num_to_place[i] = ((7 - i) * 32) as u8;
        }
    }

    fn corr_l(&mut self) {
        Self::corr_huff(&mut self.ch_set, &mut self.n_to_pl);
    }

    fn corr_b(&mut self) {
        Self::corr_huff(&mut self.ch_set_b, &mut self.n_to_pl_b);
    }

    fn corr_c(&mut self) {
        Self::corr_huff(&mut self.ch_set_c, &mut self.n_to_pl_c);
    }

    fn promote_l(&mut self, place: usize) {
        loop {
            let cur = self.ch_set[place] as u32;
            let low = (cur & 0xff) as usize;
            let new_place = self.n_to_pl[low] as usize;
            self.n_to_pl[low] = self.n_to_pl[low].wrapping_add(1);
            let next = cur.wrapping_add(1);
            if (next & 0xff) > 0xa1 {
                self.corr_l();
                continue;
            }
            self.ch_set[place] = self.ch_set[new_place];
            self.ch_set[new_place] = next as u16;
            return;
        }
    }

    fn decode_num(
        r: &mut Rar4BitReader<'_>,
        start_pos: usize,
        dec_tab: &[u32],
        pos_tab: &[u32],
    ) -> u32 {
        let num = r.peek_bits(16) & 0xfff0;
        let mut i = 0usize;
        let mut start = start_pos;
        while dec_tab[i] <= num {
            start += 1;
            i += 1;
        }
        r.skip(start as u32);
        let base = if i > 0 { dec_tab[i - 1] } else { 0 };
        ((num - base) >> (16 - start)) + pos_tab[start]
    }

    fn copy_string15(&mut self, distance: u32, length: u32, out: &mut Vec<u8>, expected: u64) {
        let zero_fill = (!self.first_win_done && distance > self.unp_ptr as u32)
            || distance as usize > WIN_SIZE
            || distance == 0;
        if zero_fill {
            for _ in 0..length {
                let p = self.unp_ptr;
                self.window[p] = 0;
                if (out.len() as u64) < expected {
                    out.push(0);
                }
                self.unp_ptr = (p + 1) & WIN_MASK;
            }
        } else {
            let dist = distance as usize;
            for _ in 0..length {
                let src = self.unp_ptr.wrapping_add(WIN_SIZE).wrapping_sub(dist) & WIN_MASK;
                let b = self.window[src];
                let p = self.unp_ptr;
                self.window[p] = b;
                if (out.len() as u64) < expected {
                    out.push(b);
                }
                self.unp_ptr = (p + 1) & WIN_MASK;
            }
        }
    }

    fn get_flags_buf(&mut self, r: &mut Rar4BitReader<'_>) -> Result<()> {
        let place = Self::decode_num(r, START_HF2, DEC_HF2, POS_HF2) as usize;
        if place >= 256 {
            return Ok(());
        }
        let mut idx = place;
        loop {
            let flags = self.ch_set_c[idx] as u32;
            self.flag_buf = flags >> 8;
            let low = (flags & 0xff) as usize;
            let new_place = self.n_to_pl_c[low] as usize;
            self.n_to_pl_c[low] = self.n_to_pl_c[low].wrapping_add(1);
            let next = flags.wrapping_add(1);
            if (next & 0xff) != 0 {
                self.ch_set_c[idx] = self.ch_set_c[new_place];
                self.ch_set_c[new_place] = next as u16;
                return Ok(());
            }
            self.corr_c();
            // Reload the entry after retagging (high byte is preserved).
            idx = place;
            let _ = idx;
        }
    }

    fn short_lz(
        &mut self,
        r: &mut Rar4BitReader<'_>,
        out: &mut Vec<u8>,
        expected: u64,
    ) -> Result<()> {
        self.num_huf = 0;
        let mut bit_field = r.peek_bits(16);
        if self.l_count == 2 {
            r.skip(1);
            if bit_field >= 0x8000 {
                let d = self.last_dist;
                let l = self.last_len;
                self.copy_string15(d, l, out, expected);
                return Ok(());
            }
            bit_field <<= 1;
            self.l_count = 0;
        }
        let bf = (bit_field >> 8) & 0xff;
        let mut length = 0usize;
        if self.avr_ln1 < 37 {
            let mut found = false;
            for idx in 0..15usize {
                let len = if idx == 1 {
                    self.buf60 + 3
                } else {
                    SHORT_LEN1[idx]
                };
                if len == 0 || len > 8 {
                    continue;
                }
                let mask = !(0xffu32 >> len);
                if ((bf ^ SHORT_XOR1[idx]) & mask) == 0 {
                    r.skip(len);
                    length = idx;
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(RarError::InvalidStream("RAR 1.5 short length code"));
            }
        } else {
            let mut found = false;
            for idx in 0..15usize {
                let len = if idx == 3 {
                    self.buf60 + 3
                } else {
                    SHORT_LEN2[idx]
                };
                if len == 0 || len > 8 {
                    continue;
                }
                let mask = !(0xffu32 >> len);
                if ((bf ^ SHORT_XOR2[idx]) & mask) == 0 {
                    r.skip(len);
                    length = idx;
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(RarError::InvalidStream("RAR 1.5 short length code"));
            }
        }

        if length >= 9 {
            if length == 9 {
                self.l_count += 1;
                let d = self.last_dist;
                let l = self.last_len;
                self.copy_string15(d, l, out, expected);
                return Ok(());
            }
            if length == 14 {
                self.l_count = 0;
                let len = Self::decode_num(r, START_L2, DEC_L2, POS_L2) + 5;
                let dist = (r.peek_bits(16) >> 1) | 0x8000;
                r.skip(15);
                self.last_len = len;
                self.last_dist = dist;
                self.copy_string15(dist, len, out, expected);
                return Ok(());
            }
            self.l_count = 0;
            let save_length = length;
            let old_idx = self.old_dist_ptr.wrapping_sub(save_length - 9) & 3;
            let distance = self.old_dist[old_idx];
            let mut len = Self::decode_num(r, START_L1, DEC_L1, POS_L1) + 2;
            if len == 0x101 && save_length == 10 {
                self.buf60 ^= 1;
                return Ok(());
            }
            if distance > 256 {
                len += 1;
            }
            if distance >= self.max_dist3 {
                len += 1;
            }
            self.old_dist[self.old_dist_ptr] = distance;
            self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
            self.last_len = len;
            self.last_dist = distance;
            self.copy_string15(distance, len, out, expected);
            return Ok(());
        }

        self.l_count = 0;
        self.avr_ln1 = self.avr_ln1.wrapping_add(length as u32);
        self.avr_ln1 -= self.avr_ln1 >> 4;
        let mut place = (Self::decode_num(r, START_HF2, DEC_HF2, POS_HF2) & 0xff) as usize;
        let distance_base = self.ch_set_a[place] as u32;
        if place > 0 {
            place -= 1;
            let last = self.ch_set_a[place];
            self.ch_set_a[place + 1] = last;
            self.ch_set_a[place] = distance_base as u16;
        }
        let len = length as u32 + 2;
        let distance = distance_base + 1;
        self.old_dist[self.old_dist_ptr] = distance;
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
        self.last_len = len;
        self.last_dist = distance;
        self.copy_string15(distance, len, out, expected);
        Ok(())
    }

    fn long_lz(
        &mut self,
        r: &mut Rar4BitReader<'_>,
        out: &mut Vec<u8>,
        expected: u64,
    ) -> Result<()> {
        self.num_huf = 0;
        self.nlzb = self.nlzb.wrapping_add(16);
        if self.nlzb > 0xff {
            self.nlzb = 0x90;
            self.nhfb >>= 1;
        }
        let old_avr2 = self.avr_ln2;
        let bit_field = r.peek_bits(16);
        let length = if self.avr_ln2 >= 122 {
            Self::decode_num(r, START_L2, DEC_L2, POS_L2)
        } else if self.avr_ln2 >= 64 {
            Self::decode_num(r, START_L1, DEC_L1, POS_L1)
        } else if bit_field < 0x100 {
            r.skip(16);
            bit_field
        } else {
            let mut len = 0u32;
            loop {
                if len >= 16 {
                    return Err(RarError::InvalidStream("RAR 1.5 long length code"));
                }
                if ((bit_field.wrapping_shl(len)) & 0x8000) != 0 {
                    break;
                }
                len += 1;
            }
            r.skip(len + 1);
            len
        };
        self.avr_ln2 = self.avr_ln2.wrapping_add(length);
        self.avr_ln2 -= self.avr_ln2 >> 5;

        let bit_field = r.peek_bits(16);
        let distance_place = if self.avr_plc_b > 0x28ff {
            Self::decode_num(r, START_HF2, DEC_HF2, POS_HF2)
        } else if self.avr_plc_b > 0x6ff {
            Self::decode_num(r, START_HF1, DEC_HF1, POS_HF1)
        } else {
            Self::decode_num(r, START_HF0, DEC_HF0, POS_HF0)
        };
        let _ = bit_field;
        self.avr_plc_b = self.avr_plc_b.wrapping_add(distance_place);
        self.avr_plc_b -= self.avr_plc_b >> 8;
        let place = (distance_place & 0xff) as usize;
        let mut distance;
        let mut new_place;
        loop {
            distance = self.ch_set_b[place] as u32;
            let low = (distance & 0xff) as usize;
            new_place = self.n_to_pl_b[low] as usize;
            self.n_to_pl_b[low] = self.n_to_pl_b[low].wrapping_add(1);
            distance = distance.wrapping_add(1);
            if (distance & 0xff) == 0 {
                self.corr_b();
            } else {
                break;
            }
        }
        self.ch_set_b[place] = self.ch_set_b[new_place];
        self.ch_set_b[new_place] = distance as u16;
        let distance = ((distance & 0xff00) | (r.peek_bits(16) >> 8)) >> 1;
        r.skip(7);

        let old_avr3 = self.avr_ln3;
        if length != 1 && length != 4 {
            if length == 0 && distance <= self.max_dist3 {
                self.avr_ln3 = self.avr_ln3.wrapping_add(1);
                self.avr_ln3 -= self.avr_ln3 >> 8;
            } else if self.avr_ln3 > 0 {
                self.avr_ln3 -= 1;
            }
        }
        let mut len = length + 3;
        if distance >= self.max_dist3 {
            len += 1;
        }
        if distance <= 256 {
            len += 8;
        }
        if old_avr3 > 0xb0 || (self.avr_plc >= 0x2a00 && old_avr2 < 0x40) {
            self.max_dist3 = 0x7f00;
        } else {
            self.max_dist3 = 0x2001;
        }
        self.old_dist[self.old_dist_ptr] = distance;
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
        self.last_len = len;
        self.last_dist = distance;
        self.copy_string15(distance, len, out, expected);
        Ok(())
    }

    fn huff_decode(
        &mut self,
        r: &mut Rar4BitReader<'_>,
        out: &mut Vec<u8>,
        expected: u64,
    ) -> Result<()> {
        let bit_field = r.peek_bits(16);
        let mut byte_place: i32 = if self.avr_plc > 0x75ff {
            Self::decode_num(r, START_HF4, DEC_HF4, POS_HF4)
        } else if self.avr_plc > 0x5dff {
            Self::decode_num(r, START_HF3, DEC_HF3, POS_HF3)
        } else if self.avr_plc > 0x35ff {
            Self::decode_num(r, START_HF2, DEC_HF2, POS_HF2)
        } else if self.avr_plc > 0x0dff {
            Self::decode_num(r, START_HF1, DEC_HF1, POS_HF1)
        } else {
            Self::decode_num(r, START_HF0, DEC_HF0, POS_HF0)
        } as i32
            & 0xff;
        if self.st_mode != 0 {
            if byte_place == 0 && bit_field > 0x0fff {
                byte_place = 0x100;
            }
            byte_place -= 1;
            if byte_place == -1 {
                let bf = r.peek_bits(16);
                r.skip(1);
                if (bf & 0x8000) != 0 {
                    self.num_huf = 0;
                    self.st_mode = 0;
                    return Ok(());
                } else {
                    let length = if (bf & 0x4000) != 0 { 4 } else { 3 };
                    r.skip(1);
                    let place = Self::decode_num(r, START_HF2, DEC_HF2, POS_HF2);
                    let distance = (place << 5) | (r.peek_bits(16) >> 11);
                    r.skip(5);
                    self.copy_string15(distance, length, out, expected);
                    return Ok(());
                }
            }
        } else {
            let old = self.num_huf;
            self.num_huf = self.num_huf.wrapping_add(1);
            if old >= 16 && self.flags_cnt == 0 {
                self.st_mode = 1;
            }
        }
        let bp = byte_place as usize;
        self.avr_plc = self.avr_plc.wrapping_add(bp as u32);
        self.avr_plc -= self.avr_plc >> 8;
        self.nhfb = self.nhfb.wrapping_add(16);
        if self.nhfb > 0xff {
            self.nhfb = 0x90;
            self.nlzb >>= 1;
        }
        let sym = (self.ch_set[bp] >> 8) as u8;
        let p = self.unp_ptr;
        self.window[p] = sym;
        if (out.len() as u64) < expected {
            out.push(sym);
        }
        self.unp_ptr = (p + 1) & WIN_MASK;
        self.promote_l(bp);
        Ok(())
    }

    /// Decode one RAR 1.3–1.5 member.
    pub fn decode_file(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        solid: bool,
    ) -> Result<Vec<u8>> {
        if !solid {
            self.reset_state();
        } else {
            self.flags_cnt = 0;
            self.flag_buf = 0;
            self.st_mode = 0;
            self.l_count = 0;
        }
        let mut r = Rar4BitReader::new(packed);
        let mut out = Vec::new();
        if unpacked_size > 0 {
            let reserve = unpacked_size.min(16 * 1024 * 1024) as usize;
            let _ = out.try_reserve(reserve);
        }
        if unpacked_size == 0 {
            return Ok(out);
        }
        self.get_flags_buf(&mut r)?;
        self.flags_cnt = 8;
        let max_input_bits = packed.len().saturating_mul(8).saturating_add(64);
        while (out.len() as u64) < unpacked_size {
            if r.bit_pos() > max_input_bits {
                return Err(RarError::Truncated("RAR 1.5 compressed stream"));
            }
            if self.prev_ptr > self.unp_ptr {
                self.first_win_done = true;
            }
            self.prev_ptr = self.unp_ptr;
            if self.st_mode != 0 {
                self.huff_decode(&mut r, &mut out, unpacked_size)?;
                continue;
            }
            self.flags_cnt -= 1;
            if self.flags_cnt < 0 {
                self.get_flags_buf(&mut r)?;
                self.flags_cnt = 7;
            }
            if (self.flag_buf & 0x80) != 0 {
                self.flag_buf <<= 1;
                if self.nlzb > self.nhfb {
                    self.long_lz(&mut r, &mut out, unpacked_size)?;
                } else {
                    self.huff_decode(&mut r, &mut out, unpacked_size)?;
                }
            } else {
                self.flag_buf <<= 1;
                self.flags_cnt -= 1;
                if self.flags_cnt < 0 {
                    self.get_flags_buf(&mut r)?;
                    self.flags_cnt = 7;
                }
                if (self.flag_buf & 0x80) != 0 {
                    self.flag_buf <<= 1;
                    if self.nlzb > self.nhfb {
                        self.huff_decode(&mut r, &mut out, unpacked_size)?;
                    } else {
                        self.long_lz(&mut r, &mut out, unpacked_size)?;
                    }
                } else {
                    self.flag_buf <<= 1;
                    self.short_lz(&mut r, &mut out, unpacked_size)?;
                }
            }
        }
        Ok(out)
    }
}
