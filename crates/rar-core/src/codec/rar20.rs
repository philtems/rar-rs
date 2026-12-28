//! RAR 2.0/2.5 (`UNP_VER` 20/26) decoder.
//!
//! Port of UnRAR's `Unpack20` (`unpack20.cpp`), including Huffman blocks,
//! repeated distances, short matches and the adaptive audio predictor.

use crate::codec::rar4::Rar4BitReader;
use crate::error::{RarError, Result};

const NC20: usize = 298;
const DC20: usize = 48;
const RC20: usize = 28;
const BC20: usize = 19;
const MC20: usize = 257;
const TABLE_SLOTS: usize = MC20 * 4;
const TEXT_TABLE_SIZE: usize = NC20 + DC20 + RC20;

const L_DECODE: [u32; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const L_BITS: [u32; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const D_DECODE: [u32; 48] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
];
const D_BITS: [u32; 48] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];
const SD_DECODE: [u32; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SD_BITS: [u32; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

#[derive(Clone)]
struct Huff20 {
    count: [u16; 16],
    first: [u32; 16],
    start: [u32; 16],
    symbols: Vec<u16>,
}

impl Huff20 {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut count = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(RarError::InvalidStream("RAR 2.0 Huffman length > 15"));
            }
            if len > 0 {
                count[len as usize] += 1;
            }
        }
        let mut first = [0u32; 16];
        let mut start = [0u32; 16];
        let mut code = 0u32;
        let mut index = 0u32;
        for len in 1..=15 {
            first[len] = code;
            start[len] = index;
            index += count[len] as u32;
            if code + count[len] as u32 > (1u32 << len) {
                return Err(RarError::InvalidStream(
                    "oversubscribed RAR 2.0 Huffman code",
                ));
            }
            code = (code + count[len] as u32) << 1;
        }
        let mut symbols = Vec::with_capacity(lengths.len());
        for len in 1..=15 {
            for (sym, &l) in lengths.iter().enumerate() {
                if l as usize == len {
                    symbols.push(sym as u16);
                }
            }
        }
        Ok(Self {
            count,
            first,
            start,
            symbols,
        })
    }

    fn empty() -> Self {
        Self {
            count: [0; 16],
            first: [0; 16],
            start: [0; 16],
            symbols: Vec::new(),
        }
    }

    /// UnRAR DecodeNumber: invalid/empty codes consume 15 bits and yield 0.
    fn decode(&self, r: &mut Rar4BitReader<'_>) -> u16 {
        let bits = r.peek_bits(15);
        let mut code = 0u32;
        for len in 1..=15usize {
            let bit = (bits >> (15 - len)) & 1;
            code = (code << 1) | bit;
            let count = self.count[len] as u32;
            if count > 0 && code >= self.first[len] {
                let delta = code - self.first[len];
                if delta < count {
                    let idx = (self.start[len] + delta) as usize;
                    r.skip(len as u32);
                    return self.symbols.get(idx).copied().unwrap_or(0);
                }
            }
        }
        r.skip(15);
        0
    }
}

#[derive(Clone, Copy, Default)]
struct AudioVars {
    k: [i32; 5],
    d: [i32; 4],
    last_delta: i32,
    last_char: i32,
    dif: [u32; 11],
    byte_count: u32,
}

#[derive(Clone)]
struct TextTables {
    ld: Huff20,
    dd: Huff20,
    rd: Huff20,
}

pub struct Rar20Decoder {
    window: Vec<u8>,
    win_size: usize,
    win_mask: usize,
    unp_ptr: usize,
    prev_ptr: usize,
    first_win_done: bool,

    old_dist: [u32; 4],
    old_dist_ptr: usize,
    last_dist: u32,
    last_len: u32,

    old_table20: [u8; TABLE_SLOTS],
    tables_read2: bool,
    audio_block: bool,
    channels: usize,
    cur_channel: usize,
    channel_delta: i32,
    aud_v: [AudioVars; 4],
    md: [Huff20; 4],
    text: TextTables,
}

impl Rar20Decoder {
    pub fn new(window_size: u64) -> Self {
        let mut ws = (window_size as usize).clamp(0x10_0000, 0x400000);
        if !ws.is_power_of_two() {
            ws = ws.next_power_of_two();
        }
        let empty = Huff20::empty();
        let mut d = Self {
            window: vec![0u8; ws],
            win_size: ws,
            win_mask: ws - 1,
            unp_ptr: 0,
            prev_ptr: 0,
            first_win_done: false,
            old_dist: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_len: 0,
            old_table20: [0; TABLE_SLOTS],
            tables_read2: false,
            audio_block: false,
            channels: 1,
            cur_channel: 0,
            channel_delta: 0,
            aud_v: [AudioVars::default(); 4],
            md: [empty.clone(), empty.clone(), empty.clone(), empty],
            text: TextTables {
                ld: Huff20::empty(),
                dd: Huff20::empty(),
                rd: Huff20::empty(),
            },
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
        self.old_table20 = [0; TABLE_SLOTS];
        self.tables_read2 = false;
        self.audio_block = false;
        self.channels = 1;
        self.cur_channel = 0;
        self.channel_delta = 0;
        self.aud_v = [AudioVars::default(); 4];
        self.md = [
            Huff20::empty(),
            Huff20::empty(),
            Huff20::empty(),
            Huff20::empty(),
        ];
        self.text = TextTables {
            ld: Huff20::empty(),
            dd: Huff20::empty(),
            rd: Huff20::empty(),
        };
    }

    fn read_tables20(&mut self, r: &mut Rar4BitReader<'_>) -> Result<()> {
        let max_bits = r.data_len().saturating_mul(8).saturating_add(64);
        let f = r.peek_bits(16);
        self.audio_block = (f & 0x8000) != 0;
        if (f & 0x4000) == 0 {
            self.old_table20 = [0; TABLE_SLOTS];
        }
        r.skip(2);
        let table_size: usize = if self.audio_block {
            self.channels = (((f >> 12) & 3) as usize) + 1;
            if self.cur_channel >= self.channels {
                self.cur_channel = 0;
            }
            r.skip(2);
            MC20 * self.channels
        } else {
            TEXT_TABLE_SIZE
        };

        let mut bit_lengths = [0u8; BC20];
        for bl in &mut bit_lengths {
            *bl = r.read_bits(4) as u8;
        }
        let bc = Huff20::from_lengths(&bit_lengths)?;
        let mut table = [0u8; TABLE_SLOTS];
        let mut i = 0usize;
        while i < table_size {
            if r.bit_pos() > max_bits {
                return Err(RarError::Truncated("RAR 2.0 Huffman table"));
            }
            let number = bc.decode(r);
            match number {
                0..=15 => {
                    table[i] = ((number as u8) + self.old_table20[i]) & 0x0f;
                    i += 1;
                }
                16 => {
                    let n = (r.read_bits(2) as usize) + 3;
                    if i == 0 {
                        return Err(RarError::InvalidStream(
                            "RAR 2.0 repeat previous length at first position",
                        ));
                    }
                    let mut left = n;
                    while left > 0 && i < table_size {
                        table[i] = table[i - 1];
                        i += 1;
                        left -= 1;
                    }
                }
                17 => {
                    let n = (r.read_bits(3) as usize) + 3;
                    let mut left = n;
                    while left > 0 && i < table_size {
                        table[i] = 0;
                        i += 1;
                        left -= 1;
                    }
                }
                _ => {
                    let n = (r.read_bits(7) as usize) + 11;
                    let mut left = n;
                    while left > 0 && i < table_size {
                        table[i] = 0;
                        i += 1;
                        left -= 1;
                    }
                }
            }
        }
        self.tables_read2 = true;
        if self.audio_block {
            for c in 0..self.channels {
                let start = c * MC20;
                self.md[c] = Huff20::from_lengths(&table[start..start + MC20])?;
            }
        } else {
            self.text.ld = Huff20::from_lengths(&table[0..NC20])?;
            self.text.dd = Huff20::from_lengths(&table[NC20..NC20 + DC20])?;
            self.text.rd = Huff20::from_lengths(&table[NC20 + DC20..NC20 + DC20 + RC20])?;
        }
        self.old_table20[..table_size].copy_from_slice(&table[..table_size]);
        Ok(())
    }

    fn read_last_tables(&mut self, r: &mut Rar4BitReader<'_>) {
        if r.byte_pos().saturating_add(5) > r.data_len() {
            return;
        }
        if self.audio_block {
            let ch = self.cur_channel.min(3);
            if self.md[ch].decode(r) == 256 {
                let _ = self.read_tables20(r);
            }
        } else if self.text.ld.decode(r) == 269 {
            let _ = self.read_tables20(r);
        }
    }

    fn copy_string(&mut self, length: u32, distance: u32, out: &mut Vec<u8>, expected: u64) {
        let win = self.win_size;
        let mask = self.win_mask;
        let dist = distance as usize;
        let zero_fill = dist > win || (dist > self.unp_ptr && !self.first_win_done);
        if zero_fill {
            for _ in 0..length {
                let p = self.unp_ptr;
                self.window[p] = 0;
                if (out.len() as u64) < expected {
                    out.push(0);
                }
                self.unp_ptr = (p + 1) & mask;
            }
        } else {
            let mut src = self.unp_ptr.wrapping_add(win).wrapping_sub(dist) & mask;
            for _ in 0..length {
                let b = self.window[src];
                let p = self.unp_ptr;
                self.window[p] = b;
                if (out.len() as u64) < expected {
                    out.push(b);
                }
                src = (src + 1) & mask;
                self.unp_ptr = (p + 1) & mask;
            }
        }
    }

    fn copy_string20(&mut self, length: u32, distance: u32, out: &mut Vec<u8>, expected: u64) {
        self.last_dist = distance;
        self.old_dist[self.old_dist_ptr] = distance;
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
        self.last_len = length;
        self.copy_string(length, distance, out, expected);
    }

    fn decode_audio(&mut self, delta: u8) -> u8 {
        let ch = self.cur_channel.min(3);
        let mut v = self.aud_v[ch];
        v.byte_count = v.byte_count.wrapping_add(1);
        let old_d1 = v.d[0];
        v.d[3] = v.d[2];
        v.d[2] = v.d[1];
        v.d[1] = v.last_delta.wrapping_sub(old_d1);
        v.d[0] = v.last_delta;

        let mut pch = v
            .last_char
            .wrapping_mul(8)
            .wrapping_add(v.k[0].wrapping_mul(v.d[0]))
            .wrapping_add(v.k[1].wrapping_mul(v.d[1]))
            .wrapping_add(v.k[2].wrapping_mul(v.d[2]))
            .wrapping_add(v.k[3].wrapping_mul(v.d[3]))
            .wrapping_add(v.k[4].wrapping_mul(self.channel_delta));
        pch = (pch >> 3) & 0xff;
        let out_ch = pch.wrapping_sub(delta as i32) as u32;
        let out_byte = out_ch as u8;

        let dval = (delta as i8 as i32).wrapping_shl(3);
        let mut dif = [0u32; 11];
        dif[0] = dval.wrapping_abs() as u32;
        for i in 0..4 {
            let dd = v.d[i];
            dif[1 + i * 2] = dval.wrapping_sub(dd).wrapping_abs() as u32;
            dif[2 + i * 2] = dval.wrapping_add(dd).wrapping_abs() as u32;
        }
        dif[9] = dval.wrapping_sub(self.channel_delta).wrapping_abs() as u32;
        dif[10] = dval.wrapping_add(self.channel_delta).wrapping_abs() as u32;
        for i in 0..11 {
            v.dif[i] = v.dif[i].wrapping_add(dif[i]);
        }

        let new_delta = (out_ch.wrapping_sub(v.last_char as u32) as u8 as i8) as i32;
        self.channel_delta = new_delta;
        v.last_delta = new_delta;
        v.last_char = out_ch as i32;

        if (v.byte_count & 0x1f) == 0 {
            let mut min_dif = v.dif[0];
            let mut num_min = 0usize;
            for (i, &val) in v.dif.iter().enumerate().skip(1) {
                if val < min_dif {
                    min_dif = val;
                    num_min = i;
                }
            }
            v.dif = [0; 11];
            match num_min {
                1 if v.k[0] >= -16 => v.k[0] -= 1,
                2 if v.k[0] < 16 => v.k[0] += 1,
                3 if v.k[1] >= -16 => v.k[1] -= 1,
                4 if v.k[1] < 16 => v.k[1] += 1,
                5 if v.k[2] >= -16 => v.k[2] -= 1,
                6 if v.k[2] < 16 => v.k[2] += 1,
                7 if v.k[3] >= -16 => v.k[3] -= 1,
                8 if v.k[3] < 16 => v.k[3] += 1,
                9 if v.k[4] >= -16 => v.k[4] -= 1,
                10 if v.k[4] < 16 => v.k[4] += 1,
                _ => {}
            }
        }
        self.aud_v[ch] = v;
        out_byte
    }

    /// Decode one RAR 2.0/2.5 member.
    pub fn decode_file(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        solid: bool,
    ) -> Result<Vec<u8>> {
        if !solid {
            self.reset_state();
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
        if !solid || !self.tables_read2 {
            self.read_tables20(&mut r)?;
        }
        let max_input_bits = packed.len().saturating_mul(8).saturating_add(64);
        while (out.len() as u64) < unpacked_size {
            if r.bit_pos() > max_input_bits {
                return Err(RarError::Truncated("RAR 2.0 compressed stream"));
            }
            if self.prev_ptr > self.unp_ptr {
                self.first_win_done = true;
            }
            self.prev_ptr = self.unp_ptr;
            if self.audio_block {
                let ch = self.cur_channel.min(3);
                let number = self.md[ch].decode(&mut r);
                if number == 256 {
                    self.read_tables20(&mut r)?;
                    continue;
                }
                let byte = self.decode_audio(number as u8);
                let p = self.unp_ptr;
                self.window[p] = byte;
                self.unp_ptr = (p + 1) & self.win_mask;
                if (out.len() as u64) < unpacked_size {
                    out.push(byte);
                }
                self.cur_channel += 1;
                if self.cur_channel >= self.channels {
                    self.cur_channel = 0;
                }
                continue;
            }
            let number = self.text.ld.decode(&mut r);
            if number < 256 {
                let p = self.unp_ptr;
                self.window[p] = number as u8;
                self.unp_ptr = (p + 1) & self.win_mask;
                if (out.len() as u64) < unpacked_size {
                    out.push(number as u8);
                }
                continue;
            }
            if number > 269 {
                let idx = (number - 270) as usize;
                if idx >= L_DECODE.len() {
                    return Err(RarError::InvalidStream("RAR 2.0 length slot"));
                }
                let mut len = L_DECODE[idx] + 3;
                if L_BITS[idx] > 0 {
                    len += r.read_bits(L_BITS[idx]);
                }
                let dist_number = self.text.dd.decode(&mut r) as usize;
                if dist_number >= D_DECODE.len() {
                    return Err(RarError::InvalidStream("RAR 2.0 distance slot"));
                }
                let mut dist = D_DECODE[dist_number] + 1;
                if D_BITS[dist_number] > 0 {
                    dist += r.read_bits(D_BITS[dist_number]);
                }
                if dist >= 0x2000 {
                    len += 1;
                    if dist >= 0x40000 {
                        len += 1;
                    }
                }
                self.copy_string20(len, dist, &mut out, unpacked_size);
                continue;
            }
            if number == 269 {
                self.read_tables20(&mut r)?;
                continue;
            }
            if number == 256 {
                let len = self.last_len;
                let dist = self.last_dist;
                self.copy_string20(len, dist, &mut out, unpacked_size);
                continue;
            }
            if number < 261 {
                let idx = self.old_dist_ptr.wrapping_sub(number as usize - 256) & 3;
                let dist = self.old_dist[idx];
                let lnum = self.text.rd.decode(&mut r) as usize;
                if lnum >= L_DECODE.len() {
                    return Err(RarError::InvalidStream("RAR 2.0 repeated length"));
                }
                let mut len = L_DECODE[lnum] + 2;
                if L_BITS[lnum] > 0 {
                    len += r.read_bits(L_BITS[lnum]);
                }
                if dist >= 0x101 {
                    len += 1;
                    if dist >= 0x2000 {
                        len += 1;
                        if dist >= 0x40000 {
                            len += 1;
                        }
                    }
                }
                self.copy_string20(len, dist, &mut out, unpacked_size);
                continue;
            }
            if number < 270 {
                let idx = (number - 261) as usize;
                if idx >= SD_DECODE.len() {
                    return Err(RarError::InvalidStream("RAR 2.0 short distance"));
                }
                let mut dist = SD_DECODE[idx] + 1;
                if SD_BITS[idx] > 0 {
                    dist += r.read_bits(SD_BITS[idx]);
                }
                self.copy_string20(2, dist, &mut out, unpacked_size);
                continue;
            }
            return Err(RarError::InvalidStream("RAR 2.0 main symbol out of range"));
        }
        self.read_last_tables(&mut r);
        Ok(out)
    }
}
