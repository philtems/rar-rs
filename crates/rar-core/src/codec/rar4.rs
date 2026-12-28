//! RAR 2.9–4.x (`UNP_VER` 29/36) LZ + Huffman / PPMd decoder with VM filters.
//!
//! PPMd blocks, the RAR VM filter engine and the LZ/Huffman path are all
//! supported; state (window, Huffman tables, PPMd model, filter slots) persists
//! across solid members.

use crate::codec::ppmd::PpmModel;
use crate::codec::rar4vm::Rar4Vm;
use crate::error::{RarError, Result};

const DEFAULT_WINDOW_SIZE: usize = 4 * 1024 * 1024;
const MAX3_INC_LZ_MATCH: usize = 0x101 + 3;
pub(crate) const NC: usize = 299;
pub(crate) const DC: usize = 60;
pub(crate) const LDC: usize = 17;
pub(crate) const RC: usize = 28;
const BC: usize = 20;
pub(crate) const TOTAL_LEN: usize = NC + DC + LDC + RC;

pub(crate) const L_DECODE: [u32; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
pub(crate) const L_BITS: [u32; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const SD: [u32; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SD_BITS: [u32; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

pub(crate) fn build_distance_tables() -> ([u32; DC], [u32; DC]) {
    let counts: [u32; 19] = [4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12];
    let mut decode = [0u32; DC];
    let mut bits = [0u32; DC];
    let mut slot = 0usize;
    let mut dist = 0u32;
    for (b, &count) in counts.iter().enumerate() {
        for _ in 0..count {
            if slot >= DC {
                break;
            }
            decode[slot] = dist;
            bits[slot] = b as u32;
            slot += 1;
            dist = dist.wrapping_add(1u32 << b);
        }
    }
    (decode, bits)
}

pub(crate) struct Rar4BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> Rar4BitReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    pub(crate) fn bit_pos(&self) -> usize {
        self.bit_pos
    }

    pub(crate) fn byte_pos(&self) -> usize {
        self.bit_pos / 8
    }

    pub(crate) fn data_len(&self) -> usize {
        self.data.len()
    }

    pub(crate) fn peek_bits(&self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let mut value = 0u32;
        for i in 0..n {
            let pos = self.bit_pos + i as usize;
            let bit = if pos / 8 < self.data.len() {
                (self.data[pos / 8] >> (7 - (pos % 8))) & 1
            } else {
                0
            };
            value = (value << 1) | bit as u32;
        }
        value
    }

    pub(crate) fn read_bits(&mut self, n: u32) -> u32 {
        let v = self.peek_bits(n);
        self.bit_pos = self.bit_pos.saturating_add(n as usize);
        v
    }

    pub(crate) fn skip(&mut self, n: u32) {
        self.bit_pos = self.bit_pos.saturating_add(n as usize);
    }

    pub(crate) fn align(&mut self) {
        self.bit_pos = self.bit_pos.saturating_add(7) & !7;
    }

    /// Read one byte at the current byte-aligned position (used by PPMd).
    /// Advances by 8 bits; returns 0 past the end of the input slice.
    pub(crate) fn get_aligned_char(&mut self) -> u8 {
        let idx = self.bit_pos / 8;
        let b = self.data.get(idx).copied().unwrap_or(0);
        self.bit_pos = self.bit_pos.saturating_add(8);
        b
    }
}

#[derive(Clone)]
struct Rar4Huffman {
    count: [u16; 16],
    first: [u32; 16],
    start: [u32; 16],
    symbols: Vec<u16>,
    max_len: usize,
}

impl Rar4Huffman {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut count = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(RarError::InvalidStream("RAR4 Huffman length > 15"));
            }
            if len > 0 {
                count[len as usize] += 1;
            }
        }
        let mut first = [0u32; 16];
        let mut start = [0u32; 16];
        let mut code = 0u32;
        let mut index = 0u32;
        let mut max_len = 0usize;
        for len in 1..=15 {
            first[len] = code;
            start[len] = index;
            index += count[len] as u32;
            if code + count[len] as u32 > (1u32 << len) {
                return Err(RarError::InvalidStream("oversubscribed RAR4 Huffman code"));
            }
            code = (code + count[len] as u32) << 1;
            if count[len] > 0 {
                max_len = len;
            }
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
            max_len,
        })
    }

    fn decode(&self, r: &mut Rar4BitReader<'_>) -> Result<u16> {
        if self.symbols.is_empty() {
            return Err(RarError::InvalidStream("empty RAR4 Huffman code"));
        }
        let mut code = 0u32;
        for len in 1..=self.max_len {
            code = (code << 1) | r.read_bits(1);
            let first = self.first[len];
            if code >= first {
                let delta = code - first;
                if delta < self.count[len] as u32 {
                    let idx = self.start[len] as usize + delta as usize;
                    return self
                        .symbols
                        .get(idx)
                        .copied()
                        .ok_or(RarError::InvalidStream("RAR4 Huffman symbol out of range"));
                }
            }
        }
        Err(RarError::InvalidStream("invalid RAR4 Huffman code"))
    }
}

#[derive(Clone)]
struct Rar29Tables {
    nc: Rar4Huffman,
    dc: Rar4Huffman,
    ldc: Rar4Huffman,
    rc: Rar4Huffman,
}

/// Stateful RAR 2.9/3.x/4.x decoder (LZ+Huffman, PPMd, VM filters, solid).
pub struct Rar29Decoder {
    window: Vec<u8>,
    window_size: usize,
    window_mask: usize,
    initialized: bool,
    pos: usize,
    available: usize,
    wr_ptr: usize,
    old_dist: [u32; 4],
    last_len: u32,
    old_table: [u8; TOTAL_LEN],
    tables: Option<Rar29Tables>,
    prev_low_dist: u32,
    low_dist_rep_count: u32,
    tables_read3: bool,
    block_ppm: bool,
    ppm: PpmModel,
    ppm_esc: u8,
    vm: Rar4Vm,
    written_file_size: u64,
}

impl Default for Rar29Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar29Decoder {
    pub fn new() -> Self {
        Self {
            window: vec![0u8; DEFAULT_WINDOW_SIZE],
            window_size: DEFAULT_WINDOW_SIZE,
            window_mask: DEFAULT_WINDOW_SIZE - 1,
            initialized: false,
            pos: 0,
            available: 0,
            wr_ptr: 0,
            old_dist: [0; 4],
            last_len: 0,
            old_table: [0; TOTAL_LEN],
            tables: None,
            prev_low_dist: 0,
            low_dist_rep_count: 0,
            tables_read3: false,
            block_ppm: false,
            ppm: PpmModel::new(),
            ppm_esc: 2,
            vm: Rar4Vm::new(),
            written_file_size: 0,
        }
    }

    fn set_window_size(&mut self, requested: u64) {
        let mut size = (requested as usize).clamp(0x40000, DEFAULT_WINDOW_SIZE);
        if !size.is_power_of_two() {
            size = size.next_power_of_two().min(DEFAULT_WINDOW_SIZE);
        }
        if self.window.len() != size {
            self.window = vec![0u8; size];
        }
        self.window_size = size;
        self.window_mask = size - 1;
    }

    fn reset_member(&mut self) {
        self.pos = 0;
        self.available = 0;
        self.wr_ptr = 0;
        self.old_dist = [0; 4];
        self.last_len = 0;
        self.old_table = [0; TOTAL_LEN];
        self.tables = None;
        self.prev_low_dist = 0;
        self.low_dist_rep_count = 0;
        self.tables_read3 = false;
        self.block_ppm = false;
        self.ppm_esc = 2;
    }

    fn read_bc_lengths(r: &mut Rar4BitReader<'_>) -> Result<[u8; BC]> {
        let mut lengths = [0u8; BC];
        let mut i = 0usize;
        while i < BC {
            let v = r.read_bits(4) as u8;
            if v < 15 {
                lengths[i] = v;
                i += 1;
            } else {
                let z = r.read_bits(4) as usize;
                if z == 0 {
                    lengths[i] = 15;
                    i += 1;
                } else {
                    let run = z + 2;
                    for _ in 0..run {
                        if i >= BC {
                            break;
                        }
                        lengths[i] = 0;
                        i += 1;
                    }
                }
            }
        }
        Ok(lengths)
    }

    fn read_tables30(&mut self, r: &mut Rar4BitReader<'_>) -> Result<()> {
        r.align();
        let bitfield = r.peek_bits(16);
        if (bitfield & 0x8000) != 0 {
            self.block_ppm = true;
            self.ppm.decode_init(r, &mut self.ppm_esc)?;
            return Ok(());
        }
        self.block_ppm = false;
        self.prev_low_dist = 0;
        self.low_dist_rep_count = 0;
        if (bitfield & 0x4000) == 0 {
            self.old_table = [0; TOTAL_LEN];
        }
        r.skip(2);
        let bc_lengths = Self::read_bc_lengths(r)?;
        let bc = Rar4Huffman::from_lengths(&bc_lengths)?;
        let mut lengths = [0u8; TOTAL_LEN];
        let mut i = 0usize;
        while i < TOTAL_LEN {
            let sym = bc.decode(r)?;
            match sym {
                0..=15 => {
                    lengths[i] = ((sym as u8) + self.old_table[i]) & 0x0F;
                    i += 1;
                }
                16 => {
                    let n = r.read_bits(3) as usize + 3;
                    if i == 0 {
                        return Err(RarError::InvalidStream(
                            "RAR4 repeat with no previous length",
                        ));
                    }
                    let prev = lengths[i - 1];
                    for _ in 0..n {
                        if i >= TOTAL_LEN {
                            break;
                        }
                        lengths[i] = prev;
                        i += 1;
                    }
                }
                17 => {
                    let n = r.read_bits(7) as usize + 11;
                    if i == 0 {
                        return Err(RarError::InvalidStream(
                            "RAR4 repeat with no previous length",
                        ));
                    }
                    let prev = lengths[i - 1];
                    for _ in 0..n {
                        if i >= TOTAL_LEN {
                            break;
                        }
                        lengths[i] = prev;
                        i += 1;
                    }
                }
                18 => {
                    let n = r.read_bits(3) as usize + 3;
                    for _ in 0..n {
                        if i >= TOTAL_LEN {
                            break;
                        }
                        lengths[i] = 0;
                        i += 1;
                    }
                }
                19 => {
                    let n = r.read_bits(7) as usize + 11;
                    for _ in 0..n {
                        if i >= TOTAL_LEN {
                            break;
                        }
                        lengths[i] = 0;
                        i += 1;
                    }
                }
                _ => return Err(RarError::InvalidStream("invalid RAR4 BC symbol")),
            }
        }
        self.old_table = lengths;
        let nc = Rar4Huffman::from_lengths(&lengths[0..NC])?;
        let dc = Rar4Huffman::from_lengths(&lengths[NC..NC + DC])?;
        let ldc = Rar4Huffman::from_lengths(&lengths[NC + DC..NC + DC + LDC])?;
        let rc = Rar4Huffman::from_lengths(&lengths[NC + DC + LDC..TOTAL_LEN])?;
        self.tables = Some(Rar29Tables { nc, dc, ldc, rc });
        self.tables_read3 = true;
        Ok(())
    }

    fn read_end_of_block(&mut self, r: &mut Rar4BitReader<'_>) -> Result<bool> {
        let bitfield = r.peek_bits(16);
        let new_table;
        let new_file;
        if (bitfield & 0x8000) != 0 {
            new_table = true;
            new_file = false;
            r.skip(1);
        } else {
            new_table = (bitfield & 0x4000) != 0;
            new_file = true;
            r.skip(2);
        }
        self.tables_read3 = !new_table;
        if new_file {
            return Ok(false);
        }
        self.read_tables30(r)?;
        Ok(true)
    }

    fn put_byte(&mut self, b: u8) {
        let p = self.pos;
        self.window[p] = b;
        self.pos = (p + 1) & self.window_mask;
        if self.available < self.window_size {
            self.available += 1;
        }
    }

    fn copy_match(&mut self, dist: u32, len: u32) -> Result<()> {
        let win = self.window_size;
        let mask = self.window_mask;
        let dist_usize = dist as usize;
        let zero_fill = dist_usize > win || (dist_usize > self.pos && self.available < win);
        if zero_fill {
            for _ in 0..len {
                let p = self.pos;
                self.window[p] = 0;
                self.pos = (p + 1) & mask;
                if self.available < win {
                    self.available += 1;
                }
            }
        } else {
            let mut src = self.pos.wrapping_add(win).wrapping_sub(dist_usize) & mask;
            for _ in 0..len {
                let b = self.window[src];
                let p = self.pos;
                self.window[p] = b;
                src = (src + 1) & mask;
                self.pos = (p + 1) & mask;
                if self.available < win {
                    self.available += 1;
                }
            }
        }
        Ok(())
    }

    fn insert_old_dist(&mut self, dist: u32) {
        self.old_dist[3] = self.old_dist[2];
        self.old_dist[2] = self.old_dist[1];
        self.old_dist[1] = self.old_dist[0];
        self.old_dist[0] = dist;
    }

    fn write_buf30(&mut self, out: &mut Vec<u8>, expected: u64) -> Result<()> {
        let mask = self.window_mask as u32;
        let mut wr = self.wr_ptr as u32;
        let unp = self.pos as u32;
        self.vm.write_buf(
            &self.window,
            &mut wr,
            unp,
            out,
            expected,
            &mut self.written_file_size,
        )?;
        self.wr_ptr = wr as usize;
        let _ = mask;
        Ok(())
    }

    fn read_vm_code(&mut self, r: &mut Rar4BitReader<'_>) -> Result<bool> {
        let first_byte = r.read_bits(8) as u8;
        let mut length = (first_byte & 7) as usize + 1;
        if length == 7 {
            length = (r.read_bits(8) as usize) + 7;
        } else if length == 8 {
            length = r.read_bits(16) as usize;
        }
        if length == 0 {
            return Ok(false);
        }
        let mut code = Vec::with_capacity(length);
        for _ in 0..length {
            code.push(r.read_bits(8) as u8);
        }
        self.vm.add_code(
            first_byte,
            &code,
            self.pos as u32,
            self.wr_ptr as u32,
            self.window_mask as u32,
        )?;
        Ok(true)
    }

    fn read_vm_code_ppm(&mut self, r: &mut Rar4BitReader<'_>) -> Result<bool> {
        let first = match self.ppm.decode_char(r) {
            Some(c) => c,
            None => return Ok(false),
        };
        let mut length = (first & 7) as usize + 1;
        if length == 7 {
            let b1 = match self.ppm.decode_char(r) {
                Some(c) => c,
                None => return Ok(false),
            };
            length = b1 as usize + 7;
        } else if length == 8 {
            let b1 = match self.ppm.decode_char(r) {
                Some(c) => c,
                None => return Ok(false),
            };
            let b2 = match self.ppm.decode_char(r) {
                Some(c) => c,
                None => return Ok(false),
            };
            length = (b1 as usize) * 256 + b2 as usize;
        }
        if length == 0 {
            return Ok(false);
        }
        let mut code = Vec::with_capacity(length);
        for _ in 0..length {
            match self.ppm.decode_char(r) {
                Some(c) => code.push(c),
                None => return Ok(false),
            }
        }
        self.vm.add_code(
            first,
            &code,
            self.pos as u32,
            self.wr_ptr as u32,
            self.window_mask as u32,
        )?;
        Ok(true)
    }

    /// Decode one RAR 2.9/3.x/4.x member using a 4 MiB window.
    pub fn decode_file(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        solid: bool,
    ) -> Result<Vec<u8>> {
        self.decode_file_with_window(packed, unpacked_size, solid, DEFAULT_WINDOW_SIZE as u64)
    }

    /// Decode one RAR 2.9/3.x/4.x member with the dictionary size from the header.
    pub fn decode_file_with_window(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        solid: bool,
        window_size: u64,
    ) -> Result<Vec<u8>> {
        self.decode_file_with_window_progress(packed, unpacked_size, solid, window_size, None)
    }

    /// Decode one member with the dictionary size from the header while
    /// periodically reporting decompressed byte counts.
    pub fn decode_file_with_window_progress(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        solid: bool,
        window_size: u64,
        progress: Option<&dyn Fn(u64)>,
    ) -> Result<Vec<u8>> {
        if !solid || !self.initialized {
            self.set_window_size(window_size);
            self.reset_member();
            self.vm.reset_slots();
            self.initialized = true;
        } else {
            self.vm.clear_pending();
        }
        self.written_file_size = 0;
        let mut r = Rar4BitReader::new(packed);
        let mut out = Vec::new();
        if unpacked_size > 0 {
            let reserve = unpacked_size.min(16 * 1024 * 1024) as usize;
            let _ = out.try_reserve(reserve);
        }
        if unpacked_size == 0 {
            return Ok(out);
        }
        let (d_decode, d_bits) = build_distance_tables();
        let need_header =
            !solid || !self.tables_read3 || (self.tables.is_none() && !self.block_ppm);
        if need_header {
            self.read_tables30(&mut r)?;
        }
        let mut tables = if !self.block_ppm {
            Some(
                self.tables
                    .clone()
                    .ok_or(RarError::InvalidStream("RAR4 missing Huffman tables"))?,
            )
        } else {
            None
        };
        let max_input_bits = packed.len().saturating_mul(8).saturating_add(256);
        let mut last_progress = 0u64;
        loop {
            if let Some(cb) = progress {
                let produced = out.len() as u64;
                if produced >= last_progress.saturating_add(65_536) {
                    last_progress = produced;
                    cb(produced);
                }
            }
            if r.bit_pos() > max_input_bits {
                return Err(RarError::Truncated("RAR4 compressed stream"));
            }
            if self.wr_ptr != self.pos
                && (self.wr_ptr.wrapping_sub(self.pos) & self.window_mask) <= MAX3_INC_LZ_MATCH
            {
                self.write_buf30(&mut out, unpacked_size)?;
                if self.written_file_size > unpacked_size {
                    break;
                }
            }
            if self.block_ppm {
                let ch = match self.ppm.decode_char(&mut r) {
                    Some(c) => c,
                    None => {
                        return Err(RarError::InvalidStream("RAR4 PPMd decode error"));
                    }
                };
                if ch == self.ppm_esc {
                    let next = match self.ppm.decode_char(&mut r) {
                        Some(c) => c,
                        None => return Err(RarError::InvalidStream("RAR4 PPMd escape error")),
                    };
                    match next {
                        0 => {
                            self.read_tables30(&mut r)?;
                            tables = if !self.block_ppm {
                                Some(self.tables.clone().ok_or(RarError::InvalidStream(
                                    "RAR4 missing Huffman tables",
                                ))?)
                            } else {
                                None
                            };
                            continue;
                        }
                        2 => break,
                        3 => {
                            if !self.read_vm_code_ppm(&mut r)? {
                                break;
                            }
                            continue;
                        }
                        4 => {
                            let mut dist = 0u32;
                            let mut len = 0u32;
                            let mut failed = false;
                            for i in 0..4 {
                                match self.ppm.decode_char(&mut r) {
                                    Some(c) => {
                                        if i == 3 {
                                            len = c as u32;
                                        } else {
                                            dist = (dist << 8) | c as u32;
                                        }
                                    }
                                    None => {
                                        failed = true;
                                        break;
                                    }
                                }
                            }
                            if failed {
                                return Err(RarError::InvalidStream("RAR4 PPMd LZ error"));
                            }
                            self.copy_match(dist + 2, len + 32)?;
                            continue;
                        }
                        5 => {
                            let len = match self.ppm.decode_char(&mut r) {
                                Some(c) => c,
                                None => return Err(RarError::InvalidStream("RAR4 PPMd RLE error")),
                            };
                            self.copy_match(1, len as u32 + 4)?;
                            continue;
                        }
                        _ => {
                            // NextCh == 1 (or unknown): output the escape byte itself.
                            self.put_byte(ch);
                            continue;
                        }
                    }
                }
                self.put_byte(ch);
                continue;
            }
            let tbl = tables
                .as_ref()
                .ok_or(RarError::InvalidStream("RAR4 missing Huffman tables"))?;
            let sym = tbl.nc.decode(&mut r)?;
            if sym < 256 {
                self.put_byte(sym as u8);
                continue;
            }
            match sym {
                256 => {
                    let cont = self.read_end_of_block(&mut r)?;
                    if !cont {
                        break;
                    }
                    tables = if !self.block_ppm {
                        Some(
                            self.tables
                                .clone()
                                .ok_or(RarError::InvalidStream("RAR4 missing Huffman tables"))?,
                        )
                    } else {
                        None
                    };
                }
                257 => {
                    if !self.read_vm_code(&mut r)? {
                        break;
                    }
                }
                258 => {
                    if self.last_len != 0 {
                        let dist = self.old_dist[0];
                        let len = self.last_len;
                        self.copy_match(dist, len)?;
                    }
                }
                259..=262 => {
                    let k = (sym - 259) as usize;
                    let dist = self.old_dist[k];
                    for i in (1..=k).rev() {
                        self.old_dist[i] = self.old_dist[i - 1];
                    }
                    self.old_dist[0] = dist;
                    let rslot = tbl.rc.decode(&mut r)? as usize;
                    if rslot >= RC {
                        return Err(RarError::InvalidStream("RAR4 RC slot out of range"));
                    }
                    let len = L_DECODE[rslot] + 2 + r.read_bits(L_BITS[rslot]);
                    self.last_len = len;
                    self.copy_match(dist, len)?;
                }
                263..=270 => {
                    let k = (sym - 263) as usize;
                    let dist = SD[k] + 1 + r.read_bits(SD_BITS[k]);
                    self.insert_old_dist(dist);
                    self.last_len = 2;
                    self.copy_match(dist, 2)?;
                }
                271..=298 => {
                    let k = (sym - 271) as usize;
                    let mut len = L_DECODE[k] + 3 + r.read_bits(L_BITS[k]);
                    let d = tbl.dc.decode(&mut r)? as usize;
                    if d >= DC {
                        return Err(RarError::InvalidStream("RAR4 DC slot out of range"));
                    }
                    let mut dist = d_decode[d] + 1;
                    let bits = d_bits[d];
                    if bits > 0 {
                        if d <= 9 {
                            dist += r.read_bits(bits);
                        } else {
                            if bits > 4 {
                                dist += r.read_bits(bits - 4) << 4;
                            }
                            let low = if self.low_dist_rep_count > 0 {
                                self.low_dist_rep_count -= 1;
                                self.prev_low_dist
                            } else {
                                let q = tbl.ldc.decode(&mut r)? as u32;
                                if q == 16 {
                                    self.low_dist_rep_count = 15;
                                    self.prev_low_dist
                                } else {
                                    self.prev_low_dist = q;
                                    q
                                }
                            };
                            dist += low;
                        }
                    }
                    if dist >= 0x2000 {
                        len += 1;
                    }
                    if dist >= 0x40000 {
                        len += 1;
                    }
                    self.insert_old_dist(dist);
                    self.last_len = len;
                    self.copy_match(dist, len)?;
                }
                _ => return Err(RarError::InvalidStream("RAR4 NC symbol out of range")),
            }
        }
        self.write_buf30(&mut out, unpacked_size)?;
        if (out.len() as u64) != unpacked_size {
            return Err(RarError::InvalidStream(
                "RAR4 unpacked size does not match header",
            ));
        }
        if let Some(cb) = progress {
            let produced = out.len() as u64;
            if produced != last_progress {
                cb(produced);
            }
        }
        Ok(out)
    }
}
