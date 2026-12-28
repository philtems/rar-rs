//! RAR5 Huffman tables and block-level table decoding.

use crate::codec::bitstream::BitReader;
use crate::error::{RarError, Result};

pub const NC: usize = 306;
pub const LDC: usize = 16;
pub const RC: usize = 44;
pub const MAX_CODE_LEN: usize = 15;
pub const BC_SYMBOLS: usize = 20;
const MAX_FAST_BITS: usize = 9;

/// Canonical Huffman decoder (lengths 0..=15) with a fast lookup table.
#[derive(Debug, Clone)]
pub struct HuffmanCode {
    count: [u16; MAX_CODE_LEN + 1],
    first: [u32; MAX_CODE_LEN + 1],
    start: [u32; MAX_CODE_LEN + 1],
    symbols: Vec<u16>,
    fast: Vec<u32>,
    fast_bits: usize,
    max_len: usize,
}

impl HuffmanCode {
    pub fn empty() -> Self {
        Self {
            count: [0; MAX_CODE_LEN + 1],
            first: [0; MAX_CODE_LEN + 1],
            start: [0; MAX_CODE_LEN + 1],
            symbols: Vec::new(),
            fast: Vec::new(),
            fast_bits: 6,
            max_len: 0,
        }
    }

    pub fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut code = Self::empty();
        code.load_lengths(lengths)?;
        Ok(code)
    }

    /// Recompute this decoder from new code lengths, reusing its symbol and
    /// lookup-table allocations.
    pub fn load_lengths(&mut self, lengths: &[u8]) -> Result<()> {
        if lengths.len() > u16::MAX as usize + 1 {
            return Err(RarError::InvalidStream("Huffman alphabet too large"));
        }
        let mut count = [0u16; MAX_CODE_LEN + 1];
        for &len in lengths {
            if len as usize > MAX_CODE_LEN {
                return Err(RarError::InvalidStream("Huffman code length > 15"));
            }
            if len > 0 {
                count[len as usize] += 1;
            }
        }
        let mut first = [0u32; MAX_CODE_LEN + 1];
        let mut start = [0u32; MAX_CODE_LEN + 1];
        let mut code: u32 = 0;
        let mut index: u32 = 0;
        let mut max_len = 0usize;
        for len in 1..=MAX_CODE_LEN {
            first[len] = code;
            start[len] = index;
            index += count[len] as u32;
            let next = (code + count[len] as u32) << 1;
            // Detect oversubscribed code space at this length.
            if code + count[len] as u32 > (1u32 << len) {
                return Err(RarError::InvalidStream("oversubscribed Huffman code"));
            }
            code = next;
            if count[len] > 0 {
                max_len = len;
            }
        }
        self.symbols.clear();
        if self.symbols.capacity() < lengths.len() {
            self.symbols
                .try_reserve(lengths.len() - self.symbols.capacity())
                .map_err(|_| RarError::LimitExceeded("Huffman symbol table"))?;
        }
        for len in 1..=MAX_CODE_LEN {
            for (sym, &l) in lengths.iter().enumerate() {
                if l as usize == len {
                    self.symbols.push(sym as u16);
                }
            }
        }
        let fast_bits = if lengths.len() >= 256 {
            MAX_FAST_BITS
        } else {
            6
        };
        let fast_len = 1usize << fast_bits;
        if self.fast.len() != fast_len {
            self.fast.resize(fast_len, 0);
        }
        self.fast.fill(0);
        let max_fast = fast_bits.min(max_len);
        for len in 1..=max_fast {
            let cnt = count[len] as usize;
            let start_idx = start[len] as usize;
            let first_code = first[len] as usize;
            let shift = fast_bits - len;
            let fill = 1usize << shift;
            for j in 0..cnt {
                let sym = self.symbols[start_idx + j];
                let entry = ((len as u32) << 16) | sym as u32;
                let base = (first_code + j) << shift;
                self.fast[base..base + fill].fill(entry);
            }
        }
        self.count = count;
        self.first = first;
        self.start = start;
        self.fast_bits = fast_bits;
        self.max_len = max_len;
        Ok(())
    }

    #[inline(always)]
    pub fn decode(&self, r: &mut BitReader<'_>) -> Result<u16> {
        let remaining = r.remaining_bits();
        if remaining == 0 {
            return Err(RarError::Truncated("bitstream"));
        }
        let peek = r.peek_bits(self.fast_bits as u32) as usize;
        let entry = self.fast[peek];
        if entry != 0 {
            let len = (entry >> 16) as usize;
            if len > remaining {
                return Err(RarError::Truncated("bitstream"));
            }
            r.consume_bits(len as u32);
            return Ok(entry as u16);
        }
        self.decode_slow(r)
    }

    #[cold]
    #[inline(never)]
    fn decode_slow(&self, r: &mut BitReader<'_>) -> Result<u16> {
        if self.symbols.is_empty() {
            return Err(RarError::InvalidStream("empty Huffman code"));
        }
        let mut code: u32 = 0;
        for len in 1..=self.max_len {
            code = (code << 1) | r.read_bit()?;
            let first = self.first[len];
            if code >= first {
                let delta = code - first;
                if delta < self.count[len] as u32 {
                    let idx = self.start[len] as usize + delta as usize;
                    return self
                        .symbols
                        .get(idx)
                        .copied()
                        .ok_or(RarError::InvalidStream("Huffman symbol out of range"));
                }
            }
        }
        Err(RarError::InvalidStream("invalid Huffman code"))
    }

    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct Rar5Tables {
    pub nc: HuffmanCode,
    pub dc: HuffmanCode,
    pub ldc: HuffmanCode,
    pub rc: HuffmanCode,
}

impl Rar5Tables {
    pub fn empty() -> Self {
        Self {
            nc: HuffmanCode::empty(),
            dc: HuffmanCode::empty(),
            ldc: HuffmanCode::empty(),
            rc: HuffmanCode::empty(),
        }
    }

    pub fn algorithm_version(&self) -> usize {
        // DC sizes: 64 for v0, 80 for v1; recover from LDC-independent field is not
        // stored, callers keep the DC alphabet count separately if needed.
        0
    }
}

fn read_bc_lengths(r: &mut BitReader<'_>) -> Result<[u8; BC_SYMBOLS]> {
    let mut lengths = [0u8; BC_SYMBOLS];
    let mut i = 0usize;
    while i < BC_SYMBOLS {
        let v = r.read_bits(4)? as u8;
        if v < 15 {
            lengths[i] = v;
            i += 1;
        } else {
            let z = r.read_bits(4)? as usize;
            if z == 0 {
                lengths[i] = 15;
                i += 1;
            } else {
                let run = z + 2;
                for _ in 0..run {
                    if i >= BC_SYMBOLS {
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

/// Read the Huffman tables at the current position of `r`.
pub fn read_tables(r: &mut BitReader<'_>, dc_symbols: usize) -> Result<Rar5Tables> {
    let mut tables = Rar5Tables::empty();
    read_tables_into(r, dc_symbols, &mut tables)?;
    Ok(tables)
}

/// Read Huffman tables into an existing table set, reusing allocations.
pub fn read_tables_into(
    r: &mut BitReader<'_>,
    dc_symbols: usize,
    tables: &mut Rar5Tables,
) -> Result<()> {
    let bc_lengths = read_bc_lengths(r)?;
    let bc = HuffmanCode::from_lengths(&bc_lengths)?;
    let total = NC + dc_symbols + LDC + RC;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = bc.decode(r)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let n = r.read_bits(3)? as usize + 3;
                let prev = *lengths
                    .last()
                    .ok_or(RarError::InvalidStream("repeat with no previous length"))?;
                for _ in 0..n {
                    if lengths.len() >= total {
                        break;
                    }
                    lengths.push(prev);
                }
            }
            17 => {
                let n = r.read_bits(7)? as usize + 11;
                let prev = *lengths
                    .last()
                    .ok_or(RarError::InvalidStream("repeat with no previous length"))?;
                for _ in 0..n {
                    if lengths.len() >= total {
                        break;
                    }
                    lengths.push(prev);
                }
            }
            18 => {
                let n = r.read_bits(3)? as usize + 3;
                for _ in 0..n {
                    if lengths.len() >= total {
                        break;
                    }
                    lengths.push(0);
                }
            }
            19 => {
                let n = r.read_bits(7)? as usize + 11;
                for _ in 0..n {
                    if lengths.len() >= total {
                        break;
                    }
                    lengths.push(0);
                }
            }
            _ => return Err(RarError::InvalidStream("invalid BC symbol")),
        }
    }
    tables.nc.load_lengths(&lengths[0..NC])?;
    tables.dc.load_lengths(&lengths[NC..NC + dc_symbols])?;
    tables
        .ldc
        .load_lengths(&lengths[NC + dc_symbols..NC + dc_symbols + LDC])?;
    tables
        .rc
        .load_lengths(&lengths[NC + dc_symbols + LDC..total])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_decode_simple() {
        // Symbols 0..3 with lengths [1,2,3,3]:
        // 0 -> 0, 1 -> 10, 2 -> 110, 3 -> 111
        let code = HuffmanCode::from_lengths(&[1, 2, 3, 3]).unwrap();
        let data = [0b0101_1011, 0b1000_0000];
        let mut r = BitReader::new_full(&data);
        assert_eq!(code.decode(&mut r).unwrap(), 0);
        assert_eq!(code.decode(&mut r).unwrap(), 1);
        assert_eq!(code.decode(&mut r).unwrap(), 2);
        assert_eq!(code.decode(&mut r).unwrap(), 3);
    }

    #[test]
    fn oversubscribed_is_rejected() {
        assert!(HuffmanCode::from_lengths(&[1, 1, 1]).is_err());
    }
}
