//! RAR5 post-processing filters (Delta, E8, E8E9, ARM).
//!
//! Filter records are emitted by `NC` symbol 256. The decoder keeps the raw
//! (pre-filter) bytes in the window and output buffer, then applies the filters
//! to non-overlapping ranges of a file once decoding completes.

use crate::codec::bitstream::BitReader;
use crate::error::{RarError, Result};

pub const MAX_FILTER_BLOCK: u64 = 0x40_0000; // 4 MiB

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterKind {
    Delta,
    E8,
    E8E9,
    Arm,
}

impl FilterKind {
    pub fn from_code(code: u8) -> Result<Self> {
        match code {
            0 => Ok(Self::Delta),
            1 => Ok(Self::E8),
            2 => Ok(Self::E8E9),
            3 => Ok(Self::Arm),
            _ => Err(RarError::InvalidStream("unknown filter type")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterRecord {
    /// Absolute offset in the current file's uncompressed stream.
    pub start: u64,
    pub length: u64,
    pub kind: FilterKind,
    /// Actual channel count (1..=32) for Delta, 0 otherwise.
    pub channels: u8,
}

fn read_uint_compact(r: &mut BitReader<'_>) -> Result<u32> {
    let n = r.read_bits(2)? as usize + 1;
    let mut value = 0u32;
    for i in 0..n {
        let byte = r.read_bits(8)? as u32;
        value |= byte << (8 * i);
    }
    Ok(value)
}

/// Parse the record following symbol 256 at the current (unaligned) bit position.
pub fn read_filter_record(r: &mut BitReader<'_>, current_out_pos: u64) -> Result<FilterRecord> {
    let block_start = read_uint_compact(r)? as u64;
    let raw_length = read_uint_compact(r)? as u64;
    let length = if raw_length > MAX_FILTER_BLOCK {
        0 // filter cancelled by RAR
    } else {
        raw_length
    };
    let kind = FilterKind::from_code(r.read_bits(3)? as u8)?;
    let channels = if kind == FilterKind::Delta {
        (r.read_bits(5)? as u8) + 1
    } else {
        0
    };
    let start = current_out_pos
        .checked_add(block_start)
        .ok_or(RarError::InvalidStream("filter start overflow"))?;
    Ok(FilterRecord {
        start,
        length,
        kind,
        channels,
    })
}

/// Apply a filter in place on `block` (which starts at file offset `offset`).
pub fn apply_filter(block: &mut [u8], offset: u64, kind: FilterKind, channels: u8) {
    let mut scratch = Vec::new();
    apply_filter_with_scratch(block, offset, kind, channels, &mut scratch);
}

/// Apply a filter in place, reusing `scratch` for filters that need a copy of
/// the source block (delta decoding).
pub(crate) fn apply_filter_with_scratch(
    block: &mut [u8],
    offset: u64,
    kind: FilterKind,
    channels: u8,
    scratch: &mut Vec<u8>,
) {
    match kind {
        FilterKind::Delta => {
            scratch.clear();
            scratch.extend_from_slice(block);
            filter_delta_with_input(block, scratch, channels);
        }
        FilterKind::E8 => filter_e8(block, offset, false),
        FilterKind::E8E9 => filter_e8(block, offset, true),
        FilterKind::Arm => filter_arm(block, offset),
    }
}

#[cfg(test)]
fn filter_delta(block: &mut [u8], channels: u8) {
    let input = block.to_vec();
    filter_delta_with_input(block, &input, channels);
}

fn filter_delta_with_input(block: &mut [u8], input: &[u8], channels: u8) {
    let ch = channels as usize;
    if ch == 0 || ch > 32 {
        return;
    }
    let len = block.len();
    let mut src = 0usize;
    for c in 0..ch {
        let mut prev = 0u8;
        let mut dest = c;
        while dest < len {
            prev = prev.wrapping_sub(input[src]);
            block[dest] = prev;
            src += 1;
            dest += ch;
        }
    }
}

fn filter_e8(block: &mut [u8], offset: u64, include_e9: bool) {
    let len = block.len();
    if len < 5 {
        return;
    }
    let offset32 = offset as u32;
    let mut cur = 0usize;
    while cur + 4 < len {
        let opcode = block[cur];
        let cur_after = cur + 1;
        if opcode == 0xE8 || (include_e9 && opcode == 0xE9) {
            let pos = offset32.wrapping_add(cur_after as u32) & 0xFF_FFFF;
            let bytes: [u8; 4] = block[cur_after..cur_after + 4].try_into().unwrap();
            let a = i32::from_le_bytes(bytes);
            let new_a = if a < 0 {
                if a.wrapping_add(pos as i32) >= 0 {
                    a.wrapping_add(0x100_0000)
                } else {
                    a
                }
            } else if a < 0x100_0000 {
                a.wrapping_sub(pos as i32)
            } else {
                a
            };
            if new_a != a {
                block[cur_after..cur_after + 4].copy_from_slice(&new_a.to_le_bytes());
            }
            cur += 5;
        } else {
            cur += 1;
        }
    }
}

fn filter_arm(block: &mut [u8], offset: u64) {
    let len = block.len();
    if len < 4 {
        return;
    }
    let offset32 = offset as u32;
    let mut p = 0usize;
    while p + 3 < len {
        if block[p + 3] == 0xEB {
            let v =
                (block[p] as u32) | ((block[p + 1] as u32) << 8) | ((block[p + 2] as u32) << 16);
            let sub = offset32.wrapping_add(p as u32) >> 2;
            let nv = v.wrapping_sub(sub) & 0x00FF_FFFF;
            block[p] = nv as u8;
            block[p + 1] = (nv >> 8) as u8;
            block[p + 2] = (nv >> 16) as u8;
        }
        p += 4;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_roundtrip_like_rar() {
        // channels = 2, block len 6: encoded streams for c0 (3 bytes) then c1 (3 bytes).
        // Original interleaved: [10,100, 12,101, 15,103]
        // Encoder stores prev - value per channel: c0: 246, 254, 253 ; c1: 156, 255, 254.
        // Decoder computes prev = prev - encoded.
        let mut block = [246u8, 254, 253, 156, 255, 254];
        filter_delta(&mut block, 2);
        assert_eq!(block, [10, 100, 12, 101, 15, 103]);
    }

    #[test]
    fn delta_channels_one() {
        let mut block = [1u8, 1, 1, 1];
        filter_delta(&mut block, 1);
        assert_eq!(block, [255, 254, 253, 252]);
    }

    #[test]
    fn e8_filter_matches_reference_behaviour() {
        // Opcode at offset 0, operand 0xFF FF FF FF (-1) with pos=1 -> a+pos=0 >=0
        // so a + 0x1000000 = 0x00FFFFFF.
        let mut block = vec![0xE8, 0xFF, 0xFF, 0xFF, 0xFF];
        filter_e8(&mut block, 0, false);
        assert_eq!(&block[1..5], &[0xFF, 0xFF, 0xFF, 0x00]);

        // Positive operand < 0x1000000 is shifted by pos.
        let mut block = vec![0x00, 0xE8, 0x10, 0x00, 0x00, 0x00, 0x90];
        filter_e8(&mut block, 0x100, false);
        // opcode at cur=1, pos = 0x100 + 2 = 0x102; a=0x10 -> a - pos = -0xF2.
        assert_eq!(&block[2..6], &(-0xF2i32).to_le_bytes());
    }

    #[test]
    fn e8e9_handles_e9_only_when_enabled() {
        let mut b1 = vec![0xE9, 0xFF, 0xFF, 0xFF, 0xFF];
        filter_e8(&mut b1, 0, false);
        assert_eq!(&b1[1..5], &[0xFF, 0xFF, 0xFF, 0xFF]);
        let mut b2 = vec![0xE9, 0xFF, 0xFF, 0xFF, 0xFF];
        filter_e8(&mut b2, 0, true);
        // opcode at 0, pos = 1, a = -1 -> a + pos = 0 >= 0 -> a + 0x1000000.
        assert_eq!(&b2[1..5], &0x00FF_FFFFi32.to_le_bytes());
    }

    #[test]
    fn arm_filter_subtracts_word_position() {
        let mut block = vec![0x00, 0x00, 0x00, 0xEB, 0x10, 0x00, 0x00, 0xEB];
        filter_arm(&mut block, 0x100);
        // p=0: sub = 0x100>>2 = 0x40; 0 - 0x40 = 0xFFFFC0
        assert_eq!(&block[0..4], &[0xC0, 0xFF, 0xFF, 0xEB]);
        // p=4: sub = (0x100+4)>>2 = 0x41; 0x10 - 0x41 = -0x31 = 0xFFFFCF
        assert_eq!(&block[4..8], &[0xCF, 0xFF, 0xFF, 0xEB]);
    }

    #[test]
    fn compact_uint_roundtrip() {
        // 2-bit n-1 = 1 (2 bytes), then bytes 0x34 0x12 -> 0x1234.
        // Bits: 01 | 00110100 | 00010010 | 000000
        let data = [0b01_001101, 0b00_000100, 0b10_000000];
        let mut r = BitReader::new(&data, 18);
        assert_eq!(read_uint_compact(&mut r).unwrap(), 0x1234);
        assert_eq!(r.remaining_bits(), 0);
    }
}
