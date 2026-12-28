//! MSB-first bit reader for RAR compressed streams, with explicit bit limits.

use crate::error::{RarError, Result};

#[derive(Debug, Clone)]
pub struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
    limit_bits: usize,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8], limit_bits: usize) -> Self {
        Self {
            data,
            bit_pos: 0,
            limit_bits: limit_bits.min(data.len().saturating_mul(8)),
        }
    }

    pub fn new_full(data: &'a [u8]) -> Self {
        Self::new(data, data.len().saturating_mul(8))
    }

    pub fn bit_pos(&self) -> usize {
        self.bit_pos
    }

    pub fn remaining_bits(&self) -> usize {
        self.limit_bits.saturating_sub(self.bit_pos)
    }

    pub fn is_byte_aligned(&self) -> bool {
        self.bit_pos.is_multiple_of(8)
    }

    pub fn align_to_byte(&mut self) {
        let rem = self.bit_pos % 8;
        if rem != 0 {
            self.bit_pos = (self.bit_pos + (8 - rem)).min(self.limit_bits);
        }
    }

    /// Read `n` bits (0..=64), MSB first, as an unsigned integer.
    pub fn read_bits(&mut self, n: u32) -> Result<u64> {
        if n == 0 {
            return Ok(0);
        }
        if n > 64 {
            return Err(RarError::InvalidStream("read_bits > 64"));
        }
        let n_usize = n as usize;
        if self.bit_pos + n_usize > self.limit_bits {
            return Err(RarError::Truncated("bitstream"));
        }
        let mut value: u64 = 0;
        let mut left = n_usize;
        while left > 0 {
            let byte_idx = self.bit_pos / 8;
            let bit_in_byte = self.bit_pos % 8;
            let avail = 8 - bit_in_byte;
            let take = avail.min(left);
            let byte = self.data[byte_idx];
            let shift = avail - take;
            let mask = ((1u16 << take) - 1) as u8;
            let chunk = (byte >> shift) & mask;
            value = (value << take) | chunk as u64;
            self.bit_pos += take;
            left -= take;
        }
        Ok(value)
    }

    pub fn read_bit(&mut self) -> Result<u32> {
        Ok(self.read_bits(1)? as u32)
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bits(8)? as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msb_first_reads() {
        let data = [0b1011_0010, 0b0110_1100];
        let mut r = BitReader::new_full(&data);
        assert_eq!(r.read_bits(1).unwrap(), 1);
        assert_eq!(r.read_bits(3).unwrap(), 0b011);
        assert_eq!(r.read_bits(4).unwrap(), 0b0010);
        assert_eq!(r.read_bits(8).unwrap(), 0b0110_1100);
        assert_eq!(r.remaining_bits(), 0);
        assert!(r.read_bit().is_err());
    }

    #[test]
    fn limit_and_align() {
        let data = [0xFF, 0xFF];
        let mut r = BitReader::new(&data, 5);
        assert_eq!(r.read_bits(5).unwrap(), 0b11111);
        assert_eq!(r.remaining_bits(), 0);
        assert!(r.read_bit().is_err());
        let mut r = BitReader::new_full(&data);
        r.read_bits(3).unwrap();
        r.align_to_byte();
        assert_eq!(r.bit_pos(), 8);
        assert_eq!(r.read_u8().unwrap(), 0xFF);
    }
}
