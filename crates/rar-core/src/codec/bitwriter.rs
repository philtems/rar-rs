//! MSB-first bit writer for RAR5 compressed streams.

#[derive(Debug, Clone, Default)]
pub struct BitWriter {
    data: Vec<u8>,
    cur: u8,
    nbits: u8,
}

impl BitWriter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Write the low `n` bits of `value`, MSB first (`0 <= n <= 64`).
    pub fn write_bits(&mut self, value: u64, n: u32) {
        debug_assert!(n <= 64);
        for i in (0..n).rev() {
            let bit = ((value >> i) & 1) as u8;
            self.cur = (self.cur << 1) | bit;
            self.nbits += 1;
            if self.nbits == 8 {
                self.data.push(self.cur);
                self.cur = 0;
                self.nbits = 0;
            }
        }
    }

    pub fn bit_len(&self) -> usize {
        self.data.len() * 8 + self.nbits as usize
    }

    /// Finish the stream, padding the last byte with zero bits.
    /// Returns `(bytes, used_bits)` where `used_bits` is 1..=8 (0 if empty).
    pub fn finish(mut self) -> (Vec<u8>, u32) {
        if self.nbits == 0 {
            if self.data.is_empty() {
                return (self.data, 0);
            }
            return (self.data, 8);
        }
        let used = self.nbits as u32;
        self.cur <<= 8 - self.nbits;
        self.data.push(self.cur);
        (self.data, used)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_msb_first() {
        let mut w = BitWriter::new();
        w.write_bits(0b101, 3);
        w.write_bits(0b10010, 5);
        w.write_bits(0b11, 2);
        let (bytes, used) = w.finish();
        assert_eq!(bytes, [0b1011_0010, 0b1100_0000]);
        assert_eq!(used, 2);
    }

    #[test]
    fn byte_aligned_finish() {
        let mut w = BitWriter::new();
        w.write_bits(0xAB, 8);
        let (bytes, used) = w.finish();
        assert_eq!(bytes, [0xAB]);
        assert_eq!(used, 8);
    }
}
