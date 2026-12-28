//! MSB-first bit writer for RAR5 compressed streams.

#[derive(Debug, Clone, Default)]
pub struct BitWriter {
    data: Vec<u8>,
    /// Bits en attente, alignés à droite dans les `nbits` bits de poids faible.
    acc: u64,
    nbits: u32,
}

impl BitWriter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Write the low `n` bits of `value`, MSB first (`0 <= n <= 64`).
    #[inline]
    pub fn write_bits(&mut self, mut value: u64, mut n: u32) {
        debug_assert!(n <= 64);
        if n == 0 {
            return;
        }
        if n < 64 {
            value &= (1u64 << n) - 1;
        }
        while n > 0 {
            let space = 64 - self.nbits;
            let take = n.min(space);
            let shift = n - take;
            let part = if take == 64 {
                value
            } else {
                (value >> shift) & ((1u64 << take) - 1)
            };
            if take == 64 {
                self.acc = part;
            } else {
                self.acc = (self.acc << take) | part;
            }
            self.nbits += take;
            n -= take;
            if n > 0 {
                value &= (1u64 << n) - 1;
            }
            while self.nbits >= 8 {
                let shift_out = self.nbits - 8;
                self.data.push((self.acc >> shift_out) as u8);
                self.nbits = shift_out;
                if self.nbits == 0 {
                    self.acc = 0;
                } else {
                    self.acc &= (1u64 << self.nbits) - 1;
                }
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
        let byte = (self.acc << (8 - self.nbits)) as u8;
        self.data.push(byte);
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
        let (bytes, used) = w.finish();
        assert_eq!(bytes, [0b1011_0010]);
        assert_eq!(used, 8);
    }

    #[test]
    fn byte_aligned_finish() {
        let mut w = BitWriter::new();
        w.write_bits(0xAB, 8);
        let (bytes, used) = w.finish();
        assert_eq!(bytes, [0xAB]);
        assert_eq!(used, 8);
    }

    #[test]
    fn writes_many_bits_and_64_bit_chunks() {
        let mut w = BitWriter::new();
        let values: [(u64, u32); 8] = [
            (0x1, 1),
            (0b10110, 5),
            (0xFFFF, 16),
            (0x1234_5678_9ABC_DEF0, 64),
            (0x3, 2),
            (0x55, 7),
            (0xABCDEF, 24),
            (0x0, 3),
        ];
        for &(v, n) in &values {
            w.write_bits(v, n);
        }
        let total = values.iter().map(|&(_, n)| n as usize).sum::<usize>();
        assert_eq!(w.bit_len(), total);
        let (bytes, used) = w.finish();
        // Vérifie la reconstruction bit à bit du flux écrit.
        let mut bits = Vec::with_capacity(total);
        for &(v, n) in &values {
            for i in (0..n).rev() {
                bits.push(((v >> i) & 1) as u8);
            }
        }
        let mut decoded = Vec::new();
        for &b in &bytes {
            for i in (0..8).rev() {
                decoded.push((b >> i) & 1);
            }
        }
        assert_eq!(&decoded[..total], &bits[..]);
        assert!(decoded[total..].iter().all(|&b| b == 0));
        assert_eq!(used, if total % 8 == 0 { 8 } else { (total % 8) as u32 });
    }
}
