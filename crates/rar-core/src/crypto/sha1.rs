//! Pure Rust SHA-1 (FIPS 180-4), used by RAR 2.9–4.x key derivation.

#[derive(Clone)]
pub struct Sha1 {
    h: [u32; 5],
    buf: [u8; 64],
    buflen: usize,
    len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

fn compress_with_workspace(h: &mut [u32; 5], block: &[u8]) -> [u32; 16] {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *h;
    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    let mut workspace = [0u32; 16];
    workspace.copy_from_slice(&w[64..80]);
    workspace
}

fn compress(h: &mut [u32; 5], block: &[u8]) {
    let _ = compress_with_workspace(h, block);
}

impl Sha1 {
    pub fn new() -> Self {
        Self {
            h: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            buf: [0; 64],
            buflen: 0,
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let need = 64 - self.buflen;
            if data.len() < need {
                self.buf[self.buflen..self.buflen + data.len()].copy_from_slice(data);
                self.buflen += data.len();
                return;
            }
            self.buf[self.buflen..].copy_from_slice(&data[..need]);
            let block = self.buf;
            compress(&mut self.h, &block);
            self.buflen = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            compress(&mut self.h, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }

    /// RAR 2.9/3.x-era SHA-1 update with the "long password" bug.
    ///
    /// When a 64-byte block is consumed directly from `data`, the block is
    /// replaced in place by SHA-1's last 16 message-schedule words
    /// (`W[64..79]`, little-endian). Callers keep reusing the mutated buffer
    /// for all KDF rounds.
    pub fn update_rar29(&mut self, data: &mut [u8]) {
        let len = data.len();
        let mut j = self.buflen;
        let mut i = 0usize;
        self.len = self.len.wrapping_add(len as u64);
        if j + len > 63 {
            i = 64 - j;
            self.buf[j..64].copy_from_slice(&data[..i]);
            let block = self.buf;
            compress(&mut self.h, &block);
            while i + 63 < len {
                let mut block = [0u8; 64];
                block.copy_from_slice(&data[i..i + 64]);
                let workspace = compress_with_workspace(&mut self.h, &block);
                for (k, word) in workspace.iter().enumerate() {
                    data[i + k * 4..i + k * 4 + 4].copy_from_slice(&word.to_le_bytes());
                }
                i += 64;
            }
            j = 0;
        }
        if len > i {
            let rest = len - i;
            self.buf[j..j + rest].copy_from_slice(&data[i..]);
            self.buflen = j + rest;
        } else {
            self.buflen = j;
        }
    }

    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.len.wrapping_mul(8);
        self.buf[self.buflen] = 0x80;
        self.buflen += 1;
        if self.buflen > 56 {
            for b in &mut self.buf[self.buflen..] {
                *b = 0;
            }
            let block = self.buf;
            compress(&mut self.h, &block);
            self.buflen = 0;
        }
        for b in &mut self.buf[self.buflen..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress(&mut self.h, &block);
        let mut out = [0u8; 20];
        for i in 0..5 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; 20] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha1_vectors() {
        assert_eq!(
            hex(&Sha1::digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&Sha1::digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex(&Sha1::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }
}
