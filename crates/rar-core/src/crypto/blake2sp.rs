//! BLAKE2sp implementation (RFC 7693 BLAKE2s, parallel tree hash with 8 leaves).
//!
//! Used by RAR5/RAR7 `File hash` extra records (hash type 0).

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[derive(Clone)]
struct Blake2s {
    h: [u32; 8],
    t: [u32; 2],
    f: [u32; 2],
    buf: [u8; 64],
    buflen: usize,
    outlen: usize,
    last_node: bool,
}

impl Blake2s {
    fn with_params(
        outlen: usize,
        keylen: usize,
        fanout: u8,
        depth: u8,
        node_offset: u64,
        node_depth: u8,
        inner_length: u8,
    ) -> Self {
        let mut param = [0u8; 32];
        param[0] = outlen as u8;
        param[1] = keylen as u8;
        param[2] = fanout;
        param[3] = depth;
        // leaf_length = 0 (bytes 4..8)
        // node_offset is 6 bytes little-endian (bytes 8..14)
        let off = node_offset.to_le_bytes();
        param[8..14].copy_from_slice(&off[..6]);
        param[14] = node_depth;
        param[15] = inner_length;
        // salt and personal are zero (bytes 16..32)
        let mut h = IV;
        for i in 0..8 {
            let p = u32::from_le_bytes([
                param[i * 4],
                param[i * 4 + 1],
                param[i * 4 + 2],
                param[i * 4 + 3],
            ]);
            h[i] ^= p;
        }
        Self {
            h,
            t: [0, 0],
            f: [0, 0],
            buf: [0; 64],
            buflen: 0,
            outlen,
            last_node: false,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&IV);
        v[12] ^= self.t[0];
        v[13] ^= self.t[1];
        v[14] ^= self.f[0];
        v[15] ^= self.f[1];

        #[inline(always)]
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }

        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn increment_counter(&mut self, inc: u32) {
        let (lo, carry) = self.t[0].overflowing_add(inc);
        self.t[0] = lo;
        if carry {
            self.t[1] = self.t[1].wrapping_add(1);
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        if input.is_empty() {
            return;
        }
        let fill = 64 - self.buflen;
        if input.len() > fill {
            self.buf[self.buflen..].copy_from_slice(&input[..fill]);
            input = &input[fill..];
            self.buflen = 0;
            self.increment_counter(64);
            let block = self.buf;
            self.compress(&block);
            while input.len() > 64 {
                self.increment_counter(64);
                let block: &[u8; 64] = input[..64].try_into().unwrap();
                self.compress(block);
                input = &input[64..];
            }
        }
        self.buf[self.buflen..self.buflen + input.len()].copy_from_slice(input);
        self.buflen += input.len();
    }

    fn finalize(mut self) -> [u8; 32] {
        let buflen = self.buflen as u32;
        self.increment_counter(buflen);
        if self.last_node {
            self.f[1] = u32::MAX;
        }
        self.f[0] = u32::MAX;
        for b in &mut self.buf[self.buflen..] {
            *b = 0;
        }
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_le_bytes());
        }
        let _ = self.outlen;
        out
    }
}

/// Streaming BLAKE2sp hasher.
#[derive(Clone)]
pub struct Blake2sp {
    leaves: [Blake2s; 8],
    root: Blake2s,
    buf: [u8; 512],
    buflen: usize,
}

impl Default for Blake2sp {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2sp {
    pub fn new() -> Self {
        let mut leaves =
            std::array::from_fn(|i| Blake2s::with_params(32, 0, 8, 2, i as u64, 0, 32));
        leaves[7].last_node = true;
        let mut root = Blake2s::with_params(32, 0, 8, 2, 0, 1, 32);
        root.last_node = true;
        Self {
            leaves,
            root,
            buf: [0; 512],
            buflen: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        let left = self.buflen;
        let fill = 512 - left;
        if left > 0 && input.len() >= fill {
            self.buf[left..].copy_from_slice(&input[..fill]);
            for (i, leaf) in self.leaves.iter_mut().enumerate() {
                leaf.update(&self.buf[i * 64..(i + 1) * 64]);
            }
            input = &input[fill..];
            self.buflen = 0;
            let left = 0;
            self.buflen = left;
        }
        // Process full 512-byte stripes in parallel order: each leaf gets its
        // 64-byte block from every 512-byte stripe.
        let stripes = input.len() / 512;
        if stripes > 0 {
            for s in 0..stripes {
                let base = s * 512;
                for (i, leaf) in self.leaves.iter_mut().enumerate() {
                    leaf.update(&input[base + i * 64..base + (i + 1) * 64]);
                }
            }
            input = &input[stripes * 512..];
        }
        let remaining = input.len();
        self.buf[self.buflen..self.buflen + remaining].copy_from_slice(input);
        self.buflen += remaining;
    }

    /// Streaming update parallelised across the 8 BLAKE2sp leaves.
    pub fn update_parallel(&mut self, mut input: &[u8], threads: usize) {
        if threads <= 1 || input.len() < 32 * 1024 {
            self.update(input);
            return;
        }
        let left = self.buflen;
        let fill = 512 - left;
        if left > 0 && input.len() >= fill {
            self.buf[left..].copy_from_slice(&input[..fill]);
            for (i, leaf) in self.leaves.iter_mut().enumerate() {
                leaf.update(&self.buf[i * 64..(i + 1) * 64]);
            }
            input = &input[fill..];
            self.buflen = 0;
        }
        let stripes = input.len() / 512;
        if stripes > 0 {
            let full = &input[..stripes * 512];
            let nthreads = threads.min(8).max(1);
            let per = (8 + nthreads - 1) / nthreads;
            std::thread::scope(|scope| {
                for (chunk_idx, leaf_chunk) in self.leaves.chunks_mut(per).enumerate() {
                    let start_leaf = chunk_idx * per;
                    scope.spawn(move || {
                        for s in 0..stripes {
                            let base = s * 512;
                            for (j, leaf) in leaf_chunk.iter_mut().enumerate() {
                                let idx = start_leaf + j;
                                leaf.update(&full[base + idx * 64..base + (idx + 1) * 64]);
                            }
                        }
                    });
                }
            });
            input = &input[stripes * 512..];
        }
        let remaining = input.len();
        if remaining > 0 {
            self.buf[self.buflen..self.buflen + remaining].copy_from_slice(input);
            self.buflen += remaining;
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        for (i, leaf) in self.leaves.iter_mut().enumerate() {
            let start = i * 64;
            if self.buflen > start {
                let left = self.buflen - start;
                let take = left.min(64);
                leaf.update(&self.buf[start..start + take]);
            }
        }
        let hashes: Vec<[u8; 32]> = self
            .leaves
            .into_iter()
            .map(|leaf| leaf.finalize())
            .collect();
        for h in &hashes {
            self.root.update(h);
        }
        self.root.finalize()
    }
}

/// One-shot BLAKE2sp hash (32 bytes).
pub fn blake2sp(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2sp::new();
    h.update(data);
    h.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn blake2sp_hello_world_matches_rar() {
        // Hash stored by rar 7.30 (-htb) for "hello world\n".
        let digest = blake2sp(b"hello world\n");
        assert_eq!(
            hex(&digest),
            "43958a843c00345bae4492cc04ecd1e47453469afeae277e067cad66244625eb"
        );
    }

    #[test]
    fn streaming_matches_one_shot() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i * 37 % 251) as u8).collect();
        let one = blake2sp(&data);
        for chunk in [1usize, 7, 63, 64, 511, 512, 513, 1000] {
            let mut h = Blake2sp::new();
            for part in data.chunks(chunk) {
                h.update(part);
            }
            assert_eq!(h.finalize(), one, "chunk size {chunk}");
        }
    }

    #[test]
    fn parallel_update_matches_sequential() {
        let mut x = 0x1357_9BDFu32;
        let mut data = vec![0u8; 300_123];
        for b in &mut data {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x as u8;
        }
        let mut a = Blake2sp::new();
        a.update(&data);
        let ha = a.finalize();
        let mut b = Blake2sp::new();
        b.update_parallel(&data, 4);
        let hb = b.finalize();
        assert_eq!(ha, hb);
        // Split updates with a partial prefix.
        let mut c = Blake2sp::new();
        c.update_parallel(&data[..100], 4);
        c.update_parallel(&data[100..], 4);
        assert_eq!(ha, c.finalize());
    }
}
