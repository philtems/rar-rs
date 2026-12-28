//! CRC implementations used by the RAR format.

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const fn make_crc64_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xC96C_5795_D787_0F42 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const fn make_crc32_tables16() -> [[u32; 256]; 16] {
    let t0 = make_crc32_table();
    let mut tables = [[0u32; 256]; 16];
    tables[0] = t0;
    let mut k = 1usize;
    while k < 16 {
        let mut i = 0usize;
        while i < 256 {
            let c = tables[k - 1][i];
            tables[k][i] = t0[(c & 0xFF) as usize] ^ (c >> 8);
            i += 1;
        }
        k += 1;
    }
    tables
}

pub(crate) static CRC32_TABLE: [u32; 256] = make_crc32_table();
static CRC32_TABLES16: [[u32; 256]; 16] = make_crc32_tables16();
static CRC64_TABLE: [u64; 256] = make_crc64_table();

/// Standard CRC-32 (reflected polynomial 0xEDB88320, init and xorout FFFFFFFF).
pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

/// Incremental CRC-32 without final inversion (slicing-by-16).
pub fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    let mut data = data;
    // Align the data pointer to 16 bytes for the slicing loop.
    let addr = data.as_ptr() as usize;
    let prefix = (16 - (addr & 15)) & 15;
    if prefix > 0 && data.len() >= prefix {
        for &b in &data[..prefix] {
            crc = CRC32_TABLES16[0][((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
        }
        data = &data[prefix..];
    }
    let mut chunks = data.chunks_exact(16);
    for c in &mut chunks {
        let one = crc ^ u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        let d1 = u32::from_le_bytes([c[4], c[5], c[6], c[7]]);
        let d2 = u32::from_le_bytes([c[8], c[9], c[10], c[11]]);
        let d3 = u32::from_le_bytes([c[12], c[13], c[14], c[15]]);
        crc = CRC32_TABLES16[15][(one & 0xFF) as usize]
            ^ CRC32_TABLES16[14][((one >> 8) & 0xFF) as usize]
            ^ CRC32_TABLES16[13][((one >> 16) & 0xFF) as usize]
            ^ CRC32_TABLES16[12][((one >> 24) & 0xFF) as usize]
            ^ CRC32_TABLES16[11][(d1 & 0xFF) as usize]
            ^ CRC32_TABLES16[10][((d1 >> 8) & 0xFF) as usize]
            ^ CRC32_TABLES16[9][((d1 >> 16) & 0xFF) as usize]
            ^ CRC32_TABLES16[8][((d1 >> 24) & 0xFF) as usize]
            ^ CRC32_TABLES16[7][(d2 & 0xFF) as usize]
            ^ CRC32_TABLES16[6][((d2 >> 8) & 0xFF) as usize]
            ^ CRC32_TABLES16[5][((d2 >> 16) & 0xFF) as usize]
            ^ CRC32_TABLES16[4][((d2 >> 24) & 0xFF) as usize]
            ^ CRC32_TABLES16[3][(d3 & 0xFF) as usize]
            ^ CRC32_TABLES16[2][((d3 >> 8) & 0xFF) as usize]
            ^ CRC32_TABLES16[1][((d3 >> 16) & 0xFF) as usize]
            ^ CRC32_TABLES16[0][((d3 >> 24) & 0xFF) as usize];
    }
    for &b in chunks.remainder() {
        crc = CRC32_TABLES16[0][((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// RAR4 sector CRC-16: low 16 bits of CRC-32 with init FFFFFFFF and no final xor.
pub fn rar4_sector_crc16(data: &[u8]) -> u16 {
    (crc32_update(0xFFFF_FFFF, data) & 0xFFFF) as u16
}

/// CRC-64/XZ: reflected polynomial 0xC96C5795D7870F42, init and xorout all ones.
pub fn crc64_xz(data: &[u8]) -> u64 {
    crc64_update(0xFFFF_FFFF_FFFF_FFFF, data) ^ 0xFFFF_FFFF_FFFF_FFFF
}

/// CRC-64 used for RAR5 RR sector CRC: init 0, no final xor.
pub fn crc64_zero(data: &[u8]) -> u64 {
    crc64_update(0, data)
}

/// Incremental CRC-64 (reflected polynomial 0xC96C5795D7870F42).
pub fn crc64_update(mut crc: u64, data: &[u8]) -> u64 {
    for &b in data {
        crc = CRC64_TABLE[((crc ^ b as u64) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

#[inline]
fn bit_reverse32(mut n: u32) -> u32 {
    let mut r = 0u32;
    for i in 0..32 {
        r |= (n & 1) << (31 - i);
        n >>= 1;
    }
    r
}

fn gf_mul_crc(mut a: u32, mut b: u32) -> u32 {
    const POLY: u32 = 0x04c1_1db7;
    let mut r = 0u32;
    while a != 0 && b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = (a << 1) ^ if a & 0x8000_0000 != 0 { POLY } else { 0 };
        b >>= 1;
    }
    r
}

fn gf_exp_crc(mut n: u64) -> u32 {
    let mut s = 2u32;
    let mut r = 1u32;
    while n > 1 {
        if n & 1 != 0 {
            r = gf_mul_crc(r, s);
        }
        s = gf_mul_crc(s, s);
        n >>= 1;
    }
    gf_mul_crc(r, s)
}

/// Incremental CRC-32 parallelised on large buffers with GF(2) combination.
pub fn crc32_update_parallel(crc: u32, data: &[u8], threads: usize) -> u32 {
    let min_block = 64 * 1024usize;
    if threads <= 1 || data.len() < 2 * min_block {
        return crc32_update(crc, data);
    }
    let workers = threads.min(8).min(data.len() / min_block).max(1);
    if workers <= 1 {
        return crc32_update(crc, data);
    }
    let block = (data.len() + workers - 1) / workers;
    let mut results = vec![0u32; workers];
    std::thread::scope(|scope| {
        for (i, out) in results.iter_mut().enumerate() {
            let start = i * block;
            if start >= data.len() {
                break;
            }
            let end = (start + block).min(data.len());
            let slice = &data[start..end];
            scope.spawn(move || {
                *out = crc32_update(0, slice);
            });
        }
    });
    let mut total = crc;
    let mut first_size: Option<usize> = None;
    let mut first_shift = 0u32;
    for (i, &part) in results.iter().enumerate() {
        let start = i * block;
        if start >= data.len() {
            break;
        }
        let end = (start + block).min(data.len());
        let size = end - start;
        let shift = if first_size == Some(size) {
            first_shift
        } else {
            let s = gf_exp_crc(8 * size as u64);
            if first_size.is_none() {
                first_size = Some(size);
                first_shift = s;
            }
            s
        };
        total = bit_reverse32(gf_mul_crc(bit_reverse32(total), shift)) ^ part;
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_slicing_matches_bytewise() {
        fn slow(mut crc: u32, data: &[u8]) -> u32 {
            for &b in data {
                crc = CRC32_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
            }
            crc
        }
        let mut x = 0x1234_5678u32;
        for len in [0usize, 1, 7, 8, 15, 16, 17, 31, 32, 33, 127, 1024] {
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *b = x as u8;
            }
            let expected = slow(0xFFFF_FFFF, &buf) ^ 0xFFFF_FFFF;
            assert_eq!(crc32(&buf), expected, "len={len}");
        }
    }

    #[test]
    fn crc32_parallel_matches_sequential() {
        let mut x = 0x9ABC_1234u32;
        let mut data = vec![0u8; 600_000];
        for b in &mut data {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x as u8;
        }
        let expected = crc32(&data);
        assert_eq!(
            crc32_update_parallel(0xFFFF_FFFF, &data, 4) ^ 0xFFFF_FFFF,
            expected
        );
        assert_eq!(
            crc32_update_parallel(0xFFFF_FFFF, &data, 2) ^ 0xFFFF_FFFF,
            expected
        );
        assert_eq!(
            crc32_update_parallel(0xFFFF_FFFF, &data[..1000], 4) ^ 0xFFFF_FFFF,
            crc32(&data[..1000])
        );
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b"hello world\n"), 0xAF08_3B2D);
    }

    #[test]
    fn crc64_xz_known_vector() {
        assert_eq!(crc64_xz(b"123456789"), 0x995D_C9BB_DF19_39FA);
    }

    #[test]
    fn crc64_zero_differs_from_xz() {
        let data = b"abc";
        assert_ne!(crc64_zero(data), crc64_xz(data));
        assert_eq!(crc64_zero(data), crc64_update(0, data));
    }
}
