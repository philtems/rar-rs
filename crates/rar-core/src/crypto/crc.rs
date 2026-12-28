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

const fn make_crc32_tables8() -> [[u32; 256]; 8] {
    let t0 = make_crc32_table();
    let mut tables = [[0u32; 256]; 8];
    tables[0] = t0;
    let mut k = 1usize;
    while k < 8 {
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
static CRC32_TABLES8: [[u32; 256]; 8] = make_crc32_tables8();
static CRC64_TABLE: [u64; 256] = make_crc64_table();

/// Standard CRC-32 (reflected polynomial 0xEDB88320, init and xorout FFFFFFFF).
pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

/// Incremental CRC-32 without final inversion.
pub fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let one = crc
            ^ u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        crc = CRC32_TABLES8[7][(one & 0xFF) as usize]
            ^ CRC32_TABLES8[6][((one >> 8) & 0xFF) as usize]
            ^ CRC32_TABLES8[5][((one >> 16) & 0xFF) as usize]
            ^ CRC32_TABLES8[4][((one >> 24) & 0xFF) as usize]
            ^ CRC32_TABLES8[3][c[4] as usize]
            ^ CRC32_TABLES8[2][c[5] as usize]
            ^ CRC32_TABLES8[1][c[6] as usize]
            ^ CRC32_TABLES8[0][c[7] as usize];
    }
    for &b in chunks.remainder() {
        crc = CRC32_TABLES8[0][((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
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

#[cfg(test)]
mod tests {
    use super::*;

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
