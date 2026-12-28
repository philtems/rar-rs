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

pub(crate) static CRC32_TABLE: [u32; 256] = make_crc32_table();
static CRC64_TABLE: [u64; 256] = make_crc64_table();

/// Standard CRC-32 (reflected polynomial 0xEDB88320, init and xorout FFFFFFFF).
pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

/// Incremental CRC-32 without final inversion.
pub fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC32_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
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
