//! Pure Rust AES-256 (FIPS 197) and CBC mode (no automatic padding).

use crate::error::{RarError, Result};

#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

#[rustfmt::skip]
const INV_SBOX: [u8; 256] = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
];

const RCON: [u32; 11] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

#[inline]
fn xtime(x: u8) -> u8 {
    let shifted = x << 1;
    if x & 0x80 != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

#[inline]
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            res ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    res
}

#[inline]
fn sub_word(w: u32) -> u32 {
    let b = w.to_be_bytes();
    u32::from_be_bytes([
        SBOX[b[0] as usize],
        SBOX[b[1] as usize],
        SBOX[b[2] as usize],
        SBOX[b[3] as usize],
    ])
}

#[derive(Clone)]
pub struct Aes256 {
    /// 15 round keys, each with 16 bytes in AES state order (column-major).
    round_keys: [[u8; 16]; 15],
}

impl Aes256 {
    pub fn new(key: &[u8; 32]) -> Self {
        let mut w = [0u32; 60];
        for i in 0..8 {
            w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        for i in 8..60 {
            let mut temp = w[i - 1];
            if i % 8 == 0 {
                temp = temp.rotate_left(8);
                temp = sub_word(temp) ^ (RCON[i / 8] << 24);
            } else if i % 8 == 4 {
                temp = sub_word(temp);
            }
            w[i] = w[i - 8] ^ temp;
        }
        let mut round_keys = [[0u8; 16]; 15];
        for r in 0..15 {
            for c in 0..4 {
                let bytes = w[4 * r + c].to_be_bytes();
                round_keys[r][4 * c..4 * c + 4].copy_from_slice(&bytes);
            }
        }
        Self { round_keys }
    }

    #[inline]
    fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
        for i in 0..16 {
            state[i] ^= rk[i];
        }
    }

    #[inline]
    fn sub_bytes(state: &mut [u8; 16]) {
        for b in state.iter_mut() {
            *b = SBOX[*b as usize];
        }
    }

    #[inline]
    fn inv_sub_bytes(state: &mut [u8; 16]) {
        for b in state.iter_mut() {
            *b = INV_SBOX[*b as usize];
        }
    }

    #[inline]
    fn shift_rows(state: &mut [u8; 16]) {
        // Row r (indices r, 4+r, 8+r, 12+r) rotates left by r.
        let old = *state;
        for r in 1..4 {
            for c in 0..4 {
                state[4 * c + r] = old[4 * ((c + r) % 4) + r];
            }
        }
    }

    #[inline]
    fn inv_shift_rows(state: &mut [u8; 16]) {
        let old = *state;
        for r in 1..4 {
            for c in 0..4 {
                state[4 * c + r] = old[4 * ((c + 4 - r) % 4) + r];
            }
        }
    }

    #[inline]
    fn mix_columns(state: &mut [u8; 16]) {
        for c in 0..4 {
            let i = 4 * c;
            let a0 = state[i];
            let a1 = state[i + 1];
            let a2 = state[i + 2];
            let a3 = state[i + 3];
            state[i] = mul(a0, 2) ^ mul(a1, 3) ^ a2 ^ a3;
            state[i + 1] = a0 ^ mul(a1, 2) ^ mul(a2, 3) ^ a3;
            state[i + 2] = a0 ^ a1 ^ mul(a2, 2) ^ mul(a3, 3);
            state[i + 3] = mul(a0, 3) ^ a1 ^ a2 ^ mul(a3, 2);
        }
    }

    #[inline]
    fn inv_mix_columns(state: &mut [u8; 16]) {
        for c in 0..4 {
            let i = 4 * c;
            let a0 = state[i];
            let a1 = state[i + 1];
            let a2 = state[i + 2];
            let a3 = state[i + 3];
            state[i] = mul(a0, 14) ^ mul(a1, 11) ^ mul(a2, 13) ^ mul(a3, 9);
            state[i + 1] = mul(a0, 9) ^ mul(a1, 14) ^ mul(a2, 11) ^ mul(a3, 13);
            state[i + 2] = mul(a0, 13) ^ mul(a1, 9) ^ mul(a2, 14) ^ mul(a3, 11);
            state[i + 3] = mul(a0, 11) ^ mul(a1, 13) ^ mul(a2, 9) ^ mul(a3, 14);
        }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        Self::add_round_key(block, &self.round_keys[0]);
        for rk in &self.round_keys[1..14] {
            Self::sub_bytes(block);
            Self::shift_rows(block);
            Self::mix_columns(block);
            Self::add_round_key(block, rk);
        }
        Self::sub_bytes(block);
        Self::shift_rows(block);
        Self::add_round_key(block, &self.round_keys[14]);
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        Self::add_round_key(block, &self.round_keys[14]);
        for rk in self.round_keys[1..14].iter().rev() {
            Self::inv_shift_rows(block);
            Self::inv_sub_bytes(block);
            Self::add_round_key(block, rk);
            Self::inv_mix_columns(block);
        }
        Self::inv_shift_rows(block);
        Self::inv_sub_bytes(block);
        Self::add_round_key(block, &self.round_keys[0]);
    }
}

/// AES-256-CBC decryption (no padding removal). `data.len()` must be a multiple
/// of 16.
pub fn cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    if !data.len().is_multiple_of(16) {
        return Err(RarError::Crypto(
            "ciphertext length is not a multiple of 16",
        ));
    }
    let cipher = Aes256::new(key);
    let mut out = vec![0u8; data.len()];
    let mut prev = *iv;
    let (input_blocks, _) = data.as_chunks::<16>();
    let (output_blocks, _) = out.as_chunks_mut::<16>();
    for (input_block, output_block) in input_blocks.iter().zip(output_blocks.iter_mut()) {
        let mut block = *input_block;
        let cipher_block = block;
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            output_block[i] = block[i] ^ prev[i];
        }
        prev = cipher_block;
    }
    Ok(out)
}

/// Stateful AES-256-CBC decryptor for streaming packed data.
///
/// The chaining value is kept across arbitrary chunk boundaries; every call to
/// [`CbcDecryptor::decrypt_in_place`] must receive a whole number of 16-byte
/// ciphertext blocks.
pub struct CbcDecryptor {
    cipher: Aes256,
    prev: [u8; 16],
}

impl CbcDecryptor {
    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes256::new(key),
            prev: *iv,
        }
    }

    pub fn decrypt_in_place(&mut self, data: &mut [u8]) -> Result<()> {
        if !data.len().is_multiple_of(16) {
            return Err(RarError::Crypto(
                "ciphertext length is not a multiple of 16",
            ));
        }
        let (blocks, _) = data.as_chunks_mut::<16>();
        for block in blocks {
            let cipher_block = *block;
            self.cipher.decrypt_block(block);
            for i in 0..16 {
                block[i] ^= self.prev[i];
            }
            self.prev = cipher_block;
        }
        Ok(())
    }
}

/// AES-256-CBC encryption (no padding added). `data.len()` must be a multiple
/// of 16.
pub fn cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    if !data.len().is_multiple_of(16) {
        return Err(RarError::Crypto("plaintext length is not a multiple of 16"));
    }
    let cipher = Aes256::new(key);
    let mut out = vec![0u8; data.len()];
    let mut prev = *iv;
    let (input_blocks, _) = data.as_chunks::<16>();
    let (output_blocks, _) = out.as_chunks_mut::<16>();
    for (input_block, output_block) in input_blocks.iter().zip(output_blocks.iter_mut()) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = input_block[i] ^ prev[i];
        }
        cipher.encrypt_block(&mut block);
        *output_block = block;
        prev = block;
    }
    Ok(out)
}

/// AES-128 block cipher (used by RAR 2.9–4.x).
#[derive(Clone)]
pub struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Self {
        let mut w = [0u32; 44];
        for i in 0..4 {
            w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        for i in 4..44 {
            let mut temp = w[i - 1];
            if i % 4 == 0 {
                temp = temp.rotate_left(8);
                temp = sub_word(temp) ^ (RCON[i / 4] << 24);
            }
            w[i] = w[i - 4] ^ temp;
        }
        let mut round_keys = [[0u8; 16]; 11];
        for r in 0..11 {
            for c in 0..4 {
                let bytes = w[4 * r + c].to_be_bytes();
                round_keys[r][4 * c..4 * c + 4].copy_from_slice(&bytes);
            }
        }
        Self { round_keys }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        Aes256::add_round_key(block, &self.round_keys[0]);
        for rk in &self.round_keys[1..10] {
            Aes256::sub_bytes(block);
            Aes256::shift_rows(block);
            Aes256::mix_columns(block);
            Aes256::add_round_key(block, rk);
        }
        Aes256::sub_bytes(block);
        Aes256::shift_rows(block);
        Aes256::add_round_key(block, &self.round_keys[10]);
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        Aes256::add_round_key(block, &self.round_keys[10]);
        for rk in self.round_keys[1..10].iter().rev() {
            Aes256::inv_shift_rows(block);
            Aes256::inv_sub_bytes(block);
            Aes256::add_round_key(block, rk);
            Aes256::inv_mix_columns(block);
        }
        Aes256::inv_shift_rows(block);
        Aes256::inv_sub_bytes(block);
        Aes256::add_round_key(block, &self.round_keys[0]);
    }
}

/// AES-128-CBC decryption (no padding removal).
pub fn cbc_decrypt128(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    if !data.len().is_multiple_of(16) {
        return Err(RarError::Crypto(
            "ciphertext length is not a multiple of 16",
        ));
    }
    let cipher = Aes128::new(key);
    let mut out = vec![0u8; data.len()];
    let mut prev = *iv;
    let (input_blocks, _) = data.as_chunks::<16>();
    let (output_blocks, _) = out.as_chunks_mut::<16>();
    for (input_block, output_block) in input_blocks.iter().zip(output_blocks.iter_mut()) {
        let mut block = *input_block;
        let cipher_block = block;
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            output_block[i] = block[i] ^ prev[i];
        }
        prev = cipher_block;
    }
    Ok(out)
}

/// AES-128-CBC encryption (no padding added). `data.len()` must be a multiple
/// of 16.
pub fn cbc_encrypt128(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    if !data.len().is_multiple_of(16) {
        return Err(RarError::Crypto("plaintext length is not a multiple of 16"));
    }
    let cipher = Aes128::new(key);
    let mut out = vec![0u8; data.len()];
    let mut prev = *iv;
    let (input_blocks, _) = data.as_chunks::<16>();
    let (output_blocks, _) = out.as_chunks_mut::<16>();
    for (input_block, output_block) in input_blocks.iter().zip(output_blocks.iter_mut()) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = input_block[i] ^ prev[i];
        }
        cipher.encrypt_block(&mut block);
        *output_block = block;
        prev = block;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn aes256_fips197_vector() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let mut block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let aes = Aes256::new(&key);
        aes.encrypt_block(&mut block);
        assert_eq!(hex(&block), "8ea2b7ca516745bfeafc49904b496089");
        aes.decrypt_block(&mut block);
        assert_eq!(hex(&block), "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn aes256_cbc_nist_vector() {
        // NIST SP 800-38A F.2.5 CBC-AES256.Encrypt, first block (IV + 1 block).
        let key: [u8; 32] = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let iv: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let plain: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let cipher = cbc_encrypt(&key, &iv, &plain).unwrap();
        assert_eq!(hex(&cipher), "f58c4c04d6e5f1ba779eabfb5f7bfbd6");
        let roundtrip = cbc_decrypt(&key, &iv, &cipher).unwrap();
        assert_eq!(roundtrip, plain);
    }

    #[test]
    fn aes128_fips197_vector() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let aes = Aes128::new(&key);
        aes.encrypt_block(&mut block);
        assert_eq!(hex(&block), "69c4e0d86a7b0430d8cdb78070b4c55a");
        aes.decrypt_block(&mut block);
        assert_eq!(hex(&block), "00112233445566778899aabbccddeeff");
    }
    #[test]
    fn streaming_cbc_decrypt_matches_one_shot_for_chunk_sizes() {
        let key = [0x42u8; 32];
        let iv = [0x11u8; 16];
        let mut plain = vec![0u8; 16 * 200 + 5];
        let mut x = 0xDEAD_BEEFu32;
        for b in &mut plain {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x as u8;
        }
        // Feed only whole blocks through the CBC API.
        let blocks = &plain[..16 * 200];
        let cipher = cbc_encrypt(&key, &iv, blocks).unwrap();
        for chunk in [16usize, 32, 48, 160, 1024, 4096] {
            let mut dec = cipher.clone();
            let mut out = Vec::new();
            let mut d = CbcDecryptor::new(&key, &iv);
            let mut bad = false;
            for piece in dec.chunks_mut(chunk) {
                if d.decrypt_in_place(piece).is_err() {
                    bad = true;
                    break;
                }
                out.extend_from_slice(piece);
            }
            assert!(!bad);
            assert_eq!(out, blocks, "chunk size {chunk}");
        }
        let mut d = CbcDecryptor::new(&key, &iv);
        let mut odd = [0u8; 17];
        assert!(d.decrypt_in_place(&mut odd).is_err());
    }
}
