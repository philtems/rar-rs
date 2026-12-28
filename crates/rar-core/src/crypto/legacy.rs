//! Legacy RAR 1.3, 1.5 and 2.0 stream ciphers/block cipher.
//!
//! Port of UnRAR's `crypt1.cpp` and `crypt2.cpp`. These ciphers have no salt,
//! no check value, and use OEM password bytes (truncated to 127 bytes).

use super::crc::{crc32_update, CRC32_TABLE};
use crate::error::{RarError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyMethod {
    Rar13,
    Rar15,
    Rar20,
}

impl LegacyMethod {
    /// Select legacy encryption from the RAR4 file header `UNP_VER`.
    pub fn for_unp_ver(ver: u8) -> Option<Self> {
        match ver {
            10 | 13 => Some(Self::Rar13),
            15 => Some(Self::Rar15),
            20 | 26 => Some(Self::Rar20),
            _ => None,
        }
    }
}

#[rustfmt::skip]
const INIT_SUBST20: [u8; 256] = [
  215, 19,149, 35, 73,197,192,205,249, 28, 16,119, 48,221,  2, 42,
  232,  1,177,233, 14, 88,219, 25,223,195,244, 90, 87,239,153,137,
  255,199,147, 70, 92, 66,246, 13,216, 40, 62, 29,217,230, 86,  6,
   71, 24,171,196,101,113,218,123, 93, 91,163,178,202, 67, 44,235,
  107,250, 75,234, 49,167,125,211, 83,114,157,144, 32,193,143, 36,
  158,124,247,187, 89,214,141, 47,121,228, 61,130,213,194,174,251,
   97,110, 54,229,115, 57,152, 94,105,243,212, 55,209,245, 63, 11,
  164,200, 31,156, 81,176,227, 21, 76, 99,139,188,127, 17,248, 51,
  207,120,189,210,  8,226, 41, 72,183,203,135,165,166, 60, 98,  7,
  122, 38,155,170, 69,172,252,238, 39,134, 59,128,236, 27,240, 80,
  131,  3, 85,206,145, 79,154,142,159,220,201,133, 74, 64, 20,129,
  224,185,138,103,173,182, 43, 34,254, 82,198,151,231,180, 58, 10,
  118, 26,102, 12, 50,132, 22,191,136,111,162,179, 45,  4,148,108,
  161, 56, 78,126,242,222, 15,175,146, 23, 33,241,181,190, 77,225,
    0, 46,169,186, 68, 95,237, 65, 53,208,253,168,  9, 18,100, 52,
  116,184,160, 96,109, 37, 30,106,140,104,150,  5,204,117,112, 84,
];

fn legacy_password(password: &[u8]) -> Vec<u8> {
    password
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .take(127)
        .collect()
}

fn key13(password: &[u8]) -> [u8; 3] {
    let mut key = [0u8; 3];
    for &p in password {
        key[0] = key[0].wrapping_add(p);
        key[1] ^= p;
        key[2] = key[2].wrapping_add(p);
        key[2] = key[2].rotate_left(1);
    }
    key
}

fn key15(password: &[u8]) -> [u16; 4] {
    let psw_crc = crc32_update(0xFFFF_FFFF, password);
    let mut key = [(psw_crc & 0xFFFF) as u16, (psw_crc >> 16) as u16, 0, 0];
    for &p in password {
        let e = CRC32_TABLE[p as usize];
        key[2] ^= (p as u32 ^ e) as u16;
        key[3] = key[3].wrapping_add((p as u32).wrapping_add(e >> 16) as u16);
    }
    key
}

fn crypt15(key: &mut [u16; 4], data: &mut [u8]) {
    for b in data {
        key[0] = key[0].wrapping_add(0x1234);
        let e = CRC32_TABLE[((key[0] & 0x1FE) >> 1) as usize];
        key[1] ^= (e & 0xFFFF) as u16;
        key[2] = key[2].wrapping_sub((e >> 16) as u16);
        key[0] ^= key[2];
        key[3] = key[3].rotate_right(1) ^ key[1];
        key[3] = key[3].rotate_right(1);
        key[0] ^= key[3];
        *b ^= (key[0] >> 8) as u8;
    }
}

#[derive(Clone)]
struct Rar20State {
    key: [u32; 4],
    table: [u8; 256],
}

fn read_le4(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn write_le4(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

impl Rar20State {
    fn new(password: &[u8]) -> Self {
        let pw = legacy_password(password);
        let mut key = [0xD3A3_B879, 0x3F6D_12F7, 0x7515_A235, 0xA4E7_F123];
        let mut table = INIT_SUBST20;
        let len = pw.len();
        for j in 0..256usize {
            let mut i = 0usize;
            while i < len {
                let p0 = pw[i];
                let p1 = if i + 1 < len { pw[i + 1] } else { 0 };
                let mut n1 = (CRC32_TABLE[(p0.wrapping_sub(j as u8)) as usize] & 0xFF) as u8;
                let n2 = (CRC32_TABLE[(p1.wrapping_add(j as u8)) as usize] & 0xFF) as u8;
                let mut k = 1u8;
                while n1 != n2 {
                    let idx2 = n1.wrapping_add(i as u8).wrapping_add(k) as usize;
                    table.swap(n1 as usize, idx2);
                    n1 = n1.wrapping_add(1);
                    k = k.wrapping_add(1);
                }
                i += 2;
            }
        }
        let mut state = Self { key, table };
        let mut off = 0usize;
        while off < len {
            let mut block = [0u8; 16];
            let take = (len - off).min(16);
            block[..take].copy_from_slice(&pw[off..off + take]);
            state.encrypt_block(&mut block);
            off += 16;
        }
        let _ = &mut key;
        state
    }

    #[inline]
    fn subst_long(&self, t: u32) -> u32 {
        (self.table[(t & 0xFF) as usize] as u32)
            | ((self.table[((t >> 8) & 0xFF) as usize] as u32) << 8)
            | ((self.table[((t >> 16) & 0xFF) as usize] as u32) << 16)
            | ((self.table[((t >> 24) & 0xFF) as usize] as u32) << 24)
    }

    fn update_keys(&mut self, buf: &[u8]) {
        let mut i = 0usize;
        while i < 16 {
            self.key[0] ^= CRC32_TABLE[buf[i] as usize];
            self.key[1] ^= CRC32_TABLE[buf[i + 1] as usize];
            self.key[2] ^= CRC32_TABLE[buf[i + 2] as usize];
            self.key[3] ^= CRC32_TABLE[buf[i + 3] as usize];
            i += 4;
        }
    }

    fn encrypt_block(&mut self, buf: &mut [u8; 16]) {
        let mut a = read_le4(buf, 0) ^ self.key[0];
        let mut b = read_le4(buf, 4) ^ self.key[1];
        let mut c = read_le4(buf, 8) ^ self.key[2];
        let mut d = read_le4(buf, 12) ^ self.key[3];
        for i in 0..32usize {
            let t = c.wrapping_add(d.rotate_left(11)) ^ self.key[i & 3];
            let ta = a ^ self.subst_long(t);
            let t = (d ^ c.rotate_left(17)).wrapping_add(self.key[i & 3]);
            let tb = b ^ self.subst_long(t);
            a = c;
            b = d;
            c = ta;
            d = tb;
        }
        let mut out = [0u8; 16];
        write_le4(&mut out, 0, c ^ self.key[0]);
        write_le4(&mut out, 4, d ^ self.key[1]);
        write_le4(&mut out, 8, a ^ self.key[2]);
        write_le4(&mut out, 12, b ^ self.key[3]);
        *buf = out;
        self.update_keys(&out);
    }

    fn decrypt_block(&mut self, buf: &mut [u8; 16]) {
        let inbuf = *buf;
        let mut a = read_le4(&inbuf, 0) ^ self.key[0];
        let mut b = read_le4(&inbuf, 4) ^ self.key[1];
        let mut c = read_le4(&inbuf, 8) ^ self.key[2];
        let mut d = read_le4(&inbuf, 12) ^ self.key[3];
        for i in (0..32usize).rev() {
            let t = c.wrapping_add(d.rotate_left(11)) ^ self.key[i & 3];
            let ta = a ^ self.subst_long(t);
            let t = (d ^ c.rotate_left(17)).wrapping_add(self.key[i & 3]);
            let tb = b ^ self.subst_long(t);
            a = c;
            b = d;
            c = ta;
            d = tb;
        }
        let mut out = [0u8; 16];
        write_le4(&mut out, 0, c ^ self.key[0]);
        write_le4(&mut out, 4, d ^ self.key[1]);
        write_le4(&mut out, 8, a ^ self.key[2]);
        write_le4(&mut out, 12, b ^ self.key[3]);
        *buf = out;
        self.update_keys(&inbuf);
    }
}

#[derive(Clone)]
enum LegacyState {
    Rar13([u8; 3]),
    Rar15([u16; 4]),
    Rar20(Box<Rar20State>),
}

/// Stateful legacy cipher instance for a single member.
#[derive(Clone)]
pub struct LegacyCipher {
    state: LegacyState,
}

impl LegacyCipher {
    pub fn from_password(method: LegacyMethod, password: &[u8]) -> Self {
        let pw = legacy_password(password);
        let state = match method {
            LegacyMethod::Rar13 => LegacyState::Rar13(key13(&pw)),
            LegacyMethod::Rar15 => LegacyState::Rar15(key15(&pw)),
            LegacyMethod::Rar20 => LegacyState::Rar20(Box::new(Rar20State::new(&pw))),
        };
        Self { state }
    }

    /// Fixed RAR 1.3/1.4 packed-comment encryption state `(0, 7, 77)`.
    pub fn rar13_comment() -> Self {
        Self {
            state: LegacyState::Rar13([0, 7, 77]),
        }
    }

    /// RAR authenticity (AV) type 1.5 fixed key words.
    pub fn rar15_with_words(words: [u16; 4]) -> Self {
        Self {
            state: LegacyState::Rar15(words),
        }
    }

    pub fn decrypt(&mut self, data: &mut [u8]) -> Result<()> {
        match &mut self.state {
            LegacyState::Rar13(key) => {
                for b in data.iter_mut() {
                    key[1] = key[1].wrapping_add(key[2]);
                    key[0] = key[0].wrapping_add(key[1]);
                    *b = b.wrapping_sub(key[0]);
                }
                Ok(())
            }
            LegacyState::Rar15(key) => {
                crypt15(key, data);
                Ok(())
            }
            LegacyState::Rar20(state) => {
                if !data.len().is_multiple_of(16) {
                    return Err(RarError::InvalidStream(
                        "RAR 2.0 encrypted data length is not a multiple of 16",
                    ));
                }
                for chunk in data.as_chunks_mut::<16>().0 {
                    let mut block = *chunk;
                    state.decrypt_block(&mut block);
                    *chunk = block;
                }
                Ok(())
            }
        }
    }

    pub fn encrypt(&mut self, data: &mut [u8]) -> Result<()> {
        match &mut self.state {
            LegacyState::Rar13(key) => {
                for b in data.iter_mut() {
                    key[1] = key[1].wrapping_add(key[2]);
                    key[0] = key[0].wrapping_add(key[1]);
                    *b = b.wrapping_add(key[0]);
                }
                Ok(())
            }
            LegacyState::Rar15(key) => {
                crypt15(key, data);
                Ok(())
            }
            LegacyState::Rar20(state) => {
                if !data.len().is_multiple_of(16) {
                    return Err(RarError::InvalidStream(
                        "RAR 2.0 encrypted data length is not a multiple of 16",
                    ));
                }
                for chunk in data.as_chunks_mut::<16>().0 {
                    let mut block = *chunk;
                    state.encrypt_block(&mut block);
                    *chunk = block;
                }
                Ok(())
            }
        }
    }

    pub fn decrypt_vec(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = data.to_vec();
        self.decrypt(&mut out)?;
        Ok(out)
    }

    /// Encrypt with zero padding to a 16-byte boundary for RAR 2.0, or direct
    /// stream encryption for RAR 1.3/1.5.
    pub fn encrypt_padded(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = data.to_vec();
        if matches!(self.state, LegacyState::Rar20(_)) && !out.len().is_multiple_of(16) {
            let rem = out.len() % 16;
            out.resize(out.len() + 16 - rem, 0);
        }
        self.encrypt(&mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn documented_key_vectors() {
        let c13 = LegacyCipher::from_password(LegacyMethod::Rar13, b"password");
        match c13.state {
            LegacyState::Rar13(k) => assert_eq!(k, [115, 31, 61]),
            _ => panic!(),
        }
        let c15 = LegacyCipher::from_password(LegacyMethod::Rar15, b"password");
        match c15.state {
            LegacyState::Rar15(k) => {
                assert_eq!(k, [0xB92A, 0xCA3D, 0x0DEA, 0xD49D]);
            }
            _ => panic!(),
        }
        let c20 = LegacyCipher::from_password(LegacyMethod::Rar20, b"password");
        match &c20.state {
            LegacyState::Rar20(st) => {
                // Password preparation encrypts one padded block and updates Key20.
                assert_ne!(st.key, [0xD3A3_B879, 0x3F6D_12F7, 0x7515_A235, 0xA4E7_F123]);
                let mut seen = [false; 256];
                for &v in &st.table {
                    assert!(!seen[v as usize]);
                    seen[v as usize] = true;
                }
            }
            _ => panic!(),
        }
    }

    #[test]
    fn legacy_roundtrips() {
        let plain: Vec<u8> = (0..1024u32).map(|i| (i * 37 + 11) as u8).collect();
        for method in [LegacyMethod::Rar13, LegacyMethod::Rar15] {
            let mut enc = LegacyCipher::from_password(method, b"secret");
            let mut data = enc.encrypt_vec_for_test(&plain);
            assert_ne!(data, plain);
            let mut dec = LegacyCipher::from_password(method, b"secret");
            dec.decrypt(&mut data).unwrap();
            assert_eq!(data, plain);
        }
        let mut enc = LegacyCipher::from_password(LegacyMethod::Rar20, b"secret");
        let mut data = enc.encrypt_padded(&plain).unwrap();
        assert_eq!(data.len() % 16, 0);
        assert_ne!(&data[..plain.len()], plain.as_slice());
        assert!(&data[plain.len()..].iter().all(|&b| b == 0));
        let mut dec = LegacyCipher::from_password(LegacyMethod::Rar20, b"secret");
        dec.decrypt(&mut data).unwrap();
        assert_eq!(&data[..plain.len()], plain.as_slice());
        assert!(&data[plain.len()..].iter().all(|&b| b == 0));
    }

    impl LegacyCipher {
        fn encrypt_vec_for_test(&mut self, data: &[u8]) -> Vec<u8> {
            let mut out = data.to_vec();
            self.encrypt(&mut out).unwrap();
            out
        }
    }

    #[test]
    fn fixed_comment_state_vector() {
        let mut data = vec![0u8; 16];
        let mut c = LegacyCipher::rar13_comment();
        c.encrypt(&mut data).unwrap();
        let _ = hex(&data);
        let mut d = LegacyCipher::rar13_comment();
        d.decrypt(&mut data).unwrap();
        assert!(data.iter().all(|&b| b == 0));
    }
}
