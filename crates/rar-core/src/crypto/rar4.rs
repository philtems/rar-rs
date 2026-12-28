//! RAR 2.9–4.x AES-128 key/IV derivation (SHA-1, 262144 rounds).

use super::sha1::Sha1;
use crate::error::Result;

#[derive(Clone)]
pub struct Rar4Keys {
    pub key: [u8; 16],
    pub iv: [u8; 16],
}

impl Rar4Keys {
    /// Derive AES-128 key and IV from a UTF-8 password and optional 8-byte salt.
    pub fn derive(password: &[u8], salt: Option<&[u8; 8]>) -> Result<Self> {
        let pw = String::from_utf8_lossy(password);
        let mut raw = Vec::new();
        for unit in pw.encode_utf16().take(127) {
            raw.extend_from_slice(&unit.to_le_bytes());
        }
        if let Some(s) = salt {
            raw.extend_from_slice(s);
        }
        let mut hasher = Sha1::new();
        let mut iv = [0u8; 16];
        for i in 0..0x40000u32 {
            hasher.update_rar29(&mut raw);
            hasher.update(&[i as u8, (i >> 8) as u8, (i >> 16) as u8]);
            if i & 0x3FFF == 0 {
                let digest = hasher.clone().finalize();
                iv[(i >> 14) as usize] = digest[19];
            }
        }
        let digest = hasher.finalize();
        let mut key = [0u8; 16];
        for i in 0..4 {
            key[i * 4..i * 4 + 4].copy_from_slice(&digest[i * 4..i * 4 + 4]);
            key[i * 4..i * 4 + 4].reverse();
        }
        Ok(Self { key, iv })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_rar4_key_vector() {
        // docs/09 §2.6: password "12345678", salt e32eab64a75c768c.
        let salt = [0xe3, 0x2e, 0xab, 0x64, 0xa7, 0x5c, 0x76, 0x8c];
        let keys = Rar4Keys::derive(b"12345678", Some(&salt)).unwrap();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&keys.key), "65d131ef3104c087f427dacf2be6b02d");
        assert_eq!(hex(&keys.iv), "8883f8732e1c1673dd9ea851ee6a9092");
    }
}
