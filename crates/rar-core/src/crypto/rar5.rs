//! RAR5/RAR7 key derivation and checksum tweaking (AES-256 / PBKDF2-HMAC-SHA256).

use super::hmac::{hmac_sha256, HmacSha256};
use super::sha256::Sha256;
use crate::error::{RarError, Result};

/// Maximum accepted `KDF_count` exponent (RAR itself refuses values > 24).
pub const MAX_KDF_COUNT: u8 = 24;

/// Derived 256-bit keys for one salt / password pair.
#[derive(Clone)]
pub struct Rar5Keys {
    pub key: [u8; 32],
    pub hash_key: [u8; 32],
    pub check_key: [u8; 32],
}

impl Rar5Keys {
    /// Chained PBKDF2-HMAC-SHA256 as used by RAR5:
    /// `key` after `n` iterations, `hash_key` after `n+16`, `check_key` after
    /// `n+32`, all from the same chain.
    pub fn derive(password: &[u8], salt: &[u8; 16], kdf_count: u8) -> Result<Self> {
        if kdf_count > MAX_KDF_COUNT {
            return Err(RarError::LimitExceeded("KDF count > 24"));
        }
        let n = 1u64 << kdf_count;
        let hmac = HmacSha256::new(password);
        let mut initial = [0u8; 20];
        initial[..16].copy_from_slice(salt);
        initial[16..20].copy_from_slice(&1u32.to_be_bytes());
        let mut u = hmac.mac(&initial);
        let mut f = u;
        for _ in 2..=n {
            u = hmac.mac(&u);
            for i in 0..32 {
                f[i] ^= u[i];
            }
        }
        let key = f;
        for _ in 0..16 {
            u = hmac.mac(&u);
            for i in 0..32 {
                f[i] ^= u[i];
            }
        }
        let hash_key = f;
        for _ in 0..16 {
            u = hmac.mac(&u);
            for i in 0..32 {
                f[i] ^= u[i];
            }
        }
        let check_key = f;
        Ok(Self {
            key,
            hash_key,
            check_key,
        })
    }

    /// Compute the 12-byte password check value from `check_key`.
    pub fn check_value(&self) -> [u8; 12] {
        let mut check8 = [0u8; 8];
        for i in 0..8 {
            check8[i] = self.check_key[i]
                ^ self.check_key[i + 8]
                ^ self.check_key[i + 16]
                ^ self.check_key[i + 24];
        }
        let digest = Sha256::digest(&check8);
        let mut out = [0u8; 12];
        out[..8].copy_from_slice(&check8);
        out[8..12].copy_from_slice(&digest[..4]);
        out
    }

    /// Verify a stored check value; returns `WrongPassword` on mismatch.
    pub fn verify_check_value(&self, stored: &[u8; 12]) -> Result<()> {
        let actual = self.check_value();
        let diff = actual
            .iter()
            .zip(stored.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff == 0 {
            Ok(())
        } else {
            Err(RarError::WrongPassword)
        }
    }

    /// Tweak a CRC-32 for encrypted files (`File encryption` flag 0x0002).
    pub fn tweak_crc32(&self, crc: u32) -> u32 {
        let t = hmac_sha256(&self.hash_key, &crc.to_le_bytes());
        let mut res = 0u32;
        for (i, &byte) in t.iter().enumerate() {
            res ^= (byte as u32) << (8 * (i & 3));
        }
        res
    }

    /// Tweak a BLAKE2sp digest for encrypted files (flag 0x0002):
    /// `HMAC-SHA256(hash_key, digest)`.
    pub fn tweak_hash(&self, digest: &[u8; 32]) -> [u8; 32] {
        hmac_sha256(&self.hash_key, digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Hex<'a>(&'a [u8]);

    impl std::fmt::Display for Hex<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            for b in self.0 {
                write!(f, "{b:02x}")?;
            }
            Ok(())
        }
    }

    fn parse_hex_16(s: &str) -> [u8; 16] {
        let bytes: Vec<u8> = (0..16)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        let mut out = [0u8; 16];
        out.copy_from_slice(&bytes);
        out
    }

    fn parse_hex_12(s: &str) -> [u8; 12] {
        let bytes: Vec<u8> = (0..12)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        let mut out = [0u8; 12];
        out.copy_from_slice(&bytes);
        out
    }

    #[test]
    fn chained_pbkdf2_documented_vector() {
        // Verified example from docs/09: password "secret", KDF_count = 15.
        let salt = parse_hex_16("709d0aa2178f790660ffb249a0f21260");
        let keys = Rar5Keys::derive(b"secret", &salt, 15).unwrap();
        assert_eq!(
            Hex(&keys.check_value()).to_string(),
            "bf6200472f9fdab407c4f2a5"
        );
        let stored = parse_hex_12("bf6200472f9fdab407c4f2a5");
        assert!(keys.verify_check_value(&stored).is_ok());
        let mut bad = stored;
        bad[0] ^= 1;
        assert!(matches!(
            keys.verify_check_value(&bad),
            Err(RarError::WrongPassword)
        ));
    }

    #[test]
    fn chained_pbkdf2_fixture_vector() {
        // From real archive /tmp (rar 7.30 -psecret), type 4 header:
        // salt 1cf90764b7960c0d0deddd18a49243d0, kdf 15,
        // check 8dbcc017af9068c372738cf9.
        let salt = parse_hex_16("1cf90764b7960c0d0deddd18a49243d0");
        let keys = Rar5Keys::derive(b"secret", &salt, 15).unwrap();
        assert_eq!(
            Hex(&keys.check_value()).to_string(),
            "8dbcc017af9068c372738cf9"
        );
    }

    #[test]
    fn wrong_password_fails_check() {
        let salt = parse_hex_16("709d0aa2178f790660ffb249a0f21260");
        let keys = Rar5Keys::derive(b"wrong", &salt, 15).unwrap();
        let stored = parse_hex_12("bf6200472f9fdab407c4f2a5");
        assert!(matches!(
            keys.verify_check_value(&stored),
            Err(RarError::WrongPassword)
        ));
    }

    #[test]
    fn kdf_count_limit() {
        let salt = [0u8; 16];
        assert!(matches!(
            Rar5Keys::derive(b"x", &salt, 25),
            Err(RarError::LimitExceeded(_))
        ));
    }

    #[test]
    fn crc_tweak_is_deterministic_and_keyed() {
        let salt = parse_hex_16("709d0aa2178f790660ffb249a0f21260");
        let keys = Rar5Keys::derive(b"secret", &salt, 15).unwrap();
        let tweaked = keys.tweak_crc32(0xaf08_3b2d);
        assert_ne!(tweaked, 0xaf08_3b2d);
        assert_eq!(tweaked, keys.tweak_crc32(0xaf08_3b2d));
        let other = Rar5Keys::derive(b"other", &salt, 15).unwrap();
        assert_ne!(tweaked, other.tweak_crc32(0xaf08_3b2d));
    }
}
