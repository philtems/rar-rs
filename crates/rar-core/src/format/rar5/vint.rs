//! RAR5 variable-length integers (LEB128, 7 bits per byte, up to 10 bytes).
//!
//! RAR may emit non-minimal encodings (leading/trailing 0x80 groups), so the
//! decoder accepts up to 10 bytes and checks overflow.

use crate::error::{RarError, Result};
use std::io::{self, Read};

/// Decode a vint from a byte slice at `*pos`, advancing `*pos`.
pub fn read_vint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    for i in 0..10 {
        if *pos >= data.len() {
            return Err(RarError::Truncated("vint"));
        }
        let b = data[*pos];
        *pos += 1;
        // For the 10th byte only bit 0 can contribute to a u64 (63 bits already read).
        if i == 9 && (b & 0x7F) > 1 {
            return Err(RarError::InvalidVint("64-bit overflow"));
        }
        value |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err(RarError::InvalidVint("more than 10 bytes"))
}

/// Decode a vint at a fixed position, returning (value, new_position).
pub fn read_vint_at(data: &[u8], pos: usize) -> Result<(u64, usize)> {
    let mut p = pos;
    let v = read_vint(data, &mut p)?;
    Ok((v, p))
}

/// Read a vint from a stream, returning the value and the exact raw bytes read.
pub fn read_vint_stream<R: Read>(reader: &mut R) -> Result<(u64, Vec<u8>)> {
    let mut raw = Vec::with_capacity(10);
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    for i in 0..10 {
        let mut b = [0u8; 1];
        reader.read_exact(&mut b).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                RarError::Truncated("vint stream")
            } else {
                RarError::Io(e)
            }
        })?;
        let byte = b[0];
        raw.push(byte);
        if i == 9 && (byte & 0x7F) > 1 {
            return Err(RarError::InvalidVint("64-bit overflow"));
        }
        value |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, raw));
        }
        shift += 7;
    }
    Err(RarError::InvalidVint("more than 10 bytes"))
}

/// Minimal encoding of a vint.
pub fn write_vint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Number of bytes needed for the minimal vint encoding of `value`.
pub fn encoded_len(mut value: u64) -> usize {
    let mut n = 1;
    while value >= 0x80 {
        value >>= 7;
        n += 1;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(bytes: &[u8]) -> Result<(u64, usize)> {
        let mut p = 0;
        let v = read_vint(bytes, &mut p)?;
        Ok((v, p))
    }

    #[test]
    fn canonical_values() {
        assert_eq!(decode(&[0x00]).unwrap(), (0, 1));
        assert_eq!(decode(&[0x1F]).unwrap(), (31, 1));
        assert_eq!(decode(&[0x80, 0x01]).unwrap(), (128, 2));
        assert_eq!(decode(&[0xB4, 0x83, 0x02]).unwrap(), (0x81B4, 3));
        assert_eq!(
            decode(&[0xC0, 0x96, 0xB1, 0x82, 0x00]).unwrap(),
            (5_000_000, 5)
        );
    }

    #[test]
    fn non_minimal_values_observed_in_rar() {
        assert_eq!(decode(&[0x9F, 0x00]).unwrap(), (31, 2));
        assert_eq!(decode(&[0xA7, 0x00]).unwrap(), (39, 2));
        assert_eq!(decode(&[0xBC, 0x82, 0x80, 0x80, 0x00]).unwrap(), (316, 5));
        assert_eq!(decode(&[0x80, 0x80, 0x80, 0x00]).unwrap(), (0, 4));
    }

    #[test]
    fn overflow_and_errors() {
        assert!(decode(&[0x80]).is_err());
        // 10th byte contributing more than 1 bit overflows u64.
        let bad = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02];
        assert!(decode(&bad).is_err());
        let max = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
        assert_eq!(decode(&max).unwrap().0, u64::MAX);
    }

    #[test]
    fn roundtrip_encoding() {
        for v in [0, 1, 127, 128, 316, 16383, 16384, 5_000_000, u64::MAX] {
            let mut buf = Vec::new();
            write_vint(&mut buf, v);
            assert_eq!(buf.len(), encoded_len(v));
            let (dec, consumed) = decode(&buf).unwrap();
            assert_eq!(dec, v);
            assert_eq!(consumed, buf.len());
        }
    }

    #[test]
    fn stream_returns_raw_bytes() {
        let data = [0x9Fu8, 0x00, 0xAA];
        let mut cursor = &data[..];
        let (v, raw) = read_vint_stream(&mut cursor).unwrap();
        assert_eq!(v, 31);
        assert_eq!(raw, vec![0x9F, 0x00]);
        assert_eq!(cursor, &[0xAA]);
    }
}
