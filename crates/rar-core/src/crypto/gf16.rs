//! GF(2^16) arithmetic for RAR5 recovery records and `.rev` volumes.
//!
//! Field polynomial: `x^16 + x^12 + x^3 + x + 1` (`0x1100B`), with primitive
//! element `2` (`x`). Tables are generated at compile time.

struct Gf16Tables {
    exp: [u16; 65536],
    log: [u16; 65536],
}

const fn build_tables() -> Gf16Tables {
    let mut exp = [0u16; 65536];
    let mut log = [0u16; 65536];
    let mut x: u16 = 1;
    let mut i: usize = 0;
    while i < 65535 {
        exp[i] = x;
        log[x as usize] = i as u16;
        let hi = x & 0x8000;
        x <<= 1;
        if hi != 0 {
            x ^= 0x100B;
        }
        i += 1;
    }
    exp[65535] = exp[0];
    Gf16Tables { exp, log }
}

static TABLES: Gf16Tables = build_tables();

/// Addition in GF(2^16) is XOR.
#[inline]
pub fn add(a: u16, b: u16) -> u16 {
    a ^ b
}

/// Multiplication in GF(2^16).
#[inline]
pub fn mul(a: u16, b: u16) -> u16 {
    if a == 0 || b == 0 {
        return 0;
    }
    let sum = TABLES.log[a as usize] as u32 + TABLES.log[b as usize] as u32;
    let idx = if sum >= 65535 { sum - 65535 } else { sum } as usize;
    TABLES.exp[idx]
}

/// Multiplicative inverse in GF(2^16); `inv(0) = 0` by RAR convention.
#[inline]
pub fn inv(a: u16) -> u16 {
    if a == 0 {
        return 0;
    }
    let log = TABLES.log[a as usize] as usize;
    TABLES.exp[65535 - log]
}

/// Division `a / b` (`0` if `a == 0`; `inv(0) = 0`).
#[inline]
pub fn div(a: u16, b: u16) -> u16 {
    mul(a, inv(b))
}

/// Cauchy coefficient for data index `j` and parity index `i` with
/// `data_count` data sectors: `inv((data_count + i) XOR j)`.
#[inline]
pub fn cauchy_coeff(data_count: usize, parity_index: usize, data_index: usize) -> u16 {
    let denom = ((data_count + parity_index) as u32 ^ data_index as u32) as u16;
    inv(denom)
}

/// Invert a square matrix over GF(2^16) using Gauss-Jordan elimination.
/// Returns `None` if the matrix is singular.
pub fn invert_matrix(matrix: &[Vec<u16>]) -> Option<Vec<Vec<u16>>> {
    let n = matrix.len();
    if matrix.iter().any(|row| row.len() != n) {
        return None;
    }
    if n == 0 {
        return Some(Vec::new());
    }
    let mut aug: Vec<Vec<u16>> = Vec::with_capacity(n);
    for (r, row) in matrix.iter().enumerate() {
        let mut line = Vec::with_capacity(2 * n);
        line.extend_from_slice(row);
        for c in 0..n {
            line.push(if r == c { 1 } else { 0 });
        }
        aug.push(line);
    }
    for col in 0..n {
        let pivot_row = (col..n).find(|&r| aug[r][col] != 0)?;
        if pivot_row != col {
            aug.swap(col, pivot_row);
        }
        let pivot_inv = inv(aug[col][col]);
        for v in aug[col].iter_mut() {
            *v = mul(*v, pivot_inv);
        }
        for r in 0..n {
            if r == col {
                continue;
            }
            let factor = aug[r][col];
            if factor == 0 {
                continue;
            }
            for c in 0..2 * n {
                let sub = mul(factor, aug[col][c]);
                aug[r][c] ^= sub;
            }
        }
    }
    Some(aug.into_iter().map(|row| row[n..].to_vec()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_basics() {
        assert_eq!(mul(2, 0x8000), 0x100B);
        assert_eq!(mul(0, 1234), 0);
        assert_eq!(inv(0), 0);
        assert_eq!(inv(1), 1);
        for a in [1u16, 2, 3, 0x1234, 0x8000, 0xFFFF, 0x100B] {
            assert_eq!(mul(a, inv(a)), 1, "a={a:#x}");
        }
        for a in 1..=500u16 {
            for b in [1u16, 2, 7, 0x1234, 0xFFFF] {
                assert_eq!(mul(a, b), mul(b, a));
                assert_eq!(div(mul(a, b), b), a);
            }
        }
    }

    #[test]
    fn cauchy_matrix_inversion() {
        // 3 data sectors, 2 parity sectors; pick 2 missing data sectors.
        let missing = [0usize, 2usize];
        let parities = [0usize, 1usize];
        let mut m = vec![vec![0u16; 2]; 2];
        for (r, &p) in parities.iter().enumerate() {
            for (c, &j) in missing.iter().enumerate() {
                m[r][c] = cauchy_coeff(3, p, j);
            }
        }
        let invm = invert_matrix(&m).unwrap();
        // m * invm == identity
        let mut prod = vec![vec![0u16; 2]; 2];
        for (r, row) in m.iter().enumerate() {
            for (k, &a) in row.iter().enumerate() {
                for (c, &b) in invm[k].iter().enumerate() {
                    prod[r][c] ^= mul(a, b);
                }
            }
        }
        for (r, row) in prod.iter().enumerate() {
            for (c, &v) in row.iter().enumerate() {
                assert_eq!(v, if r == c { 1 } else { 0 });
            }
        }
        assert!(invert_matrix(&[vec![0, 0], vec![0, 0]]).is_none());
    }
}
