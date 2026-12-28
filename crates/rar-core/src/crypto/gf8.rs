//! GF(2^8) arithmetic for RAR 3.x/4.x recovery volumes (`.rev`).
//! Polynomial `0x11D`, primitive element 2.

struct Gf8Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

const fn build_tables() -> Gf8Tables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    let mut j = 255usize;
    while j < 512 {
        exp[j] = exp[j - 255];
        j += 1;
    }
    Gf8Tables { exp, log }
}

static TABLES: Gf8Tables = build_tables();

/// `2^i` in GF(2^8) (i is reduced modulo 255).
#[inline]
pub fn pow2(i: usize) -> u8 {
    TABLES.exp[i % 255]
}

#[inline]
pub fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let sum = TABLES.log[a as usize] as usize + TABLES.log[b as usize] as usize;
    TABLES.exp[sum]
}

#[inline]
pub fn inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    TABLES.exp[255 - TABLES.log[a as usize] as usize]
}

/// Invert a square matrix over GF(2^8) (Gauss-Jordan). `None` if singular.
pub fn invert_matrix(matrix: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let n = matrix.len();
    if matrix.iter().any(|row| row.len() != n) {
        return None;
    }
    if n == 0 {
        return Some(Vec::new());
    }
    let mut aug: Vec<Vec<u8>> = Vec::with_capacity(n);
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
                aug[r][c] ^= mul(factor, aug[col][c]);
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
        assert_eq!(mul(2, 0x80), 0x1D);
        assert_eq!(inv(0), 0);
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "a={a}");
        }
        for a in [1u8, 2, 3, 0x53, 0xCA, 0xFF] {
            for b in [1u8, 2, 7, 0x80, 0xFF] {
                assert_eq!(mul(a, b), mul(b, a));
            }
        }
    }

    #[test]
    fn matrix_inverse() {
        let m = vec![vec![2u8, 3, 1], vec![1, 1, 1], vec![4, 2, 9]];
        let invm = invert_matrix(&m).unwrap();
        let mut prod = vec![vec![0u8; 3]; 3];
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
    }
}
