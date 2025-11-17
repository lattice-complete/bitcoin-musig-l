//! Number Theoretic Transform (NTT) for efficient polynomial multiplication.
//!
//! NTT is the discrete Fourier transform over finite fields, enabling
//! O(n log n) polynomial multiplication in lattice-based cryptography.

use crate::params::{N, N_INV, NTT_ROOT, Q};
use crate::poly::{mod_mul, mod_reduce, Poly};

// Precomputed NTT twiddle factors
lazy_static::lazy_static! {
    static ref NTT_ZETAS: [i32; N] = compute_ntt_zetas();
    static ref INV_NTT_ZETAS: [i32; N] = compute_inv_ntt_zetas();
}

/// Compute forward NTT twiddle factors
fn compute_ntt_zetas() -> [i32; N] {
    let mut zetas = [0; N];
    let mut root = NTT_ROOT;

    for i in 0..N {
        zetas[i] = root;
        root = mod_mul(root, NTT_ROOT, Q);
    }

    zetas
}

/// Compute inverse NTT twiddle factors
fn compute_inv_ntt_zetas() -> [i32; N] {
    let mut inv_zetas = [0; N];
    // Compute modular inverse of NTT_ROOT
    let inv_root = mod_pow(NTT_ROOT, Q - 2, Q); // Fermat's little theorem

    let mut root = inv_root;
    for i in 0..N {
        inv_zetas[i] = root;
        root = mod_mul(root, inv_root, Q);
    }

    inv_zetas
}

/// Forward NTT transformation
pub fn ntt(poly: &mut Poly) {
    let n = N;
    let mut k = 1;

    while k < n {
        for start in (0..n).step_by(2 * k) {
            let zeta = NTT_ZETAS[k];
            for j in start..start + k {
                let t = mod_mul(zeta, poly.coeffs[j + k], Q);
                poly.coeffs[j + k] = mod_reduce(poly.coeffs[j] - t, Q);
                poly.coeffs[j] = mod_reduce(poly.coeffs[j] + t, Q);
            }
        }
        k *= 2;
    }
}

/// Inverse NTT transformation
pub fn inv_ntt(poly: &mut Poly) {
    let n = N;
    let mut k = n / 2;

    while k >= 1 {
        for start in (0..n).step_by(2 * k) {
            let zeta = INV_NTT_ZETAS[k];
            for j in start..start + k {
                let t = poly.coeffs[j];
                poly.coeffs[j] = mod_reduce(t + poly.coeffs[j + k], Q);
                poly.coeffs[j + k] = mod_mul(zeta, t - poly.coeffs[j + k], Q);
            }
        }
        k /= 2;
    }

    // Multiply by N^(-1)
    for i in 0..n {
        poly.coeffs[i] = mod_mul(poly.coeffs[i], N_INV, Q);
    }
}

/// Polynomial multiplication in R_q = Z_q[X]/(X^n + 1)
/// Using schoolbook multiplication (simple but correct)
/// For production, this should use NTT for O(n log n) complexity
pub fn poly_mul(a: &Poly, b: &Poly) -> Poly {
    use crate::poly::mod_add;

    let mut result = Poly::zero();

    // Schoolbook multiplication
    for i in 0..N {
        for j in 0..N {
            let idx = i + j;
            let coeff = mod_mul(a.coeffs[i], b.coeffs[j], Q);

            if idx < N {
                // Normal coefficient
                result.coeffs[idx] = mod_add(result.coeffs[idx], coeff, Q);
            } else {
                // Reduction by X^n + 1: X^(n+k) = -X^k
                let reduced_idx = idx - N;
                let neg_coeff = if coeff == 0 { 0 } else { Q - coeff };
                result.coeffs[reduced_idx] = mod_add(result.coeffs[reduced_idx], neg_coeff, Q);
            }
        }
    }

    result
}

/// Modular exponentiation: base^exp mod m
fn mod_pow(mut base: i32, mut exp: i32, m: i32) -> i32 {
    let mut result = 1;
    base = mod_reduce(base, m);

    while exp > 0 {
        if exp % 2 == 1 {
            result = mod_mul(result, base, m);
        }
        exp /= 2;
        base = mod_mul(base, base, m);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ntt_inverse() {
        let mut poly = Poly::zero();
        poly.coeffs[0] = 1;
        poly.coeffs[1] = 2;
        poly.coeffs[2] = 3;

        let original = poly.clone();

        ntt(&mut poly);
        inv_ntt(&mut poly);

        for i in 0..N {
            assert_eq!(poly.coeffs[i], original.coeffs[i]);
        }
    }

    #[test]
    fn test_poly_multiplication() {
        let mut a = Poly::zero();
        let mut b = Poly::zero();

        a.coeffs[0] = 2;
        a.coeffs[1] = 3;

        b.coeffs[0] = 4;
        b.coeffs[1] = 5;

        let c = poly_mul(&a, &b);

        // (2 + 3x)(4 + 5x) = 8 + 22x + 15x^2
        assert_eq!(c.coeffs[0], 8);
        assert_eq!(c.coeffs[1], 22);
        assert_eq!(c.coeffs[2], 15);
    }

    #[test]
    fn test_mod_pow() {
        let result = mod_pow(2, 10, Q);
        assert_eq!(result, 1024);
    }
}
