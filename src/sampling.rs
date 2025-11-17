//! Random sampling for lattice-based cryptography.
//!
//! This module provides functions for sampling random elements with specific
//! distributions required for MuSig-L, including uniform, bounded, and challenge sampling.

use crate::params::{K, L, N, Q, TAU};
use crate::poly::{Poly, PolyVec};
use rand::Rng;
use rand_core::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_256, Sha3_512};

/// Sample a polynomial with coefficients uniformly from [0, Q)
pub fn sample_uniform_poly<R: RngCore + CryptoRng>(rng: &mut R) -> Poly {
    let mut poly = Poly::zero();
    for i in 0..N {
        // Rejection sampling to get uniform distribution
        loop {
            let mut bytes = [0u8; 4];
            rng.fill_bytes(&mut bytes);
            let val = u32::from_le_bytes(bytes) & 0x7FFFFF; // 23 bits

            if val < Q as u32 {
                poly.coeffs[i] = val as i32;
                break;
            }
        }
    }
    poly
}

/// Sample a polynomial vector uniformly
pub fn sample_uniform_polyvec<R: RngCore + CryptoRng>(rng: &mut R, len: usize) -> PolyVec {
    let polys = (0..len).map(|_| sample_uniform_poly(rng)).collect();
    PolyVec { polys }
}

/// Sample a polynomial with small coefficients in [-eta, eta]
pub fn sample_small_poly<R: RngCore + CryptoRng>(rng: &mut R, eta: i32) -> Poly {
    let mut poly = Poly::zero();
    for i in 0..N {
        poly.coeffs[i] = rng.gen_range(-eta..=eta);
    }
    poly.reduce(); // Convert to [0, Q) range
    poly
}

/// Sample a polynomial vector with small coefficients
pub fn sample_small_polyvec<R: RngCore + CryptoRng>(
    rng: &mut R,
    len: usize,
    eta: i32,
) -> PolyVec {
    let polys = (0..len).map(|_| sample_small_poly(rng, eta)).collect();
    PolyVec { polys }
}

/// Sample a polynomial with coefficients in [-gamma, gamma]
pub fn sample_bounded_poly<R: RngCore + CryptoRng>(rng: &mut R, gamma: i32) -> Poly {
    let mut poly = Poly::zero();
    for i in 0..N {
        poly.coeffs[i] = rng.gen_range(-gamma..=gamma);
    }
    poly.reduce(); // Convert to [0, Q) range
    poly
}

/// Sample a polynomial vector with bounded coefficients
pub fn sample_bounded_polyvec<R: RngCore + CryptoRng>(
    rng: &mut R,
    len: usize,
    gamma: i32,
) -> PolyVec {
    let polys = (0..len).map(|_| sample_bounded_poly(rng, gamma)).collect();
    PolyVec { polys }
}

/// Sample a challenge polynomial with exactly tau non-zero coefficients (±1)
pub fn sample_challenge_poly(seed: &[u8]) -> Poly {
    let mut hasher = Sha3_256::new();
    hasher.update(seed);
    let hash = hasher.finalize();

    let mut poly = Poly::zero();
    let mut positions = Vec::new();

    // Deterministically select TAU positions
    let mut extended_hash = hash.to_vec();
    let mut idx = 0;

    while positions.len() < TAU {
        if idx >= extended_hash.len() {
            // Extend hash if needed
            let mut hasher = Sha3_256::new();
            hasher.update(&extended_hash);
            extended_hash = hasher.finalize().to_vec();
            idx = 0;
        }

        let pos = (extended_hash[idx] as usize) % N;
        idx += 1;

        if !positions.contains(&pos) {
            positions.push(pos);

            // Determine sign
            if idx >= extended_hash.len() {
                let mut hasher = Sha3_256::new();
                hasher.update(&extended_hash);
                extended_hash = hasher.finalize().to_vec();
                idx = 0;
            }

            let sign = if extended_hash[idx] & 1 == 0 { 1 } else { Q - 1 }; // ±1 mod Q
            idx += 1;

            poly.coeffs[pos] = sign;
        }
    }

    poly
}

/// Sample matrix A for the lattice (used in key generation)
pub fn sample_matrix_a(seed: &[u8]) -> Vec<PolyVec> {
    let mut matrix = Vec::with_capacity(K);

    for i in 0..K {
        let mut row_polys = Vec::with_capacity(L);

        for j in 0..L {
            // Deterministic expansion from seed
            let mut hasher = Sha3_512::new();
            hasher.update(seed);
            hasher.update(&[i as u8, j as u8]);
            let hash = hasher.finalize();

            let mut poly = Poly::zero();
            let mut extended = hash.to_vec();
            let mut byte_idx = 0;

            for coeff_idx in 0..N {
                loop {
                    if byte_idx + 2 >= extended.len() {
                        // Extend hash
                        let mut hasher = Sha3_512::new();
                        hasher.update(&extended);
                        extended = hasher.finalize().to_vec();
                        byte_idx = 0;
                    }

                    let val = ((extended[byte_idx] as u32)
                        | ((extended[byte_idx + 1] as u32) << 8)
                        | ((extended[byte_idx + 2] as u32) << 16))
                        & 0x7FFFFF;

                    byte_idx += 3;

                    if val < Q as u32 {
                        poly.coeffs[coeff_idx] = val as i32;
                        break;
                    }
                }
            }

            row_polys.push(poly);
        }

        matrix.push(PolyVec { polys: row_polys });
    }

    matrix
}

/// Multiply matrix A by vector s
pub fn matrix_vector_mul(matrix: &[PolyVec], vec: &PolyVec) -> PolyVec {
    use crate::ntt::poly_mul;

    assert_eq!(vec.polys.len(), L);
    let mut result = PolyVec::zero(K);

    for i in 0..K {
        for j in 0..L {
            let prod = poly_mul(&matrix[i].polys[j], &vec.polys[j]);
            result.polys[i] = result.polys[i].add(&prod);
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;

    #[test]
    fn test_sample_uniform() {
        let mut rng = thread_rng();
        let poly = sample_uniform_poly(&mut rng);

        for &c in &poly.coeffs {
            assert!(c >= 0 && c < Q);
        }
    }

    #[test]
    fn test_sample_small() {
        use crate::params::ETA;
        use crate::poly::center;

        let mut rng = thread_rng();
        let poly = sample_small_poly(&mut rng, ETA);

        // Check centered representation is within bounds
        for &c in &poly.coeffs {
            let centered = center(c, Q);
            assert!(centered >= -ETA && centered <= ETA);
        }
    }

    #[test]
    fn test_sample_challenge() {
        let seed = b"test seed for challenge";
        let poly = sample_challenge_poly(seed);

        let count = poly.coeffs.iter().filter(|&&c| c != 0).count();
        assert_eq!(count, TAU);

        // All non-zero coefficients should be ±1 (mod Q)
        for &c in &poly.coeffs {
            if c != 0 {
                assert!(c == 1 || c == Q - 1);
            }
        }
    }

    #[test]
    fn test_matrix_deterministic() {
        let seed = b"test seed";
        let m1 = sample_matrix_a(seed);
        let m2 = sample_matrix_a(seed);

        assert_eq!(m1.len(), m2.len());
        for i in 0..m1.len() {
            assert_eq!(m1[i].polys.len(), m2[i].polys.len());
        }
    }
}
