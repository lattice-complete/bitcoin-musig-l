//! Polynomial operations in the ring Rq = Zq[X]/(X^n + 1).
//!
//! This module implements arithmetic operations on polynomials over Zq,
//! which form the basis of lattice-based cryptography in MuSig-L.

use crate::params::{N, Q};
use zeroize::Zeroize;

/// Polynomial in Rq with n coefficients.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize)]
#[zeroize(drop)]
pub struct Poly {
    /// Coefficients in normal representation
    pub coeffs: [i32; N],
}

impl Poly {
    /// Create a new zero polynomial
    pub fn zero() -> Self {
        Self { coeffs: [0; N] }
    }

    /// Create a new polynomial from coefficients
    pub fn from_coeffs(coeffs: [i32; N]) -> Self {
        let mut poly = Self { coeffs };
        poly.reduce();
        poly
    }

    /// Reduce all coefficients modulo Q to the range [0, Q)
    pub fn reduce(&mut self) {
        for coeff in self.coeffs.iter_mut() {
            *coeff = mod_reduce(*coeff, Q);
        }
    }

    /// Add two polynomials
    pub fn add(&self, other: &Self) -> Self {
        let mut result = Self::zero();
        for i in 0..N {
            result.coeffs[i] = mod_add(self.coeffs[i], other.coeffs[i], Q);
        }
        result
    }

    /// Subtract two polynomials
    pub fn sub(&self, other: &Self) -> Self {
        let mut result = Self::zero();
        for i in 0..N {
            result.coeffs[i] = mod_sub(self.coeffs[i], other.coeffs[i], Q);
        }
        result
    }

    /// Multiply by scalar
    pub fn mul_scalar(&self, scalar: i32) -> Self {
        let mut result = Self::zero();
        for i in 0..N {
            result.coeffs[i] = mod_mul(self.coeffs[i], scalar, Q);
        }
        result
    }

    /// Negate polynomial
    pub fn negate(&self) -> Self {
        let mut result = Self::zero();
        for i in 0..N {
            result.coeffs[i] = mod_negate(self.coeffs[i], Q);
        }
        result
    }

    /// Check if all coefficients are within bound
    pub fn check_bound(&self, bound: i32) -> bool {
        self.coeffs.iter().all(|&c| {
            let centered = center(c, Q);
            centered.abs() <= bound
        })
    }

    /// Get infinity norm (max absolute value of coefficients)
    pub fn infinity_norm(&self) -> i32 {
        self.coeffs
            .iter()
            .map(|&c| center(c, Q).abs())
            .max()
            .unwrap_or(0)
    }

    /// Convert to centered representation [-Q/2, Q/2)
    pub fn to_centered(&self) -> [i32; N] {
        let mut result = [0; N];
        for i in 0..N {
            result[i] = center(self.coeffs[i], Q);
        }
        result
    }

    /// Serialize to bytes (3 bytes per coefficient for Q ≈ 2^23)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(N * 3);
        for &coeff in &self.coeffs {
            let c = coeff as u32;
            bytes.push((c & 0xFF) as u8);
            bytes.push(((c >> 8) & 0xFF) as u8);
            bytes.push(((c >> 16) & 0xFF) as u8);
        }
        bytes
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != N * 3 {
            return None;
        }

        let mut coeffs = [0; N];
        for i in 0..N {
            let idx = i * 3;
            let c = (bytes[idx] as u32)
                | ((bytes[idx + 1] as u32) << 8)
                | ((bytes[idx + 2] as u32) << 16);

            if c >= Q as u32 {
                return None;
            }
            coeffs[i] = c as i32;
        }

        Some(Self { coeffs })
    }
}

/// Vector of polynomials
#[derive(Clone, Debug, Zeroize, PartialEq, Eq)]
#[zeroize(drop)]
pub struct PolyVec {
    pub polys: Vec<Poly>,
}

impl PolyVec {
    /// Create a new zero polynomial vector
    pub fn zero(len: usize) -> Self {
        Self {
            polys: vec![Poly::zero(); len],
        }
    }

    /// Add two polynomial vectors
    pub fn add(&self, other: &Self) -> Self {
        assert_eq!(self.polys.len(), other.polys.len());
        let polys = self
            .polys
            .iter()
            .zip(other.polys.iter())
            .map(|(a, b)| a.add(b))
            .collect();
        Self { polys }
    }

    /// Subtract two polynomial vectors
    pub fn sub(&self, other: &Self) -> Self {
        assert_eq!(self.polys.len(), other.polys.len());
        let polys = self
            .polys
            .iter()
            .zip(other.polys.iter())
            .map(|(a, b)| a.sub(b))
            .collect();
        Self { polys }
    }

    /// Multiply by scalar
    pub fn mul_scalar(&self, scalar: i32) -> Self {
        let polys = self.polys.iter().map(|p| p.mul_scalar(scalar)).collect();
        Self { polys }
    }

    /// Check if all polynomials are within bound
    pub fn check_bound(&self, bound: i32) -> bool {
        self.polys.iter().all(|p| p.check_bound(bound))
    }

    /// Get maximum infinity norm across all polynomials
    pub fn infinity_norm(&self) -> i32 {
        self.polys
            .iter()
            .map(|p| p.infinity_norm())
            .max()
            .unwrap_or(0)
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for poly in &self.polys {
            bytes.extend_from_slice(&poly.to_bytes());
        }
        bytes
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8], len: usize) -> Option<Self> {
        if bytes.len() != len * N * 3 {
            return None;
        }

        let mut polys = Vec::with_capacity(len);
        for i in 0..len {
            let start = i * N * 3;
            let end = start + N * 3;
            let poly = Poly::from_bytes(&bytes[start..end])?;
            polys.push(poly);
        }

        Some(Self { polys })
    }
}

/// Reduce x modulo m to range [0, m)
#[inline]
pub fn mod_reduce(x: i32, m: i32) -> i32 {
    let r = x % m;
    if r < 0 {
        r + m
    } else {
        r
    }
}

/// Add a and b modulo m
#[inline]
pub fn mod_add(a: i32, b: i32, m: i32) -> i32 {
    mod_reduce(a + b, m)
}

/// Subtract b from a modulo m
#[inline]
pub fn mod_sub(a: i32, b: i32, m: i32) -> i32 {
    mod_reduce(a - b, m)
}

/// Multiply a and b modulo m
#[inline]
pub fn mod_mul(a: i32, b: i32, m: i32) -> i32 {
    mod_reduce((a as i64 * b as i64 % m as i64) as i32, m)
}

/// Negate x modulo m
#[inline]
pub fn mod_negate(x: i32, m: i32) -> i32 {
    if x == 0 {
        0
    } else {
        m - x
    }
}

/// Convert to centered representation [-m/2, m/2)
#[inline]
pub fn center(x: i32, m: i32) -> i32 {
    let r = mod_reduce(x, m);
    if r > m / 2 {
        r - m
    } else {
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mod_arithmetic() {
        assert_eq!(mod_reduce(Q + 5, Q), 5);
        assert_eq!(mod_reduce(-5, Q), Q - 5);
        assert_eq!(mod_add(Q - 1, 5, Q), 4);
        assert_eq!(mod_sub(5, 10, Q), Q - 5);
    }

    #[test]
    fn test_poly_add() {
        let mut p1 = Poly::zero();
        let mut p2 = Poly::zero();
        p1.coeffs[0] = 5;
        p2.coeffs[0] = 10;

        let p3 = p1.add(&p2);
        assert_eq!(p3.coeffs[0], 15);
    }

    #[test]
    fn test_poly_serialization() {
        let mut poly = Poly::zero();
        poly.coeffs[0] = 12345;
        poly.coeffs[1] = 67890;

        let bytes = poly.to_bytes();
        let decoded = Poly::from_bytes(&bytes).unwrap();

        assert_eq!(poly, decoded);
    }

    #[test]
    fn test_polyvec_operations() {
        let v1 = PolyVec::zero(4);
        let v2 = PolyVec::zero(4);
        let v3 = v1.add(&v2);
        assert_eq!(v3.polys.len(), 4);
    }
}
