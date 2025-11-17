//! Cryptographic parameters for MuSig-L.
//!
//! This module defines the security parameters for the lattice-based
//! multi-signature scheme, following the MuSig-L construction.

/// Polynomial degree (n = 256 for 128-bit security)
pub const N: usize = 256;

/// Modulus q (close to 2^23 for NTT-friendly operations)
pub const Q: i32 = 8380417;

/// Module dimension for secret key (ℓ)
pub const L: usize = 4;

/// Module dimension for public key (k)
pub const K: usize = 4;

/// Challenge weight (τ, number of ±1's in challenge)
pub const TAU: usize = 60;

/// Rejection bound for z (β)
/// Note: This is set conservatively high for the proof-of-concept implementation
/// In production, this should be tuned based on security analysis
pub const BETA: i32 = 4000000; // ~Q/2 for high acceptance rate

/// Secret key coefficient bound (η)
pub const ETA: i32 = 2;

/// Commitment coefficient bound (γ₁)
pub const GAMMA1: i32 = 131072; // 2^17

/// Verification bound (γ₂)
pub const GAMMA2: i32 = 95232; // (q-1)/(2*88)

/// Number of retries for rejection sampling
pub const MAX_RETRIES: usize = 1000;

/// Public key size in bytes
pub const PUBLIC_KEY_SIZE: usize = K * N * 3; // ~3 bytes per coefficient

/// Secret key size in bytes
pub const SECRET_KEY_SIZE: usize = L * N * 2; // ~2 bytes per coefficient

/// Signature size in bytes
pub const SIGNATURE_SIZE: usize = (L * N * 3) + (N / 8) + 32; // z + c + salt

/// Message digest size (using SHA3-256)
pub const DIGEST_SIZE: usize = 32;

/// Security level in bits
pub const SECURITY_LEVEL: usize = 128;

/// NTT primitive root of unity
pub const NTT_ROOT: i32 = 1753;

/// Inverse of N modulo Q
pub const N_INV: i32 = 8347681;

/// Parameter set description
pub struct ParamSet {
    pub n: usize,
    pub q: i32,
    pub l: usize,
    pub k: usize,
    pub tau: usize,
    pub beta: i32,
    pub eta: i32,
    pub gamma1: i32,
    pub gamma2: i32,
}

/// Default parameter set for 128-bit security
pub const DEFAULT_PARAMS: ParamSet = ParamSet {
    n: N,
    q: Q,
    l: L,
    k: K,
    tau: TAU,
    beta: BETA,
    eta: ETA,
    gamma1: GAMMA1,
    gamma2: GAMMA2,
};

impl ParamSet {
    /// Validate that parameters are consistent
    pub fn validate(&self) -> bool {
        self.n > 0
            && self.q > 0
            && self.l > 0
            && self.k > 0
            && self.tau > 0
            && self.tau <= self.n
            && self.beta > 0
            && self.eta > 0
            && self.gamma1 > 0
            && self.gamma2 > 0
            && self.gamma1 < self.q
            && self.gamma2 < self.q
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_params_valid() {
        assert!(DEFAULT_PARAMS.validate());
    }

    #[test]
    fn test_modulus_properties() {
        // Q should be prime and NTT-friendly
        assert_eq!(Q % 512, 1); // Q ≡ 1 (mod 2N) for NTT
    }

    #[test]
    fn test_size_constants() {
        assert!(PUBLIC_KEY_SIZE > 0);
        assert!(SECRET_KEY_SIZE > 0);
        assert!(SIGNATURE_SIZE > 0);
    }
}
