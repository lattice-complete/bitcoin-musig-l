//! Key generation for MuSig-L.
//!
//! This module implements key generation for the lattice-based multi-signature scheme.
//! Keys consist of secret polynomials and their corresponding public commitments.

use crate::error::{Error, Result};
use crate::params::{ETA, K, L, PUBLIC_KEY_SIZE, SECRET_KEY_SIZE};
use crate::poly::PolyVec;
use crate::sampling::{matrix_vector_mul, sample_matrix_a, sample_small_polyvec};
use rand_core::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

/// Secret key for MuSig-L
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct SecretKey {
    /// Secret vector s with small coefficients
    pub(crate) s: PolyVec,
    /// Public key seed for deriving A
    pub(crate) seed: [u8; 32],
}

/// Public key for MuSig-L
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    /// Public vector t = A·s
    pub(crate) t: PolyVec,
    /// Public seed for matrix A
    pub(crate) seed: [u8; 32],
}

/// Key pair combining secret and public keys
pub struct KeyPair {
    pub secret: SecretKey,
    pub public: PublicKey,
}

impl SecretKey {
    /// Generate a new secret key
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        // Sample secret vector s with small coefficients
        let s = sample_small_polyvec(rng, L, ETA);

        // Generate random seed for public matrix
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);

        Self { s, seed }
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(SECRET_KEY_SIZE + 32);
        bytes.extend_from_slice(&self.seed);
        bytes.extend_from_slice(&self.s.to_bytes());
        bytes
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 32 + L * 256 * 3 {
            return Err(Error::DeserializationError);
        }

        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes[0..32]);

        let s = PolyVec::from_bytes(&bytes[32..], L)
            .ok_or(Error::DeserializationError)?;

        Ok(Self { s, seed })
    }
}

impl PublicKey {
    /// Derive public key from secret key
    pub fn from_secret(sk: &SecretKey) -> Self {
        // Sample matrix A from seed
        let a = sample_matrix_a(&sk.seed);

        // Compute t = A·s
        let t = matrix_vector_mul(&a, &sk.s);

        Self {
            t,
            seed: sk.seed,
        }
    }

    /// Get the hash of this public key (for aggregation)
    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(&self.seed);
        hasher.update(&self.t.to_bytes());
        hasher.finalize().into()
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(PUBLIC_KEY_SIZE + 32);
        bytes.extend_from_slice(&self.seed);
        bytes.extend_from_slice(&self.t.to_bytes());
        bytes
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 32 + K * 256 * 3 {
            return Err(Error::DeserializationError);
        }

        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes[0..32]);

        let t = PolyVec::from_bytes(&bytes[32..], K)
            .ok_or(Error::DeserializationError)?;

        Ok(Self { t, seed })
    }

    /// Verify that the public key is well-formed
    pub fn verify(&self) -> bool {
        // Check that all coefficients are in valid range
        self.t.polys.iter().all(|p| {
            p.coeffs.iter().all(|&c| c >= 0 && c < crate::params::Q)
        })
    }
}

impl KeyPair {
    /// Generate a new key pair
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let secret = SecretKey::generate(rng);
        let public = PublicKey::from_secret(&secret);

        Self { secret, public }
    }

    /// Get a reference to the secret key
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret
    }

    /// Get a reference to the public key
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretKey")
            .field("seed", &"[REDACTED]")
            .field("s", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;

    #[test]
    fn test_keygen() {
        let mut rng = thread_rng();
        let keypair = KeyPair::generate(&mut rng);

        assert!(keypair.public.verify());
    }

    #[test]
    fn test_public_key_serialization() {
        let mut rng = thread_rng();
        let keypair = KeyPair::generate(&mut rng);

        let bytes = keypair.public.to_bytes();
        let decoded = PublicKey::from_bytes(&bytes).unwrap();

        assert_eq!(keypair.public, decoded);
    }

    #[test]
    fn test_secret_key_serialization() {
        let mut rng = thread_rng();
        let sk = SecretKey::generate(&mut rng);

        let bytes = sk.to_bytes();
        let decoded = SecretKey::from_bytes(&bytes).unwrap();

        assert_eq!(sk.seed, decoded.seed);
    }

    #[test]
    fn test_public_key_hash() {
        let mut rng = thread_rng();
        let kp1 = KeyPair::generate(&mut rng);
        let kp2 = KeyPair::generate(&mut rng);

        let h1 = kp1.public.hash();
        let h2 = kp2.public.hash();

        // Different keys should have different hashes
        assert_ne!(h1, h2);

        // Same key should have same hash
        let h1_again = kp1.public.hash();
        assert_eq!(h1, h1_again);
    }
}
