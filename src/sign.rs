//! Signing functionality for MuSig-L.
//!
//! This module implements the Fiat-Shamir with abort signing protocol
//! adapted for multi-signature scenarios.

use crate::error::{Error, Result};
use crate::keypair::{PublicKey, SecretKey};
use crate::params::{BETA, GAMMA1, L, MAX_RETRIES};
use crate::poly::PolyVec;
use crate::sampling::{matrix_vector_mul, sample_bounded_polyvec, sample_challenge_poly, sample_matrix_a};
use crate::signature::{Commitment, PartialSignature, Signature};
use rand_core::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_256, Sha3_512};

/// Signer state for multi-signature protocol
pub struct SignerState {
    /// Signer's secret key
    secret_key: SecretKey,
    /// Ephemeral randomness y
    y: PolyVec,
    /// Commitment to randomness
    commitment: Commitment,
    /// Session nonce (reserved for future use)
    #[allow(dead_code)]
    nonce: [u8; 32],
}

impl SignerState {
    /// Create a new signer state with fresh randomness
    pub fn new<R: RngCore + CryptoRng>(rng: &mut R, secret_key: SecretKey) -> Self {
        // Sample ephemeral randomness y
        let y = sample_bounded_polyvec(rng, L, GAMMA1);

        // Sample matrix A from public seed
        let a = sample_matrix_a(&secret_key.seed);

        // Compute commitment w = A·y
        let w = matrix_vector_mul(&a, &y);
        let commitment = Commitment::new(w);

        // Generate session nonce
        let mut nonce = [0u8; 32];
        rng.fill_bytes(&mut nonce);

        Self {
            secret_key,
            y,
            commitment,
            nonce,
        }
    }

    /// Get the commitment (to be shared with other signers)
    pub fn commitment(&self) -> &Commitment {
        &self.commitment
    }

    /// Get the public key
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_secret(&self.secret_key)
    }

    /// Generate a partial signature
    pub fn sign(
        &self,
        message: &[u8],
        signer_index: usize,
        public_keys: &[PublicKey],
        commitments: &[Commitment],
    ) -> Result<PartialSignature> {
        if public_keys.len() != commitments.len() {
            return Err(Error::InvalidParameters);
        }

        if signer_index >= public_keys.len() {
            return Err(Error::InvalidParameters);
        }

        // Compute aggregation coefficients
        let agg_coeffs = compute_aggregation_coefficients(public_keys);

        // Aggregate commitments: W = Σ aᵢ·wᵢ
        let w_agg = aggregate_commitments(commitments, &agg_coeffs)?;

        // Aggregate public keys: T = Σ aᵢ·tᵢ
        let t_agg = aggregate_public_keys(public_keys, &agg_coeffs);

        // Compute challenge c = H(T, W, m)
        let c = compute_challenge(&t_agg, &w_agg, message);

        // Compute response z = y + c·s (with rejection sampling)
        let z = self.compute_response(&c, &agg_coeffs[signer_index])?;

        Ok(PartialSignature::new(
            signer_index,
            z,
            self.commitment.clone(),
        ))
    }

    /// Compute response with rejection sampling (Fiat-Shamir with abort)
    fn compute_response(&self, c: &crate::poly::Poly, agg_coeff: &i32) -> Result<PolyVec> {
        // z = y + agg_coeff * c·s
        let c_scaled = c.mul_scalar(*agg_coeff);
        let mut z = self.y.clone();

        // Compute c·s for each component
        for i in 0..L {
            let cs = crate::ntt::poly_mul(&c_scaled, &self.secret_key.s.polys[i]);
            z.polys[i] = z.polys[i].add(&cs);
        }

        // Check bounds for rejection sampling
        // If this fails, the caller should create a new SignerState with fresh randomness
        if z.check_bound(BETA - 1) {
            Ok(z)
        } else {
            Err(Error::SamplingRejection)
        }
    }
}

/// Single-party signature (non-aggregated)
pub fn sign<R: RngCore + CryptoRng>(
    rng: &mut R,
    secret_key: &SecretKey,
    message: &[u8],
) -> Result<Signature> {
    let public_key = PublicKey::from_secret(secret_key);

    for _attempt in 0..MAX_RETRIES {
        // Sample ephemeral randomness
        let y = sample_bounded_polyvec(rng, L, GAMMA1);

        // Compute commitment w = A·y
        let a = sample_matrix_a(&secret_key.seed);
        let w = matrix_vector_mul(&a, &y);

        // Compute challenge
        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt);

        let c = compute_challenge(&public_key.t, &w, message);

        // Compute response z = y + c·s
        let mut z = y.clone();
        for i in 0..L {
            let cs = crate::ntt::poly_mul(&c, &secret_key.s.polys[i]);
            z.polys[i] = z.polys[i].add(&cs);
        }

        // Rejection sampling check
        if z.check_bound(BETA - 1) {
            return Ok(Signature::new(z, c, salt));
        }
    }

    Err(Error::SamplingRejection)
}

/// Compute aggregation coefficients for multi-signature
pub(crate) fn compute_aggregation_coefficients(public_keys: &[PublicKey]) -> Vec<i32> {
    let mut hasher = Sha3_512::new();

    // Hash all public keys together
    for pk in public_keys {
        hasher.update(&pk.hash());
    }
    let combined_hash = hasher.finalize();

    // Derive coefficient for each key
    public_keys
        .iter()
        .enumerate()
        .map(|(i, pk)| {
            let mut hasher = Sha3_256::new();
            hasher.update(&combined_hash);
            hasher.update(&pk.hash());
            hasher.update(&[i as u8]);
            let hash = hasher.finalize();

            // Convert to coefficient (using first 4 bytes as i32, then reduce)
            let coeff = i32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]);
            crate::poly::mod_reduce(coeff, crate::params::Q)
        })
        .collect()
}

/// Aggregate commitments with coefficients
fn aggregate_commitments(commitments: &[Commitment], coeffs: &[i32]) -> Result<PolyVec> {
    use crate::params::K;

    if commitments.len() != coeffs.len() {
        return Err(Error::InvalidAggregation);
    }

    if commitments.is_empty() {
        return Err(Error::InsufficientSigners);
    }

    let mut result = PolyVec::zero(K);

    for (commitment, &coeff) in commitments.iter().zip(coeffs.iter()) {
        let scaled = commitment.w.mul_scalar(coeff);
        result = result.add(&scaled);
    }

    Ok(result)
}

/// Aggregate public keys with coefficients
fn aggregate_public_keys(public_keys: &[PublicKey], coeffs: &[i32]) -> PolyVec {
    use crate::params::K;

    let mut result = PolyVec::zero(K);

    for (pk, &coeff) in public_keys.iter().zip(coeffs.iter()) {
        let scaled = pk.t.mul_scalar(coeff);
        result = result.add(&scaled);
    }

    result
}

/// Compute challenge polynomial c = H(t, w, m)
fn compute_challenge(t: &PolyVec, w: &PolyVec, message: &[u8]) -> crate::poly::Poly {
    let mut hasher = Sha3_256::new();
    hasher.update(&t.to_bytes());
    hasher.update(&w.to_bytes());
    hasher.update(message);
    let hash = hasher.finalize();

    sample_challenge_poly(&hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keypair::KeyPair;
    use rand::thread_rng;

    #[test]
    fn test_single_signature() {
        let mut rng = thread_rng();
        let keypair = KeyPair::generate(&mut rng);
        let message = b"Hello, MuSig-L!";

        let signature = sign(&mut rng, &keypair.secret, message);
        assert!(signature.is_ok());
    }

    #[test]
    fn test_signer_state() {
        let mut rng = thread_rng();
        let keypair = KeyPair::generate(&mut rng);

        let state = SignerState::new(&mut rng, keypair.secret);
        assert!(state.commitment().w.polys.len() > 0);
    }

    #[test]
    fn test_aggregation_coefficients() {
        let mut rng = thread_rng();
        let kp1 = KeyPair::generate(&mut rng);
        let kp2 = KeyPair::generate(&mut rng);
        let kp3 = KeyPair::generate(&mut rng);

        let pks = vec![kp1.public, kp2.public, kp3.public];
        let coeffs = compute_aggregation_coefficients(&pks);

        assert_eq!(coeffs.len(), 3);
        // Coefficients should be deterministic
        let coeffs2 = compute_aggregation_coefficients(&pks);
        assert_eq!(coeffs, coeffs2);
    }
}
