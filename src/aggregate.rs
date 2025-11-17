//! Multi-signature aggregation for MuSig-L.
//!
//! This module implements the aggregation of partial signatures from multiple
//! signers into a single compact signature.

use crate::error::{Error, Result};
use crate::keypair::PublicKey;
use crate::params::L;
use crate::poly::PolyVec;
use crate::signature::{Commitment, PartialSignature, Signature};
use sha3::{Digest, Sha3_256, Sha3_512};
use std::collections::HashSet;

/// Aggregator for combining partial signatures
pub struct SignatureAggregator {
    /// Public keys of all signers
    public_keys: Vec<PublicKey>,
    /// Commitments from all signers
    commitments: Vec<Commitment>,
    /// Partial signatures collected
    partial_signatures: Vec<PartialSignature>,
    /// Message being signed
    message: Vec<u8>,
}

impl SignatureAggregator {
    /// Create a new signature aggregator
    pub fn new(
        public_keys: Vec<PublicKey>,
        commitments: Vec<Commitment>,
        message: Vec<u8>,
    ) -> Result<Self> {
        if public_keys.len() != commitments.len() {
            return Err(Error::InvalidParameters);
        }

        if public_keys.is_empty() {
            return Err(Error::InsufficientSigners);
        }

        // Verify all public keys use the same seed
        let seed = &public_keys[0].seed;
        for pk in &public_keys[1..] {
            if pk.seed != *seed {
                return Err(Error::InvalidPublicKey);
            }
        }

        Ok(Self {
            public_keys,
            commitments,
            partial_signatures: Vec::new(),
            message,
        })
    }

    /// Add a partial signature
    pub fn add_partial_signature(&mut self, partial: PartialSignature) -> Result<()> {
        // Verify signer index is valid
        if partial.signer_index >= self.public_keys.len() {
            return Err(Error::InvalidParameters);
        }

        // Check for duplicate
        if self
            .partial_signatures
            .iter()
            .any(|p| p.signer_index == partial.signer_index)
        {
            return Err(Error::DuplicateSigner);
        }

        // Verify commitment matches
        if partial.commitment != self.commitments[partial.signer_index] {
            return Err(Error::InvalidCommitment);
        }

        self.partial_signatures.push(partial);
        Ok(())
    }

    /// Check if we have enough signatures to aggregate
    pub fn is_complete(&self) -> bool {
        self.partial_signatures.len() == self.public_keys.len()
    }

    /// Aggregate all partial signatures into a final signature
    pub fn aggregate(&self) -> Result<Signature> {
        if !self.is_complete() {
            return Err(Error::InsufficientSigners);
        }

        // Verify we have all signers
        let mut indices = HashSet::new();
        for partial in &self.partial_signatures {
            indices.insert(partial.signer_index);
        }

        if indices.len() != self.public_keys.len() {
            return Err(Error::InsufficientSigners);
        }

        for i in 0..self.public_keys.len() {
            if !indices.contains(&i) {
                return Err(Error::InsufficientSigners);
            }
        }

        // Compute aggregation coefficients
        let agg_coeffs = compute_aggregation_coefficients(&self.public_keys);

        // Aggregate responses: z = Σ zᵢ
        let mut z_agg = PolyVec::zero(L);
        for partial in &self.partial_signatures {
            z_agg = z_agg.add(&partial.z);
        }

        // Aggregate commitments
        let w_agg = aggregate_commitments(&self.commitments, &agg_coeffs)?;

        // Aggregate public keys
        let t_agg = aggregate_public_keys(&self.public_keys, &agg_coeffs);

        // Compute challenge
        let c = compute_challenge(&t_agg, &w_agg, &self.message);

        // Generate salt for the aggregated signature
        let mut salt_hasher = Sha3_256::new();
        for partial in &self.partial_signatures {
            salt_hasher.update(&partial.z.to_bytes());
        }
        let salt_hash = salt_hasher.finalize();
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_hash);

        Ok(Signature::new(z_agg, c, salt))
    }

    /// Get the number of partial signatures collected
    pub fn count(&self) -> usize {
        self.partial_signatures.len()
    }

    /// Get the total number of signers
    pub fn total_signers(&self) -> usize {
        self.public_keys.len()
    }
}

/// Compute aggregation coefficients (same as in sign module)
pub fn compute_aggregation_coefficients(public_keys: &[PublicKey]) -> Vec<i32> {
    let mut hasher = Sha3_512::new();

    for pk in public_keys {
        hasher.update(&pk.hash());
    }
    let combined_hash = hasher.finalize();

    public_keys
        .iter()
        .enumerate()
        .map(|(i, pk)| {
            let mut hasher = Sha3_256::new();
            hasher.update(&combined_hash);
            hasher.update(&pk.hash());
            hasher.update(&[i as u8]);
            let hash = hasher.finalize();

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

/// Compute challenge
fn compute_challenge(t: &PolyVec, w: &PolyVec, message: &[u8]) -> crate::poly::Poly {
    let mut hasher = Sha3_256::new();
    hasher.update(&t.to_bytes());
    hasher.update(&w.to_bytes());
    hasher.update(message);
    let hash = hasher.finalize();

    crate::sampling::sample_challenge_poly(&hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keypair::KeyPair;
    use crate::sign::SignerState;
    use rand::thread_rng;

    #[test]
    fn test_two_party_aggregation() {
        let mut rng = thread_rng();

        // Generate keys
        let kp1 = KeyPair::generate(&mut rng);
        let kp2 = KeyPair::generate(&mut rng);

        // Both must use the same seed for matrix A
        let shared_seed = kp1.secret.seed;
        let mut sk2 = kp2.secret.clone();
        sk2.seed = shared_seed;
        let pk2 = PublicKey::from_secret(&sk2);

        let message = b"Multi-party signature test";

        // Retry until we get valid signatures (rejection sampling)
        for _ in 0..100 {
            // Create signer states with fresh randomness
            let state1 = SignerState::new(&mut rng, kp1.secret.clone());
            let state2 = SignerState::new(&mut rng, sk2.clone());

            let public_keys = vec![kp1.public.clone(), pk2.clone()];
            let commitments = vec![state1.commitment().clone(), state2.commitment().clone()];

            // Generate partial signatures
            let partial1_result = state1.sign(message, 0, &public_keys, &commitments);
            let partial2_result = state2.sign(message, 1, &public_keys, &commitments);

            // Skip if either signature was rejected
            if partial1_result.is_err() || partial2_result.is_err() {
                continue;
            }

            let partial1 = partial1_result.unwrap();
            let partial2 = partial2_result.unwrap();

            // Create aggregator
            let mut aggregator =
                SignatureAggregator::new(public_keys.clone(), commitments.clone(), message.to_vec())
                    .unwrap();

            // Add partial signatures
            aggregator.add_partial_signature(partial1).unwrap();
            aggregator.add_partial_signature(partial2).unwrap();

            assert!(aggregator.is_complete());

            // Aggregate
            let signature = aggregator.aggregate().unwrap();

            // Verify aggregated signature
            let result = crate::verify::verify_aggregated(&public_keys, message, &signature);
            assert!(result.is_ok());

            // Test passed, return
            return;
        }

        panic!("Failed to generate valid signatures after 100 attempts");
    }

    #[test]
    fn test_reject_duplicate_signer() {
        let mut rng = thread_rng();
        let kp = KeyPair::generate(&mut rng);
        let message = b"test";

        // Retry until we get a valid signature
        for _ in 0..100 {
            let state = SignerState::new(&mut rng, kp.secret.clone());
            let public_keys = vec![kp.public.clone()];
            let commitments = vec![state.commitment().clone()];

            let partial_result = state.sign(message, 0, &public_keys, &commitments);

            if let Ok(partial) = partial_result {
                let mut aggregator =
                    SignatureAggregator::new(public_keys.clone(), commitments.clone(), message.to_vec())
                        .unwrap();

                aggregator.add_partial_signature(partial.clone()).unwrap();
                let result = aggregator.add_partial_signature(partial);

                assert!(matches!(result, Err(Error::DuplicateSigner)));
                return;
            }
        }

        panic!("Failed to generate valid signature after 100 attempts");
    }
}
