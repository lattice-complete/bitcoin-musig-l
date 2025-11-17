//! Signature verification for MuSig-L.

use crate::error::{Error, Result};
use crate::keypair::PublicKey;
use crate::params::BETA;
use crate::poly::PolyVec;
use crate::sampling::matrix_vector_mul;
use crate::signature::Signature;
use sha3::{Digest, Sha3_256};

/// Verify a single-party signature
pub fn verify(public_key: &PublicKey, message: &[u8], signature: &Signature) -> Result<()> {
    // Check bounds on z
    if !signature.verify_bounds(BETA - 1) {
        return Err(Error::InvalidSignature);
    }

    // Reconstruct the matrix A
    let a = crate::sampling::sample_matrix_a(&public_key.seed);

    // Compute w' = A·z - c·t
    let az = matrix_vector_mul(&a, &signature.z);

    let ct = signature.c.mul_scalar(1); // c is already a poly
    let mut ct_vec = public_key.t.clone();
    for i in 0..ct_vec.polys.len() {
        ct_vec.polys[i] = crate::ntt::poly_mul(&ct_vec.polys[i], &ct);
    }

    let w_prime = az.sub(&ct_vec);

    // Recompute challenge c' = H(t, w', m)
    let c_prime = compute_challenge_for_verification(&public_key.t, &w_prime, message);

    // Verify c == c'
    if signature.c != c_prime {
        return Err(Error::VerificationFailed);
    }

    Ok(())
}

/// Verify an aggregated multi-signature
pub fn verify_aggregated(
    public_keys: &[PublicKey],
    message: &[u8],
    signature: &Signature,
) -> Result<()> {
    if public_keys.is_empty() {
        return Err(Error::InsufficientSigners);
    }

    // Check bounds on z
    if !signature.verify_bounds(BETA - 1) {
        return Err(Error::InvalidSignature);
    }

    // Compute aggregation coefficients
    let agg_coeffs = crate::sign::compute_aggregation_coefficients(public_keys);

    // Aggregate public keys: T = Σ aᵢ·tᵢ
    let t_agg = aggregate_public_keys(public_keys, &agg_coeffs);

    // All signers should share the same seed (verified during setup)
    let seed = &public_keys[0].seed;

    // Verify all public keys use the same seed
    for pk in &public_keys[1..] {
        if pk.seed != *seed {
            return Err(Error::InvalidPublicKey);
        }
    }

    // Reconstruct matrix A
    let a = crate::sampling::sample_matrix_a(seed);

    // Compute w' = A·z - c·T
    let az = matrix_vector_mul(&a, &signature.z);

    let ct = signature.c.mul_scalar(1);
    let mut ct_agg = t_agg.clone();
    for i in 0..ct_agg.polys.len() {
        ct_agg.polys[i] = crate::ntt::poly_mul(&ct_agg.polys[i], &ct);
    }

    let w_prime = az.sub(&ct_agg);

    // Recompute challenge c' = H(T, w', m)
    let c_prime = compute_challenge_for_verification(&t_agg, &w_prime, message);

    // Verify c == c'
    if signature.c != c_prime {
        return Err(Error::VerificationFailed);
    }

    Ok(())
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

/// Compute challenge for verification
fn compute_challenge_for_verification(
    t: &PolyVec,
    w: &PolyVec,
    message: &[u8],
) -> crate::poly::Poly {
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
    use crate::sign;
    use rand::thread_rng;

    #[test]
    fn test_single_signature_verification() {
        let mut rng = thread_rng();
        let keypair = KeyPair::generate(&mut rng);
        let message = b"Test message for signature";

        let signature = sign::sign(&mut rng, &keypair.secret, message).unwrap();
        let result = verify(&keypair.public, message, &signature);

        assert!(result.is_ok());
    }

    #[test]
    fn test_verification_fails_wrong_message() {
        let mut rng = thread_rng();
        let keypair = KeyPair::generate(&mut rng);
        let message = b"Original message";

        let signature = sign::sign(&mut rng, &keypair.secret, message).unwrap();
        let result = verify(&keypair.public, b"Different message", &signature);

        assert!(result.is_err());
    }

    #[test]
    fn test_verification_fails_wrong_key() {
        let mut rng = thread_rng();
        let keypair1 = KeyPair::generate(&mut rng);
        let keypair2 = KeyPair::generate(&mut rng);
        let message = b"Test message";

        let signature = sign::sign(&mut rng, &keypair1.secret, message).unwrap();
        let result = verify(&keypair2.public, message, &signature);

        assert!(result.is_err());
    }
}
