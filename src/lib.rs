//! # Bitcoin-Musig-L
//!
//! A Rust implementation of MuSig-L, a lattice-based multi-signature scheme
//! with single-round online phase for Bitcoin.
//!
//! ## Overview
//!
//! MuSig-L is a post-quantum secure multi-signature scheme based on lattice
//! cryptography. Unlike traditional Schnorr-based multi-signatures, MuSig-L
//! provides quantum resistance through the hardness of Module-SIS and Module-LWE
//! problems.
//!
//! ## Key Features
//!
//! - **Post-quantum security**: Based on well-studied lattice problems
//! - **Single-round online phase**: Efficient signing protocol
//! - **Key aggregation**: Compact representation of multi-signatures
//! - **Plain public-key model**: No trusted setup required
//! - **Concurrent security**: Safe for parallel signing sessions
//!
//! ## Example Usage
//!
//! ### Single-party signature
//!
//! ```rust
//! use bitcoin_musig_l::{KeyPair, sign, verify};
//! use rand::thread_rng();
//!
//! let mut rng = thread_rng();
//! let keypair = KeyPair::generate(&mut rng);
//! let message = b"Hello, MuSig-L!";
//!
//! // Sign
//! let signature = sign(&mut rng, &keypair.secret, message).unwrap();
//!
//! // Verify
//! verify(&keypair.public, message, &signature).unwrap();
//! ```
//!
//! ### Multi-party signature
//!
//! ```rust
//! use bitcoin_musig_l::{KeyPair, SignerState, SignatureAggregator};
//! use rand::thread_rng();
//!
//! let mut rng = thread_rng();
//!
//! // Generate keys for two signers (must share the same seed)
//! let kp1 = KeyPair::generate(&mut rng);
//! let mut kp2 = KeyPair::generate(&mut rng);
//!
//! // Share the matrix seed
//! let shared_seed = kp1.secret.seed;
//! let mut sk2 = kp2.secret.clone();
//! sk2.seed = shared_seed;
//! let pk2 = bitcoin_musig_l::PublicKey::from_secret(&sk2);
//!
//! let message = b"Multi-party message";
//!
//! // Round 1: Create commitments
//! let state1 = SignerState::new(&mut rng, kp1.secret.clone());
//! let state2 = SignerState::new(&mut rng, sk2);
//!
//! let public_keys = vec![kp1.public.clone(), pk2];
//! let commitments = vec![
//!     state1.commitment().clone(),
//!     state2.commitment().clone(),
//! ];
//!
//! // Round 2: Generate partial signatures
//! let partial1 = state1.sign(message, 0, &public_keys, &commitments).unwrap();
//! let partial2 = state2.sign(message, 1, &public_keys, &commitments).unwrap();
//!
//! // Aggregate
//! let mut aggregator = SignatureAggregator::new(
//!     public_keys.clone(),
//!     commitments,
//!     message.to_vec(),
//! ).unwrap();
//!
//! aggregator.add_partial_signature(partial1).unwrap();
//! aggregator.add_partial_signature(partial2).unwrap();
//!
//! let signature = aggregator.aggregate().unwrap();
//!
//! // Verify
//! bitcoin_musig_l::verify_aggregated(&public_keys, message, &signature).unwrap();
//! ```
//!
//! ## Security Considerations
//!
//! - Always use a cryptographically secure random number generator
//! - Never reuse ephemeral randomness across signing sessions
//! - Verify all partial signatures before aggregation in production
//! - This implementation is for research/educational purposes
//!
//! ## References
//!
//! - [MuSig-L Paper](https://eprint.iacr.org/2022/1036)
//! - Boschini, Takahashi, Tibouchi. "MuSig-L: Lattice-Based Multi-Signature
//!   With Single-Round Online Phase". CRYPTO 2022.

#![warn(missing_docs, rust_2018_idioms)]
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(not(feature = "std"))]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

// Public modules
pub mod error;
pub mod keypair;
pub mod params;
pub mod signature;

// Re-exports for convenience
pub use error::{Error, Result};
pub use keypair::{KeyPair, PublicKey, SecretKey};
pub use signature::{Commitment, PartialSignature, Signature};

// Public API functions
pub use sign::{sign, SignerState};
pub use verify::{verify, verify_aggregated};

#[cfg(feature = "std")]
pub use aggregate::SignatureAggregator;

// Internal modules
mod aggregate;
mod ntt;
mod poly;
mod sampling;
mod sign;
mod verify;

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;

    #[test]
    fn test_version() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn test_end_to_end_single_party() {
        let mut rng = thread_rng();
        let keypair = KeyPair::generate(&mut rng);
        let message = b"End-to-end test";

        let signature = sign(&mut rng, &keypair.secret, message).unwrap();
        verify(&keypair.public, message, &signature).unwrap();
    }

    #[test]
    fn test_end_to_end_multi_party() {
        let mut rng = thread_rng();

        let kp1 = KeyPair::generate(&mut rng);
        let kp2 = KeyPair::generate(&mut rng);

        // Share matrix seed
        let shared_seed = kp1.secret.seed;
        let mut sk2 = kp2.secret.clone();
        sk2.seed = shared_seed;
        let pk2 = PublicKey::from_secret(&sk2);

        let message = b"Multi-party test";

        // Retry until we get valid signatures (rejection sampling)
        for _ in 0..100 {
            let state1 = SignerState::new(&mut rng, kp1.secret.clone());
            let state2 = SignerState::new(&mut rng, sk2.clone());

            let public_keys = vec![kp1.public.clone(), pk2.clone()];
            let commitments = vec![state1.commitment().clone(), state2.commitment().clone()];

            let partial1_result = state1.sign(message, 0, &public_keys, &commitments);
            let partial2_result = state2.sign(message, 1, &public_keys, &commitments);

            // Skip if either signature was rejected
            if partial1_result.is_err() || partial2_result.is_err() {
                continue;
            }

            let partial1 = partial1_result.unwrap();
            let partial2 = partial2_result.unwrap();

            let mut aggregator =
                SignatureAggregator::new(public_keys.clone(), commitments, message.to_vec()).unwrap();

            aggregator.add_partial_signature(partial1).unwrap();
            aggregator.add_partial_signature(partial2).unwrap();

            let signature = aggregator.aggregate().unwrap();

            verify_aggregated(&public_keys, message, &signature).unwrap();

            // Test passed
            return;
        }

        panic!("Failed to generate valid signatures after 100 attempts");
    }
}
