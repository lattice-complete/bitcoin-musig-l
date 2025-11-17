//! Multi-party signature example for Bitcoin-Musig-L
//!
//! This example demonstrates the multi-signature protocol with multiple signers.

use bitcoin_musig_l::{PublicKey, SignatureAggregator, SignerState, verify_aggregated, KeyPair};
use rand::thread_rng;

fn main() {
    println!("Bitcoin-Musig-L - Multi-Party Signature Example\n");

    let mut rng = thread_rng();
    let num_signers = 3;

    println!("Setting up {} signers...", num_signers);

    // Generate key pairs for all signers
    let kp1 = KeyPair::generate(&mut rng);
    let kp2 = KeyPair::generate(&mut rng);
    let kp3 = KeyPair::generate(&mut rng);

    // All signers must share the same matrix seed
    // In practice, this would be established during setup
    let shared_seed = kp1.secret.seed;

    let mut sk2 = kp2.secret.clone();
    sk2.seed = shared_seed;
    let pk2 = PublicKey::from_secret(&sk2);

    let mut sk3 = kp3.secret.clone();
    sk3.seed = shared_seed;
    let pk3 = PublicKey::from_secret(&sk3);

    println!("✓ Key pairs generated with shared parameters");

    // Message to sign
    let message = b"Multi-party signature test for Bitcoin-Musig-L";
    println!("\nMessage: {:?}", String::from_utf8_lossy(message));

    // Round 1: Each signer creates a commitment
    println!("\n=== Round 1: Creating commitments ===");
    let state1 = SignerState::new(&mut rng, kp1.secret.clone());
    let state2 = SignerState::new(&mut rng, sk2);
    let state3 = SignerState::new(&mut rng, sk3);

    let public_keys = vec![kp1.public.clone(), pk2, pk3];
    let commitments = vec![
        state1.commitment().clone(),
        state2.commitment().clone(),
        state3.commitment().clone(),
    ];

    println!("✓ Signer 1 created commitment");
    println!("✓ Signer 2 created commitment");
    println!("✓ Signer 3 created commitment");

    // Round 2: Each signer generates a partial signature
    println!("\n=== Round 2: Generating partial signatures ===");

    let partial1 = state1
        .sign(message, 0, &public_keys, &commitments)
        .expect("Signer 1 signing failed");
    println!("✓ Signer 1 generated partial signature");

    let partial2 = state2
        .sign(message, 1, &public_keys, &commitments)
        .expect("Signer 2 signing failed");
    println!("✓ Signer 2 generated partial signature");

    let partial3 = state3
        .sign(message, 2, &public_keys, &commitments)
        .expect("Signer 3 signing failed");
    println!("✓ Signer 3 generated partial signature");

    // Aggregation: Combine partial signatures
    println!("\n=== Aggregating signatures ===");

    let mut aggregator = SignatureAggregator::new(
        public_keys.clone(),
        commitments,
        message.to_vec(),
    )
    .expect("Failed to create aggregator");

    aggregator
        .add_partial_signature(partial1)
        .expect("Failed to add partial 1");
    println!("✓ Added partial signature 1 ({}/{})", aggregator.count(), aggregator.total_signers());

    aggregator
        .add_partial_signature(partial2)
        .expect("Failed to add partial 2");
    println!("✓ Added partial signature 2 ({}/{})", aggregator.count(), aggregator.total_signers());

    aggregator
        .add_partial_signature(partial3)
        .expect("Failed to add partial 3");
    println!("✓ Added partial signature 3 ({}/{})", aggregator.count(), aggregator.total_signers());

    let signature = aggregator.aggregate().expect("Aggregation failed");
    println!("\n✓ Signatures aggregated successfully");
    println!("  Final signature size: {} bytes", signature.to_bytes().len());

    // Verification
    println!("\n=== Verifying aggregated signature ===");
    match verify_aggregated(&public_keys, message, &signature) {
        Ok(()) => {
            println!("✓ Multi-signature verified successfully!");
        }
        Err(e) => {
            println!("✗ Verification failed: {}", e);
        }
    }

    println!("\n✓ Multi-party signature example completed");
}
