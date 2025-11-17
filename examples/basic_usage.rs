//! Basic usage example for Bitcoin-Musig-L
//!
//! This example demonstrates single-party signature generation and verification.

use bitcoin_musig_l::{sign, verify, KeyPair};
use rand::thread_rng;

fn main() {
    println!("Bitcoin-Musig-L - Basic Usage Example\n");

    let mut rng = thread_rng();

    // Generate a key pair
    println!("1. Generating key pair...");
    let keypair = KeyPair::generate(&mut rng);
    println!("   ✓ Key pair generated");

    // Message to sign
    let message = b"Hello, MuSig-L! This is a test message for lattice-based signatures.";
    println!("\n2. Signing message: {:?}", String::from_utf8_lossy(message));

    // Sign the message
    match sign(&mut rng, &keypair.secret, message) {
        Ok(signature) => {
            println!("   ✓ Signature generated");
            println!("   Signature size: {} bytes", signature.to_bytes().len());

            // Verify the signature
            println!("\n3. Verifying signature...");
            match verify(&keypair.public, message, &signature) {
                Ok(()) => {
                    println!("   ✓ Signature verified successfully!");
                }
                Err(e) => {
                    println!("   ✗ Verification failed: {}", e);
                }
            }

            // Try verifying with wrong message
            println!("\n4. Testing with wrong message...");
            let wrong_message = b"Different message";
            match verify(&keypair.public, wrong_message, &signature) {
                Ok(()) => {
                    println!("   ✗ Should have failed!");
                }
                Err(_) => {
                    println!("   ✓ Correctly rejected wrong message");
                }
            }
        }
        Err(e) => {
            println!("   ✗ Signing failed: {}", e);
        }
    }

    println!("\n✓ Basic usage example completed");
}
