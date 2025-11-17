//! Integration tests for Bitcoin-Musig-L

use bitcoin_musig_l::{sign, verify, KeyPair};
use rand::thread_rng;

#[test]
fn test_basic_sign_verify() {
    let mut rng = thread_rng();
    let keypair = KeyPair::generate(&mut rng);
    let message = b"Integration test message";

    let signature = sign(&mut rng, &keypair.secret, message).expect("Signing failed");
    verify(&keypair.public, message, &signature).expect("Verification failed");
}

#[test]
fn test_serialization_round_trip() {
    let mut rng = thread_rng();
    let keypair = KeyPair::generate(&mut rng);

    // Test public key serialization
    let pk_bytes = keypair.public.to_bytes();
    let pk_decoded = bitcoin_musig_l::PublicKey::from_bytes(&pk_bytes).expect("PK deserialization failed");
    assert_eq!(keypair.public, pk_decoded);

    // Test secret key serialization
    let sk_bytes = keypair.secret.to_bytes();
    let _sk_decoded = bitcoin_musig_l::SecretKey::from_bytes(&sk_bytes).expect("SK deserialization failed");
    // Note: Can't directly compare secret keys due to private fields, but successful deserialization is verification
}

#[test]
fn test_signature_serialization() {
    let mut rng = thread_rng();
    let keypair = KeyPair::generate(&mut rng);
    let message = b"Serialization test";

    let signature = sign(&mut rng, &keypair.secret, message).expect("Signing failed");
    let sig_bytes = signature.to_bytes();
    let sig_decoded = bitcoin_musig_l::Signature::from_bytes(&sig_bytes).expect("Signature deserialization failed");

    // Verify the deserialized signature
    verify(&keypair.public, message, &sig_decoded).expect("Verification of deserialized signature failed");
}

#[test]
fn test_different_messages() {
    let mut rng = thread_rng();
    let keypair = KeyPair::generate(&mut rng);

    let msg1 = b"Message 1";
    let msg2 = b"Message 2";

    let sig1 = sign(&mut rng, &keypair.secret, msg1).expect("Signing msg1 failed");
    let sig2 = sign(&mut rng, &keypair.secret, msg2).expect("Signing msg2 failed");

    // Each signature should only verify for its own message
    verify(&keypair.public, msg1, &sig1).expect("Verification of sig1 failed");
    verify(&keypair.public, msg2, &sig2).expect("Verification of sig2 failed");

    // Cross-verification should fail
    assert!(verify(&keypair.public, msg1, &sig2).is_err());
    assert!(verify(&keypair.public, msg2, &sig1).is_err());
}
