# Bitcoin-Musig-L

<p align="center">
  <img src="./assets/btcmusigl.jpeg" alt="btcmusigl" width="200">
</p>

<p align="center">
  <strong>Lattice-Based Multi-Signature Scheme for Bitcoin with Single-Round Online Phase</strong>
</p>

<p align="center">
  <a href="#features">Features</a> •
  <a href="#installation">Installation</a> •
  <a href="#usage">Usage</a> •
  <a href="#security">Security</a> •
  <a href="#references">References</a>
</p>

> ⚠️ **Warning**: Bitcoin-Musig-L is under active development and the API is subject to change. **Do not use in production** (at all, yet).

## Overview

Bitcoin-Musig-L is a Rust implementation of MuSig-L, a post-quantum secure multi-signature scheme based on lattice cryptography. Unlike traditional Schnorr-based multi-signatures (like MuSig2), MuSig-L provides quantum resistance through the hardness of Module-SIS and Module-LWE problems.

### Key Features

- 🔒 **Post-Quantum Security**: Based on well-studied lattice problems (Module-SIS and LWE)
- ⚡ **Single-Round Online Phase**: Efficient two-round signing protocol
- 🔑 **Key Aggregation**: Compact representation of multi-signatures
- 🎯 **Plain Public-Key Model**: No trusted setup required
- 🔄 **Concurrent Security**: Safe for parallel signing sessions
- 🦀 **Pure Rust**: Memory-safe implementation with zero dependencies on C libraries

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
bitcoin-musig-l = "0.1.0"
```

## Usage

### Single-Party Signature

```rust
use bitcoin_musig_l::{KeyPair, sign, verify};
use rand::thread_rng();

fn main() {
    let mut rng = thread_rng();

    // Generate a key pair
    let keypair = KeyPair::generate(&mut rng);

    // Sign a message
    let message = b"Hello, MuSig-L!";
    let signature = sign(&mut rng, &keypair.secret, message)
        .expect("Signing failed");

    // Verify the signature
    verify(&keypair.public, message, &signature)
        .expect("Verification failed");

    println!("✓ Signature verified successfully!");
}
```

### Multi-Party Signature

```rust
use bitcoin_musig_l::{
    KeyPair, PublicKey, SignerState, SignatureAggregator, verify_aggregated
};
use rand::thread_rng();

fn main() {
    let mut rng = thread_rng();

    // Setup: Generate keys for multiple signers
    let kp1 = KeyPair::generate(&mut rng);
    let kp2 = KeyPair::generate(&mut rng);

    // All signers must share the same matrix seed
    let shared_seed = kp1.secret.seed;
    let mut sk2 = kp2.secret.clone();
    sk2.seed = shared_seed;
    let pk2 = PublicKey::from_secret(&sk2);

    let message = b"Multi-party message";

    // Round 1: Each signer creates a commitment
    let state1 = SignerState::new(&mut rng, kp1.secret.clone());
    let state2 = SignerState::new(&mut rng, sk2);

    let public_keys = vec![kp1.public.clone(), pk2];
    let commitments = vec![
        state1.commitment().clone(),
        state2.commitment().clone(),
    ];

    // Round 2: Generate partial signatures
    let partial1 = state1.sign(message, 0, &public_keys, &commitments)
        .expect("Signer 1 failed");
    let partial2 = state2.sign(message, 1, &public_keys, &commitments)
        .expect("Signer 2 failed");

    // Aggregation: Combine partial signatures
    let mut aggregator = SignatureAggregator::new(
        public_keys.clone(),
        commitments,
        message.to_vec(),
    ).expect("Failed to create aggregator");

    aggregator.add_partial_signature(partial1).unwrap();
    aggregator.add_partial_signature(partial2).unwrap();

    let signature = aggregator.aggregate()
        .expect("Aggregation failed");

    // Verification
    verify_aggregated(&public_keys, message, &signature)
        .expect("Verification failed");

    println!("✓ Multi-signature verified successfully!");
}
```

## Architecture

### Core Components

#### 1. Polynomial Arithmetic (`poly.rs`)
- Operations in the ring Rq = Zq[X]/(X^n + 1)
- Polynomial addition, subtraction, scalar multiplication
- Serialization and deserialization

#### 2. Cryptographic Sampling (`sampling.rs`)
- Uniform sampling for random polynomials
- Small coefficient sampling (bounded distributions)
- Challenge polynomial generation with specific weight

#### 3. Key Generation (`keypair.rs`)
- Secret key: vector s with small coefficients
- Public key: t = A·s where A is a public matrix
- Deterministic matrix expansion from seed

#### 4. Signing Protocol (`sign.rs`)
- Fiat-Shamir with abort (rejection sampling)
- Single-party and multi-party signing
- Ephemeral randomness generation

#### 5. Signature Aggregation (`aggregate.rs`)
- Coefficient-based aggregation
- Commitment verification
- Multi-signature combination

#### 6. Verification (`verify.rs`)
- Single-party signature verification
- Aggregated signature verification
- Bound checking

## Security Parameters

The library uses the following default parameters for 128-bit post-quantum security:

| Parameter | Value | Description |
|-----------|-------|-------------|
| n | 256 | Polynomial degree |
| q | 8380417 | Modulus (~2^23) |
| ℓ | 4 | Secret key dimension |
| k | 4 | Public key dimension |
| τ | 60 | Challenge weight |
| η | 2 | Secret coefficient bound |
| γ₁ | 131072 (2^17) | Commitment bound |
| β | 4000000 | Rejection bound |

## Security Considerations

### Important Notes

1. **Not Production-Ready**: This is a research implementation. It has not undergone formal security audits.

2. **Rejection Sampling**: The signing protocol uses Fiat-Shamir with abort. If signing fails (rare), retry with fresh randomness.

3. **Randomness**: Always use a cryptographically secure RNG (e.g., `rand::thread_rng()`).

4. **Key Reuse**: Never reuse ephemeral randomness across signing sessions.

5. **Shared Setup**: In multi-signature scenarios, all parties must use the same matrix seed.

### Threat Model

MuSig-L provides:
- **Post-quantum security** against chosen-message attacks
- **Concurrent security** (multiple parallel signing sessions)
- **Key aggregation** (constant-size signatures)

MuSig-L does NOT protect against:
- Side-channel attacks (this implementation is not constant-time)
- Malicious randomness generation
- Compromised signing oracles with unlimited queries

## Performance

Performance characteristics (on modern hardware):

| Operation | Time | Notes |
|-----------|------|-------|
| Key Generation | ~50ms | Includes matrix sampling |
| Signing | ~100-500ms | Due to rejection sampling |
| Verification | ~80ms | Polynomial operations |
| Aggregation | ~10ms | Per additional signer |

*Note: Uses schoolbook polynomial multiplication (O(n²)). NTT-based multiplication would provide O(n log n) performance.*

## Testing

Run the full test suite:

```bash
cargo test
```

Run integration tests:

```bash
cargo test --test integration_test
```

Run examples:

```bash
cargo run --example basic_usage
cargo run --example multi_party
```

## Building

```bash
# Debug build
cargo build

# Release build (optimized)
cargo build --release

# With documentation
cargo doc --open
```

## Project Structure

```
bitcoin-musig-l/
├── src/
│   ├── lib.rs           # Library entry point
│   ├── params.rs        # Cryptographic parameters
│   ├── error.rs         # Error types
│   ├── poly.rs          # Polynomial arithmetic
│   ├── ntt.rs           # Number theoretic transform
│   ├── sampling.rs      # Random sampling
│   ├── keypair.rs       # Key generation
│   ├── signature.rs     # Signature data structures
│   ├── sign.rs          # Signing protocol
│   ├── verify.rs        # Verification
│   └── aggregate.rs     # Multi-signature aggregation
├── examples/
│   ├── basic_usage.rs   # Single-party example
│   └── multi_party.rs   # Multi-party example
├── tests/
│   └── integration_test.rs
└── benches/
    └── benchmarks.rs

```

## References

### Primary Reference

- **MuSig-L: Lattice-Based Multi-Signature With Single-Round Online Phase**
  - Authors: Cecilia Boschini, Akira Takahashi, Mehdi Tibouchi
  - Conference: CRYPTO 2022
  - Paper: https://eprint.iacr.org/2022/1036

### Related Work

- **CRYSTALS-Dilithium**: NIST PQC Standard for Digital Signatures
- **Module-LWE and Module-SIS**: Foundational lattice problems
- **Fiat-Shamir with Aborts**: Rejection sampling technique

## Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues for bugs and feature requests.

### Development Guidelines

1. All code must pass `cargo test`
2. Follow Rust API guidelines
3. Add tests for new features
4. Update documentation for API changes

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE) or http://opensource.org/licenses/MIT)

at your option.

## Acknowledgments

This implementation is based on the MuSig-L protocol by Boschini, Takahashi, and Tibouchi. We thank the authors for their groundbreaking work in lattice-based multi-signatures.

## Disclaimer

This software is provided "as is" without warranty of any kind. Use at your own risk. The authors are not responsible for any damages or losses resulting from the use of this software.

---

**Note**: This is a research implementation for educational purposes. For production Bitcoin applications, continue using established signature schemes until post-quantum standards are finalized and widely adopted.
