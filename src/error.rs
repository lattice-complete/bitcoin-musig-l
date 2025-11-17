//! Error types for the Bitcoin-Musig-L library.

use core::fmt;

/// Result type alias for Bitcoin-Musig-L operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors that can occur in Bitcoin-Musig-L operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Invalid signature
    InvalidSignature,

    /// Invalid public key
    InvalidPublicKey,

    /// Invalid secret key
    InvalidSecretKey,

    /// Signature verification failed
    VerificationFailed,

    /// Invalid aggregation
    InvalidAggregation,

    /// Insufficient signers
    InsufficientSigners,

    /// Duplicate signer
    DuplicateSigner,

    /// Invalid commitment
    InvalidCommitment,

    /// Rejection during sampling (for Fiat-Shamir with abort)
    SamplingRejection,

    /// Invalid parameters
    InvalidParameters,

    /// Serialization error
    SerializationError,

    /// Deserialization error
    DeserializationError,

    /// Invalid message length
    InvalidMessageLength,

    /// Cryptographic operation failed
    CryptoError(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidSignature => write!(f, "Invalid signature"),
            Error::InvalidPublicKey => write!(f, "Invalid public key"),
            Error::InvalidSecretKey => write!(f, "Invalid secret key"),
            Error::VerificationFailed => write!(f, "Signature verification failed"),
            Error::InvalidAggregation => write!(f, "Invalid aggregation"),
            Error::InsufficientSigners => write!(f, "Insufficient signers"),
            Error::DuplicateSigner => write!(f, "Duplicate signer detected"),
            Error::InvalidCommitment => write!(f, "Invalid commitment"),
            Error::SamplingRejection => write!(f, "Sampling rejected (retry needed)"),
            Error::InvalidParameters => write!(f, "Invalid parameters"),
            Error::SerializationError => write!(f, "Serialization error"),
            Error::DeserializationError => write!(f, "Deserialization error"),
            Error::InvalidMessageLength => write!(f, "Invalid message length"),
            Error::CryptoError(msg) => write!(f, "Cryptographic error: {}", msg),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}
