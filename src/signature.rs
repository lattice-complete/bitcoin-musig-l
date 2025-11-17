//! Signature data structures for MuSig-L.

use crate::error::{Error, Result};
use crate::params::{L, N, SIGNATURE_SIZE};
use crate::poly::{Poly, PolyVec};

/// A MuSig-L signature
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// Response vector z
    pub(crate) z: PolyVec,
    /// Challenge polynomial c
    pub(crate) c: Poly,
    /// Random salt for binding
    pub(crate) salt: [u8; 32],
}

impl Signature {
    /// Create a new signature
    pub fn new(z: PolyVec, c: Poly, salt: [u8; 32]) -> Self {
        Self { z, c, salt }
    }

    /// Serialize signature to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(SIGNATURE_SIZE);

        // Serialize z
        bytes.extend_from_slice(&self.z.to_bytes());

        // Serialize c
        bytes.extend_from_slice(&self.c.to_bytes());

        // Add salt
        bytes.extend_from_slice(&self.salt);

        bytes
    }

    /// Deserialize signature from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < L * N * 3 + N * 3 + 32 {
            return Err(Error::DeserializationError);
        }

        let mut offset = 0;

        // Deserialize z
        let z_len = L * N * 3;
        let z = PolyVec::from_bytes(&bytes[offset..offset + z_len], L)
            .ok_or(Error::DeserializationError)?;
        offset += z_len;

        // Deserialize c
        let c_len = N * 3;
        let c = Poly::from_bytes(&bytes[offset..offset + c_len])
            .ok_or(Error::DeserializationError)?;
        offset += c_len;

        // Deserialize salt
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&bytes[offset..offset + 32]);

        Ok(Self { z, c, salt })
    }

    /// Verify signature bounds (part of verification)
    pub fn verify_bounds(&self, bound: i32) -> bool {
        self.z.check_bound(bound)
    }
}

/// Partial signature from a single signer (used in aggregation)
#[derive(Clone, Debug)]
pub struct PartialSignature {
    /// Signer's index
    pub signer_index: usize,
    /// Response vector z_i
    pub z: PolyVec,
    /// Commitment to randomness
    pub commitment: Commitment,
}

/// Commitment to signing randomness (used in multi-signature protocol)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commitment {
    /// Commitment value w = A·y
    pub(crate) w: PolyVec,
    /// Commitment hash
    pub(crate) hash: [u8; 32],
}

impl Commitment {
    /// Create a new commitment
    pub fn new(w: PolyVec) -> Self {
        use sha3::{Digest, Sha3_256};

        let w_bytes = w.to_bytes();
        let mut hasher = Sha3_256::new();
        hasher.update(&w_bytes);
        let hash = hasher.finalize().into();

        Self { w, hash }
    }

    /// Get the commitment hash
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.w.to_bytes());
        bytes.extend_from_slice(&self.hash);
        bytes
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8], vec_len: usize) -> Result<Self> {
        use crate::params::K;

        if bytes.len() < vec_len * N * 3 + 32 {
            return Err(Error::DeserializationError);
        }

        let w = PolyVec::from_bytes(&bytes[0..vec_len * N * 3], vec_len)
            .ok_or(Error::DeserializationError)?;

        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[vec_len * N * 3..vec_len * N * 3 + 32]);

        // Verify hash matches
        let computed_commitment = Commitment::new(w);
        if computed_commitment.hash != hash {
            return Err(Error::InvalidCommitment);
        }

        Ok(computed_commitment)
    }
}

impl PartialSignature {
    /// Create a new partial signature
    pub fn new(signer_index: usize, z: PolyVec, commitment: Commitment) -> Self {
        Self {
            signer_index,
            z,
            commitment,
        }
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(self.signer_index as u32).to_le_bytes());
        bytes.extend_from_slice(&self.z.to_bytes());
        bytes.extend_from_slice(&self.commitment.to_bytes());
        bytes
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        use crate::params::K;

        if bytes.len() < 4 + L * N * 3 + K * N * 3 + 32 {
            return Err(Error::DeserializationError);
        }

        let mut offset = 0;

        // Read signer index
        let mut idx_bytes = [0u8; 4];
        idx_bytes.copy_from_slice(&bytes[offset..offset + 4]);
        let signer_index = u32::from_le_bytes(idx_bytes) as usize;
        offset += 4;

        // Read z
        let z = PolyVec::from_bytes(&bytes[offset..offset + L * N * 3], L)
            .ok_or(Error::DeserializationError)?;
        offset += L * N * 3;

        // Read commitment
        let commitment = Commitment::from_bytes(&bytes[offset..], K)?;

        Ok(Self {
            signer_index,
            z,
            commitment,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poly::PolyVec;

    #[test]
    fn test_signature_serialization() {
        let z = PolyVec::zero(L);
        let c = Poly::zero();
        let salt = [42u8; 32];

        let sig = Signature::new(z, c, salt);
        let bytes = sig.to_bytes();
        let decoded = Signature::from_bytes(&bytes).unwrap();

        assert_eq!(sig, decoded);
    }

    #[test]
    fn test_commitment_hash() {
        let w = PolyVec::zero(crate::params::K);
        let c1 = Commitment::new(w.clone());
        let c2 = Commitment::new(w);

        assert_eq!(c1.hash, c2.hash);
    }

    #[test]
    fn test_partial_signature_serialization() {
        use crate::params::K;

        let z = PolyVec::zero(L);
        let w = PolyVec::zero(K);
        let commitment = Commitment::new(w);

        let partial = PartialSignature::new(5, z, commitment);
        let bytes = partial.to_bytes();
        let decoded = PartialSignature::from_bytes(&bytes).unwrap();

        assert_eq!(partial.signer_index, decoded.signer_index);
    }
}
