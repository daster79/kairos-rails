//! Validated interchange of the public P-256 signing point between identity encodings.

use crate::peer_governance::PublicKey;
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::VerifyingKey;

/// A validated public signing point with two canonical wire representations.
#[derive(Clone, Debug)]
pub struct PublicIdentity {
    key: VerifyingKey,
}

impl PublicIdentity {
    /// Import the Rust governance representation: lowercase hexadecimal compressed SEC1.
    pub fn from_rust_public_key(value: &str) -> Result<Self> {
        ensure!(
            value.len() == 66,
            "Expected canonical compressed P-256 public key in lowercase hexadecimal"
        );
        let public_key = PublicKey::parse(value)?;
        Ok(Self {
            key: public_key.canonical_verifying_key()?,
        })
    }

    /// Import the Java/TypeScript v2 representation: unpadded base64url uncompressed SEC1.
    pub fn from_v2_public_key_id(value: &str) -> Result<Self> {
        ensure!(
            value.len() == 87,
            "Expected canonical 65-byte P-256 publicKeyId in unpadded base64url"
        );
        let bytes = URL_SAFE_NO_PAD.decode(value)?;
        ensure!(
            bytes.len() == 65 && bytes[0] == 0x04,
            "Expected uncompressed P-256 SEC1 point"
        );
        let identity = Self {
            key: VerifyingKey::from_sec1_bytes(&bytes)?,
        };
        ensure!(
            identity.to_v2_public_key_id() == value,
            "Noncanonical uncompressed P-256 publicKeyId"
        );
        Ok(identity)
    }

    /// Export the canonical Rust governance key.
    pub fn to_rust_public_key(&self) -> String {
        hex::encode(self.key.to_sec1_point(true).as_bytes())
    }

    /// Export the canonical Java/TypeScript v2 publicKeyId.
    pub fn to_v2_public_key_id(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.key.to_sec1_point(false).as_bytes())
    }

    /// The validated key for signature verification against the original message.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.key
    }
}
