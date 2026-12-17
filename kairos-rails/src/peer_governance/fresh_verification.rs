//! Fresh P-256/SHA-256 signature verification through the existing vendored
//! OpenSSL dependency. Callers retain their original canonical decoding,
//! serialization and current/physical authority checks. Outside a synchronous
//! Native owner scope, every equation is computed afresh. Inside one, only exact
//! successful signature, typed public-point and fixed canonical-encoding facts
//! can be reused; never authority or a successful current-validation assertion.
use anyhow::{ensure, Context, Result};
use hpke::{kem::DhP256HkdfSha256, Deserializable, Kem};
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcKey, EcPoint},
    ecdsa::EcdsaSig,
    nid::Nid,
};
use p256::ecdsa::{Signature as EcdsaSignature, VerifyingKey};
use sha2::{Digest, Sha256};

mod cache;
pub(crate) use cache::OwnerSignatureMathCache;
pub(crate) use cache::{
    admission_canonical_bytes, canonical_object_id, delegation_canonical_bytes,
    epoch_binding_canonical_bytes, governance_policy_canonical_bytes, participant_canonical_bytes,
    CanonicalIdDomain, CanonicalIdValue, ParticipantCodecValue,
};

/// Decode the original SEC1 point afresh outside an owner or on any cache miss.
/// Inside one, only a successful exact compressed public-point fact is reused.
/// This does not validate caller text grammar or confer current authority.
pub(crate) fn decode_p256_public_point(encoding: &[u8]) -> Result<VerifyingKey> {
    if let Some(verifier) = cache::public_point(encoding) {
        return Ok(verifier);
    }
    #[cfg(test)]
    cache::record_fresh_point_parse();
    let verifier = VerifyingKey::from_sec1_bytes(encoding)?;
    cache::retain_public_point(encoding, &verifier);
    Ok(verifier)
}

/// Decode the same stock HPKE P-256 PublicKey type. Only successful exact
/// canonical uncompressed points may be reused inside the actual owner scope.
/// The caller still checks original text grammar and canonical re-encoding;
/// this fact conveys no device possession, authority, validity time or permit.
pub(crate) fn decode_hpke_p256_delivery_point(
    encoding: &[u8],
) -> Result<<DhP256HkdfSha256 as Kem>::PublicKey> {
    if let Some(point) = cache::delivery_point(encoding) {
        return Ok(point);
    }
    #[cfg(test)]
    cache::record_fresh_delivery_point_parse();
    let point = <DhP256HkdfSha256 as Kem>::PublicKey::from_bytes(encoding)?;
    cache::retain_delivery_point(encoding, &point);
    Ok(point)
}

/// Unit success proves this mathematical signature only; it is not a reusable
/// current authority or admission token. Original caller canonical parsers must
/// still validate their public key/signature encodings at every boundary.
pub(crate) fn verify_fresh_p256(
    key: &VerifyingKey,
    signature: &EcdsaSignature,
    message: &[u8],
) -> Result<()> {
    // OpenSSL accepts mathematically valid high-S ECDSA too. Retain the
    // protocol's stronger low-S restriction instead of silently normalizing.
    ensure!(
        signature.normalize_s() == *signature,
        "Use a canonical low-S signature"
    );
    let encoded_cache_key = key.to_sec1_point(true);
    let raw_cache_signature = signature.to_bytes();
    if cache::contains(encoded_cache_key.as_bytes(), &raw_cache_signature, message) {
        return Ok(());
    }
    #[cfg(test)]
    cache::record_fresh_run();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut context = BigNumContext::new()?;
    // The existing Rust decoder has already checked the curve point and exact
    // compressed grammar. Transfer its complete public affine point, avoiding
    // an additional compressed-point square root inside the second backend.
    let encoded = key.to_sec1_point(false);
    let point = EcPoint::from_bytes(&group, encoded.as_bytes(), &mut context)?;
    let public = EcKey::from_public_key(&group, &point)?;
    public.check_key()?;
    let scalars = signature.to_bytes();
    let actual = EcdsaSig::from_private_components(
        BigNum::from_slice(&scalars[..32])?,
        BigNum::from_slice(&scalars[32..])?,
    )?;
    // RustCrypto's P-256 Verifier hashes the message with SHA-256 once. The
    // OpenSSL low-level verifier expects that prehash, not the original bytes.
    let digest = Sha256::digest(message);
    let valid = actual
        .verify(&digest[..], &public)
        .context("Fresh P-256 mathematical verification failed")?;
    ensure!(valid, "Invalid fresh P-256 signature");
    // No negative/provider error is retained. Equality is full public key,
    // original low-S signature and complete original message, including domain.
    cache::retain_success(encoded_cache_key.as_bytes(), &raw_cache_signature, message);
    Ok(())
}

#[cfg(test)]
mod tests;
