use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
pub use getrandom::SysRng;
use hkdf::Hkdf;
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use rand_core::TryRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Infallible-wrapper OS CSPRNG matching `rand_core 0.10` / `hpke 0.15` / `ecdsa 0.17`.
pub fn os_rng() -> rand_core::UnwrapErr<SysRng> {
    rand_core::UnwrapErr(SysRng)
}

/// Generate a fresh random P-256 signing key via `p256::elliptic_curve::Generate`.
pub fn random_signing_key() -> SigningKey {
    <SigningKey as p256::elliptic_curve::Generate>::generate()
}

/// Fill `dest` from the OS CSPRNG, returning an error if entropy is unavailable.
pub fn fill_random(dest: &mut [u8]) -> Result<()> {
    SysRng
        .try_fill_bytes(dest)
        .map_err(|_| anyhow!("OS randomness unavailable"))
}

/// Thin in-place wrapper over `hpke 0.15`'s `single_shot_seal_inout_detached_with_rng`.
#[inline]
pub fn single_shot_seal_in_place_detached<A, Kdf, Kem, R>(
    mode: &hpke::OpModeS<'_, Kem>,
    pk_recip: &Kem::PublicKey,
    info: &[u8],
    buffer: &mut [u8],
    aad: &[u8],
    csprng: &mut R,
) -> std::result::Result<(Kem::EncappedKey, hpke::aead::AeadTag<A>), hpke::HpkeError>
where
    A: hpke::aead::Aead,
    Kdf: hpke::kdf::Kdf,
    Kem: hpke::Kem,
    R: hpke::rand_core::CryptoRng,
{
    hpke::single_shot_seal_inout_detached_with_rng::<A, Kdf, Kem>(
        mode,
        pk_recip,
        info,
        buffer.into(),
        aad,
        csprng,
    )
}

/// Thin in-place wrapper over `hpke 0.15`'s `single_shot_open_inout_detached`.
#[inline]
pub fn single_shot_open_in_place_detached<A, Kdf, Kem>(
    mode: &hpke::OpModeR<'_, Kem>,
    sk_recip: &Kem::PrivateKey,
    encapped_key: &Kem::EncappedKey,
    info: &[u8],
    buffer: &mut [u8],
    aad: &[u8],
    tag: &hpke::aead::AeadTag<A>,
) -> std::result::Result<(), hpke::HpkeError>
where
    A: hpke::aead::Aead,
    Kdf: hpke::kdf::Kdf,
    Kem: hpke::Kem,
{
    hpke::single_shot_open_inout_detached::<A, Kdf, Kem>(
        mode,
        sk_recip,
        encapped_key,
        info,
        buffer.into(),
        aad,
        tag,
    )
}

#[path = "crypto/content.rs"]
mod content;
pub use content::{
    decrypt, encrypt, encrypt_bytes, encrypt_with_cipher, validate_encrypted, CipherSuite,
    Encrypted,
};
pub fn hash(data: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(data.as_ref()))
}
pub fn encode_url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn decode_url(value: &str) -> Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(value)?)
}
pub fn root_key(value: &str) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(STANDARD.decode(value).context("Invalid room key")?);
    ensure!(bytes.len() == 32, "Invalid room key");
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}
pub fn derive(root: &[u8], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(root.len() == 32, "Invalid root key");
    let mut output = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(salt), root)
        .expand(info, output.as_mut())
        .map_err(|_| anyhow!("Key derivation failed"))?;
    Ok(output)
}
pub fn room_key(root: &[u8], room: &str) -> Result<Zeroizing<[u8; 32]>> {
    derive(root, room.as_bytes(), b"KRS-room-content-v1")
}
pub fn access(root: &[u8]) -> Result<String> {
    Ok(hex::encode(
        derive(root, b"KRS-v1", b"membership")?.as_slice(),
    ))
}
pub fn verifying_key(jwk: &Value) -> Result<VerifyingKey> {
    ensure!(
        jwk["kty"] == "EC" && jwk["crv"] == "P-256" && jwk.get("d").is_none(),
        "Invalid public key"
    );
    let x = decode_url(jwk["x"].as_str().context("Invalid x coordinate")?)?;
    let y = decode_url(jwk["y"].as_str().context("Invalid y coordinate")?)?;
    ensure!(
        x.len() == 32 && y.len() == 32,
        "Invalid public key coordinates"
    );
    let mut point = vec![4];
    point.extend(x);
    point.extend(y);
    Ok(VerifyingKey::from_sec1_bytes(&point)?)
}
pub fn publisher(jwk: &Value) -> Result<String> {
    verifying_key(jwk)?;
    Ok(hash(format!(
        "{}.{}",
        jwk["x"].as_str().context("Missing x")?,
        jwk["y"].as_str().context("Missing y")?
    )))
}
/// Verify a P-256 ECDSA signature, preserving WebCrypto interoperability
/// (browser `SubtleCrypto.sign` may emit unnormalized high-S signatures).
/// Native protocol paths requiring non-malleable signatures should use
/// [`verify_canonical`].
pub fn verify(jwk: &Value, data: &[u8], signature: &str) -> Result<()> {
    let key = verifying_key(jwk)?;
    let signature = Signature::from_slice(&decode_url(signature)?)?;
    key.verify(data, &signature)
        .map_err(|_| anyhow!("Invalid signature"))
}
/// Verify a P-256 ECDSA signature requiring canonical base64url encoding and
/// low-S normalization (rejecting malleable high-S signatures).
pub fn verify_canonical(jwk: &Value, data: &[u8], signature: &str) -> Result<()> {
    let key = verifying_key(jwk)?;
    let raw = decode_url(signature)?;
    ensure!(
        raw.len() == 64 && encode_url(&raw) == signature,
        "Noncanonical signature encoding"
    );
    let signature = Signature::from_slice(&raw)?;
    ensure!(
        signature.normalize_s() == signature,
        "Noncanonical high-S signature"
    );
    key.verify(data, &signature)
        .map_err(|_| anyhow!("Invalid signature"))
}
pub fn public_jwk(key: &SigningKey) -> Value {
    let point = key.verifying_key().to_sec1_point(false);
    json!({"kty":"EC","crv":"P-256","x":encode_url(point.x().expect("uncompressed point")),"y":encode_url(point.y().expect("uncompressed point"))})
}
pub fn signing_key(jwk: &Value) -> Result<SigningKey> {
    let raw = Zeroizing::new(decode_url(
        jwk["d"].as_str().context("Missing private key")?,
    )?);
    let key = SigningKey::from_slice(&raw)?;
    let public = public_jwk(&key);
    if jwk.get("x").is_some() && (jwk["x"] != public["x"] || jwk["y"] != public["y"]) {
        bail!("Identity key mismatch");
    }
    Ok(key)
}
pub fn sign(key: &SigningKey, data: &[u8]) -> String {
    let signature: Signature = key.sign(data);
    let signature = signature.normalize_s();
    encode_url(&signature.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P-256 group order n (big-endian).
    const P256_ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];

    fn negate_s_big_endian(low_s: &[u8]) -> [u8; 32] {
        let mut high_s = [0u8; 32];
        let mut borrow = 0u16;
        for idx in (0..32).rev() {
            let n_byte = u16::from(P256_ORDER[idx]);
            let s_byte = u16::from(low_s[idx]) + borrow;
            if n_byte >= s_byte {
                high_s[idx] = (n_byte - s_byte) as u8;
                borrow = 0;
            } else {
                high_s[idx] = (n_byte + 256 - s_byte) as u8;
                borrow = 1;
            }
        }
        assert_eq!(borrow, 0);
        high_s
    }

    #[test]
    fn sign_always_emits_low_s_and_verify_canonical_rejects_high_s() -> Result<()> {
        let key = SigningKey::from_slice(&[0x42; 32])?;
        let jwk = public_jwk(&key);
        for index in 0u8..32 {
            let msg = format!("canonical-low-s-message-{index}");
            let sig_b64 = sign(&key, msg.as_bytes());
            let raw = decode_url(&sig_b64)?;
            assert_eq!(raw.len(), 64);
            let parsed = Signature::from_slice(&raw)?;
            assert_eq!(parsed.normalize_s(), parsed);
            verify(&jwk, msg.as_bytes(), &sig_b64)?;
            verify_canonical(&jwk, msg.as_bytes(), &sig_b64)?;

            let mut malleable = raw.clone();
            malleable[32..64].copy_from_slice(&negate_s_big_endian(&raw[32..64]));
            let high_s_b64 = encode_url(&malleable);
            let high_parsed = Signature::from_slice(&malleable)?;
            assert_ne!(high_parsed.normalize_s(), high_parsed);
            // WebCrypto compatibility path accepts high-S; canonical path rejects it.
            verify(&jwk, msg.as_bytes(), &high_s_b64)?;
            assert!(verify_canonical(&jwk, msg.as_bytes(), &high_s_b64).is_err());
        }
        Ok(())
    }
}
