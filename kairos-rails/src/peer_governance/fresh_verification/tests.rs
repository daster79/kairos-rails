//! Differential public cryptographic inputs only. The existing canonical
//! decoders run afresh for each backend; no result grants current authority.
use super::*;
use crate::peer_governance::{PublicKey, Signature};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    SigningKey,
};
use serde_json::{json, Value};
use std::time::Instant;

fn vectors() -> Result<Value> {
    Ok(serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/participant-transcript-vectors.json"
    )))?)
}
fn field<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    let mut selected = value;
    for name in path {
        selected = &selected[*name];
    }
    selected
        .as_str()
        .expect("Independent public transcript field")
}
fn canonical_result(
    key: &PublicKey,
    signature: &Signature,
    message: &[u8],
    accelerated: bool,
) -> bool {
    let checked = (|| -> Result<()> {
        let key = key.canonical_verifying_key()?;
        let signature = signature.canonical_ecdsa_signature()?;
        if accelerated {
            verify_fresh_p256(&key, &signature, message)
        } else {
            key.verify(message, &signature).map_err(anyhow::Error::from)
        }
    })();
    checked.is_ok()
}
fn assert_parity(key: &PublicKey, signature: &Signature, message: &[u8], valid: bool) {
    assert_eq!(canonical_result(key, signature, message, false), valid);
    assert_eq!(canonical_result(key, signature, message, true), valid);
}

#[test]
fn fresh_backend_verifies_independent_python_transcript_and_rejects_wrong_key_or_exact_bytes(
) -> Result<()> {
    let v = vectors()?;
    let key = PublicKey::parse(field(&v, &["scope", "issuer"]))?;
    let wrong = PublicKey::parse(field(&v, &["scope", "chat_key"]))?;
    let signature = Signature::parse(field(&v, &["certificate", "signature"]))?;
    let message = hex::decode(field(&v, &["certificate_canonical_hex"]))?;
    assert_parity(&key, &signature, &message, true);
    assert_parity(&wrong, &signature, &message, false);
    for index in [0, message.len() - 1] {
        let mut changed = message.clone();
        changed[index] ^= 1;
        assert_parity(&key, &signature, &changed, false);
    }
    let mut appended = message.clone();
    appended.push(0);
    assert_parity(&key, &signature, &appended, false);
    Ok(())
}

#[test]
fn fresh_backend_matches_rustcrypto_on_empty_binary_utf8_and_sha256_block_boundaries() -> Result<()>
{
    for seed in 1_u8..=8 {
        let signer = SigningKey::from_slice(&[seed; 32])?;
        let key = PublicKey::from_signing_key(&signer);
        for length in [0, 1, 55, 56, 63, 64, 65, 255, 1024, 8192] {
            let mut message: Vec<u8> = (0..length)
                .map(|index| (index as u8).wrapping_mul(seed))
                .collect();
            let raw: EcdsaSignature = signer.sign(&message);
            let raw = raw.normalize_s();
            let signature = Signature::parse(URL_SAFE_NO_PAD.encode(raw.to_bytes()))?;
            assert_parity(&key, &signature, &message, true);
            message.push(0xff);
            assert_parity(&key, &signature, &message, false);
        }
        let message = "Timē · mȳra · 你好 · \\0 · ownership".as_bytes();
        let raw: EcdsaSignature = signer.sign(message);
        let signature = Signature::parse(URL_SAFE_NO_PAD.encode(raw.normalize_s().to_bytes()))?;
        assert_parity(&key, &signature, message, true);
    }
    Ok(())
}

#[test]
fn fresh_backend_canonical_boundary_refuses_alias_and_invalid_point_keys_even_for_raw_wrappers(
) -> Result<()> {
    let v = vectors()?;
    let raw = field(&v, &["scope", "issuer"]);
    let original = PublicKey::parse(raw)?;
    let signature = Signature::parse(field(&v, &["certificate", "signature"]))?;
    let message = hex::decode(field(&v, &["certificate_canonical_hex"]))?;
    let uncompressed = original.canonical_verifying_key()?.to_sec1_point(false);
    for invalid in [
        String::new(),
        raw.to_uppercase(),
        hex::encode(uncompressed.as_bytes()),
        "00".to_owned(),
        format!("02{}", "ff".repeat(32)),
        format!("{raw}00"),
        raw[2..].to_owned(),
        format!("0g{}", &raw[2..]),
    ] {
        assert!(PublicKey::parse(invalid.clone()).is_err());
        assert_parity(&PublicKey(invalid), &signature, &message, false);
    }
    Ok(())
}

#[test]
fn fresh_backend_canonical_boundary_refuses_signature_scalars_padding_and_aliases() -> Result<()> {
    let v = vectors()?;
    let key = PublicKey::parse(field(&v, &["scope", "issuer"]))?;
    let raw = field(&v, &["certificate", "signature"]);
    let message = hex::decode(field(&v, &["certificate_canonical_hex"]))?;
    let signature = URL_SAFE_NO_PAD.decode(raw)?;
    let mut zero_r = signature.clone();
    zero_r[..32].fill(0);
    let mut zero_s = signature.clone();
    zero_s[32..].fill(0);
    let mut order_r = signature.clone();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut order = BigNum::new()?;
    let mut context = BigNumContext::new()?;
    group.order(&mut order, &mut context)?;
    order_r[..32].copy_from_slice(&order.to_vec_padded(32)?);
    let mut alias = raw.as_bytes().to_vec();
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let index = ALPHABET.iter().position(|item| *item == alias[85]).unwrap();
    assert_eq!(index & 15, 0);
    alias[85] = ALPHABET[index | 1];
    for invalid in [
        String::new(),
        format!("{raw}=="),
        raw[..85].to_owned(),
        URL_SAFE_NO_PAD.encode(zero_r),
        URL_SAFE_NO_PAD.encode(zero_s),
        URL_SAFE_NO_PAD.encode(order_r),
        URL_SAFE_NO_PAD.encode([0; 64]),
        String::from_utf8(alias)?,
    ] {
        assert!(Signature::parse(invalid.clone()).is_err());
        assert_parity(&key, &Signature(invalid), &message, false);
    }
    Ok(())
}

#[test]
fn fresh_backend_refuses_mathematically_valid_high_s_instead_of_normalizing_it() -> Result<()> {
    let v = vectors()?;
    let key = PublicKey::parse(field(&v, &["scope", "issuer"]))?;
    let message = hex::decode(field(&v, &["certificate_canonical_hex"]))?;
    let mut raw = URL_SAFE_NO_PAD.decode(field(&v, &["certificate", "signature"]))?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut order = BigNum::new()?;
    let mut context = BigNumContext::new()?;
    group.order(&mut order, &mut context)?;
    let low_s = BigNum::from_slice(&raw[32..])?;
    let mut high_s = BigNum::new()?;
    high_s.checked_sub(&order, &low_s)?;
    raw[32..].copy_from_slice(&high_s.to_vec_padded(32)?);
    let high = EcdsaSignature::from_slice(&raw)?;
    let verifier = key.canonical_verifying_key()?;
    verifier.verify(&message, &high)?;
    assert!(verify_fresh_p256(&verifier, &high, &message).is_err());
    assert_parity(
        &key,
        &Signature(URL_SAFE_NO_PAD.encode(raw)),
        &message,
        false,
    );
    Ok(())
}

#[test]
fn fresh_backend_matches_invalid_signature_mutations_and_does_not_reuse_a_previous_success(
) -> Result<()> {
    let v = vectors()?;
    let key = PublicKey::parse(field(&v, &["scope", "issuer"]))?;
    let signature = Signature::parse(field(&v, &["certificate", "signature"]))?;
    let message = hex::decode(field(&v, &["certificate_canonical_hex"]))?;
    let bytes = URL_SAFE_NO_PAD.decode(signature.as_str())?;
    for index in [0, 1, 15, 31, 32, 63] {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        assert_parity(
            &key,
            &Signature(URL_SAFE_NO_PAD.encode(changed)),
            &message,
            false,
        );
    }
    assert_parity(&key, &signature, &message, true);
    assert_parity(&key, &signature, b"a later unrelated domain/message", false);
    assert_parity(&key, &signature, &message, true);
    Ok(())
}

#[test]
#[ignore = "Root-only isolated comparative benchmark; run --ignored --nocapture --test-threads=1, no performance claim until measured"]
fn root_compare_fresh_canonical_p256_backends_without_key_or_result_cache() -> Result<()> {
    let v = vectors()?;
    let key = PublicKey::parse(field(&v, &["scope", "issuer"]))?;
    let signature = Signature::parse(field(&v, &["certificate", "signature"]))?;
    let message = hex::decode(field(&v, &["certificate_canonical_hex"]))?;
    for _ in 0..8 {
        assert_parity(&key, &signature, &message, true);
    }
    let mut rust_samples = Vec::new();
    let mut openssl_samples = Vec::new();
    for round in 0..10 {
        // Alternate ordering to avoid making all runs of one backend first.
        for accelerated in if round % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        } {
            let began = Instant::now();
            for _ in 0..64 {
                assert!(canonical_result(
                    std::hint::black_box(&key),
                    std::hint::black_box(&signature),
                    std::hint::black_box(&message),
                    accelerated
                ));
            }
            let elapsed = u64::try_from(began.elapsed().as_nanos())?;
            if accelerated {
                openssl_samples.push(elapsed);
            } else {
                rust_samples.push(elapsed);
            }
        }
    }
    println!(
        "{}",
        json!({"version":1,"scope":"fresh_canonical_public_P256_SHA256_signature_microbenchmark",
        "same_process":true,"paired_rounds":10,"verifications_per_round":64,
        "warmup_per_backend":8,"fresh_key_and_signature_decodes_each_verification":true,
        "fresh_openssl_context_each_verification":true,"rustcrypto_wall_nanoseconds":rust_samples,
        "openssl_wall_nanoseconds":openssl_samples,"native_room_latency_tested":false,
        "current_authority_or_resource_contribution_proved":false})
    );
    Ok(())
}
