use super::super::verify_fresh_p256;
use super::*;
use crate::peer_governance::{PublicKey, Signature};
use anyhow::Result;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{signature::Signer, Signature as EcdsaSignature, SigningKey};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn signed(signer: &SigningKey, message: &[u8]) -> EcdsaSignature {
    let signature: EcdsaSignature = signer.sign(message);
    signature.normalize_s()
}
fn canonical(key: &PublicKey, signature: &Signature, message: &[u8]) -> Result<()> {
    let key = key.canonical_verifying_key()?;
    let signature = signature.canonical_ecdsa_signature()?;
    verify_fresh_p256(&key, &signature, message)
}

#[test]
fn owner_cache_exact_equation_hits_never_accept_changed_key_signature_domain_or_high_s(
) -> Result<()> {
    let cache = OwnerSignatureMathCache::default();
    let _scope = cache.enter();
    let signer = SigningKey::from_slice(&[7; 32])?;
    let message = b"original-native-domain\0complete original signed bytes";
    let signature = signed(&signer, message);
    let verifier = signer.verifying_key();
    let before = fresh_runs();
    verify_fresh_p256(verifier, &signature, message)?;
    verify_fresh_p256(verifier, &signature, message)?;
    assert_eq!(fresh_runs(), before + 1);
    assert_eq!(cache.snapshot().0, 1);
    assert_eq!(cache.snapshot().2, 1);
    let wrong = SigningKey::from_slice(&[9; 32])?;
    assert!(verify_fresh_p256(wrong.verifying_key(), &signature, message).is_err());
    assert!(verify_fresh_p256(
        verifier,
        &signature,
        b"other-native-domain\0complete original signed bytes"
    )
    .is_err());
    assert!(verify_fresh_p256(verifier, &signed(&signer, b"other signed bytes"), message).is_err());
    // The same mathematically valid equation with high-S remains refused even
    // after the canonical low-S equation was successfully retained.
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)?;
    let mut context = openssl::bn::BigNumContext::new()?;
    let mut order = openssl::bn::BigNum::new()?;
    group.order(&mut order, &mut context)?;
    let raw = signature.to_bytes();
    let low = openssl::bn::BigNum::from_slice(&raw[32..])?;
    let mut high = openssl::bn::BigNum::new()?;
    high.checked_sub(&order, &low)?;
    let mut high_bytes = raw.to_vec();
    high_bytes[32..].copy_from_slice(&high.to_vec_padded(32)?);
    let high = EcdsaSignature::from_slice(&high_bytes)?;
    assert!(verify_fresh_p256(verifier, &high, message).is_err());
    assert_eq!(cache.snapshot().0, 1);
    verify_fresh_p256(verifier, &signature, message)?;
    assert_eq!(cache.snapshot().2, 2);
    Ok(())
}

#[test]
fn owner_cache_hit_still_requires_canonical_key_and_signature_decoding() -> Result<()> {
    let cache = OwnerSignatureMathCache::default();
    let _scope = cache.enter();
    let signer = SigningKey::from_slice(&[7; 32])?;
    let message = b"canonical-native-domain\0canonical-boundary";
    let key = PublicKey::from_signing_key(&signer);
    let signature = Signature::parse(URL_SAFE_NO_PAD.encode(signed(&signer, message).to_bytes()))?;
    canonical(&key, &signature, message)?;
    canonical(&key, &signature, message)?;
    let hits = cache.snapshot().2;
    for raw in [
        key.as_str().to_uppercase(),
        hex::encode(signer.verifying_key().to_sec1_point(false).as_bytes()),
        format!("{}00", key.as_str()),
    ] {
        assert!(canonical(&PublicKey(raw), &signature, message).is_err());
    }
    for raw in [
        format!("{}==", signature.as_str()),
        signature.as_str()[..85].to_owned(),
        URL_SAFE_NO_PAD.encode([0_u8; 64]),
    ] {
        assert!(canonical(&key, &Signature(raw), message).is_err());
    }
    assert_eq!(cache.snapshot().2, hits);
    assert_eq!(cache.snapshot().0, 1);
    Ok(())
}

#[test]
fn owner_cache_retention_is_bounded_by_entries_bytes_and_individual_message_size() -> Result<()> {
    let signer = SigningKey::from_slice(&[7; 32])?;
    let verifier = signer.verifying_key();
    let cache = OwnerSignatureMathCache::default();
    let _scope = cache.enter();
    for index in 0..MAX_ENTRIES + 2 {
        let message = format!("bounded native signature {index}").into_bytes();
        verify_fresh_p256(verifier, &signed(&signer, &message), &message)?;
    }
    assert_eq!(cache.snapshot().0, MAX_ENTRIES);
    assert!(cache.snapshot().1 <= MAX_RETAINED_BYTES);
    let before = fresh_runs();
    let message = b"bounded native signature 0";
    verify_fresh_p256(verifier, &signed(&signer, message), message)?;
    assert_eq!(
        fresh_runs(),
        before + 1,
        "evicted entries must use real verification"
    );
    let byte_cache = OwnerSignatureMathCache::default();
    let _byte_scope = byte_cache.enter();
    for index in 0_u8..40 {
        let message = vec![index; MAX_MESSAGE_BYTES];
        verify_fresh_p256(verifier, &signed(&signer, &message), &message)?;
        assert!(byte_cache.snapshot().1 <= MAX_RETAINED_BYTES);
        assert!(byte_cache.snapshot().0 <= MAX_ENTRIES);
    }
    let retained = byte_cache.snapshot();
    let message = vec![0xa7; MAX_MESSAGE_BYTES + 1];
    let signature = signed(&signer, &message);
    let before = fresh_runs();
    verify_fresh_p256(verifier, &signature, &message)?;
    verify_fresh_p256(verifier, &signature, &message)?;
    assert_eq!(fresh_runs(), before + 2);
    assert_eq!(byte_cache.snapshot(), retained);
    Ok(())
}

#[test]
fn owner_cache_nested_owner_scope_restores_on_error_and_unwind_and_never_leaks_to_other_threads(
) -> Result<()> {
    fn require_send<T: Send>() {}
    require_send::<OwnerSignatureMathCache>();
    let a = OwnerSignatureMathCache::default();
    let b = OwnerSignatureMathCache::default();
    let signer = SigningKey::from_slice(&[7; 32])?;
    let message = b"nested exact signature";
    let signature = signed(&signer, message);
    let before = fresh_runs();
    {
        let _a = a.enter();
        verify_fresh_p256(signer.verifying_key(), &signature, message)?;
        let denied = (|| -> Result<()> {
            let _b = b.enter();
            verify_fresh_p256(signer.verifying_key(), &signature, message)?;
            verify_fresh_p256(signer.verifying_key(), &signature, b"invalid nested bytes")
        })();
        assert!(denied.is_err());
        verify_fresh_p256(signer.verifying_key(), &signature, message)?;
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let _b = b.enter();
            verify_fresh_p256(signer.verifying_key(), &signature, message).unwrap();
            panic!("synthetic scope unwind");
        }));
        assert!(panicked.is_err());
        verify_fresh_p256(signer.verifying_key(), &signature, message)?;
        assert_eq!(a.snapshot().0, 1);
        assert_eq!(b.snapshot().0, 1);
        assert_eq!(a.snapshot().2, 2);
        assert_eq!(b.snapshot().2, 1);
        let child = std::thread::spawn(move || -> Result<u64> {
            assert!(active().is_none());
            let signer = SigningKey::from_slice(&[7; 32])?;
            let before = fresh_runs();
            verify_fresh_p256(signer.verifying_key(), &signature, message)?;
            Ok(fresh_runs() - before)
        });
        assert_eq!(child.join().unwrap()?, 1);
    }
    assert!(active().is_none());
    verify_fresh_p256(signer.verifying_key(), &signed(&signer, message), message)?;
    assert_eq!(fresh_runs(), before + 4);
    Ok(())
}

#[test]
fn owner_cache_busy_and_poisoned_storage_use_fresh_math_and_keep_invalid_inputs_denied(
) -> Result<()> {
    let cache = OwnerSignatureMathCache::default();
    let _scope = cache.enter();
    let signer = SigningKey::from_slice(&[7; 32])?;
    let message = b"busy-cache exact signature";
    let signature = signed(&signer, message);
    verify_fresh_p256(signer.verifying_key(), &signature, message)?;
    {
        let _held = cache.state.lock().unwrap();
        let before = fresh_runs();
        verify_fresh_p256(signer.verifying_key(), &signature, message)?;
        assert!(
            verify_fresh_p256(signer.verifying_key(), &signature, b"invalid busy message").is_err()
        );
        assert_eq!(fresh_runs(), before + 2);
    }
    let poisoned = catch_unwind(AssertUnwindSafe(|| {
        let _held = cache.state.lock().unwrap();
        panic!("synthetic cache poison");
    }));
    assert!(poisoned.is_err());
    let before = fresh_runs();
    verify_fresh_p256(signer.verifying_key(), &signature, message)?;
    assert!(verify_fresh_p256(
        signer.verifying_key(),
        &signature,
        b"invalid poisoned message"
    )
    .is_err());
    assert_eq!(fresh_runs(), before + 2);
    Ok(())
}
