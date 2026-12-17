use super::*;
use crate::peer_epoch_secret::{
    recipients_digest, EpochSecretDescriptor, EpochSecretScope, EpochSecretSuite, MAX_BUNDLE_BYTES,
    VERSION,
};
use crate::peer_governance::{
    Member, OwnerSignatureMathCache, Policy, PublicKey, Quorums, Role, MAX_MEMBERS,
};
use anyhow::ensure;
use p256::ecdsa::SigningKey;
use std::panic::{catch_unwind, AssertUnwindSafe};

const ORIGINAL_DOMAIN: &str = "kairos-peer-epoch-recipients-v1";

fn key(tag: u16) -> Result<PublicKey> {
    let mut scalar = [0u8; 32];
    scalar[30..].copy_from_slice(&tag.to_be_bytes());
    Ok(PublicKey::from_signing_key(&SigningKey::from_slice(
        &scalar,
    )?))
}
fn policy(count: usize) -> Result<Policy> {
    let mut members = Vec::new();
    for tag in 1..=count {
        let roles = if tag <= 4 {
            vec![Role::Member, Role::Governor]
        } else {
            vec![Role::Member]
        };
        members.push(Member {
            key: key(u16::try_from(tag)?)?,
            roles,
        });
    }
    Policy::new(
        members,
        1,
        Quorums {
            admission: 3,
            roles: 3,
            owner: 3,
            policy: 3,
            release: 3,
        },
    )
}
fn keys(value: &Policy) -> Vec<PublicKey> {
    value
        .members
        .iter()
        .filter(|member| member.has_role(Role::Member))
        .map(|member| member.key.clone())
        .collect()
}
// Original epoch-secret pipeline, without any new codec or digest helper:
// serialize/bound first, then allocate domain || NUL || exact Vec JSON and SHA.
fn original_id(value: &[PublicKey]) -> Result<Digest> {
    let raw = serde_json::to_vec(value)?;
    ensure!(
        raw.len() <= MAX_BUNDLE_BYTES,
        "Epoch secret object exceeds byte limit"
    );
    let mut message = Vec::with_capacity(ORIGINAL_DOMAIN.len() + 1 + raw.len());
    message.extend_from_slice(ORIGINAL_DOMAIN.as_bytes());
    message.push(0);
    message.extend_from_slice(&raw);
    Ok(Digest::hash(message))
}
fn descriptor(value: &Policy) -> Result<EpochSecretDescriptor> {
    let placeholder = Digest::hash(b"synthetic public recipient descriptor fixture");
    Ok(EpochSecretDescriptor {
        version: VERSION,
        scope: EpochSecretScope {
            version: VERSION,
            genesis: placeholder.clone(),
            room: "recipient-id-fixture".into(),
            parent: placeholder.clone(),
            parent_policy: placeholder.clone(),
            next_epoch: 1,
            resulting_policy: value.id()?,
        },
        suite: EpochSecretSuite::P256HkdfSha256Aes128Gcm,
        recipients_digest: original_id(&keys(value))?,
        bindings_digest: placeholder.clone(),
        bundle_digest: placeholder.clone(),
        root_commitment: placeholder,
    })
}

#[test]
fn recipients_id_keeps_original_vec_preimage_and_complete_ordered_identity() -> Result<()> {
    let value = policy(4)?;
    let original = keys(&value);
    let expected = original_id(&original)?;
    assert_eq!(recipients_digest(&value)?, expected);
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    assert_eq!(recipients_digest(&value)?, expected);
    let warm = ID_HASHES.with(std::cell::Cell::get);
    assert_eq!(recipients_digest(&value)?, expected);
    assert_eq!(ID_HASHES.with(std::cell::Cell::get), warm);
    for mutation in 0..4 {
        let mut changed = original.clone();
        match mutation {
            0 => changed[0] = key(99)?,
            1 => changed.swap(0, 1),
            2 => {
                changed.pop();
            }
            _ => changed.push(key(100)?),
        }
        // Ordered pure Vec facts only: swapped/non-policy vectors are not
        // claims of valid public Policy or recipient-count authorization.
        assert_eq!(canonical_object_id(&changed)?, original_id(&changed)?);
        assert_ne!(canonical_object_id(&changed)?, expected);
    }
    assert_eq!(recipients_digest(&value)?, expected);
    Ok(())
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
struct SameJsonRecipients(Vec<PublicKey>);
impl ParticipantCodecValue for SameJsonRecipients {}

#[test]
fn recipients_id_keeps_type_limit_fixed_domain_and_original_byte_refusal() -> Result<()> {
    let value = keys(&policy(4)?);
    let expected = original_id(&value)?;
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    assert_eq!(canonical_object_id(&value)?, expected);
    let before = ID_HASHES.with(std::cell::Cell::get);
    assert_eq!(
        canonical_id(
            &value,
            MAX_BUNDLE_BYTES - 1,
            CanonicalIdDomain::EpochRecipients
        )?,
        expected
    );
    assert_eq!(
        canonical_id(
            &SameJsonRecipients(value.clone()),
            MAX_BUNDLE_BYTES,
            CanonicalIdDomain::EpochRecipients
        )?,
        expected
    );
    assert_eq!(ID_HASHES.with(std::cell::Cell::get), before + 2);
    assert_ne!(
        canonical_id(
            &value,
            MAX_BUNDLE_BYTES,
            CanonicalIdDomain::GovernancePolicy
        )?,
        expected
    );
    assert_eq!(
        canonical_id(&value, 1, CanonicalIdDomain::EpochRecipients)
            .unwrap_err()
            .to_string(),
        "Epoch secret object exceeds byte limit"
    );
    let before = ID_HASHES.with(std::cell::Cell::get);
    assert_eq!(canonical_object_id(&value)?, expected);
    assert_eq!(ID_HASHES.with(std::cell::Cell::get), before);
    let state = owner.state.lock().unwrap();
    let entry = state
        .canonical
        .entries
        .iter()
        .find(|entry| {
            entry.limit == MAX_BUNDLE_BYTES
                && entry.value.downcast_ref::<Vec<PublicKey>>() == Some(&value)
        })
        .unwrap();
    assert!(entry.id_digest.unwrap().domain == CanonicalIdDomain::EpochRecipients);
    Ok(())
}

#[test]
fn warm_recipients_id_keeps_fresh_policy_refusals_and_descriptor_priority() -> Result<()> {
    let value = policy(4)?;
    let mut selected = descriptor(&value)?;
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    // Warm Policy ID alone: a mismatching resulting-policy ID must short-circuit
    // before any recipient-vector entry or its digest is computed.
    value.id()?;
    selected.scope.resulting_policy = Digest::hash(b"other resulting policy");
    let before = ID_HASHES.with(std::cell::Cell::get);
    assert_eq!(
        selected.validate_policy(&value).unwrap_err().to_string(),
        "Epoch secret descriptor differs from the exact resulting-policy recipients"
    );
    assert_eq!(ID_HASHES.with(std::cell::Cell::get), before);
    assert!(!owner
        .state
        .lock()
        .unwrap()
        .canonical
        .entries
        .iter()
        .any(|entry| entry.value.downcast_ref::<Vec<PublicKey>>().is_some()));
    selected.scope.resulting_policy = value.id()?;
    selected.validate_policy(&value)?;
    let mut invalid = value.clone();
    invalid.quorums.release = 0;
    assert_eq!(
        recipients_digest(&invalid).unwrap_err().to_string(),
        "Quorum must satisfy 2q > n+f and q <= n-f"
    );
    assert_eq!(
        selected.validate_policy(&invalid).unwrap_err().to_string(),
        "Quorum must satisfy 2q > n+f and q <= n-f"
    );
    selected.version = 0;
    assert_eq!(
        selected.validate_policy(&invalid).unwrap_err().to_string(),
        "Unsupported epoch secret descriptor version"
    );
    selected.version = VERSION;
    selected.scope.room.clear();
    assert_eq!(
        selected.validate_policy(&invalid).unwrap_err().to_string(),
        "Invalid epoch secret scope version, room, or epoch"
    );
    invalid = value.clone();
    invalid.members[0]
        .roles
        .retain(|role| *role != Role::Member);
    assert_eq!(
        recipients_digest(&invalid).unwrap_err().to_string(),
        "Roles must be unique, ordered, and include member"
    );
    assert_eq!(recipients_digest(&value)?, original_id(&keys(&value))?);
    Ok(())
}

#[test]
fn recipients_id_absent_busy_tls_and_poison_fallback_keep_original_public_result() -> Result<()> {
    let value = policy(4)?;
    let expected = original_id(&keys(&value))?;
    assert_eq!(recipients_digest(&value)?, expected);
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    assert_eq!(recipients_digest(&value)?, expected);
    let before = owner.canonical_snapshot();
    {
        let _held = owner.state.lock().unwrap();
        assert_eq!(recipients_digest(&value)?, expected);
    }
    assert_eq!(owner.canonical_snapshot(), before);
    super::super::ACTIVE.with(|slot| {
        let _held = slot.borrow_mut();
        assert_eq!(recipients_digest(&value).unwrap(), expected);
    });
    assert_eq!(owner.canonical_snapshot(), before);
    let poisoned = catch_unwind(AssertUnwindSafe(|| {
        let _held = owner.state.lock().unwrap();
        panic!("synthetic recipient ID cache poison");
    }));
    assert!(poisoned.is_err());
    assert_eq!(recipients_digest(&value)?, expected);
    let state = owner
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    assert_eq!(state.canonical.snapshot(), before);
    Ok(())
}

#[test]
fn recipients_id_max128_clone_charge_and_invalid_direct_vec_fallback_stay_bounded() -> Result<()> {
    let value = policy(MAX_MEMBERS)?;
    let recipients = keys(&value);
    let raw = serde_json::to_vec(&recipients)?;
    assert_eq!(raw.len(), 69 * MAX_MEMBERS + 1);
    assert_eq!(raw.len(), 8_833);
    assert!(raw.len() < MAX_RECORD_BYTES);
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    assert_eq!(recipients_digest(&value)?, original_id(&recipients)?);
    {
        let state = owner.state.lock().unwrap();
        let entry = state
            .canonical
            .entries
            .iter()
            .find(|entry| {
                entry.limit == MAX_BUNDLE_BYTES
                    && entry.value.downcast_ref::<Vec<PublicKey>>() == Some(&recipients)
            })
            .unwrap();
        let cloned = entry.value.downcast_ref::<Vec<PublicKey>>().unwrap();
        let cloned_heap = cloned.capacity() * size_of::<PublicKey>()
            + cloned.iter().map(|key| key.0.capacity()).sum::<usize>();
        assert!(size_of::<PublicKey>() <= 72);
        assert!(cloned_heap <= 2 * raw.len());
        assert_eq!(
            entry.input_bytes,
            2 * raw.len() + size_of::<Vec<PublicKey>>()
        );
        assert_eq!(entry.bytes.as_ref(), raw);
        assert!(state.canonical.input_bytes <= MAX_INPUT_BYTES);
        assert!(state.canonical.output_bytes <= MAX_OUTPUT_BYTES);
    }
    // These repeated-key vectors are direct pure-helper inputs, not valid
    // public Policy recipients. The larger one exceeds the original 256KiB limit.
    let repeated = vec![recipients[0].clone(); 300];
    assert!(serde_json::to_vec(&repeated)?.len() > MAX_RECORD_BYTES);
    let before = owner.canonical_snapshot();
    let hashes = ID_HASHES.with(std::cell::Cell::get);
    assert_eq!(canonical_object_id(&repeated)?, original_id(&repeated)?);
    assert_eq!(canonical_object_id(&repeated)?, original_id(&repeated)?);
    assert_eq!(ID_HASHES.with(std::cell::Cell::get), hashes + 2);
    assert_eq!(owner.canonical_snapshot(), before);
    let oversized = vec![recipients[0].clone(); 3_800];
    assert!(serde_json::to_vec(&oversized)?.len() > MAX_BUNDLE_BYTES);
    assert_eq!(
        canonical_object_id(&oversized).unwrap_err().to_string(),
        "Epoch secret object exceeds byte limit"
    );
    let mut invalid = value.clone();
    invalid.members.push(invalid.members[0].clone());
    assert_eq!(
        recipients_digest(&invalid).unwrap_err().to_string(),
        "Use 1 to 128 admitted members"
    );
    Ok(())
}
