use super::*;
use crate::peer_epoch_secret::{
    recipients_digest, EpochSecretDescriptor, EpochSecretScope, EpochSecretSuite,
    MAX_BINDING_BYTES, VERSION,
};
use crate::peer_governance::{Member, OwnerSignatureMathCache, Policy, PublicKey, Quorums, Role};
use anyhow::ensure;
use p256::ecdsa::SigningKey;
use std::panic::{catch_unwind, AssertUnwindSafe};

const ERROR: &str = "Epoch secret object exceeds byte limit";
const SCOPE_ERROR: &str = "Invalid epoch secret scope version, room, or epoch";
const DESCRIPTOR_ERROR: &str =
    "Epoch secret descriptor differs from the exact resulting-policy recipients";

fn policy() -> Result<Policy> {
    let mut members = Vec::new();
    for tag in 1..=4 {
        let mut scalar = [0u8; 32];
        scalar[31] = tag;
        members.push(Member {
            key: PublicKey::from_signing_key(&SigningKey::from_slice(&scalar)?),
            roles: vec![Role::Member, Role::Governor],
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
fn scope(policy: &Policy) -> Result<EpochSecretScope> {
    let value = Digest::hash(b"synthetic epoch byte-bound fixture");
    Ok(EpochSecretScope {
        version: VERSION,
        genesis: value.clone(),
        room: "r".repeat(80),
        parent: value.clone(),
        parent_policy: value,
        next_epoch: u64::MAX,
        resulting_policy: policy.id()?,
    })
}
fn descriptor(policy: &Policy) -> Result<EpochSecretDescriptor> {
    let value = Digest::hash(b"synthetic descriptor byte-bound fixture");
    Ok(EpochSecretDescriptor {
        version: VERSION,
        scope: scope(policy)?,
        suite: EpochSecretSuite::P256HkdfSha256Aes128Gcm,
        recipients_digest: recipients_digest(policy)?,
        bindings_digest: value.clone(),
        bundle_digest: value.clone(),
        root_commitment: value,
    })
}
// Independent unchanged bounded pipeline: no new byte-cache helper is used.
fn original<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(
        raw.len() <= MAX_BINDING_BYTES,
        "Epoch secret object exceeds byte limit"
    );
    Ok(raw)
}
fn original_scope_id(value: &EpochSecretScope) -> Result<Digest> {
    let raw = original(value)?;
    let domain = b"kairos-peer-epoch-secret-scope-v1";
    let mut message = Vec::with_capacity(domain.len() + 1 + raw.len());
    message.extend_from_slice(domain);
    message.push(0);
    message.extend_from_slice(&raw);
    Ok(Digest::hash(message))
}
fn scope_heap(value: &EpochSecretScope) -> usize {
    value.room.capacity()
        + value.genesis.0.capacity()
        + value.parent.0.capacity()
        + value.parent_policy.0.capacity()
        + value.resulting_policy.0.capacity()
}
fn descriptor_heap(value: &EpochSecretDescriptor) -> usize {
    scope_heap(&value.scope)
        + value.recipients_digest.0.capacity()
        + value.bindings_digest.0.capacity()
        + value.bundle_digest.0.capacity()
        + value.root_commitment.0.capacity()
}

#[test]
fn epoch_bound_bytes_keep_original_scope_descriptor_and_all_field_identity() -> Result<()> {
    let policy = policy()?;
    let value = scope(&policy)?;
    let declaration = descriptor(&policy)?;
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    for _ in 0..2 {
        assert_eq!(epoch_binding_canonical_bytes(&value)?, original(&value)?);
        assert_eq!(
            epoch_binding_canonical_bytes(&declaration)?,
            original(&declaration)?
        );
    }
    for mutation in 0..7 {
        let mut changed = value.clone();
        match mutation {
            0 => changed.version = 0,
            1 => changed.genesis = Digest::hash(b"different genesis"),
            2 => changed.room.push('x'),
            3 => changed.parent = Digest::hash(b"different parent"),
            4 => changed.parent_policy = Digest::hash(b"different parent policy"),
            5 => changed.next_epoch -= 1,
            _ => changed.resulting_policy = Digest::hash(b"different resulting policy"),
        }
        assert_ne!(original(&changed)?, original(&value)?);
        assert_eq!(
            epoch_binding_canonical_bytes(&changed)?,
            original(&changed)?
        );
    }
    for mutation in 0..6 {
        let mut changed = declaration.clone();
        match mutation {
            0 => changed.version = 0,
            1 => changed.scope.parent = Digest::hash(b"different nested scope"),
            2 => changed.recipients_digest = Digest::hash(b"different recipients"),
            3 => changed.bindings_digest = Digest::hash(b"different bindings"),
            4 => changed.bundle_digest = Digest::hash(b"different bundle"),
            _ => changed.root_commitment = Digest::hash(b"different root commitment"),
        }
        // Suite is a single fixed variant; no alternate declared value exists.
        assert_ne!(original(&changed)?, original(&declaration)?);
        assert_eq!(
            epoch_binding_canonical_bytes(&changed)?,
            original(&changed)?
        );
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
struct SameJsonScope(EpochSecretScope);
impl ParticipantCodecValue for SameJsonScope {}

#[test]
fn epoch_bound_types_limits_owned_bytes_and_original_scope_domain_stay_separate() -> Result<()> {
    let policy = policy()?;
    let value = scope(&policy)?;
    let declaration = descriptor(&policy)?;
    let expected = original(&value)?;
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    let mut bytes = epoch_binding_canonical_bytes(&value)?;
    bytes[0] = b'[';
    assert_eq!(epoch_binding_canonical_bytes(&value)?, expected);
    let before = owner.canonical_snapshot().3;
    assert_eq!(
        epoch_binding_canonical_bytes(&SameJsonScope(value.clone()))?,
        expected
    );
    assert_eq!(
        owner.canonical_snapshot().3,
        before,
        "same JSON cannot bypass type identity"
    );
    assert_eq!(
        canonical_bytes(&value, MAX_BINDING_BYTES - 1, ERROR)?,
        expected
    );
    assert_eq!(
        owner.canonical_snapshot().3,
        before,
        "a different byte limit is a separate fact"
    );
    assert_eq!(
        canonical_bytes(&value, 1, ERROR).unwrap_err().to_string(),
        ERROR
    );
    assert_eq!(
        epoch_binding_canonical_bytes(&declaration)?,
        original(&declaration)?
    );
    assert_eq!(value.id()?, original_scope_id(&value)?);
    assert_ne!(
        value.id()?,
        Digest::hash(&expected),
        "scope IDs retain their domain and NUL prefix"
    );
    let state = owner.state.lock().unwrap();
    assert!(state
        .canonical
        .entries
        .iter()
        .any(|entry| entry.value.downcast_ref::<EpochSecretScope>() == Some(&value)));
    assert!(state
        .canonical
        .entries
        .iter()
        .any(|entry| entry.value.downcast_ref::<EpochSecretDescriptor>() == Some(&declaration)));
    Ok(())
}

#[test]
fn warm_epoch_bound_bytes_preserve_fresh_invalid_fields_and_descriptor_priorities() -> Result<()> {
    let policy = policy()?;
    let value = scope(&policy)?;
    let declaration = descriptor(&policy)?;
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    declaration.validate_policy(&policy)?;
    for mutation in 0..3 {
        let mut invalid = value.clone();
        match mutation {
            0 => invalid.version = 0,
            1 => invalid.room.clear(),
            _ => invalid.next_epoch = 0,
        }
        epoch_binding_canonical_bytes(&invalid)?;
        assert_eq!(invalid.validate().unwrap_err().to_string(), SCOPE_ERROR);
        assert_eq!(invalid.id().unwrap_err().to_string(), SCOPE_ERROR);
    }
    let mut invalid = declaration.clone();
    invalid.version = 0;
    invalid.scope.version = 0;
    epoch_binding_canonical_bytes(&invalid)?;
    assert_eq!(
        invalid.validate_policy(&policy).unwrap_err().to_string(),
        "Unsupported epoch secret descriptor version"
    );
    invalid.version = VERSION;
    epoch_binding_canonical_bytes(&invalid)?;
    assert_eq!(
        invalid.validate_policy(&policy).unwrap_err().to_string(),
        SCOPE_ERROR
    );
    invalid = declaration.clone();
    invalid.scope.resulting_policy = Digest::hash(b"wrong policy");
    epoch_binding_canonical_bytes(&invalid)?;
    assert_eq!(
        invalid.validate_policy(&policy).unwrap_err().to_string(),
        DESCRIPTOR_ERROR
    );
    invalid = declaration.clone();
    invalid.recipients_digest = Digest::hash(b"wrong recipients");
    epoch_binding_canonical_bytes(&invalid)?;
    assert_eq!(
        invalid.validate_policy(&policy).unwrap_err().to_string(),
        DESCRIPTOR_ERROR
    );
    let mut invalid_policy = policy.clone();
    invalid_policy.quorums.release = 0;
    assert_eq!(
        declaration
            .validate_policy(&invalid_policy)
            .unwrap_err()
            .to_string(),
        "Quorum must satisfy 2q > n+f and q <= n-f"
    );
    declaration.validate_policy(&policy)?;
    Ok(())
}

#[test]
fn epoch_bound_bytes_absent_busy_tls_and_poison_fallback_keep_original_results() -> Result<()> {
    let policy = policy()?;
    let value = scope(&policy)?;
    let declaration = descriptor(&policy)?;
    assert_eq!(epoch_binding_canonical_bytes(&value)?, original(&value)?);
    assert_eq!(
        epoch_binding_canonical_bytes(&declaration)?,
        original(&declaration)?
    );
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    value.validate()?;
    declaration.validate_policy(&policy)?;
    let before = owner.canonical_snapshot();
    {
        let _held = owner.state.lock().unwrap();
        value.validate()?;
        declaration.validate_policy(&policy)?;
        assert_eq!(epoch_binding_canonical_bytes(&value)?, original(&value)?);
        assert_eq!(
            epoch_binding_canonical_bytes(&declaration)?,
            original(&declaration)?
        );
    }
    assert_eq!(owner.canonical_snapshot(), before);
    super::super::ACTIVE.with(|slot| {
        let _held = slot.borrow_mut();
        value.validate().unwrap();
        declaration.validate_policy(&policy).unwrap();
        assert_eq!(
            epoch_binding_canonical_bytes(&value).unwrap(),
            original(&value).unwrap()
        );
        assert_eq!(
            epoch_binding_canonical_bytes(&declaration).unwrap(),
            original(&declaration).unwrap()
        );
    });
    assert_eq!(owner.canonical_snapshot(), before);
    let poisoned = catch_unwind(AssertUnwindSafe(|| {
        let _held = owner.state.lock().unwrap();
        panic!("synthetic epoch bound cache poison");
    }));
    assert!(poisoned.is_err());
    value.validate()?;
    declaration.validate_policy(&policy)?;
    assert_eq!(epoch_binding_canonical_bytes(&value)?, original(&value)?);
    assert_eq!(
        epoch_binding_canonical_bytes(&declaration)?,
        original(&declaration)?
    );
    let state = owner
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    assert_eq!(state.canonical.snapshot(), before);
    Ok(())
}

#[test]
fn epoch_bound_maximum_valid_string_heap_charge_and_invalid_direct_bounds_are_original(
) -> Result<()> {
    let policy = policy()?;
    let mut value = scope(&policy)?;
    let mut declaration = descriptor(&policy)?;
    value.room.reserve(32 * 1024);
    declaration.scope.room.reserve(32 * 1024);
    let raw = original(&value)?;
    let descriptor_raw = original(&declaration)?;
    // Static ceilings: Scope=359+ASCII room length+u64 decimal digits;
    // Descriptor=404+Scope with its only31-byte suite variant. These selected
    // valid fixtures use room80 and u64::MAX and reach459/863 respectively.
    assert_eq!(raw.len(), 459);
    assert_eq!(descriptor_raw.len(), 863);
    assert!(descriptor_raw.len() < MAX_BINDING_BYTES && MAX_BINDING_BYTES < MAX_RECORD_BYTES);
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    value.validate()?;
    declaration.validate_policy(&policy)?;
    {
        let state = owner.state.lock().unwrap();
        let scope_entry = state
            .canonical
            .entries
            .iter()
            .find(|entry| {
                entry.limit == MAX_BINDING_BYTES
                    && entry.value.downcast_ref::<EpochSecretScope>() == Some(&value)
            })
            .unwrap();
        let descriptor_entry = state
            .canonical
            .entries
            .iter()
            .find(|entry| {
                entry.limit == MAX_BINDING_BYTES
                    && entry.value.downcast_ref::<EpochSecretDescriptor>() == Some(&declaration)
            })
            .unwrap();
        let cloned_scope = scope_entry
            .value
            .downcast_ref::<EpochSecretScope>()
            .unwrap();
        let cloned_descriptor = descriptor_entry
            .value
            .downcast_ref::<EpochSecretDescriptor>()
            .unwrap();
        assert!(scope_heap(&value) > 2 * raw.len());
        assert!(descriptor_heap(&declaration) > 2 * descriptor_raw.len());
        assert!(scope_heap(cloned_scope) <= 2 * raw.len());
        assert!(descriptor_heap(cloned_descriptor) <= 2 * descriptor_raw.len());
        assert_eq!(
            scope_entry.input_bytes,
            2 * raw.len() + size_of::<EpochSecretScope>()
        );
        assert_eq!(
            descriptor_entry.input_bytes,
            2 * descriptor_raw.len() + size_of::<EpochSecretDescriptor>()
        );
        assert!(
            state.canonical.input_bytes <= MAX_INPUT_BYTES
                && state.canonical.output_bytes <= MAX_OUTPUT_BYTES
        );
    }
    // Oversized arbitrary rooms are direct pure-helper fixtures, never valid
    // public Scope/Descriptor values or a bypass of the earlier room refusal.
    let mut invalid = value.clone();
    invalid.room = "r".repeat(MAX_BINDING_BYTES);
    let mut invalid_descriptor = declaration.clone();
    invalid_descriptor.scope = invalid.clone();
    let before = owner.canonical_snapshot();
    assert_eq!(original(&invalid).unwrap_err().to_string(), ERROR);
    assert_eq!(
        epoch_binding_canonical_bytes(&invalid)
            .unwrap_err()
            .to_string(),
        ERROR
    );
    assert_eq!(
        original(&invalid_descriptor).unwrap_err().to_string(),
        ERROR
    );
    assert_eq!(
        epoch_binding_canonical_bytes(&invalid_descriptor)
            .unwrap_err()
            .to_string(),
        ERROR
    );
    assert_eq!(invalid.validate().unwrap_err().to_string(), SCOPE_ERROR);
    assert_eq!(
        invalid_descriptor
            .validate_policy(&policy)
            .unwrap_err()
            .to_string(),
        SCOPE_ERROR
    );
    assert_eq!(owner.canonical_snapshot(), before);
    Ok(())
}
