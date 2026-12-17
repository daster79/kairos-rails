use super::*;
use crate::peer_governance::{
    Member, OwnerSignatureMathCache, Policy, PublicKey, Quorums, Role, MAX_BYTES, MAX_GOVERNORS,
    MAX_MEMBERS,
};
use anyhow::ensure;
use p256::ecdsa::SigningKey;
use std::panic::{catch_unwind, AssertUnwindSafe};

const POLICY_DOMAIN: &str = "kairos-axios-policy-v1";

fn key(tag: u16) -> Result<PublicKey> {
    let mut scalar = [0u8; 32];
    scalar[30..].copy_from_slice(&tag.to_be_bytes());
    Ok(PublicKey::from_signing_key(&SigningKey::from_slice(
        &scalar,
    )?))
}

fn policy() -> Result<Policy> {
    let mut members = Vec::new();
    for tag in 1..=4 {
        let mut roles = vec![Role::Member, Role::Governor];
        if tag == 1 {
            roles.extend([Role::Owner, Role::Publisher]);
        }
        members.push(Member {
            key: key(tag)?,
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

// The original generic governance pipeline: serialize/bound before allocating
// domain + NUL + complete JSON, then one-shot SHA. No new cache helper is used.
fn original_bytes(policy: &Policy) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(policy)?;
    ensure!(raw.len() <= MAX_BYTES, "Governance object exceeds 64 KiB");
    Ok(raw)
}
fn original_id(policy: &Policy, domain: &str) -> Result<Digest> {
    let raw = original_bytes(policy)?;
    let mut message = Vec::with_capacity(domain.len() + 1 + raw.len());
    message.extend_from_slice(domain.as_bytes());
    message.push(0);
    message.extend_from_slice(&raw);
    Ok(Digest::hash(message))
}

#[test]
fn policy_bytes_and_id_keep_original_reference_and_complete_field_identity() -> Result<()> {
    let value = policy()?;
    let expected = original_id(&value, POLICY_DOMAIN)?;
    assert_eq!(value.id()?, expected);
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    for _ in 0..3 {
        assert_eq!(
            governance_policy_canonical_bytes(&value)?,
            original_bytes(&value)?
        );
        assert_eq!(value.id()?, expected);
    }
    let warm_hashes = ID_HASHES.with(std::cell::Cell::get);
    assert_eq!(value.id()?, expected);
    assert_eq!(ID_HASHES.with(std::cell::Cell::get), warm_hashes);
    for mutation in 0..11 {
        let mut changed = value.clone();
        match mutation {
            0 => changed.members.push(Member {
                key: key(99)?,
                roles: vec![Role::Member],
            }),
            1 => changed.members[0].key = key(98)?,
            2 => changed.members[0].roles.push(Role::Publisher),
            3 => changed.members.swap(0, 1),
            4 => changed.fault_bound = 0,
            5 => changed.quorums.admission += 1,
            6 => changed.quorums.roles += 1,
            7 => changed.quorums.owner += 1,
            8 => changed.quorums.policy += 1,
            9 => changed.quorums.release += 1,
            _ => changed.members[0].roles.reverse(),
        }
        assert_ne!(
            serde_json::to_vec(&changed)?,
            serde_json::to_vec(&value)?,
            "mutation {mutation}"
        );
        // Some mutations intentionally fail structure: these comparisons prove
        // only complete pure byte/ID facts, never public Policy validation.
        assert_eq!(
            governance_policy_canonical_bytes(&changed)?,
            original_bytes(&changed)?
        );
        assert_eq!(
            canonical_object_id(&changed)?,
            original_id(&changed, POLICY_DOMAIN)?
        );
        assert_ne!(
            canonical_object_id(&changed)?,
            expected,
            "mutation {mutation}"
        );
    }
    assert_eq!(value.id()?, expected);
    Ok(())
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
struct SameJsonPolicy(Policy);
impl ParticipantCodecValue for SameJsonPolicy {}

#[test]
fn policy_id_keeps_fixed_domain_type_limit_and_one_existing_digest_slot() -> Result<()> {
    let value = policy()?;
    let expected = original_id(&value, POLICY_DOMAIN)?;
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    assert_eq!(value.id()?, expected);
    let before = ID_HASHES.with(std::cell::Cell::get);
    assert_eq!(
        canonical_id(&value, MAX_BYTES - 1, CanonicalIdDomain::GovernancePolicy)?,
        expected
    );
    assert_eq!(
        canonical_id(
            &SameJsonPolicy(value.clone()),
            MAX_BYTES,
            CanonicalIdDomain::GovernancePolicy
        )?,
        expected
    );
    assert_eq!(ID_HASHES.with(std::cell::Cell::get), before + 2);
    assert_ne!(
        canonical_id(&value, MAX_BYTES, CanonicalIdDomain::BindingGrant)?,
        expected
    );
    let before = ID_HASHES.with(std::cell::Cell::get);
    assert_eq!(value.id()?, expected);
    assert_eq!(ID_HASHES.with(std::cell::Cell::get), before);
    let state = owner.state.lock().unwrap();
    let selected = state
        .canonical
        .entries
        .iter()
        .find(|entry| {
            entry.limit == MAX_BYTES && entry.value.downcast_ref::<Policy>() == Some(&value)
        })
        .unwrap();
    assert!(selected.id_digest.unwrap().domain == CanonicalIdDomain::GovernancePolicy);
    assert_eq!(state.canonical.entries.len(), 3);
    Ok(())
}

#[test]
fn warm_policy_encoding_and_id_never_bypass_original_structural_refusals() -> Result<()> {
    let value = policy()?;
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    let expected = value.id()?;
    let mut cases = Vec::new();
    let mut invalid = value.clone();
    invalid.members.clear();
    cases.push((invalid, "Use 1 to 128 admitted members"));
    let mut invalid = value.clone();
    invalid.members[1].key = invalid.members[0].key.clone();
    cases.push((invalid, "Members must use unique sorted canonical keys"));
    let mut invalid = value.clone();
    invalid.members[0].roles.clear();
    cases.push((invalid, "Roles must be unique, ordered, and include member"));
    let mut invalid = value.clone();
    for member in &mut invalid.members {
        member.roles = vec![Role::Member];
    }
    cases.push((
        invalid,
        "Governor set must satisfy n >= 3f+1 and contain at most 16 keys",
    ));
    let mut invalid = value.clone();
    invalid.fault_bound = 2;
    cases.push((
        invalid,
        "Governor set must satisfy n >= 3f+1 and contain at most 16 keys",
    ));
    let mut invalid = value.clone();
    invalid.quorums.release = 0;
    cases.push((invalid, "Quorum must satisfy 2q > n+f and q <= n-f"));
    let mut invalid = value.clone();
    invalid.fault_bound = 0;
    invalid.quorums.admission = 4;
    cases.push((
        invalid,
        "Owner removal must be possible without the owner's vote",
    ));
    for (invalid, error) in cases {
        // Deliberately warm the pure fact for an invalid value before public
        // validation: a stored encoding/ID cannot stand in for these checks.
        governance_policy_canonical_bytes(&invalid)?;
        canonical_object_id(&invalid)?;
        assert_eq!(invalid.validate().unwrap_err().to_string(), error);
        assert_eq!(invalid.id().unwrap_err().to_string(), error);
        assert_eq!(value.id()?, expected);
    }
    Ok(())
}

#[test]
fn policy_absent_busy_tls_and_poison_fallback_keep_original_public_id() -> Result<()> {
    let value = policy()?;
    let expected = original_id(&value, POLICY_DOMAIN)?;
    let bytes = original_bytes(&value)?;
    assert_eq!(governance_policy_canonical_bytes(&value)?, bytes);
    assert_eq!(value.id()?, expected);
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    assert_eq!(value.id()?, expected);
    let before = owner.canonical_snapshot();
    {
        let _held = owner.state.lock().unwrap();
        assert_eq!(governance_policy_canonical_bytes(&value)?, bytes);
        assert_eq!(value.id()?, expected);
    }
    assert_eq!(owner.canonical_snapshot(), before);
    super::super::ACTIVE.with(|slot| {
        let _held = slot.borrow_mut();
        assert_eq!(governance_policy_canonical_bytes(&value).unwrap(), bytes);
        assert_eq!(value.id().unwrap(), expected);
    });
    assert_eq!(owner.canonical_snapshot(), before);
    let poisoned = catch_unwind(AssertUnwindSafe(|| {
        let _held = owner.state.lock().unwrap();
        panic!("synthetic Policy canonical-cache poison");
    }));
    assert!(poisoned.is_err());
    assert_eq!(governance_policy_canonical_bytes(&value)?, bytes);
    assert_eq!(value.id()?, expected);
    let state = owner
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    assert_eq!(state.canonical.snapshot(), before);
    Ok(())
}

#[test]
fn valid_128_member_policy_fits_static_size_and_clone_charge_with_invalid_oversize_fallback(
) -> Result<()> {
    let mut members = Vec::new();
    for tag in 1..=MAX_MEMBERS {
        let mut roles = vec![Role::Member];
        if tag <= MAX_GOVERNORS {
            roles.push(Role::Governor);
        }
        if tag == 1 {
            roles.push(Role::Owner);
        }
        roles.push(Role::Publisher);
        members.push(Member {
            key: key(u16::try_from(tag)?)?,
            roles,
        });
    }
    let value = Policy::new(
        members,
        5,
        Quorums {
            admission: 11,
            roles: 11,
            owner: 11,
            policy: 11,
            release: 11,
        },
    )?;
    let raw = original_bytes(&value)?;
    // Max128 members; every public key is exactly66 ASCII bytes; every member
    // has Member/Publisher, at most16 add Governor and at most1 adds Owner.
    // Valid f<=5 is one digit; every quorum<=16 takes at most two digits.
    const VALID_JSON_UPPER_BOUND: usize =
        104 + MAX_MEMBERS * 107 + (MAX_MEMBERS - 1) + MAX_GOVERNORS * 11 + 8;
    assert_eq!(VALID_JSON_UPPER_BOUND, 14_111);
    assert_eq!(
        raw.len(),
        14_111,
        "this selected valid fixture reaches the conservative bound"
    );
    const {
        assert!(VALID_JSON_UPPER_BOUND < MAX_RECORD_BYTES && MAX_RECORD_BYTES < MAX_BYTES);
    }
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    assert_eq!(value.id()?, original_id(&value, POLICY_DOMAIN)?);
    {
        let state = owner.state.lock().unwrap();
        let entry = state
            .canonical
            .entries
            .iter()
            .find(|entry| {
                entry.limit == MAX_BYTES && entry.value.downcast_ref::<Policy>() == Some(&value)
            })
            .unwrap();
        let cloned = entry.value.downcast_ref::<Policy>().unwrap();
        let actual_cloned_heap = cloned.members.capacity() * size_of::<Member>()
            + cloned
                .members
                .iter()
                .map(|member| member.key.0.capacity() + member.roles.capacity() * size_of::<Role>())
                .sum::<usize>();
        assert!(size_of::<Member>() <= 66);
        assert_eq!(entry.input_bytes, 2 * raw.len() + size_of::<Policy>());
        assert!(actual_cloned_heap <= 2 * raw.len());
        assert_eq!(entry.bytes.as_ref(), raw);
        assert!(state.canonical.input_bytes <= MAX_INPUT_BYTES);
        assert!(state.canonical.output_bytes <= MAX_OUTPUT_BYTES);
    }
    // The static valid-Policy ceiling is below16KiB under the original limits.
    // This >16KiB raw Policy deliberately violates MAX_MEMBERS; only the pure
    // internal serializer/ID path may succeed. Public id must refuse earlier.
    let mut invalid = value.clone();
    invalid.members = vec![value.members[0].clone(); MAX_MEMBERS + 64];
    let raw = original_bytes(&invalid)?;
    assert!(MAX_RECORD_BYTES < raw.len() && raw.len() < MAX_BYTES);
    let before = owner.canonical_snapshot();
    for _ in 0..2 {
        assert_eq!(governance_policy_canonical_bytes(&invalid)?, raw);
        assert_eq!(
            canonical_object_id(&invalid)?,
            original_id(&invalid, POLICY_DOMAIN)?
        );
        assert_eq!(
            invalid.id().unwrap_err().to_string(),
            "Use 1 to 128 admitted members"
        );
    }
    assert_eq!(
        owner.canonical_snapshot(),
        before,
        "oversize pure values retain no entry or digest"
    );
    invalid.members = vec![value.members[0].clone(); 1024];
    assert!(serde_json::to_vec(&invalid)?.len() > MAX_BYTES);
    let hashes = ID_HASHES.with(std::cell::Cell::get);
    assert_eq!(
        governance_policy_canonical_bytes(&invalid)
            .unwrap_err()
            .to_string(),
        "Governance object exceeds 64 KiB"
    );
    assert_eq!(
        canonical_object_id(&invalid).unwrap_err().to_string(),
        "Governance object exceeds 64 KiB"
    );
    assert_eq!(
        original_bytes(&invalid).unwrap_err().to_string(),
        "Governance object exceeds 64 KiB"
    );
    assert_eq!(
        invalid.id().unwrap_err().to_string(),
        "Use 1 to 128 admitted members"
    );
    assert_eq!(
        ID_HASHES.with(std::cell::Cell::get),
        hashes,
        "refused encodings are never hashed"
    );
    assert_eq!(owner.canonical_snapshot(), before);
    Ok(())
}
