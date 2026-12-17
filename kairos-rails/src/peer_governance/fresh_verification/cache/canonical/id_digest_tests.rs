use super::*;
use crate::peer_governance::OwnerSignatureMathCache;
use serde::ser::{Error, SerializeStruct, Serializer};
use std::{
    cell::Cell,
    mem::{align_of, needs_drop},
    panic::{catch_unwind, AssertUnwindSafe},
};

thread_local! {
    static SERIALIZATIONS: Cell<u64> = const { Cell::new(0) };
    static CLONES: Cell<u64> = const { Cell::new(0) };
}

#[derive(PartialEq, Eq)]
struct Input {
    tag: u64,
    text: String,
}
fn callbacks_are_outside_lock() {
    if let Some(owner) = active() {
        assert!(
            owner.try_lock().is_ok(),
            "no serializer or Clone under lock"
        );
    }
}
impl Clone for Input {
    fn clone(&self) -> Self {
        callbacks_are_outside_lock();
        CLONES.with(|count| count.set(count.get() + 1));
        Self {
            tag: self.tag,
            text: self.text.clone(),
        }
    }
}
impl Serialize for Input {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        callbacks_are_outside_lock();
        SERIALIZATIONS.with(|count| count.set(count.get() + 1));
        if self.tag == u64::MAX {
            return Err(S::Error::custom("synthetic fixed ID serializer refusal"));
        }
        let mut record = serializer.serialize_struct("Input", 2)?;
        record.serialize_field("tag", &self.tag)?;
        record.serialize_field("text", &self.text)?;
        record.end()
    }
}
impl ParticipantCodecValue for Input {}
#[derive(Clone, PartialEq, Eq, Serialize)]
struct OtherInput {
    tag: u64,
    text: String,
}
impl ParticipantCodecValue for OtherInput {}
fn input(tag: u64) -> Input {
    Input {
        tag,
        text: "synthetic public ID metadata".into(),
    }
}
fn counts() -> (u64, u64, u64) {
    (
        SERIALIZATIONS.with(Cell::get),
        CLONES.with(Cell::get),
        ID_HASHES.with(Cell::get),
    )
}
fn reference<T: Serialize>(value: &T, domain: CanonicalIdDomain) -> Result<Digest> {
    let mut message = domain.text().as_bytes().to_vec();
    message.push(0);
    message.extend_from_slice(&serde_json::to_vec(value)?);
    Ok(Digest::hash(message))
}
fn domains() -> [CanonicalIdDomain; 11] {
    [
        CanonicalIdDomain::ParticipantScope,
        CanonicalIdDomain::ParticipantConsent,
        CanonicalIdDomain::ParticipantCertificate,
        CanonicalIdDomain::DelegationBaseScope,
        CanonicalIdDomain::DelegationAuthorityCore,
        CanonicalIdDomain::PreCertificateScope,
        CanonicalIdDomain::DelegationDraft,
        CanonicalIdDomain::EligibilityLeaf,
        CanonicalIdDomain::BindingGrant,
        CanonicalIdDomain::GovernancePolicy,
        CanonicalIdDomain::EpochRecipients,
    ]
}

#[test]
fn fixed_id_digest_preserves_original_preimages_and_sha_padding_boundaries() -> Result<()> {
    for size in [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 1024] {
        let message = vec![b'x'; size];
        assert_eq!(
            hex::encode(hash_id_preimage(&message)),
            Digest::hash(&message).as_str()
        );
    }
    let value = input(1);
    for domain in domains() {
        assert_eq!(
            canonical_id(&value, 1024, domain)?,
            reference(&value, domain)?
        );
    }
    Ok(())
}

#[test]
fn warm_id_digest_requires_full_type_value_limit_and_same_fixed_domain() -> Result<()> {
    let value = input(1);
    let domain = CanonicalIdDomain::ParticipantScope;
    let expected = reference(&value, domain)?;
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    let before = counts();
    assert_eq!(canonical_id(&value, 1024, domain)?, expected);
    assert_eq!(counts(), (before.0 + 1, before.1 + 1, before.2 + 1));
    let warm = counts();
    assert_eq!(canonical_id(&value, 1024, domain)?, expected);
    assert_eq!(
        counts(),
        warm,
        "warm lookup repeats no serializer, Clone or SHA"
    );
    let changed = input(2);
    assert_eq!(
        canonical_id(&changed, 1024, domain)?,
        reference(&changed, domain)?
    );
    assert_ne!(canonical_id(&changed, 1024, domain)?, expected);
    let before = ID_HASHES.with(Cell::get);
    assert_eq!(canonical_id(&value, 2048, domain)?, expected);
    let other = OtherInput {
        tag: value.tag,
        text: value.text.clone(),
    };
    assert_eq!(canonical_id(&other, 1024, domain)?, expected);
    assert_eq!(
        ID_HASHES.with(Cell::get),
        before + 2,
        "same JSON is not a typed or limit hit"
    );
    let other_domain = CanonicalIdDomain::ParticipantConsent;
    assert_ne!(canonical_id(&value, 1024, other_domain)?, expected);
    let before = ID_HASHES.with(Cell::get);
    assert_eq!(canonical_id(&value, 1024, domain)?, expected);
    assert_eq!(
        ID_HASHES.with(Cell::get),
        before,
        "a second domain did not replace the one fixed slot"
    );
    let state = owner.state.lock().unwrap();
    assert_eq!(state.canonical.entries.len(), 4);
    assert!(state
        .canonical
        .entries
        .iter()
        .all(|entry| entry.id_digest.is_some()));
    Ok(())
}

#[test]
fn absent_busy_tls_unavailable_and_poisoned_id_storage_use_original_fallback() -> Result<()> {
    let value = input(1);
    let domain = CanonicalIdDomain::EligibilityLeaf;
    let expected = reference(&value, domain)?;
    let before = counts();
    assert_eq!(canonical_id(&value, 1024, domain)?, expected);
    assert_eq!(canonical_id(&value, 1024, domain)?, expected);
    assert_eq!(counts(), (before.0 + 2, before.1, before.2 + 2));
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    assert_eq!(canonical_id(&value, 1024, domain)?, expected);
    let other = OtherInput {
        tag: value.tag,
        text: value.text.clone(),
    };
    assert_eq!(canonical_id(&other, 1024, domain)?, expected);
    {
        let _held = owner.state.lock().unwrap();
        let before = counts();
        // This synthetic callback cannot acquire the already held owner; use
        // an equivalent derived input to exercise the original busy fallback.
        let other = OtherInput {
            tag: value.tag,
            text: value.text.clone(),
        };
        assert_eq!(canonical_id(&other, 1024, domain)?, expected);
        assert_eq!(ID_HASHES.with(Cell::get), before.2 + 1);
        assert!(canonical_id(&other, 1, domain).is_err());
    }
    super::super::ACTIVE.with(|slot| {
        let _held = slot.borrow_mut();
        let before = counts();
        assert_eq!(canonical_id(&value, 1024, domain).unwrap(), expected);
        assert_eq!(counts(), (before.0 + 1, before.1, before.2 + 1));
    });
    let poisoned = catch_unwind(AssertUnwindSafe(|| {
        let _held = owner.state.lock().unwrap();
        panic!("synthetic ID cache lock poison");
    }));
    assert!(poisoned.is_err());
    let other = OtherInput {
        tag: value.tag,
        text: value.text.clone(),
    };
    let before = ID_HASHES.with(Cell::get);
    assert_eq!(canonical_id(&other, 1024, domain)?, expected);
    assert_eq!(ID_HASHES.with(Cell::get), before + 1);
    assert!(canonical_id(&other, 1, domain).is_err());
    Ok(())
}

#[test]
fn id_failures_and_nonretained_oversize_records_keep_original_refusal_and_no_digest() -> Result<()>
{
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    let failed = input(u64::MAX);
    let before = ID_HASHES.with(Cell::get);
    for domain in domains() {
        assert_eq!(
            canonical_id(&failed, 1024, domain).unwrap_err().to_string(),
            "synthetic fixed ID serializer refusal"
        );
        assert_eq!(
            canonical_id(&input(1), 1, domain).unwrap_err().to_string(),
            domain.bound_message()
        );
    }
    assert_eq!(ID_HASHES.with(Cell::get), before);
    assert_eq!(owner.canonical_snapshot().0, 0);
    let large = Input {
        tag: 1,
        text: "x".repeat(MAX_RECORD_BYTES + 1),
    };
    let domain = CanonicalIdDomain::DelegationDraft;
    let expected = reference(&large, domain)?;
    let before = counts();
    assert_eq!(
        canonical_id(&large, 2 * MAX_RECORD_BYTES, domain)?,
        expected
    );
    assert_eq!(
        canonical_id(&large, 2 * MAX_RECORD_BYTES, domain)?,
        expected
    );
    assert_eq!(counts(), (before.0 + 2, before.1, before.2 + 2));
    assert_eq!(owner.canonical_snapshot().0, 0);
    Ok(())
}

#[test]
fn id_digest_owner_scope_restore_thread_fallback_and_eviction_remain_exact() -> Result<()> {
    let a = OwnerSignatureMathCache::default();
    let b = OwnerSignatureMathCache::default();
    let domain = CanonicalIdDomain::DelegationBaseScope;
    let value = input(1);
    let expected = reference(&value, domain)?;
    let _a = a.enter();
    assert_eq!(canonical_id(&value, 1024, domain)?, expected);
    let before = ID_HASHES.with(Cell::get);
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let _b = b.enter();
        assert_eq!(canonical_id(&value, 1024, domain).unwrap(), expected);
        panic!("synthetic ID owner scope unwind");
    }));
    assert!(panicked.is_err());
    assert_eq!(ID_HASHES.with(Cell::get), before + 1);
    let before = ID_HASHES.with(Cell::get);
    assert_eq!(canonical_id(&value, 1024, domain)?, expected);
    assert_eq!(ID_HASHES.with(Cell::get), before);
    std::thread::spawn(move || -> Result<()> {
        let before = counts();
        assert_eq!(canonical_id(&input(1), 1024, domain)?, expected);
        assert_eq!(canonical_id(&input(1), 1024, domain)?, expected);
        assert_eq!(counts(), (before.0 + 2, before.1, before.2 + 2));
        Ok(())
    })
    .join()
    .unwrap()?;
    for tag in 2..MAX_ENTRIES as u64 + 2 {
        canonical_id(&input(tag), 1024, domain)?;
    }
    let before = ID_HASHES.with(Cell::get);
    assert_eq!(
        canonical_id(&value, 1024, domain)?,
        reference(&value, domain)?
    );
    assert_eq!(
        ID_HASHES.with(Cell::get),
        before + 1,
        "eviction removes the digest with its original entry"
    );
    assert_eq!(a.canonical_snapshot().0, MAX_ENTRIES);
    Ok(())
}

#[test]
fn digest_metadata_has_one_inline_slot_per_original_entry_and_separate_layout_budget() -> Result<()>
{
    assert!(
        !needs_drop::<IdDigest>(),
        "the retained digest owns no heap allocation"
    );
    let original_fields =
        size_of::<Box<dyn Any + Send>>() + 2 * size_of::<usize>() + size_of::<Box<[u8]>>();
    let slot = size_of::<Option<IdDigest>>();
    let per_entry_upper = slot + align_of::<Entry>() - 1;
    assert!(size_of::<Entry>() >= original_fields);
    assert!(size_of::<Entry>() - original_fields <= per_entry_upper);
    let max_metadata_upper = MAX_ENTRIES * per_entry_upper;
    assert!(MAX_ENTRIES * (size_of::<Entry>() - original_fields) <= max_metadata_upper);
    println!(
        "fixed ID metadata: entries={} slot={} entry={} original_fields={} max_extra_upper={}",
        MAX_ENTRIES,
        slot,
        size_of::<Entry>(),
        original_fields,
        max_metadata_upper
    );
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    for tag in 0..MAX_ENTRIES as u64 + 2 {
        canonical_id(&input(tag), 1024, CanonicalIdDomain::ParticipantScope)?;
    }
    let state = owner.state.lock().unwrap();
    assert_eq!(state.canonical.entries.len(), MAX_ENTRIES);
    assert_eq!(
        state
            .canonical
            .entries
            .iter()
            .filter(|entry| entry.id_digest.is_some())
            .count(),
        MAX_ENTRIES
    );
    assert!(state.canonical.input_bytes <= MAX_INPUT_BYTES);
    assert!(state.canonical.output_bytes <= MAX_OUTPUT_BYTES);
    Ok(())
}
