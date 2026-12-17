use super::*;
use crate::peer_governance::OwnerSignatureMathCache;
use serde::ser::{Error, SerializeStruct, Serializer};
use std::{
    cell::Cell,
    panic::{catch_unwind, AssertUnwindSafe},
};

thread_local! {
    static SERIALIZATIONS: Cell<u64> = const { Cell::new(0) };
    static CLONES: Cell<u64> = const { Cell::new(0) };
}

// Test-only deterministic full-value encoding with call counters. Production
// implementations are the eleven fixed derived participant/delegation records.
#[derive(PartialEq, Eq)]
struct Input {
    tag: u64,
    text: String,
}
impl Clone for Input {
    fn clone(&self) -> Self {
        CLONES.with(|n| n.set(n.get() + 1));
        Self {
            tag: self.tag,
            text: self.text.clone(),
        }
    }
}
impl Serialize for Input {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        SERIALIZATIONS.with(|n| n.set(n.get() + 1));
        if self.tag == u64::MAX {
            return Err(S::Error::custom("synthetic deterministic codec refusal"));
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
fn counts() -> (u64, u64) {
    (SERIALIZATIONS.with(Cell::get), CLONES.with(Cell::get))
}
fn input(tag: u64) -> Input {
    Input {
        tag,
        text: "bounded synthetic public participant metadata".into(),
    }
}

#[test]
fn exact_codec_facts_require_complete_typed_input_and_same_limit() -> Result<()> {
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    let value = input(1);
    let before = counts();
    let original = participant_canonical_bytes(&value, 1024)?;
    assert_eq!(participant_canonical_bytes(&value, 1024)?, original);
    assert_eq!(counts(), (before.0 + 1, before.1 + 1));
    assert_eq!(owner.canonical_snapshot().3, 1);
    let mut changed = input(2);
    assert_ne!(participant_canonical_bytes(&changed, 1024)?, original);
    changed.tag = value.tag;
    changed.text.push('!');
    assert_ne!(participant_canonical_bytes(&changed, 1024)?, original);
    assert_eq!(participant_canonical_bytes(&value, 2048)?, original);
    let other = OtherInput {
        tag: value.tag,
        text: value.text.clone(),
    };
    assert_eq!(participant_canonical_bytes(&other, 1024)?, original);
    assert_eq!(owner.canonical_snapshot().0, 5);
    assert!(participant_canonical_bytes(&value, original.len() - 1).is_err());
    assert_eq!(owner.canonical_snapshot().0, 5);
    Ok(())
}

#[test]
fn failed_or_oversize_codec_never_clones_or_retains_and_limits_stay_bounded() -> Result<()> {
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    let before = counts();
    let failed = input(u64::MAX);
    assert!(participant_canonical_bytes(&failed, 1024).is_err());
    assert!(participant_canonical_bytes(&failed, 1024).is_err());
    let oversize = Input {
        tag: 1,
        text: "x".repeat(MAX_RECORD_BYTES + 1),
    };
    participant_canonical_bytes(&oversize, 2 * MAX_RECORD_BYTES)?;
    participant_canonical_bytes(&oversize, 2 * MAX_RECORD_BYTES)?;
    assert_eq!(counts(), (before.0 + 4, before.1));
    assert_eq!(owner.canonical_snapshot().0, 0);
    for tag in 0..MAX_ENTRIES as u64 + 2 {
        participant_canonical_bytes(&input(tag), 1024)?;
    }
    assert_eq!(owner.canonical_snapshot().0, MAX_ENTRIES);
    let before = counts();
    participant_canonical_bytes(&input(0), 1024)?;
    assert_eq!(counts().0, before.0 + 1, "eviction uses original codec");
    for tag in 0..40 {
        let value = Input {
            tag,
            text: "x".repeat(MAX_RECORD_BYTES - 100),
        };
        participant_canonical_bytes(&value, MAX_RECORD_BYTES)?;
        let (entries, inputs, outputs, _) = owner.canonical_snapshot();
        assert!(entries <= MAX_ENTRIES);
        assert!(inputs <= MAX_INPUT_BYTES);
        assert!(outputs <= MAX_OUTPUT_BYTES);
    }
    Ok(())
}

#[test]
fn unavailable_busy_and_poisoned_codec_storage_use_original_serializer() -> Result<()> {
    let value = input(1);
    let before = counts();
    participant_canonical_bytes(&value, 1024)?;
    participant_canonical_bytes(&value, 1024)?;
    assert_eq!(counts(), (before.0 + 2, before.1));
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    participant_canonical_bytes(&value, 1024)?;
    {
        let _held = owner.state.lock().unwrap();
        let before = counts();
        participant_canonical_bytes(&value, 1024)?;
        assert!(participant_canonical_bytes(&value, 1).is_err());
        assert_eq!(counts(), (before.0 + 2, before.1));
    }
    super::super::ACTIVE.with(|slot| {
        let _held = slot.borrow_mut();
        let before = counts();
        participant_canonical_bytes(&value, 1024).unwrap();
        assert_eq!(counts(), (before.0 + 1, before.1));
    });
    let poisoned = catch_unwind(AssertUnwindSafe(|| {
        let _held = owner.state.lock().unwrap();
        panic!("synthetic codec lock poison");
    }));
    assert!(poisoned.is_err());
    let before = counts();
    participant_canonical_bytes(&value, 1024)?;
    assert!(participant_canonical_bytes(&value, 1).is_err());
    assert_eq!(counts(), (before.0 + 2, before.1));
    Ok(())
}

#[test]
fn eligibility_leaf_codec_falls_back_to_original_bytes_without_available_storage() -> Result<()> {
    use crate::{
        peer_epoch_secret::DeliveryPublicKey,
        peer_governance::{Digest, PublicKey},
        peer_purpose_delegation::{EligibilityLeaf, EventPurpose, MAX_LEAF_BYTES},
    };
    let value = EligibilityLeaf {
        version: 1,
        base_scope_id: Digest::hash(b"synthetic leaf codec fallback"),
        issuer: PublicKey::parse(
            "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        )?,
        chat_key: PublicKey::parse(
            "025ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c",
        )?,
        delivery_key: DeliveryPublicKey::parse(
            "BLAaFyp2pGAsktMkLLiX3eMCTHQN67IVtMawquk8IpGp6FwQdDI32tVv7A4t-6cDeRwA93Acfha9_XxIU4_Hf-I",
        )?,
        purposes: vec![EventPurpose::Chat, EventPurpose::Offer],
        not_before_ms: 1_000,
        expires_at_ms: 2_000,
    };
    let original = serde_json::to_vec(&value)?;
    assert_eq!(value.to_bytes()?, original);
    assert_eq!(value.to_bytes()?, original);
    let owner = OwnerSignatureMathCache::default();
    {
        let _scope = owner.enter();
        assert_eq!(value.to_bytes()?, original);
        assert_eq!(owner.canonical_snapshot().0, 1);
        let before = owner.canonical_snapshot();
        {
            let _held = owner.state.lock().unwrap();
            assert_eq!(value.to_bytes()?, original);
            assert!(delegation_canonical_bytes(&value, original.len() - 1).is_err());
        }
        assert_eq!(owner.canonical_snapshot(), before);
        super::super::ACTIVE.with(|slot| {
            let _held = slot.borrow_mut();
            assert_eq!(value.to_bytes().unwrap(), original);
        });
        assert_eq!(owner.canonical_snapshot(), before);
        assert_eq!(value.to_bytes()?, original);
        assert_eq!(owner.canonical_snapshot().3, before.3 + 2);
        let poisoned = catch_unwind(AssertUnwindSafe(|| {
            let _held = owner.state.lock().unwrap();
            panic!("synthetic leaf codec lock poison");
        }));
        assert!(poisoned.is_err());
        assert_eq!(value.to_bytes()?, original);
        assert!(delegation_canonical_bytes(&value, original.len() - 1).is_err());
        assert_eq!(
            delegation_canonical_bytes(&value, MAX_LEAF_BYTES)?,
            original
        );
    }
    assert_eq!(value.to_bytes()?, original);
    Ok(())
}

#[test]
fn canonical_codec_is_owner_local_restores_on_unwind_and_has_no_thread_scope() -> Result<()> {
    let a = OwnerSignatureMathCache::default();
    let b = OwnerSignatureMathCache::default();
    let value = input(1);
    let _a = a.enter();
    participant_canonical_bytes(&value, 1024)?;
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let _b = b.enter();
        participant_canonical_bytes(&value, 1024).unwrap();
        panic!("synthetic codec scope unwind");
    }));
    assert!(panicked.is_err());
    let before = counts();
    participant_canonical_bytes(&value, 1024)?;
    assert_eq!(counts(), before);
    assert_eq!(a.canonical_snapshot().3, 1);
    assert_eq!(b.canonical_snapshot().3, 0);
    std::thread::spawn(|| {
        let value = input(1);
        participant_canonical_bytes(&value, 1024).unwrap();
        participant_canonical_bytes(&value, 1024).unwrap();
        assert_eq!(counts(), (2, 0));
    })
    .join()
    .unwrap();
    assert_eq!(a.canonical_snapshot().3, 1);
    Ok(())
}

#[test]
fn pressure_counts_lookup_outcomes_completed_insertions_and_actual_evictions() -> Result<()> {
    let owner = OwnerSignatureMathCache::default();
    let _scope = owner.enter();
    assert_eq!(owner.canonical_pressure_snapshot(), Some([0; 13]));
    let first = participant_canonical_bytes(&input(0), 1024)?;
    for tag in 1..MAX_ENTRIES as u64 {
        participant_canonical_bytes(&input(tag), 1024)?;
    }
    assert_eq!(participant_canonical_bytes(&input(0), 1024)?, first);
    participant_canonical_bytes(&input(MAX_ENTRIES as u64), 1024)?;
    // A hit did not promote FIFO order: reconstructing the original first value
    // causes another miss/eviction while still producing the original bytes.
    assert_eq!(participant_canonical_bytes(&input(0), 1024)?, first);
    let pressure = owner.canonical_pressure_snapshot().unwrap();
    assert_eq!(
        &pressure[..7],
        &[
            1,
            MAX_ENTRIES as u64 + 2,
            MAX_ENTRIES as u64 + 2,
            2,
            2,
            0,
            0
        ]
    );
    assert_eq!(pressure[7], MAX_ENTRIES as u64);
    assert_eq!(pressure[10], MAX_ENTRIES as u64);
    let before = pressure;
    assert!(participant_canonical_bytes(&input(u64::MAX), 1024).is_err());
    assert!(participant_canonical_bytes(&input(0), 1).is_err());
    let after = owner.canonical_pressure_snapshot().unwrap();
    assert_eq!(
        after[1],
        before[1] + 2,
        "a miss need not become an insertion"
    );
    assert_eq!(&after[2..], &before[2..]);
    for tag in 100..108 {
        let large = Input {
            tag,
            text: "x".repeat(MAX_RECORD_BYTES - 100),
        };
        participant_canonical_bytes(&large, MAX_RECORD_BYTES)?;
    }
    let pressure = owner.canonical_pressure_snapshot().unwrap();
    assert!(
        pressure[5] > 0,
        "byte pressure is observable below the slot limit"
    );
    assert!(pressure[7] < MAX_ENTRIES as u64);
    assert!(pressure[10] <= MAX_ENTRIES as u64);
    assert!(pressure[11] <= MAX_INPUT_BYTES as u64);
    assert!(pressure[12] <= MAX_OUTPUT_BYTES as u64);
    Ok(())
}

#[test]
fn pressure_does_not_claim_unavailable_lookup_coverage() -> Result<()> {
    let owner = OwnerSignatureMathCache::default();
    let scope = owner.enter();
    let value = input(1);
    let original = participant_canonical_bytes(&value, 1024)?;
    let before = owner.canonical_pressure_snapshot();
    {
        let _held = owner.state.lock().unwrap();
        assert!(owner.canonical_pressure_snapshot().is_none());
        assert_eq!(participant_canonical_bytes(&value, 1024)?, original);
    }
    super::super::ACTIVE.with(|slot| {
        let _held = slot.borrow_mut();
        assert_eq!(participant_canonical_bytes(&value, 1024).unwrap(), original);
    });
    assert_eq!(owner.canonical_pressure_snapshot(), before);
    drop(scope);
    assert_eq!(participant_canonical_bytes(&value, 1024)?, original);
    assert_eq!(owner.canonical_pressure_snapshot(), before);
    let _scope = owner.enter();
    let poisoned = catch_unwind(AssertUnwindSafe(|| {
        let _held = owner.state.lock().unwrap();
        panic!("synthetic pressure snapshot lock poison");
    }));
    assert!(poisoned.is_err());
    assert!(owner.canonical_pressure_snapshot().is_none());
    assert_eq!(participant_canonical_bytes(&value, 1024)?, original);
    Ok(())
}
