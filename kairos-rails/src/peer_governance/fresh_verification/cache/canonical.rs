//! Exact canonical JSON bytes and fixed public IDs; no validation or authority result.
use super::active;
use crate::peer_governance::Digest;
use anyhow::{ensure, Result};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::{any::Any, collections::VecDeque, mem::size_of};

const MAX_ENTRIES: usize = 32;
const MAX_RECORD_BYTES: usize = 16 * 1024;
const MAX_INPUT_BYTES: usize = 128 * 1024;
const MAX_OUTPUT_BYTES: usize = 128 * 1024;

/// Internal whitelist contract, implemented only for five fixed participant,
/// six fixed delegation, two fixed admission records, Policy and Vec<PublicKey> with full
/// Eq/Clone/Serialize,
/// no skipped fields, and only nested fixed structs, strings and fixed-record/enum Vecs.
/// Nested governance text wrappers serialize their complete borrowed string,
/// identically to the former derived owned-string conversion; no other custom
/// serializer participates in these production records.
/// Their cloned heap data is bounded by twice the complete JSON length; the
/// fixed struct/Box allocation is charged separately before any clone occurs.
/// Delegation vectors contain issuer records (including their purpose Vecs)
/// and purpose commitments. Their JSON field names and fixed-length public
/// strings cover the element backing storage as well as cloned string bytes.
/// Admission records contain fixed public strings and a permission-enum Vec;
/// complete JSON length likewise covers their cloned backing storage.
/// Policy adds Vec<Member> backing storage, each member's canonical public-key
/// String and roles Vec; Quorums has only five inline u8 fields. The fixed
/// Policy/Member/String/Vec headers are covered by the complete JSON charge
/// plus size_of::<Policy>(); canonical 66-byte key text alone covers each
/// Member backing slot, and role text covers cloned enum storage. No spare
/// input capacity is retained: these are the original derived deep clones.
/// Epoch recipient vectors add only Vec<PublicKey> backing slots and cloned
/// canonical 66-byte key strings: JSON is 69*n+1 bytes (2 when empty), while
/// cloned heap is (size_of::<PublicKey>()+66)*n, covered by twice JSON on the
/// supported targets. The fixed Vec header is charged by size_of::<T>().
/// EpochSecretScope and EpochSecretDescriptor add only inline fixed fields
/// and owned public digest/room Strings. Their cloned string contents are no
/// longer than their complete JSON; twice JSON plus size_of::<T>() covers the
/// clone without retaining spare caller String capacity. Neither has skipped
/// fields or a custom serializer beyond the complete borrowed Digest string.
/// This trait is not public SDK or a current-validation assertion.
pub(crate) trait ParticipantCodecValue: Serialize + Clone + Eq + Send + 'static {}

/// Fixed public ID domains only; no caller-selected text or authority result.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum CanonicalIdDomain {
    ParticipantScope,
    ParticipantConsent,
    ParticipantCertificate,
    DelegationBaseScope,
    DelegationAuthorityCore,
    PreCertificateScope,
    DelegationDraft,
    EligibilityLeaf,
    BindingGrant,
    GovernancePolicy,
    EpochRecipients,
}

impl CanonicalIdDomain {
    fn text(self) -> &'static str {
        match self {
            Self::ParticipantScope => "kairos-participant-purpose-session-scope-v1",
            Self::ParticipantConsent => "kairos-participant-purpose-consent-id-v1",
            Self::ParticipantCertificate => "kairos-participant-purpose-certificate-id-v1",
            Self::DelegationBaseScope => "kairos-purpose-delegation-base-scope-v1",
            Self::DelegationAuthorityCore => "kairos-purpose-delegation-authority-core-v1",
            Self::PreCertificateScope => "kairos-purpose-delegation-precert-scope-v1",
            Self::DelegationDraft => "kairos-purpose-delegation-descriptor-v1",
            Self::EligibilityLeaf => "kairos-purpose-delegation-eligibility-leaf-v1",
            Self::BindingGrant => "kairos-peer-binding-grant-v1",
            Self::GovernancePolicy => "kairos-axios-policy-v1",
            Self::EpochRecipients => "kairos-peer-epoch-recipients-v1",
        }
    }

    fn bound_message(self) -> &'static str {
        match self {
            Self::ParticipantScope | Self::ParticipantConsent | Self::ParticipantCertificate => {
                "Participant object exceeds byte bound"
            }
            Self::BindingGrant => "Admission object exceeds byte limit",
            Self::GovernancePolicy => "Governance object exceeds 64 KiB",
            Self::EpochRecipients => "Epoch secret object exceeds byte limit",
            _ => "Delegation object exceeds byte bound",
        }
    }
}

/// Implemented only for the eleven fixed ID inputs at their original limits.
/// This fixes a pure JSON-to-ID fact, never validation or current authority.
pub(crate) trait CanonicalIdValue: ParticipantCodecValue {
    const ID_DOMAIN: CanonicalIdDomain;
    const ID_LIMIT: usize;
}

#[derive(Clone, Copy)]
struct IdDigest {
    domain: CanonicalIdDomain,
    bytes: [u8; 32],
}

struct Entry {
    value: Box<dyn Any + Send>,
    limit: usize,
    input_bytes: usize,
    bytes: Box<[u8]>,
    // One inline public-only digest slot per existing entry, at most32 slots.
    // This adds fixed slot/layout padding separately from the unchanged128KiB
    // input and output charges; neither charge is a total-heap bound.
    id_digest: Option<IdDigest>,
}

#[derive(Default)]
pub(super) struct State {
    entries: VecDeque<Entry>,
    input_bytes: usize,
    output_bytes: usize,
    #[cfg(test)]
    hits: u64,
    #[cfg(test)]
    lookup_misses_available: u64,
    #[cfg(test)]
    insertions: u64,
    #[cfg(test)]
    evictions: u64,
    #[cfg(test)]
    slot_pressure_evictions: u64,
    #[cfg(test)]
    input_pressure_evictions: u64,
    #[cfg(test)]
    output_pressure_evictions: u64,
    #[cfg(test)]
    peak_entries: usize,
    #[cfg(test)]
    peak_input_bytes: usize,
    #[cfg(test)]
    peak_output_bytes: usize,
}

impl State {
    // Cumulative owner-local facts only. Unavailable initial lookups cannot
    // update this locked state and are deliberately outside these counters.
    #[cfg(test)]
    pub(super) fn pressure_snapshot(&self) -> [u64; 13] {
        [
            self.hits,
            self.lookup_misses_available,
            self.insertions,
            self.evictions,
            self.slot_pressure_evictions,
            self.input_pressure_evictions,
            self.output_pressure_evictions,
            self.entries.len() as u64,
            self.input_bytes as u64,
            self.output_bytes as u64,
            self.peak_entries as u64,
            self.peak_input_bytes as u64,
            self.peak_output_bytes as u64,
        ]
    }

    #[cfg(test)]
    pub(super) fn snapshot(&self) -> (usize, usize, usize, u64) {
        (
            self.entries.len(),
            self.input_bytes,
            self.output_bytes,
            self.hits,
        )
    }
}

/// Reuse only exact typed-input/limit -> canonical JSON facts in the existing
/// synchronous owner scope. Type erasure never changes equality: a successful
/// downcast and complete derived Eq are required, not a pointer/ID/hash key.
/// Original validators and signatures stay at callers; only eleven fixed ID
/// consumers may additionally reuse an exact public domain-separated digest.
pub(crate) fn participant_canonical_bytes<T: ParticipantCodecValue>(
    value: &T,
    limit: usize,
) -> Result<Vec<u8>> {
    canonical_bytes(value, limit, "Participant object exceeds byte bound")
}

pub(crate) fn delegation_canonical_bytes<T: ParticipantCodecValue>(
    value: &T,
    limit: usize,
) -> Result<Vec<u8>> {
    canonical_bytes(value, limit, "Delegation object exceeds byte bound")
}

pub(crate) fn admission_canonical_bytes<T: ParticipantCodecValue>(
    value: &T,
    limit: usize,
) -> Result<Vec<u8>> {
    canonical_bytes(value, limit, "Admission object exceeds byte limit")
}

/// Fixed Policy byte fact only. The caller still performs every original
/// structural check first; this helper cannot supply validation or authority.
pub(crate) fn governance_policy_canonical_bytes(
    value: &crate::peer_governance::Policy,
) -> Result<Vec<u8>> {
    canonical_bytes(
        value,
        crate::peer_governance::MAX_BYTES,
        "Governance object exceeds 64 KiB",
    )
}

/// Fixed 4KiB byte fact used only after the original Scope/Descriptor fresh
/// checks. No validation result, current authority or ID digest is cached.
pub(crate) fn epoch_binding_canonical_bytes<T: ParticipantCodecValue>(
    value: &T,
) -> Result<Vec<u8>> {
    canonical_bytes(
        value,
        crate::peer_epoch_secret::MAX_BINDING_BYTES,
        "Epoch secret object exceeds byte limit",
    )
}

fn canonical_bytes<T: ParticipantCodecValue>(
    value: &T,
    limit: usize,
    bound_message: &'static str,
) -> Result<Vec<u8>> {
    let owner = active();
    let mut retain_available = false;
    if let Some(owner) = &owner {
        if let Ok(state) = owner.try_lock() {
            retain_available = true;
            let found = state.canonical.entries.iter().find(|entry| {
                entry.limit == limit && entry.value.downcast_ref::<T>() == Some(value)
            });
            if let Some(entry) = found {
                let bytes = entry.bytes.to_vec();
                #[cfg(test)]
                {
                    let mut state = state;
                    state.canonical.hits = state.canonical.hits.saturating_add(1);
                }
                return Ok(bytes);
            }
            #[cfg(test)]
            {
                let mut state = state;
                state.canonical.lookup_misses_available =
                    state.canonical.lookup_misses_available.saturating_add(1);
            }
        }
    }

    // This is the unchanged serializer and byte-bound refusal. No serializer
    // error or over-limit encoding is retained, including outside an owner or
    // on any unavailable TLS borrow/lock, poisoned state or capacity fallback.
    let bytes = serde_json::to_vec(value)?;
    ensure!(bytes.len() <= limit, "{bound_message}");
    let Some(owner) = owner.filter(|_| retain_available) else {
        return Ok(bytes);
    };
    let input_bytes = bytes
        .len()
        .checked_mul(2)
        .and_then(|heap| heap.checked_add(size_of::<T>()));
    let Some(input_bytes) = input_bytes.filter(|size| *size <= MAX_INPUT_BYTES) else {
        return Ok(bytes);
    };
    if bytes.len() > MAX_RECORD_BYTES {
        return Ok(bytes);
    }
    // Check the complete encoding and conservative typed-input budget before
    // cloning. The serialized copy has exactly its length, not spare capacity.
    // No caller serializer or clone runs under a cache lock.
    let input: Box<dyn Any + Send> = Box::new(value.clone());
    let encoded = bytes.clone().into_boxed_slice();
    let Ok(mut state) = owner.try_lock() else {
        return Ok(bytes);
    };
    let state = &mut state.canonical;
    if state
        .entries
        .iter()
        .any(|entry| entry.limit == limit && entry.value.downcast_ref::<T>() == Some(value))
    {
        return Ok(bytes);
    }
    while state.entries.len() >= MAX_ENTRIES
        || state.input_bytes.saturating_add(input_bytes) > MAX_INPUT_BYTES
        || state.output_bytes.saturating_add(encoded.len()) > MAX_OUTPUT_BYTES
    {
        #[cfg(test)]
        let pressure = (
            state.entries.len() >= MAX_ENTRIES,
            state.input_bytes.saturating_add(input_bytes) > MAX_INPUT_BYTES,
            state.output_bytes.saturating_add(encoded.len()) > MAX_OUTPUT_BYTES,
        );
        let Some(old) = state.entries.pop_front() else {
            return Ok(bytes);
        };
        state.input_bytes -= old.input_bytes;
        state.output_bytes -= old.bytes.len();
        #[cfg(test)]
        {
            state.evictions = state.evictions.saturating_add(1);
            // One removed record may relieve several simultaneous bounds.
            state.slot_pressure_evictions = state
                .slot_pressure_evictions
                .saturating_add(pressure.0 as u64);
            state.input_pressure_evictions = state
                .input_pressure_evictions
                .saturating_add(pressure.1 as u64);
            state.output_pressure_evictions = state
                .output_pressure_evictions
                .saturating_add(pressure.2 as u64);
        }
    }
    state.input_bytes += input_bytes;
    state.output_bytes += encoded.len();
    state.entries.push_back(Entry {
        value: input,
        limit,
        input_bytes,
        bytes: encoded,
        id_digest: None,
    });
    #[cfg(test)]
    {
        state.insertions = state.insertions.saturating_add(1);
        state.peak_entries = state.peak_entries.max(state.entries.len());
        state.peak_input_bytes = state.peak_input_bytes.max(state.input_bytes);
        state.peak_output_bytes = state.peak_output_bytes.max(state.output_bytes);
    }
    Ok(bytes)
}

/// Reuse one deterministic public ID only after the caller's original checks.
/// Full typed Eq and exact limit still select the existing canonical entry;
/// the explicit fixed domain must also match. No ID lookup adds an entry.
pub(crate) fn canonical_object_id<T: CanonicalIdValue>(value: &T) -> Result<Digest> {
    canonical_id(value, T::ID_LIMIT, T::ID_DOMAIN)
}

fn canonical_id<T: ParticipantCodecValue>(
    value: &T,
    limit: usize,
    domain: CanonicalIdDomain,
) -> Result<Digest> {
    let owner = active();
    let cached = owner.as_ref().and_then(|owner| {
        let state = owner.try_lock().ok()?;
        let bytes = state
            .canonical
            .entries
            .iter()
            .find(|entry| entry.limit == limit && entry.value.downcast_ref::<T>() == Some(value))
            .and_then(|entry| entry.id_digest)
            .filter(|fact| fact.domain == domain)?
            .bytes;
        #[cfg(test)]
        {
            let mut state = state;
            state.canonical.hits = state.canonical.hits.saturating_add(1);
        }
        Some(bytes)
    });
    if let Some(bytes) = cached {
        // The cache guard has dropped. Only the final owned hex string remains.
        return Ok(Digest(hex::encode(bytes)));
    }

    // Keep the original cold/fallback serializer, exact bound, preimage order
    // and one-shot SHA-256 outside every lock. Failed encodings retain no ID.
    let bytes = fresh_id(value, limit, domain)?;
    if let Some(owner) = owner.as_ref() {
        if let Ok(mut state) = owner.try_lock() {
            if let Some(entry) = state.canonical.entries.iter_mut().find(|entry| {
                entry.limit == limit && entry.value.downcast_ref::<T>() == Some(value)
            }) {
                // One fixed slot only. A different domain uses fresh hashing;
                // do not replace a prior domain, add entries or promote FIFO.
                if entry.id_digest.is_none() {
                    entry.id_digest = Some(IdDigest { domain, bytes });
                }
            }
        }
    }
    Ok(Digest(hex::encode(bytes)))
}

fn fresh_id<T: ParticipantCodecValue>(
    value: &T,
    limit: usize,
    domain: CanonicalIdDomain,
) -> Result<[u8; 32]> {
    let text = domain.text();
    let message = if matches!(
        domain,
        CanonicalIdDomain::BindingGrant
            | CanonicalIdDomain::GovernancePolicy
            | CanonicalIdDomain::EpochRecipients
    ) {
        // Admission, governance and epoch recipients encode first, then allocate the
        // full preimage. Preserve refusal before any domain-prefix allocation.
        let raw = canonical_bytes(value, limit, domain.bound_message())?;
        let mut message = Vec::with_capacity(text.len() + 1 + raw.len());
        message.extend_from_slice(text.as_bytes());
        message.push(0);
        message.extend_from_slice(&raw);
        message
    } else {
        // Participant/delegation originally allocate the domain prefix first.
        let mut message = text.as_bytes().to_vec();
        message.push(0);
        message.extend_from_slice(&canonical_bytes(value, limit, domain.bound_message())?);
        message
    };
    Ok(hash_id_preimage(&message))
}

fn hash_id_preimage(message: &[u8]) -> [u8; 32] {
    #[cfg(test)]
    ID_HASHES.with(|count| count.set(count.get().saturating_add(1)));
    Sha256::digest(message).into()
}

#[cfg(test)]
thread_local! {
    static ID_HASHES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests;



#[cfg(test)]
mod id_digest_tests;

#[cfg(test)]
mod policy_tests;

#[cfg(test)]
mod recipients_tests;

#[cfg(test)]
mod epoch_bound_tests;
