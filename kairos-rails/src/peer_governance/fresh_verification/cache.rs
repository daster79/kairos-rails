//! Bounded owner-local mathematical and exact canonical-encoding facts.
//! Encodings retain public declarations, not authority/expiry validation or a
//! current checkpoint, device-file bytes, a physical guard result, an opened
//! purpose key, or a received event permit.
use hpke::{kem::DhP256HkdfSha256, Kem, Serializable};
use p256::ecdsa::VerifyingKey;
use std::{
    cell::RefCell,
    collections::VecDeque,
    marker::PhantomData,
    rc::Rc,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

const MAX_ENTRIES: usize = 128;
const MAX_POINT_ENTRIES: usize = 128;
// A separate finite public-only budget; this does not alter signature limits.
const MAX_DELIVERY_POINT_ENTRIES: usize = 32;
const MAX_MESSAGE_BYTES: usize = 16 * 1024;
const MAX_RETAINED_BYTES: usize = 512 * 1024;
const FIXED_KEY_BYTES: usize = 33 + 64;

struct Entry {
    // The parser policy is fixed by this module: NIST P256/SHA256, canonical
    // compressed point and an already checked raw low-S signature. Complete
    // signed bytes include the caller's actual domain, not a hash-only key.
    public_key: [u8; 33],
    signature: [u8; 64],
    message: Zeroizing<Vec<u8>>,
}
struct PublicPointEntry {
    encoding: [u8; 33],
    verifier: VerifyingKey,
}
type DeliveryPoint = <DhP256HkdfSha256 as Kem>::PublicKey;
struct DeliveryPointEntry {
    encoding: [u8; 65],
    point: DeliveryPoint,
}
#[derive(Default)]
struct State {
    entries: VecDeque<Entry>,
    retained_bytes: usize,
    public_points: VecDeque<PublicPointEntry>,
    delivery_points: VecDeque<DeliveryPointEntry>,
    canonical: canonical::State,
    #[cfg(test)]
    hits: u64,
    #[cfg(test)]
    point_hits: u64,
    #[cfg(test)]
    delivery_point_hits: u64,
}

thread_local! {
    static ACTIVE: RefCell<Option<Arc<Mutex<State>>>> = const { RefCell::new(None) };
    #[cfg(test)]
    static FRESH_RUNS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    #[cfg(test)]
    static FRESH_POINT_PARSES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    #[cfg(test)]
    static FRESH_DELIVERY_POINT_PARSES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// One Native owner's private, memory-only mathematical and codec facts.
/// Send storage preserves existing supervised worker handoff. No Clone, serde,
/// public extraction or cross-owner/global/persisted cache is supplied.
#[derive(Default)]
pub(crate) struct OwnerSignatureMathCache {
    state: Arc<Mutex<State>>,
}

impl OwnerSignatureMathCache {
    pub(crate) fn enter(&self) -> Scope {
        // No RefCell borrow or cache lock survives this operation. The guarded
        // action is synchronous: nested actual owners replace the scope, and
        // Drop restores the exact prior owner on success, Err or unwind.
        let previous = ACTIVE.with(|active| active.borrow_mut().replace(self.state.clone()));
        Scope {
            previous,
            _same_thread: PhantomData,
        }
    }
    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> (usize, usize, u64) {
        let state = self.state.lock().unwrap();
        (state.entries.len(), state.retained_bytes, state.hits)
    }
    #[cfg(test)]
    pub(crate) fn delivery_point_snapshot(&self) -> (usize, u64) {
        let state = self.state.lock().unwrap();
        (state.delivery_points.len(), state.delivery_point_hits)
    }
    #[cfg(test)]
    pub(crate) fn point_snapshot(&self) -> (usize, u64) {
        let state = self.state.lock().unwrap();
        (state.public_points.len(), state.point_hits)
    }
    #[cfg(test)]
    pub(crate) fn canonical_pressure_snapshot(&self) -> Option<[u64; 13]> {
        Some(self.state.try_lock().ok()?.canonical.pressure_snapshot())
    }
    #[cfg(test)]
    pub(crate) fn canonical_snapshot(&self) -> (usize, usize, usize, u64) {
        self.state.lock().unwrap().canonical.snapshot()
    }
}

pub(crate) struct Scope {
    previous: Option<Arc<Mutex<State>>>,
    // A synchronous scope must not move to another thread and restore its TLS.
    _same_thread: PhantomData<Rc<()>>,
}
impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.with(|active| *active.borrow_mut() = self.previous.take());
    }
}

fn active() -> Option<Arc<Mutex<State>>> {
    ACTIVE.with(|active| active.try_borrow().ok().and_then(|slot| slot.clone()))
}

mod canonical;
pub(crate) use canonical::{
    admission_canonical_bytes, canonical_object_id, delegation_canonical_bytes,
    epoch_binding_canonical_bytes, governance_policy_canonical_bytes, participant_canonical_bytes,
    CanonicalIdDomain, CanonicalIdValue, ParticipantCodecValue,
};

pub(super) fn contains(public_key: &[u8], signature: &[u8], message: &[u8]) -> bool {
    if message.len() > MAX_MESSAGE_BYTES {
        return false;
    }
    let Some(cache) = active() else {
        return false;
    };
    let Ok(state) = cache.try_lock() else {
        return false;
    };
    let matched = state.entries.iter().any(|entry| {
        entry.public_key.as_slice() == public_key
            && entry.signature.as_slice() == signature
            && entry.message.as_slice() == message
    });
    #[cfg(test)]
    {
        let mut state = state;
        if matched {
            state.hits = state.hits.saturating_add(1);
        }
    }
    // No production mutation or actual cryptographic call under this lock.
    // The numeric hit count above is test-only, never runtime authority.
    matched
}

pub(super) fn retain_success(public_key: &[u8], signature: &[u8], message: &[u8]) {
    if message.len() > MAX_MESSAGE_BYTES {
        return;
    }
    let Ok(public_key) = <[u8; 33]>::try_from(public_key) else {
        return;
    };
    let Ok(signature) = <[u8; 64]>::try_from(signature) else {
        return;
    };
    let Some(cache) = active() else {
        return;
    };
    let Ok(mut state) = cache.try_lock() else {
        return;
    };
    if state.entries.iter().any(|entry| {
        entry.public_key == public_key
            && entry.signature == signature
            && entry.message.as_slice() == message
    }) {
        return;
    }
    let size = FIXED_KEY_BYTES + message.len();
    while state.entries.len() >= MAX_ENTRIES
        || state.retained_bytes.saturating_add(size) > MAX_RETAINED_BYTES
    {
        let Some(old) = state.entries.pop_front() else {
            return;
        };
        state.retained_bytes -= FIXED_KEY_BYTES + old.message.len();
    }
    state.entries.push_back(Entry {
        public_key,
        signature,
        message: Zeroizing::new(message.to_vec()),
    });
    state.retained_bytes += size;
}

#[cfg(test)]
pub(super) fn record_fresh_run() {
    FRESH_RUNS.with(|runs| runs.set(runs.get().saturating_add(1)));
}
#[cfg(test)]
fn fresh_runs() -> u64 {
    FRESH_RUNS.with(std::cell::Cell::get)
}

#[cfg(test)]
mod tests;

// A typed public point is an immutable mathematical fact, not membership.
// Text grammar and canonical re-encoding remain the caller's fresh checks.
// Other SEC1 forms always use the original parser and are never inserted.
pub(super) fn public_point(encoding: &[u8]) -> Option<VerifyingKey> {
    if encoding.len() != 33 || !matches!(encoding.first(), Some(2 | 3)) {
        return None;
    }
    let cache = active()?;
    let state = cache.try_lock().ok()?;
    let found = state
        .public_points
        .iter()
        .find(|entry| entry.encoding.as_slice() == encoding)
        .map(|entry| entry.verifier);
    #[cfg(test)]
    {
        let mut state = state;
        if found.is_some() {
            state.point_hits = state.point_hits.saturating_add(1);
        }
    }
    found
}

pub(super) fn retain_public_point(encoding: &[u8], verifier: &VerifyingKey) {
    if encoding.len() != 33
        || !matches!(encoding.first(), Some(2 | 3))
        || verifier.to_sec1_point(true).as_bytes() != encoding
    {
        return;
    }
    let Ok(encoding) = <[u8; 33]>::try_from(encoding) else {
        return;
    };
    let Some(cache) = active() else {
        return;
    };
    let Ok(mut state) = cache.try_lock() else {
        return;
    };
    if state
        .public_points
        .iter()
        .any(|entry| entry.encoding == encoding)
    {
        return;
    }
    if state.public_points.len() >= MAX_POINT_ENTRIES {
        state.public_points.pop_front();
    }
    state.public_points.push_back(PublicPointEntry {
        encoding,
        verifier: *verifier,
    });
}

#[cfg(test)]
pub(super) fn record_fresh_point_parse() {
    FRESH_POINT_PARSES.with(|count| count.set(count.get().saturating_add(1)));
}
#[cfg(test)]
fn fresh_point_parses() -> u64 {
    FRESH_POINT_PARSES.with(std::cell::Cell::get)
}



// The delivery parser and encapsulated-key parser remain distinct. Entries
// contain only the stock public point produced by a successful original parser.
// No lock or active TLS borrow survives these lookup/retention calls.
pub(super) fn delivery_point(encoding: &[u8]) -> Option<DeliveryPoint> {
    if encoding.len() != 65 || encoding.first() != Some(&4) {
        return None;
    }
    let cache = active()?;
    let state = cache.try_lock().ok()?;
    let found = state
        .delivery_points
        .iter()
        .find(|entry| entry.encoding.as_slice() == encoding)
        .map(|entry| entry.point.clone());
    #[cfg(test)]
    {
        let mut state = state;
        if found.is_some() {
            state.delivery_point_hits = state.delivery_point_hits.saturating_add(1);
        }
    }
    found
}

pub(super) fn retain_delivery_point(encoding: &[u8], point: &DeliveryPoint) {
    if encoding.len() != 65 || encoding.first() != Some(&4) {
        return;
    }
    let Some(cache) = active() else {
        return;
    };
    if &point.to_bytes()[..] != encoding {
        return;
    }
    let Ok(encoding) = <[u8; 65]>::try_from(encoding) else {
        return;
    };
    let Ok(mut state) = cache.try_lock() else {
        return;
    };
    if state
        .delivery_points
        .iter()
        .any(|entry| entry.encoding == encoding)
    {
        return;
    }
    if state.delivery_points.len() >= MAX_DELIVERY_POINT_ENTRIES {
        state.delivery_points.pop_front();
    }
    state.delivery_points.push_back(DeliveryPointEntry {
        encoding,
        point: point.clone(),
    });
}

#[cfg(test)]
pub(super) fn record_fresh_delivery_point_parse() {
    FRESH_DELIVERY_POINT_PARSES.with(|count| count.set(count.get().saturating_add(1)));
}
#[cfg(test)]
fn fresh_delivery_point_parses() -> u64 {
    FRESH_DELIVERY_POINT_PARSES.with(std::cell::Cell::get)
}
#[cfg(test)]
mod delivery_point_tests;
