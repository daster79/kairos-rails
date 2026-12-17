//! Selected torrent-client telemetry, never an earning proof by itself.
//!
//! Endpoint counters are untrusted local observations. They provide neither
//! remote usefulness nor continuous storage retention. A restarted observer must
//! create a new stream and baseline; it must not resume an exported sample.
use crate::{
    peer_governance::{Digest, TorrentHash},
    peer_turns::MAX_VALUE,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

pub const MAX_SAMPLE_BYTES: usize = 4096;
/// A bounded polling gap is distinct from offline goodwill recharge.
pub const MAX_SAMPLE_GAP_MS: u64 = 300_000;
/// qBittorrent's whole-second seed timer can straddle one endpoint tick.
pub const SEED_TIMER_QUANTUM_MS: u64 = 1000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSample {
    pub version: u8,
    /// Fresh opaque identity of one selected original client/observer lifetime.
    pub stream: Digest,
    pub torrent: TorrentHash,
    pub sequence: u64,
    /// Monotonic elapsed time in this observer lifetime; never a UTC clock.
    pub elapsed_ms: u64,
    pub uploaded_bytes: u64,
    pub reported_seed_ms: u64,
    /// A local endpoint report, not verified physical storage or retention.
    pub reported_completed_bytes: u64,
    pub actively_seeding: bool,
}
impl LocalSample {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "Unsupported local meter sample version");
        ensure!(
            (1..=MAX_VALUE).contains(&self.sequence)
                && [
                    self.elapsed_ms,
                    self.uploaded_bytes,
                    self.reported_seed_ms,
                    self.reported_completed_bytes
                ]
                .into_iter()
                .all(|v| v <= MAX_VALUE),
            "Local meter sample exceeds bounded counter representation"
        );
        Ok(())
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_SAMPLE_BYTES,
            "Local sample exceeds four KiB"
        );
        Ok(bytes)
    }
    /// Wire input remains untrusted even when strict decoding succeeds.
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_SAMPLE_BYTES && bytes.first() == Some(&b'{'),
            "Local sample requires a bounded canonical object"
        );
        let sample: Self = serde_json::from_slice(bytes)?;
        ensure!(
            sample.canonical_bytes()? == bytes,
            "Noncanonical local sample"
        );
        Ok(sample)
    }
}

/// A retained local difference with private fields, not an entitlement. No
/// deserializer accepts a claimed derived delta. Its counters still originate
/// from an untrusted selected client and require separate issuer acceptance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LocalDelta {
    stream: Digest,
    torrent: TorrentHash,
    first_sample: Digest,
    last_sample: Digest,
    first_sequence: u64,
    last_sequence: u64,
    start_elapsed_ms: u64,
    end_elapsed_ms: u64,
    uploaded_bytes: u64,
    seed_time_lower_bound_ms: u64,
    minimum_endpoint_completed_bytes: u64,
}
impl LocalDelta {
    pub fn between(first: &LocalSample, last: &LocalSample) -> Result<Self> {
        let first_bytes = first.canonical_bytes()?;
        let last_bytes = last.canonical_bytes()?;
        ensure!(
            first.stream == last.stream && first.torrent == last.torrent,
            "Selected local meter stream or torrent changed; establish a new baseline"
        );
        ensure!(
            last.sequence
                == first
                    .sequence
                    .checked_add(1)
                    .context("Sample sequence overflow")?,
            "Local sample sequence is repeated, skipped or out of order"
        );
        let elapsed = last
            .elapsed_ms
            .checked_sub(first.elapsed_ms)
            .context("Monotonic sample clock regressed")?;
        ensure!(
            (1..=MAX_SAMPLE_GAP_MS).contains(&elapsed),
            "Local sample gap must be positive and no longer than five minutes"
        );
        let uploaded_bytes = last
            .uploaded_bytes
            .checked_sub(first.uploaded_bytes)
            .context("Client upload counter reset; establish a new stream baseline")?;
        let seed_ms = last
            .reported_seed_ms
            .checked_sub(first.reported_seed_ms)
            .context("Client seed timer reset; establish a new stream baseline")?;
        ensure!(
            seed_ms <= elapsed + SEED_TIMER_QUANTUM_MS,
            "Client seed timer advanced beyond bounded monotonic sample time"
        );
        let seed_time_lower_bound_ms = if first.actively_seeding && last.actively_seeding {
            seed_ms.saturating_sub(SEED_TIMER_QUANTUM_MS).min(elapsed)
        } else {
            0
        };
        Ok(Self {
            stream: first.stream.clone(),
            torrent: first.torrent.clone(),
            first_sample: Digest::hash(first_bytes),
            last_sample: Digest::hash(last_bytes),
            first_sequence: first.sequence,
            last_sequence: last.sequence,
            start_elapsed_ms: first.elapsed_ms,
            end_elapsed_ms: last.elapsed_ms,
            uploaded_bytes,
            seed_time_lower_bound_ms,
            minimum_endpoint_completed_bytes: first
                .reported_completed_bytes
                .min(last.reported_completed_bytes),
        })
    }
    pub fn id(&self) -> Result<Digest> {
        let mut bytes = b"kairos-local-torrent-meter-delta-v1\0".to_vec();
        bytes.extend(serde_json::to_vec(self)?);
        Ok(Digest::hash(bytes))
    }
    pub fn stream(&self) -> &Digest {
        &self.stream
    }
    pub fn torrent(&self) -> &TorrentHash {
        &self.torrent
    }
    pub fn elapsed_ms(&self) -> u64 {
        self.end_elapsed_ms - self.start_elapsed_ms
    }
    pub fn uploaded_bytes(&self) -> u64 {
        self.uploaded_bytes
    }
    pub fn seed_time_lower_bound_ms(&self) -> u64 {
        self.seed_time_lower_bound_ms
    }
    pub fn minimum_endpoint_completed_bytes(&self) -> u64 {
        self.minimum_endpoint_completed_bytes
    }
}

/// One mutable observer owns one baseline. Failed observations poison this
/// cursor, including counter reset or a changed selected client. Restoring old
/// JSON cannot revive it. This is an in-memory cursor, not durable anti-rollback
/// storage; a new owner starts a new stream and receives no prior interval.
#[derive(Debug)]
pub struct LocalCursor {
    previous: LocalSample,
    unavailable: bool,
}
impl LocalCursor {
    pub fn start(first: LocalSample) -> Result<Self> {
        first.validate()?;
        ensure!(
            first.sequence == 1,
            "A local observer must start at sample one"
        );
        Ok(Self {
            previous: first,
            unavailable: false,
        })
    }
    pub fn observe(&mut self, next: LocalSample) -> Result<LocalDelta> {
        ensure!(!self.unavailable, "Local meter cursor is unavailable");
        match LocalDelta::between(&self.previous, &next) {
            Ok(delta) => {
                self.previous = next;
                Ok(delta)
            }
            Err(error) => {
                self.unavailable = true;
                Err(error)
            }
        }
    }
    /// Network/process/parse failures are gaps, never silently skipped samples.
    pub fn invalidate(&mut self) {
        self.unavailable = true;
    }
}

const ELIGIBILITY_DOMAIN: &[u8] = b"kairos-torrent-meter-useful-eligibility-v1\0";
pub const MAX_ELIGIBILITY_BYTES: usize = 4096;
pub const MAX_RETAINED_STREAMS: usize = 128;
pub const MAX_ACCEPTED_ELIGIBILITY: usize = 4096;

use crate::{
    peer_chronos::{object, Contribution, Interval, Rates, ResourceTime},
    peer_governance::{PublicKey, Signature},
    peer_turns::{Policy, Scope},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey, VerifyingKey,
};
use std::collections::BTreeMap;

mod account;
mod useful_delivery;
pub(crate) use account::verify_meter_pair;
pub use account::PreparedMeterSharingQuote;
pub use account::{MeterEarningImport, MAX_METER_EARNING_BYTES};
pub use useful_delivery::{
    ApprovedUsefulDelivery, VerifiedDeliveryEarningImport, MAX_VERIFIED_DELIVERY_EARNING_BYTES,
};

/// One independently selected account is allowed to use several source swarms.
/// The selected account/member/issuer never come from a supplied signed object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MeterSelection {
    account_scope: Digest,
    member: PublicKey,
    issuer: PublicKey,
    policy: Policy,
}
impl MeterSelection {
    pub fn from_scope(scope: &Scope) -> Result<Self> {
        scope.validate()?;
        ensure!(
            scope.member != scope.issuer,
            "A member cannot attest its own useful sharing"
        );
        Ok(Self {
            account_scope: scope.id()?,
            member: scope.member.clone(),
            issuer: scope.issuer.clone(),
            policy: scope.policy.clone(),
        })
    }
}

/// This is the pinned issuer's separate useful-resource decision. A valid
/// signature authenticates that decision; it cannot prove a client counter or
/// that an arbitrary useful-evidence digest is true. Local telemetry alone is
/// insufficient. Storage/CPU/RAM are deliberately absent from this contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibilityClaims {
    pub version: u8,
    pub account_scope: Digest,
    pub local_delta: Digest,
    /// Independently reviewed evidence, for example the recipient's verified
    /// content delivery event. It must identify one particular accepted interval,
    /// not merely a reusable content digest. Authenticity remains an issuer duty.
    pub useful_evidence: Digest,
    pub issued_at_ms: u64,
    #[serde(deserialize_with = "object")]
    pub interval: Interval,
    pub eligible_served_bytes: u64,
}
impl EligibilityClaims {
    fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "Unsupported torrent eligibility version");
        ensure!(
            (1..=MAX_VALUE).contains(&self.interval.sequence)
                && self.interval.start_ms < self.interval.end_ms
                && self.interval.end_ms <= self.issued_at_ms
                && self.issued_at_ms <= MAX_VALUE
                && self.eligible_served_bytes <= MAX_VALUE,
            "Eligibility has an invalid sequence, counter or finished interval"
        );
        Ok(())
    }
    fn check(&self, selection: &MeterSelection, delta: &LocalDelta, at_ms: u64) -> Result<()> {
        self.validate()?;
        ensure!(
            at_ms <= MAX_VALUE && self.issued_at_ms <= at_ms,
            "Future-dated useful-resource eligibility"
        );
        ensure!(
            self.account_scope == selection.account_scope && self.local_delta == delta.id()?,
            "Eligibility differs from the selected account or exact retained local delta"
        );
        let duration = self.interval.end_ms - self.interval.start_ms;
        self.interval.validate(
            selection.policy.window_start(at_ms)?,
            selection.policy.window_end(at_ms)?,
            self.issued_at_ms,
            duration,
        )?;
        ensure!(
            duration <= delta.elapsed_ms(),
            "Eligible time exceeds the local monotonic window"
        );
        if self.eligible_served_bytes > 0 {
            ensure!(
                self.eligible_served_bytes <= delta.uploaded_bytes
                    && duration == delta.elapsed_ms(),
                "Whole-delta served bytes require the full observed interval and bounded volume"
            );
        } else {
            ensure!(
                duration <= delta.seed_time_lower_bound_ms,
                "Seed-duration eligibility exceeds the conservative reported seed timer"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEligibility {
    #[serde(deserialize_with = "object")]
    pub claims: EligibilityClaims,
    pub signature: Signature,
}
fn eligibility_bytes(claims: &EligibilityClaims) -> Result<Vec<u8>> {
    claims.validate()?;
    let mut bytes = ELIGIBILITY_DOMAIN.to_vec();
    bytes.extend(serde_json::to_vec(claims)?);
    ensure!(
        bytes.len() <= MAX_ELIGIBILITY_BYTES,
        "Eligibility exceeds four KiB"
    );
    Ok(bytes)
}
impl SignedEligibility {
    /// Explicit issuer action after separate evidence review. No automatic
    /// caller path signs this from presence, a resource offer or API telemetry.
    pub fn issue_reviewed(
        claims: EligibilityClaims,
        selection: &MeterSelection,
        delta: &LocalDelta,
        issuer: &SigningKey,
        at_ms: u64,
    ) -> Result<Self> {
        claims.check(selection, delta, at_ms)?;
        ensure!(
            PublicKey::from_signing_key(issuer) == selection.issuer,
            "Useful-resource signer differs from the independently selected issuer"
        );
        let signature: EcdsaSignature = issuer.sign(&eligibility_bytes(&claims)?);
        let signature = signature.normalize_s();
        let signed = Self {
            claims,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        signed.canonical_bytes()?;
        Ok(signed)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_ELIGIBILITY_BYTES,
            "Signed eligibility exceeds four KiB"
        );
        Ok(bytes)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_ELIGIBILITY_BYTES && bytes.first() == Some(&b'{'),
            "Signed eligibility requires a bounded canonical object"
        );
        let signed: Self = serde_json::from_slice(bytes)?;
        ensure!(
            signed.canonical_bytes()? == bytes,
            "Noncanonical signed eligibility"
        );
        Ok(signed)
    }
    fn verify(&self, selection: &MeterSelection, delta: &LocalDelta, at_ms: u64) -> Result<()> {
        self.canonical_bytes()?;
        self.claims.check(selection, delta, at_ms)?;
        let key = VerifyingKey::from_sec1_bytes(&hex::decode(selection.issuer.as_str())?)?;
        let signature =
            EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(self.signature.as_str())?)?;
        key.verify(&eligibility_bytes(&self.claims)?, &signature)
            .context("Invalid independently pinned useful-resource eligibility signature")
    }
}

#[derive(Clone, Debug)]
struct StreamFloor {
    torrent: TorrentHash,
    last_sample: Digest,
    last_sequence: u64,
    last_elapsed_ms: u64,
}
/// Derived only from checked acceptances. Clone is private account replay
/// scratch state, never a serializable/resumable meter owner or authority.
#[derive(Clone, Debug, Default)]
pub(crate) struct MeterFloors {
    streams: BTreeMap<Digest, StreamFloor>,
    accepted: BTreeMap<Digest, Digest>,
}
impl MeterFloors {
    pub(crate) fn accepted(&self, evidence: &Digest) -> Option<&Digest> {
        self.accepted.get(evidence)
    }
    pub(crate) fn check(&self, delta: &LocalDelta, evidence: &Digest) -> Result<()> {
        ensure!(
            self.accepted.len() < MAX_ACCEPTED_ELIGIBILITY && !self.accepted.contains_key(evidence),
            "Useful evidence was already consumed or the retained acceptance bound was reached"
        );
        if let Some(floor) = self.streams.get(&delta.stream) {
            ensure!(
                floor.torrent == delta.torrent
                    && floor.last_sample == delta.first_sample
                    && floor.last_sequence == delta.first_sequence
                    && floor.last_elapsed_ms == delta.start_elapsed_ms,
                "Local delta replays, overlaps or skips retained source samples"
            );
        } else {
            ensure!(
                self.streams.len() < MAX_RETAINED_STREAMS,
                "Retained local stream bound reached; rotate only with durable account history"
            );
            ensure!(
                delta.first_sequence == 1,
                "A new source stream requires its original first sample"
            );
        }
        Ok(())
    }
    pub(crate) fn retain(
        &mut self,
        delta: &LocalDelta,
        evidence: &Digest,
        acceptance: Digest,
    ) -> Result<()> {
        self.check(delta, evidence)?;
        self.accepted.insert(evidence.clone(), acceptance);
        self.streams.insert(
            delta.stream.clone(),
            StreamFloor {
                torrent: delta.torrent.clone(),
                last_sample: delta.last_sample.clone(),
                last_sequence: delta.last_sequence,
                last_elapsed_ms: delta.end_elapsed_ms,
            },
        );
        Ok(())
    }
}
/// A single owner arbitrates all source swarms for its selected account. Every
/// accepted local delta is consumed in full even if the issuer values less of
/// it. The sequence is intentionally neither Clone nor Deserialize. The host
/// must durably serialize acceptance/credit using its existing witnessed ledger;
/// this in-memory guard alone supplies no process-restart or global consensus.
#[derive(Debug)]
pub struct EligibilitySequence {
    selection: MeterSelection,
    last_sequence: u64,
    last_end_ms: u64,
    floors: MeterFloors,
}
/// Verified eligibility carries no balance, receipt, reservation or execution
/// permission. Its contribution still needs current retained carry, configured
/// rates, account sequence checks and separate signed receipt/import.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AcceptedMeterInterval {
    claims: EligibilityClaims,
    acceptance: Digest,
    selected_rates: Option<Digest>,
}
impl AcceptedMeterInterval {
    pub fn resources(&self) -> ResourceTime {
        ResourceTime {
            sharing_ms: self.claims.interval.end_ms - self.claims.interval.start_ms,
            served_bytes: self.claims.eligible_served_bytes,
            ..ResourceTime::default()
        }
    }
    pub fn contribution(&self, rates: &Rates, retained_carry: u64) -> Result<Contribution> {
        ensure!(self.selected_rates == Some(rates.id()?),
            "Creator earning rates are unconfigured or differ from the independently selected account");
        ensure!(
            rates.weights.sharing_ms > 0
                && rates.weights.cpu_ms == 0
                && rates.weights.ram_mib_ms == 0
                && rates.weights.storage_mib_ms == 0,
            "Torrent eligibility excludes unobserved CPU, RAM and storage integrals"
        );
        let resources = self.resources();
        rates.quote(&resources, retained_carry)?;
        Ok(Contribution {
            rates: rates.id()?,
            interval: self.claims.interval.clone(),
            resources,
            carry_in: retained_carry,
        })
    }
}
impl EligibilitySequence {
    /// Starting empty is not restoration of a prior account. A durable account
    /// must also reconstruct its original Chronos sequence/overlap history.
    pub fn start(selection: MeterSelection) -> Self {
        Self {
            selection,
            last_sequence: 0,
            last_end_ms: 0,
            floors: MeterFloors::default(),
        }
    }
    /// Validate everything before mutation; a denial consumes no sample or time.
    pub fn accept(
        &mut self,
        signed: &SignedEligibility,
        delta: &LocalDelta,
        at_ms: u64,
    ) -> Result<AcceptedMeterInterval> {
        signed.verify(&self.selection, delta, at_ms)?;
        ensure!(
            signed.claims.interval.sequence
                == self
                    .last_sequence
                    .checked_add(1)
                    .context("Eligibility sequence overflow")?,
            "Eligibility is not the next retained sequence"
        );
        ensure!(
            signed.claims.interval.start_ms >= self.last_end_ms,
            "Eligible sharing overlaps previously accepted time in this or another source swarm"
        );
        self.floors.check(delta, &signed.claims.useful_evidence)?;
        let accepted = AcceptedMeterInterval {
            claims: signed.claims.clone(),
            acceptance: Digest::hash(signed.canonical_bytes()?),
            selected_rates: self
                .selection
                .policy
                .earning
                .as_ref()
                .map(Rates::id)
                .transpose()?,
        };
        self.floors.retain(
            delta,
            &signed.claims.useful_evidence,
            accepted.acceptance.clone(),
        )?;
        self.last_sequence = signed.claims.interval.sequence;
        self.last_end_ms = signed.claims.interval.end_ms;
        Ok(accepted)
    }
}

#[cfg(test)]
mod floor_tests {
    use super::*;
    fn sample(stream: &Digest, sequence: u64) -> Result<LocalSample> {
        Ok(LocalSample {
            version: 1,
            stream: stream.clone(),
            torrent: TorrentHash::parse("a".repeat(40))?,
            sequence,
            elapsed_ms: sequence - 1,
            uploaded_bytes: sequence - 1,
            reported_seed_ms: 0,
            reported_completed_bytes: 0,
            actively_seeding: false,
        })
    }
    #[test]
    fn derived_floor_caps_refuse_new_sources_but_keep_existing_continuity() -> Result<()> {
        let mut floors = MeterFloors::default();
        for ordinal in 0..MAX_RETAINED_STREAMS {
            let stream = Digest::hash(format!("bounded source {ordinal}"));
            let delta = LocalDelta::between(&sample(&stream, 1)?, &sample(&stream, 2)?)?;
            floors.retain(
                &delta,
                &Digest::hash(format!("event {ordinal}")),
                Digest::hash("checked acceptance"),
            )?;
        }
        let new = Digest::hash("source beyond retained cap");
        let delta = LocalDelta::between(&sample(&new, 1)?, &sample(&new, 2)?)?;
        assert!(floors
            .retain(
                &delta,
                &Digest::hash("new event"),
                Digest::hash("acceptance")
            )
            .is_err());
        assert_eq!(floors.streams.len(), MAX_RETAINED_STREAMS);
        let stream = Digest::hash("bounded source 0");
        let delta = LocalDelta::between(&sample(&stream, 2)?, &sample(&stream, 3)?)?;
        floors.retain(
            &delta,
            &Digest::hash("valid old source continuation"),
            Digest::hash("acceptance"),
        )?;
        Ok(())
    }
    #[test]
    fn derived_floor_acceptance_cap_is_lifetime_and_denial_consumes_nothing() -> Result<()> {
        let mut floors = MeterFloors::default();
        let stream = Digest::hash("single bounded source");
        for ordinal in 0..MAX_ACCEPTED_ELIGIBILITY {
            let first = u64::try_from(ordinal)? + 1;
            let delta =
                LocalDelta::between(&sample(&stream, first)?, &sample(&stream, first + 1)?)?;
            floors.retain(
                &delta,
                &Digest::hash(format!("event {ordinal}")),
                Digest::hash("acceptance"),
            )?;
        }
        let first = u64::try_from(MAX_ACCEPTED_ELIGIBILITY)? + 1;
        let delta = LocalDelta::between(&sample(&stream, first)?, &sample(&stream, first + 1)?)?;
        assert!(floors
            .retain(
                &delta,
                &Digest::hash("event after cap"),
                Digest::hash("acceptance")
            )
            .is_err());
        assert_eq!(floors.accepted.len(), MAX_ACCEPTED_ELIGIBILITY);
        assert_eq!(floors.streams[&stream].last_sequence, first);
        Ok(())
    }
}
