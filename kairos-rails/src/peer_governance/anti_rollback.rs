//! Offline multi-observer shared recovery floor and anti-rollback agreement.
//!
//! A single local encrypted journal cannot detect restoration of an entire older
//! valid backup unless evaluated against a newer independently retained floor.
//! This module defines canonical, strictly bounded public recovery floors and
//! signed cold-start observer observations, plus a pure agreement evaluator that
//! either agrees on a strictly compatible linear chain descending from the floor
//! or freezes explicitly on rollback, local freeze, overflow, or split-brain
//! divergent certified branches.
use super::{
    bounded, object_id, parse_bounded, sign, strictly_sorted, verify, Certificate, Checkpoint,
    Digest, PinnedGenesis, PublicKey, Signature, MAX_MEMBERS,
};
use crate::peer_governance_state::{
    CheckpointFloor, ConflictEvidence, JournalView, MAX_CERTIFICATES,
};
use anyhow::{ensure, Context, Result};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SHARED_RECOVERY_FLOOR_VERSION: u8 = 1;
const FLOOR_DOMAIN: &str = "kairos-shared-recovery-floor-v1";
const OBSERVATION_DOMAIN: &str = "kairos-observer-floor-observation-v1";
const FLOOR_DELTA_OBSERVATION_DOMAIN: &str = "kairos-observer-floor-delta-observation-v1";

/// Compact cryptographic anchor binding a floor-delta `SignedObserverObservation`
/// to an exact verified floor `Checkpoint` (and optional checkpoint snapshot
/// digest) so observations carry only delta certificates strictly above
/// `floor_epoch` and stay well under `MAX_BYTES` (64 KiB) even at epoch 10,000+.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FloorDeltaAnchor {
    pub floor_epoch: u64,
    pub floor_checkpoint: Digest,
    pub floor_policy_id: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_snapshot_digest: Option<Digest>,
}

impl FloorDeltaAnchor {
    pub fn from_checkpoint(
        floor_checkpoint: &Checkpoint,
        checkpoint_snapshot_digest: Option<Digest>,
    ) -> Result<Self> {
        Ok(Self {
            floor_epoch: floor_checkpoint.epoch(),
            floor_checkpoint: floor_checkpoint.id().clone(),
            floor_policy_id: floor_checkpoint.policy_id()?,
            checkpoint_snapshot_digest,
        })
    }

    pub fn validate(
        &self,
        floor: &SharedRecoveryFloor,
        floor_checkpoint: &Checkpoint,
        expected_snapshot_digest: Option<&Digest>,
    ) -> Result<()> {
        ensure!(
            self.floor_epoch == floor.floor_epoch
                && self.floor_checkpoint == floor.floor_checkpoint
                && self.floor_epoch == floor_checkpoint.epoch()
                && &self.floor_checkpoint == floor_checkpoint.id()
                && self.floor_policy_id == floor_checkpoint.policy_id()?,
            "Floor delta anchor differs from verified floor checkpoint or policy"
        );
        if let Some(expected_snapshot) = expected_snapshot_digest {
            ensure!(
                self.checkpoint_snapshot_digest.as_ref() == Some(expected_snapshot),
                "Floor delta anchor checkpoint_snapshot_digest differs from expected snapshot pin"
            );
        }
        Ok(())
    }
}

/// Independently retained recovery floor shared across at least two enrolled
/// observers to detect whole-store rollback and cross-observer divergence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedRecoveryFloor {
    pub version: u8,
    pub genesis_pin: Digest,
    pub room: String,
    pub floor_epoch: u64,
    pub floor_checkpoint: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_clock_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_replay_generation: Option<u64>,
    pub required_observers: Vec<PublicKey>,
}

impl SharedRecoveryFloor {
    pub fn new(
        pinned_checkpoint: &Checkpoint,
        mut required_observers: Vec<PublicKey>,
        minimum_clock_ms: Option<u64>,
        minimum_replay_generation: Option<u64>,
    ) -> Result<Self> {
        required_observers.sort();
        let floor = Self {
            version: SHARED_RECOVERY_FLOOR_VERSION,
            genesis_pin: pinned_checkpoint.genesis_id().clone(),
            room: pinned_checkpoint.room().to_owned(),
            floor_epoch: pinned_checkpoint.epoch(),
            floor_checkpoint: pinned_checkpoint.id().clone(),
            minimum_clock_ms,
            minimum_replay_generation,
            required_observers,
        };
        floor.validate(pinned_checkpoint)?;
        Ok(floor)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let floor: Self = parse_bounded(bytes)?;
        floor.validate_format()?;
        Ok(floor)
    }

    pub(crate) fn validate_format(&self) -> Result<()> {
        ensure!(
            self.version == SHARED_RECOVERY_FLOOR_VERSION,
            "Unsupported shared recovery floor version"
        );
        ensure!(
            crate::valid_id(&self.room),
            "Invalid shared recovery floor room"
        );
        ensure!(
            self.required_observers.len() >= 2
                && self.required_observers.len() <= MAX_MEMBERS
                && strictly_sorted(&self.required_observers),
            "Shared recovery floor requires between 2 and {MAX_MEMBERS} unique sorted observer keys"
        );
        bounded(self)?;
        Ok(())
    }

    /// Verify exact epoch/checkpoint binding and that every required observer
    /// is an enrolled member (including governors) in the pinned checkpoint policy.
    pub fn validate(&self, pinned_checkpoint: &Checkpoint) -> Result<()> {
        self.validate_format()?;
        ensure!(
            &self.genesis_pin == pinned_checkpoint.genesis_id()
                && self.room == pinned_checkpoint.room()
                && self.floor_epoch == pinned_checkpoint.epoch()
                && &self.floor_checkpoint == pinned_checkpoint.id(),
            "Shared recovery floor does not match the pinned checkpoint"
        );
        let enrolled: BTreeSet<&PublicKey> = pinned_checkpoint
            .policy()
            .members
            .iter()
            .map(|member| &member.key)
            .collect();
        for observer in &self.required_observers {
            ensure!(
                enrolled.contains(observer),
                "Required observer is not an enrolled policy member at the pinned floor checkpoint"
            );
        }
        Ok(())
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate_format()?;
        object_id(FLOOR_DOMAIN, self)
    }

    pub fn checkpoint_floor(&self) -> CheckpointFloor {
        CheckpointFloor::new(self.floor_epoch, self.floor_checkpoint.clone())
    }
}

/// Cold-start observation of one observer's local encrypted journal evaluated
/// against a pinned `SharedRecoveryFloor`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ObserverColdState {
    Healthy {
        view: JournalView,
        encrypted_record_sha256: Digest,
        head_certificates: Vec<Certificate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_clock_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_replay_generation: Option<u64>,
    },
    Frozen {
        view: JournalView,
        encrypted_record_sha256: Digest,
        conflicts: Vec<ConflictEvidence>,
        evidence_overflowed: bool,
        conflict_certificates: Vec<Certificate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_clock_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_replay_generation: Option<u64>,
    },
    RollbackOrBranchRefused {
        observed_encrypted_record_sha256: Digest,
        floor_epoch: u64,
        floor_checkpoint: Digest,
    },
}

type DeltaObservationBody<'a> = (
    u8,
    &'a Digest,
    &'a str,
    &'a Digest,
    &'a Digest,
    &'a PublicKey,
    &'a ObserverColdState,
    &'a FloorDeltaAnchor,
);

/// Signed cold-start floor observation emitted by one required observer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedObserverObservation {
    pub version: u8,
    pub genesis_pin: Digest,
    pub room: String,
    pub shared_floor_id: Digest,
    pub recovery_challenge: Digest,
    pub observer: PublicKey,
    pub state: ObserverColdState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor_anchor: Option<FloorDeltaAnchor>,
    pub signature: Signature,
}

impl SignedObserverObservation {
    fn body(
        &self,
    ) -> (
        u8,
        &Digest,
        &str,
        &Digest,
        &Digest,
        &PublicKey,
        &ObserverColdState,
    ) {
        (
            self.version,
            &self.genesis_pin,
            &self.room,
            &self.shared_floor_id,
            &self.recovery_challenge,
            &self.observer,
            &self.state,
        )
    }

    fn delta_body<'a>(&'a self, anchor: &'a FloorDeltaAnchor) -> DeltaObservationBody<'a> {
        (
            self.version,
            &self.genesis_pin,
            &self.room,
            &self.shared_floor_id,
            &self.recovery_challenge,
            &self.observer,
            &self.state,
            anchor,
        )
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        parse_bounded(bytes)
    }

    pub fn sign(
        floor: &SharedRecoveryFloor,
        genesis: &PinnedGenesis,
        recovery_challenge: Digest,
        state: ObserverColdState,
        key: &SigningKey,
    ) -> Result<Self> {
        floor.validate_format()?;
        let shared_floor_id = floor.id()?;
        let genesis_checkpoint = genesis.verify(&floor.genesis_pin)?;
        ensure!(
            genesis.genesis.room == floor.room,
            "Genesis room does not match shared recovery floor"
        );
        if floor.floor_epoch == 0 {
            floor.validate(&genesis_checkpoint)?;
        }
        let observer = PublicKey::from_signing_key(key);
        ensure!(
            floor.required_observers.contains(&observer),
            "Observer key is not listed in the shared recovery floor"
        );
        verify_state(&state, floor, genesis, &genesis_checkpoint)?;
        let body = (
            SHARED_RECOVERY_FLOOR_VERSION,
            &floor.genesis_pin,
            floor.room.as_str(),
            &shared_floor_id,
            &recovery_challenge,
            &observer,
            &state,
        );
        let signature = sign(OBSERVATION_DOMAIN, &body, key)?;
        let observation = Self {
            version: SHARED_RECOVERY_FLOOR_VERSION,
            genesis_pin: floor.genesis_pin.clone(),
            room: floor.room.clone(),
            shared_floor_id,
            recovery_challenge,
            observer,
            state,
            floor_anchor: None,
            signature,
        };
        bounded(&observation)?;
        Ok(observation)
    }

    /// Sign a compact floor-delta observation anchored to a verified floor
    /// `Checkpoint` (and optional checkpoint snapshot digest) so `state` carries
    /// only delta certificates strictly above `floor.floor_epoch`, staying well
    /// below `MAX_BYTES` (64 KiB) even at epoch 10,000+.
    pub fn from_floor_delta(
        floor: &SharedRecoveryFloor,
        genesis: &PinnedGenesis,
        floor_checkpoint: &Checkpoint,
        recovery_challenge: Digest,
        checkpoint_snapshot_digest: Option<Digest>,
        state: ObserverColdState,
        key: &SigningKey,
    ) -> Result<Self> {
        floor.validate(floor_checkpoint)?;
        let shared_floor_id = floor.id()?;
        genesis.verify(&floor.genesis_pin)?;
        ensure!(
            genesis.genesis.room == floor.room
                && floor_checkpoint.genesis_id() == &floor.genesis_pin
                && floor_checkpoint.room() == floor.room,
            "Verified floor checkpoint differs from pinned genesis or shared recovery floor"
        );
        let observer = PublicKey::from_signing_key(key);
        ensure!(
            floor.required_observers.contains(&observer),
            "Observer key is not listed in the shared recovery floor"
        );
        let anchor =
            FloorDeltaAnchor::from_checkpoint(floor_checkpoint, checkpoint_snapshot_digest)?;
        verify_state_above_floor(&state, floor, genesis, floor_checkpoint)?;
        let body: DeltaObservationBody<'_> = (
            SHARED_RECOVERY_FLOOR_VERSION,
            &floor.genesis_pin,
            floor.room.as_str(),
            &shared_floor_id,
            &recovery_challenge,
            &observer,
            &state,
            &anchor,
        );
        let signature = sign(FLOOR_DELTA_OBSERVATION_DOMAIN, &body, key)?;
        let observation = Self {
            version: SHARED_RECOVERY_FLOOR_VERSION,
            genesis_pin: floor.genesis_pin.clone(),
            room: floor.room.clone(),
            shared_floor_id,
            recovery_challenge,
            observer,
            state,
            floor_anchor: Some(anchor),
            signature,
        };
        bounded(&observation)?;
        Ok(observation)
    }

    pub fn verify(
        &self,
        floor: &SharedRecoveryFloor,
        genesis: &PinnedGenesis,
        expected_challenge: &Digest,
    ) -> Result<()> {
        self.verify_internal(floor, genesis, expected_challenge)
            .map(|_| ())
    }

    /// Verify a floor-delta (or full-chain) observation against an independently
    /// verified `floor_checkpoint` and optional pinned checkpoint snapshot digest.
    pub fn verify_above_floor(
        &self,
        floor: &SharedRecoveryFloor,
        genesis: &PinnedGenesis,
        floor_checkpoint: &Checkpoint,
        expected_challenge: &Digest,
        expected_snapshot_digest: Option<&Digest>,
    ) -> Result<()> {
        self.verify_above_floor_internal(
            floor,
            genesis,
            floor_checkpoint,
            expected_challenge,
            expected_snapshot_digest,
        )
        .map(|_| ())
    }

    fn verify_internal(
        &self,
        floor: &SharedRecoveryFloor,
        genesis: &PinnedGenesis,
        expected_challenge: &Digest,
    ) -> Result<VerifiedObservation> {
        bounded(self)?;
        ensure!(
            self.floor_anchor.is_none(),
            "Floor-delta observer observation requires verify_above_floor with a verified floor checkpoint"
        );
        ensure!(
            self.version == SHARED_RECOVERY_FLOOR_VERSION,
            "Unsupported observer floor observation version"
        );
        floor.validate_format()?;
        let floor_id = floor.id()?;
        let genesis_checkpoint = genesis.verify(&floor.genesis_pin)?;
        ensure!(
            genesis.genesis.room == floor.room,
            "Genesis room does not match shared recovery floor"
        );
        if floor.floor_epoch == 0 {
            floor.validate(&genesis_checkpoint)?;
        }
        ensure!(
            self.genesis_pin == floor.genesis_pin
                && self.room == floor.room
                && self.shared_floor_id == floor_id,
            "Observer observation does not match the pinned genesis, room, or shared recovery floor"
        );
        ensure!(
            &self.recovery_challenge == expected_challenge,
            "Observer observation recovery_challenge does not match the expected freshness challenge"
        );
        ensure!(
            floor.required_observers.contains(&self.observer),
            "Observer is not listed in the shared recovery floor"
        );
        verify(
            OBSERVATION_DOMAIN,
            &self.body(),
            &self.observer,
            &self.signature,
        )?;
        verify_state(&self.state, floor, genesis, &genesis_checkpoint)
    }

    fn verify_above_floor_internal(
        &self,
        floor: &SharedRecoveryFloor,
        genesis: &PinnedGenesis,
        floor_checkpoint: &Checkpoint,
        expected_challenge: &Digest,
        expected_snapshot_digest: Option<&Digest>,
    ) -> Result<VerifiedObservation> {
        bounded(self)?;
        ensure!(
            self.version == SHARED_RECOVERY_FLOOR_VERSION,
            "Unsupported observer floor observation version"
        );
        floor.validate(floor_checkpoint)?;
        let floor_id = floor.id()?;
        genesis.verify(&floor.genesis_pin)?;
        ensure!(
            genesis.genesis.room == floor.room
                && floor_checkpoint.genesis_id() == &floor.genesis_pin
                && floor_checkpoint.room() == floor.room,
            "Verified floor checkpoint differs from pinned genesis or shared recovery floor"
        );
        ensure!(
            self.genesis_pin == floor.genesis_pin
                && self.room == floor.room
                && self.shared_floor_id == floor_id,
            "Observer observation does not match the pinned genesis, room, or shared recovery floor"
        );
        ensure!(
            &self.recovery_challenge == expected_challenge,
            "Observer observation recovery_challenge does not match the expected freshness challenge"
        );
        ensure!(
            floor.required_observers.contains(&self.observer),
            "Observer is not listed in the shared recovery floor"
        );
        if let Some(anchor) = &self.floor_anchor {
            anchor.validate(floor, floor_checkpoint, expected_snapshot_digest)?;
            verify(
                FLOOR_DELTA_OBSERVATION_DOMAIN,
                &self.delta_body(anchor),
                &self.observer,
                &self.signature,
            )?;
            verify_state_above_floor(&self.state, floor, genesis, floor_checkpoint)
        } else {
            ensure!(
                expected_snapshot_digest.is_none(),
                "Expected floor-delta observation bound to checkpoint_snapshot_digest"
            );
            self.verify_internal(floor, genesis, expected_challenge)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AgreementFreezeReason {
    ObserverRollback,
    ObserverAlreadyFrozen,
    ObserverEvidenceOverflow,
    DivergentCertifiedBranches {
        parent: Digest,
        left: Digest,
        right: Digest,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DualObserverVerdict {
    Agreed {
        shared_floor_id: Digest,
        agreed_epoch: u64,
        agreed_checkpoint: Digest,
        observers: Vec<PublicKey>,
    },
    CatchUpRequired {
        shared_floor_id: Digest,
        common_agreed_epoch: u64,
        common_agreed_checkpoint: Digest,
        frontier_epoch: u64,
        frontier_checkpoint: Digest,
        lagging_observers: Vec<PublicKey>,
        catch_up_certificates: Vec<Certificate>,
    },
    Frozen {
        shared_floor_id: Digest,
        reason: AgreementFreezeReason,
        conflicting_certificates: Vec<Certificate>,
    },
}

enum VerifiedObservation {
    Healthy {
        chain_ids: BTreeMap<u64, Digest>,
        head_epoch: u64,
        head_checkpoint: Digest,
    },
    Frozen {
        evidence_overflowed: bool,
    },
    RollbackOrBranchRefused,
}

fn verify_floor_bounds(
    floor: &SharedRecoveryFloor,
    observed_clock_ms: Option<u64>,
    observed_replay_generation: Option<u64>,
) -> Result<()> {
    if let Some(min_clock_ms) = floor.minimum_clock_ms {
        let observed = observed_clock_ms.context(
            "Shared recovery floor requires observed_clock_ms to verify minimum_clock_ms",
        )?;
        ensure!(
            observed >= min_clock_ms,
            "Observed local clock regressed below shared recovery floor minimum_clock_ms"
        );
    }
    if let Some(min_replay_generation) = floor.minimum_replay_generation {
        let observed = observed_replay_generation.context(
            "Shared recovery floor requires observed_replay_generation to verify minimum_replay_generation",
        )?;
        ensure!(
            observed >= min_replay_generation,
            "Observed local replay generation regressed below shared recovery floor minimum_replay_generation"
        );
    }
    Ok(())
}

fn verify_state(
    state: &ObserverColdState,
    floor: &SharedRecoveryFloor,
    genesis: &PinnedGenesis,
    genesis_checkpoint: &Checkpoint,
) -> Result<VerifiedObservation> {
    match state {
        ObserverColdState::Healthy {
            view,
            encrypted_record_sha256: _,
            head_certificates,
            observed_clock_ms,
            observed_replay_generation,
        } => {
            ensure!(
                !view.frozen
                    && !view.write_failed
                    && !view.evidence_overflowed
                    && view.conflicts.is_empty(),
                "Healthy observer state cannot report frozen, conflict, overflow, or write failure"
            );
            ensure!(
                head_certificates.len() <= MAX_CERTIFICATES
                    && head_certificates.len() == view.certificates,
                "Healthy observer certificate count disagrees with view or exceeds cap"
            );
            let mut head = genesis_checkpoint.clone();
            let mut chain = BTreeMap::from([(0u64, head.clone())]);
            for cert in head_certificates {
                let next = cert.verify(&genesis.genesis, &head)?;
                chain.insert(next.epoch(), next.clone());
                head = next;
            }
            ensure!(
                head.epoch() == view.epoch && head.id() == &view.checkpoint,
                "Healthy observer head disagrees with verified certificate chain"
            );
            let floor_cp = chain
                .get(&floor.floor_epoch)
                .context("Healthy observer chain does not reach the shared recovery floor epoch")?;
            ensure!(
                floor_cp.id() == &floor.floor_checkpoint,
                "Healthy observer chain does not descend from the shared recovery floor checkpoint"
            );
            floor.validate(floor_cp)?;
            verify_floor_bounds(floor, *observed_clock_ms, *observed_replay_generation)?;
            let chain_ids = chain
                .into_iter()
                .map(|(epoch, cp)| (epoch, cp.id().clone()))
                .collect();
            Ok(VerifiedObservation::Healthy {
                chain_ids,
                head_epoch: head.epoch(),
                head_checkpoint: head.id().clone(),
            })
        }
        ObserverColdState::Frozen {
            view,
            encrypted_record_sha256: _,
            conflicts,
            evidence_overflowed,
            conflict_certificates,
            observed_clock_ms,
            observed_replay_generation,
        } => {
            ensure!(
                view.frozen && !view.write_failed,
                "Frozen observer view must be frozen without an uncommitted write failure"
            );
            ensure!(
                view.evidence_overflowed == *evidence_overflowed && view.conflicts == *conflicts,
                "Frozen observer fields disagree with view"
            );
            ensure!(
                *evidence_overflowed || !conflicts.is_empty(),
                "Frozen observer must report verified conflicts or evidence overflow"
            );
            ensure!(
                conflict_certificates.len() <= MAX_CERTIFICATES
                    && conflict_certificates.len() == view.certificates,
                "Frozen observer certificate count disagrees with view or exceeds cap"
            );
            let mut head = genesis_checkpoint.clone();
            let mut known = BTreeMap::from([(head.id().clone(), head.clone())]);
            let mut children: BTreeMap<Digest, BTreeSet<Digest>> = BTreeMap::new();
            let mut accepted = BTreeMap::from([(0u64, head.id().clone())]);
            let mut frozen = false;
            for cert in conflict_certificates {
                cert.validate()?;
                let parent_id = &cert.candidate.parent;
                let parent = known
                    .get(parent_id)
                    .context("Unknown certificate parent in frozen observer state")?;
                let checkpoint = cert.verify(&genesis.genesis, parent)?;
                let id = checkpoint.id().clone();
                ensure!(
                    !known.contains_key(&id),
                    "Repeated candidate object in frozen observer state"
                );
                let successors = children.entry(parent_id.clone()).or_default();
                successors.insert(id.clone());
                let fork = successors.len() > 1;
                known.insert(id.clone(), checkpoint.clone());
                if fork {
                    frozen = true;
                } else if !frozen {
                    ensure!(
                        parent_id == head.id(),
                        "Historical certificate cannot roll back frozen observer head"
                    );
                    accepted.insert(checkpoint.epoch(), id);
                    head = checkpoint;
                }
            }
            ensure!(
                head.epoch() == view.epoch && head.id() == &view.checkpoint,
                "Frozen observer head disagrees with verified certificates"
            );
            ensure!(
                accepted.get(&floor.floor_epoch) == Some(&floor.floor_checkpoint),
                "Frozen observer accepted chain does not meet the shared recovery floor"
            );
            let floor_cp = known
                .get(&floor.floor_checkpoint)
                .context("Shared recovery floor checkpoint missing in frozen observer replay")?;
            floor.validate(floor_cp)?;
            verify_floor_bounds(floor, *observed_clock_ms, *observed_replay_generation)?;
            let replayed_conflicts: Vec<ConflictEvidence> = children
                .iter()
                .filter(|(_, successors)| successors.len() > 1)
                .map(|(parent, successors)| ConflictEvidence {
                    parent: parent.clone(),
                    successors: successors.iter().cloned().collect(),
                })
                .collect();
            ensure!(
                replayed_conflicts == *conflicts,
                "Frozen observer conflict summary disagrees with verified conflict certificates"
            );
            if !*evidence_overflowed {
                ensure!(
                    frozen && !replayed_conflicts.is_empty(),
                    "Non-overflow frozen observer must prove a verified governance fork"
                );
            }
            Ok(VerifiedObservation::Frozen {
                evidence_overflowed: *evidence_overflowed,
            })
        }
        ObserverColdState::RollbackOrBranchRefused {
            observed_encrypted_record_sha256: _,
            floor_epoch,
            floor_checkpoint,
        } => {
            ensure!(
                *floor_epoch == floor.floor_epoch && *floor_checkpoint == floor.floor_checkpoint,
                "Rollback refusal does not bind the exact shared recovery floor"
            );
            Ok(VerifiedObservation::RollbackOrBranchRefused)
        }
    }
}

fn collect_conflicting_certificates(
    observations: &[&SignedObserverObservation],
) -> Result<Vec<Certificate>> {
    let mut by_id: BTreeMap<Digest, Certificate> = BTreeMap::new();
    let mut children: BTreeMap<Digest, BTreeSet<Digest>> = BTreeMap::new();
    for obs in observations {
        let certs = match &obs.state {
            ObserverColdState::Healthy {
                head_certificates, ..
            } => head_certificates.as_slice(),
            ObserverColdState::Frozen {
                conflict_certificates,
                ..
            } => conflict_certificates.as_slice(),
            ObserverColdState::RollbackOrBranchRefused { .. } => &[],
        };
        for cert in certs {
            let id = cert.id()?;
            children
                .entry(cert.candidate.parent.clone())
                .or_default()
                .insert(id.clone());
            by_id.entry(id).or_insert_with(|| cert.clone());
        }
    }
    if !children.values().any(|successors| successors.len() > 1) {
        return Ok(Vec::new());
    }
    let mut ordered: Vec<(u64, Digest, Certificate)> = by_id
        .into_iter()
        .map(|(id, cert)| (cert.candidate.epoch, id, cert))
        .collect();
    ordered.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    Ok(ordered.into_iter().map(|(_, _, cert)| cert).collect())
}

type HealthyObserverChain<'a> = (
    &'a PublicKey,
    &'a SignedObserverObservation,
    &'a BTreeMap<u64, Digest>,
    u64,
    &'a Digest,
);

fn verify_state_above_floor(
    state: &ObserverColdState,
    floor: &SharedRecoveryFloor,
    genesis: &PinnedGenesis,
    floor_checkpoint: &Checkpoint,
) -> Result<VerifiedObservation> {
    match state {
        ObserverColdState::Healthy {
            view,
            encrypted_record_sha256: _,
            head_certificates,
            observed_clock_ms,
            observed_replay_generation,
        } => {
            ensure!(
                !view.frozen
                    && !view.write_failed
                    && !view.evidence_overflowed
                    && view.conflicts.is_empty(),
                "Healthy floor-delta observer state cannot report frozen, conflict, overflow, or write failure"
            );
            ensure!(
                head_certificates.len() <= MAX_CERTIFICATES
                    && view.certificates >= head_certificates.len(),
                "Healthy floor-delta observer certificate count disagrees with view or exceeds cap"
            );
            let mut head = floor_checkpoint.clone();
            let mut chain = BTreeMap::from([(head.epoch(), head.clone())]);
            for cert in head_certificates {
                ensure!(
                    cert.candidate.epoch > floor_checkpoint.epoch(),
                    "Floor-delta healthy observation must contain only certificates strictly above floor_epoch"
                );
                let next = cert.verify(&genesis.genesis, &head)?;
                chain.insert(next.epoch(), next.clone());
                head = next;
            }
            ensure!(
                head.epoch() == view.epoch && head.id() == &view.checkpoint,
                "Healthy floor-delta observer head disagrees with verified delta certificate chain"
            );
            verify_floor_bounds(floor, *observed_clock_ms, *observed_replay_generation)?;
            let chain_ids = chain
                .into_iter()
                .map(|(epoch, cp)| (epoch, cp.id().clone()))
                .collect();
            Ok(VerifiedObservation::Healthy {
                chain_ids,
                head_epoch: head.epoch(),
                head_checkpoint: head.id().clone(),
            })
        }
        ObserverColdState::Frozen {
            view,
            encrypted_record_sha256: _,
            conflicts,
            evidence_overflowed,
            conflict_certificates,
            observed_clock_ms,
            observed_replay_generation,
        } => {
            ensure!(
                view.frozen && !view.write_failed,
                "Frozen floor-delta observer view must be frozen without an uncommitted write failure"
            );
            ensure!(
                view.evidence_overflowed == *evidence_overflowed && view.conflicts == *conflicts,
                "Frozen floor-delta observer fields disagree with view"
            );
            ensure!(
                *evidence_overflowed || !conflicts.is_empty(),
                "Frozen floor-delta observer must report verified conflicts or evidence overflow"
            );
            ensure!(
                conflict_certificates.len() <= MAX_CERTIFICATES
                    && view.certificates >= conflict_certificates.len(),
                "Frozen floor-delta observer certificate count disagrees with view or exceeds cap"
            );
            let mut head = floor_checkpoint.clone();
            let mut known = BTreeMap::from([(head.id().clone(), head.clone())]);
            let mut children: BTreeMap<Digest, BTreeSet<Digest>> = BTreeMap::new();
            let mut frozen = false;
            for cert in conflict_certificates {
                cert.validate()?;
                ensure!(
                    cert.candidate.epoch > floor_checkpoint.epoch(),
                    "Floor-delta frozen observation must contain only certificates strictly above floor_epoch"
                );
                let parent_id = &cert.candidate.parent;
                let parent = known
                    .get(parent_id)
                    .context("Unknown certificate parent in frozen floor-delta observer state")?;
                let checkpoint = cert.verify(&genesis.genesis, parent)?;
                let id = checkpoint.id().clone();
                ensure!(
                    !known.contains_key(&id),
                    "Repeated candidate object in frozen floor-delta observer state"
                );
                let successors = children.entry(parent_id.clone()).or_default();
                successors.insert(id.clone());
                let fork = successors.len() > 1;
                known.insert(id.clone(), checkpoint.clone());
                if fork {
                    frozen = true;
                } else if !frozen {
                    ensure!(
                        parent_id == head.id(),
                        "Historical certificate cannot roll back frozen floor-delta observer head"
                    );
                    head = checkpoint;
                }
            }
            ensure!(
                head.epoch() == view.epoch && head.id() == &view.checkpoint,
                "Frozen floor-delta observer head disagrees with verified delta certificates"
            );
            verify_floor_bounds(floor, *observed_clock_ms, *observed_replay_generation)?;
            let replayed_conflicts: Vec<ConflictEvidence> = children
                .iter()
                .filter(|(_, successors)| successors.len() > 1)
                .map(|(parent, successors)| ConflictEvidence {
                    parent: parent.clone(),
                    successors: successors.iter().cloned().collect(),
                })
                .collect();
            ensure!(
                replayed_conflicts == *conflicts,
                "Frozen floor-delta observer conflict summary disagrees with verified certificates"
            );
            if !*evidence_overflowed {
                ensure!(
                    frozen && !replayed_conflicts.is_empty(),
                    "Non-overflow frozen floor-delta observer must prove a verified governance fork"
                );
            }
            Ok(VerifiedObservation::Frozen {
                evidence_overflowed: *evidence_overflowed,
            })
        }
        ObserverColdState::RollbackOrBranchRefused {
            observed_encrypted_record_sha256: _,
            floor_epoch,
            floor_checkpoint: refused_checkpoint,
        } => {
            ensure!(
                *floor_epoch == floor.floor_epoch && *refused_checkpoint == floor.floor_checkpoint,
                "Rollback refusal does not bind the exact shared recovery floor"
            );
            Ok(VerifiedObservation::RollbackOrBranchRefused)
        }
    }
}

fn evaluate_verified_observations(
    shared_floor_id: Digest,
    start_epoch: Option<u64>,
    verified_by_observer: &BTreeMap<PublicKey, (&SignedObserverObservation, VerifiedObservation)>,
) -> Result<DualObserverVerdict> {
    let ordered_observations: Vec<&SignedObserverObservation> =
        verified_by_observer.values().map(|(obs, _)| *obs).collect();
    let conflicting_certificates = collect_conflicting_certificates(&ordered_observations)?;

    let mut has_rollback = false;
    let mut has_overflow = false;
    let mut has_frozen = false;
    let mut healthy_chains: Vec<HealthyObserverChain<'_>> = Vec::new();
    for (observer, (obs, verified)) in verified_by_observer {
        match verified {
            VerifiedObservation::RollbackOrBranchRefused => has_rollback = true,
            VerifiedObservation::Frozen {
                evidence_overflowed,
            } => {
                if *evidence_overflowed {
                    has_overflow = true;
                } else {
                    has_frozen = true;
                }
            }
            VerifiedObservation::Healthy {
                chain_ids,
                head_epoch,
                head_checkpoint,
            } => healthy_chains.push((observer, *obs, chain_ids, *head_epoch, head_checkpoint)),
        }
    }

    if has_rollback {
        return Ok(DualObserverVerdict::Frozen {
            shared_floor_id,
            reason: AgreementFreezeReason::ObserverRollback,
            conflicting_certificates,
        });
    }
    if has_overflow {
        return Ok(DualObserverVerdict::Frozen {
            shared_floor_id,
            reason: AgreementFreezeReason::ObserverEvidenceOverflow,
            conflicting_certificates,
        });
    }
    if has_frozen {
        return Ok(DualObserverVerdict::Frozen {
            shared_floor_id,
            reason: AgreementFreezeReason::ObserverAlreadyFrozen,
            conflicting_certificates,
        });
    }

    let max_epoch = healthy_chains
        .iter()
        .map(|(_, _, _, epoch, _)| *epoch)
        .max()
        .unwrap_or(0);
    if let Some(first_checked_epoch) = start_epoch {
        for epoch in first_checked_epoch..=max_epoch {
            let mut distinct: BTreeSet<Digest> = BTreeSet::new();
            let mut parent_at_prev: Option<Digest> = None;
            for (_, _, chain_ids, head_epoch, _) in &healthy_chains {
                if *head_epoch >= epoch {
                    if let Some(id) = chain_ids.get(&epoch) {
                        distinct.insert(id.clone());
                    }
                    if parent_at_prev.is_none() {
                        parent_at_prev = chain_ids.get(&(epoch - 1)).cloned();
                    }
                }
            }
            if distinct.len() > 1 {
                let mut iter = distinct.into_iter();
                let left = iter.next().context("Missing left divergent checkpoint")?;
                let right = iter.next().context("Missing right divergent checkpoint")?;
                let parent =
                    parent_at_prev.context("Missing common parent for divergent branches")?;
                return Ok(DualObserverVerdict::Frozen {
                    shared_floor_id,
                    reason: AgreementFreezeReason::DivergentCertifiedBranches {
                        parent,
                        left,
                        right,
                    },
                    conflicting_certificates,
                });
            }
        }
    }

    let min_epoch = healthy_chains
        .iter()
        .map(|(_, _, _, epoch, _)| *epoch)
        .min()
        .context("Missing healthy observer chain")?;
    let (_, frontier_obs, frontier_chain, frontier_epoch, frontier_checkpoint) = healthy_chains
        .iter()
        .find(|(_, _, _, epoch, _)| *epoch == max_epoch)
        .copied()
        .context("Missing frontier healthy observer chain")?;
    let frontier_checkpoint = frontier_checkpoint.clone();

    if min_epoch < frontier_epoch {
        let common_agreed_checkpoint = frontier_chain
            .get(&min_epoch)
            .cloned()
            .context("Missing common agreed checkpoint on verified frontier chain")?;
        let lagging_observers: Vec<PublicKey> = healthy_chains
            .iter()
            .filter(|(_, _, _, epoch, _)| *epoch < frontier_epoch)
            .map(|(observer, _, _, _, _)| (*observer).clone())
            .collect();
        let ObserverColdState::Healthy {
            head_certificates, ..
        } = &frontier_obs.state
        else {
            anyhow::bail!("Frontier observation must be healthy");
        };
        let catch_up_certificates: Vec<Certificate> = head_certificates
            .iter()
            .filter(|cert| cert.candidate.epoch > min_epoch)
            .cloned()
            .collect();
        ensure!(
            catch_up_certificates.len() == (frontier_epoch - min_epoch) as usize,
            "Incomplete catch-up certificate sequence on verified frontier chain"
        );
        return Ok(DualObserverVerdict::CatchUpRequired {
            shared_floor_id,
            common_agreed_epoch: min_epoch,
            common_agreed_checkpoint,
            frontier_epoch,
            frontier_checkpoint,
            lagging_observers,
            catch_up_certificates,
        });
    }

    let observers = verified_by_observer.keys().cloned().collect();
    Ok(DualObserverVerdict::Agreed {
        shared_floor_id,
        agreed_epoch: frontier_epoch,
        agreed_checkpoint: frontier_checkpoint,
        observers,
    })
}

/// Pure dual/multi-observer anti-rollback evaluator.
///
/// Rejects fewer than two observations, duplicate or unauthorized observers,
/// missing required observers, freshness challenge mismatches, and bad
/// signatures/pins/rooms/chains/floor bounds. Freezes explicitly on rollback,
/// local observer freeze, evidence overflow, or split-brain divergent certified
/// branches; returns `CatchUpRequired` when compatible linear chains exist
/// without fork but observers have not yet converged to the same head; returns
/// `Agreed` only when every required observer corroborates the exact same
/// verified head checkpoint.
pub fn evaluate_dual_observer_agreement(
    genesis: &PinnedGenesis,
    floor: &SharedRecoveryFloor,
    expected_challenge: &Digest,
    observations: &[SignedObserverObservation],
) -> Result<DualObserverVerdict> {
    floor.validate_format()?;
    let shared_floor_id = floor.id()?;
    let genesis_checkpoint = genesis.verify(&floor.genesis_pin)?;
    ensure!(
        genesis.genesis.room == floor.room,
        "Genesis room does not match shared recovery floor"
    );
    if floor.floor_epoch == 0 {
        floor.validate(&genesis_checkpoint)?;
    }
    ensure!(
        observations.len() >= 2,
        "Dual-observer agreement requires at least two signed observations"
    );
    ensure!(
        observations.len() <= floor.required_observers.len(),
        "Too many observer observations for the shared recovery floor"
    );

    let mut verified_by_observer: BTreeMap<
        PublicKey,
        (&SignedObserverObservation, VerifiedObservation),
    > = BTreeMap::new();
    for obs in observations {
        ensure!(
            !verified_by_observer.contains_key(&obs.observer),
            "Duplicate observer in anti-rollback agreement"
        );
        let verified = obs.verify_internal(floor, genesis, expected_challenge)?;
        verified_by_observer.insert(obs.observer.clone(), (obs, verified));
    }
    ensure!(
        verified_by_observer.len() == floor.required_observers.len(),
        "Every required observer in the shared recovery floor must submit a valid observation"
    );
    evaluate_verified_observations(shared_floor_id, Some(1), &verified_by_observer)
}

/// Pure dual/multi-observer anti-rollback evaluator for checkpoint-anchored
/// floor-delta observations (and compatible full-chain observations) above an
/// independently verified `floor_checkpoint`. Allows long-lived rooms at epoch
/// 500–10,000+ to run anti-rollback agreement cleanly within `MAX_BYTES` (64 KiB).
pub fn evaluate_dual_observer_agreement_above_floor(
    genesis: &PinnedGenesis,
    floor: &SharedRecoveryFloor,
    floor_checkpoint: &Checkpoint,
    expected_challenge: &Digest,
    expected_snapshot_digest: Option<&Digest>,
    observations: &[SignedObserverObservation],
) -> Result<DualObserverVerdict> {
    floor.validate(floor_checkpoint)?;
    let shared_floor_id = floor.id()?;
    genesis.verify(&floor.genesis_pin)?;
    ensure!(
        genesis.genesis.room == floor.room
            && floor_checkpoint.genesis_id() == &floor.genesis_pin
            && floor_checkpoint.room() == floor.room,
        "Verified floor checkpoint differs from pinned genesis or shared recovery floor"
    );
    ensure!(
        observations.len() >= 2,
        "Dual-observer agreement requires at least two signed observations"
    );
    ensure!(
        observations.len() <= floor.required_observers.len(),
        "Too many observer observations for the shared recovery floor"
    );

    let mut verified_by_observer: BTreeMap<
        PublicKey,
        (&SignedObserverObservation, VerifiedObservation),
    > = BTreeMap::new();
    for obs in observations {
        ensure!(
            !verified_by_observer.contains_key(&obs.observer),
            "Duplicate observer in anti-rollback agreement"
        );
        let verified = obs.verify_above_floor_internal(
            floor,
            genesis,
            floor_checkpoint,
            expected_challenge,
            expected_snapshot_digest,
        )?;
        verified_by_observer.insert(obs.observer.clone(), (obs, verified));
    }
    ensure!(
        verified_by_observer.len() == floor.required_observers.len(),
        "Every required observer in the shared recovery floor must submit a valid observation"
    );
    evaluate_verified_observations(
        shared_floor_id,
        floor.floor_epoch.checked_add(1),
        &verified_by_observer,
    )
}
