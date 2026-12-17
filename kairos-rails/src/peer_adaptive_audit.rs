//! Adaptive sampled-redundancy compute verification and reputation-only slashing.
//!
//! Reduces validation overhead from full 2x-3x replication down to 2%-5% for
//! honest veteran peers while enforcing:
//!   - A hard minimum audit floor (`min_floor_bps >= 200`, i.e. 2%),
//!   - A game-theoretic negative-EV slashing invariant
//!     `min_floor_bps * (divergence_rep_slash + clean_rep_gain) > 10_000 * clean_rep_gain`,
//!   - Mandatory `slash_audit_boost_bps >= 2_500` and 100% audit rate for
//!     zero-reputation previously slashed peers,
//!   - Pairwise-disjoint invite-tree lineages and graduated positive-reputation
//!     requirements for auditors and 3rd-peer tiebreakers,
//!   - Epoch-bounded `job_id` replay deduplication and `should_audit_job` binding,
//!   - Reputation-only slashing (`time_confiscated == 0`) with bounded hash-chained
//!     slash logs.
use crate::peer_governance::{Digest, PublicKey, Signature};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const VERSION: u8 = 1;
pub const BPS_DENOMINATOR: u32 = 10_000;
pub const HARD_MIN_FLOOR_BPS: u32 = 200; // 2.00% hard floor against build-up-and-exploit
pub const MIN_SLASH_AUDIT_BOOST_BPS: u32 = 2_500; // >= +25.00% immediate scrutiny on slash
pub const MAX_WIRE_BYTES: usize = 32 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BOUNDARY_HASHES: usize = 64;
pub const MAX_TRACKED_PEERS: usize = 8_192;
pub const MAX_RESOLVED_JOBS: usize = 16_384;
pub const MAX_SLASH_LOG: usize = 1_024;

pub const AUDIT_RECEIPT_DOMAIN: &str = "kairos-adaptive-audit-receipt-v1";
pub const AUDIT_SELECT_DOMAIN: &str = "kairos-adaptive-audit-select-v1";
pub const AUDIT_SNAPSHOT_DOMAIN: &str = "kairos-adaptive-audit-snapshot-v1";
pub const AUDIT_SLASH_LOG_GENESIS_DOMAIN: &str = "kairos-adaptive-audit-slash-log-genesis-v1";
pub const AUDIT_SLASH_LOG_STEP_DOMAIN: &str = "kairos-adaptive-audit-slash-log-step-v1";

fn canonical_bounded_bytes<T: Serialize>(
    domain: &str,
    value: &T,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(
        raw.len() <= max_bytes,
        "Adaptive audit object exceeds byte limit"
    );
    let mut out = Vec::with_capacity(domain.len() + 1 + raw.len());
    out.extend_from_slice(domain.as_bytes());
    out.push(0);
    out.extend_from_slice(&raw);
    Ok(out)
}

fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<()> {
    struct NoDup;
    impl<'de> serde::de::DeserializeSeed<'de> for NoDup {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> std::result::Result<(), D::Error> {
            struct NoDupVisitor;
            impl<'de> serde::de::Visitor<'de> for NoDupVisitor {
                type Value = ();
                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a JSON value without duplicate object keys")
                }
                fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_str<E>(self, _: &str) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_unit<E>(self) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> std::result::Result<(), A::Error> {
                    while seq.next_element_seed(NoDup)?.is_some() {}
                    Ok(())
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<(), A::Error> {
                    let mut keys = BTreeSet::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if !keys.insert(key) {
                            return Err(serde::de::Error::custom("Duplicate JSON object key"));
                        }
                        map.next_value_seed(NoDup)?;
                    }
                    Ok(())
                }
            }
            deserializer.deserialize_any(NoDupVisitor)
        }
    }
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    serde::de::DeserializeSeed::deserialize(NoDup, &mut deserializer)?;
    deserializer.end()?;
    Ok(())
}

/// Parse untrusted JSON bytes under a strict byte ceiling, rejecting duplicate object
/// keys at any nesting depth, floating-point literals, and trailing bytes.
pub fn parse_bounded_json<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T> {
    ensure!(
        bytes.len() <= max_bytes,
        "Adaptive audit JSON payload exceeds byte limit"
    );
    reject_duplicate_json_keys(bytes)?;
    Ok(serde_json::from_slice(bytes)?)
}

pub fn parse_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    parse_bounded_json(bytes, MAX_WIRE_BYTES)
}

pub fn parse_bounded_snapshot<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    parse_bounded_json(bytes, MAX_SNAPSHOT_BYTES)
}

fn sign_domain<T: Serialize>(domain: &str, value: &T, key: &SigningKey) -> Result<Signature> {
    let msg = canonical_bounded_bytes(domain, value, MAX_WIRE_BYTES)?;
    let sig: EcdsaSignature = key.sign(&msg);
    let normalized = sig.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(normalized.to_bytes()))
}

fn verify_domain<T: Serialize>(
    domain: &str,
    value: &T,
    key: &PublicKey,
    signature: &Signature,
) -> Result<()> {
    let msg = canonical_bounded_bytes(domain, value, MAX_WIRE_BYTES)?;
    let vk = key.canonical_verifying_key()?;
    let sig = signature.canonical_ecdsa_signature()?;
    vk.verify(&msg, &sig)
        .context("Invalid P-256 signature on adaptive audit object")
}

fn initial_slash_log_head() -> Digest {
    Digest::hash(AUDIT_SLASH_LOG_GENESIS_DOMAIN.as_bytes())
}

fn advance_slash_log_head(prev_head: &Digest, event: &AuditSlashEvent) -> Result<Digest> {
    let bytes = canonical_bounded_bytes(
        AUDIT_SLASH_LOG_STEP_DOMAIN,
        &(prev_head, event),
        MAX_WIRE_BYTES,
    )?;
    Ok(Digest::hash(bytes))
}

/// Room-scoped basis-point adaptive audit policy enforcing negative-EV cheating.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdaptiveAuditPolicy {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    /// Baseline audit probability in basis points for newly graduated peers (e.g. 500 = 5%).
    pub base_rate_bps: u32,
    /// Hard floor audit probability in basis points (must be >= 200 = 2%).
    pub min_floor_bps: u32,
    /// Elevated audit probability for probation peers (e.g. 2500 = 25%).
    pub probation_rate_bps: u32,
    /// Reputation awarded for each audited clean execution.
    pub clean_rep_gain: u64,
    /// Reputation burned on confirmed compute divergence (must make cheating strictly negative-EV).
    pub divergence_rep_slash: u64,
    /// Immediate audit rate boost applied after a confirmed divergence (must be >= 2500 bps).
    pub slash_audit_boost_bps: u32,
    /// Gradual boost decay per subsequent clean audit (e.g. 200 = -2%).
    pub clean_boost_decay_bps: u32,
}

impl AdaptiveAuditPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "Unsupported audit policy version");
        ensure!(crate::valid_id(&self.room), "Invalid audit policy room");
        ensure!(
            self.min_floor_bps >= HARD_MIN_FLOOR_BPS && self.min_floor_bps <= self.base_rate_bps,
            "min_floor_bps must satisfy 200 <= min_floor_bps <= base_rate_bps"
        );
        ensure!(
            self.base_rate_bps <= self.probation_rate_bps
                && self.probation_rate_bps <= BPS_DENOMINATOR,
            "base_rate_bps <= probation_rate_bps <= 10000 required"
        );
        ensure!(
            (MIN_SLASH_AUDIT_BOOST_BPS..=BPS_DENOMINATOR).contains(&self.slash_audit_boost_bps),
            "slash_audit_boost_bps must be in 2500..=10000"
        );
        ensure!(
            self.clean_boost_decay_bps <= self.slash_audit_boost_bps,
            "clean_boost_decay_bps must not exceed slash_audit_boost_bps"
        );
        ensure!(
            self.clean_rep_gain > 0 && self.divergence_rep_slash > 0,
            "Reputation gain and slash amounts must be positive"
        );
        // Enforce strict negative expected reputation for cheating even at min_floor_bps:
        // (1 - a) * g - a * S < 0  <=>  a * (S + g) > g  <=>  min_floor_bps * (S + g) > 10_000 * g
        let lhs = u128::from(self.min_floor_bps)
            .checked_mul(
                u128::from(self.divergence_rep_slash)
                    .checked_add(u128::from(self.clean_rep_gain))
                    .context("Negative-EV sum overflow")?,
            )
            .context("Negative-EV lhs overflow")?;
        let rhs = u128::from(BPS_DENOMINATOR)
            .checked_mul(u128::from(self.clean_rep_gain))
            .context("Negative-EV rhs overflow")?;
        ensure!(
            lhs > rhs,
            "Policy violates negative-EV cheating bound: min_floor_bps * (slash + gain) > 10000 * gain"
        );
        Ok(())
    }
}

/// Per-peer audit standing tracked strictly in integer units with invite-tree lineage root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAuditState {
    pub peer: PublicKey,
    pub lineage_root: Digest,
    pub reputation: u64,
    pub graduated: bool,
    pub consecutive_clean_audits: u32,
    pub verified_jobs: u64,
    pub slash_count: u32,
    pub audit_boost_bps: u32,
}

/// Signed execution receipt binding a job's input, output, and optional boundary hashes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkExecutionClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub job_id: String,
    pub input_sha256: Digest,
    pub output_sha256: Digest,
    pub boundary_hashes: Vec<Digest>,
    pub executor: PublicKey,
    pub completed_at_ms: u64,
}

impl WorkExecutionClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported execution receipt version"
        );
        ensure!(crate::valid_id(&self.room), "Invalid execution room");
        ensure!(crate::valid_id(&self.job_id), "Invalid execution job_id");
        ensure!(
            self.boundary_hashes.len() <= MAX_BOUNDARY_HASHES,
            "Too many deterministic boundary hashes"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedWorkExecutionReceipt {
    pub claims: WorkExecutionClaims,
    pub signature: Signature,
}

impl SignedWorkExecutionReceipt {
    pub fn sign(claims: WorkExecutionClaims, key: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.executor == PublicKey::from_signing_key(key),
            "Signing key does not match claims.executor"
        );
        let signature = sign_domain(AUDIT_RECEIPT_DOMAIN, &claims, key)?;
        Ok(Self { claims, signature })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain(
            AUDIT_RECEIPT_DOMAIN,
            &self.claims,
            &self.claims.executor,
            &self.signature,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditVerdict {
    MatchVerified,
    WorkerSlashed,
    AuditorSlashed,
    ThreeWayInconclusive,
}

/// Immutable audit slashing record (reputation only — settled Timē wages never confiscated).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSlashEvent {
    pub audit_seq: u64,
    pub job_id: String,
    pub peer: PublicKey,
    pub role: String,
    pub reputation_burned: u64,
    /// Invariant: strictly 0 — slashing burns reputation, never already-settled Timē.
    pub time_confiscated: u64,
    pub new_audit_rate_bps: u32,
    pub decided_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditResolution {
    pub audit_seq: u64,
    pub job_id: String,
    pub verdict: AuditVerdict,
    pub accepted_output_sha256: Option<Digest>,
    pub slash_event: Option<AuditSlashEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSnapshot {
    pub version: u8,
    pub policy: AdaptiveAuditPolicy,
    pub audit_seq: u64,
    pub min_accepted_epoch: u64,
    pub peers: BTreeMap<PublicKey, PeerAuditState>,
    pub resolved_jobs: BTreeMap<String, u64>,
    pub slash_log: VecDeque<AuditSlashEvent>,
    pub slash_log_head_sha256: Digest,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reputation_debt: BTreeMap<PublicKey, u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAuditSnapshotEnvelope {
    pub snapshot: AuditSnapshot,
    pub snapshot_sha256: Digest,
}

/// Room-scoped adaptive sampled-redundancy coordinator.
#[derive(Clone, Debug)]
pub struct AuditCoordinator {
    policy: AdaptiveAuditPolicy,
    audit_seq: u64,
    min_accepted_epoch: u64,
    peers: BTreeMap<PublicKey, PeerAuditState>,
    resolved_jobs: BTreeMap<String, u64>,
    slash_log: VecDeque<AuditSlashEvent>,
    slash_log_head_sha256: Digest,
    /// Unburned slash shortfall carried forward when `reputation` clamps at 0 (Audit C4).
    /// Peers with `reputation_debt > 0` remain ineligible for E1 dispatch and stay at 100% audit
    /// until clean gains fully pay down their debt.
    reputation_debt: BTreeMap<PublicKey, u64>,
}

impl AuditCoordinator {
    pub fn new(policy: AdaptiveAuditPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            audit_seq: 0,
            min_accepted_epoch: 0,
            peers: BTreeMap::new(),
            resolved_jobs: BTreeMap::new(),
            slash_log: VecDeque::new(),
            slash_log_head_sha256: initial_slash_log_head(),
            reputation_debt: BTreeMap::new(),
        })
    }

    /// Return outstanding slash reputation debt for `peer` (0 if clean).
    pub fn reputation_debt(&self, peer: &PublicKey) -> u64 {
        self.reputation_debt.get(peer).copied().unwrap_or(0)
    }

    /// Whether `peer` is eligible to receive paid E1 specialist compute dispatches.
    /// Slashed peers with remaining reputation debt (or zero rep after a slash) are excluded.
    pub fn is_e1_dispatch_eligible(&self, peer: &PublicKey) -> bool {
        let Some(st) = self.peers.get(peer) else {
            return false;
        };
        if self.reputation_debt(peer) > 0 {
            return false;
        }
        !(st.reputation == 0 && st.slash_count > 0)
    }

    pub fn policy(&self) -> &AdaptiveAuditPolicy {
        &self.policy
    }

    pub fn audit_seq(&self) -> u64 {
        self.audit_seq
    }

    pub fn min_accepted_epoch(&self) -> u64 {
        self.min_accepted_epoch
    }

    pub fn peer_state(&self, key: &PublicKey) -> Option<&PeerAuditState> {
        self.peers.get(key)
    }

    pub fn slash_log(&self) -> &VecDeque<AuditSlashEvent> {
        &self.slash_log
    }

    pub fn slash_log_head_sha256(&self) -> &Digest {
        &self.slash_log_head_sha256
    }

    pub fn resolved_job_count(&self) -> usize {
        self.resolved_jobs.len()
    }

    pub fn upsert_peer(&mut self, state: PeerAuditState) -> Result<()> {
        ensure!(
            state.audit_boost_bps <= BPS_DENOMINATOR,
            "Peer audit_boost_bps cannot exceed 10000"
        );
        ensure!(
            self.peers.contains_key(&state.peer) || self.peers.len() < MAX_TRACKED_PEERS,
            "Audit coordinator peer table limit reached"
        );
        let next_seq = self
            .audit_seq
            .checked_add(1)
            .context("audit_seq overflow")?;
        self.peers.insert(state.peer.clone(), state);
        self.audit_seq = next_seq;
        Ok(())
    }

    /// Retire a tracked peer so `MAX_TRACKED_PEERS` never permanently bricks a room.
    pub fn retire_peer(&mut self, peer: &PublicKey) -> Result<()> {
        ensure!(self.peers.contains_key(peer), "Unknown peer to retire");
        let next_seq = self
            .audit_seq
            .checked_add(1)
            .context("audit_seq overflow")?;
        self.peers.remove(peer);
        self.audit_seq = next_seq;
        Ok(())
    }

    /// Prune resolved job IDs strictly older than `min_epoch` and raise the monotonic
    /// epoch floor so pruned jobs can never be replayed.
    pub fn prune_resolved_jobs_below_epoch(&mut self, min_epoch: u64) -> Result<usize> {
        ensure!(
            min_epoch >= self.min_accepted_epoch,
            "Cannot decrease resolved job pruning epoch floor"
        );
        let next_seq = self
            .audit_seq
            .checked_add(1)
            .context("audit_seq overflow")?;
        let before = self.resolved_jobs.len();
        self.resolved_jobs.retain(|_, &mut ep| ep >= min_epoch);
        let after = self.resolved_jobs.len();
        self.min_accepted_epoch = min_epoch;
        self.audit_seq = next_seq;
        Ok(before.saturating_sub(after))
    }

    fn compute_rate_for_state(&self, state: &PeerAuditState) -> u32 {
        // M3 + Audit C4: Zero-reputation slashed peers OR peers carrying unpaid slash debt
        // face 100% mandatory audit scrutiny.
        if self.reputation_debt(&state.peer) > 0 || (state.reputation == 0 && state.slash_count > 0)
        {
            return BPS_DENOMINATOR;
        }
        // H7: Probation peers receive probation_rate_bps + audit_boost_bps (capped at 100%).
        if !state.graduated {
            return self
                .policy
                .probation_rate_bps
                .saturating_add(state.audit_boost_bps)
                .min(BPS_DENOMINATOR);
        }
        // Integer decay matching base / (1 + 0.05 * clean_streak) = (base * 20) / (20 + streak)
        let denom = 20u64.saturating_add(u64::from(state.consecutive_clean_audits));
        let decayed = (u64::from(self.policy.base_rate_bps) * 20 / denom) as u32;
        let floored = decayed.max(self.policy.min_floor_bps);
        floored
            .saturating_add(state.audit_boost_bps)
            .min(BPS_DENOMINATOR)
    }

    /// Compute the peer's current audit probability in basis points (0..=10000).
    /// Always satisfies `>= policy.min_floor_bps` (hard floor >= 2%).
    pub fn compute_audit_rate_bps(&self, peer: &PublicKey) -> Result<u32> {
        let state = self
            .peers
            .get(peer)
            .context("Unknown peer in audit state")?;
        Ok(self.compute_rate_for_state(state))
    }

    /// Deterministically decide whether a job should be silently audited using an
    /// unpredictable epoch/assignment entropy digest.
    pub fn should_audit_job(
        &self,
        job_id: &str,
        worker: &PublicKey,
        epoch_entropy: &Digest,
    ) -> Result<bool> {
        ensure!(
            crate::valid_id(job_id),
            "Invalid job_id for audit selection"
        );
        let rate_bps = self.compute_audit_rate_bps(worker)?;
        let selector_input = (
            self.policy.room.as_str(),
            self.policy.genesis_id.as_str(),
            job_id,
            worker.as_str(),
            epoch_entropy.as_str(),
        );
        let digest = Digest::hash(canonical_bounded_bytes(
            AUDIT_SELECT_DOMAIN,
            &selector_input,
            MAX_WIRE_BYTES,
        )?);
        let raw = hex::decode(digest.as_str())?;
        ensure!(raw.len() >= 8, "Audit selector digest truncated");
        let sample_u64 = u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let bucket = (sample_u64 % u64::from(BPS_DENOMINATOR)) as u32;
        Ok(bucket < rate_bps)
    }

    fn verify_receipt_context(&self, receipt: &SignedWorkExecutionReceipt) -> Result<()> {
        receipt.verify()?;
        let c = &receipt.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "Execution receipt room/genesis does not match audit coordinator policy"
        );
        ensure!(
            self.peers.contains_key(&c.executor),
            "Unknown executor key in execution receipt"
        );
        Ok(())
    }

    /// Resolve a sampled-redundancy audit between distinct worker and auditor receipts,
    /// enforcing deterministic `should_audit_job` selection, `job_id` anti-replay,
    /// graduated positive-reputation pairwise-disjoint lineages, monotonic `decided_at_ms`,
    /// and a distinct 3rd-peer tiebreaker upon any output or boundary-hash divergence.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_audited_job(
        &mut self,
        worker_receipt: &SignedWorkExecutionReceipt,
        auditor_receipt: &SignedWorkExecutionReceipt,
        tiebreaker_receipt: Option<&SignedWorkExecutionReceipt>,
        epoch_id: u64,
        epoch_entropy: &Digest,
        decided_at_ms: u64,
    ) -> Result<AuditResolution> {
        ensure!(
            epoch_id >= self.min_accepted_epoch,
            "Audit epoch_id below pruned replay floor"
        );
        self.verify_receipt_context(worker_receipt)?;
        self.verify_receipt_context(auditor_receipt)?;

        let wc = &worker_receipt.claims;
        let ac = &auditor_receipt.claims;
        ensure!(
            wc.job_id == ac.job_id && wc.input_sha256 == ac.input_sha256,
            "Worker and auditor receipts must reference the exact same job_id and input_sha256"
        );
        ensure!(
            !self.resolved_jobs.contains_key(&wc.job_id),
            "Duplicate audit resolution for job_id refused"
        );
        ensure!(
            self.resolved_jobs.len() < MAX_RESOLVED_JOBS,
            "Resolved jobs replay table limit reached"
        );
        ensure!(
            wc.executor != ac.executor,
            "Auditor executor must be distinct from worker executor"
        );
        ensure!(
            self.should_audit_job(&wc.job_id, &wc.executor, epoch_entropy)?,
            "Job was not selected for audit under deterministic epoch entropy"
        );

        let worker_lineage = self
            .peers
            .get(&wc.executor)
            .context("Unknown worker key")?
            .lineage_root
            .clone();
        let (auditor_graduated, auditor_rep, auditor_lineage) = {
            let st = self
                .peers
                .get(&ac.executor)
                .context("Unknown auditor key")?;
            (st.graduated, st.reputation, st.lineage_root.clone())
        };
        ensure!(
            auditor_graduated && auditor_rep > 0,
            "Auditor must be graduated with positive reputation"
        );
        ensure!(
            auditor_lineage != worker_lineage,
            "Auditor must belong to a disjoint invite lineage from worker"
        );

        let outputs_match =
            wc.output_sha256 == ac.output_sha256 && wc.boundary_hashes == ac.boundary_hashes;

        if outputs_match {
            ensure!(
                decided_at_ms >= wc.completed_at_ms.max(ac.completed_at_ms),
                "decided_at_ms cannot precede execution receipt completed_at_ms"
            );
            let next_seq = self
                .audit_seq
                .checked_add(1)
                .context("audit_seq overflow")?;
            if let Some(w) = self.peers.get_mut(&wc.executor) {
                w.consecutive_clean_audits = w.consecutive_clean_audits.saturating_add(1);
                w.verified_jobs = w.verified_jobs.saturating_add(1);
                let mut gain = self.policy.clean_rep_gain;
                if let Some(debt) = self.reputation_debt.get_mut(&wc.executor) {
                    let paid = (*debt).min(gain);
                    *debt -= paid;
                    gain -= paid;
                    if *debt == 0 {
                        self.reputation_debt.remove(&wc.executor);
                    }
                }
                w.reputation = w.reputation.saturating_add(gain);
                w.audit_boost_bps = w
                    .audit_boost_bps
                    .saturating_sub(self.policy.clean_boost_decay_bps);
            }
            if let Some(a) = self.peers.get_mut(&ac.executor) {
                a.verified_jobs = a.verified_jobs.saturating_add(1);
            }
            self.resolved_jobs.insert(wc.job_id.clone(), epoch_id);
            self.audit_seq = next_seq;
            return Ok(AuditResolution {
                audit_seq: next_seq,
                job_id: wc.job_id.clone(),
                verdict: AuditVerdict::MatchVerified,
                accepted_output_sha256: Some(wc.output_sha256.clone()),
                slash_event: None,
            });
        }

        let tb_receipt = tiebreaker_receipt.context(
            "Divergence between worker and auditor requires a distinct 3rd-peer tiebreaker",
        )?;
        self.verify_receipt_context(tb_receipt)?;
        let tc = &tb_receipt.claims;
        ensure!(
            tc.job_id == wc.job_id && tc.input_sha256 == wc.input_sha256,
            "Tiebreaker receipt must reference the exact same job_id and input_sha256"
        );
        ensure!(
            tc.executor != wc.executor && tc.executor != ac.executor,
            "Tiebreaker executor must be distinct from both worker and auditor"
        );
        let (tb_graduated, tb_rep, tb_lineage) = {
            let st = self
                .peers
                .get(&tc.executor)
                .context("Unknown tiebreaker key")?;
            (st.graduated, st.reputation, st.lineage_root.clone())
        };
        ensure!(
            tb_graduated && tb_rep > 0,
            "Tiebreaker must be graduated with positive reputation"
        );
        ensure!(
            tb_lineage != worker_lineage && tb_lineage != auditor_lineage,
            "Tiebreaker must belong to a pairwise-disjoint invite lineage from worker and auditor"
        );
        ensure!(
            decided_at_ms
                >= wc
                    .completed_at_ms
                    .max(ac.completed_at_ms)
                    .max(tc.completed_at_ms),
            "decided_at_ms cannot precede execution receipt completed_at_ms"
        );

        let next_seq = self
            .audit_seq
            .checked_add(1)
            .context("audit_seq overflow")?;

        let tb_matches_auditor =
            tc.output_sha256 == ac.output_sha256 && tc.boundary_hashes == ac.boundary_hashes;
        let tb_matches_worker =
            tc.output_sha256 == wc.output_sha256 && tc.boundary_hashes == wc.boundary_hashes;

        if tb_matches_auditor {
            let (updated_peer, slash, new_head) = self.prepare_reputation_slash(
                next_seq,
                &wc.job_id,
                &wc.executor,
                "worker",
                decided_at_ms,
            )?;
            self.commit_reputation_slash(updated_peer, &slash, new_head);
            if let Some(a) = self.peers.get_mut(&ac.executor) {
                a.verified_jobs = a.verified_jobs.saturating_add(1);
            }
            if let Some(t) = self.peers.get_mut(&tc.executor) {
                t.verified_jobs = t.verified_jobs.saturating_add(1);
            }
            self.resolved_jobs.insert(wc.job_id.clone(), epoch_id);
            self.audit_seq = next_seq;
            return Ok(AuditResolution {
                audit_seq: next_seq,
                job_id: wc.job_id.clone(),
                verdict: AuditVerdict::WorkerSlashed,
                accepted_output_sha256: Some(ac.output_sha256.clone()),
                slash_event: Some(slash),
            });
        }

        if tb_matches_worker {
            let (updated_peer, slash, new_head) = self.prepare_reputation_slash(
                next_seq,
                &wc.job_id,
                &ac.executor,
                "auditor",
                decided_at_ms,
            )?;
            self.commit_reputation_slash(updated_peer, &slash, new_head);
            if let Some(w) = self.peers.get_mut(&wc.executor) {
                w.consecutive_clean_audits = w.consecutive_clean_audits.saturating_add(1);
                w.verified_jobs = w.verified_jobs.saturating_add(1);
                w.reputation = w.reputation.saturating_add(self.policy.clean_rep_gain);
                // M7: Vindicated worker receives clean_boost_decay_bps matching MatchVerified.
                w.audit_boost_bps = w
                    .audit_boost_bps
                    .saturating_sub(self.policy.clean_boost_decay_bps);
            }
            if let Some(t) = self.peers.get_mut(&tc.executor) {
                t.verified_jobs = t.verified_jobs.saturating_add(1);
            }
            self.resolved_jobs.insert(wc.job_id.clone(), epoch_id);
            self.audit_seq = next_seq;
            return Ok(AuditResolution {
                audit_seq: next_seq,
                job_id: wc.job_id.clone(),
                verdict: AuditVerdict::AuditorSlashed,
                accepted_output_sha256: Some(wc.output_sha256.clone()),
                slash_event: Some(slash),
            });
        }

        self.resolved_jobs.insert(wc.job_id.clone(), epoch_id);
        self.audit_seq = next_seq;
        Ok(AuditResolution {
            audit_seq: next_seq,
            job_id: wc.job_id.clone(),
            verdict: AuditVerdict::ThreeWayInconclusive,
            accepted_output_sha256: None,
            slash_event: None,
        })
    }

    fn prepare_reputation_slash(
        &self,
        audit_seq: u64,
        job_id: &str,
        peer: &PublicKey,
        role: &str,
        decided_at_ms: u64,
    ) -> Result<(PeerAuditState, AuditSlashEvent, Digest)> {
        let mut updated = self
            .peers
            .get(peer)
            .context("Missing peer state during reputation slash")?
            .clone();
        let burned = updated.reputation.min(self.policy.divergence_rep_slash);
        updated.reputation = updated.reputation.saturating_sub(burned);
        updated.consecutive_clean_audits = 0;
        updated.slash_count = updated.slash_count.saturating_add(1);
        updated.audit_boost_bps = updated
            .audit_boost_bps
            .saturating_add(self.policy.slash_audit_boost_bps)
            .min(BPS_DENOMINATOR);
        let new_rate = self.compute_rate_for_state(&updated);
        let event = AuditSlashEvent {
            audit_seq,
            job_id: job_id.into(),
            peer: peer.clone(),
            role: role.into(),
            reputation_burned: burned,
            time_confiscated: 0,
            new_audit_rate_bps: new_rate,
            decided_at_ms,
        };
        let new_head = advance_slash_log_head(&self.slash_log_head_sha256, &event)?;
        Ok((updated, event, new_head))
    }

    fn commit_reputation_slash(
        &mut self,
        updated_peer: PeerAuditState,
        event: &AuditSlashEvent,
        new_head: Digest,
    ) {
        let shortfall = self
            .policy
            .divergence_rep_slash
            .saturating_sub(event.reputation_burned);
        if shortfall > 0 {
            let entry = self
                .reputation_debt
                .entry(updated_peer.peer.clone())
                .or_insert(0);
            *entry = entry.saturating_add(shortfall);
        }
        self.peers.insert(updated_peer.peer.clone(), updated_peer);
        if self.slash_log.len() >= MAX_SLASH_LOG {
            self.slash_log.pop_front();
        }
        self.slash_log.push_back(event.clone());
        self.slash_log_head_sha256 = new_head;
    }

    pub fn export_snapshot(&self) -> Result<SignedAuditSnapshotEnvelope> {
        let snapshot = AuditSnapshot {
            version: VERSION,
            policy: self.policy.clone(),
            audit_seq: self.audit_seq,
            min_accepted_epoch: self.min_accepted_epoch,
            peers: self.peers.clone(),
            resolved_jobs: self.resolved_jobs.clone(),
            slash_log: self.slash_log.clone(),
            slash_log_head_sha256: self.slash_log_head_sha256.clone(),
            reputation_debt: self.reputation_debt.clone(),
        };
        let bytes = canonical_bounded_bytes(AUDIT_SNAPSHOT_DOMAIN, &snapshot, MAX_SNAPSHOT_BYTES)?;
        Ok(SignedAuditSnapshotEnvelope {
            snapshot,
            snapshot_sha256: Digest::hash(bytes),
        })
    }

    fn validate_state(&self) -> Result<()> {
        self.policy.validate()?;
        ensure!(
            self.peers.len() <= MAX_TRACKED_PEERS,
            "Snapshot peer table exceeds MAX_TRACKED_PEERS"
        );
        ensure!(
            self.resolved_jobs.len() <= MAX_RESOLVED_JOBS,
            "Snapshot resolved_jobs exceeds MAX_RESOLVED_JOBS"
        );
        ensure!(
            self.slash_log.len() <= MAX_SLASH_LOG,
            "Snapshot slash_log exceeds MAX_SLASH_LOG"
        );
        for (pk, st) in &self.peers {
            ensure!(
                &st.peer == pk,
                "Snapshot peer map key does not match inner peer"
            );
            ensure!(
                st.audit_boost_bps <= BPS_DENOMINATOR,
                "Snapshot peer audit_boost_bps exceeds 10000"
            );
        }
        for (job_id, &epoch) in &self.resolved_jobs {
            ensure!(
                crate::valid_id(job_id),
                "Snapshot resolved_jobs contains invalid job_id"
            );
            ensure!(
                epoch >= self.min_accepted_epoch,
                "Snapshot resolved job epoch precedes min_accepted_epoch"
            );
        }
        let mut prev_seq: Option<u64> = None;
        for ev in &self.slash_log {
            ensure!(
                crate::valid_id(&ev.job_id),
                "Snapshot slash_log contains invalid job_id"
            );
            ensure!(
                ev.time_confiscated == 0,
                "Snapshot slash_log violates reputation-only invariant (time_confiscated != 0)"
            );
            ensure!(
                ev.new_audit_rate_bps <= BPS_DENOMINATOR,
                "Snapshot slash_log new_audit_rate_bps exceeds 10000"
            );
            ensure!(
                ev.audit_seq <= self.audit_seq,
                "Snapshot slash_log event audit_seq exceeds coordinator audit_seq"
            );
            ensure!(
                ev.role == "worker" || ev.role == "auditor",
                "Snapshot slash_log contains invalid role"
            );
            if let Some(prev) = prev_seq {
                ensure!(
                    ev.audit_seq > prev,
                    "Snapshot slash_log audit_seq must be strictly increasing"
                );
            }
            prev_seq = Some(ev.audit_seq);
        }
        if self.slash_log.is_empty() {
            ensure!(
                self.slash_log_head_sha256 == initial_slash_log_head(),
                "Snapshot empty slash_log head does not match genesis digest"
            );
        } else if self.slash_log.len() < MAX_SLASH_LOG {
            let mut head = initial_slash_log_head();
            for ev in &self.slash_log {
                head = advance_slash_log_head(&head, ev)?;
            }
            ensure!(
                head == self.slash_log_head_sha256,
                "Snapshot slash_log_head_sha256 chain verification failed"
            );
        }
        Ok(())
    }

    pub fn restore_snapshot(
        envelope: &SignedAuditSnapshotEnvelope,
        expected_snapshot_sha256: &Digest,
        expected_room: &str,
        expected_genesis_id: &Digest,
        local_audit_seq_floor: u64,
    ) -> Result<Self> {
        ensure!(
            envelope.snapshot.version == VERSION,
            "Unsupported audit snapshot version"
        );
        envelope.snapshot.policy.validate()?;
        ensure!(
            envelope.snapshot.policy.room == expected_room
                && &envelope.snapshot.policy.genesis_id == expected_genesis_id,
            "Audit snapshot room/genesis mismatch"
        );
        let computed = Digest::hash(canonical_bounded_bytes(
            AUDIT_SNAPSHOT_DOMAIN,
            &envelope.snapshot,
            MAX_SNAPSHOT_BYTES,
        )?);
        ensure!(
            computed == envelope.snapshot_sha256 && computed == *expected_snapshot_sha256,
            "Audit snapshot SHA-256 digest mismatch"
        );
        ensure!(
            envelope.snapshot.audit_seq >= local_audit_seq_floor,
            "Audit sequence rollback refused on cold reopen"
        );
        let restored = Self {
            policy: envelope.snapshot.policy.clone(),
            audit_seq: envelope.snapshot.audit_seq,
            min_accepted_epoch: envelope.snapshot.min_accepted_epoch,
            peers: envelope.snapshot.peers.clone(),
            resolved_jobs: envelope.snapshot.resolved_jobs.clone(),
            slash_log: envelope.snapshot.slash_log.clone(),
            slash_log_head_sha256: envelope.snapshot.slash_log_head_sha256.clone(),
            reputation_debt: envelope.snapshot.reputation_debt.clone(),
        };
        restored.validate_state()?;
        Ok(restored)
    }
}

/// Canonicalized structured-JSON + relative/absolute numeric-tolerance equivalence check
/// for cross-hardware specialist LLM auditing (Audit C3 fix). Eliminates false slashes caused
/// by JSON key ordering, whitespace, or sub-tolerance floating-point drift across CUDA/Metal/CPU.
pub fn canonical_structured_outputs_equivalent(
    lhs_json: &str,
    rhs_json: &str,
    rtol: f64,
    atol: f64,
) -> Result<bool> {
    let a: serde_json::Value =
        serde_json::from_str(lhs_json).context("Invalid LHS structured output JSON")?;
    let b: serde_json::Value =
        serde_json::from_str(rhs_json).context("Invalid RHS structured output JSON")?;
    Ok(json_values_equivalent(&a, &b, rtol, atol))
}

fn json_values_equivalent(
    a: &serde_json::Value,
    b: &serde_json::Value,
    rtol: f64,
    atol: f64,
) -> bool {
    use serde_json::Value;
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::String(x), Value::String(y)) => x.trim() == y.trim(),
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(fx), Some(fy)) if fx.is_finite() && fy.is_finite() => {
                (fx - fy).abs() <= atol.max(rtol * fx.abs().max(fy.abs()))
            }
            _ => x == y,
        },
        (Value::Array(xs), Value::Array(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| json_values_equivalent(x, y, rtol, atol))
        }
        (Value::Object(xm), Value::Object(ym)) => {
            xm.len() == ym.len()
                && xm.iter().all(|(k, xv)| {
                    ym.get(k)
                        .is_some_and(|yv| json_values_equivalent(xv, yv, rtol, atol))
                })
        }
        _ => false,
    }
}
