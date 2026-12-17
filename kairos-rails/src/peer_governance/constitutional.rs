//! Constitutional governance engine (ADR-05: 3-year multi-stage quorum).
//!
//! Scope notice: this module implements a bounded, fail-closed offline/fixture
//! constitutional governance engine. It verifies canonical charter rules,
//! eligibility-record snapshots, body-only proposal IDs, domain-separated
//! P-256 low-S ballots, non-equivocation, single-branch contiguous multi-stage
//! ratification, constitutional continuity across intervening transitions,
//! authenticated elapsed-time lower bounds, typed `ImplementationMandate`
//! issuance, non-reserving generation dispatch admission, conformance-scoped
//! activation verification, and atomic `0600`-in-`0700` audit persistence.
//!
//! This module does NOT fabricate live global network time, permissionless
//! global Sybil resistance, or live code-generation/runtime activation
//! authority. `AuthenticatedTimeBound` represents externally authenticated
//! time-interval evidence supplied by a caller or fixture and fails closed
//! (`Pending`) whenever its lower bound falls short of `min_ratification_secs`.
use super::{
    bounded, object_id, parse_bounded, sign, strictly_sorted, verify, Checkpoint, Digest, Policy,
    PublicKey, ReleaseRef, Signature,
};
#[cfg(unix)]
use crate::peer_process_lock::ProcessLock;
use crate::{
    peer_epoch_secret::EpochSecretDescriptor, peer_purpose_delegation::DelegationExtension,
};
use anyhow::{ensure, Context, Result};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, File},
    path::{Component, Path, PathBuf},
};
#[cfg(unix)]
use std::{
    fs::OpenOptions,
    io::{ErrorKind, Read, Write},
};

pub const CONSTITUTIONAL_VERSION: u8 = 1;
pub const MIN_FUNDAMENTAL_RATIFICATION_SECS: u64 = 3 * 365 * 86_400;
pub const MIN_FUNDAMENTAL_STAGES: u32 = 3;
pub const MAX_ELECTORATE_MEMBERS: usize = 256;
pub const MAX_PROPOSAL_BYTES: usize = 64 * 1024;
pub const MAX_STAGE_BYTES: usize = 256 * 1024;
pub const MAX_AUDIT_STORE_BYTES: usize = 4 * 1024 * 1024;
/// Threshold at which `ConstitutionalAuditStore` automatically compacts
/// historical non-active audit trail records into a hash-chained archive
/// summary so safety-critical mutations (`revoke_mandate`, `supersede_mandate`)
/// cannot be blocked by historical bloat.
pub const AUDIT_AUTO_COMPACT_THRESHOLD_BYTES: usize = (MAX_AUDIT_STORE_BYTES * 3) / 4;
const AUDIT_AUTO_COMPACT_KEEP_RECENT: usize = 8;
const AUDIT_ARCHIVE_DOMAIN: &str = "kairos-constitutional-audit-archive-v1";
#[cfg(unix)]
const AUDIT_STAGE_PREFIX: &str = ".constitutional-audit-";
#[cfg(unix)]
const AUDIT_STAGE_SUFFIX: &str = ".tmp";
#[cfg(unix)]
const MAX_AUDIT_RECOVERY_STAGE_FILES: usize = 64;
pub const MAX_PROTECTED_CLAUSES: usize = 64;
pub const MAX_ELIGIBILITY_RECORDS: usize = 1024;
pub const MAX_STAGES: usize = 64;
pub const MAX_TRANSITIONS: usize = 64;
pub const MAX_RELAY_PROOFS: usize = 32;
pub const MAX_DEPLOYMENT_CONFIG_ENTRIES: usize = 64;
pub const MAX_TIME_ANCHORS: usize = MAX_ELECTORATE_MEMBERS;

pub const CONSTITUTION_DOMAIN: &str = "kairos-constitutional-charter-v1";
pub const ELECTORATE_DOMAIN: &str = "kairos-constitutional-electorate-v1";
pub const ELIGIBILITY_RECORD_DOMAIN: &str = "kairos-constitutional-eligibility-record-v1";
pub const PROPOSAL_DOMAIN: &str = "kairos-constitutional-proposal-v1";
pub const BALLOT_DOMAIN: &str = "kairos-constitutional-ballot-v1";
pub const BALLOT_ID_DOMAIN: &str = "kairos-constitutional-ballot-id-v1";
pub const STAGE_DOMAIN: &str = "kairos-constitutional-stage-v1";
pub const TIME_ANCHOR_DOMAIN: &str = "kairos-constitutional-time-anchor-v1";
pub const TIME_ANCHOR_ID_DOMAIN: &str = "kairos-constitutional-time-anchor-id-v1";
pub const TIME_BOUND_SOURCE_DOMAIN: &str = "kairos-constitutional-time-bound-source-v1";
pub const TRANSITION_DOMAIN: &str = "kairos-constitutional-transition-v1";
pub const MANDATE_DOMAIN: &str = "kairos-constitutional-implementation-mandate-v1";
pub const MANDATE_TYPE_TAG: &str = "kairos-constitutional-implementation-mandate-v1";
pub const CONFORMANCE_DOMAIN: &str = "kairos-constitutional-conformance-proof-v1";
pub const CONFORMANCE_ATTESTATION_DOMAIN: &str = "kairos-constitutional-conformance-attestation-v1";
pub const CONSTITUTIONAL_SCOPE_NOTICE: &str =
    "bounded_offline_fixture_not_live_global_network_time";

const AUDIT_FILE: &str = "constitutional_audit.json";

fn valid_label(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/' | b'+')
        })
        && value.bytes().any(|b| b.is_ascii_alphanumeric())
}

fn canonical_clause_tokens(value: &str) -> Vec<String> {
    value
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn valid_config_value(value: &str) -> bool {
    (1..=256).contains(&value.len()) && !value.chars().any(char::is_control)
}

/// Governance change classification determined exclusively by the active constitution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeCategory {
    Maintenance,
    Fundamental,
}

/// Rational quorum threshold `numerator / denominator` evaluated by exact integer
/// cross-multiplication: `approved_weight * denominator >= total_weight * numerator`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumRule {
    pub numerator: u64,
    pub denominator: u64,
}

impl QuorumRule {
    pub fn new(numerator: u64, denominator: u64) -> Result<Self> {
        let rule = Self {
            numerator,
            denominator,
        };
        rule.validate()?;
        Ok(rule)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.denominator > 0 && self.numerator > 0 && self.numerator <= self.denominator,
            "QuorumRule requires 0 < numerator <= denominator"
        );
        Ok(())
    }

    /// Exact overflow-free integer cross-multiplication:
    /// `approved_weight * denominator >= total_weight * numerator`.
    pub fn is_met(&self, approved_weight: u64, total_weight: u64) -> Result<bool> {
        self.validate()?;
        ensure!(
            total_weight > 0 && approved_weight <= total_weight,
            "Quorum weights must satisfy 0 < total_weight and approved_weight <= total_weight"
        );
        let lhs = u128::from(approved_weight) * u128::from(self.denominator);
        let rhs = u128::from(total_weight) * u128::from(self.numerator);
        Ok(lhs >= rhs)
    }

    fn is_at_least(&self, other: &Self) -> bool {
        u128::from(self.numerator) * u128::from(other.denominator)
            >= u128::from(other.numerator) * u128::from(self.denominator)
    }
}

/// One admitted constitutional elector with explicitly capped voting weight.
/// Cheap keys or unapproved Timē/token balances confer zero implicit weight.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Elector {
    pub key: PublicKey,
    pub weight: u64,
}

/// Canonical electorate snapshot bound to an accepted-history eligibility cutoff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElectorateSnapshot {
    pub eligibility_cutoff: u64,
    pub head_digest: Digest,
    pub electors: Vec<Elector>,
    pub max_weight_per_elector: u64,
}

impl ElectorateSnapshot {
    pub fn new(
        eligibility_cutoff: u64,
        head_digest: Digest,
        mut electors: Vec<Elector>,
        max_weight_per_elector: u64,
    ) -> Result<Self> {
        electors.sort_by(|left, right| left.key.cmp(&right.key));
        let snapshot = Self {
            eligibility_cutoff,
            head_digest,
            electors,
            max_weight_per_elector,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.max_weight_per_elector >= 1,
            "Electorate max_weight_per_elector must be at least 1"
        );
        ensure!(
            !self.electors.is_empty() && self.electors.len() <= MAX_ELECTORATE_MEMBERS,
            "Electorate must contain between 1 and {MAX_ELECTORATE_MEMBERS} electors"
        );
        ensure!(
            self.electors
                .windows(2)
                .all(|pair| pair[0].key < pair[1].key),
            "Electorate keys must be strictly sorted and unique"
        );
        let mut total: u64 = 0;
        for elector in &self.electors {
            PublicKey::parse(elector.key.as_str())?;
            ensure!(
                elector.weight >= 1 && elector.weight <= self.max_weight_per_elector,
                "Elector weight must satisfy 1 <= weight <= max_weight_per_elector"
            );
            total = total
                .checked_add(elector.weight)
                .context("Electorate total weight overflow")?;
        }
        ensure!(total > 0, "Electorate total weight must be positive");
        bounded(self)?;
        Ok(())
    }

    pub fn total_weight(&self) -> Result<u64> {
        self.validate()?;
        let mut total: u64 = 0;
        for elector in &self.electors {
            total = total
                .checked_add(elector.weight)
                .context("Electorate total weight overflow")?;
        }
        Ok(total)
    }

    pub fn weight_of(&self, key: &PublicKey) -> Option<u64> {
        self.electors
            .binary_search_by(|elector| elector.key.cmp(key))
            .ok()
            .map(|index| self.electors[index].weight)
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(ELECTORATE_DOMAIN, self)
    }
}

/// Accepted-history eligibility mutation effective at a specific history position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum EligibilityAction {
    Admit(Elector),
    Revoke(PublicKey),
}

/// Hash-linked accepted-history eligibility record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibilityRecord {
    pub position: u64,
    pub parent: Digest,
    pub action: EligibilityAction,
}

impl EligibilityRecord {
    pub fn validate(&self) -> Result<()> {
        match &self.action {
            EligibilityAction::Admit(elector) => {
                PublicKey::parse(elector.key.as_str())?;
                ensure!(
                    elector.weight >= 1,
                    "Admitted elector weight must be at least 1"
                );
            }
            EligibilityAction::Revoke(key) => {
                PublicKey::parse(key.as_str())?;
            }
        }
        bounded(self)?;
        Ok(())
    }

    pub fn digest(&self) -> Result<Digest> {
        self.validate()?;
        object_id(ELIGIBILITY_RECORD_DOMAIN, self)
    }
}

/// Derive and verify the exact canonical `ElectorateSnapshot` effective at
/// `cutoff` from `genesis_electorate` and the ordered accepted `records`.
///
/// Any stage whose electorate omits an eligible admission already effective at
/// `cutoff`, invents an unauthorized key, alters weights, or breaks the hash
/// chain fails verification against this derived snapshot.
pub fn verify_electorate_at_cutoff(
    genesis_electorate: &ElectorateSnapshot,
    records: &[EligibilityRecord],
    cutoff: u64,
) -> Result<ElectorateSnapshot> {
    genesis_electorate.validate()?;
    ensure!(
        cutoff >= genesis_electorate.eligibility_cutoff,
        "Eligibility cutoff precedes genesis electorate cutoff"
    );
    ensure!(
        records.len() <= MAX_ELIGIBILITY_RECORDS,
        "Eligibility record chain exceeds {MAX_ELIGIBILITY_RECORDS} entries"
    );

    let max_weight = genesis_electorate.max_weight_per_elector;
    let mut members: BTreeMap<PublicKey, u64> = genesis_electorate
        .electors
        .iter()
        .map(|elector| (elector.key.clone(), elector.weight))
        .collect();
    let mut cutoff_members = members.clone();
    let mut cutoff_head = genesis_electorate.head_digest.clone();
    let mut expected_parent = genesis_electorate.head_digest.clone();
    let mut last_position = genesis_electorate.eligibility_cutoff;

    for record in records {
        record.validate()?;
        ensure!(
            record.position > last_position,
            "Eligibility records must have strictly increasing positions"
        );
        ensure!(
            record.parent == expected_parent,
            "Eligibility record parent does not link to accepted history head"
        );
        let record_digest = record.digest()?;
        match &record.action {
            EligibilityAction::Admit(elector) => {
                ensure!(
                    elector.weight >= 1 && elector.weight <= max_weight,
                    "Admitted elector weight violates constitutional max_weight_per_elector"
                );
                ensure!(
                    !members.contains_key(&elector.key),
                    "Duplicate elector admission is forbidden"
                );
                ensure!(
                    members.len() < MAX_ELECTORATE_MEMBERS,
                    "Electorate member cap ({MAX_ELECTORATE_MEMBERS}) exceeded"
                );
                members.insert(elector.key.clone(), elector.weight);
            }
            EligibilityAction::Revoke(key) => {
                ensure!(
                    members.remove(key).is_some(),
                    "Cannot revoke a key that is not currently admitted"
                );
                ensure!(
                    !members.is_empty(),
                    "Eligibility history cannot revoke the final elector"
                );
            }
        }
        if record.position <= cutoff {
            cutoff_members = members.clone();
            cutoff_head = record_digest.clone();
        }
        expected_parent = record_digest;
        last_position = record.position;
    }

    let electors = cutoff_members
        .into_iter()
        .map(|(key, weight)| Elector { key, weight })
        .collect();
    ElectorateSnapshot::new(cutoff, cutoff_head, electors, max_weight)
}

/// Active constitutional charter binding quorums, 3-year minimum duration,
/// multi-stage minimum, protected clauses, and baseline electorate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Constitution {
    pub version: u8,
    pub namespace: String,
    pub jurisdiction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_constitution: Option<Digest>,
    pub quorum: QuorumRule,
    pub fundamental_quorum: QuorumRule,
    pub min_ratification_secs: u64,
    pub min_ratification_stages: u32,
    pub protected_clauses: Vec<String>,
    pub electorate: ElectorateSnapshot,
}

impl Constitution {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        namespace: impl Into<String>,
        jurisdiction: impl Into<String>,
        parent_constitution: Option<Digest>,
        quorum: QuorumRule,
        fundamental_quorum: QuorumRule,
        min_ratification_secs: u64,
        min_ratification_stages: u32,
        mut protected_clauses: Vec<String>,
        electorate: ElectorateSnapshot,
    ) -> Result<Self> {
        protected_clauses.sort();
        let constitution = Self {
            version: CONSTITUTIONAL_VERSION,
            namespace: namespace.into(),
            jurisdiction: jurisdiction.into(),
            parent_constitution,
            quorum,
            fundamental_quorum,
            min_ratification_secs,
            min_ratification_stages,
            protected_clauses,
            electorate,
        };
        constitution.validate()?;
        Ok(constitution)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let constitution: Self = parse_bounded(bytes)?;
        constitution.validate()?;
        Ok(constitution)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == CONSTITUTIONAL_VERSION,
            "Unsupported constitution version"
        );
        ensure!(
            valid_label(&self.namespace) && valid_label(&self.jurisdiction),
            "Invalid constitution namespace or jurisdiction"
        );
        self.quorum.validate()?;
        self.fundamental_quorum.validate()?;
        ensure!(
            self.fundamental_quorum.is_at_least(&self.quorum),
            "Fundamental quorum cannot be weaker than maintenance quorum"
        );
        ensure!(
            self.min_ratification_secs >= MIN_FUNDAMENTAL_RATIFICATION_SECS,
            "min_ratification_secs must be at least 3 years ({MIN_FUNDAMENTAL_RATIFICATION_SECS}s)"
        );
        ensure!(
            self.min_ratification_stages >= MIN_FUNDAMENTAL_STAGES
                && (self.min_ratification_stages as usize) <= MAX_STAGES,
            "min_ratification_stages must be between {MIN_FUNDAMENTAL_STAGES} and {MAX_STAGES}"
        );
        ensure!(
            !self.protected_clauses.is_empty()
                && self.protected_clauses.len() <= MAX_PROTECTED_CLAUSES
                && strictly_sorted(&self.protected_clauses)
                && self.protected_clauses.iter().all(|c| valid_label(c)),
            "Protected clauses must be nonempty, bounded, valid, and strictly sorted"
        );
        self.electorate.validate()?;
        bounded(self)?;
        Ok(())
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(CONSTITUTION_DOMAIN, self)
    }

    pub fn touches_protected_clause(&self, item: &str) -> bool {
        let item_tokens = canonical_clause_tokens(item);
        if item_tokens.is_empty() {
            return false;
        }
        self.protected_clauses.iter().any(|clause| {
            let clause_tokens = canonical_clause_tokens(clause);
            !clause_tokens.is_empty()
                && item_tokens
                    .windows(clause_tokens.len())
                    .any(|window| window == clause_tokens.as_slice())
        })
    }

    /// Classify a change exclusively under this active constitution.
    ///
    /// A proposal cannot self-downgrade into the maintenance path: touching the
    /// fundamental-change rule, any protected clause, or any composed rollback /
    /// config+code component that touches a protected clause is ALWAYS
    /// `ChangeCategory::Fundamental`.
    pub fn classify_change(
        &self,
        target_clauses: &[String],
        composed_components: &[String],
        touches_fundamental_rule: bool,
    ) -> ChangeCategory {
        if touches_fundamental_rule
            || target_clauses
                .iter()
                .any(|clause| self.touches_protected_clause(clause))
            || composed_components
                .iter()
                .any(|component| self.touches_protected_clause(component))
        {
            ChangeCategory::Fundamental
        } else {
            ChangeCategory::Maintenance
        }
    }
}

/// Canonical body of a constitutional proposal.
///
/// `proposal_id()` hashes ONLY this canonical body so replaceable relay /
/// freshness proofs live outside the body and preserve identical ballot bindings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalBody {
    pub version: u8,
    pub parent_constitution: Digest,
    pub namespace: String,
    pub jurisdiction: String,
    pub scope: String,
    pub lineage_ref: Digest,
    pub declared_category: ChangeCategory,
    pub target_clauses: Vec<String>,
    pub composed_components: Vec<String>,
    pub touches_fundamental_rule: bool,
    pub typed_instruction_sha256: Digest,
    pub schedule_stages: u32,
}

impl ProposalBody {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        parent_constitution: Digest,
        namespace: impl Into<String>,
        jurisdiction: impl Into<String>,
        scope: impl Into<String>,
        lineage_ref: Digest,
        declared_category: ChangeCategory,
        mut target_clauses: Vec<String>,
        mut composed_components: Vec<String>,
        touches_fundamental_rule: bool,
        typed_instruction_sha256: Digest,
        schedule_stages: u32,
    ) -> Result<Self> {
        target_clauses.sort();
        composed_components.sort();
        let body = Self {
            version: CONSTITUTIONAL_VERSION,
            parent_constitution,
            namespace: namespace.into(),
            jurisdiction: jurisdiction.into(),
            scope: scope.into(),
            lineage_ref,
            declared_category,
            target_clauses,
            composed_components,
            touches_fundamental_rule,
            typed_instruction_sha256,
            schedule_stages,
        };
        body.validate()?;
        Ok(body)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == CONSTITUTIONAL_VERSION,
            "Unsupported proposal body version"
        );
        ensure!(
            valid_label(&self.namespace)
                && valid_label(&self.jurisdiction)
                && valid_label(&self.scope),
            "Invalid proposal namespace, jurisdiction, or scope"
        );
        ensure!(
            !self.target_clauses.is_empty()
                || !self.composed_components.is_empty()
                || self.touches_fundamental_rule,
            "Proposal must target at least one clause, composed component, or fundamental rule"
        );
        ensure!(
            self.target_clauses.len() <= MAX_PROTECTED_CLAUSES
                && strictly_sorted(&self.target_clauses)
                && self.target_clauses.iter().all(|c| valid_label(c)),
            "Proposal target_clauses must be bounded, valid, and strictly sorted"
        );
        ensure!(
            self.composed_components.len() <= MAX_PROTECTED_CLAUSES
                && strictly_sorted(&self.composed_components)
                && self.composed_components.iter().all(|c| valid_label(c)),
            "Proposal composed_components must be bounded, valid, and strictly sorted"
        );
        ensure!(
            self.schedule_stages >= 1 && (self.schedule_stages as usize) <= MAX_STAGES,
            "Proposal schedule_stages must be between 1 and {MAX_STAGES}"
        );
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_PROPOSAL_BYTES,
            "Proposal body exceeds {MAX_PROPOSAL_BYTES} bytes"
        );
        Ok(())
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(PROPOSAL_DOMAIN, self)
    }
}

/// Replaceable relay/submission trust and freshness witness kept outside `ProposalBody`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayProof {
    pub relay_id: String,
    pub observed_at_seq: u64,
    pub trust_proof_digest: Digest,
    pub freshness_proof_digest: Digest,
}

impl RelayProof {
    pub fn validate(&self) -> Result<()> {
        ensure!(valid_label(&self.relay_id), "Invalid relay_id");
        Ok(())
    }
}

/// Constitutional proposal carrying canonical `ProposalBody` plus replaceable
/// external relay/freshness witnesses that do not affect `proposal_id()`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstitutionalProposal {
    pub body: ProposalBody,
    #[serde(default)]
    pub relay_proofs: Vec<RelayProof>,
}

impl ConstitutionalProposal {
    pub fn new(body: ProposalBody, relay_proofs: Vec<RelayProof>) -> Result<Self> {
        let proposal = Self { body, relay_proofs };
        proposal.validate()?;
        Ok(proposal)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_PROPOSAL_BYTES,
            "Constitutional proposal exceeds {MAX_PROPOSAL_BYTES} bytes"
        );
        let proposal: Self = serde_json::from_slice(bytes)?;
        proposal.validate()?;
        Ok(proposal)
    }

    pub fn validate(&self) -> Result<()> {
        self.body.validate()?;
        ensure!(
            self.relay_proofs.len() <= MAX_RELAY_PROOFS,
            "Proposal carries more than {MAX_RELAY_PROOFS} relay proofs"
        );
        for proof in &self.relay_proofs {
            proof.validate()?;
        }
        let encoded = serde_json::to_vec(self)?;
        ensure!(
            encoded.len() <= MAX_PROPOSAL_BYTES,
            "Constitutional proposal exceeds {MAX_PROPOSAL_BYTES} bytes"
        );
        Ok(())
    }

    /// Derive the proposal identifier solely from canonical `ProposalBody`.
    /// Refreshing or replacing `relay_proofs` preserves this exact digest.
    pub fn proposal_id(&self) -> Result<Digest> {
        self.validate()?;
        self.body.id()
    }

    /// Return a copy of this proposal with replaced relay/submission proofs,
    /// preserving the exact canonical `ProposalBody` and `proposal_id()`.
    pub fn with_relay_proofs(&self, relay_proofs: Vec<RelayProof>) -> Result<Self> {
        Self::new(self.body.clone(), relay_proofs)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BallotChoice {
    Approve,
    Reject,
    Abstain,
}

#[derive(Serialize)]
struct BallotSigningBody<'a> {
    proposal_id: &'a Digest,
    stage_index: u32,
    branch_id: &'a str,
    constitution_id: &'a Digest,
    predecessor_stage_id: &'a Option<Digest>,
    eligibility_cutoff: u64,
    cutoff_head: &'a Digest,
    voter: &'a PublicKey,
    choice: BallotChoice,
}

/// Domain-separated P-256 low-S signed ballot bound to an exact proposal, stage,
/// branch, active constitution, predecessor stage, and accepted-history cutoff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBallot {
    pub proposal_id: Digest,
    pub stage_index: u32,
    pub branch_id: String,
    pub constitution_id: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_stage_id: Option<Digest>,
    pub eligibility_cutoff: u64,
    pub cutoff_head: Digest,
    pub voter: PublicKey,
    pub choice: BallotChoice,
    pub signature: Signature,
}

impl SignedBallot {
    fn signing_body(&self) -> BallotSigningBody<'_> {
        BallotSigningBody {
            proposal_id: &self.proposal_id,
            stage_index: self.stage_index,
            branch_id: &self.branch_id,
            constitution_id: &self.constitution_id,
            predecessor_stage_id: &self.predecessor_stage_id,
            eligibility_cutoff: self.eligibility_cutoff,
            cutoff_head: &self.cutoff_head,
            voter: &self.voter,
            choice: self.choice,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        proposal_id: Digest,
        stage_index: u32,
        branch_id: impl Into<String>,
        constitution_id: Digest,
        predecessor_stage_id: Option<Digest>,
        eligibility_cutoff: u64,
        cutoff_head: Digest,
        choice: BallotChoice,
        key: &SigningKey,
    ) -> Result<Self> {
        let branch_id = branch_id.into();
        ensure!(valid_label(&branch_id), "Invalid ballot branch_id");
        let voter = PublicKey::from_signing_key(key);
        let body = BallotSigningBody {
            proposal_id: &proposal_id,
            stage_index,
            branch_id: branch_id.as_str(),
            constitution_id: &constitution_id,
            predecessor_stage_id: &predecessor_stage_id,
            eligibility_cutoff,
            cutoff_head: &cutoff_head,
            voter: &voter,
            choice,
        };
        let signature = sign(BALLOT_DOMAIN, &body, key)?;
        let ballot = Self {
            proposal_id,
            stage_index,
            branch_id,
            constitution_id,
            predecessor_stage_id,
            eligibility_cutoff,
            cutoff_head,
            voter,
            choice,
            signature,
        };
        bounded(&ballot)?;
        Ok(ballot)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_for_electorate(
        proposal_id: Digest,
        stage_index: u32,
        branch_id: impl Into<String>,
        constitution_id: Digest,
        predecessor_stage_id: Option<Digest>,
        electorate: &ElectorateSnapshot,
        choice: BallotChoice,
        key: &SigningKey,
    ) -> Result<Self> {
        electorate.validate()?;
        let voter = PublicKey::from_signing_key(key);
        ensure!(
            electorate.weight_of(&voter).is_some(),
            "Signing key is not an eligible elector in the stage snapshot"
        );
        Self::sign(
            proposal_id,
            stage_index,
            branch_id,
            constitution_id,
            predecessor_stage_id,
            electorate.eligibility_cutoff,
            electorate.head_digest.clone(),
            choice,
            key,
        )
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let ballot: Self = parse_bounded(bytes)?;
        ballot.verify()?;
        Ok(ballot)
    }

    pub fn verify(&self) -> Result<()> {
        bounded(self)?;
        ensure!(valid_label(&self.branch_id), "Invalid ballot branch_id");
        PublicKey::parse(self.voter.as_str())?;
        verify(
            BALLOT_DOMAIN,
            &self.signing_body(),
            &self.voter,
            &self.signature,
        )
    }

    pub fn id(&self) -> Result<Digest> {
        self.verify()?;
        object_id(BALLOT_ID_DOMAIN, self)
    }
}

/// Auditable cryptographic proof that one voter signed two distinct ballots for
/// the same `(proposal_id, stage_index, branch_id, constitution_id,
/// predecessor_stage_id, eligibility_cutoff, cutoff_head)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EquivocationEvidence {
    pub proposal_id: Digest,
    pub stage_index: u32,
    pub branch_id: String,
    pub constitution_id: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_stage_id: Option<Digest>,
    pub eligibility_cutoff: u64,
    pub cutoff_head: Digest,
    pub voter: PublicKey,
    pub first_choice: BallotChoice,
    pub second_choice: BallotChoice,
    pub first_signature: Signature,
    pub second_signature: Signature,
}

impl EquivocationEvidence {
    /// Cryptographically verify that `self.voter` signed two distinct ballot
    /// choices under `BALLOT_DOMAIN` for the exact same stage binding.
    pub fn verify(&self) -> Result<()> {
        bounded(self)?;
        ensure!(
            valid_label(&self.branch_id),
            "Invalid equivocation branch_id"
        );
        ensure!(
            (self.stage_index as usize) < MAX_STAGES,
            "EquivocationEvidence stage_index exceeds {MAX_STAGES}"
        );
        ensure!(
            self.first_choice != self.second_choice,
            "EquivocationEvidence requires two distinct ballot choices"
        );
        PublicKey::parse(self.voter.as_str())?;
        Signature::parse(self.first_signature.as_str())?;
        Signature::parse(self.second_signature.as_str())?;
        let first_body = BallotSigningBody {
            proposal_id: &self.proposal_id,
            stage_index: self.stage_index,
            branch_id: self.branch_id.as_str(),
            constitution_id: &self.constitution_id,
            predecessor_stage_id: &self.predecessor_stage_id,
            eligibility_cutoff: self.eligibility_cutoff,
            cutoff_head: &self.cutoff_head,
            voter: &self.voter,
            choice: self.first_choice,
        };
        verify(
            BALLOT_DOMAIN,
            &first_body,
            &self.voter,
            &self.first_signature,
        )?;
        let second_body = BallotSigningBody {
            proposal_id: &self.proposal_id,
            stage_index: self.stage_index,
            branch_id: self.branch_id.as_str(),
            constitution_id: &self.constitution_id,
            predecessor_stage_id: &self.predecessor_stage_id,
            eligibility_cutoff: self.eligibility_cutoff,
            cutoff_head: &self.cutoff_head,
            voter: &self.voter,
            choice: self.second_choice,
        };
        verify(
            BALLOT_DOMAIN,
            &second_body,
            &self.voter,
            &self.second_signature,
        )?;
        Ok(())
    }
}

/// Cryptographic witness bundle verified by `evaluate_ratification_with_anchors`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeAnchorVerification<'a> {
    pub stage0_anchors: &'a [SignedTimeAnchor],
    pub final_stage_anchors: &'a [SignedTimeAnchor],
    pub trusted_observers: &'a BTreeSet<PublicKey>,
    pub min_observers: usize,
}

/// Externally authenticated elapsed-time interval since stage 0.
///
/// If a network partition or incomplete timing evidence leaves
/// `min_elapsed_secs < min_ratification_secs`, ratification MUST remain
/// `Pending` even when `max_elapsed_secs >= min_ratification_secs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatedTimeBound {
    pub min_elapsed_secs: u64,
    pub max_elapsed_secs: u64,
    pub source_digest: Digest,
}

impl AuthenticatedTimeBound {
    pub fn new(
        min_elapsed_secs: u64,
        max_elapsed_secs: u64,
        source_digest: Digest,
    ) -> Result<Self> {
        let bound = Self {
            min_elapsed_secs,
            max_elapsed_secs,
            source_digest,
        };
        bound.validate()?;
        Ok(bound)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.min_elapsed_secs <= self.max_elapsed_secs,
            "AuthenticatedTimeBound requires min_elapsed_secs <= max_elapsed_secs"
        );
        Ok(())
    }
}

/// Canonical network-time witness payload signed by an independent trusted observer
/// for a specific constitutional proposal, stage, branch, and Stage-0 commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeAnchorPayload {
    pub version: u8,
    pub proposal_id: Digest,
    pub stage_index: u32,
    pub branch_id: String,
    pub stage0_id: Digest,
    pub observed_wall_secs: u64,
    pub clock_uncertainty_secs: u64,
    pub observer: PublicKey,
}

impl TimeAnchorPayload {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == CONSTITUTIONAL_VERSION,
            "Unsupported time anchor version"
        );
        ensure!(
            (self.stage_index as usize) < MAX_STAGES,
            "TimeAnchorPayload stage_index exceeds {MAX_STAGES}"
        );
        ensure!(
            valid_label(&self.branch_id),
            "Invalid time anchor branch_id"
        );
        PublicKey::parse(self.observer.as_str())?;
        bounded(self)?;
        Ok(())
    }
}

/// Domain-separated P-256 low-S signed network-time anchor emitted by an
/// independent constitutional observer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTimeAnchor {
    pub payload: TimeAnchorPayload,
    pub signature: Signature,
}

impl SignedTimeAnchor {
    pub fn sign(
        proposal_id: Digest,
        stage_index: u32,
        branch_id: impl Into<String>,
        stage0_id: Digest,
        observed_wall_secs: u64,
        clock_uncertainty_secs: u64,
        key: &SigningKey,
    ) -> Result<Self> {
        let observer = PublicKey::from_signing_key(key);
        let payload = TimeAnchorPayload {
            version: CONSTITUTIONAL_VERSION,
            proposal_id,
            stage_index,
            branch_id: branch_id.into(),
            stage0_id,
            observed_wall_secs,
            clock_uncertainty_secs,
            observer,
        };
        Self::sign_payload(payload, key)
    }

    pub fn sign_payload(payload: TimeAnchorPayload, key: &SigningKey) -> Result<Self> {
        payload.validate()?;
        let expected_observer = PublicKey::from_signing_key(key);
        ensure!(
            payload.observer == expected_observer,
            "TimeAnchorPayload observer disagrees with signing key"
        );
        let signature = sign(TIME_ANCHOR_DOMAIN, &payload, key)?;
        let anchor = Self { payload, signature };
        bounded(&anchor)?;
        Ok(anchor)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let anchor: Self = parse_bounded(bytes)?;
        anchor.verify()?;
        Ok(anchor)
    }

    pub fn verify(&self) -> Result<()> {
        bounded(self)?;
        self.payload.validate()?;
        Signature::parse(self.signature.as_str())?;
        verify(
            TIME_ANCHOR_DOMAIN,
            &self.payload,
            &self.payload.observer,
            &self.signature,
        )
    }

    pub fn id(&self) -> Result<Digest> {
        self.verify()?;
        object_id(TIME_ANCHOR_ID_DOMAIN, self)
    }

    pub fn wall_time_interval(&self) -> (u64, u64) {
        (
            self.payload
                .observed_wall_secs
                .saturating_sub(self.payload.clock_uncertainty_secs),
            self.payload
                .observed_wall_secs
                .saturating_add(self.payload.clock_uncertainty_secs),
        )
    }
}

struct VerifiedAnchorSet {
    earliest_wall_secs: u64,
    latest_wall_secs: u64,
    sorted_digests: Vec<Digest>,
}

fn verify_stage_time_anchors(
    proposal_id: &Digest,
    expected_stage_index: u32,
    branch_id: &str,
    stage0_id: &Digest,
    anchors: &[SignedTimeAnchor],
    trusted_observers: &BTreeSet<PublicKey>,
    min_observers: usize,
) -> Result<VerifiedAnchorSet> {
    ensure!(
        anchors.len() <= MAX_TIME_ANCHORS,
        "SignedTimeAnchor count exceeds {MAX_TIME_ANCHORS}"
    );
    let mut seen_observers: BTreeSet<&PublicKey> = BTreeSet::new();
    let mut earliest_wall_secs = u64::MAX;
    let mut latest_wall_secs = 0u64;
    let mut digests = Vec::with_capacity(anchors.len());

    for anchor in anchors {
        anchor.verify()?;
        ensure!(
            trusted_observers.contains(&anchor.payload.observer),
            "Time anchor signed by untrusted observer {}",
            anchor.payload.observer.as_str()
        );
        ensure!(
            anchor.payload.proposal_id == *proposal_id
                && anchor.payload.stage_index == expected_stage_index
                && anchor.payload.branch_id == branch_id
                && anchor.payload.stage0_id == *stage0_id,
            "Time anchor payload disagrees with expected proposal, stage_index, branch_id, or stage0_id"
        );
        ensure!(
            seen_observers.insert(&anchor.payload.observer),
            "Duplicate time anchor observer {} on stage {expected_stage_index}",
            anchor.payload.observer.as_str()
        );
        let (low, high) = anchor.wall_time_interval();
        earliest_wall_secs = earliest_wall_secs.min(low);
        latest_wall_secs = latest_wall_secs.max(high);
        digests.push(anchor.id()?);
    }

    ensure!(
        seen_observers.len() >= min_observers,
        "Stage {expected_stage_index} requires at least {min_observers} verified trusted time anchor(s), found {}",
        seen_observers.len()
    );
    digests.sort();
    Ok(VerifiedAnchorSet {
        earliest_wall_secs,
        latest_wall_secs,
        sorted_digests: digests,
    })
}

/// Derive a conservative `AuthenticatedTimeBound` from quorum-verified Stage-0
/// and Stage-N `SignedTimeAnchor` witnesses.
///
/// Rejects untrusted observers, forged or noncanonical signatures, mismatched
/// `(proposal_id, stage_index, branch_id, stage0_id)` bindings, duplicate
/// observers per stage, and fewer than `min_observers` valid witnesses on
/// either stage. Wide clock skew or uncertainty naturally lowers
/// `min_elapsed_secs` via `saturating_sub`, keeping fundamental ratification
/// `Pending(UncertainElapsedTime)` until the quorum clears the threshold.
#[allow(clippy::too_many_arguments)]
pub fn derive_authenticated_time_bound(
    proposal_id: &Digest,
    stage_index: u32,
    branch_id: &str,
    stage0_id: &Digest,
    stage0_anchors: &[SignedTimeAnchor],
    stage_n_anchors: &[SignedTimeAnchor],
    trusted_observers: &BTreeSet<PublicKey>,
    min_observers: usize,
) -> Result<AuthenticatedTimeBound> {
    ensure!(
        valid_label(branch_id),
        "Invalid branch_id for authenticated time bound"
    );
    ensure!(
        (stage_index as usize) < MAX_STAGES,
        "Authenticated time bound stage_index exceeds {MAX_STAGES}"
    );
    ensure!(
        !trusted_observers.is_empty()
            && trusted_observers.len() <= MAX_TIME_ANCHORS
            && (1..=trusted_observers.len()).contains(&min_observers),
        "derive_authenticated_time_bound requires 1 <= min_observers <= trusted_observers.len() <= {MAX_TIME_ANCHORS}"
    );
    for observer in trusted_observers {
        PublicKey::parse(observer.as_str())?;
    }

    let s0 = verify_stage_time_anchors(
        proposal_id,
        0,
        branch_id,
        stage0_id,
        stage0_anchors,
        trusted_observers,
        min_observers,
    )?;
    let sn = verify_stage_time_anchors(
        proposal_id,
        stage_index,
        branch_id,
        stage0_id,
        stage_n_anchors,
        trusted_observers,
        min_observers,
    )?;

    let min_elapsed_secs = sn.earliest_wall_secs.saturating_sub(s0.latest_wall_secs);
    let max_elapsed_secs = sn.latest_wall_secs.saturating_sub(s0.earliest_wall_secs);
    let source_digest = object_id(
        TIME_BOUND_SOURCE_DOMAIN,
        &(
            CONSTITUTIONAL_VERSION,
            proposal_id,
            stage_index,
            branch_id,
            stage0_id,
            &s0.sorted_digests,
            &sn.sorted_digests,
        ),
    )?;
    AuthenticatedTimeBound::new(min_elapsed_secs, max_elapsed_secs, source_digest)
}

/// Domain-separated P-256 low-S attestation from an elector of `from_constitution`
/// certifying a `ConstitutionTransition`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionAttestation {
    pub signer: PublicKey,
    pub signature: Signature,
}

/// Verified continuity transition carrying an exact in-flight proposal across an
/// accepted constitutional amendment `from_constitution -> to_constitution`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstitutionTransition {
    pub from_constitution: Digest,
    pub to_constitution: Digest,
    pub preserves_proposal: Digest,
    pub proof_digest: Digest,
    pub attestations: Vec<TransitionAttestation>,
}

impl ConstitutionTransition {
    fn signing_body<'a>(
        from_constitution: &'a Digest,
        to_constitution: &'a Digest,
        preserves_proposal: &'a Digest,
        proof_digest: &'a Digest,
        signer: &'a PublicKey,
    ) -> (
        u8,
        &'a Digest,
        &'a Digest,
        &'a Digest,
        &'a Digest,
        &'a PublicKey,
    ) {
        (
            CONSTITUTIONAL_VERSION,
            from_constitution,
            to_constitution,
            preserves_proposal,
            proof_digest,
            signer,
        )
    }

    pub fn sign_attestation(
        from_constitution: &Digest,
        to_constitution: &Digest,
        preserves_proposal: &Digest,
        proof_digest: &Digest,
        key: &SigningKey,
    ) -> Result<TransitionAttestation> {
        ensure!(
            from_constitution != to_constitution,
            "ConstitutionTransition requires distinct from_constitution and to_constitution"
        );
        let signer = PublicKey::from_signing_key(key);
        let body = Self::signing_body(
            from_constitution,
            to_constitution,
            preserves_proposal,
            proof_digest,
            &signer,
        );
        let signature = sign(TRANSITION_DOMAIN, &body, key)?;
        Ok(TransitionAttestation { signer, signature })
    }

    pub fn new_signed(
        from_constitution: Digest,
        to_constitution: Digest,
        preserves_proposal: Digest,
        proof_digest: Digest,
        signers: &[&SigningKey],
    ) -> Result<Self> {
        ensure!(
            from_constitution != to_constitution,
            "ConstitutionTransition requires distinct from_constitution and to_constitution"
        );
        let mut attestations = signers
            .iter()
            .map(|key| {
                Self::sign_attestation(
                    &from_constitution,
                    &to_constitution,
                    &preserves_proposal,
                    &proof_digest,
                    key,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        attestations.sort_by(|left, right| left.signer.cmp(&right.signer));
        let transition = Self {
            from_constitution,
            to_constitution,
            preserves_proposal,
            proof_digest,
            attestations,
        };
        transition.validate()?;
        Ok(transition)
    }

    pub fn from_attestations(
        from_constitution: Digest,
        to_constitution: Digest,
        preserves_proposal: Digest,
        proof_digest: Digest,
        mut attestations: Vec<TransitionAttestation>,
    ) -> Result<Self> {
        attestations.sort_by(|left, right| left.signer.cmp(&right.signer));
        let transition = Self {
            from_constitution,
            to_constitution,
            preserves_proposal,
            proof_digest,
            attestations,
        };
        transition.validate()?;
        Ok(transition)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let transition: Self = parse_bounded(bytes)?;
        transition.validate()?;
        Ok(transition)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.from_constitution != self.to_constitution,
            "ConstitutionTransition requires distinct from_constitution and to_constitution"
        );
        ensure!(
            !self.attestations.is_empty() && self.attestations.len() <= MAX_ELECTORATE_MEMBERS,
            "ConstitutionTransition requires between 1 and {MAX_ELECTORATE_MEMBERS} attestations"
        );
        ensure!(
            self.attestations
                .windows(2)
                .all(|pair| pair[0].signer < pair[1].signer),
            "ConstitutionTransition signers must be strictly sorted and unique"
        );
        for attestation in &self.attestations {
            PublicKey::parse(attestation.signer.as_str())?;
            Signature::parse(attestation.signature.as_str())?;
            let body = Self::signing_body(
                &self.from_constitution,
                &self.to_constitution,
                &self.preserves_proposal,
                &self.proof_digest,
                &attestation.signer,
            );
            verify(
                TRANSITION_DOMAIN,
                &body,
                &attestation.signer,
                &attestation.signature,
            )?;
        }
        bounded(self)?;
        Ok(())
    }

    pub fn verify_quorum(&self, from_constitution: &Constitution) -> Result<()> {
        self.validate()?;
        from_constitution.validate()?;
        ensure!(
            self.from_constitution == from_constitution.id()?,
            "ConstitutionTransition from_constitution disagrees with supplied constitution"
        );
        let mut approved_weight: u64 = 0;
        for attestation in &self.attestations {
            if let Some(weight) = from_constitution.electorate.weight_of(&attestation.signer) {
                approved_weight = approved_weight
                    .checked_add(weight)
                    .context("ConstitutionTransition signer weight overflow")?;
            }
        }
        let total_weight = from_constitution.electorate.total_weight()?;
        ensure!(
            approved_weight > 0
                && from_constitution
                    .fundamental_quorum
                    .is_met(approved_weight, total_weight)?,
            "ConstitutionTransition signer weight ({approved_weight}/{total_weight}) does not meet from_constitution fundamental_quorum"
        );
        Ok(())
    }
}

/// One certified voting stage for a constitutional proposal on one branch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatificationStage {
    pub proposal_id: Digest,
    pub stage_index: u32,
    pub branch_id: String,
    pub constitution_id: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_stage_id: Option<Digest>,
    pub electorate: ElectorateSnapshot,
    pub ballots: Vec<SignedBallot>,
    pub time_since_first_stage: AuthenticatedTimeBound,
}

impl RatificationStage {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_STAGE_BYTES,
            "RatificationStage exceeds {MAX_STAGE_BYTES} bytes"
        );
        let stage: Self = serde_json::from_slice(bytes)?;
        stage.validate_structure()?;
        Ok(stage)
    }

    pub fn validate_structure(&self) -> Result<()> {
        ensure!(valid_label(&self.branch_id), "Invalid stage branch_id");
        ensure!(
            (self.stage_index as usize) < MAX_STAGES,
            "RatificationStage stage_index exceeds {MAX_STAGES}"
        );
        ensure!(
            self.ballots.len() <= MAX_ELECTORATE_MEMBERS * 2,
            "RatificationStage ballot count exceeds bound"
        );
        self.electorate.validate()?;
        self.time_since_first_stage.validate()?;
        let encoded = serde_json::to_vec(self)?;
        ensure!(
            encoded.len() <= MAX_STAGE_BYTES,
            "RatificationStage exceeds {MAX_STAGE_BYTES} bytes"
        );
        Ok(())
    }

    /// Canonical stage identifier binding stage header commitments independent
    /// of replaceable relay/collector metadata.
    pub fn stage_id(&self) -> Result<Digest> {
        self.validate_structure()?;
        let electorate_id = self.electorate.id()?;
        object_id(
            STAGE_DOMAIN,
            &(
                CONSTITUTIONAL_VERSION,
                &self.proposal_id,
                self.stage_index,
                &self.branch_id,
                &self.constitution_id,
                &self.predecessor_stage_id,
                &electorate_id,
                &self.time_since_first_stage,
            ),
        )
    }
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// Typed, domain-separated constitutional implementation mandate.
///
/// Carries explicit `mandate_type == MANDATE_TYPE_TAG` and hashes under
/// `MANDATE_DOMAIN`, making room `Certificate` or `ReleaseRef` spoofs impossible.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImplementationMandate {
    pub version: u8,
    pub mandate_type: String,
    pub proposal_id: Digest,
    pub category: ChangeCategory,
    pub initial_constitution_id: Digest,
    pub final_constitution_id: Digest,
    pub accepted_branch: String,
    pub stage_ids: Vec<Digest>,
    pub verified_min_elapsed_secs: u64,
    pub typed_instruction_sha256: Digest,
    pub namespace: String,
    pub jurisdiction: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_equivocations: Vec<EquivocationEvidence>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ignored_invalid_ballots: u64,
}

impl ImplementationMandate {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mandate: Self = parse_bounded(bytes)?;
        mandate.validate()?;
        Ok(mandate)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == CONSTITUTIONAL_VERSION,
            "Unsupported implementation mandate version"
        );
        ensure!(
            self.mandate_type == MANDATE_TYPE_TAG,
            "Artifact is not a typed constitutional implementation mandate"
        );
        ensure!(
            valid_label(&self.accepted_branch)
                && valid_label(&self.namespace)
                && valid_label(&self.jurisdiction),
            "Invalid mandate branch, namespace, or jurisdiction"
        );
        ensure!(
            !self.stage_ids.is_empty() && self.stage_ids.len() <= MAX_STAGES,
            "Implementation mandate requires bounded nonempty stage IDs"
        );
        if self.category == ChangeCategory::Fundamental {
            ensure!(
                self.stage_ids.len() >= MIN_FUNDAMENTAL_STAGES as usize,
                "Fundamental implementation mandate requires at least {MIN_FUNDAMENTAL_STAGES} verified stages"
            );
            ensure!(
                self.verified_min_elapsed_secs >= MIN_FUNDAMENTAL_RATIFICATION_SECS,
                "Fundamental implementation mandate requires at least 3 years verified lower bound"
            );
        }
        for conflict in &self.observed_equivocations {
            ensure!(
                conflict.proposal_id == self.proposal_id
                    && conflict.branch_id == self.accepted_branch,
                "Invalid observed equivocation evidence on implementation mandate"
            );
            conflict.verify()?;
        }
        bounded(self)?;
        Ok(())
    }

    pub fn mandate_id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(MANDATE_DOMAIN, self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PendingReason {
    InsufficientStages {
        verified_stages: u32,
        required_stages: u32,
    },
    UncertainElapsedTime {
        min_elapsed_secs: u64,
        max_elapsed_secs: u64,
        required_secs: u64,
    },
    MissingTimeAnchorWitnesses {
        required_secs: u64,
    },
    MissingConstitutionContinuity {
        from_constitution: Digest,
        to_constitution: Digest,
    },
    QuorumNotMet {
        stage_index: u32,
        approved_weight: u64,
        total_weight: u64,
    },
    SiblingBranchNotCombined {
        accepted_branch: String,
        sibling_branch: String,
        verified_on_accepted_branch: u32,
        required_stages: u32,
    },
}

impl fmt::Display for PendingReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsufficientStages {
                verified_stages,
                required_stages,
            } => write!(
                f,
                "Insufficient verified stages ({verified_stages}/{required_stages})"
            ),
            Self::UncertainElapsedTime {
                min_elapsed_secs,
                max_elapsed_secs,
                required_secs,
            } => write!(
                f,
                "Authenticated time lower bound {min_elapsed_secs}s (upper {max_elapsed_secs}s) is below required {required_secs}s"
            ),
            Self::MissingTimeAnchorWitnesses { required_secs } => write!(
                f,
                "Cryptographically verified SignedTimeAnchor witnesses for Stage 0 and final stage are required to prove {required_secs}s elapsed time"
            ),
            Self::MissingConstitutionContinuity {
                from_constitution,
                to_constitution,
            } => write!(
                f,
                "Missing verified constitutional continuity from {} to {}",
                from_constitution.as_str(),
                to_constitution.as_str()
            ),
            Self::QuorumNotMet {
                stage_index,
                approved_weight,
                total_weight,
            } => write!(
                f,
                "Stage {stage_index} approval weight {approved_weight}/{total_weight} does not meet quorum"
            ),
            Self::SiblingBranchNotCombined {
                accepted_branch,
                sibling_branch,
                verified_on_accepted_branch,
                required_stages,
            } => write!(
                f,
                "Sibling branch '{sibling_branch}' cannot combine with accepted branch '{accepted_branch}' ({verified_on_accepted_branch}/{required_stages} stages verified)"
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RefusalReason {
    ClassificationSelfDowngrade {
        declared: ChangeCategory,
        classified: ChangeCategory,
    },
    ScheduleShorterThanConstitution {
        declared_stages: u32,
        required_stages: u32,
    },
    OmittedEligibleAdmission {
        stage_index: u32,
        eligibility_cutoff: u64,
        missing_electors: Vec<PublicKey>,
    },
    ElectorateMismatch {
        stage_index: u32,
        eligibility_cutoff: u64,
        detail: String,
    },
    EquivocationDetected {
        evidence: Vec<EquivocationEvidence>,
    },
    InvalidStageBinding {
        stage_index: u32,
        detail: String,
    },
    UnauthorizedVoter {
        stage_index: u32,
        voter: PublicKey,
    },
    InvalidBallotSignature {
        stage_index: u32,
        voter: PublicKey,
    },
}

impl fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClassificationSelfDowngrade {
                declared,
                classified,
            } => write!(
                f,
                "Proposal declared {:?} but active constitution classifies it as {:?}",
                declared, classified
            ),
            Self::ScheduleShorterThanConstitution {
                declared_stages,
                required_stages,
            } => write!(
                f,
                "Proposal schedule ({declared_stages} stages) is shorter than constitutional minimum ({required_stages})"
            ),
            Self::OmittedEligibleAdmission {
                stage_index,
                eligibility_cutoff,
                missing_electors,
            } => write!(
                f,
                "Stage {stage_index} at cutoff {eligibility_cutoff} omits {} eligible admission(s)",
                missing_electors.len()
            ),
            Self::ElectorateMismatch {
                stage_index,
                eligibility_cutoff,
                detail,
            } => write!(
                f,
                "Stage {stage_index} electorate mismatch at cutoff {eligibility_cutoff}: {detail}"
            ),
            Self::EquivocationDetected { evidence } => write!(
                f,
                "Voter equivocation detected ({} conflicting ballot pair(s))",
                evidence.len()
            ),
            Self::InvalidStageBinding {
                stage_index,
                detail,
            } => write!(f, "Stage {stage_index} binding invalid: {detail}"),
            Self::UnauthorizedVoter { stage_index, voter } => write!(
                f,
                "Stage {stage_index} includes ballot from unauthorized voter {}",
                voter.as_str()
            ),
            Self::InvalidBallotSignature { stage_index, voter } => write!(
                f,
                "Stage {stage_index} includes invalid ballot signature for {}",
                voter.as_str()
            ),
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RatificationVerdict {
    Pending { reason: PendingReason },
    Ratified(ImplementationMandate),
    Refused { reason: RefusalReason },
}

fn verify_constitution_continuity(
    constitutions_by_id: &BTreeMap<Digest, &Constitution>,
    transitions: &[ConstitutionTransition],
    proposal_id: &Digest,
    from_id: &Digest,
    to_id: &Digest,
) -> Result<Option<PendingReason>> {
    if from_id == to_id {
        return Ok(None);
    }
    if !constitutions_by_id.contains_key(to_id) {
        return Ok(Some(PendingReason::MissingConstitutionContinuity {
            from_constitution: from_id.clone(),
            to_constitution: to_id.clone(),
        }));
    }

    let mut cursor = to_id.clone();
    let mut visited = BTreeSet::new();
    let mut steps = 0usize;
    while cursor != *from_id {
        ensure!(
            visited.insert(cursor.clone()) && steps <= MAX_TRANSITIONS,
            "Constitutional parent lineage contains a cycle or exceeds depth bound"
        );
        steps += 1;
        let Some(current) = constitutions_by_id.get(&cursor) else {
            return Ok(Some(PendingReason::MissingConstitutionContinuity {
                from_constitution: from_id.clone(),
                to_constitution: cursor,
            }));
        };
        let Some(parent_id) = &current.parent_constitution else {
            return Ok(Some(PendingReason::MissingConstitutionContinuity {
                from_constitution: from_id.clone(),
                to_constitution: to_id.clone(),
            }));
        };
        let Some(parent) = constitutions_by_id.get(parent_id) else {
            return Ok(Some(PendingReason::MissingConstitutionContinuity {
                from_constitution: parent_id.clone(),
                to_constitution: cursor,
            }));
        };
        if current.namespace != parent.namespace || current.jurisdiction != parent.jurisdiction {
            return Ok(Some(PendingReason::MissingConstitutionContinuity {
                from_constitution: parent_id.clone(),
                to_constitution: cursor,
            }));
        }
        let has_hop = transitions.iter().any(|transition| {
            transition.from_constitution == *parent_id
                && transition.to_constitution == cursor
                && transition.preserves_proposal == *proposal_id
                && transition.verify_quorum(parent).is_ok()
        });
        if !has_hop {
            return Ok(Some(PendingReason::MissingConstitutionContinuity {
                from_constitution: parent_id.clone(),
                to_constitution: cursor,
            }));
        }
        cursor = parent_id.clone();
    }
    Ok(None)
}

fn resolve_base_electorate<'a>(
    constitutions_by_id: &BTreeMap<Digest, &'a Constitution>,
    initial_constitution: &'a Constitution,
    eligibility_records: &[EligibilityRecord],
) -> Result<&'a ElectorateSnapshot> {
    if eligibility_records.is_empty()
        || eligibility_records[0].parent == initial_constitution.electorate.head_digest
    {
        return Ok(&initial_constitution.electorate);
    }
    let mut cursor = initial_constitution.parent_constitution.as_ref();
    let mut visited = BTreeSet::new();
    while let Some(ancestor_id) = cursor {
        ensure!(
            visited.insert(ancestor_id.clone()),
            "Constitutional ancestor chain contains a cycle"
        );
        let Some(&ancestor) = constitutions_by_id.get(ancestor_id) else {
            break;
        };
        if eligibility_records[0].parent == ancestor.electorate.head_digest {
            return Ok(&ancestor.electorate);
        }
        cursor = ancestor.parent_constitution.as_ref();
    }
    anyhow::bail!("Eligibility records do not chain from any active ancestor electorate")
}

/// Fail-closed multi-stage constitutional ratification evaluator.
///
/// Fundamental constitutional changes fail closed (`Pending`) unless
/// cryptographically verified `SignedTimeAnchor` witness sets are supplied via
/// [`evaluate_ratification_with_anchors`]. Maintenance changes (which carry no
/// 3-year delay requirement) may be evaluated directly with this entry point.
pub fn evaluate_ratification(
    constitutions: &[Constitution],
    eligibility_records: &[EligibilityRecord],
    transitions: &[ConstitutionTransition],
    proposal: &ConstitutionalProposal,
    accepted_branch: &str,
    stages: &[RatificationStage],
) -> Result<RatificationVerdict> {
    evaluate_ratification_with_anchors(
        constitutions,
        eligibility_records,
        transitions,
        proposal,
        accepted_branch,
        stages,
        None,
    )
}

/// Fail-closed multi-stage constitutional ratification evaluator with explicit
/// cryptographic verification of Stage-0 and Final-Stage `SignedTimeAnchor`
/// witness sets.
///
/// Enforces:
/// 1. Active constitution classification (proposal cannot self-downgrade).
/// 2. Non-equivocation and low-S P-256 signature verification bound to exact
///    `(proposal_id, stage_index, branch_id, constitution_id,
///    predecessor_stage_id, eligibility_cutoff, cutoff_head)` with quarantine
///    of invalid/mismatched/unauthorized ballots so 1 bad ballot cannot veto a
///    legitimate supermajority.
/// 3. Single coherent `accepted_branch` contiguous stage chain (sibling branches
///    never combine to satisfy stage count or the 3-year duration).
/// 4. Complete eligibility-record verification at every stage cutoff (omitted
///    eligible admission is unconditionally `Refused`).
/// 5. Complete constitutional continuity across intervening `A -> B -> C`
///    transitions preserving the exact `proposal_id`.
/// 6. Cryptographic verification of Stage-0 and Final-Stage `SignedTimeAnchor`
///    witnesses against `trusted_observers` and `min_observers` for Fundamental
///    changes, checking exact `source_digest` and conservative lower bound
///    `min_elapsed_secs >= min_ratification_secs` (never trusting caller-supplied
///    `AuthenticatedTimeBound` numbers alone).
/// 7. Typed domain-separated `ImplementationMandate` issuance on success.
pub fn evaluate_ratification_with_anchors(
    constitutions: &[Constitution],
    eligibility_records: &[EligibilityRecord],
    transitions: &[ConstitutionTransition],
    proposal: &ConstitutionalProposal,
    accepted_branch: &str,
    stages: &[RatificationStage],
    time_anchors: Option<&TimeAnchorVerification<'_>>,
) -> Result<RatificationVerdict> {
    ensure!(
        !constitutions.is_empty() && constitutions.len() <= MAX_TRANSITIONS + 1,
        "Expected between 1 and {} constitutions",
        MAX_TRANSITIONS + 1
    );
    ensure!(
        eligibility_records.len() <= MAX_ELIGIBILITY_RECORDS,
        "Eligibility records exceed {MAX_ELIGIBILITY_RECORDS}"
    );
    ensure!(
        transitions.len() <= MAX_TRANSITIONS,
        "Constitutional transitions exceed {MAX_TRANSITIONS}"
    );
    ensure!(
        stages.len() <= MAX_STAGES,
        "Ratification stages exceed {MAX_STAGES}"
    );
    ensure!(
        valid_label(accepted_branch),
        "Invalid accepted_branch label"
    );

    proposal.validate()?;
    let proposal_id = proposal.proposal_id()?;

    let mut constitutions_by_id: BTreeMap<Digest, &Constitution> = BTreeMap::new();
    for constitution in constitutions {
        let id = constitution.id()?;
        ensure!(
            constitutions_by_id.insert(id, constitution).is_none(),
            "Duplicate constitution supplied to ratification evaluator"
        );
    }
    for transition in transitions {
        transition.validate()?;
    }

    let initial_constitution = *constitutions_by_id
        .get(&proposal.body.parent_constitution)
        .context("Proposal parent_constitution is absent from supplied constitutions")?;
    ensure!(
        proposal.body.namespace == initial_constitution.namespace
            && proposal.body.jurisdiction == initial_constitution.jurisdiction,
        "Proposal namespace or jurisdiction disagrees with parent constitution"
    );

    let initial_classified = if initial_constitution.touches_protected_clause(&proposal.body.scope)
    {
        ChangeCategory::Fundamental
    } else {
        initial_constitution.classify_change(
            &proposal.body.target_clauses,
            &proposal.body.composed_components,
            proposal.body.touches_fundamental_rule,
        )
    };
    if initial_classified == ChangeCategory::Fundamental
        && proposal.body.declared_category == ChangeCategory::Maintenance
    {
        return Ok(RatificationVerdict::Refused {
            reason: RefusalReason::ClassificationSelfDowngrade {
                declared: proposal.body.declared_category,
                classified: initial_classified,
            },
        });
    }
    let effective_category = match (initial_classified, proposal.body.declared_category) {
        (ChangeCategory::Fundamental, _) | (_, ChangeCategory::Fundamental) => {
            ChangeCategory::Fundamental
        }
        (ChangeCategory::Maintenance, ChangeCategory::Maintenance) => ChangeCategory::Maintenance,
    };
    if effective_category == ChangeCategory::Fundamental
        && proposal.body.schedule_stages < initial_constitution.min_ratification_stages
    {
        return Ok(RatificationVerdict::Refused {
            reason: RefusalReason::ScheduleShorterThanConstitution {
                declared_stages: proposal.body.schedule_stages,
                required_stages: initial_constitution.min_ratification_stages,
            },
        });
    }

    let base_electorate = resolve_base_electorate(
        &constitutions_by_id,
        initial_constitution,
        eligibility_records,
    )?;

    // Partition stages into accepted_branch vs unaccepted sibling branches FIRST so
    // equivocations or malformed ballots on sibling branches cannot veto accepted_branch.
    let mut accepted_stages: Vec<&RatificationStage> = Vec::new();
    let mut sibling_branches: BTreeSet<String> = BTreeSet::new();
    let mut sibling_stage_ids: BTreeMap<Digest, String> = BTreeMap::new();
    for stage in stages {
        if stage.branch_id == accepted_branch {
            stage.validate_structure()?;
            if stage.proposal_id != proposal_id {
                return Ok(RatificationVerdict::Refused {
                    reason: RefusalReason::InvalidStageBinding {
                        stage_index: stage.stage_index,
                        detail: "Stage proposal_id disagrees with evaluated proposal".into(),
                    },
                });
            }
            accepted_stages.push(stage);
        } else if stage.validate_structure().is_ok() && stage.proposal_id == proposal_id {
            sibling_branches.insert(stage.branch_id.clone());
            if let Ok(stage_id) = stage.stage_id() {
                sibling_stage_ids.insert(stage_id, stage.branch_id.clone());
            }
        }
    }

    let mut required_stages = if effective_category == ChangeCategory::Fundamental {
        initial_constitution
            .min_ratification_stages
            .max(proposal.body.schedule_stages)
    } else {
        1
    };

    if accepted_stages.is_empty() {
        if let Some(sibling) = sibling_branches.iter().next() {
            return Ok(RatificationVerdict::Pending {
                reason: PendingReason::SiblingBranchNotCombined {
                    accepted_branch: accepted_branch.to_owned(),
                    sibling_branch: sibling.clone(),
                    verified_on_accepted_branch: 0,
                    required_stages,
                },
            });
        }
        return Ok(RatificationVerdict::Pending {
            reason: PendingReason::InsufficientStages {
                verified_stages: 0,
                required_stages,
            },
        });
    }

    accepted_stages.sort_by_key(|stage| stage.stage_index);
    for pair in accepted_stages.windows(2) {
        if pair[0].stage_index == pair[1].stage_index {
            return Ok(RatificationVerdict::Refused {
                reason: RefusalReason::InvalidStageBinding {
                    stage_index: pair[0].stage_index,
                    detail: "Duplicate stage_index on accepted branch".into(),
                },
            });
        }
    }

    let mut prev_stage_id: Option<Digest> = None;
    let mut prev_constitution_id = proposal.body.parent_constitution.clone();
    let mut prev_cutoff = base_electorate.eligibility_cutoff;
    let mut prev_min_elapsed: u64 = 0;
    let mut required_secs = initial_constitution.min_ratification_secs;
    let mut verified_stage_ids: Vec<Digest> = Vec::with_capacity(accepted_stages.len());
    let mut observed_equivocations: Vec<EquivocationEvidence> = Vec::new();
    let mut ignored_invalid_ballots: u64 = 0;

    for (expected_idx, stage) in accepted_stages.iter().enumerate() {
        let expected_stage_index = u32::try_from(expected_idx)?;
        if stage.stage_index != expected_stage_index {
            if let Some(sibling) = sibling_branches.iter().next() {
                return Ok(RatificationVerdict::Pending {
                    reason: PendingReason::SiblingBranchNotCombined {
                        accepted_branch: accepted_branch.to_owned(),
                        sibling_branch: sibling.clone(),
                        verified_on_accepted_branch: expected_stage_index,
                        required_stages,
                    },
                });
            }
            return Ok(RatificationVerdict::Refused {
                reason: RefusalReason::InvalidStageBinding {
                    stage_index: stage.stage_index,
                    detail: format!(
                        "Expected contiguous stage index {expected_stage_index}, observed {}",
                        stage.stage_index
                    ),
                },
            });
        }

        if stage.predecessor_stage_id != prev_stage_id {
            if let Some(pred) = &stage.predecessor_stage_id {
                if let Some(sibling) = sibling_stage_ids.get(pred) {
                    return Ok(RatificationVerdict::Pending {
                        reason: PendingReason::SiblingBranchNotCombined {
                            accepted_branch: accepted_branch.to_owned(),
                            sibling_branch: sibling.clone(),
                            verified_on_accepted_branch: expected_stage_index,
                            required_stages,
                        },
                    });
                }
            }
            return Ok(RatificationVerdict::Refused {
                reason: RefusalReason::InvalidStageBinding {
                    stage_index: stage.stage_index,
                    detail:
                        "Stage predecessor_stage_id disagrees with previous accepted-branch stage"
                            .into(),
                },
            });
        }

        if stage.electorate.eligibility_cutoff < prev_cutoff {
            return Ok(RatificationVerdict::Refused {
                reason: RefusalReason::InvalidStageBinding {
                    stage_index: stage.stage_index,
                    detail: "Stage eligibility_cutoff regressed relative to predecessor stage"
                        .into(),
                },
            });
        }

        if stage.time_since_first_stage.min_elapsed_secs < prev_min_elapsed {
            return Ok(RatificationVerdict::Refused {
                reason: RefusalReason::InvalidStageBinding {
                    stage_index: stage.stage_index,
                    detail:
                        "Authenticated time lower bound regressed relative to predecessor stage"
                            .into(),
                },
            });
        }

        if let Some(pending) = verify_constitution_continuity(
            &constitutions_by_id,
            transitions,
            &proposal_id,
            &prev_constitution_id,
            &stage.constitution_id,
        )? {
            return Ok(RatificationVerdict::Pending { reason: pending });
        }

        let active_constitution = *constitutions_by_id
            .get(&stage.constitution_id)
            .context("Verified stage constitution missing from map")?;
        ensure!(
            active_constitution.namespace == proposal.body.namespace
                && active_constitution.jurisdiction == proposal.body.jurisdiction,
            "Transitioned constitution namespace or jurisdiction disagrees with proposal"
        );

        let stage_classified = if active_constitution.touches_protected_clause(&proposal.body.scope)
        {
            ChangeCategory::Fundamental
        } else {
            active_constitution.classify_change(
                &proposal.body.target_clauses,
                &proposal.body.composed_components,
                proposal.body.touches_fundamental_rule,
            )
        };
        if stage_classified == ChangeCategory::Fundamental
            && proposal.body.declared_category == ChangeCategory::Maintenance
        {
            return Ok(RatificationVerdict::Refused {
                reason: RefusalReason::ClassificationSelfDowngrade {
                    declared: proposal.body.declared_category,
                    classified: stage_classified,
                },
            });
        }
        required_secs = required_secs.max(active_constitution.min_ratification_secs);
        if effective_category == ChangeCategory::Fundamental {
            required_stages = required_stages.max(active_constitution.min_ratification_stages);
        }

        let expected_electorate = verify_electorate_at_cutoff(
            base_electorate,
            eligibility_records,
            stage.electorate.eligibility_cutoff,
        )?;
        let stage_keys: BTreeSet<&PublicKey> = stage
            .electorate
            .electors
            .iter()
            .map(|elector| &elector.key)
            .collect();
        let missing_electors: Vec<PublicKey> = expected_electorate
            .electors
            .iter()
            .filter(|elector| !stage_keys.contains(&elector.key))
            .map(|elector| elector.key.clone())
            .collect();
        if !missing_electors.is_empty() {
            return Ok(RatificationVerdict::Refused {
                reason: RefusalReason::OmittedEligibleAdmission {
                    stage_index: stage.stage_index,
                    eligibility_cutoff: stage.electorate.eligibility_cutoff,
                    missing_electors,
                },
            });
        }
        if stage.electorate != expected_electorate {
            let detail = if stage.electorate.electors != expected_electorate.electors {
                "Stage electorate members or weights disagree with accepted eligibility history"
            } else if stage.electorate.head_digest != expected_electorate.head_digest {
                "Stage electorate head_digest disagrees with accepted eligibility history"
            } else {
                "Stage electorate max_weight_per_elector disagrees with constitutional cap"
            };
            return Ok(RatificationVerdict::Refused {
                reason: RefusalReason::ElectorateMismatch {
                    stage_index: stage.stage_index,
                    eligibility_cutoff: stage.electorate.eligibility_cutoff,
                    detail: detail.into(),
                },
            });
        }

        // Verify ballot signatures, stage bindings, and voter eligibility on this accepted stage.
        // Invalid, mismatched, or unauthorized ballots are quarantined rather than granting a
        // 1-key DoS veto over a legitimate supermajority; valid equivocations from eligible
        // electors slash that voter's counted weight to 0 while preserving verifiable evidence.
        let mut seen_ballots: BTreeMap<(u32, &str, &PublicKey), &SignedBallot> = BTreeMap::new();
        let mut equivocators: BTreeSet<&PublicKey> = BTreeSet::new();
        let mut stage_equivocations: Vec<EquivocationEvidence> = Vec::new();
        let mut stage_quarantined_ballots: u64 = 0;
        let mut first_quarantined_reason: Option<RefusalReason> = None;
        for ballot in &stage.ballots {
            if ballot.verify().is_err() {
                stage_quarantined_ballots = stage_quarantined_ballots.saturating_add(1);
                if first_quarantined_reason.is_none() {
                    first_quarantined_reason = Some(RefusalReason::InvalidBallotSignature {
                        stage_index: stage.stage_index,
                        voter: ballot.voter.clone(),
                    });
                }
                continue;
            }
            if ballot.proposal_id != proposal_id
                || ballot.stage_index != stage.stage_index
                || ballot.branch_id != stage.branch_id
                || ballot.constitution_id != stage.constitution_id
                || ballot.predecessor_stage_id != stage.predecessor_stage_id
                || ballot.eligibility_cutoff != stage.electorate.eligibility_cutoff
                || ballot.cutoff_head != stage.electorate.head_digest
            {
                stage_quarantined_ballots = stage_quarantined_ballots.saturating_add(1);
                if first_quarantined_reason.is_none() {
                    first_quarantined_reason = Some(RefusalReason::InvalidStageBinding {
                        stage_index: stage.stage_index,
                        detail: "Ballot bindings disagree with enclosing stage proposal, index, branch, constitution, predecessor, or cutoff"
                            .into(),
                    });
                }
                continue;
            }
            if stage.electorate.weight_of(&ballot.voter).is_none() {
                stage_quarantined_ballots = stage_quarantined_ballots.saturating_add(1);
                if first_quarantined_reason.is_none() {
                    first_quarantined_reason = Some(RefusalReason::UnauthorizedVoter {
                        stage_index: stage.stage_index,
                        voter: ballot.voter.clone(),
                    });
                }
                continue;
            }
            let key = (stage.stage_index, stage.branch_id.as_str(), &ballot.voter);
            if let Some(existing) = seen_ballots.get(&key) {
                if existing.choice != ballot.choice && equivocators.insert(&ballot.voter) {
                    stage_equivocations.push(EquivocationEvidence {
                        proposal_id: proposal_id.clone(),
                        stage_index: stage.stage_index,
                        branch_id: stage.branch_id.clone(),
                        constitution_id: stage.constitution_id.clone(),
                        predecessor_stage_id: stage.predecessor_stage_id.clone(),
                        eligibility_cutoff: stage.electorate.eligibility_cutoff,
                        cutoff_head: stage.electorate.head_digest.clone(),
                        voter: ballot.voter.clone(),
                        first_choice: existing.choice,
                        second_choice: ballot.choice,
                        first_signature: existing.signature.clone(),
                        second_signature: ballot.signature.clone(),
                    });
                }
            } else {
                seen_ballots.insert(key, ballot);
            }
        }

        // Tally non-equivocating eligible Approve weight (duplicate identical ballots count once;
        // equivocators' counted approval weight is slashed to 0).
        let mut approved_weight: u64 = 0;
        for ((_, _, voter), ballot) in &seen_ballots {
            if equivocators.contains(voter) {
                continue;
            }
            if ballot.choice == BallotChoice::Approve {
                let weight = stage
                    .electorate
                    .weight_of(voter)
                    .context("Verified eligible voter missing from stage electorate")?;
                approved_weight = approved_weight
                    .checked_add(weight)
                    .context("Approved ballot weight overflow")?;
            }
        }

        let total_weight = stage.electorate.total_weight()?;
        let quorum_rule = match effective_category {
            ChangeCategory::Fundamental => active_constitution.fundamental_quorum,
            ChangeCategory::Maintenance => active_constitution.quorum,
        };
        if !quorum_rule.is_met(approved_weight, total_weight)? {
            if !stage_equivocations.is_empty() {
                return Ok(RatificationVerdict::Refused {
                    reason: RefusalReason::EquivocationDetected {
                        evidence: stage_equivocations,
                    },
                });
            }
            if let Some(reason) = first_quarantined_reason {
                return Ok(RatificationVerdict::Refused { reason });
            }
            return Ok(RatificationVerdict::Pending {
                reason: PendingReason::QuorumNotMet {
                    stage_index: stage.stage_index,
                    approved_weight,
                    total_weight,
                },
            });
        }
        observed_equivocations.extend(stage_equivocations);
        ignored_invalid_ballots = ignored_invalid_ballots.saturating_add(stage_quarantined_ballots);

        let this_stage_id = stage.stage_id()?;
        verified_stage_ids.push(this_stage_id.clone());
        prev_stage_id = Some(this_stage_id);
        prev_constitution_id = stage.constitution_id.clone();
        prev_cutoff = stage.electorate.eligibility_cutoff;
        prev_min_elapsed = stage.time_since_first_stage.min_elapsed_secs;
    }

    let verified_stages = u32::try_from(verified_stage_ids.len())?;
    if verified_stages < required_stages {
        if let Some(sibling) = sibling_branches.iter().next() {
            return Ok(RatificationVerdict::Pending {
                reason: PendingReason::SiblingBranchNotCombined {
                    accepted_branch: accepted_branch.to_owned(),
                    sibling_branch: sibling.clone(),
                    verified_on_accepted_branch: verified_stages,
                    required_stages,
                },
            });
        }
        return Ok(RatificationVerdict::Pending {
            reason: PendingReason::InsufficientStages {
                verified_stages,
                required_stages,
            },
        });
    }

    let final_stage = accepted_stages
        .last()
        .context("Missing final accepted stage")?;
    let verified_min_elapsed_secs = if let Some(anchor_bundle) = time_anchors {
        ensure!(
            !anchor_bundle.trusted_observers.is_empty()
                && anchor_bundle.trusted_observers.len() <= MAX_TIME_ANCHORS
                && (1..=anchor_bundle.trusted_observers.len())
                    .contains(&anchor_bundle.min_observers),
            "TimeAnchorVerification requires 1 <= min_observers <= trusted_observers.len() <= {MAX_TIME_ANCHORS}"
        );
        for observer in anchor_bundle.trusted_observers {
            PublicKey::parse(observer.as_str())?;
        }
        let stage0_id = verified_stage_ids
            .first()
            .context("Missing verified Stage-0 identifier")?;
        let verified_bound = match derive_authenticated_time_bound(
            &proposal_id,
            final_stage.stage_index,
            accepted_branch,
            stage0_id,
            anchor_bundle.stage0_anchors,
            anchor_bundle.final_stage_anchors,
            anchor_bundle.trusted_observers,
            anchor_bundle.min_observers,
        ) {
            Ok(bound) => bound,
            Err(err) => {
                return Ok(RatificationVerdict::Refused {
                    reason: RefusalReason::InvalidStageBinding {
                        stage_index: final_stage.stage_index,
                        detail: format!("Signed time anchor verification failed: {err}"),
                    },
                });
            }
        };
        if final_stage.time_since_first_stage != verified_bound {
            return Ok(RatificationVerdict::Refused {
                reason: RefusalReason::InvalidStageBinding {
                    stage_index: final_stage.stage_index,
                    detail: "Final stage time_since_first_stage disagrees with cryptographically verified SignedTimeAnchor witness set"
                        .into(),
                },
            });
        }
        if effective_category == ChangeCategory::Fundamental
            && verified_bound.min_elapsed_secs < required_secs
        {
            return Ok(RatificationVerdict::Pending {
                reason: PendingReason::UncertainElapsedTime {
                    min_elapsed_secs: verified_bound.min_elapsed_secs,
                    max_elapsed_secs: verified_bound.max_elapsed_secs,
                    required_secs,
                },
            });
        }
        verified_bound.min_elapsed_secs
    } else if effective_category == ChangeCategory::Fundamental {
        return Ok(RatificationVerdict::Pending {
            reason: PendingReason::MissingTimeAnchorWitnesses { required_secs },
        });
    } else {
        final_stage.time_since_first_stage.min_elapsed_secs
    };

    let mandate = ImplementationMandate {
        version: CONSTITUTIONAL_VERSION,
        mandate_type: MANDATE_TYPE_TAG.to_owned(),
        proposal_id,
        category: effective_category,
        initial_constitution_id: proposal.body.parent_constitution.clone(),
        final_constitution_id: prev_constitution_id,
        accepted_branch: accepted_branch.to_owned(),
        stage_ids: verified_stage_ids,
        verified_min_elapsed_secs,
        typed_instruction_sha256: proposal.body.typed_instruction_sha256.clone(),
        namespace: proposal.body.namespace.clone(),
        jurisdiction: proposal.body.jurisdiction.clone(),
        observed_equivocations,
        ignored_invalid_ballots,
    };
    mandate.validate()?;
    Ok(RatificationVerdict::Ratified(mandate))
}

/// Current remaining generation-dispatch allowance units.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchAllowance {
    pub remaining_units: u64,
}

/// Non-reserving read-only observation of remaining dispatch allowance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityObservation {
    pub mandate_id: Digest,
    pub observed_remaining_units: u64,
    pub reserves_capacity: bool,
}

/// Queued generation request awaiting fresh dispatch-time authority and allowance verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationDispatchRequest {
    pub request_id: String,
    pub mandate_id: Digest,
    pub required_units: u64,
    pub typed_instruction_sha256: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DispatchDecision {
    Admitted {
        request_id: String,
        mandate_id: Digest,
        charged_units: u64,
        remaining_units: u64,
    },
    Refused {
        request_id: String,
        reason: String,
        remaining_units: u64,
    },
}

/// Observe current remaining dispatch allowance without reserving any units.
pub fn observe_dispatch_capacity(
    mandate: &ImplementationMandate,
    allowance: &DispatchAllowance,
) -> Result<CapacityObservation> {
    let mandate_id = mandate.mandate_id()?;
    Ok(CapacityObservation {
        mandate_id,
        observed_remaining_units: allowance.remaining_units,
        reserves_capacity: false,
    })
}

/// Admit a queued generation request against live mandate status and live
/// remaining dispatch allowance.
///
/// Earlier capacity observations grant zero reservations. Refused requests leave
/// `allowance.remaining_units` completely untouched.
pub fn admit_generation_dispatch(
    mandate: &ImplementationMandate,
    revoked_mandates: &BTreeSet<Digest>,
    superseded_mandates: &BTreeSet<Digest>,
    allowance: &mut DispatchAllowance,
    request: &GenerationDispatchRequest,
) -> Result<DispatchDecision> {
    ensure!(
        valid_label(&request.request_id),
        "Invalid generation dispatch request_id"
    );
    ensure!(
        request.required_units >= 1,
        "Generation dispatch requires at least 1 unit"
    );
    let mandate_id = mandate.mandate_id()?;
    if request.mandate_id != mandate_id {
        return Ok(DispatchDecision::Refused {
            request_id: request.request_id.clone(),
            reason: "Dispatch request mandate_id disagrees with supplied mandate".into(),
            remaining_units: allowance.remaining_units,
        });
    }
    if request.typed_instruction_sha256 != mandate.typed_instruction_sha256 {
        return Ok(DispatchDecision::Refused {
            request_id: request.request_id.clone(),
            reason: "Dispatch request instruction digest disagrees with ratified mandate".into(),
            remaining_units: allowance.remaining_units,
        });
    }
    if revoked_mandates.contains(&mandate_id) {
        return Ok(DispatchDecision::Refused {
            request_id: request.request_id.clone(),
            reason: "Implementation mandate has been revoked".into(),
            remaining_units: allowance.remaining_units,
        });
    }
    if superseded_mandates.contains(&mandate_id) {
        return Ok(DispatchDecision::Refused {
            request_id: request.request_id.clone(),
            reason: "Implementation mandate has been superseded".into(),
            remaining_units: allowance.remaining_units,
        });
    }
    if allowance.remaining_units < request.required_units {
        return Ok(DispatchDecision::Refused {
            request_id: request.request_id.clone(),
            reason: "Insufficient remaining dispatch allowance; prior observations reserve nothing"
                .into(),
            remaining_units: allowance.remaining_units,
        });
    }
    allowance.remaining_units -= request.required_units;
    Ok(DispatchDecision::Admitted {
        request_id: request.request_id.clone(),
        mandate_id,
        charged_units: request.required_units,
        remaining_units: allowance.remaining_units,
    })
}

/// Domain-separated P-256 low-S attestation by an independent conformance attester.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConformanceAttestation {
    pub attester: PublicKey,
    pub signature: Signature,
}

/// Independent conformance proof binding exact candidate source/binary digests
/// and covered deployment configuration conditions to a specific mandate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConformanceProof {
    pub version: u8,
    pub mandate_id: Digest,
    pub typed_instruction_sha256: Digest,
    pub candidate_source_sha256: Digest,
    pub candidate_binary_sha256: Digest,
    pub covered_deployment_config: BTreeMap<String, String>,
    pub blocking_challenges_clear: bool,
    pub proof_digest: Digest,
    pub attestations: Vec<ConformanceAttestation>,
}

impl ConformanceProof {
    fn attestation_signing_body(
        &self,
    ) -> (
        u8,
        &Digest,
        &Digest,
        &Digest,
        &Digest,
        &BTreeMap<String, String>,
        bool,
        &Digest,
    ) {
        (
            self.version,
            &self.mandate_id,
            &self.typed_instruction_sha256,
            &self.candidate_source_sha256,
            &self.candidate_binary_sha256,
            &self.covered_deployment_config,
            self.blocking_challenges_clear,
            &self.proof_digest,
        )
    }

    fn validate_body(&self) -> Result<()> {
        ensure!(
            self.version == CONSTITUTIONAL_VERSION,
            "Unsupported conformance proof version"
        );
        ensure!(
            !self.covered_deployment_config.is_empty()
                && self.covered_deployment_config.len() <= MAX_DEPLOYMENT_CONFIG_ENTRIES,
            "ConformanceProof covered_deployment_config must contain 1 to {MAX_DEPLOYMENT_CONFIG_ENTRIES} entries"
        );
        for (key, value) in &self.covered_deployment_config {
            ensure!(
                valid_label(key) && valid_config_value(value),
                "Invalid covered_deployment_config key or value"
            );
        }
        Ok(())
    }

    pub fn sign_attestation(&self, attester_key: &SigningKey) -> Result<ConformanceAttestation> {
        self.validate_body()?;
        let attester = PublicKey::from_signing_key(attester_key);
        let signature = sign(
            CONFORMANCE_ATTESTATION_DOMAIN,
            &self.attestation_signing_body(),
            attester_key,
        )?;
        Ok(ConformanceAttestation {
            attester,
            signature,
        })
    }

    pub fn with_attestations(mut self, attester_keys: &[&SigningKey]) -> Result<Self> {
        self.validate_body()?;
        let mut attestations = attester_keys
            .iter()
            .map(|key| self.sign_attestation(key))
            .collect::<Result<Vec<_>>>()?;
        attestations.sort_by(|left, right| left.attester.cmp(&right.attester));
        self.attestations = attestations;
        self.validate()?;
        Ok(self)
    }

    pub fn with_collected_attestations(
        mut self,
        mut attestations: Vec<ConformanceAttestation>,
    ) -> Result<Self> {
        self.validate_body()?;
        attestations.sort_by(|left, right| left.attester.cmp(&right.attester));
        self.attestations = attestations;
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_body()?;
        ensure!(
            !self.attestations.is_empty() && self.attestations.len() <= MAX_ELECTORATE_MEMBERS,
            "ConformanceProof requires between 1 and {MAX_ELECTORATE_MEMBERS} attestations"
        );
        ensure!(
            self.attestations
                .windows(2)
                .all(|pair| pair[0].attester < pair[1].attester),
            "ConformanceProof attesters must be strictly sorted and unique"
        );
        let body = self.attestation_signing_body();
        for attestation in &self.attestations {
            PublicKey::parse(attestation.attester.as_str())?;
            Signature::parse(attestation.signature.as_str())?;
            verify(
                CONFORMANCE_ATTESTATION_DOMAIN,
                &body,
                &attestation.attester,
                &attestation.signature,
            )?;
        }
        bounded(self)?;
        Ok(())
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(CONFORMANCE_DOMAIN, self)
    }
}

/// Current lifecycle applicability of an `ImplementationMandate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MandateStatus {
    Active,
    Revoked { revocation_digest: Digest },
    Superseded { successor_mandate_id: Digest },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ActivationRefusalReason {
    InvalidMandateType {
        observed_type: String,
    },
    InvalidMandateStructure {
        detail: String,
    },
    MandateRevoked {
        mandate_id: Digest,
        revocation_digest: Digest,
    },
    MandateSuperseded {
        mandate_id: Digest,
        successor_mandate_id: Digest,
    },
    UntrustedOrInvalidConformanceProof {
        detail: String,
    },
    MandateMismatch {
        expected: Digest,
        observed: Digest,
    },
    InstructionMismatch {
        expected: Digest,
        observed: Digest,
    },
    ArtifactDigestMismatch {
        detail: String,
    },
    BlockingChallengeOpen,
    DeploymentConfigDeviation {
        covered: BTreeMap<String, String>,
        selected: BTreeMap<String, String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ActivationDecision {
    Authorized {
        mandate_id: Digest,
        conformance_id: Digest,
        candidate_source_sha256: Digest,
        candidate_binary_sha256: Digest,
    },
    Refused {
        reason: ActivationRefusalReason,
    },
}

/// Verify whether a candidate artifact and deployment configuration may activate
/// under an `ImplementationMandate` and attester-signed `ConformanceProof`.
///
/// Refuses activation when:
/// - `mandate.mandate_type` is absent or spoofed (e.g. room `ReleaseRef` / `Certificate`),
/// - the mandate fails structural validation or is revoked/superseded,
/// - the conformance proof is unsigned, forged, structurally invalid, or carries fewer
///   than `min_attesters` verified signatures from `trusted_attesters`,
/// - the conformance proof binds a different mandate, instruction, or artifact digest,
/// - any blocking challenge remains open, or
/// - `selected_deployment_config` deviates from `conformance.covered_deployment_config`.
#[allow(clippy::too_many_arguments)]
pub fn verify_activation(
    mandate: &ImplementationMandate,
    mandate_status: &MandateStatus,
    conformance: &ConformanceProof,
    candidate_source_sha256: &Digest,
    candidate_binary_sha256: &Digest,
    selected_deployment_config: &BTreeMap<String, String>,
    trusted_attesters: &BTreeSet<PublicKey>,
    min_attesters: usize,
) -> Result<ActivationDecision> {
    ensure!(
        !trusted_attesters.is_empty() && (1..=trusted_attesters.len()).contains(&min_attesters),
        "verify_activation requires 1 <= min_attesters <= trusted_attesters.len()"
    );
    for attester in trusted_attesters {
        PublicKey::parse(attester.as_str())?;
    }

    if mandate.mandate_type != MANDATE_TYPE_TAG {
        return Ok(ActivationDecision::Refused {
            reason: ActivationRefusalReason::InvalidMandateType {
                observed_type: mandate.mandate_type.clone(),
            },
        });
    }
    if let Err(err) = mandate.validate() {
        return Ok(ActivationDecision::Refused {
            reason: ActivationRefusalReason::InvalidMandateStructure {
                detail: err.to_string(),
            },
        });
    }
    let mandate_id = mandate.mandate_id()?;

    match mandate_status {
        MandateStatus::Active => {}
        MandateStatus::Revoked { revocation_digest } => {
            return Ok(ActivationDecision::Refused {
                reason: ActivationRefusalReason::MandateRevoked {
                    mandate_id,
                    revocation_digest: revocation_digest.clone(),
                },
            });
        }
        MandateStatus::Superseded {
            successor_mandate_id,
        } => {
            return Ok(ActivationDecision::Refused {
                reason: ActivationRefusalReason::MandateSuperseded {
                    mandate_id,
                    successor_mandate_id: successor_mandate_id.clone(),
                },
            });
        }
    }

    if let Err(err) = conformance.validate() {
        return Ok(ActivationDecision::Refused {
            reason: ActivationRefusalReason::UntrustedOrInvalidConformanceProof {
                detail: err.to_string(),
            },
        });
    }
    let verified_trusted = conformance
        .attestations
        .iter()
        .filter(|att| trusted_attesters.contains(&att.attester))
        .count();
    if verified_trusted < min_attesters {
        return Ok(ActivationDecision::Refused {
            reason: ActivationRefusalReason::UntrustedOrInvalidConformanceProof {
                detail: format!(
                    "Conformance proof carries {verified_trusted} verified trusted attestation(s); at least {min_attesters} required"
                ),
            },
        });
    }
    let conformance_id = conformance.id()?;

    if conformance.mandate_id != mandate_id {
        return Ok(ActivationDecision::Refused {
            reason: ActivationRefusalReason::MandateMismatch {
                expected: mandate_id,
                observed: conformance.mandate_id.clone(),
            },
        });
    }
    if conformance.typed_instruction_sha256 != mandate.typed_instruction_sha256 {
        return Ok(ActivationDecision::Refused {
            reason: ActivationRefusalReason::InstructionMismatch {
                expected: mandate.typed_instruction_sha256.clone(),
                observed: conformance.typed_instruction_sha256.clone(),
            },
        });
    }
    if conformance.candidate_source_sha256 != *candidate_source_sha256
        || conformance.candidate_binary_sha256 != *candidate_binary_sha256
    {
        return Ok(ActivationDecision::Refused {
            reason: ActivationRefusalReason::ArtifactDigestMismatch {
                detail: "Candidate source or binary digest disagrees with conformance proof".into(),
            },
        });
    }
    if !conformance.blocking_challenges_clear {
        return Ok(ActivationDecision::Refused {
            reason: ActivationRefusalReason::BlockingChallengeOpen,
        });
    }
    if selected_deployment_config != &conformance.covered_deployment_config {
        return Ok(ActivationDecision::Refused {
            reason: ActivationRefusalReason::DeploymentConfigDeviation {
                covered: conformance.covered_deployment_config.clone(),
                selected: selected_deployment_config.clone(),
            },
        });
    }

    Ok(ActivationDecision::Authorized {
        mandate_id,
        conformance_id,
        candidate_source_sha256: candidate_source_sha256.clone(),
        candidate_binary_sha256: candidate_binary_sha256.clone(),
    })
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SerializedAnchorCheckpoint {
    genesis: Digest,
    room: String,
    epoch: u64,
    id: Digest,
    policy: Policy,
    #[serde(default)]
    release: Option<ReleaseRef>,
    #[serde(default)]
    epoch_secret: Option<EpochSecretDescriptor>,
    #[serde(default, deserialize_with = "super::purpose_input::deserialize")]
    purpose_delegation: Option<DelegationExtension>,
}

/// Internal helper used exclusively by `peer_governance_state::JournalCheckpointSnapshot`.
///
/// Deserialization alone confers zero governance authority: callers MUST bind
/// the returned checkpoint to a verified anchor certificate and an externally
/// pinned `CheckpointFloor` at or above `checkpoint.epoch()`.
pub(crate) fn deserialize_verified_anchor_checkpoint<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Checkpoint, D::Error> {
    let wire = SerializedAnchorCheckpoint::deserialize(deserializer)?;
    if wire.epoch == 0 {
        return Err(serde::de::Error::custom(
            "Compacted anchor checkpoint epoch must be at least 1",
        ));
    }
    if !crate::valid_id(&wire.room) {
        return Err(serde::de::Error::custom(
            "Invalid compacted anchor checkpoint room",
        ));
    }
    wire.policy.validate().map_err(serde::de::Error::custom)?;
    if let Some(release) = &wire.release {
        release.validate().map_err(serde::de::Error::custom)?;
    }
    Ok(Checkpoint {
        genesis: wire.genesis,
        room: wire.room,
        epoch: wire.epoch,
        id: wire.id,
        policy: wire.policy,
        release: wire.release,
        epoch_secret: wire.epoch_secret,
        purpose_delegation: wire.purpose_delegation,
    })
}

/// Summary receipt emitted when `ConstitutionalAuditStore::compact_archived_history`
/// folds older non-active historical records into the hash-chained archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCompactionReceipt {
    pub archived_this_round: u64,
    pub total_archived_records: u64,
    pub archived_history_digest: Option<Digest>,
    pub retained_active_mandates: usize,
    pub retained_revocations: usize,
    pub retained_supersessions: usize,
    pub serialized_bytes_before: usize,
    pub serialized_bytes_after: usize,
}

/// Receipt emitted after `ConstitutionalAuditStore::recover_interrupted_commit`
/// verifies the primary audit record and safely removes orphaned stage files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecoveryReceipt {
    pub removed_stage_files: Vec<String>,
    pub audit_fingerprint: Digest,
    pub retained_mandates: usize,
    pub retained_revocations: usize,
    pub retained_supersessions: usize,
}

/// Complete persisted constitutional audit history retained across cold reopen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstitutionalAuditRecord {
    pub version: u8,
    pub scope: String,
    pub constitutions: Vec<Constitution>,
    pub eligibility_records: Vec<EligibilityRecord>,
    pub transitions: Vec<ConstitutionTransition>,
    pub proposals: Vec<ConstitutionalProposal>,
    pub stages: Vec<RatificationStage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub time_anchors: Vec<SignedTimeAnchor>,
    pub equivocations: Vec<EquivocationEvidence>,
    pub mandates: Vec<ImplementationMandate>,
    pub revoked_mandates: BTreeMap<Digest, Digest>,
    pub superseded_mandates: BTreeMap<Digest, Digest>,
    pub activation_decisions: Vec<ActivationDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_history_digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub archived_record_count: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revocation_high_water: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub supersession_high_water: u64,
}

impl ConstitutionalAuditRecord {
    fn empty() -> Self {
        Self {
            version: CONSTITUTIONAL_VERSION,
            scope: CONSTITUTIONAL_SCOPE_NOTICE.to_owned(),
            constitutions: Vec::new(),
            eligibility_records: Vec::new(),
            transitions: Vec::new(),
            proposals: Vec::new(),
            stages: Vec::new(),
            time_anchors: Vec::new(),
            equivocations: Vec::new(),
            mandates: Vec::new(),
            revoked_mandates: BTreeMap::new(),
            superseded_mandates: BTreeMap::new(),
            activation_decisions: Vec::new(),
            archived_history_digest: None,
            archived_record_count: 0,
            revocation_high_water: 0,
            supersession_high_water: 0,
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == CONSTITUTIONAL_VERSION,
            "Unsupported constitutional audit store version"
        );
        ensure!(
            self.scope == CONSTITUTIONAL_SCOPE_NOTICE,
            "Unexpected constitutional audit store scope"
        );
        ensure!(
            (self.archived_record_count == 0) == self.archived_history_digest.is_none(),
            "Constitutional audit archived_record_count and archived_history_digest presence disagree"
        );
        ensure!(
            self.revocation_high_water == 0
                || self.revocation_high_water >= self.revoked_mandates.len() as u64,
            "Constitutional audit revocation_high_water cannot fall below revoked_mandates count"
        );
        ensure!(
            self.supersession_high_water == 0
                || self.supersession_high_water >= self.superseded_mandates.len() as u64,
            "Constitutional audit supersession_high_water cannot fall below superseded_mandates count"
        );
        for constitution in &self.constitutions {
            constitution.validate()?;
        }
        for record in &self.eligibility_records {
            record.validate()?;
        }
        for transition in &self.transitions {
            transition.validate()?;
        }
        for proposal in &self.proposals {
            proposal.validate()?;
        }
        for stage in &self.stages {
            stage.validate_structure()?;
            for ballot in &stage.ballots {
                ballot.verify()?;
            }
        }
        for anchor in &self.time_anchors {
            anchor.verify()?;
        }
        for conflict in &self.equivocations {
            conflict.verify()?;
        }
        for mandate in &self.mandates {
            mandate.validate()?;
        }
        Ok(())
    }

    fn active_mandate_count(&self) -> Result<usize> {
        let mut active = 0usize;
        for mandate in &self.mandates {
            let id = mandate.mandate_id()?;
            if !self.revoked_mandates.contains_key(&id)
                && !self.superseded_mandates.contains_key(&id)
            {
                active += 1;
            }
        }
        Ok(active)
    }
}

fn fold_archived_audit_entry<T: Serialize>(
    acc: &mut Digest,
    category: &str,
    entry: &T,
) -> Result<()> {
    let entry_bytes = serde_json::to_vec(entry)?;
    let entry_digest = Digest::hash(&entry_bytes);
    let step = serde_json::to_vec(&(AUDIT_ARCHIVE_DOMAIN, category, &*acc, &entry_digest))?;
    *acc = Digest::hash(&step);
    Ok(())
}

fn drain_prefix_into_archive<T: Serialize>(
    entries: &mut Vec<T>,
    keep_recent: usize,
    category: &str,
    acc: &mut Digest,
    archived_count: &mut u64,
) -> Result<()> {
    if entries.len() > keep_recent {
        let drop_len = entries.len() - keep_recent;
        for item in entries.drain(..drop_len) {
            fold_archived_audit_entry(acc, category, &item)?;
            *archived_count = archived_count
                .checked_add(1)
                .context("Constitutional audit archived record count overflow")?;
        }
    }
    Ok(())
}

fn compact_record_in_place(
    record: &mut ConstitutionalAuditRecord,
    keep_recent_records: usize,
) -> Result<u64> {
    let mut acc = record
        .archived_history_digest
        .clone()
        .unwrap_or_else(|| Digest::hash(AUDIT_ARCHIVE_DOMAIN.as_bytes()));
    let mut archived_this_round: u64 = 0;

    drain_prefix_into_archive(
        &mut record.constitutions,
        keep_recent_records,
        "constitution",
        &mut acc,
        &mut archived_this_round,
    )?;
    drain_prefix_into_archive(
        &mut record.eligibility_records,
        keep_recent_records,
        "eligibility",
        &mut acc,
        &mut archived_this_round,
    )?;
    drain_prefix_into_archive(
        &mut record.transitions,
        keep_recent_records,
        "transition",
        &mut acc,
        &mut archived_this_round,
    )?;
    drain_prefix_into_archive(
        &mut record.proposals,
        keep_recent_records,
        "proposal",
        &mut acc,
        &mut archived_this_round,
    )?;
    drain_prefix_into_archive(
        &mut record.stages,
        keep_recent_records,
        "stage",
        &mut acc,
        &mut archived_this_round,
    )?;
    drain_prefix_into_archive(
        &mut record.time_anchors,
        keep_recent_records,
        "time_anchor",
        &mut acc,
        &mut archived_this_round,
    )?;
    drain_prefix_into_archive(
        &mut record.equivocations,
        keep_recent_records,
        "equivocation",
        &mut acc,
        &mut archived_this_round,
    )?;

    // Active mandates are NEVER archived; only revoked or superseded mandates
    // beyond `keep_recent_records` are folded into the archived history digest.
    let mut inactive_indices = Vec::new();
    for (idx, mandate) in record.mandates.iter().enumerate() {
        let id = mandate.mandate_id()?;
        if record.revoked_mandates.contains_key(&id) || record.superseded_mandates.contains_key(&id)
        {
            inactive_indices.push(idx);
        }
    }
    if inactive_indices.len() > keep_recent_records {
        let drop_inactive = inactive_indices.len() - keep_recent_records;
        let archive_set: BTreeSet<usize> =
            inactive_indices.into_iter().take(drop_inactive).collect();
        let mut kept = Vec::with_capacity(record.mandates.len() - archive_set.len());
        for (idx, mandate) in record.mandates.drain(..).enumerate() {
            if archive_set.contains(&idx) {
                fold_archived_audit_entry(&mut acc, "inactive_mandate", &mandate)?;
                archived_this_round = archived_this_round
                    .checked_add(1)
                    .context("Constitutional audit archived record count overflow")?;
            } else {
                kept.push(mandate);
            }
        }
        record.mandates = kept;
    }

    drain_prefix_into_archive(
        &mut record.activation_decisions,
        keep_recent_records,
        "activation_decision",
        &mut acc,
        &mut archived_this_round,
    )?;

    if archived_this_round > 0 {
        record.archived_record_count = record
            .archived_record_count
            .checked_add(archived_this_round)
            .context("Constitutional audit total archived record count overflow")?;
        record.archived_history_digest = Some(acc);
    }
    Ok(archived_this_round)
}

/// Durable atomic `0600` private JSON audit store inside a `0700` directory.
///
/// Survives cold reopen with full constitutional proposal, stage, ballot,
/// equivocation conflict, mandate, revocation/supersession, and activation
/// decision history verified on load.
#[derive(Debug)]
pub struct ConstitutionalAuditStore {
    directory: PathBuf,
    record: ConstitutionalAuditRecord,
    fingerprint: Digest,
    retained_file_id: Option<(u64, u64)>,
    retained_digest: [u8; 32],
}

impl ConstitutionalAuditStore {
    pub fn create(directory: impl AsRef<Path>) -> Result<Self> {
        let directory = normalize_store_path(directory.as_ref())?;
        let parent = directory
            .parent()
            .context("Constitutional audit store directory parent required")?;
        let leaf = directory
            .file_name()
            .context("Constitutional audit store directory name required")?;
        let held_parent = verify_store_parent_directory(parent)?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let parent_fd = held_parent
                .as_ref()
                .context("Constitutional audit store parent descriptor missing")?;
            let c_leaf = c_segment(leaf)?;
            // SAFETY: `parent_fd` is an open verified directory descriptor and `c_leaf` is NUL-terminated.
            if unsafe { libc::mkdirat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0o700) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("Constitutional audit store requires a new absent directory");
            }
            parent_fd.sync_all()?;
            verify_private_directory(&directory)?;

            let record = ConstitutionalAuditRecord::empty();
            let bytes = serialize_audit_record(&record)?;
            let (retained_file_id, retained_digest) =
                persist_audit_record(&directory, &bytes, None, true)?;
            let fingerprint = Digest::hash(&bytes);
            Ok(Self {
                directory,
                record,
                fingerprint,
                retained_file_id,
                retained_digest,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = (held_parent, leaf);
            anyhow::bail!(
                "Constitutional audit store requires a Unix filesystem with private permissions and stable lock identity"
            )
        }
    }

    pub fn open(directory: impl AsRef<Path>) -> Result<Self> {
        let directory = normalize_store_path(directory.as_ref())?;
        let held_dir = verify_private_directory(&directory)?;
        #[cfg(unix)]
        let _dir_lock = acquire_scoped_audit_dir_lock(&held_dir, &directory)?;
        #[cfg(unix)]
        ensure_no_unexpected_audit_dir_entries(&directory, &held_dir)?;
        let path = directory.join(AUDIT_FILE);
        let (bytes, retained_file_id) =
            read_private_file_in_dir(&path, &held_dir, MAX_AUDIT_STORE_BYTES)?;
        let retained_digest = sha256_bytes(&bytes);
        let record: ConstitutionalAuditRecord = serde_json::from_slice(&bytes)?;
        record.validate()?;
        let fingerprint = Digest::hash(&bytes);
        Ok(Self {
            directory,
            record,
            fingerprint,
            retained_file_id,
            retained_digest,
        })
    }

    /// Explicitly verify `constitutional_audit.json` under an exclusive directory
    /// lock and safely unlink any verified orphaned `.constitutional-audit-*.tmp`
    /// stage files left behind by an interrupted commit (e.g. `SIGKILL`).
    ///
    /// Fails closed without deleting any file if the primary audit record is
    /// missing, corrupt, invalid, or fails private-file custody checks, or if
    /// any unexpected entry or non-private/symlinked/hardlinked stage file exists.
    pub fn recover_interrupted_commit(directory: impl AsRef<Path>) -> Result<AuditRecoveryReceipt> {
        #[cfg(not(unix))]
        {
            let _ = directory;
            anyhow::bail!(
                "Constitutional audit store requires a Unix filesystem with private permissions and stable lock identity"
            )
        }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let directory = normalize_store_path(directory.as_ref())?;
            let held_dir = verify_private_directory(&directory)?;
            let _dir_lock = acquire_scoped_audit_dir_lock(&held_dir, &directory)?;
            let dir_fd = held_dir
                .as_ref()
                .context("Constitutional audit directory descriptor missing")?;

            // Verify the primary audit file is completely intact and authentic
            // BEFORE unlinking any orphaned stage file.
            let target = directory.join(AUDIT_FILE);
            let (bytes, _) = read_private_file_in_dir(&target, &held_dir, MAX_AUDIT_STORE_BYTES)?;
            let record: ConstitutionalAuditRecord = serde_json::from_slice(&bytes)?;
            record.validate()?;
            let audit_fingerprint = Digest::hash(&bytes);

            verify_same_dir_identity(&directory, dir_fd)?;
            let mut stage_files: Vec<(String, std::ffi::CString)> = Vec::new();
            for entry in fs::read_dir(&directory)? {
                let entry = entry?;
                let name = entry.file_name();
                if name == std::ffi::OsStr::new(AUDIT_FILE) {
                    continue;
                }
                ensure!(
                    is_constitutional_audit_stage_temp(&name),
                    "Constitutional audit store directory contains unexpected non-stage entry; explicit restoration is required"
                );
                ensure!(
                    stage_files.len() < MAX_AUDIT_RECOVERY_STAGE_FILES,
                    "Constitutional audit store contains too many orphaned stage files to recover automatically"
                );
                let c_name = c_segment(&name)?;
                verify_private_stage_child_at(dir_fd, &c_name)?;
                let name_str = name
                    .to_str()
                    .context("Orphaned audit stage filename must be valid UTF-8")?
                    .to_owned();
                stage_files.push((name_str, c_name));
            }
            stage_files.sort_by(|left, right| left.0.cmp(&right.0));
            verify_same_dir_identity(&directory, dir_fd)?;

            let mut removed_stage_files = Vec::with_capacity(stage_files.len());
            for (name_str, c_name) in stage_files {
                verify_private_stage_child_at(dir_fd, &c_name)?;
                // SAFETY: `dir_fd` and `c_name` are live and verified to refer to a private regular file.
                if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                removed_stage_files.push(name_str);
            }
            if !removed_stage_files.is_empty() {
                dir_fd.sync_all()?;
            }

            ensure_no_unexpected_audit_dir_entries(&directory, &held_dir)?;
            let (after_bytes, _) =
                read_private_file_in_dir(&target, &held_dir, MAX_AUDIT_STORE_BYTES)?;
            ensure!(
                Digest::hash(&after_bytes) == audit_fingerprint,
                "Constitutional audit store changed during interrupted-commit recovery"
            );

            Ok(AuditRecoveryReceipt {
                removed_stage_files,
                audit_fingerprint,
                retained_mandates: record.mandates.len(),
                retained_revocations: record.revoked_mandates.len(),
                retained_supersessions: record.superseded_mandates.len(),
            })
        }
    }

    pub fn open_or_create(directory: impl AsRef<Path>) -> Result<Self> {
        let directory = normalize_store_path(directory.as_ref())?;
        match fs::symlink_metadata(&directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::create(&directory),
            Ok(_) => Self::open(&directory),
            Err(error) => Err(error.into()),
        }
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn audit_file_path(&self) -> PathBuf {
        self.directory.join(AUDIT_FILE)
    }

    pub fn record(&self) -> &ConstitutionalAuditRecord {
        &self.record
    }

    pub fn fingerprint(&self) -> &Digest {
        &self.fingerprint
    }

    pub fn mandate_status(&self, mandate_id: &Digest) -> MandateStatus {
        if let Some(revocation_digest) = self.record.revoked_mandates.get(mandate_id) {
            MandateStatus::Revoked {
                revocation_digest: revocation_digest.clone(),
            }
        } else if let Some(successor_mandate_id) = self.record.superseded_mandates.get(mandate_id) {
            MandateStatus::Superseded {
                successor_mandate_id: successor_mandate_id.clone(),
            }
        } else {
            MandateStatus::Active
        }
    }

    fn commit(&mut self, mut next: ConstitutionalAuditRecord) -> Result<()> {
        next.revocation_high_water = next
            .revocation_high_water
            .max(self.record.revocation_high_water)
            .max(next.revoked_mandates.len() as u64);
        next.supersession_high_water = next
            .supersession_high_water
            .max(self.record.supersession_high_water)
            .max(next.superseded_mandates.len() as u64);
        ensure!(
            next.archived_record_count >= self.record.archived_record_count,
            "Constitutional audit archived_record_count cannot regress"
        );
        for mandate_id in self.record.revoked_mandates.keys() {
            ensure!(
                next.revoked_mandates.contains_key(mandate_id),
                "Constitutional audit revocation entry cannot be dropped"
            );
        }
        for mandate_id in self.record.superseded_mandates.keys() {
            ensure!(
                next.superseded_mandates.contains_key(mandate_id),
                "Constitutional audit supersession entry cannot be dropped"
            );
        }
        next.validate()?;
        let mut bytes = serialize_audit_record_unchecked(&next)?;
        if bytes.len() > AUDIT_AUTO_COMPACT_THRESHOLD_BYTES {
            compact_record_in_place(&mut next, AUDIT_AUTO_COMPACT_KEEP_RECENT)?;
            bytes = serialize_audit_record_unchecked(&next)?;
            if bytes.len() > AUDIT_AUTO_COMPACT_THRESHOLD_BYTES {
                compact_record_in_place(&mut next, 0)?;
                bytes = serialize_audit_record_unchecked(&next)?;
            }
            next.validate()?;
        }
        ensure!(
            bytes.len() <= MAX_AUDIT_STORE_BYTES,
            "Constitutional audit store exceeds {MAX_AUDIT_STORE_BYTES} bytes"
        );
        let (new_file_id, new_digest) = persist_audit_record(
            &self.directory,
            &bytes,
            Some((self.retained_file_id, self.retained_digest)),
            false,
        )?;
        self.fingerprint = Digest::hash(&bytes);
        self.retained_file_id = new_file_id;
        self.retained_digest = new_digest;
        self.record = next;
        Ok(())
    }

    /// Deterministically archive older non-active historical audit entries into
    /// the hash-chained `(archived_history_digest, archived_record_count)` summary
    /// while retaining up to `keep_recent_records` recent entries per historical
    /// trail and preserving 100% of active mandates, revocations, supersessions,
    /// and monotonic anti-rollback floors.
    pub fn compact_archived_history(
        &mut self,
        keep_recent_records: usize,
    ) -> Result<AuditCompactionReceipt> {
        let serialized_bytes_before = serialize_audit_record_unchecked(&self.record)?.len();
        let mut next = self.record.clone();
        let archived_this_round = compact_record_in_place(&mut next, keep_recent_records)?;
        next.revocation_high_water = next
            .revocation_high_water
            .max(self.record.revocation_high_water)
            .max(next.revoked_mandates.len() as u64);
        next.supersession_high_water = next
            .supersession_high_water
            .max(self.record.supersession_high_water)
            .max(next.superseded_mandates.len() as u64);
        next.validate()?;
        let serialized_bytes_after = if archived_this_round > 0 {
            let bytes = serialize_audit_record(&next)?;
            let after_len = bytes.len();
            let (new_file_id, new_digest) = persist_audit_record(
                &self.directory,
                &bytes,
                Some((self.retained_file_id, self.retained_digest)),
                false,
            )?;
            self.fingerprint = Digest::hash(&bytes);
            self.retained_file_id = new_file_id;
            self.retained_digest = new_digest;
            self.record = next;
            after_len
        } else {
            serialized_bytes_before
        };
        Ok(AuditCompactionReceipt {
            archived_this_round,
            total_archived_records: self.record.archived_record_count,
            archived_history_digest: self.record.archived_history_digest.clone(),
            retained_active_mandates: self.record.active_mandate_count()?,
            retained_revocations: self.record.revoked_mandates.len(),
            retained_supersessions: self.record.superseded_mandates.len(),
            serialized_bytes_before,
            serialized_bytes_after,
        })
    }

    pub fn record_constitution(&mut self, constitution: Constitution) -> Result<Digest> {
        let id = constitution.id()?;
        let mut next = self.record.clone();
        next.constitutions.push(constitution);
        self.commit(next)?;
        Ok(id)
    }

    pub fn record_eligibility(&mut self, record: EligibilityRecord) -> Result<Digest> {
        let id = record.digest()?;
        let mut next = self.record.clone();
        next.eligibility_records.push(record);
        self.commit(next)?;
        Ok(id)
    }

    pub fn record_transition(&mut self, transition: ConstitutionTransition) -> Result<()> {
        transition.validate()?;
        let mut next = self.record.clone();
        next.transitions.push(transition);
        self.commit(next)
    }

    pub fn record_proposal(&mut self, proposal: ConstitutionalProposal) -> Result<Digest> {
        let id = proposal.proposal_id()?;
        let mut next = self.record.clone();
        next.proposals.push(proposal);
        self.commit(next)?;
        Ok(id)
    }

    pub fn record_stage(&mut self, stage: RatificationStage) -> Result<Digest> {
        let id = stage.stage_id()?;
        for ballot in &stage.ballots {
            ballot.verify()?;
        }
        let mut next = self.record.clone();
        next.stages.push(stage);
        self.commit(next)?;
        Ok(id)
    }

    pub fn record_time_anchor(&mut self, anchor: SignedTimeAnchor) -> Result<Digest> {
        let id = anchor.id()?;
        let mut next = self.record.clone();
        next.time_anchors.push(anchor);
        self.commit(next)?;
        Ok(id)
    }

    pub fn record_equivocation(&mut self, evidence: EquivocationEvidence) -> Result<()> {
        evidence.verify()?;
        let mut next = self.record.clone();
        next.equivocations.push(evidence);
        self.commit(next)
    }

    pub fn record_mandate(&mut self, mandate: ImplementationMandate) -> Result<Digest> {
        let id = mandate.mandate_id()?;
        let mut next = self.record.clone();
        next.mandates.push(mandate);
        self.commit(next)?;
        Ok(id)
    }

    pub fn revoke_mandate(&mut self, mandate_id: Digest, revocation_digest: Digest) -> Result<()> {
        let mut next = self.record.clone();
        next.revoked_mandates.insert(mandate_id, revocation_digest);
        self.commit(next)
    }

    pub fn supersede_mandate(
        &mut self,
        mandate_id: Digest,
        successor_mandate_id: Digest,
    ) -> Result<()> {
        ensure!(
            mandate_id != successor_mandate_id,
            "Mandate cannot supersede itself"
        );
        let mut next = self.record.clone();
        next.superseded_mandates
            .insert(mandate_id, successor_mandate_id);
        self.commit(next)
    }

    pub fn record_activation_decision(&mut self, decision: ActivationDecision) -> Result<()> {
        let mut next = self.record.clone();
        next.activation_decisions.push(decision);
        self.commit(next)
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn reject_raw_dot_segments(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let raw = path.as_os_str().as_bytes();
        ensure!(
            !raw.is_empty()
                && !raw.contains(&0)
                && !raw
                    .split(|b| *b == b'/')
                    .any(|seg| seg == b"." || seg == b".."),
            "Constitutional audit store path must not contain empty, NUL, or raw dot segments"
        );
    }
    #[cfg(not(unix))]
    {
        let raw = path
            .to_str()
            .context("Constitutional audit store path must be valid UTF-8")?;
        ensure!(
            !raw.is_empty()
                && !raw.contains('\0')
                && !raw.split(['/', '\\']).any(|seg| seg == "." || seg == ".."),
            "Constitutional audit store path must not contain empty, NUL, or raw dot segments"
        );
    }
    Ok(())
}

fn normalize_store_path(path: &Path) -> Result<PathBuf> {
    reject_raw_dot_segments(path)?;
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    reject_raw_dot_segments(&path)?;
    ensure!(
        path.components().all(|part| matches!(
            part,
            Component::RootDir | Component::Prefix(_) | Component::Normal(_)
        )),
        "Constitutional audit store path must not contain dot or parent aliases"
    );
    ensure!(
        path.file_name().is_some(),
        "Constitutional audit store path requires a directory name"
    );
    Ok(path)
}

#[cfg(unix)]
fn c_segment(segment: &std::ffi::OsStr) -> Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(segment.as_bytes())
        .context("Constitutional audit store path segment contains interior NUL")
}

#[cfg(unix)]
fn open_unix_dir_handle(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
    );
    let dir = options.open(path)?;
    ensure!(
        dir.metadata()?.is_dir(),
        "Constitutional audit directory required"
    );
    Ok(dir)
}

#[cfg(unix)]
fn is_controlled_ancestor_dir(meta: &fs::Metadata, euid: libc::uid_t) -> bool {
    use std::os::unix::fs::MetadataExt;
    (meta.uid() == 0 || meta.uid() == euid)
        && ((meta.mode() & 0o022) == 0 || (meta.uid() == 0 && (meta.mode() & 0o1000) != 0))
}

#[cfg(unix)]
fn is_controlled_immediate_parent_dir(meta: &fs::Metadata, euid: libc::uid_t) -> bool {
    use std::os::unix::fs::MetadataExt;
    (meta.uid() == euid && (meta.mode() & 0o022) == 0)
        || (meta.uid() == 0 && (meta.mode() & 0o1000) != 0)
}

#[cfg(unix)]
fn open_verified_dir_chain(dir: &Path, require_owner_0700: bool) -> Result<File> {
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    };

    reject_raw_dot_segments(dir)?;
    let euid = unsafe { libc::geteuid() };
    let mut components = dir.components();
    ensure!(
        matches!(components.next(), Some(Component::RootDir)),
        "Constitutional audit store path must be absolute"
    );
    let mut normals = Vec::new();
    for component in components {
        match component {
            Component::Normal(seg) => normals.push(seg),
            _ => anyhow::bail!("Constitutional audit store path contains invalid component"),
        }
    }

    let mut current = open_unix_dir_handle(Path::new("/"))?;
    let root_meta = current.metadata()?;
    ensure!(
        is_controlled_ancestor_dir(&root_meta, euid),
        "Constitutional audit store root ancestor is not controlled"
    );
    if normals.is_empty() {
        ensure!(
            !require_owner_0700 && is_controlled_immediate_parent_dir(&root_meta, euid),
            "Constitutional audit store parent must be owned or root-sticky"
        );
        return Ok(current);
    }

    for (idx, segment) in normals.iter().enumerate() {
        let is_final = idx + 1 == normals.len();
        let c_name = c_segment(segment)?;
        // SAFETY: `current` is an open directory descriptor and `c_name` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                current.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("Constitutional audit store directory traversal failed");
        }
        // SAFETY: successful `openat` returned one owned descriptor.
        let next = unsafe { File::from_raw_fd(fd) };
        let meta = next.metadata()?;
        ensure!(
            meta.is_dir(),
            "Constitutional audit store ancestor must be a directory"
        );
        if is_final && require_owner_0700 {
            ensure!(
                meta.uid() == euid && (meta.mode() & 0o7777) == 0o700,
                "Constitutional audit store directory must be owned mode 0700"
            );
            crate::peer_private_file::require_no_extended_acl(&next)?;
        } else if is_final {
            ensure!(
                is_controlled_immediate_parent_dir(&meta, euid),
                "Constitutional audit store parent must be owned mode without group/world write or sticky root-owned"
            );
        } else {
            ensure!(
                is_controlled_ancestor_dir(&meta, euid),
                "Constitutional audit store ancestor must be controlled or root-sticky"
            );
        }
        current = next;
    }
    Ok(current)
}

fn verify_store_parent_directory(parent: &Path) -> Result<Option<File>> {
    #[cfg(unix)]
    {
        open_verified_dir_chain(parent, false).map(Some)
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
        anyhow::bail!(
            "Constitutional audit store requires a Unix filesystem with private permissions and stable lock identity"
        )
    }
}

fn verify_private_directory(directory: &Path) -> Result<Option<File>> {
    #[cfg(unix)]
    {
        open_verified_dir_chain(directory, true).map(Some)
    }
    #[cfg(not(unix))]
    {
        let _ = directory;
        anyhow::bail!(
            "Constitutional audit store requires a Unix filesystem with private permissions and stable lock identity"
        )
    }
}

#[cfg(unix)]
fn verify_private_file_metadata(metadata: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "Constitutional audit store file must be a regular non-symlink file"
    );
    ensure!(
        metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o7777 == 0o600
            && metadata.nlink() == 1,
        "Constitutional audit store file must be owned mode 0600 without hardlink aliases"
    );
    Ok(())
}

#[cfg(unix)]
fn verify_private_file_handle(file: &File) -> Result<fs::Metadata> {
    let meta = file.metadata()?;
    verify_private_file_metadata(&meta)?;
    crate::peer_private_file::require_no_extended_acl(file)?;
    Ok(meta)
}

#[cfg(unix)]
fn acquire_scoped_audit_dir_lock(
    held_dir: &Option<File>,
    directory: &Path,
) -> Result<Option<ProcessLock>> {
    use std::os::unix::fs::MetadataExt;
    let held = held_dir
        .as_ref()
        .context("Constitutional audit directory descriptor missing")?;
    let lock_fd = open_unix_dir_handle(directory)?;
    let held_meta = held.metadata()?;
    let lock_meta = lock_fd.metadata()?;
    ensure!(
        held_meta.dev() == lock_meta.dev() && held_meta.ino() == lock_meta.ino(),
        "Constitutional audit directory identity changed during lock"
    );
    let lock = ProcessLock::acquire(lock_fd)
        .map_err(|err| anyhow::anyhow!("Constitutional audit store lock busy: {err}"))?;
    Ok(Some(lock))
}

#[cfg(unix)]
fn ensure_audit_target_absent(held_dir: &Option<File>) -> Result<()> {
    use std::{mem::MaybeUninit, os::fd::AsRawFd};
    let dir_fd = held_dir
        .as_ref()
        .context("Constitutional audit directory descriptor missing")?;
    let c_name = c_segment(std::ffi::OsStr::new(AUDIT_FILE))?;
    let mut entry = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` and `c_name` are live and `entry` is valid output storage.
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            entry.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        anyhow::bail!("Constitutional audit store file already exists");
    }
    let err = std::io::Error::last_os_error();
    if err.kind() != ErrorKind::NotFound {
        return Err(err.into());
    }
    Ok(())
}

type AuditFileId = (u64, u64);
type PrivateAuditFileContents = (Vec<u8>, Option<AuditFileId>);
type AuditFileIdentity = (Option<AuditFileId>, [u8; 32]);

fn read_private_file_in_dir(
    path: &Path,
    held_dir: &Option<File>,
    max_bytes: usize,
) -> Result<PrivateAuditFileContents> {
    #[cfg(unix)]
    {
        use std::{
            mem::MaybeUninit,
            os::{
                fd::{AsRawFd, FromRawFd},
                unix::fs::MetadataExt,
            },
        };
        let dir_fd = held_dir
            .as_ref()
            .context("Constitutional audit directory descriptor missing")?;
        let name = path
            .file_name()
            .context("Constitutional audit filename required")?;
        let c_name = c_segment(name)?;
        let mut entry = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `dir_fd` and `c_name` are live and `entry` is valid output storage.
        let status = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                entry.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if status != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: successful `fstatat` initialized `entry`.
        let entry = unsafe { entry.assume_init() };
        // SAFETY: `dir_fd` and `c_name` are live.
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: successful `openat` returned one owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let mut held_stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `file` is live and `held_stat` is valid output storage.
        if unsafe { libc::fstat(file.as_raw_fd(), held_stat.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: successful `fstat` initialized `held_stat`.
        let held_stat = unsafe { held_stat.assume_init() };
        ensure!(
            held_stat.st_dev == entry.st_dev && held_stat.st_ino == entry.st_ino,
            "Constitutional audit store file was replaced during open"
        );
        let held_meta = verify_private_file_handle(&file)?;
        ensure!(
            held_meta.len() <= max_bytes as u64,
            "Constitutional audit store file exceeds byte cap"
        );
        let file_id = Some((held_meta.dev(), held_meta.ino()));
        let mut bytes = Vec::new();
        file.take((max_bytes + 1) as u64).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= max_bytes,
            "Constitutional audit store file grew past byte cap"
        );
        Ok((bytes, file_id))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, held_dir, max_bytes);
        anyhow::bail!(
            "Constitutional audit store requires a Unix filesystem with private permissions and stable lock identity"
        )
    }
}

#[cfg(unix)]
fn is_constitutional_audit_stage_temp(name: &std::ffi::OsStr) -> bool {
    let Some(text) = name.to_str() else {
        return false;
    };
    let Some(inner) = text
        .strip_prefix(AUDIT_STAGE_PREFIX)
        .and_then(|rest| rest.strip_suffix(AUDIT_STAGE_SUFFIX))
    else {
        return false;
    };
    (1..=128).contains(&inner.len())
        && inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(unix)]
fn verify_same_dir_identity(directory: &Path, held_dir: &File) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let held_meta = held_dir.metadata()?;
    let observed_meta = fs::symlink_metadata(directory)?;
    ensure!(
        observed_meta.is_dir()
            && !observed_meta.file_type().is_symlink()
            && held_meta.dev() == observed_meta.dev()
            && held_meta.ino() == observed_meta.ino(),
        "Constitutional audit store directory identity changed"
    );
    Ok(())
}

#[cfg(unix)]
fn verify_private_stage_child_at(dir_fd: &File, c_name: &std::ffi::CString) -> Result<()> {
    use std::{
        mem::MaybeUninit,
        os::fd::{AsRawFd, FromRawFd},
    };
    let mut entry = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` and `c_name` are live and `entry` is valid output storage.
    if unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            entry.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful `fstatat` initialized `entry`.
    let entry = unsafe { entry.assume_init() };
    // SAFETY: `dir_fd` and `c_name` are live.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful `openat` returned one owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut held_stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `file` is live and `held_stat` is valid output storage.
    if unsafe { libc::fstat(file.as_raw_fd(), held_stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful `fstat` initialized `held_stat`.
    let held_stat = unsafe { held_stat.assume_init() };
    ensure!(
        held_stat.st_dev == entry.st_dev && held_stat.st_ino == entry.st_ino,
        "Constitutional audit stage file was replaced during verification"
    );
    verify_private_file_handle(&file)?;
    Ok(())
}

#[cfg(unix)]
fn ensure_no_unexpected_audit_dir_entries(directory: &Path, held_dir: &Option<File>) -> Result<()> {
    let dir_fd = held_dir
        .as_ref()
        .context("Constitutional audit directory descriptor missing")?;
    verify_same_dir_identity(directory, dir_fd)?;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == std::ffi::OsStr::new(AUDIT_FILE) {
            continue;
        }
        if is_constitutional_audit_stage_temp(&name) {
            anyhow::bail!(
                "Constitutional audit store contains interrupted commit stage file(s); call ConstitutionalAuditStore::recover_interrupted_commit first"
            );
        }
        anyhow::bail!("Constitutional audit store directory contains unexpected entry");
    }
    verify_same_dir_identity(directory, dir_fd)?;
    Ok(())
}

fn serialize_audit_record_unchecked(record: &ConstitutionalAuditRecord) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(record)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn serialize_audit_record(record: &ConstitutionalAuditRecord) -> Result<Vec<u8>> {
    let bytes = serialize_audit_record_unchecked(record)?;
    ensure!(
        bytes.len() <= MAX_AUDIT_STORE_BYTES,
        "Constitutional audit store exceeds {MAX_AUDIT_STORE_BYTES} bytes"
    );
    Ok(bytes)
}

#[cfg(unix)]
fn write_new_private_audit_file_at(
    dir_fd: &File,
    name: &std::ffi::OsStr,
    bytes: &[u8],
) -> Result<AuditFileId> {
    use std::os::unix::fs::MetadataExt;
    let mut file = crate::peer_private_file::create_private_file_at(dir_fd, name)?;
    let meta = verify_private_file_handle(&file)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok((meta.dev(), meta.ino()))
}

fn persist_audit_record(
    directory: &Path,
    bytes: &[u8],
    expected: Option<AuditFileIdentity>,
    create_only: bool,
) -> Result<AuditFileIdentity> {
    #[cfg(not(unix))]
    {
        let _ = (directory, bytes, expected, create_only);
        anyhow::bail!(
            "Constitutional audit store requires a Unix filesystem with private permissions and stable lock identity"
        )
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        ensure!(
            bytes.len() <= MAX_AUDIT_STORE_BYTES,
            "Constitutional audit store exceeds {MAX_AUDIT_STORE_BYTES} bytes"
        );
        let new_digest = sha256_bytes(bytes);
        let held_dir = verify_private_directory(directory)?;
        let _dir_lock = acquire_scoped_audit_dir_lock(&held_dir, directory)?;
        let dir_fd = held_dir
            .as_ref()
            .context("Constitutional audit directory descriptor missing")?;
        let target = directory.join(AUDIT_FILE);

        if create_only {
            ensure_audit_target_absent(&held_dir)?;
            ensure_no_unexpected_audit_dir_entries(directory, &held_dir)?;
        } else {
            ensure_no_unexpected_audit_dir_entries(directory, &held_dir)?;
            let (expected_file_id, expected_digest) =
                expected.context("Missing retained audit store baseline identity for update")?;
            let (current_bytes, current_file_id) =
                read_private_file_in_dir(&target, &held_dir, MAX_AUDIT_STORE_BYTES)?;
            ensure!(
                current_file_id == expected_file_id
                    && sha256_bytes(&current_bytes) == expected_digest,
                "Constitutional audit store modified concurrently on disk; stale state rollback refused"
            );
        }

        let temp_name = format!("{AUDIT_STAGE_PREFIX}{}{AUDIT_STAGE_SUFFIX}", crate::id());
        let c_temp = c_segment(std::ffi::OsStr::new(&temp_name))?;
        let c_target = c_segment(std::ffi::OsStr::new(AUDIT_FILE))?;
        let write_outcome = (|| -> Result<Option<AuditFileId>> {
            let expected_id = Some(write_new_private_audit_file_at(
                dir_fd,
                std::ffi::OsStr::new(&temp_name),
                bytes,
            )?);
            if create_only {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                {
                    crate::peer_private_file::rename_private_child_exclusive(
                        dir_fd, &c_temp, &c_target,
                    )?;
                }
                #[cfg(not(any(target_os = "macos", target_os = "linux")))]
                {
                    anyhow::bail!(
                        "Constitutional audit store exclusive atomic creation requires macOS or Linux"
                    );
                }
            } else {
                let (expected_file_id, _) = expected
                    .context("Missing retained audit store baseline identity before rename")?;
                let (_, rechecked_id) =
                    read_private_file_in_dir(&target, &held_dir, MAX_AUDIT_STORE_BYTES)?;
                ensure!(
                    rechecked_id == expected_file_id,
                    "Constitutional audit store changed before rename; stale rollback refused"
                );
                // SAFETY: `dir_fd`, `c_temp`, and `c_target` are live valid descriptors/C strings.
                if unsafe {
                    libc::renameat(
                        dir_fd.as_raw_fd(),
                        c_temp.as_ptr(),
                        dir_fd.as_raw_fd(),
                        c_target.as_ptr(),
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
            dir_fd.sync_all()?;
            let (readback, readback_id) =
                read_private_file_in_dir(&target, &held_dir, MAX_AUDIT_STORE_BYTES)?;
            ensure!(
                readback_id == expected_id && readback == bytes,
                "Committed constitutional audit store readback or identity differs"
            );
            Ok(readback_id)
        })();

        match write_outcome {
            Ok(new_file_id) => Ok((new_file_id, new_digest)),
            Err(err) => {
                // SAFETY: `dir_fd` and `c_temp` remain live for best-effort staged cleanup.
                let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_temp.as_ptr(), 0) };
                let _ = dir_fd.sync_all();
                Err(err)
            }
        }
    }
}
