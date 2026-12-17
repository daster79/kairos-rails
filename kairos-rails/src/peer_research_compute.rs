//! Foundation Research Compute lifecycle engine (Chapter 37).
//!
//! Covers signed institutional research mandates, strict <= 5% denominator caps
//! across eligible-offered, held-optional, and measured-debit bases, signed data
//! custodian permissions, pre- and post-decision fresh capacity observations
//! (subtracting foreground and held/draining work exactly once), verifiable
//! worker-signed research results, single-execution settlement, emergency stop
//! with rollback to a compatible baseline, and owner-private atomic durable
//! ledger persistence (`0600` file inside `0700` directory).
//!
//! Authority scope notice:
//! Every mandate and ledger explicitly records whether it operates under
//! `AuthorityScope::DisposableFixture` (disposable/fixture institutional
//! authority for offline qualification and trials) or
//! `AuthorityScope::LiveProductionMandate`. Disposable/fixture mandates never
//! confer live production execution authority, and ledgers unconditionally
//! refuse cross-scope mandates. Fundamental constitutional changes remain
//! unconditionally forbidden under any research or emergency mandate (see
//! Chapter 34 for the three-year repeated-vote constitutional process).

use crate::{
    peer_governance::{verify_fresh_p256, Digest, PublicKey, Signature},
    peer_process_lock::ProcessLock,
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{signature::Signer, Signature as EcdsaSignature, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Component, Path, PathBuf},
};

pub const RESEARCH_COMPUTE_VERSION: u8 = 1;
pub const MAX_RESEARCH_OBJECT_BYTES: usize = 64 * 1024;
pub const MAX_RESEARCH_LEDGER_BYTES: usize = 4 * 1024 * 1024;
/// Strict Foundation share ceiling: 500 bps = 5.00% of the selected denominator basis.
pub const MAX_FOUNDATION_CAP_BPS: u16 = 500;
pub const BPS_DENOMINATOR: u64 = 10_000;
pub const MAX_LABEL_BYTES: usize = 128;
pub const MAX_REVOCATION_REASON_BYTES: usize = 512;
pub const MAX_LEDGER_JOBS: usize = 4_096;
pub const MAX_REVOCATIONS: usize = 4_096;
/// Upper bound on accepted capacity/telemetry observation staleness window (60 seconds).
pub const MAX_CAPACITY_OBSERVATION_AGE_MS: u64 = 60_000;
/// Upper bound on tolerable forward clock skew for cross-host signed revocations (5 minutes).
pub const MAX_CLOCK_SKEW_MS: u64 = 300_000;

pub const MANDATE_CLAIMS_DOMAIN: &str = "kairos-research-mandate-claims-v1";
pub const MANDATE_SIGN_DOMAIN: &str = "kairos-research-mandate-sign-v1";
pub const DATA_PERMISSION_CLAIMS_DOMAIN: &str = "kairos-research-data-permission-claims-v1";
pub const DATA_PERMISSION_SIGN_DOMAIN: &str = "kairos-research-data-permission-sign-v1";
pub const MANDATE_REVOCATION_SIGN_DOMAIN: &str = "kairos-research-mandate-revocation-sign-v1";
pub const MANDATE_REVOCATION_ID_DOMAIN: &str = "kairos-research-mandate-revocation-id-v1";
pub const PERMISSION_REVOCATION_SIGN_DOMAIN: &str = "kairos-research-permission-revocation-sign-v1";
pub const PERMISSION_REVOCATION_ID_DOMAIN: &str = "kairos-research-permission-revocation-id-v1";
pub const DENOMINATOR_SNAPSHOT_SIGN_DOMAIN: &str = "kairos-research-denominator-snapshot-sign-v1";
pub const CAPACITY_OBSERVATION_SIGN_DOMAIN: &str = "kairos-research-capacity-observation-sign-v1";
pub const JOB_SPEC_DOMAIN: &str = "kairos-research-job-spec-v1";
pub const RESULT_SIGN_DOMAIN: &str = "kairos-research-result-sign-v1";
pub const RESULT_ID_DOMAIN: &str = "kairos-research-result-id-v1";
pub const LEDGER_INTEGRITY_DOMAIN: &str = "kairos-research-ledger-v1";

/// Explicit separation between disposable/fixture institutional authority and a
/// live production Foundation mandate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthorityScope {
    /// Disposable/fixture institutional authority for offline qualification and trials.
    /// Never confers live production Foundation execution authority.
    #[default]
    DisposableFixture,
    /// Explicitly designated live production mandate requiring independent
    /// production governance enrollment outside this offline ledger.
    LiveProductionMandate,
}

impl AuthorityScope {
    pub fn is_disposable_fixture(self) -> bool {
        matches!(self, Self::DisposableFixture)
    }

    pub fn is_live_production(self) -> bool {
        matches!(self, Self::LiveProductionMandate)
    }
}

/// Typed, fail-closed refusals for Foundation Research Compute validation,
/// admission, settlement, emergency rollback, and durable ledger integrity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResearchComputeRefusal {
    InvalidCapPolicy,
    InvalidMandate,
    FundamentalConstitutionForbidden,
    AuthorityScopeMismatch,
    MandateNotYetEffective,
    MandateExpired,
    MandateRevoked,
    InvalidDataPermission,
    DataPermissionMismatch,
    DataPermissionNotYetEffective,
    DataPermissionExpired,
    DataPermissionRevoked,
    InvalidRevocation,
    RevocationSignerMismatch,
    RevocationEpochRollback,
    InvalidCapacityObservation,
    StaleCapacityObservation,
    InvalidDenominatorSnapshot,
    UntrustedTelemetryAttester,
    ClockRollback,
    DeviceOptedOut,
    InsufficientAvailableCapacity,
    PostDecisionCapacityRegressed,
    DenominatorCapExceeded,
    JobUnitsExceedMandateLimit,
    DuplicateJobId,
    InvalidJobSpec,
    InvalidResearchResult,
    ResultJobMismatch,
    ResultWorkerMismatch,
    ResultBindingMismatch,
    JobNotFound,
    JobAlreadySettled,
    JobStoppedAndRolledBack,
    CannotRollbackSettledJob,
    LedgerIntegrityFailed,
    LedgerStorageError,
}

impl fmt::Display for ResearchComputeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidCapPolicy => {
                "Foundation cap policy must specify between 1 and 500 bps (strict <= 5% ceiling)"
            }
            Self::InvalidMandate => {
                "Institutional mandate claims or signature failed canonical validation"
            }
            Self::FundamentalConstitutionForbidden => {
                "Research or emergency mandates cannot alter the fundamental constitution"
            }
            Self::AuthorityScopeMismatch => {
                "Mandate authority scope disagrees with the ledger's explicit authority scope"
            }
            Self::MandateNotYetEffective => "Institutional mandate is not yet effective",
            Self::MandateExpired => "Institutional mandate has expired",
            Self::MandateRevoked => "Institutional mandate has been revoked",
            Self::InvalidDataPermission => {
                "Data custodian permission claims or signature failed canonical validation"
            }
            Self::DataPermissionMismatch => {
                "Data permission does not match the authorized institution or dataset SHA-256"
            }
            Self::DataPermissionNotYetEffective => "Data permission is not yet effective",
            Self::DataPermissionExpired => "Data permission has expired",
            Self::DataPermissionRevoked => "Data permission has been revoked",
            Self::InvalidRevocation => {
                "Signed revocation payload, reason, or cryptographic signature failed canonical validation"
            }
            Self::RevocationSignerMismatch => {
                "Signed revocation signer disagrees with the expected institution or custodian public key"
            }
            Self::RevocationEpochRollback => {
                "Signed revocation epoch regresses behind the ledger's monotonic revocation epoch floor"
            }
            Self::InvalidCapacityObservation => {
                "Capacity observation bounds, cross-consistency, or signature failed validation"
            }
            Self::StaleCapacityObservation => {
                "Capacity observation is stale, future-dated, or not freshly observed after decision"
            }
            Self::InvalidDenominatorSnapshot => {
                "Denominator snapshot bounds, cross-consistency, or signature failed canonical validation"
            }
            Self::UntrustedTelemetryAttester => {
                "Telemetry attester is missing, untrusted, or required for live production authorization"
            }
            Self::ClockRollback => {
                "Operation timestamp regresses behind the ledger's monotonic clock high-water mark"
            }
            Self::DeviceOptedOut => "Device opt-in is withdrawn; optional research compute refused",
            Self::InsufficientAvailableCapacity => {
                "Available optional capacity after foreground and draining deductions is insufficient"
            }
            Self::PostDecisionCapacityRegressed => {
                "Post-decision fresh capacity dropped below requested units; admission refused"
            }
            Self::DenominatorCapExceeded => {
                "Requested job units would exceed the strict <= 5% Foundation denominator ceiling"
            }
            Self::JobUnitsExceedMandateLimit => {
                "Requested job units exceed the institutional mandate's per-job limit"
            }
            Self::DuplicateJobId => "Research job ID already exists in the ledger",
            Self::InvalidJobSpec => "Research job specification failed validation or binding checks",
            Self::InvalidResearchResult => {
                "Verifiable research result failed structural, timestamp, or cryptographic verification"
            }
            Self::ResultJobMismatch => "Signed research result binds a different job ID",
            Self::ResultWorkerMismatch => "Signed research result was signed by a different worker",
            Self::ResultBindingMismatch => {
                "Signed research result disagrees with job mandate, dataset, or input digest"
            }
            Self::JobNotFound => "Research job ID was not found in the ledger",
            Self::JobAlreadySettled => {
                "Research job is already settled; duplicate settlement refused without double-crediting"
            }
            Self::JobStoppedAndRolledBack => {
                "Research job was emergency-stopped and rolled back; settlement or reuse is refused"
            }
            Self::CannotRollbackSettledJob => {
                "Already settled research job cannot be rolled back as an active hold"
            }
            Self::LedgerIntegrityFailed => {
                "Research compute ledger failed canonical integrity, digest, or zero-ghost-hold verification"
            }
            Self::LedgerStorageError => {
                "Research compute ledger storage path, permissions, or persistence check failed"
            }
        })
    }
}

impl Error for ResearchComputeRefusal {}

/// Denominator basis for computing the strict <= 5% Foundation research share ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DenominatorBasis {
    EligibleOffered,
    HeldOptional,
    MeasuredDebit,
}

/// Snapshot of system resource denominators across the three audited bases.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenominatorSnapshot {
    pub eligible_offered_units: u64,
    pub held_optional_units: u64,
    pub measured_debit_units: u64,
}

impl DenominatorSnapshot {
    pub fn validate(&self) -> Result<()> {
        if self.held_optional_units > self.eligible_offered_units
            || self.measured_debit_units > self.eligible_offered_units
        {
            return Err(ResearchComputeRefusal::InvalidDenominatorSnapshot.into());
        }
        Ok(())
    }

    pub fn units_for(&self, basis: DenominatorBasis) -> u64 {
        match basis {
            DenominatorBasis::EligibleOffered => self.eligible_offered_units,
            DenominatorBasis::HeldOptional => self.held_optional_units,
            DenominatorBasis::MeasuredDebit => self.measured_debit_units,
        }
    }
}

/// P-256 low-S signed denominator snapshot attested by a trusted telemetry authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDenominatorSnapshot {
    pub version: u8,
    pub snapshot: DenominatorSnapshot,
    pub observed_at_ms: u64,
    pub max_age_ms: u64,
    pub attester: PublicKey,
    pub signature: Signature,
}

impl SignedDenominatorSnapshot {
    fn signing_body(&self) -> (u8, &DenominatorSnapshot, u64, u64, &PublicKey) {
        (
            self.version,
            &self.snapshot,
            self.observed_at_ms,
            self.max_age_ms,
            &self.attester,
        )
    }

    pub fn sign(
        snapshot: DenominatorSnapshot,
        observed_at_ms: u64,
        max_age_ms: u64,
        attester_key: &SigningKey,
    ) -> Result<Self> {
        snapshot.validate()?;
        if !(1..=MAX_CAPACITY_OBSERVATION_AGE_MS).contains(&max_age_ms) {
            return Err(ResearchComputeRefusal::InvalidDenominatorSnapshot.into());
        }
        let attester = PublicKey::from_signing_key(attester_key);
        let body = (
            RESEARCH_COMPUTE_VERSION,
            &snapshot,
            observed_at_ms,
            max_age_ms,
            &attester,
        );
        let signature = sign_canonical(DENOMINATOR_SNAPSHOT_SIGN_DOMAIN, &body, attester_key)?;
        let signed = Self {
            version: RESEARCH_COMPUTE_VERSION,
            snapshot,
            observed_at_ms,
            max_age_ms,
            attester,
            signature,
        };
        bounded_json(&signed, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDenominatorSnapshot))?;
        Ok(signed)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RESEARCH_OBJECT_BYTES {
            return Err(ResearchComputeRefusal::InvalidDenominatorSnapshot.into());
        }
        let signed: Self = serde_json::from_slice(bytes)
            .context(ResearchComputeRefusal::InvalidDenominatorSnapshot)?;
        signed.verify_signature_and_structure()?;
        Ok(signed)
    }

    pub fn verify_signature_and_structure(&self) -> Result<()> {
        if self.version != RESEARCH_COMPUTE_VERSION
            || !(1..=MAX_CAPACITY_OBSERVATION_AGE_MS).contains(&self.max_age_ms)
        {
            return Err(ResearchComputeRefusal::InvalidDenominatorSnapshot.into());
        }
        self.snapshot.validate()?;
        PublicKey::parse(self.attester.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDenominatorSnapshot))?;
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDenominatorSnapshot))?;
        verify_canonical(
            DENOMINATOR_SNAPSHOT_SIGN_DOMAIN,
            &self.signing_body(),
            &self.attester,
            &self.signature,
        )
        .map_err(|err| err.context(ResearchComputeRefusal::InvalidDenominatorSnapshot))
    }

    pub fn verify_trusted(
        &self,
        trusted_attesters: &BTreeSet<PublicKey>,
        now_ms: u64,
    ) -> Result<&DenominatorSnapshot> {
        self.verify_signature_and_structure()?;
        if !trusted_attesters.contains(&self.attester) {
            return Err(ResearchComputeRefusal::UntrustedTelemetryAttester.into());
        }
        if self.observed_at_ms > now_ms || now_ms - self.observed_at_ms > self.max_age_ms {
            return Err(ResearchComputeRefusal::InvalidDenominatorSnapshot.into());
        }
        Ok(&self.snapshot)
    }
}

/// Strict Foundation research cap policy bounded to `1 <= max_bps <= 500` (<= 5.00%).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FoundationCapPolicy {
    pub max_bps: u16,
    pub basis: DenominatorBasis,
}

impl FoundationCapPolicy {
    pub fn new(max_bps: u16, basis: DenominatorBasis) -> Result<Self> {
        let policy = Self { max_bps, basis };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_bps == 0 || self.max_bps > MAX_FOUNDATION_CAP_BPS {
            return Err(ResearchComputeRefusal::InvalidCapPolicy.into());
        }
        Ok(())
    }

    /// Computes `floor(basis_units * max_bps / 10_000)` using overflow-safe arithmetic.
    pub fn ceiling_units(&self, snapshot: &DenominatorSnapshot) -> Result<u64> {
        self.validate()?;
        snapshot.validate()?;
        let basis_units = u128::from(snapshot.units_for(self.basis));
        let ceiling = (basis_units * u128::from(self.max_bps)) / u128::from(BPS_DENOMINATOR);
        Ok(ceiling as u64)
    }

    /// Returns whether `prior_used_units + requested_units <= ceiling_units(snapshot)`.
    pub fn permits_allocation(
        &self,
        snapshot: &DenominatorSnapshot,
        prior_used_units: u64,
        requested_units: u64,
    ) -> Result<bool> {
        let ceiling = self.ceiling_units(snapshot)?;
        let Some(projected) = prior_used_units.checked_add(requested_units) else {
            return Ok(false);
        };
        Ok(projected <= ceiling)
    }
}

/// Canonical claims for an institutional research compute mandate.
///
/// `alters_fundamental_constitution` MUST be `false`; any mandate attempting to
/// smuggle fundamental constitutional change is unconditionally refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstitutionalMandateClaims {
    pub version: u8,
    pub mandate_label: String,
    #[serde(default)]
    pub authority_scope: AuthorityScope,
    pub institution: PublicKey,
    pub scope_digest: Digest,
    pub cap_policy: FoundationCapPolicy,
    pub max_job_units: u64,
    pub not_before_ms: u64,
    pub expires_at_ms: u64,
    pub revocation_epoch: u64,
    pub alters_fundamental_constitution: bool,
}

impl InstitutionalMandateClaims {
    pub fn validate(&self) -> Result<()> {
        if self.alters_fundamental_constitution {
            return Err(ResearchComputeRefusal::FundamentalConstitutionForbidden.into());
        }
        if self.version != RESEARCH_COMPUTE_VERSION {
            return Err(ResearchComputeRefusal::InvalidMandate.into());
        }
        if self.mandate_label.trim().is_empty()
            || self.mandate_label.len() > MAX_LABEL_BYTES
            || self.mandate_label.bytes().any(|b| b.is_ascii_control())
        {
            return Err(ResearchComputeRefusal::InvalidMandate.into());
        }
        PublicKey::parse(self.institution.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidMandate))?;
        Digest::parse(self.scope_digest.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidMandate))?;
        self.cap_policy.validate()?;
        if self.max_job_units == 0 || self.not_before_ms >= self.expires_at_ms {
            return Err(ResearchComputeRefusal::InvalidMandate.into());
        }
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidMandate))?;
        Ok(())
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(MANDATE_CLAIMS_DOMAIN, self)
    }
}

/// P-256 low-S signed institutional research compute mandate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedInstitutionalMandate {
    pub claims: InstitutionalMandateClaims,
    pub signature: Signature,
}

impl SignedInstitutionalMandate {
    pub fn sign(claims: InstitutionalMandateClaims, key: &SigningKey) -> Result<Self> {
        claims.validate()?;
        let signer = PublicKey::from_signing_key(key);
        if signer != claims.institution {
            return Err(ResearchComputeRefusal::InvalidMandate.into());
        }
        let signature = sign_canonical(MANDATE_SIGN_DOMAIN, &claims, key)?;
        let signed = Self { claims, signature };
        bounded_json(&signed, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidMandate))?;
        Ok(signed)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RESEARCH_OBJECT_BYTES {
            return Err(ResearchComputeRefusal::InvalidMandate.into());
        }
        let signed: Self =
            serde_json::from_slice(bytes).context(ResearchComputeRefusal::InvalidMandate)?;
        signed.verify_signature_and_structure()?;
        Ok(signed)
    }

    pub fn mandate_id(&self) -> Result<Digest> {
        self.claims.id()
    }

    pub fn verify_signature_and_structure(&self) -> Result<()> {
        self.claims.validate()?;
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidMandate))?;
        verify_canonical(
            MANDATE_SIGN_DOMAIN,
            &self.claims,
            &self.claims.institution,
            &self.signature,
        )
        .map_err(|err| err.context(ResearchComputeRefusal::InvalidMandate))
    }

    pub fn verify(&self, now_ms: u64) -> Result<Digest> {
        self.verify_signature_and_structure()?;
        if now_ms < self.claims.not_before_ms {
            return Err(ResearchComputeRefusal::MandateNotYetEffective.into());
        }
        if now_ms >= self.claims.expires_at_ms {
            return Err(ResearchComputeRefusal::MandateExpired.into());
        }
        self.mandate_id()
    }
}

/// Canonical claims for a data custodian's explicit dataset usage permission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataPermissionClaims {
    pub version: u8,
    pub dataset_sha256: Digest,
    pub purpose_digest: Digest,
    pub consent_receipt: Digest,
    pub institution: PublicKey,
    pub custodian: PublicKey,
    pub not_before_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: bool,
}

impl DataPermissionClaims {
    pub fn validate_structure(&self) -> Result<()> {
        if self.version != RESEARCH_COMPUTE_VERSION {
            return Err(ResearchComputeRefusal::InvalidDataPermission.into());
        }
        Digest::parse(self.dataset_sha256.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDataPermission))?;
        Digest::parse(self.purpose_digest.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDataPermission))?;
        Digest::parse(self.consent_receipt.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDataPermission))?;
        PublicKey::parse(self.institution.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDataPermission))?;
        PublicKey::parse(self.custodian.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDataPermission))?;
        if self.not_before_ms >= self.expires_at_ms {
            return Err(ResearchComputeRefusal::InvalidDataPermission.into());
        }
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDataPermission))?;
        Ok(())
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate_structure()?;
        object_id(DATA_PERMISSION_CLAIMS_DOMAIN, self)
    }
}

/// P-256 low-S signed data custodian permission binding dataset, purpose, consent,
/// authorized institution, validity window, and revocation status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDataPermission {
    pub claims: DataPermissionClaims,
    pub signature: Signature,
}

impl SignedDataPermission {
    pub fn sign(claims: DataPermissionClaims, custodian_key: &SigningKey) -> Result<Self> {
        claims.validate_structure()?;
        let signer = PublicKey::from_signing_key(custodian_key);
        if signer != claims.custodian {
            return Err(ResearchComputeRefusal::InvalidDataPermission.into());
        }
        let signature = sign_canonical(DATA_PERMISSION_SIGN_DOMAIN, &claims, custodian_key)?;
        let signed = Self { claims, signature };
        bounded_json(&signed, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDataPermission))?;
        Ok(signed)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RESEARCH_OBJECT_BYTES {
            return Err(ResearchComputeRefusal::InvalidDataPermission.into());
        }
        let signed: Self =
            serde_json::from_slice(bytes).context(ResearchComputeRefusal::InvalidDataPermission)?;
        signed.verify_signature_and_structure()?;
        Ok(signed)
    }

    pub fn permission_id(&self) -> Result<Digest> {
        self.claims.id()
    }

    pub fn verify_signature_and_structure(&self) -> Result<()> {
        self.claims.validate_structure()?;
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDataPermission))?;
        verify_canonical(
            DATA_PERMISSION_SIGN_DOMAIN,
            &self.claims,
            &self.claims.custodian,
            &self.signature,
        )
        .map_err(|err| err.context(ResearchComputeRefusal::InvalidDataPermission))
    }

    pub fn verify(
        &self,
        expected_institution: &PublicKey,
        expected_dataset: &Digest,
        now_ms: u64,
    ) -> Result<Digest> {
        self.verify_signature_and_structure()?;
        if self.claims.revoked {
            return Err(ResearchComputeRefusal::DataPermissionRevoked.into());
        }
        if &self.claims.institution != expected_institution
            || &self.claims.dataset_sha256 != expected_dataset
        {
            return Err(ResearchComputeRefusal::DataPermissionMismatch.into());
        }
        if now_ms < self.claims.not_before_ms {
            return Err(ResearchComputeRefusal::DataPermissionNotYetEffective.into());
        }
        if now_ms >= self.claims.expires_at_ms {
            return Err(ResearchComputeRefusal::DataPermissionExpired.into());
        }
        self.permission_id()
    }
}

fn validate_revocation_reason(reason: &str) -> Result<()> {
    if reason.trim().is_empty()
        || reason.len() > MAX_REVOCATION_REASON_BYTES
        || reason.bytes().any(|b| b.is_ascii_control())
    {
        return Err(ResearchComputeRefusal::InvalidRevocation.into());
    }
    Ok(())
}

/// Canonical payload for a self-authenticating cross-host institutional mandate revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandateRevocationPayload {
    pub version: u8,
    pub mandate_id: Digest,
    pub revocation_epoch: u64,
    pub reason: String,
    pub revoked_at_ms: u64,
    pub institution: PublicKey,
}

impl MandateRevocationPayload {
    pub fn validate(&self) -> Result<()> {
        if self.version != RESEARCH_COMPUTE_VERSION {
            return Err(ResearchComputeRefusal::InvalidRevocation.into());
        }
        Digest::parse(self.mandate_id.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        PublicKey::parse(self.institution.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        validate_revocation_reason(&self.reason)?;
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        Ok(())
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(MANDATE_REVOCATION_ID_DOMAIN, self)
    }
}

/// P-256 low-S signed cross-host institutional mandate revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMandateRevocation {
    pub payload: MandateRevocationPayload,
    pub signature: Signature,
}

impl SignedMandateRevocation {
    pub fn sign(payload: MandateRevocationPayload, institution_key: &SigningKey) -> Result<Self> {
        payload.validate()?;
        let signer = PublicKey::from_signing_key(institution_key);
        if signer != payload.institution {
            return Err(ResearchComputeRefusal::RevocationSignerMismatch.into());
        }
        let signature = sign_canonical(MANDATE_REVOCATION_SIGN_DOMAIN, &payload, institution_key)?;
        let signed = Self { payload, signature };
        bounded_json(&signed, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        Ok(signed)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RESEARCH_OBJECT_BYTES {
            return Err(ResearchComputeRefusal::InvalidRevocation.into());
        }
        let signed: Self =
            serde_json::from_slice(bytes).context(ResearchComputeRefusal::InvalidRevocation)?;
        signed.verify_signature_and_structure()?;
        Ok(signed)
    }

    pub fn revocation_id(&self) -> Result<Digest> {
        self.payload.id()
    }

    pub fn verify_signature_and_structure(&self) -> Result<()> {
        self.payload.validate()?;
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        verify_canonical(
            MANDATE_REVOCATION_SIGN_DOMAIN,
            &self.payload,
            &self.payload.institution,
            &self.signature,
        )
        .map_err(|err| err.context(ResearchComputeRefusal::InvalidRevocation))
    }

    pub fn verify(&self, expected_institution: &PublicKey) -> Result<Digest> {
        PublicKey::parse(expected_institution.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        self.verify_signature_and_structure()?;
        if &self.payload.institution != expected_institution {
            return Err(ResearchComputeRefusal::RevocationSignerMismatch.into());
        }
        self.revocation_id()
    }
}

/// Canonical payload for a self-authenticating cross-host data custodian permission revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionRevocationPayload {
    pub version: u8,
    pub permission_id: Digest,
    pub revocation_epoch: u64,
    pub reason: String,
    pub revoked_at_ms: u64,
    pub custodian: PublicKey,
}

impl PermissionRevocationPayload {
    pub fn validate(&self) -> Result<()> {
        if self.version != RESEARCH_COMPUTE_VERSION {
            return Err(ResearchComputeRefusal::InvalidRevocation.into());
        }
        Digest::parse(self.permission_id.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        PublicKey::parse(self.custodian.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        validate_revocation_reason(&self.reason)?;
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        Ok(())
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(PERMISSION_REVOCATION_ID_DOMAIN, self)
    }
}

/// P-256 low-S signed cross-host data permission revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPermissionRevocation {
    pub payload: PermissionRevocationPayload,
    pub signature: Signature,
}

impl SignedPermissionRevocation {
    pub fn sign(payload: PermissionRevocationPayload, custodian_key: &SigningKey) -> Result<Self> {
        payload.validate()?;
        let signer = PublicKey::from_signing_key(custodian_key);
        if signer != payload.custodian {
            return Err(ResearchComputeRefusal::RevocationSignerMismatch.into());
        }
        let signature = sign_canonical(PERMISSION_REVOCATION_SIGN_DOMAIN, &payload, custodian_key)?;
        let signed = Self { payload, signature };
        bounded_json(&signed, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        Ok(signed)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RESEARCH_OBJECT_BYTES {
            return Err(ResearchComputeRefusal::InvalidRevocation.into());
        }
        let signed: Self =
            serde_json::from_slice(bytes).context(ResearchComputeRefusal::InvalidRevocation)?;
        signed.verify_signature_and_structure()?;
        Ok(signed)
    }

    pub fn revocation_id(&self) -> Result<Digest> {
        self.payload.id()
    }

    pub fn verify_signature_and_structure(&self) -> Result<()> {
        self.payload.validate()?;
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        verify_canonical(
            PERMISSION_REVOCATION_SIGN_DOMAIN,
            &self.payload,
            &self.payload.custodian,
            &self.signature,
        )
        .map_err(|err| err.context(ResearchComputeRefusal::InvalidRevocation))
    }

    pub fn verify(&self, expected_custodian: &PublicKey) -> Result<Digest> {
        PublicKey::parse(expected_custodian.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidRevocation))?;
        self.verify_signature_and_structure()?;
        if &self.payload.custodian != expected_custodian {
            return Err(ResearchComputeRefusal::RevocationSignerMismatch.into());
        }
        self.revocation_id()
    }
}

/// Point-in-time observation of device opt-in and optional capacity.
///
/// Foreground reserved units and held/draining units are deducted from
/// `available_optional_units` exactly once via `dispatchable_units()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityObservation {
    pub observed_at_ms: u64,
    pub max_age_ms: u64,
    pub foreground_reserved_units: u64,
    pub held_or_draining_units: u64,
    pub available_optional_units: u64,
    pub device_opt_in: bool,
}

impl CapacityObservation {
    /// Net optional capacity available for research dispatch after subtracting
    /// foreground reserved units and held/draining units exactly once.
    pub fn dispatchable_units(&self) -> u64 {
        let deducted = self
            .foreground_reserved_units
            .saturating_add(self.held_or_draining_units);
        self.available_optional_units.saturating_sub(deducted)
    }

    pub fn verify_fresh_and_sufficient(&self, now_ms: u64, requested_units: u64) -> Result<u64> {
        if !(1..=MAX_CAPACITY_OBSERVATION_AGE_MS).contains(&self.max_age_ms) {
            return Err(ResearchComputeRefusal::InvalidCapacityObservation.into());
        }
        if !self.device_opt_in {
            return Err(ResearchComputeRefusal::DeviceOptedOut.into());
        }
        if self.observed_at_ms > now_ms {
            return Err(ResearchComputeRefusal::StaleCapacityObservation.into());
        }
        if now_ms - self.observed_at_ms > self.max_age_ms {
            return Err(ResearchComputeRefusal::StaleCapacityObservation.into());
        }
        let dispatchable = self.dispatchable_units();
        if dispatchable < requested_units {
            return Err(ResearchComputeRefusal::InsufficientAvailableCapacity.into());
        }
        Ok(dispatchable)
    }
}

/// P-256 low-S signed capacity observation attested by a trusted telemetry authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCapacityObservation {
    pub version: u8,
    pub observation: CapacityObservation,
    pub attester: PublicKey,
    pub signature: Signature,
}

impl SignedCapacityObservation {
    fn signing_body(&self) -> (u8, &CapacityObservation, &PublicKey) {
        (self.version, &self.observation, &self.attester)
    }

    pub fn sign(observation: CapacityObservation, attester_key: &SigningKey) -> Result<Self> {
        if !(1..=MAX_CAPACITY_OBSERVATION_AGE_MS).contains(&observation.max_age_ms) {
            return Err(ResearchComputeRefusal::InvalidCapacityObservation.into());
        }
        let attester = PublicKey::from_signing_key(attester_key);
        let body = (RESEARCH_COMPUTE_VERSION, &observation, &attester);
        let signature = sign_canonical(CAPACITY_OBSERVATION_SIGN_DOMAIN, &body, attester_key)?;
        let signed = Self {
            version: RESEARCH_COMPUTE_VERSION,
            observation,
            attester,
            signature,
        };
        bounded_json(&signed, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidCapacityObservation))?;
        Ok(signed)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RESEARCH_OBJECT_BYTES {
            return Err(ResearchComputeRefusal::InvalidCapacityObservation.into());
        }
        let signed: Self = serde_json::from_slice(bytes)
            .context(ResearchComputeRefusal::InvalidCapacityObservation)?;
        signed.verify_signature_and_structure()?;
        Ok(signed)
    }

    pub fn verify_signature_and_structure(&self) -> Result<()> {
        if self.version != RESEARCH_COMPUTE_VERSION
            || !(1..=MAX_CAPACITY_OBSERVATION_AGE_MS).contains(&self.observation.max_age_ms)
        {
            return Err(ResearchComputeRefusal::InvalidCapacityObservation.into());
        }
        PublicKey::parse(self.attester.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidCapacityObservation))?;
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidCapacityObservation))?;
        verify_canonical(
            CAPACITY_OBSERVATION_SIGN_DOMAIN,
            &self.signing_body(),
            &self.attester,
            &self.signature,
        )
        .map_err(|err| err.context(ResearchComputeRefusal::InvalidCapacityObservation))
    }

    pub fn verify_trusted(
        &self,
        trusted_attesters: &BTreeSet<PublicKey>,
    ) -> Result<&CapacityObservation> {
        self.verify_signature_and_structure()?;
        if !trusted_attesters.contains(&self.attester) {
            return Err(ResearchComputeRefusal::UntrustedTelemetryAttester.into());
        }
        Ok(&self.observation)
    }
}

/// Exact specification of a bounded Foundation research compute job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchJobSpec {
    pub version: u8,
    pub mandate_id: Digest,
    pub data_permission_id: Digest,
    pub dataset_sha256: Digest,
    pub input_digest: Digest,
    pub requested_units: u64,
    pub worker: PublicKey,
    pub compatible_baseline: Digest,
}

impl ResearchJobSpec {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mandate_id: Digest,
        data_permission_id: Digest,
        dataset_sha256: Digest,
        input_digest: Digest,
        requested_units: u64,
        worker: PublicKey,
        compatible_baseline: Digest,
    ) -> Result<Self> {
        let spec = Self {
            version: RESEARCH_COMPUTE_VERSION,
            mandate_id,
            data_permission_id,
            dataset_sha256,
            input_digest,
            requested_units,
            worker,
            compatible_baseline,
        };
        spec.validate()?;
        Ok(spec)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != RESEARCH_COMPUTE_VERSION || self.requested_units == 0 {
            return Err(ResearchComputeRefusal::InvalidJobSpec.into());
        }
        Digest::parse(self.mandate_id.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidJobSpec))?;
        Digest::parse(self.data_permission_id.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidJobSpec))?;
        Digest::parse(self.dataset_sha256.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidJobSpec))?;
        Digest::parse(self.input_digest.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidJobSpec))?;
        Digest::parse(self.compatible_baseline.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidJobSpec))?;
        PublicKey::parse(self.worker.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidJobSpec))?;
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidJobSpec))?;
        Ok(())
    }

    pub fn job_id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(JOB_SPEC_DOMAIN, self)
    }
}

/// Worker-signed verifiable result for an exact `ResearchJobSpec`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiableResearchResult {
    pub version: u8,
    pub job_id: Digest,
    pub mandate_id: Digest,
    pub dataset_sha256: Digest,
    pub input_digest: Digest,
    pub output_digest: Digest,
    pub verification_proof_digest: Digest,
    pub completed_at_ms: u64,
    pub worker: PublicKey,
    pub signature: Signature,
}

impl VerifiableResearchResult {
    fn signing_body(
        &self,
    ) -> (
        u8,
        &Digest,
        &Digest,
        &Digest,
        &Digest,
        &Digest,
        &Digest,
        u64,
        &PublicKey,
    ) {
        (
            self.version,
            &self.job_id,
            &self.mandate_id,
            &self.dataset_sha256,
            &self.input_digest,
            &self.output_digest,
            &self.verification_proof_digest,
            self.completed_at_ms,
            &self.worker,
        )
    }

    pub fn sign(
        spec: &ResearchJobSpec,
        output_digest: Digest,
        verification_proof_digest: Digest,
        completed_at_ms: u64,
        worker_key: &SigningKey,
    ) -> Result<Self> {
        spec.validate()?;
        let worker = PublicKey::from_signing_key(worker_key);
        if worker != spec.worker {
            return Err(ResearchComputeRefusal::ResultWorkerMismatch.into());
        }
        Digest::parse(output_digest.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidResearchResult))?;
        Digest::parse(verification_proof_digest.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidResearchResult))?;
        let job_id = spec.job_id()?;
        let body = (
            RESEARCH_COMPUTE_VERSION,
            &job_id,
            &spec.mandate_id,
            &spec.dataset_sha256,
            &spec.input_digest,
            &output_digest,
            &verification_proof_digest,
            completed_at_ms,
            &worker,
        );
        let signature = sign_canonical(RESULT_SIGN_DOMAIN, &body, worker_key)?;
        let result = Self {
            version: RESEARCH_COMPUTE_VERSION,
            job_id,
            mandate_id: spec.mandate_id.clone(),
            dataset_sha256: spec.dataset_sha256.clone(),
            input_digest: spec.input_digest.clone(),
            output_digest,
            verification_proof_digest,
            completed_at_ms,
            worker,
            signature,
        };
        bounded_json(&result, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidResearchResult))?;
        Ok(result)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RESEARCH_OBJECT_BYTES {
            return Err(ResearchComputeRefusal::InvalidResearchResult.into());
        }
        let result: Self =
            serde_json::from_slice(bytes).context(ResearchComputeRefusal::InvalidResearchResult)?;
        if result.version != RESEARCH_COMPUTE_VERSION {
            return Err(ResearchComputeRefusal::InvalidResearchResult.into());
        }
        bounded_json(&result, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidResearchResult))?;
        verify_canonical(
            RESULT_SIGN_DOMAIN,
            &result.signing_body(),
            &result.worker,
            &result.signature,
        )
        .map_err(|err| err.context(ResearchComputeRefusal::InvalidResearchResult))?;
        Ok(result)
    }

    pub fn result_id(&self) -> Result<Digest> {
        if self.version != RESEARCH_COMPUTE_VERSION {
            return Err(ResearchComputeRefusal::InvalidResearchResult.into());
        }
        object_id(RESULT_ID_DOMAIN, self)
    }

    /// Cryptographically verifies that this result binds the exact job spec,
    /// worker key, mandate, dataset, input digest, and non-future completion time.
    pub fn verify_against(&self, spec: &ResearchJobSpec, now_ms: u64) -> Result<Digest> {
        spec.validate()?;
        if self.version != RESEARCH_COMPUTE_VERSION {
            return Err(ResearchComputeRefusal::InvalidResearchResult.into());
        }
        bounded_json(self, MAX_RESEARCH_OBJECT_BYTES)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidResearchResult))?;
        Digest::parse(self.output_digest.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidResearchResult))?;
        Digest::parse(self.verification_proof_digest.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidResearchResult))?;
        if self.completed_at_ms > now_ms {
            return Err(ResearchComputeRefusal::InvalidResearchResult.into());
        }
        let expected_job_id = spec.job_id()?;
        if self.job_id != expected_job_id {
            return Err(ResearchComputeRefusal::ResultJobMismatch.into());
        }
        if self.worker != spec.worker {
            return Err(ResearchComputeRefusal::ResultWorkerMismatch.into());
        }
        if self.mandate_id != spec.mandate_id
            || self.dataset_sha256 != spec.dataset_sha256
            || self.input_digest != spec.input_digest
        {
            return Err(ResearchComputeRefusal::ResultBindingMismatch.into());
        }
        verify_canonical(
            RESULT_SIGN_DOMAIN,
            &self.signing_body(),
            &self.worker,
            &self.signature,
        )
        .map_err(|err| err.context(ResearchComputeRefusal::InvalidResearchResult))?;
        self.result_id()
    }
}

/// Lifecycle state of a tracked research compute job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobState {
    AuthorizedHeld,
    Settled,
    StoppedAndRolledBack,
}

/// Audited reason for emergency-stopping and rolling back an authorized held job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StopReason {
    OperatorEmergencyStop,
    RegressionDetected,
    MandateExpired,
    MandateRevoked,
    ConsentWithdrawn,
    DataPermissionRevoked,
}

/// Full audited lifecycle record persisted for each authorized research job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRecord {
    pub job_id: Digest,
    pub authority_scope: AuthorityScope,
    pub mandate_label: String,
    pub institution: PublicKey,
    pub cap_policy: FoundationCapPolicy,
    pub denominator_snapshot: DenominatorSnapshot,
    pub denominator_ceiling_units: u64,
    pub mandate_expires_at_ms: u64,
    pub mandate_revocation_epoch: u64,
    pub data_permission_expires_at_ms: u64,
    pub spec: ResearchJobSpec,
    pub state: JobState,
    pub authorized_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_id: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_proof_digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<StopReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_to_baseline: Option<Digest>,
}

/// Canonical durable state tracked by `ResearchComputeLedger`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchComputeLedgerState {
    pub version: u8,
    pub authority_scope: AuthorityScope,
    pub min_revocation_epoch: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub min_mandate_revocation_epochs: BTreeMap<PublicKey, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub min_permission_revocation_epochs: BTreeMap<PublicKey, u64>,
    #[serde(default)]
    pub high_water_ms: u64,
    pub active_holds_units: u64,
    pub settled_units: u64,
    pub jobs: BTreeMap<Digest, JobRecord>,
    pub revoked_mandates: BTreeSet<Digest>,
    pub revoked_permissions: BTreeSet<Digest>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signed_mandate_revocations: BTreeMap<Digest, SignedMandateRevocation>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signed_permission_revocations: BTreeMap<Digest, SignedPermissionRevocation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedLedgerFile {
    state: ResearchComputeLedgerState,
    canonical_sha256: Digest,
}

/// Read-only audit summary emitted after verifying a `ResearchComputeLedger`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerAuditSummary {
    pub version: u8,
    pub authority_scope: AuthorityScope,
    pub is_disposable_fixture: bool,
    pub min_revocation_epoch: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub min_mandate_revocation_epochs: BTreeMap<PublicKey, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub min_permission_revocation_epochs: BTreeMap<PublicKey, u64>,
    pub high_water_ms: u64,
    pub active_holds_units: u64,
    pub settled_units: u64,
    pub total_jobs: usize,
    pub held_jobs: usize,
    pub settled_jobs: usize,
    pub stopped_and_rolled_back_jobs: usize,
    pub revoked_mandates: usize,
    pub revoked_permissions: usize,
    pub ghost_holds_units: u64,
    pub canonical_sha256: Digest,
}

/// Durable owner-private ledger (`0600` JSON inside `0700` directory) governing
/// Foundation Research Compute holds, single-execution settlement, and emergency
/// stop/rollback with cold-reopen integrity verification.
#[derive(Clone, Debug)]
pub struct ResearchComputeLedger {
    path: PathBuf,
    state: ResearchComputeLedgerState,
    canonical_sha256: Digest,
    retained_file_id: Option<(u64, u64)>,
    retained_digest: [u8; 32],
}

impl ResearchComputeLedger {
    /// Creates a new ledger explicitly scoped to `AuthorityScope::DisposableFixture`.
    /// Never overwrites an existing file.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        Self::create_with_authority_scope(path, AuthorityScope::DisposableFixture)
    }

    /// Creates a new ledger with an explicit `AuthorityScope`.
    /// Never overwrites an existing file.
    pub fn create_with_authority_scope(
        path: impl AsRef<Path>,
        authority_scope: AuthorityScope,
    ) -> Result<Self> {
        let (normalized, parent) = validate_ledger_path(path.as_ref())?;
        ensure_private_parent_dir(&parent, true)?;
        let state = ResearchComputeLedgerState {
            version: RESEARCH_COMPUTE_VERSION,
            authority_scope,
            min_revocation_epoch: 0,
            min_mandate_revocation_epochs: BTreeMap::new(),
            min_permission_revocation_epochs: BTreeMap::new(),
            high_water_ms: 0,
            active_holds_units: 0,
            settled_units: 0,
            jobs: BTreeMap::new(),
            revoked_mandates: BTreeSet::new(),
            revoked_permissions: BTreeSet::new(),
            signed_mandate_revocations: BTreeMap::new(),
            signed_permission_revocations: BTreeMap::new(),
        };
        let (canonical_sha256, retained_file_id, retained_digest) =
            persist_state(&normalized, &parent, &state, None, true)?;
        Ok(Self {
            path: normalized,
            state,
            canonical_sha256,
            retained_file_id,
            retained_digest,
        })
    }

    /// Cold-reopens an existing ledger, verifying `0700` parent / `0600` regular file
    /// permissions, exact canonical JSON encoding, domain-separated integrity SHA-256,
    /// every job record invariant, and zero ghost holds.
    pub fn open_and_verify(path: impl AsRef<Path>) -> Result<Self> {
        let (normalized, parent) = validate_ledger_path(path.as_ref())?;
        let held_parent = ensure_private_parent_dir(&parent, false)?;
        let (raw_bytes, retained_file_id) =
            read_private_ledger_file_in_dir(&normalized, &held_parent)?;
        let retained_digest = sha256_bytes(&raw_bytes);
        let persisted: PersistedLedgerFile = serde_json::from_slice(&raw_bytes)
            .context(ResearchComputeRefusal::LedgerIntegrityFailed)?;
        let canonical_bytes = serde_json::to_vec(&persisted)
            .context(ResearchComputeRefusal::LedgerIntegrityFailed)?;
        if canonical_bytes != raw_bytes {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerIntegrityFailed,
                "Ledger bytes deviate from exact canonical JSON encoding",
            ));
        }
        verify_ledger_invariants(&persisted.state)?;
        let expected_sha256 = compute_ledger_digest(&persisted.state)?;
        if persisted.canonical_sha256 != expected_sha256 {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerIntegrityFailed,
                "Ledger canonical SHA-256 digest mismatch",
            ));
        }
        Ok(Self {
            path: normalized,
            state: persisted.state,
            canonical_sha256: expected_sha256,
            retained_file_id,
            retained_digest,
        })
    }

    /// Opens and verifies an existing ledger, or creates a fresh `DisposableFixture`
    /// ledger if no file exists at `path`.
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self> {
        let (normalized, _) = validate_ledger_path(path.as_ref())?;
        match fs::symlink_metadata(&normalized) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::create(normalized),
            Ok(_) => Self::open_and_verify(normalized),
            Err(error) => {
                Err(anyhow::Error::from(error).context(ResearchComputeRefusal::LedgerStorageError))
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn authority_scope(&self) -> AuthorityScope {
        self.state.authority_scope
    }

    pub fn min_revocation_epoch(&self) -> u64 {
        self.state.min_revocation_epoch
    }

    pub fn min_mandate_revocation_epoch(&self, institution: &PublicKey) -> u64 {
        self.state.min_revocation_epoch.max(
            self.state
                .min_mandate_revocation_epochs
                .get(institution)
                .copied()
                .unwrap_or(0),
        )
    }

    pub fn min_permission_revocation_epoch(&self, custodian: &PublicKey) -> u64 {
        self.state
            .min_permission_revocation_epochs
            .get(custodian)
            .copied()
            .unwrap_or(0)
    }

    pub fn min_mandate_revocation_epochs(&self) -> &BTreeMap<PublicKey, u64> {
        &self.state.min_mandate_revocation_epochs
    }

    pub fn min_permission_revocation_epochs(&self) -> &BTreeMap<PublicKey, u64> {
        &self.state.min_permission_revocation_epochs
    }

    pub fn high_water_ms(&self) -> u64 {
        self.state.high_water_ms
    }

    pub fn active_holds_units(&self) -> u64 {
        self.state.active_holds_units
    }

    pub fn settled_units(&self) -> u64 {
        self.state.settled_units
    }

    pub fn committed_units(&self) -> Result<u64> {
        self.state
            .settled_units
            .checked_add(self.state.active_holds_units)
            .ok_or_else(|| ResearchComputeRefusal::LedgerIntegrityFailed.into())
    }

    pub fn jobs(&self) -> &BTreeMap<Digest, JobRecord> {
        &self.state.jobs
    }

    pub fn job(&self, job_id: &Digest) -> Option<&JobRecord> {
        self.state.jobs.get(job_id)
    }

    pub fn revoked_mandates(&self) -> &BTreeSet<Digest> {
        &self.state.revoked_mandates
    }

    pub fn revoked_permissions(&self) -> &BTreeSet<Digest> {
        &self.state.revoked_permissions
    }

    pub fn signed_mandate_revocations(&self) -> &BTreeMap<Digest, SignedMandateRevocation> {
        &self.state.signed_mandate_revocations
    }

    pub fn signed_permission_revocations(&self) -> &BTreeMap<Digest, SignedPermissionRevocation> {
        &self.state.signed_permission_revocations
    }

    pub fn state(&self) -> &ResearchComputeLedgerState {
        &self.state
    }

    pub fn canonical_sha256(&self) -> &Digest {
        &self.canonical_sha256
    }

    pub fn audit_summary(&self) -> Result<LedgerAuditSummary> {
        let verified_holds = verify_ledger_invariants(&self.state)?;
        let ghost_holds_units = self.state.active_holds_units.abs_diff(verified_holds);
        let mut held_jobs = 0usize;
        let mut settled_jobs = 0usize;
        let mut stopped_and_rolled_back_jobs = 0usize;
        for record in self.state.jobs.values() {
            match record.state {
                JobState::AuthorizedHeld => held_jobs += 1,
                JobState::Settled => settled_jobs += 1,
                JobState::StoppedAndRolledBack => stopped_and_rolled_back_jobs += 1,
            }
        }
        Ok(LedgerAuditSummary {
            version: self.state.version,
            authority_scope: self.state.authority_scope,
            is_disposable_fixture: self.state.authority_scope.is_disposable_fixture(),
            min_revocation_epoch: self.state.min_revocation_epoch,
            min_mandate_revocation_epochs: self.state.min_mandate_revocation_epochs.clone(),
            min_permission_revocation_epochs: self.state.min_permission_revocation_epochs.clone(),
            high_water_ms: self.state.high_water_ms,
            active_holds_units: self.state.active_holds_units,
            settled_units: self.state.settled_units,
            total_jobs: self.state.jobs.len(),
            held_jobs,
            settled_jobs,
            stopped_and_rolled_back_jobs,
            revoked_mandates: self.state.revoked_mandates.len(),
            revoked_permissions: self.state.revoked_permissions.len(),
            ghost_holds_units,
            canonical_sha256: self.canonical_sha256.clone(),
        })
    }

    /// Monotonically advances the ledger's minimum accepted mandate `revocation_epoch`.
    pub fn advance_revocation_epoch(&mut self, min_revocation_epoch: u64) -> Result<()> {
        ensure!(
            min_revocation_epoch >= self.state.min_revocation_epoch,
            "Minimum revocation epoch cannot regress"
        );
        let mut next = self.state.clone();
        next.min_revocation_epoch = min_revocation_epoch;
        self.commit(next)
    }

    /// Durably revokes an institutional mandate ID, blocking future authorization
    /// and blocking settlement of any still-held job under that mandate.
    pub fn revoke_mandate(&mut self, mandate_id: Digest) -> Result<()> {
        Digest::parse(mandate_id.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidMandate))?;
        let mut next = self.state.clone();
        if !next.revoked_mandates.contains(&mandate_id) {
            ensure!(
                next.revoked_mandates.len() < MAX_REVOCATIONS,
                "Revoked mandates table reached capacity"
            );
            next.revoked_mandates.insert(mandate_id);
        }
        self.commit(next)
    }

    /// Durably revokes a data permission ID, blocking future authorization and
    /// blocking settlement of any still-held job relying on that permission.
    pub fn revoke_data_permission(&mut self, permission_id: Digest) -> Result<()> {
        Digest::parse(permission_id.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::InvalidDataPermission))?;
        let mut next = self.state.clone();
        if !next.revoked_permissions.contains(&permission_id) {
            ensure!(
                next.revoked_permissions.len() < MAX_REVOCATIONS,
                "Revoked permissions table reached capacity"
            );
            next.revoked_permissions.insert(permission_id);
        }
        self.commit(next)
    }

    /// Verifies a self-authenticating cross-host institutional mandate revocation
    /// against `expected_institution`, validates local monotonic `now_ms`, bounds
    /// forward clock skew to `MAX_CLOCK_SKEW_MS` (allowing genuine delayed cross-host
    /// revocations below `high_water_ms`), enforces per-institution monotonic mandate
    /// revocation epochs, and durably records the revocation so all subsequent
    /// authorizations and settlements referencing that mandate fail closed across reopen.
    pub fn apply_signed_mandate_revocation(
        &mut self,
        rev: &SignedMandateRevocation,
        expected_institution: &PublicKey,
        now_ms: u64,
    ) -> Result<Digest> {
        let revocation_id = rev.verify(expected_institution)?;
        if self.state.jobs.values().any(|job| {
            job.spec.mandate_id == rev.payload.mandate_id
                && &job.institution != expected_institution
        }) {
            return Err(ResearchComputeRefusal::RevocationSignerMismatch.into());
        }
        if self
            .state
            .signed_mandate_revocations
            .get(&rev.payload.mandate_id)
            .is_some_and(|existing| &existing.payload.institution != expected_institution)
        {
            return Err(ResearchComputeRefusal::RevocationSignerMismatch.into());
        }
        if now_ms < self.state.high_water_ms {
            return Err(ResearchComputeRefusal::ClockRollback.into());
        }
        if rev.payload.revoked_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return Err(ResearchComputeRefusal::InvalidRevocation.into());
        }
        let current_epoch = self.min_mandate_revocation_epoch(expected_institution);
        if rev.payload.revocation_epoch < current_epoch {
            return Err(ResearchComputeRefusal::RevocationEpochRollback.into());
        }

        let mut next = self.state.clone();
        if !next.revoked_mandates.contains(&rev.payload.mandate_id) {
            ensure!(
                next.revoked_mandates.len() < MAX_REVOCATIONS,
                "Revoked mandates table reached capacity"
            );
            next.revoked_mandates.insert(rev.payload.mandate_id.clone());
        }
        if !next
            .signed_mandate_revocations
            .contains_key(&rev.payload.mandate_id)
        {
            ensure!(
                next.signed_mandate_revocations.len() < MAX_REVOCATIONS,
                "Signed mandate revocations table reached capacity"
            );
        }
        if !next
            .min_mandate_revocation_epochs
            .contains_key(expected_institution)
        {
            ensure!(
                next.min_mandate_revocation_epochs.len() < MAX_REVOCATIONS,
                "Institution mandate revocation epochs table reached capacity"
            );
        }
        next.signed_mandate_revocations
            .insert(rev.payload.mandate_id.clone(), rev.clone());
        next.min_mandate_revocation_epochs
            .insert(expected_institution.clone(), rev.payload.revocation_epoch);
        next.high_water_ms = next.high_water_ms.max(now_ms);
        self.commit(next)?;
        Ok(revocation_id)
    }

    /// Verifies a self-authenticating cross-host data custodian permission revocation
    /// against `expected_custodian`, validates local monotonic `now_ms`, bounds
    /// forward clock skew to `MAX_CLOCK_SKEW_MS` (allowing genuine delayed cross-host
    /// revocations below `high_water_ms`), enforces per-custodian monotonic permission
    /// revocation epochs isolated from institutional mandate epochs, and durably records
    /// the revocation so all subsequent authorizations and settlements fail closed.
    pub fn apply_signed_permission_revocation(
        &mut self,
        rev: &SignedPermissionRevocation,
        expected_custodian: &PublicKey,
        now_ms: u64,
    ) -> Result<Digest> {
        let revocation_id = rev.verify(expected_custodian)?;
        if self
            .state
            .signed_permission_revocations
            .get(&rev.payload.permission_id)
            .is_some_and(|existing| &existing.payload.custodian != expected_custodian)
        {
            return Err(ResearchComputeRefusal::RevocationSignerMismatch.into());
        }
        if now_ms < self.state.high_water_ms {
            return Err(ResearchComputeRefusal::ClockRollback.into());
        }
        if rev.payload.revoked_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return Err(ResearchComputeRefusal::InvalidRevocation.into());
        }
        let current_epoch = self.min_permission_revocation_epoch(expected_custodian);
        if rev.payload.revocation_epoch < current_epoch {
            return Err(ResearchComputeRefusal::RevocationEpochRollback.into());
        }

        let mut next = self.state.clone();
        if !next
            .revoked_permissions
            .contains(&rev.payload.permission_id)
        {
            ensure!(
                next.revoked_permissions.len() < MAX_REVOCATIONS,
                "Revoked permissions table reached capacity"
            );
            next.revoked_permissions
                .insert(rev.payload.permission_id.clone());
        }
        if !next
            .signed_permission_revocations
            .contains_key(&rev.payload.permission_id)
        {
            ensure!(
                next.signed_permission_revocations.len() < MAX_REVOCATIONS,
                "Signed permission revocations table reached capacity"
            );
        }
        if !next
            .min_permission_revocation_epochs
            .contains_key(expected_custodian)
        {
            ensure!(
                next.min_permission_revocation_epochs.len() < MAX_REVOCATIONS,
                "Custodian permission revocation epochs table reached capacity"
            );
        }
        next.signed_permission_revocations
            .insert(rev.payload.permission_id.clone(), rev.clone());
        next.min_permission_revocation_epochs
            .insert(expected_custodian.clone(), rev.payload.revocation_epoch);
        next.high_water_ms = next.high_water_ms.max(now_ms);
        self.commit(next)?;
        Ok(revocation_id)
    }

    /// Verifies the signed mandate, signed data permission, pre-decision and
    /// separate post-decision fresh capacity observations, and strict `<= 5%`
    /// denominator ceiling, then atomically persists an `AuthorizedHeld` job hold.
    ///
    /// Live production ledgers (`AuthorityScope::LiveProductionMandate`) refuse
    /// unsigned telemetry here and MUST use `authorize_and_hold_authenticated`.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_hold(
        &mut self,
        mandate: &SignedInstitutionalMandate,
        permission: &SignedDataPermission,
        spec: &ResearchJobSpec,
        denominator: &DenominatorSnapshot,
        pre_decision: &CapacityObservation,
        post_decision: &CapacityObservation,
        now_ms: u64,
    ) -> Result<JobRecord> {
        if now_ms < self.state.high_water_ms {
            return Err(ResearchComputeRefusal::ClockRollback.into());
        }
        // 1. Verify signed institutional mandate (rejects fundamental change, bad cap, expiry).
        let mandate_id = mandate.verify(now_ms)?;
        if mandate.claims.authority_scope != self.state.authority_scope {
            return Err(ResearchComputeRefusal::AuthorityScopeMismatch.into());
        }
        if self.state.authority_scope.is_live_production() {
            return Err(ResearchComputeRefusal::UntrustedTelemetryAttester.into());
        }
        self.authorize_and_hold_verified(
            mandate,
            mandate_id,
            permission,
            spec,
            denominator,
            pre_decision,
            post_decision,
            now_ms,
        )
    }

    /// Verifies the signed mandate, signed data permission, trusted P-256 low-S
    /// signed denominator snapshot, trusted P-256 low-S signed pre- and post-decision
    /// capacity observations, cross-consistency bounds, and strict `<= 5%`
    /// denominator ceiling, then atomically persists an `AuthorizedHeld` job hold.
    ///
    /// Required for `AuthorityScope::LiveProductionMandate` ledgers and supported
    /// for `AuthorityScope::DisposableFixture` ledgers as well.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_hold_authenticated(
        &mut self,
        mandate: &SignedInstitutionalMandate,
        permission: &SignedDataPermission,
        spec: &ResearchJobSpec,
        denominator: &SignedDenominatorSnapshot,
        pre_decision: &SignedCapacityObservation,
        post_decision: &SignedCapacityObservation,
        trusted_attesters: &BTreeSet<PublicKey>,
        now_ms: u64,
    ) -> Result<JobRecord> {
        if now_ms < self.state.high_water_ms {
            return Err(ResearchComputeRefusal::ClockRollback.into());
        }
        if trusted_attesters.is_empty() {
            return Err(ResearchComputeRefusal::UntrustedTelemetryAttester.into());
        }
        for attester in trusted_attesters {
            PublicKey::parse(attester.as_str()).map_err(|_| {
                anyhow::Error::from(ResearchComputeRefusal::UntrustedTelemetryAttester)
            })?;
        }
        let mandate_id = mandate.verify(now_ms)?;
        if mandate.claims.authority_scope != self.state.authority_scope {
            return Err(ResearchComputeRefusal::AuthorityScopeMismatch.into());
        }
        let verified_denominator = denominator.verify_trusted(trusted_attesters, now_ms)?;
        let verified_pre = pre_decision.verify_trusted(trusted_attesters)?;
        let verified_post = post_decision.verify_trusted(trusted_attesters)?;
        // Security fix (Audit Model B): enforce strict pairwise separation of duties
        // across Foundation institution, Data Steward custodian, Compute worker, and
        // telemetry attesters so a single P-256 key cannot self-authorize all 4 roles.
        let inst = &mandate.claims.institution;
        let cust = &permission.claims.custodian;
        let work = &spec.worker;
        if inst == cust
            || inst == work
            || cust == work
            || trusted_attesters.contains(inst)
            || trusted_attesters.contains(cust)
            || trusted_attesters.contains(work)
        {
            return Err(ResearchComputeRefusal::InvalidJobSpec.into());
        }
        self.authorize_and_hold_verified(
            mandate,
            mandate_id,
            permission,
            spec,
            verified_denominator,
            verified_pre,
            verified_post,
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_and_hold_verified(
        &mut self,
        mandate: &SignedInstitutionalMandate,
        mandate_id: Digest,
        permission: &SignedDataPermission,
        spec: &ResearchJobSpec,
        denominator: &DenominatorSnapshot,
        pre_decision: &CapacityObservation,
        post_decision: &CapacityObservation,
        now_ms: u64,
    ) -> Result<JobRecord> {
        if mandate.claims.revocation_epoch
            < self.min_mandate_revocation_epoch(&mandate.claims.institution)
            || self.state.revoked_mandates.contains(&mandate_id)
        {
            return Err(ResearchComputeRefusal::MandateRevoked.into());
        }

        // 2. Verify job specification bindings and mandate per-job unit cap.
        spec.validate()?;
        let job_id = spec.job_id()?;
        if spec.mandate_id != mandate_id {
            return Err(ResearchComputeRefusal::InvalidJobSpec.into());
        }
        if spec.requested_units > mandate.claims.max_job_units {
            return Err(ResearchComputeRefusal::JobUnitsExceedMandateLimit.into());
        }
        if self.state.jobs.contains_key(&job_id) {
            return Err(ResearchComputeRefusal::DuplicateJobId.into());
        }
        ensure!(
            self.state.jobs.len() < MAX_LEDGER_JOBS,
            "Research compute ledger job capacity reached"
        );

        // 3. Verify signed data custodian permission matches institution and dataset.
        let permission_id =
            permission.verify(&mandate.claims.institution, &spec.dataset_sha256, now_ms)?;
        if spec.data_permission_id != permission_id {
            return Err(ResearchComputeRefusal::InvalidJobSpec.into());
        }
        if self.state.revoked_permissions.contains(&permission_id) {
            return Err(ResearchComputeRefusal::DataPermissionRevoked.into());
        }

        // 4. Validate denominator internal bounds and ledger active-hold consistency.
        denominator.validate()?;
        if denominator.held_optional_units < self.state.active_holds_units {
            return Err(ResearchComputeRefusal::InvalidDenominatorSnapshot.into());
        }

        // 5. Verify fresh pre-decision observation AND separate fresh post-decision observation,
        // including bounded max_age_ms and cross-consistency with denominator and active holds.
        pre_decision.verify_fresh_and_sufficient(now_ms, spec.requested_units)?;
        if pre_decision.available_optional_units > denominator.eligible_offered_units
            || pre_decision.held_or_draining_units < self.state.active_holds_units
        {
            return Err(ResearchComputeRefusal::InvalidCapacityObservation.into());
        }
        if !(1..=MAX_CAPACITY_OBSERVATION_AGE_MS).contains(&post_decision.max_age_ms) {
            return Err(ResearchComputeRefusal::InvalidCapacityObservation.into());
        }
        if !post_decision.device_opt_in {
            return Err(ResearchComputeRefusal::DeviceOptedOut.into());
        }
        if post_decision.observed_at_ms <= pre_decision.observed_at_ms
            || post_decision.observed_at_ms > now_ms
            || now_ms - post_decision.observed_at_ms > post_decision.max_age_ms
        {
            return Err(ResearchComputeRefusal::StaleCapacityObservation.into());
        }
        if post_decision.available_optional_units > denominator.eligible_offered_units
            || post_decision.held_or_draining_units < self.state.active_holds_units
        {
            return Err(ResearchComputeRefusal::InvalidCapacityObservation.into());
        }
        if post_decision.dispatchable_units() < spec.requested_units {
            return Err(ResearchComputeRefusal::PostDecisionCapacityRegressed.into());
        }

        // 6. Enforce strict <= 5% denominator ceiling across prior settled + active holds + request.
        let ceiling_units = mandate.claims.cap_policy.ceiling_units(denominator)?;
        let prior_committed = self
            .state
            .settled_units
            .checked_add(self.state.active_holds_units)
            .ok_or(ResearchComputeRefusal::DenominatorCapExceeded)?;
        let projected_total = prior_committed
            .checked_add(spec.requested_units)
            .ok_or(ResearchComputeRefusal::DenominatorCapExceeded)?;
        if projected_total > ceiling_units {
            return Err(ResearchComputeRefusal::DenominatorCapExceeded.into());
        }

        // 7. Atomically stage and persist the new AuthorizedHeld job record.
        let record = JobRecord {
            job_id: job_id.clone(),
            authority_scope: mandate.claims.authority_scope,
            mandate_label: mandate.claims.mandate_label.clone(),
            institution: mandate.claims.institution.clone(),
            cap_policy: mandate.claims.cap_policy,
            denominator_snapshot: *denominator,
            denominator_ceiling_units: ceiling_units,
            mandate_expires_at_ms: mandate.claims.expires_at_ms,
            mandate_revocation_epoch: mandate.claims.revocation_epoch,
            data_permission_expires_at_ms: permission.claims.expires_at_ms,
            spec: spec.clone(),
            state: JobState::AuthorizedHeld,
            authorized_at_ms: now_ms,
            settled_at_ms: None,
            result_id: None,
            output_digest: None,
            verification_proof_digest: None,
            stopped_at_ms: None,
            stop_reason: None,
            rolled_back_to_baseline: None,
        };

        let mut next = self.state.clone();
        next.high_water_ms = next.high_water_ms.max(now_ms);
        next.active_holds_units = next
            .active_holds_units
            .checked_add(spec.requested_units)
            .ok_or(ResearchComputeRefusal::LedgerIntegrityFailed)?;
        next.jobs.insert(job_id, record.clone());
        self.commit(next)?;
        Ok(record)
    }

    /// Verifies a worker-signed `VerifiableResearchResult` against the exact
    /// authorized job spec and settles the hold into `settled_units` exactly once.
    /// Duplicate settlement, rolled-back jobs, and revoked/expired authorities fail closed.
    pub fn settle_verified_result(
        &mut self,
        job_id: &Digest,
        result: &VerifiableResearchResult,
        now_ms: u64,
    ) -> Result<JobRecord> {
        if now_ms < self.state.high_water_ms {
            return Err(ResearchComputeRefusal::ClockRollback.into());
        }
        let job = self
            .state
            .jobs
            .get(job_id)
            .ok_or(ResearchComputeRefusal::JobNotFound)?;

        match job.state {
            JobState::Settled => return Err(ResearchComputeRefusal::JobAlreadySettled.into()),
            JobState::StoppedAndRolledBack => {
                return Err(ResearchComputeRefusal::JobStoppedAndRolledBack.into());
            }
            JobState::AuthorizedHeld => {}
        }

        if job.mandate_revocation_epoch < self.min_mandate_revocation_epoch(&job.institution)
            || self.state.revoked_mandates.contains(&job.spec.mandate_id)
        {
            return Err(ResearchComputeRefusal::MandateRevoked.into());
        }
        if self
            .state
            .revoked_permissions
            .contains(&job.spec.data_permission_id)
        {
            return Err(ResearchComputeRefusal::DataPermissionRevoked.into());
        }
        if now_ms >= job.mandate_expires_at_ms
            || result.completed_at_ms >= job.mandate_expires_at_ms
        {
            return Err(ResearchComputeRefusal::MandateExpired.into());
        }
        if now_ms >= job.data_permission_expires_at_ms
            || result.completed_at_ms >= job.data_permission_expires_at_ms
        {
            return Err(ResearchComputeRefusal::DataPermissionExpired.into());
        }
        if now_ms < job.authorized_at_ms || result.completed_at_ms < job.authorized_at_ms {
            return Err(ResearchComputeRefusal::InvalidResearchResult.into());
        }

        let result_id = result.verify_against(&job.spec, now_ms)?;

        let mut next = self.state.clone();
        next.high_water_ms = next.high_water_ms.max(now_ms);
        next.active_holds_units = next
            .active_holds_units
            .checked_sub(job.spec.requested_units)
            .ok_or(ResearchComputeRefusal::LedgerIntegrityFailed)?;
        next.settled_units = next
            .settled_units
            .checked_add(job.spec.requested_units)
            .ok_or(ResearchComputeRefusal::LedgerIntegrityFailed)?;
        let updated = next
            .jobs
            .get_mut(job_id)
            .ok_or(ResearchComputeRefusal::JobNotFound)?;
        updated.state = JobState::Settled;
        updated.settled_at_ms = Some(now_ms);
        updated.result_id = Some(result_id);
        updated.output_digest = Some(result.output_digest.clone());
        updated.verification_proof_digest = Some(result.verification_proof_digest.clone());
        let record = updated.clone();
        self.commit(next)?;
        Ok(record)
    }

    /// Emergency-stops an `AuthorizedHeld` job, releases its pending hold back to
    /// zero, records `StoppedAndRolledBack` with `reason`, `now_ms`, and the job's
    /// pinned `compatible_baseline`, and blocks any later settlement or adoption.
    pub fn emergency_stop_and_rollback(
        &mut self,
        job_id: &Digest,
        reason: StopReason,
        now_ms: u64,
    ) -> Result<JobRecord> {
        if now_ms < self.state.high_water_ms {
            return Err(ResearchComputeRefusal::ClockRollback.into());
        }
        let job = self
            .state
            .jobs
            .get(job_id)
            .ok_or(ResearchComputeRefusal::JobNotFound)?;

        match job.state {
            JobState::Settled => {
                return Err(ResearchComputeRefusal::CannotRollbackSettledJob.into());
            }
            JobState::StoppedAndRolledBack => {
                return Err(ResearchComputeRefusal::JobStoppedAndRolledBack.into());
            }
            JobState::AuthorizedHeld => {}
        }

        if now_ms < job.authorized_at_ms {
            return Err(ResearchComputeRefusal::InvalidResearchResult.into());
        }

        let mut next = self.state.clone();
        next.high_water_ms = next.high_water_ms.max(now_ms);
        next.active_holds_units = next
            .active_holds_units
            .checked_sub(job.spec.requested_units)
            .ok_or(ResearchComputeRefusal::LedgerIntegrityFailed)?;
        let updated = next
            .jobs
            .get_mut(job_id)
            .ok_or(ResearchComputeRefusal::JobNotFound)?;
        updated.state = JobState::StoppedAndRolledBack;
        updated.stopped_at_ms = Some(now_ms);
        updated.stop_reason = Some(reason);
        updated.rolled_back_to_baseline = Some(updated.spec.compatible_baseline.clone());
        let record = updated.clone();
        self.commit(next)?;
        Ok(record)
    }

    fn commit(&mut self, next: ResearchComputeLedgerState) -> Result<()> {
        let parent = self
            .path
            .parent()
            .context("Research compute ledger parent directory required")?;
        let (next_sha256, new_file_id, new_digest) = persist_state(
            &self.path,
            parent,
            &next,
            Some((self.retained_file_id, self.retained_digest)),
            false,
        )?;
        self.state = next;
        self.canonical_sha256 = next_sha256;
        self.retained_file_id = new_file_id;
        self.retained_digest = new_digest;
        Ok(())
    }
}

fn refusal_with_detail(refusal: ResearchComputeRefusal, detail: &'static str) -> anyhow::Error {
    anyhow::Error::msg(detail).context(refusal)
}

fn bounded_json<T: Serialize>(value: &T, max_bytes: usize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= max_bytes,
        "Research compute object exceeds {max_bytes} byte limit"
    );
    Ok(bytes)
}

fn canonical_domain_bytes<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>> {
    let payload = bounded_json(value, MAX_RESEARCH_OBJECT_BYTES)?;
    let mut message = Vec::with_capacity(domain.len() + 1 + payload.len());
    message.extend_from_slice(domain.as_bytes());
    message.push(0);
    message.extend_from_slice(&payload);
    Ok(message)
}

fn object_id<T: Serialize>(domain: &str, value: &T) -> Result<Digest> {
    Ok(Digest::hash(canonical_domain_bytes(domain, value)?))
}

fn sign_canonical<T: Serialize>(domain: &str, value: &T, key: &SigningKey) -> Result<Signature> {
    let message = canonical_domain_bytes(domain, value)?;
    let signature: EcdsaSignature = key.sign(&message);
    let signature = signature.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

fn verify_canonical<T: Serialize>(
    domain: &str,
    value: &T,
    key: &PublicKey,
    signature: &Signature,
) -> Result<()> {
    let verifying_key = key.canonical_verifying_key()?;
    let ecdsa_signature = signature.canonical_ecdsa_signature()?;
    let message = canonical_domain_bytes(domain, value)?;
    verify_fresh_p256(&verifying_key, &ecdsa_signature, &message)
        .context("Invalid research compute P-256 signature")
}

fn compute_ledger_digest(state: &ResearchComputeLedgerState) -> Result<Digest> {
    let payload = bounded_json(state, MAX_RESEARCH_LEDGER_BYTES)
        .map_err(|err| err.context(ResearchComputeRefusal::LedgerIntegrityFailed))?;
    let mut message = Vec::with_capacity(LEDGER_INTEGRITY_DOMAIN.len() + 1 + payload.len());
    message.extend_from_slice(LEDGER_INTEGRITY_DOMAIN.as_bytes());
    message.push(0);
    message.extend_from_slice(&payload);
    Ok(Digest::hash(message))
}

fn verify_ledger_invariants(state: &ResearchComputeLedgerState) -> Result<u64> {
    if state.version != RESEARCH_COMPUTE_VERSION
        || state.jobs.len() > MAX_LEDGER_JOBS
        || state.revoked_mandates.len() > MAX_REVOCATIONS
        || state.revoked_permissions.len() > MAX_REVOCATIONS
        || state.signed_mandate_revocations.len() > MAX_REVOCATIONS
        || state.signed_permission_revocations.len() > MAX_REVOCATIONS
        || state.min_mandate_revocation_epochs.len() > MAX_REVOCATIONS
        || state.min_permission_revocation_epochs.len() > MAX_REVOCATIONS
    {
        return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
    }

    for key in state
        .min_mandate_revocation_epochs
        .keys()
        .chain(state.min_permission_revocation_epochs.keys())
    {
        PublicKey::parse(key.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed))?;
    }
    for digest in &state.revoked_mandates {
        Digest::parse(digest.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed))?;
    }
    for digest in &state.revoked_permissions {
        Digest::parse(digest.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed))?;
    }
    let max_skew_ms = state.high_water_ms.saturating_add(MAX_CLOCK_SKEW_MS);
    for (mandate_id, signed_rev) in &state.signed_mandate_revocations {
        signed_rev
            .verify_signature_and_structure()
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed))?;
        let inst_floor = state.min_revocation_epoch.max(
            state
                .min_mandate_revocation_epochs
                .get(&signed_rev.payload.institution)
                .copied()
                .unwrap_or(0),
        );
        if &signed_rev.payload.mandate_id != mandate_id
            || !state.revoked_mandates.contains(mandate_id)
            || signed_rev.payload.revoked_at_ms > max_skew_ms
            || signed_rev.payload.revocation_epoch > inst_floor
        {
            return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
        }
        if state.jobs.values().any(|job| {
            &job.spec.mandate_id == mandate_id && job.institution != signed_rev.payload.institution
        }) {
            return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
        }
    }
    for (permission_id, signed_rev) in &state.signed_permission_revocations {
        signed_rev
            .verify_signature_and_structure()
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed))?;
        let cust_floor = state
            .min_permission_revocation_epochs
            .get(&signed_rev.payload.custodian)
            .copied()
            .unwrap_or(state.min_revocation_epoch);
        if &signed_rev.payload.permission_id != permission_id
            || !state.revoked_permissions.contains(permission_id)
            || signed_rev.payload.revoked_at_ms > max_skew_ms
            || signed_rev.payload.revocation_epoch > cust_floor
        {
            return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
        }
    }

    let mut expected_holds: u64 = 0;
    let mut expected_settled: u64 = 0;

    for (map_job_id, record) in &state.jobs {
        record
            .spec
            .validate()
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed))?;
        let computed_job_id = record
            .spec
            .job_id()
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed))?;
        if &computed_job_id != map_job_id || &record.job_id != map_job_id {
            return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
        }
        if record.authority_scope != state.authority_scope {
            return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
        }
        PublicKey::parse(record.institution.as_str())
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed))?;
        let expected_ceiling = record
            .cap_policy
            .ceiling_units(&record.denominator_snapshot)
            .map_err(|_| anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed))?;
        if record.denominator_ceiling_units != expected_ceiling {
            return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
        }
        if record.authorized_at_ms > state.high_water_ms {
            return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
        }

        match record.state {
            JobState::AuthorizedHeld => {
                if record.settled_at_ms.is_some()
                    || record.result_id.is_some()
                    || record.output_digest.is_some()
                    || record.verification_proof_digest.is_some()
                    || record.stopped_at_ms.is_some()
                    || record.stop_reason.is_some()
                    || record.rolled_back_to_baseline.is_some()
                {
                    return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
                }
                expected_holds = expected_holds
                    .checked_add(record.spec.requested_units)
                    .ok_or(ResearchComputeRefusal::LedgerIntegrityFailed)?;
            }
            JobState::Settled => {
                let (Some(settled_at_ms), Some(result_id), Some(output), Some(proof)) = (
                    record.settled_at_ms,
                    record.result_id.as_ref(),
                    record.output_digest.as_ref(),
                    record.verification_proof_digest.as_ref(),
                ) else {
                    return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
                };
                if settled_at_ms < record.authorized_at_ms
                    || settled_at_ms > state.high_water_ms
                    || record.stopped_at_ms.is_some()
                    || record.stop_reason.is_some()
                    || record.rolled_back_to_baseline.is_some()
                {
                    return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
                }
                Digest::parse(result_id.as_str()).map_err(|_| {
                    anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed)
                })?;
                Digest::parse(output.as_str()).map_err(|_| {
                    anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed)
                })?;
                Digest::parse(proof.as_str()).map_err(|_| {
                    anyhow::Error::from(ResearchComputeRefusal::LedgerIntegrityFailed)
                })?;
                expected_settled = expected_settled
                    .checked_add(record.spec.requested_units)
                    .ok_or(ResearchComputeRefusal::LedgerIntegrityFailed)?;
            }
            JobState::StoppedAndRolledBack => {
                let (Some(stopped_at_ms), Some(_reason), Some(baseline)) = (
                    record.stopped_at_ms,
                    record.stop_reason,
                    record.rolled_back_to_baseline.as_ref(),
                ) else {
                    return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
                };
                if stopped_at_ms < record.authorized_at_ms
                    || stopped_at_ms > state.high_water_ms
                    || baseline != &record.spec.compatible_baseline
                    || record.settled_at_ms.is_some()
                    || record.result_id.is_some()
                    || record.output_digest.is_some()
                    || record.verification_proof_digest.is_some()
                {
                    return Err(ResearchComputeRefusal::LedgerIntegrityFailed.into());
                }
            }
        }
    }

    if state.active_holds_units != expected_holds || state.settled_units != expected_settled {
        return Err(refusal_with_detail(
            ResearchComputeRefusal::LedgerIntegrityFailed,
            "Ledger totals disagree with verified job records (ghost hold or balance drift)",
        ));
    }

    Ok(expected_holds)
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn reject_raw_dot_segments(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let raw = path.as_os_str().as_bytes();
        if raw.is_empty()
            || raw.contains(&0)
            || raw.ends_with(b"/")
            || raw
                .split(|b| *b == b'/')
                .any(|seg| seg == b"." || seg == b"..")
        {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerStorageError,
                "Research compute ledger path must not contain empty, NUL, trailing-slash, or raw dot segments",
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let Some(raw) = path.to_str() else {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerStorageError,
                "Research compute ledger path must be valid UTF-8",
            ));
        };
        if raw.is_empty()
            || raw.contains('\0')
            || raw.ends_with(['/', '\\'])
            || raw.split(['/', '\\']).any(|seg| seg == "." || seg == "..")
        {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerStorageError,
                "Research compute ledger path must not contain empty, NUL, trailing-slash, or raw dot segments",
            ));
        }
    }
    Ok(())
}

fn validate_ledger_path(path: &Path) -> Result<(PathBuf, PathBuf)> {
    reject_raw_dot_segments(path)?;
    let normalized = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|err| {
                anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
            })?
            .join(path)
    };
    reject_raw_dot_segments(&normalized)?;
    if !normalized.components().all(|part| {
        matches!(
            part,
            Component::RootDir | Component::Prefix(_) | Component::Normal(_)
        )
    }) || normalized.file_name().is_none()
    {
        return Err(refusal_with_detail(
            ResearchComputeRefusal::LedgerStorageError,
            "Research compute ledger path must be a normalized file path without dot aliases",
        ));
    }
    let parent = normalized
        .parent()
        .ok_or_else(|| anyhow::Error::from(ResearchComputeRefusal::LedgerStorageError))?
        .to_owned();
    Ok((normalized, parent))
}

#[cfg(unix)]
fn c_segment(segment: &std::ffi::OsStr) -> Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(segment.as_bytes()).map_err(|_| {
        refusal_with_detail(
            ResearchComputeRefusal::LedgerStorageError,
            "Research compute ledger path segment contains interior NUL",
        )
    })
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
    if !matches!(components.next(), Some(Component::RootDir)) {
        return Err(anyhow::Error::from(
            ResearchComputeRefusal::LedgerStorageError,
        ));
    }
    let mut normals = Vec::new();
    for component in components {
        match component {
            Component::Normal(seg) => normals.push(seg),
            _ => {
                return Err(anyhow::Error::from(
                    ResearchComputeRefusal::LedgerStorageError,
                ))
            }
        }
    }
    if normals.is_empty() {
        return Err(anyhow::Error::from(
            ResearchComputeRefusal::LedgerStorageError,
        ));
    }

    let mut current = open_directory_handle(Path::new("/"))?;
    let root_meta = current.metadata().map_err(|err| {
        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
    })?;
    if !is_controlled_ancestor_dir(&root_meta, euid) {
        return Err(refusal_with_detail(
            ResearchComputeRefusal::LedgerStorageError,
            "Research compute ledger root ancestor is not controlled",
        ));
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
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(anyhow::Error::from(std::io::Error::last_os_error())
                .context(ResearchComputeRefusal::LedgerStorageError));
        }
        // SAFETY: successful `openat` returned one owned descriptor.
        let next = unsafe { File::from_raw_fd(fd) };
        let meta = next.metadata().map_err(|err| {
            anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
        })?;
        if !meta.is_dir() {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerStorageError,
                "Research compute ledger ancestor is not a directory",
            ));
        }
        if is_final && require_owner_0700 {
            if meta.uid() != euid || (meta.mode() & 0o7777) != 0o700 {
                return Err(refusal_with_detail(
                    ResearchComputeRefusal::LedgerStorageError,
                    "Research compute ledger directory must be owned by the current user with mode 0700",
                ));
            }
        } else if is_final {
            if !is_controlled_immediate_parent_dir(&meta, euid) {
                return Err(refusal_with_detail(
                    ResearchComputeRefusal::LedgerStorageError,
                    "Research compute ledger parent must be owned or root-sticky",
                ));
            }
        } else if !is_controlled_ancestor_dir(&meta, euid) {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerStorageError,
                "Research compute ledger ancestor must be controlled or root-sticky",
            ));
        }
        current = next;
    }
    Ok(current)
}

#[cfg(unix)]
fn ensure_private_parent_dir(parent: &Path, create_if_missing: bool) -> Result<Option<File>> {
    use std::os::fd::AsRawFd;

    if !create_if_missing {
        return open_verified_dir_chain(parent, true).map(Some);
    }

    let grandparent = parent
        .parent()
        .ok_or_else(|| anyhow::Error::from(ResearchComputeRefusal::LedgerStorageError))?;
    let leaf = parent
        .file_name()
        .ok_or_else(|| anyhow::Error::from(ResearchComputeRefusal::LedgerStorageError))?;
    let held_grandparent = open_verified_dir_chain(grandparent, false)?;
    let c_leaf = c_segment(leaf)?;
    // SAFETY: `held_grandparent` is an open verified directory descriptor and `c_leaf` is NUL-terminated.
    let rc = unsafe { libc::mkdirat(held_grandparent.as_raw_fd(), c_leaf.as_ptr(), 0o700) };
    if rc == 0 {
        held_grandparent.sync_all().map_err(|err| {
            anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
        })?;
    } else {
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::AlreadyExists {
            return Err(
                anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
            );
        }
    }
    open_verified_dir_chain(parent, true).map(Some)
}

#[cfg(not(unix))]
fn verify_non_unix_ancestors(dir: &Path) -> Result<()> {
    reject_raw_dot_segments(dir)?;
    let mut traversed = PathBuf::new();
    for component in dir.components() {
        traversed.push(component);
        let metadata = fs::symlink_metadata(&traversed).map_err(|err| {
            anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
        })?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerStorageError,
                "Research compute ledger directory must be an actual non-symlink directory",
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_parent_dir(parent: &Path, create_if_missing: bool) -> Result<Option<File>> {
    if create_if_missing {
        let grandparent = parent
            .parent()
            .ok_or_else(|| anyhow::Error::from(ResearchComputeRefusal::LedgerStorageError))?;
        verify_non_unix_ancestors(grandparent)?;
        if let Err(err) = fs::DirBuilder::new().create(parent) {
            if err.kind() != ErrorKind::AlreadyExists {
                return Err(
                    anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
                );
            }
        }
    }
    verify_non_unix_ancestors(parent)?;
    Ok(None)
}

fn open_directory_handle(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(
            libc::O_RDONLY
                | libc::O_NOFOLLOW
                | libc::O_DIRECTORY
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
        );
    }
    let dir = options.open(path).map_err(|err| {
        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
    })?;
    let meta = dir.metadata().map_err(|err| {
        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
    })?;
    if !meta.is_dir() {
        return Err(anyhow::Error::from(
            ResearchComputeRefusal::LedgerStorageError,
        ));
    }
    Ok(dir)
}

#[cfg(unix)]
fn acquire_scoped_ledger_dir_lock(
    held_parent: &Option<File>,
    parent_path: &Path,
) -> Result<Option<ProcessLock>> {
    use std::os::unix::fs::MetadataExt;
    let held = held_parent
        .as_ref()
        .ok_or_else(|| anyhow::Error::from(ResearchComputeRefusal::LedgerStorageError))?;
    let lock_fd = open_directory_handle(parent_path)?;
    let held_meta = held.metadata().map_err(|err| {
        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
    })?;
    let lock_meta = lock_fd.metadata().map_err(|err| {
        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
    })?;
    if held_meta.dev() != lock_meta.dev() || held_meta.ino() != lock_meta.ino() {
        return Err(refusal_with_detail(
            ResearchComputeRefusal::LedgerStorageError,
            "Research compute ledger directory identity mismatch",
        ));
    }
    let lock = ProcessLock::acquire(lock_fd).map_err(|err| {
        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
    })?;
    Ok(Some(lock))
}

#[cfg(not(unix))]
fn acquire_scoped_ledger_dir_lock(
    _held_parent: &Option<File>,
    _parent_path: &Path,
) -> Result<Option<ProcessLock>> {
    Ok(None)
}

fn ensure_ledger_target_absent(path: &Path, held_parent: &Option<File>) -> Result<()> {
    #[cfg(unix)]
    {
        use std::{mem::MaybeUninit, os::fd::AsRawFd};
        let parent_fd = held_parent
            .as_ref()
            .ok_or_else(|| anyhow::Error::from(ResearchComputeRefusal::LedgerStorageError))?;
        let name = path
            .file_name()
            .ok_or_else(|| anyhow::Error::from(ResearchComputeRefusal::LedgerStorageError))?;
        let c_name = c_segment(name)?;
        let mut entry = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `parent_fd` and `c_name` are live and `entry` is valid output storage.
        let rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                c_name.as_ptr(),
                entry.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerStorageError,
                "Research compute ledger file already exists",
            ));
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::NotFound {
            return Err(
                anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
            );
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = held_parent;
        match fs::symlink_metadata(path) {
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerStorageError,
                "Research compute ledger file already exists",
            )),
            Err(err) => {
                Err(anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError))
            }
        }
    }
}

fn verify_private_file_metadata(meta: &fs::Metadata) -> Result<()> {
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(refusal_with_detail(
            ResearchComputeRefusal::LedgerStorageError,
            "Research compute ledger must be a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid || (meta.mode() & 0o7777) != 0o600 || meta.nlink() != 1 {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerStorageError,
                "Research compute ledger must be owned mode 0600 without hardlink aliases",
            ));
        }
    }
    Ok(())
}

fn write_new_private_ledger_file(path: &Path, bytes: &[u8]) -> Result<Option<(u64, u64)>> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let mut file = options.open(path).map_err(|err| {
        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
    })?;
    let meta = file.metadata().map_err(|err| {
        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
    })?;
    verify_private_file_metadata(&meta)?;
    file.write_all(bytes).map_err(|err| {
        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
    })?;
    file.sync_all().map_err(|err| {
        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(Some((meta.dev(), meta.ino())))
    }
    #[cfg(not(unix))]
    {
        Ok(None)
    }
}

fn sync_parent_dir(held_parent: &Option<File>, parent: &Path) -> Result<()> {
    if let Some(dir) = held_parent {
        dir.sync_all().map_err(|err| {
            anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
        })?;
    } else {
        let dir = open_directory_handle(parent)?;
        dir.sync_all().map_err(|err| {
            anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
        })?;
    }
    Ok(())
}

type LedgerFileId = (u64, u64);
type LedgerFileIdentity = (Option<LedgerFileId>, [u8; 32]);
type PersistedLedgerOutcome = (Digest, Option<LedgerFileId>, [u8; 32]);
type PrivateLedgerFileContents = (Vec<u8>, Option<LedgerFileId>);

fn persist_state(
    path: &Path,
    parent: &Path,
    state: &ResearchComputeLedgerState,
    expected: Option<LedgerFileIdentity>,
    create_only: bool,
) -> Result<PersistedLedgerOutcome> {
    verify_ledger_invariants(state)?;
    let canonical_sha256 = compute_ledger_digest(state)?;
    let persisted = PersistedLedgerFile {
        state: state.clone(),
        canonical_sha256: canonical_sha256.clone(),
    };
    let bytes = bounded_json(&persisted, MAX_RESEARCH_LEDGER_BYTES)
        .map_err(|err| err.context(ResearchComputeRefusal::LedgerStorageError))?;
    let new_digest = sha256_bytes(&bytes);

    let held_parent = ensure_private_parent_dir(parent, false)?;
    let _dir_lock = acquire_scoped_ledger_dir_lock(&held_parent, parent)?;
    if create_only {
        ensure_ledger_target_absent(path, &held_parent)?;
    } else {
        let (expected_file_id, expected_digest) = expected.ok_or_else(|| {
            refusal_with_detail(
                ResearchComputeRefusal::LedgerIntegrityFailed,
                "Missing retained ledger baseline identity for update",
            )
        })?;
        let (current_bytes, current_file_id) = read_private_ledger_file_in_dir(path, &held_parent)?;
        let current_digest = sha256_bytes(&current_bytes);
        if current_file_id != expected_file_id || current_digest != expected_digest {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerIntegrityFailed,
                "Research compute ledger modified concurrently on disk; stale state rollback refused",
            ));
        }
    }

    let temporary = parent.join(format!(".research-ledger-{}.tmp", crate::id()));
    let write_outcome = (|| -> Result<Option<(u64, u64)>> {
        let mut expected_id = write_new_private_ledger_file(&temporary, &bytes)?;
        if create_only {
            match fs::hard_link(&temporary, path) {
                Ok(()) => {
                    fs::remove_file(&temporary).map_err(|err| {
                        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
                    })?;
                }
                Err(err) if err.kind() == ErrorKind::Unsupported => {
                    fs::remove_file(&temporary).map_err(|rm_err| {
                        anyhow::Error::from(rm_err)
                            .context(ResearchComputeRefusal::LedgerStorageError)
                    })?;
                    expected_id = write_new_private_ledger_file(path, &bytes)?;
                }
                Err(err) => {
                    return Err(anyhow::Error::from(err)
                        .context(ResearchComputeRefusal::LedgerStorageError));
                }
            }
        } else {
            let (expected_file_id, _) = expected.ok_or_else(|| {
                refusal_with_detail(
                    ResearchComputeRefusal::LedgerIntegrityFailed,
                    "Missing retained ledger baseline identity before rename",
                )
            })?;
            let (_, rechecked_id) = read_private_ledger_file_in_dir(path, &held_parent)?;
            if rechecked_id != expected_file_id {
                return Err(refusal_with_detail(
                    ResearchComputeRefusal::LedgerIntegrityFailed,
                    "Research compute ledger changed before rename; stale rollback refused",
                ));
            }
            fs::rename(&temporary, path).map_err(|err| {
                anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
            })?;
        }
        sync_parent_dir(&held_parent, parent)?;
        let (readback, readback_id) = read_private_ledger_file_in_dir(path, &held_parent)?;
        if readback_id != expected_id || sha256_bytes(&readback) != new_digest {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerIntegrityFailed,
                "Committed research compute ledger verification failed",
            ));
        }
        Ok(readback_id)
    })();

    match write_outcome {
        Ok(new_file_id) => Ok((canonical_sha256, new_file_id, new_digest)),
        Err(err) => {
            let _ = fs::remove_file(&temporary);
            Err(err)
        }
    }
}

fn read_private_ledger_file_in_dir(
    path: &Path,
    held_parent: &Option<File>,
) -> Result<PrivateLedgerFileContents> {
    #[cfg(unix)]
    let file = {
        use std::{
            mem::MaybeUninit,
            os::fd::{AsRawFd, FromRawFd},
        };
        let parent_fd = held_parent
            .as_ref()
            .ok_or_else(|| anyhow::Error::from(ResearchComputeRefusal::LedgerStorageError))?;
        let name = path
            .file_name()
            .ok_or_else(|| anyhow::Error::from(ResearchComputeRefusal::LedgerStorageError))?;
        let c_name = c_segment(name)?;
        let mut entry = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `parent_fd` and `c_name` are live and `entry` is valid output storage.
        let status = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                c_name.as_ptr(),
                entry.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if status != 0 {
            return Err(anyhow::Error::from(std::io::Error::last_os_error())
                .context(ResearchComputeRefusal::LedgerStorageError));
        }
        // SAFETY: successful `fstatat` initialized `entry`.
        let entry = unsafe { entry.assume_init() };
        // SAFETY: `parent_fd` and `c_name` are live.
        let fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(anyhow::Error::from(std::io::Error::last_os_error())
                .context(ResearchComputeRefusal::LedgerStorageError));
        }
        // SAFETY: successful `openat` returned one owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let mut held_stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `file` is live and `held_stat` is valid output storage.
        if unsafe { libc::fstat(file.as_raw_fd(), held_stat.as_mut_ptr()) } != 0 {
            return Err(anyhow::Error::from(std::io::Error::last_os_error())
                .context(ResearchComputeRefusal::LedgerStorageError));
        }
        // SAFETY: successful `fstat` initialized `held_stat`.
        let held_stat = unsafe { held_stat.assume_init() };
        if held_stat.st_dev != entry.st_dev || held_stat.st_ino != entry.st_ino {
            return Err(refusal_with_detail(
                ResearchComputeRefusal::LedgerStorageError,
                "Research compute ledger file was replaced during open",
            ));
        }
        file
    };
    #[cfg(not(unix))]
    let file = {
        let _ = held_parent;
        let meta = fs::symlink_metadata(path).map_err(|err| {
            anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
        })?;
        verify_private_file_metadata(&meta)?;
        OpenOptions::new().read(true).open(path).map_err(|err| {
            anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
        })?
    };

    let held_meta = file.metadata().map_err(|err| {
        anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
    })?;
    verify_private_file_metadata(&held_meta)?;
    if held_meta.len() > MAX_RESEARCH_LEDGER_BYTES as u64 {
        return Err(refusal_with_detail(
            ResearchComputeRefusal::LedgerIntegrityFailed,
            "Research compute ledger exceeds maximum byte bound",
        ));
    }
    #[cfg(unix)]
    let file_id = {
        use std::os::unix::fs::MetadataExt;
        Some((held_meta.dev(), held_meta.ino()))
    };
    #[cfg(not(unix))]
    let file_id = None;

    let mut bytes = Vec::new();
    file.take((MAX_RESEARCH_LEDGER_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            anyhow::Error::from(err).context(ResearchComputeRefusal::LedgerStorageError)
        })?;
    if bytes.len() > MAX_RESEARCH_LEDGER_BYTES {
        return Err(refusal_with_detail(
            ResearchComputeRefusal::LedgerIntegrityFailed,
            "Research compute ledger grew past maximum byte bound",
        ));
    }
    Ok((bytes, file_id))
}
