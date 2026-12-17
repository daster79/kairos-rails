//! ADR-02 Zero-Balance 2/Day Free Daily Allowance & ADR-05 Conservative Fixed
//! Pilot Timē Tariff with Linked-Device Cap and Durable Private Persistence.
//!
//! This module implements two strictly separated, cryptographically signed
//! pilot governance mechanisms:
//!
//! - **ADR-02 (Zero-Balance Free Daily Allowance):** Grants an explicit daily
//!   allowance of verified completed tasks per device (default `2`) from
//!   donated compute (`donated_pool_only == true`), admitting zero-balance
//!   users with structurally forbidden deferred debt (`later_debit_allowed ==
//!   false`, `later_debit_turns() == 0` always). Retries, dropped connections,
//!   timeouts, partial downloads, and worker errors never decrement the daily
//!   allowance; only verified completion increments the per-device UTC-day
//!   count, and completion replay on the same `task_id` is idempotent.
//! - **ADR-05 (Conservative Fixed Pilot Timē Tariff & Linked-Device Cap):**
//!   Enforces room-signed conservative fixed pilot rates where credit is
//!   issued strictly on independently verified eligible outcomes
//!   (`verified_outcome_only == true`). Raw worker runs, retries, unapproved
//!   outputs, rejected runs, and duplicate receipt replays across cold reopen
//!   or supplier/provider transitions earn strictly `0` turns. Multiple linked
//!   devices belonging to one participant share a single combined daily cap
//!   and a bounded maximum linked-device count, while requested, transmitted,
//!   retried, and accepted bytes remain distinct audited fields and unmeasured
//!   hardware CPU/energy telemetry stays explicitly `None`.

use super::*;
use anyhow::{bail, Context};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

pub const PILOT_ALLOWANCE_VERSION: u8 = 1;
pub const PILOT_TARIFF_VERSION: u8 = 1;
pub const OUTCOME_RECEIPT_VERSION: u8 = 1;

pub const ADR02_DEFAULT_TASKS_PER_DAY: u32 = 2;
pub const MAX_DAILY_ALLOWANCE_TASKS: u32 = 10;
pub const MAX_ELIGIBLE_SCOPES: usize = 16;
pub const MAX_ATTEMPTS_PER_TASK: usize = 32;
pub const MAX_TASKS_PER_DEVICE_DAY: usize = 16;

pub const ADR05_PILOT_DAILY_CAP_TURNS: u64 = 12;
pub const ADR05_PILOT_MAX_LINKED_DEVICES: u8 = 3;
pub const MAX_LINKED_DEVICES_LIMIT: u8 = 16;

pub const MAX_LEDGER_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_IDENTIFIER_BYTES: usize = 80;
pub const MAX_FAILURE_REASON_BYTES: usize = 256;

const ALLOWANCE_POLICY_DOMAIN: &[u8] = b"kairos-pilot-zero-balance-allowance-policy-v1\0";
const ALLOWANCE_POLICY_ID_DOMAIN: &[u8] = b"kairos-pilot-zero-balance-allowance-policy-id-v1\0";
const PILOT_TARIFF_DOMAIN: &[u8] = b"kairos-pilot-conservative-tariff-v1\0";
const PILOT_TARIFF_ID_DOMAIN: &[u8] = b"kairos-pilot-conservative-tariff-id-v1\0";
const OUTCOME_RECEIPT_DOMAIN: &[u8] = b"kairos-pilot-outcome-receipt-v1\0";
const OUTCOME_RECEIPT_ID_DOMAIN: &[u8] = b"kairos-pilot-outcome-receipt-id-v1\0";

/// Convert a Unix timestamp in milliseconds to its UTC day index.
pub fn utc_day_from_unix_ms(unix_ms: u64) -> u64 {
    unix_ms / DAY_MS
}

fn valid_label(value: &str) -> bool {
    (1..=MAX_IDENTIFIER_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

fn valid_reason(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_FAILURE_REASON_BYTES
        && !value.chars().any(char::is_control)
}

fn valid_utc_day(utc_day: u64) -> Result<()> {
    ensure!(
        utc_day <= MAX_VALUE / DAY_MS,
        "UTC day index exceeds representation bounds"
    );
    Ok(())
}

fn sign_low_s<T: Serialize>(domain: &[u8], claims: &T, issuer: &SigningKey) -> Result<Signature> {
    let signature: EcdsaSignature = issuer.sign(&domain_bytes(domain, claims)?);
    let signature = signature.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

fn verify_low_s<T: Serialize>(
    domain: &[u8],
    claims: &T,
    signature: &Signature,
    issuer: &PublicKey,
) -> Result<()> {
    issuer.canonical_verifying_key()?.verify(
        &domain_bytes(domain, claims)?,
        &signature.canonical_ecdsa_signature()?,
    )?;
    Ok(())
}

// ============================================================================
// Part A — ADR-02 Zero-Balance Free Daily Allowance Policy & Durable Ledger
// ============================================================================

/// Room/donated-pool policy claims governing ADR-02 zero-balance daily free
/// completed tasks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZeroBalanceDailyAllowanceClaims {
    pub version: u8,
    pub room: String,
    pub issuer: PublicKey,
    pub completed_tasks_per_day: u32,
    pub donated_pool_only: bool,
    pub later_debit_allowed: bool,
    pub eligible_task_scopes: Vec<String>,
}

impl ZeroBalanceDailyAllowanceClaims {
    /// ADR-02 adopted default: 2 verified completed tasks per day per device
    /// for included college-application and appeal-preparation help, served
    /// strictly from donated compute with zero later debit.
    pub fn adr02_default(room: String, issuer: PublicKey) -> Result<Self> {
        let claims = Self {
            version: PILOT_ALLOWANCE_VERSION,
            room,
            issuer,
            completed_tasks_per_day: ADR02_DEFAULT_TASKS_PER_DAY,
            donated_pool_only: true,
            later_debit_allowed: false,
            eligible_task_scopes: vec![
                "appeal_preparation".to_owned(),
                "college_application_help".to_owned(),
            ],
        };
        claims.validate()?;
        Ok(claims)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == PILOT_ALLOWANCE_VERSION,
            "Unsupported zero-balance daily allowance policy version"
        );
        ensure!(
            crate::valid_id(&self.room),
            "Invalid room identifier in daily allowance policy"
        );
        self.issuer.canonical_verifying_key()?;
        ensure!(
            (1..=MAX_DAILY_ALLOWANCE_TASKS).contains(&self.completed_tasks_per_day),
            "completed_tasks_per_day must be within 1..=10"
        );
        ensure!(
            self.donated_pool_only,
            "ADR-02 free daily allowance must require donated_pool_only = true"
        );
        ensure!(
            !self.later_debit_allowed,
            "ADR-02 structurally forbids later_debit_allowed (zero deferred debt)"
        );
        ensure!(
            (1..=MAX_ELIGIBLE_SCOPES).contains(&self.eligible_task_scopes.len()),
            "eligible_task_scopes must contain 1..=16 entries"
        );
        let mut seen = BTreeSet::new();
        for scope in &self.eligible_task_scopes {
            ensure!(
                valid_label(scope),
                "Invalid task scope label in daily allowance policy"
            );
            ensure!(
                seen.insert(scope.as_str()),
                "Duplicate task scope in daily allowance policy"
            );
        }
        bounded(self)?;
        Ok(())
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        Ok(Digest::hash(domain_bytes(
            ALLOWANCE_POLICY_ID_DOMAIN,
            self,
        )?))
    }

    pub fn scope_eligible(&self, scope: &str) -> bool {
        self.eligible_task_scopes
            .iter()
            .any(|candidate| candidate == scope)
    }
}

/// P-256 low-S signed ADR-02 zero-balance daily allowance policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDailyAllowancePolicy {
    #[serde(deserialize_with = "object")]
    pub claims: ZeroBalanceDailyAllowanceClaims,
    pub signature: Signature,
}

/// Alias matching the ADR-02 policy naming convention.
pub type ZeroBalanceDailyAllowancePolicy = SignedDailyAllowancePolicy;

impl SignedDailyAllowancePolicy {
    pub fn issue(claims: ZeroBalanceDailyAllowanceClaims, issuer: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.issuer == PublicKey::from_signing_key(issuer),
            "Daily allowance policy signing key differs from claims.issuer"
        );
        let result = Self {
            signature: sign_low_s(ALLOWANCE_POLICY_DOMAIN, &claims, issuer)?,
            claims,
        };
        result.canonical_bytes()?;
        Ok(result)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        bounded(self)
    }

    /// Strict canonical JSON decoding rejecting aliases, duplicate/unknown
    /// fields, reordered fields, and alternative whitespace.
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_BYTES && bytes.first() == Some(&b'{'),
            "Invalid daily allowance policy object size or shape"
        );
        let signed: Self = serde_json::from_slice(bytes)?;
        ensure!(
            signed.canonical_bytes()? == bytes,
            "Noncanonical daily allowance policy"
        );
        Ok(signed)
    }

    /// Verify against independently selected room, issuer, and policy digest pins.
    pub fn verify(
        &self,
        room: &str,
        issuer: &PublicKey,
        pin: &Digest,
    ) -> Result<VerifiedDailyAllowancePolicy> {
        self.canonical_bytes()?;
        ensure!(
            self.claims.room == room && &self.claims.issuer == issuer,
            "Daily allowance policy differs from room or issuer pin"
        );
        let id = self.claims.id()?;
        ensure!(
            &id == pin,
            "Daily allowance policy differs from independent digest pin"
        );
        verify_low_s(
            ALLOWANCE_POLICY_DOMAIN,
            &self.claims,
            &self.signature,
            issuer,
        )?;
        Ok(VerifiedDailyAllowancePolicy {
            envelope: self.clone(),
            id,
        })
    }
}

/// Constructible only by explicit signature and pin verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDailyAllowancePolicy {
    envelope: SignedDailyAllowancePolicy,
    id: Digest,
}

impl VerifiedDailyAllowancePolicy {
    pub fn id(&self) -> &Digest {
        &self.id
    }

    pub fn claims(&self) -> &ZeroBalanceDailyAllowanceClaims {
        &self.envelope.claims
    }

    pub fn envelope(&self) -> &SignedDailyAllowancePolicy {
        &self.envelope
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum AttemptStatus {
    InProgress,
    InterruptedOrFailed { reason: String },
    Completed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceGrant {
    pub policy_id: Digest,
    pub device_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub scope: String,
    pub utc_day: u64,
    pub is_retry: bool,
    pub admitted_balance_turns: u64,
    pub zero_balance_admitted: bool,
    pub donated_pool_funded: bool,
    pub debit_from_balance_turns: u64,
    pub later_debit_turns: u64,
    pub completed_today: u32,
    pub remaining_today: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceAttemptSummary {
    pub device_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub utc_day: u64,
    pub reason: String,
    pub completed_today: u32,
    pub remaining_today: u32,
    pub interrupted_or_failed_today: u64,
    pub later_debit_turns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceCompletion {
    pub device_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub utc_day: u64,
    pub newly_counted: bool,
    pub idempotent_replay: bool,
    pub completed_today: u32,
    pub remaining_today: u32,
    pub later_debit_turns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowanceTaskRecord {
    scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    completed_attempt_id: Option<String>,
    attempts: BTreeMap<String, AttemptStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceDayAllowanceState {
    utc_day: u64,
    completed_task_ids: BTreeSet<String>,
    interrupted_or_failed_attempts: u64,
    tasks: BTreeMap<String, AllowanceTaskRecord>,
}

impl DeviceDayAllowanceState {
    fn new(utc_day: u64) -> Self {
        Self {
            utc_day,
            completed_task_ids: BTreeSet::new(),
            interrupted_or_failed_attempts: 0,
            tasks: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DailyAllowanceLedgerFile {
    version: u8,
    #[serde(deserialize_with = "object")]
    policy: SignedDailyAllowancePolicy,
    policy_id: Digest,
    later_debit_turns: u64,
    devices: BTreeMap<String, BTreeMap<String, DeviceDayAllowanceState>>,
}

impl DailyAllowanceLedgerFile {
    fn verify_and_extract_policy(
        &self,
        expected_pin: Option<(&str, &PublicKey, &Digest)>,
    ) -> Result<VerifiedDailyAllowancePolicy> {
        ensure!(
            self.version == PILOT_ALLOWANCE_VERSION,
            "Unsupported daily allowance ledger version"
        );
        ensure!(
            self.later_debit_turns == 0,
            "Corrupt daily allowance ledger: later_debit_turns must always be zero"
        );
        let verified = match expected_pin {
            Some((room, issuer, pin)) => {
                ensure!(
                    &self.policy_id == pin,
                    "Retained daily allowance ledger policy_id differs from pin"
                );
                self.policy.verify(room, issuer, pin)?
            }
            None => self.policy.verify(
                &self.policy.claims.room,
                &self.policy.claims.issuer,
                &self.policy_id,
            )?,
        };
        let claims = verified.claims();
        for (device_id, days) in &self.devices {
            ensure!(
                valid_label(device_id),
                "Corrupt daily allowance ledger: invalid device_id"
            );
            for (day_key, day_state) in days {
                valid_utc_day(day_state.utc_day)?;
                ensure!(
                    day_key == &day_state.utc_day.to_string(),
                    "Corrupt daily allowance ledger: day key mismatch"
                );
                ensure!(
                    day_state.completed_task_ids.len() <= claims.completed_tasks_per_day as usize,
                    "Corrupt daily allowance ledger: completed tasks exceed policy daily limit"
                );
                ensure!(
                    day_state.tasks.len() <= MAX_TASKS_PER_DEVICE_DAY,
                    "Corrupt daily allowance ledger: tasks per device-day exceed MAX_TASKS_PER_DEVICE_DAY"
                );
                let mut counted_failures = 0u64;
                let mut counted_completed = BTreeSet::new();
                let mut in_progress_tasks = 0usize;
                for (task_id, task) in &day_state.tasks {
                    ensure!(
                        valid_label(task_id) && claims.scope_eligible(&task.scope),
                        "Corrupt daily allowance ledger: invalid task_id or ineligible scope"
                    );
                    ensure!(
                        !task.attempts.is_empty() && task.attempts.len() <= MAX_ATTEMPTS_PER_TASK,
                        "Corrupt daily allowance ledger: task attempts must be within 1..=MAX_ATTEMPTS_PER_TASK"
                    );
                    let mut completed_attempts = 0usize;
                    let mut in_progress_attempts = 0usize;
                    for (attempt_id, status) in &task.attempts {
                        ensure!(
                            valid_label(attempt_id),
                            "Corrupt daily allowance ledger: invalid attempt_id"
                        );
                        match status {
                            AttemptStatus::InProgress => {
                                in_progress_attempts += 1;
                            }
                            AttemptStatus::InterruptedOrFailed { reason } => {
                                ensure!(
                                    valid_reason(reason),
                                    "Corrupt daily allowance ledger: invalid failure reason"
                                );
                                counted_failures = counted_failures
                                    .checked_add(1)
                                    .context("Failure attempt counter overflow")?;
                            }
                            AttemptStatus::Completed => {
                                completed_attempts += 1;
                                ensure!(
                                    task.completed_attempt_id.as_deref()
                                        == Some(attempt_id.as_str()),
                                    "Corrupt daily allowance ledger: completed_attempt_id mismatch"
                                );
                            }
                        }
                    }
                    ensure!(
                        in_progress_attempts <= 1,
                        "Corrupt daily allowance ledger: task cannot have multiple concurrent in-progress attempts"
                    );
                    if let Some(ref completed_attempt_id) = task.completed_attempt_id {
                        ensure!(
                            in_progress_attempts == 0
                                && completed_attempts == 1
                                && matches!(
                                    task.attempts.get(completed_attempt_id),
                                    Some(AttemptStatus::Completed)
                                ),
                            "Corrupt daily allowance ledger: inconsistent completed task state"
                        );
                        counted_completed.insert(task_id.clone());
                    } else {
                        ensure!(
                            completed_attempts == 0,
                            "Corrupt daily allowance ledger: completed attempt without completed_attempt_id"
                        );
                        if in_progress_attempts > 0 {
                            in_progress_tasks += 1;
                        }
                    }
                }
                ensure!(
                    counted_completed.len().saturating_add(in_progress_tasks)
                        <= claims.completed_tasks_per_day as usize,
                    "Corrupt daily allowance ledger: completed plus in-progress tasks exceed policy daily limit"
                );
                ensure!(
                    counted_completed == day_state.completed_task_ids,
                    "Corrupt daily allowance ledger: completed_task_ids set disagrees with task records"
                );
                ensure!(
                    counted_failures == day_state.interrupted_or_failed_attempts,
                    "Corrupt daily allowance ledger: interrupted_or_failed_attempts disagrees with task records"
                );
            }
        }
        Ok(verified)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DailyAllowanceAuditSummary {
    pub policy_id: Digest,
    pub room: String,
    pub completed_tasks_per_day: u32,
    pub donated_pool_only: bool,
    pub later_debit_allowed: bool,
    pub later_debit_turns: u64,
    pub tracked_devices: usize,
    pub total_completed_tasks: u64,
    pub total_interrupted_or_failed_attempts: u64,
}

/// Durable ADR-02 zero-balance daily allowance ledger persisted atomically in
/// an owner-private `0600` JSON file inside a `0700` directory.
#[derive(Clone, Debug)]
pub struct DailyAllowanceLedger {
    path: PathBuf,
    policy: VerifiedDailyAllowancePolicy,
    state: DailyAllowanceLedgerFile,
}

impl DailyAllowanceLedger {
    /// Create a fresh durable allowance ledger at `path`. Refuses to overwrite
    /// an existing file.
    pub fn create(path: impl AsRef<Path>, policy: &VerifiedDailyAllowancePolicy) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        ensure_private_parent_dir(&path, true)?;
        ensure!(
            !path_exists_no_follow(&path)?,
            "Daily allowance ledger already exists at destination"
        );
        let state = DailyAllowanceLedgerFile {
            version: PILOT_ALLOWANCE_VERSION,
            policy: policy.envelope().clone(),
            policy_id: policy.id().clone(),
            later_debit_turns: 0,
            devices: BTreeMap::new(),
        };
        let bytes = encode_ledger(&state)?;
        write_private_atomic(&path, &bytes)?;
        Ok(Self {
            path,
            policy: policy.clone(),
            state,
        })
    }

    /// Cold-reopen an existing durable allowance ledger and verify its file
    /// permissions, embedded signed policy, and accounting invariants.
    pub fn open_and_verify(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let bytes = read_private_verified(&path)?;
        let state: DailyAllowanceLedgerFile = serde_json::from_slice(&bytes)?;
        let policy = state.verify_and_extract_policy(None)?;
        Ok(Self {
            path,
            policy,
            state,
        })
    }

    /// Cold-reopen and additionally verify independent room, issuer, and
    /// policy digest pins.
    pub fn open_and_verify_pinned(
        path: impl AsRef<Path>,
        room: &str,
        issuer: &PublicKey,
        policy_pin: &Digest,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let bytes = read_private_verified(&path)?;
        let state: DailyAllowanceLedgerFile = serde_json::from_slice(&bytes)?;
        let policy = state.verify_and_extract_policy(Some((room, issuer, policy_pin)))?;
        Ok(Self {
            path,
            policy,
            state,
        })
    }

    /// Open and pin-verify an existing ledger, or create a new one if absent.
    pub fn open_or_create(
        path: impl AsRef<Path>,
        policy: &VerifiedDailyAllowancePolicy,
    ) -> Result<Self> {
        let path_ref = path.as_ref();
        let _ = ledger_parent(path_ref)?;
        if path_exists_no_follow(path_ref)? {
            Self::open_and_verify_pinned(
                path_ref,
                &policy.claims().room,
                &policy.claims().issuer,
                policy.id(),
            )
        } else {
            Self::create(path_ref, policy)
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn policy(&self) -> &VerifiedDailyAllowancePolicy {
        &self.policy
    }

    /// Structurally guaranteed zero deferred debt.
    pub fn later_debit_turns(&self) -> u64 {
        0
    }

    pub fn completed_today(&self, device_id: &str, utc_day: u64) -> u32 {
        let key = utc_day.to_string();
        self.state
            .devices
            .get(device_id)
            .and_then(|days| days.get(&key))
            .map(|day| day.completed_task_ids.len() as u32)
            .unwrap_or(0)
    }

    pub fn remaining_today(&self, device_id: &str, utc_day: u64) -> u32 {
        self.policy
            .claims()
            .completed_tasks_per_day
            .saturating_sub(self.completed_today(device_id, utc_day))
    }

    pub fn interrupted_or_failed_today(&self, device_id: &str, utc_day: u64) -> u64 {
        let key = utc_day.to_string();
        self.state
            .devices
            .get(device_id)
            .and_then(|days| days.get(&key))
            .map(|day| day.interrupted_or_failed_attempts)
            .unwrap_or(0)
    }

    fn resolve_task_day_mut<'a>(
        state: &'a mut DailyAllowanceLedgerFile,
        device_id: &str,
        task_id: &str,
        attempt_id: &str,
        utc_day: u64,
    ) -> Result<(u64, &'a mut DeviceDayAllowanceState)> {
        let days = state
            .devices
            .get_mut(device_id)
            .context("No daily allowance record found for device and UTC day")?;
        let today_key = utc_day.to_string();
        let in_today = days
            .get(&today_key)
            .and_then(|day| day.tasks.get(task_id))
            .is_some_and(|task| task.attempts.contains_key(attempt_id));
        if in_today {
            let day = days
                .get_mut(&today_key)
                .context("No daily allowance record found for device and UTC day")?;
            return Ok((utc_day, day));
        }
        if let Some(prev_day) = utc_day.checked_sub(1) {
            let prev_key = prev_day.to_string();
            let in_prev = days
                .get(&prev_key)
                .and_then(|day| day.tasks.get(task_id))
                .is_some_and(|task| task.attempts.contains_key(attempt_id));
            if in_prev {
                let day = days
                    .get_mut(&prev_key)
                    .context("No daily allowance record found for device and previous UTC day")?;
                return Ok((prev_day, day));
            }
        }
        bail!(
            "No matching (task_id, attempt_id) found for device on UTC day or immediately preceding UTC day"
        );
    }

    /// Admit a free attempt from donated compute for `(device_id, task_id,
    /// attempt_id, scope)` on `utc_day`.
    ///
    /// - Permits zero-balance admission (`current_balance_turns == 0`) with
    ///   zero debit and zero deferred debt.
    /// - Retrying an existing non-completed `task_id` with a fresh
    ///   `attempt_id` is allowed once no earlier attempt on `task_id` remains
    ///   `InProgress`, up to `MAX_ATTEMPTS_PER_TASK` attempts, and failed
    ///   attempts never consume the daily completed-task allowance.
    /// - Enforces `completed_today + in_progress_tasks < completed_tasks_per_day`
    ///   and `day.tasks.len() < MAX_TASKS_PER_DEVICE_DAY` to bound concurrent
    ///   uncompleted donated-compute work and retry/task bloat.
    pub fn begin_free_attempt(
        &mut self,
        device_id: &str,
        task_id: &str,
        attempt_id: &str,
        scope: &str,
        current_balance_turns: u64,
        utc_day: u64,
    ) -> Result<AllowanceGrant> {
        ensure!(valid_label(device_id), "Invalid device_id");
        ensure!(valid_label(task_id), "Invalid task_id");
        ensure!(valid_label(attempt_id), "Invalid attempt_id");
        ensure!(valid_label(scope), "Invalid task scope");
        ensure!(
            current_balance_turns <= MAX_VALUE,
            "current_balance_turns exceeds representation bounds"
        );
        valid_utc_day(utc_day)?;

        let claims = self.policy.claims();
        ensure!(
            claims.donated_pool_only && !claims.later_debit_allowed,
            "ADR-02 policy invariants violated"
        );
        ensure!(
            claims.scope_eligible(scope),
            "Task scope is not eligible for the ADR-02 free daily allowance"
        );

        let mut next = self.state.clone();
        let day_key = utc_day.to_string();
        let day = next
            .devices
            .entry(device_id.to_owned())
            .or_default()
            .entry(day_key)
            .or_insert_with(|| DeviceDayAllowanceState::new(utc_day));

        ensure!(
            !day.completed_task_ids.contains(task_id),
            "Task is already completed under today's daily allowance"
        );
        let completed_today = day.completed_task_ids.len() as u32;
        ensure!(
            completed_today < claims.completed_tasks_per_day,
            "Daily free completed-task allowance reached for this device and UTC day"
        );
        let in_progress_tasks = day
            .tasks
            .values()
            .filter(|task| {
                task.attempts
                    .values()
                    .any(|status| matches!(status, AttemptStatus::InProgress))
            })
            .count() as u32;
        ensure!(
            completed_today.saturating_add(in_progress_tasks) < claims.completed_tasks_per_day,
            "Concurrent in-progress plus completed tasks have reached the daily free allowance limit"
        );

        let is_retry = if let Some(existing_task) = day.tasks.get_mut(task_id) {
            ensure!(
                existing_task.scope == scope,
                "Retry attempt cannot change the scope of an in-progress task"
            );
            ensure!(
                !existing_task
                    .attempts
                    .values()
                    .any(|status| matches!(status, AttemptStatus::InProgress)),
                "Cannot open a retry while an earlier attempt for this task is still in progress"
            );
            ensure!(
                !existing_task.attempts.contains_key(attempt_id),
                "Duplicate attempt_id for task"
            );
            ensure!(
                existing_task.attempts.len() < MAX_ATTEMPTS_PER_TASK,
                "Task has reached MAX_ATTEMPTS_PER_TASK retry limit"
            );
            existing_task
                .attempts
                .insert(attempt_id.to_owned(), AttemptStatus::InProgress);
            true
        } else {
            ensure!(
                day.tasks.len() < MAX_TASKS_PER_DEVICE_DAY,
                "Device has reached MAX_TASKS_PER_DEVICE_DAY task limit for this UTC day"
            );
            let mut attempts = BTreeMap::new();
            attempts.insert(attempt_id.to_owned(), AttemptStatus::InProgress);
            day.tasks.insert(
                task_id.to_owned(),
                AllowanceTaskRecord {
                    scope: scope.to_owned(),
                    completed_attempt_id: None,
                    attempts,
                },
            );
            false
        };

        let remaining_today = claims
            .completed_tasks_per_day
            .saturating_sub(completed_today);
        let bytes = encode_ledger(&next)?;
        write_private_atomic(&self.path, &bytes)?;
        self.state = next;

        Ok(AllowanceGrant {
            policy_id: self.policy.id().clone(),
            device_id: device_id.to_owned(),
            task_id: task_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
            scope: scope.to_owned(),
            utc_day,
            is_retry,
            admitted_balance_turns: current_balance_turns,
            zero_balance_admitted: current_balance_turns == 0,
            donated_pool_funded: true,
            debit_from_balance_turns: 0,
            later_debit_turns: 0,
            completed_today,
            remaining_today,
        })
    }

    /// Record an interrupted or failed attempt (dropped connection, timeout,
    /// partial download, worker error). Never increments completed count.
    /// Permits a single UTC midnight crossing (`utc_day` or `utc_day - 1`) and
    /// attributes the attempt strictly to its admission day.
    pub fn record_interrupted_or_failed(
        &mut self,
        device_id: &str,
        task_id: &str,
        attempt_id: &str,
        utc_day: u64,
        reason: &str,
    ) -> Result<AllowanceAttemptSummary> {
        ensure!(valid_label(device_id), "Invalid device_id");
        ensure!(valid_label(task_id), "Invalid task_id");
        ensure!(valid_label(attempt_id), "Invalid attempt_id");
        ensure!(valid_reason(reason), "Invalid failure/interruption reason");
        valid_utc_day(utc_day)?;

        let mut next = self.state.clone();
        let (resolved_day, day) =
            Self::resolve_task_day_mut(&mut next, device_id, task_id, attempt_id, utc_day)?;
        ensure!(
            !day.completed_task_ids.contains(task_id),
            "Cannot mark an already-completed task as interrupted or failed"
        );
        let task = day
            .tasks
            .get_mut(task_id)
            .context("Unknown task_id for device and UTC day")?;
        let attempt = task
            .attempts
            .get_mut(attempt_id)
            .context("Unknown attempt_id for task")?;

        match attempt {
            AttemptStatus::InProgress => {
                *attempt = AttemptStatus::InterruptedOrFailed {
                    reason: reason.to_owned(),
                };
                day.interrupted_or_failed_attempts = day
                    .interrupted_or_failed_attempts
                    .checked_add(1)
                    .context("Interrupted attempt counter overflow")?;
            }
            AttemptStatus::InterruptedOrFailed {
                reason: existing_reason,
            } => {
                ensure!(
                    existing_reason == reason,
                    "Attempt already recorded as failed with a different reason"
                );
            }
            AttemptStatus::Completed => {
                bail!("Cannot mark a completed attempt as failed");
            }
        }

        let completed_today = day.completed_task_ids.len() as u32;
        let remaining_today = self
            .policy
            .claims()
            .completed_tasks_per_day
            .saturating_sub(completed_today);
        let interrupted_or_failed_today = day.interrupted_or_failed_attempts;

        let bytes = encode_ledger(&next)?;
        write_private_atomic(&self.path, &bytes)?;
        self.state = next;

        Ok(AllowanceAttemptSummary {
            device_id: device_id.to_owned(),
            task_id: task_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
            utc_day: resolved_day,
            reason: reason.to_owned(),
            completed_today,
            remaining_today,
            interrupted_or_failed_today,
            later_debit_turns: 0,
        })
    }

    /// Record verified completion of an in-progress attempt. Idempotent only on
    /// the exact `(task_id, attempt_id)` that completed (rejecting replays
    /// carrying a failed `attempt_id`), never double-counts, permits a single
    /// UTC midnight crossing attributing completion strictly to the admission
    /// day, and leaves `later_debit_turns() == 0`.
    pub fn record_completed(
        &mut self,
        device_id: &str,
        task_id: &str,
        attempt_id: &str,
        utc_day: u64,
    ) -> Result<AllowanceCompletion> {
        ensure!(valid_label(device_id), "Invalid device_id");
        ensure!(valid_label(task_id), "Invalid task_id");
        ensure!(valid_label(attempt_id), "Invalid attempt_id");
        valid_utc_day(utc_day)?;

        let claims = self.policy.claims();
        let mut next = self.state.clone();
        let (resolved_day, day) =
            Self::resolve_task_day_mut(&mut next, device_id, task_id, attempt_id, utc_day)?;
        let task = day
            .tasks
            .get_mut(task_id)
            .context("Unknown task_id for device and UTC day")?;

        if day.completed_task_ids.contains(task_id) {
            ensure!(
                task.completed_attempt_id.as_deref() == Some(attempt_id)
                    && matches!(
                        task.attempts.get(attempt_id),
                        Some(AttemptStatus::Completed)
                    ),
                "Idempotent completion replay must match the exact completed attempt_id"
            );
            let completed_today = day.completed_task_ids.len() as u32;
            let remaining_today = claims
                .completed_tasks_per_day
                .saturating_sub(completed_today);
            return Ok(AllowanceCompletion {
                device_id: device_id.to_owned(),
                task_id: task_id.to_owned(),
                attempt_id: attempt_id.to_owned(),
                utc_day: resolved_day,
                newly_counted: false,
                idempotent_replay: true,
                completed_today,
                remaining_today,
                later_debit_turns: 0,
            });
        }

        let attempt = task
            .attempts
            .get_mut(attempt_id)
            .context("Unknown attempt_id for task")?;
        ensure!(
            matches!(attempt, AttemptStatus::InProgress),
            "Only an in-progress attempt can be marked completed; open a fresh retry attempt first"
        );
        ensure!(
            (day.completed_task_ids.len() as u32) < claims.completed_tasks_per_day,
            "Daily free completed-task allowance already reached for this device and UTC day"
        );

        *attempt = AttemptStatus::Completed;
        task.completed_attempt_id = Some(attempt_id.to_owned());
        day.completed_task_ids.insert(task_id.to_owned());
        let completed_today = day.completed_task_ids.len() as u32;
        next.later_debit_turns = 0;
        let remaining_today = claims
            .completed_tasks_per_day
            .saturating_sub(completed_today);

        let bytes = encode_ledger(&next)?;
        write_private_atomic(&self.path, &bytes)?;
        self.state = next;

        Ok(AllowanceCompletion {
            device_id: device_id.to_owned(),
            task_id: task_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
            utc_day: resolved_day,
            newly_counted: true,
            idempotent_replay: false,
            completed_today,
            remaining_today,
            later_debit_turns: 0,
        })
    }

    pub fn audit_summary(&self) -> DailyAllowanceAuditSummary {
        let mut total_completed_tasks = 0u64;
        let mut total_interrupted_or_failed_attempts = 0u64;
        for days in self.state.devices.values() {
            for day in days.values() {
                total_completed_tasks =
                    total_completed_tasks.saturating_add(day.completed_task_ids.len() as u64);
                total_interrupted_or_failed_attempts = total_interrupted_or_failed_attempts
                    .saturating_add(day.interrupted_or_failed_attempts);
            }
        }
        let claims = self.policy.claims();
        DailyAllowanceAuditSummary {
            policy_id: self.policy.id().clone(),
            room: claims.room.clone(),
            completed_tasks_per_day: claims.completed_tasks_per_day,
            donated_pool_only: claims.donated_pool_only,
            later_debit_allowed: claims.later_debit_allowed,
            later_debit_turns: 0,
            tracked_devices: self.state.devices.len(),
            total_completed_tasks,
            total_interrupted_or_failed_attempts,
        }
    }
}

// ============================================================================
// Part B — ADR-05 Conservative Fixed Pilot Timē Tariff & Linked-Device Ledger
// ============================================================================

/// Independently verifiable contribution work classes under ADR-05.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkClass {
    CpuVerifiedCitation,
    SelectiveStorageAvailability,
    VerifiedBandwidthDelivery,
}

/// Fixed pilot earning rate for one verified work class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TariffRate {
    pub class: WorkClass,
    pub turns_per_verified_unit: u64,
    pub max_units_per_receipt: u64,
}

impl TariffRate {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_VALUE).contains(&self.turns_per_verified_unit),
            "turns_per_verified_unit must be positive and bounded"
        );
        ensure!(
            (1..=MAX_VALUE).contains(&self.max_units_per_receipt),
            "max_units_per_receipt must be positive and bounded"
        );
        let max_receipt_turns = self
            .turns_per_verified_unit
            .checked_mul(self.max_units_per_receipt)
            .context("Tariff rate maximum receipt credit overflow")?;
        ensure!(
            max_receipt_turns <= MAX_VALUE,
            "Tariff rate maximum receipt credit exceeds representation bounds"
        );
        Ok(())
    }
}

fn tariff_rates<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<TariffRate>, D::Error> {
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct ObjectRate(#[serde(deserialize_with = "object")] TariffRate);
    Vec::<ObjectRate>::deserialize(deserializer)
        .map(|values| values.into_iter().map(|value| value.0).collect())
}

/// Room-governed ADR-05 conservative fixed pilot Timē earning tariff claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PilotTariffClaims {
    pub version: u8,
    pub room: String,
    pub issuer: PublicKey,
    pub linked_device_daily_cap_turns: u64,
    pub max_linked_devices: u8,
    #[serde(deserialize_with = "tariff_rates")]
    pub rates: Vec<TariffRate>,
    pub verified_outcome_only: bool,
}

impl PilotTariffClaims {
    /// ADR-05 conservative fixed pilot tariff constructor.
    ///
    /// Rates are strictly conservative, fixed per room policy, capped per
    /// receipt and per participant across up to 3 linked devices (`12` turns/day
    /// combined), and require `verified_outcome_only = true`.
    pub fn adr05_conservative_pilot(room: String, issuer: PublicKey) -> Result<Self> {
        let claims = Self {
            version: PILOT_TARIFF_VERSION,
            room,
            issuer,
            linked_device_daily_cap_turns: ADR05_PILOT_DAILY_CAP_TURNS,
            max_linked_devices: ADR05_PILOT_MAX_LINKED_DEVICES,
            rates: vec![
                TariffRate {
                    class: WorkClass::CpuVerifiedCitation,
                    turns_per_verified_unit: 2,
                    max_units_per_receipt: 2,
                },
                TariffRate {
                    class: WorkClass::SelectiveStorageAvailability,
                    turns_per_verified_unit: 1,
                    max_units_per_receipt: 4,
                },
                TariffRate {
                    class: WorkClass::VerifiedBandwidthDelivery,
                    turns_per_verified_unit: 1,
                    max_units_per_receipt: 4,
                },
            ],
            verified_outcome_only: true,
        };
        claims.validate()?;
        Ok(claims)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == PILOT_TARIFF_VERSION,
            "Unsupported pilot tariff version"
        );
        ensure!(
            crate::valid_id(&self.room),
            "Invalid room identifier in pilot tariff"
        );
        self.issuer.canonical_verifying_key()?;
        ensure!(
            self.verified_outcome_only,
            "ADR-05 pilot tariff must require verified_outcome_only = true"
        );
        ensure!(
            (1..=MAX_VALUE).contains(&self.linked_device_daily_cap_turns),
            "linked_device_daily_cap_turns must be positive and bounded"
        );
        ensure!(
            (1..=MAX_LINKED_DEVICES_LIMIT).contains(&self.max_linked_devices),
            "max_linked_devices must be within 1..=16"
        );
        ensure!(
            (1..=3).contains(&self.rates.len())
                && self
                    .rates
                    .windows(2)
                    .all(|pair| pair[0].class < pair[1].class),
            "Tariff rates must be a sorted unique bounded list"
        );
        for rate in &self.rates {
            rate.validate()?;
            ensure!(
                rate.turns_per_verified_unit <= self.linked_device_daily_cap_turns,
                "Single-unit tariff rate exceeds linked_device_daily_cap_turns"
            );
        }
        bounded(self)?;
        Ok(())
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        Ok(Digest::hash(domain_bytes(PILOT_TARIFF_ID_DOMAIN, self)?))
    }

    pub fn rate_for(&self, class: WorkClass) -> Option<&TariffRate> {
        self.rates.iter().find(|rate| rate.class == class)
    }
}

/// P-256 low-S signed ADR-05 conservative fixed pilot tariff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPilotTariff {
    #[serde(deserialize_with = "object")]
    pub claims: PilotTariffClaims,
    pub signature: Signature,
}

/// Alias matching the ADR-05 tariff naming convention.
pub type ConservativePilotTariff = SignedPilotTariff;

impl SignedPilotTariff {
    pub fn issue(claims: PilotTariffClaims, issuer: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.issuer == PublicKey::from_signing_key(issuer),
            "Pilot tariff signing key differs from claims.issuer"
        );
        let result = Self {
            signature: sign_low_s(PILOT_TARIFF_DOMAIN, &claims, issuer)?,
            claims,
        };
        result.canonical_bytes()?;
        Ok(result)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        bounded(self)
    }

    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_BYTES && bytes.first() == Some(&b'{'),
            "Invalid pilot tariff object size or shape"
        );
        let signed: Self = serde_json::from_slice(bytes)?;
        ensure!(
            signed.canonical_bytes()? == bytes,
            "Noncanonical pilot tariff"
        );
        Ok(signed)
    }

    pub fn verify(
        &self,
        room: &str,
        issuer: &PublicKey,
        pin: &Digest,
    ) -> Result<VerifiedPilotTariff> {
        self.canonical_bytes()?;
        ensure!(
            self.claims.room == room && &self.claims.issuer == issuer,
            "Pilot tariff differs from room or issuer pin"
        );
        let id = self.claims.id()?;
        ensure!(
            &id == pin,
            "Pilot tariff differs from independent digest pin"
        );
        verify_low_s(PILOT_TARIFF_DOMAIN, &self.claims, &self.signature, issuer)?;
        Ok(VerifiedPilotTariff {
            envelope: self.clone(),
            id,
        })
    }
}

/// Constructible only by explicit signature and pin verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPilotTariff {
    envelope: SignedPilotTariff,
    id: Digest,
}

impl VerifiedPilotTariff {
    pub fn id(&self) -> &Digest {
        &self.id
    }

    pub fn claims(&self) -> &PilotTariffClaims {
        &self.envelope.claims
    }

    pub fn envelope(&self) -> &SignedPilotTariff {
        &self.envelope
    }

    /// Pure deterministic credit calculation before applying the participant's
    /// linked-device daily cap. Non-`VerifiedEligible` statuses strictly return `0`.
    pub fn quote_verified_turns(
        &self,
        class: WorkClass,
        eligible_units: u64,
        status: OutcomeStatus,
    ) -> Result<u64> {
        let rate = self
            .claims()
            .rate_for(class)
            .context("Work class is not configured in this pilot tariff")?;
        ensure!(
            eligible_units <= rate.max_units_per_receipt,
            "eligible_units exceeds tariff max_units_per_receipt"
        );
        if !status.earns_credit() {
            return Ok(0);
        }
        eligible_units
            .checked_mul(rate.turns_per_verified_unit)
            .context("Pilot tariff credit calculation overflow")
    }
}

/// Distinct audited service-delivery observation fields.
///
/// Requested, transmitted, retried, and accepted bytes are kept strictly
/// separate. Hardware CPU time and energy remain `None` unless actually
/// measured on the target device; unknown measurements are never fabricated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceObservation {
    pub requested_bytes: u64,
    pub transmitted_bytes: u64,
    pub retried_bytes: u64,
    pub accepted_bytes: u64,
    pub elapsed_ms: u64,
    pub peak_memory_bytes: u64,
    #[serde(default)]
    pub measured_cpu_ms: Option<u64>,
    #[serde(default)]
    pub measured_energy_uj: Option<u64>,
}

impl ServiceObservation {
    /// Construct an observation with hardware CPU and energy telemetry
    /// explicitly marked unknown (`None`).
    pub fn without_hardware_telemetry(
        requested_bytes: u64,
        transmitted_bytes: u64,
        retried_bytes: u64,
        accepted_bytes: u64,
        elapsed_ms: u64,
        peak_memory_bytes: u64,
    ) -> Self {
        Self {
            requested_bytes,
            transmitted_bytes,
            retried_bytes,
            accepted_bytes,
            elapsed_ms,
            peak_memory_bytes,
            measured_cpu_ms: None,
            measured_energy_uj: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        for value in [
            self.requested_bytes,
            self.transmitted_bytes,
            self.retried_bytes,
            self.accepted_bytes,
            self.elapsed_ms,
            self.peak_memory_bytes,
        ] {
            ensure!(
                value <= MAX_VALUE,
                "Service observation field exceeds representation bounds"
            );
        }
        if let Some(cpu_ms) = self.measured_cpu_ms {
            ensure!(
                cpu_ms <= MAX_VALUE,
                "measured_cpu_ms exceeds representation bounds"
            );
        }
        if let Some(energy_uj) = self.measured_energy_uj {
            ensure!(
                energy_uj <= MAX_VALUE,
                "measured_energy_uj exceeds representation bounds"
            );
        }
        Ok(())
    }
}

/// Independent outcome verification disposition. Only `VerifiedEligible` may
/// earn Timē under ADR-05; every other disposition records audit telemetry
/// and earns strictly `0` turns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeStatus {
    VerifiedEligible,
    RawWorkerOnly,
    RetryOnly,
    UnapprovedOutput,
    Rejected,
}

impl OutcomeStatus {
    pub fn earns_credit(self) -> bool {
        matches!(self, Self::VerifiedEligible)
    }
}

/// Verifier-attested outcome claims bound to a pinned pilot tariff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeReceiptClaims {
    pub version: u8,
    pub tariff_id: Digest,
    pub receipt_id: String,
    pub participant_id: String,
    pub device_id: String,
    pub provider_id: String,
    pub class: WorkClass,
    pub eligible_units: u64,
    pub status: OutcomeStatus,
    #[serde(deserialize_with = "object")]
    pub observation: ServiceObservation,
    pub utc_day: u64,
}

impl OutcomeReceiptClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == OUTCOME_RECEIPT_VERSION,
            "Unsupported outcome receipt version"
        );
        ensure!(valid_label(&self.receipt_id), "Invalid receipt_id");
        ensure!(valid_label(&self.participant_id), "Invalid participant_id");
        ensure!(valid_label(&self.device_id), "Invalid device_id");
        ensure!(valid_label(&self.provider_id), "Invalid provider_id");
        ensure!(
            self.eligible_units <= MAX_VALUE,
            "eligible_units exceeds representation bounds"
        );
        self.observation.validate()?;
        valid_utc_day(self.utc_day)?;
        bounded(self)?;
        Ok(())
    }
}

/// P-256 low-S signed outcome receipt issued by the room/outcome verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOutcomeReceipt {
    #[serde(deserialize_with = "object")]
    pub claims: OutcomeReceiptClaims,
    pub signature: Signature,
}

impl SignedOutcomeReceipt {
    pub fn issue(
        claims: OutcomeReceiptClaims,
        tariff: &VerifiedPilotTariff,
        issuer: &SigningKey,
    ) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.tariff_id == *tariff.id(),
            "Outcome receipt tariff_id differs from selected verified tariff"
        );
        ensure!(
            tariff.claims().issuer == PublicKey::from_signing_key(issuer),
            "Outcome receipt signing key differs from tariff issuer"
        );
        let rate = tariff
            .claims()
            .rate_for(claims.class)
            .context("Outcome receipt work class is not configured in tariff")?;
        ensure!(
            claims.eligible_units <= rate.max_units_per_receipt,
            "Outcome receipt eligible_units exceeds tariff max_units_per_receipt"
        );
        let result = Self {
            signature: sign_low_s(OUTCOME_RECEIPT_DOMAIN, &claims, issuer)?,
            claims,
        };
        result.canonical_bytes()?;
        Ok(result)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        bounded(self)
    }

    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_BYTES && bytes.first() == Some(&b'{'),
            "Invalid outcome receipt object size or shape"
        );
        let signed: Self = serde_json::from_slice(bytes)?;
        ensure!(
            signed.canonical_bytes()? == bytes,
            "Noncanonical outcome receipt"
        );
        Ok(signed)
    }

    pub fn id(&self) -> Result<Digest> {
        Ok(Digest::hash(domain_bytes(OUTCOME_RECEIPT_ID_DOMAIN, self)?))
    }

    pub fn verify(&self, tariff: &VerifiedPilotTariff) -> Result<Digest> {
        self.canonical_bytes()?;
        ensure!(
            self.claims.tariff_id == *tariff.id(),
            "Outcome receipt tariff_id differs from verified pilot tariff"
        );
        let rate = tariff
            .claims()
            .rate_for(self.claims.class)
            .context("Outcome receipt work class is not configured in tariff")?;
        ensure!(
            self.claims.eligible_units <= rate.max_units_per_receipt,
            "Outcome receipt eligible_units exceeds tariff max_units_per_receipt"
        );
        verify_low_s(
            OUTCOME_RECEIPT_DOMAIN,
            &self.claims,
            &self.signature,
            &tariff.claims().issuer,
        )?;
        self.id()
    }
}

/// Deterministic decision returned for each receipt submitted to
/// `LinkedDeviceEarningLedger::record_outcome`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeCreditDecision {
    pub receipt_id: String,
    pub receipt_digest: Digest,
    pub participant_id: String,
    pub device_id: String,
    pub provider_id: String,
    pub utc_day: u64,
    pub status: OutcomeStatus,
    pub accepted: bool,
    pub duplicate_replay: bool,
    pub raw_calculated_turns: u64,
    pub credited_turns: u64,
    pub cap_clipped_turns: u64,
    pub participant_day_earned_turns: u64,
    pub remaining_daily_cap_turns: u64,
}

/// Durable audited entry retained for every non-duplicate verified receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedOutcomeEntry {
    pub receipt_digest: Digest,
    pub participant_id: String,
    pub device_id: String,
    pub provider_id: String,
    pub class: WorkClass,
    pub eligible_units: u64,
    pub status: OutcomeStatus,
    #[serde(deserialize_with = "object")]
    pub observation: ServiceObservation,
    pub utc_day: u64,
    pub credited_turns: u64,
    pub cap_clipped_turns: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ParticipantEarningState {
    linked_devices: BTreeSet<String>,
    providers_seen: BTreeSet<String>,
    daily_earned_turns: BTreeMap<String, u64>,
    offered_receipts: u64,
    requested_bytes_total: u64,
    transmitted_bytes_total: u64,
    retried_bytes_total: u64,
    accepted_bytes_total: u64,
    earned_turns_total: u64,
}

impl ParticipantEarningState {
    fn earned_on_day(&self, utc_day: u64) -> u64 {
        self.daily_earned_turns
            .get(&utc_day.to_string())
            .copied()
            .unwrap_or(0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EarningLedgerFile {
    version: u8,
    #[serde(deserialize_with = "object")]
    tariff: SignedPilotTariff,
    tariff_id: Digest,
    offered_receipts: u64,
    verified_eligible_receipts: u64,
    non_earning_receipts: u64,
    duplicate_receipts_rejected: u64,
    requested_bytes_total: u64,
    transmitted_bytes_total: u64,
    retried_bytes_total: u64,
    accepted_bytes_total: u64,
    earned_turns_total: u64,
    cap_clipped_turns_total: u64,
    providers_seen: BTreeSet<String>,
    device_owners: BTreeMap<String, String>,
    participants: BTreeMap<String, ParticipantEarningState>,
    seen_receipts: BTreeMap<String, RecordedOutcomeEntry>,
}

impl EarningLedgerFile {
    fn verify_and_extract_tariff(
        &self,
        expected_pin: Option<(&str, &PublicKey, &Digest)>,
    ) -> Result<VerifiedPilotTariff> {
        ensure!(
            self.version == PILOT_TARIFF_VERSION,
            "Unsupported linked-device earning ledger version"
        );
        let verified = match expected_pin {
            Some((room, issuer, pin)) => {
                ensure!(
                    &self.tariff_id == pin,
                    "Retained earning ledger tariff_id differs from pin"
                );
                self.tariff.verify(room, issuer, pin)?
            }
            None => self.tariff.verify(
                &self.tariff.claims.room,
                &self.tariff.claims.issuer,
                &self.tariff_id,
            )?,
        };
        let claims = verified.claims();

        let mut recomputed_offered = 0u64;
        let mut recomputed_verified = 0u64;
        let mut recomputed_non_earning = 0u64;
        let mut recomputed_requested = 0u64;
        let mut recomputed_transmitted = 0u64;
        let mut recomputed_retried = 0u64;
        let mut recomputed_accepted = 0u64;
        let mut recomputed_earned = 0u64;
        let mut recomputed_clipped = 0u64;
        let mut recomputed_providers = BTreeSet::new();
        let mut recomputed_device_owners: BTreeMap<String, String> = BTreeMap::new();
        let mut recomputed_participants: BTreeMap<String, ParticipantEarningState> =
            BTreeMap::new();

        for (receipt_id, entry) in &self.seen_receipts {
            ensure!(
                valid_label(receipt_id)
                    && valid_label(&entry.participant_id)
                    && valid_label(&entry.device_id)
                    && valid_label(&entry.provider_id),
                "Corrupt earning ledger: invalid identifier in recorded receipt"
            );
            valid_utc_day(entry.utc_day)?;
            entry.observation.validate()?;
            let expected_raw =
                verified.quote_verified_turns(entry.class, entry.eligible_units, entry.status)?;
            if !entry.status.earns_credit() {
                ensure!(
                    entry.credited_turns == 0 && entry.cap_clipped_turns == 0,
                    "Corrupt earning ledger: non-VerifiedEligible receipt credited turns"
                );
                recomputed_non_earning = recomputed_non_earning
                    .checked_add(1)
                    .context("Non-earning receipt counter overflow")?;
            } else {
                ensure!(
                    entry.credited_turns.checked_add(entry.cap_clipped_turns) == Some(expected_raw),
                    "Corrupt earning ledger: credited + clipped turns disagree with tariff rate"
                );
                recomputed_verified = recomputed_verified
                    .checked_add(1)
                    .context("Verified receipt counter overflow")?;
            }

            if let Some(owner) = recomputed_device_owners.get(&entry.device_id) {
                ensure!(
                    owner == &entry.participant_id,
                    "Corrupt earning ledger: device linked to multiple participants"
                );
            } else {
                recomputed_device_owners
                    .insert(entry.device_id.clone(), entry.participant_id.clone());
            }

            recomputed_offered = recomputed_offered
                .checked_add(1)
                .context("Offered receipt counter overflow")?;
            recomputed_requested = recomputed_requested
                .checked_add(entry.observation.requested_bytes)
                .context("Requested bytes counter overflow")?;
            recomputed_transmitted = recomputed_transmitted
                .checked_add(entry.observation.transmitted_bytes)
                .context("Transmitted bytes counter overflow")?;
            recomputed_retried = recomputed_retried
                .checked_add(entry.observation.retried_bytes)
                .context("Retried bytes counter overflow")?;
            recomputed_accepted = recomputed_accepted
                .checked_add(entry.observation.accepted_bytes)
                .context("Accepted bytes counter overflow")?;
            recomputed_earned = recomputed_earned
                .checked_add(entry.credited_turns)
                .context("Earned turns counter overflow")?;
            recomputed_clipped = recomputed_clipped
                .checked_add(entry.cap_clipped_turns)
                .context("Clipped turns counter overflow")?;
            recomputed_providers.insert(entry.provider_id.clone());

            let participant = recomputed_participants
                .entry(entry.participant_id.clone())
                .or_default();
            participant.linked_devices.insert(entry.device_id.clone());
            ensure!(
                participant.linked_devices.len() <= usize::from(claims.max_linked_devices),
                "Corrupt earning ledger: participant exceeds max_linked_devices"
            );
            participant.providers_seen.insert(entry.provider_id.clone());
            participant.offered_receipts = participant
                .offered_receipts
                .checked_add(1)
                .context("Participant receipt counter overflow")?;
            participant.requested_bytes_total = participant
                .requested_bytes_total
                .checked_add(entry.observation.requested_bytes)
                .context("Participant requested bytes overflow")?;
            participant.transmitted_bytes_total = participant
                .transmitted_bytes_total
                .checked_add(entry.observation.transmitted_bytes)
                .context("Participant transmitted bytes overflow")?;
            participant.retried_bytes_total = participant
                .retried_bytes_total
                .checked_add(entry.observation.retried_bytes)
                .context("Participant retried bytes overflow")?;
            participant.accepted_bytes_total = participant
                .accepted_bytes_total
                .checked_add(entry.observation.accepted_bytes)
                .context("Participant accepted bytes overflow")?;
            participant.earned_turns_total = participant
                .earned_turns_total
                .checked_add(entry.credited_turns)
                .context("Participant earned turns overflow")?;

            let day_key = entry.utc_day.to_string();
            let day_total = participant.daily_earned_turns.entry(day_key).or_insert(0);
            *day_total = day_total
                .checked_add(entry.credited_turns)
                .context("Participant daily earned turns overflow")?;
            ensure!(
                *day_total <= claims.linked_device_daily_cap_turns,
                "Corrupt earning ledger: participant daily earned turns exceed cap"
            );
        }

        ensure!(
            self.offered_receipts == recomputed_offered
                && self.verified_eligible_receipts == recomputed_verified
                && self.non_earning_receipts == recomputed_non_earning
                && self.requested_bytes_total == recomputed_requested
                && self.transmitted_bytes_total == recomputed_transmitted
                && self.retried_bytes_total == recomputed_retried
                && self.accepted_bytes_total == recomputed_accepted
                && self.earned_turns_total == recomputed_earned
                && self.cap_clipped_turns_total == recomputed_clipped
                && self.providers_seen == recomputed_providers
                && self.device_owners == recomputed_device_owners
                && self.participants == recomputed_participants,
            "Corrupt earning ledger: aggregate counters disagree with recorded receipts"
        );

        Ok(verified)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipantAuditSummary {
    pub participant_id: String,
    pub linked_devices: Vec<String>,
    pub providers_seen: Vec<String>,
    pub offered_receipts: u64,
    pub requested_bytes_total: u64,
    pub transmitted_bytes_total: u64,
    pub retried_bytes_total: u64,
    pub accepted_bytes_total: u64,
    pub earned_turns_total: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EarningLedgerAuditSummary {
    pub tariff_id: Digest,
    pub room: String,
    pub linked_device_daily_cap_turns: u64,
    pub max_linked_devices: u8,
    pub verified_outcome_only: bool,
    pub offered_receipts: u64,
    pub verified_eligible_receipts: u64,
    pub non_earning_receipts: u64,
    pub duplicate_receipts_rejected: u64,
    pub requested_bytes_total: u64,
    pub transmitted_bytes_total: u64,
    pub retried_bytes_total: u64,
    pub accepted_bytes_total: u64,
    pub earned_turns_total: u64,
    pub cap_clipped_turns_total: u64,
    pub providers_seen: Vec<String>,
    pub participants: Vec<ParticipantAuditSummary>,
}

/// Durable ADR-05 linked-device earning ledger persisted atomically in an
/// owner-private `0600` JSON file inside a `0700` directory.
#[derive(Clone, Debug)]
pub struct LinkedDeviceEarningLedger {
    path: PathBuf,
    tariff: VerifiedPilotTariff,
    state: EarningLedgerFile,
}

impl LinkedDeviceEarningLedger {
    /// Create a fresh durable earning ledger at `path`. Refuses to overwrite
    /// an existing file.
    pub fn create(path: impl AsRef<Path>, tariff: &VerifiedPilotTariff) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        ensure_private_parent_dir(&path, true)?;
        ensure!(
            !path_exists_no_follow(&path)?,
            "Linked-device earning ledger already exists at destination"
        );
        let state = EarningLedgerFile {
            version: PILOT_TARIFF_VERSION,
            tariff: tariff.envelope().clone(),
            tariff_id: tariff.id().clone(),
            offered_receipts: 0,
            verified_eligible_receipts: 0,
            non_earning_receipts: 0,
            duplicate_receipts_rejected: 0,
            requested_bytes_total: 0,
            transmitted_bytes_total: 0,
            retried_bytes_total: 0,
            accepted_bytes_total: 0,
            earned_turns_total: 0,
            cap_clipped_turns_total: 0,
            providers_seen: BTreeSet::new(),
            device_owners: BTreeMap::new(),
            participants: BTreeMap::new(),
            seen_receipts: BTreeMap::new(),
        };
        let bytes = encode_ledger(&state)?;
        write_private_atomic(&path, &bytes)?;
        Ok(Self {
            path,
            tariff: tariff.clone(),
            state,
        })
    }

    /// Cold-reopen an existing durable earning ledger and verify permissions,
    /// signed pilot tariff, linked-device caps, and exact counter consistency.
    pub fn open_and_verify(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let bytes = read_private_verified(&path)?;
        let state: EarningLedgerFile = serde_json::from_slice(&bytes)?;
        let tariff = state.verify_and_extract_tariff(None)?;
        Ok(Self {
            path,
            tariff,
            state,
        })
    }

    /// Cold-reopen and additionally verify independent room, issuer, and
    /// tariff digest pins.
    pub fn open_and_verify_pinned(
        path: impl AsRef<Path>,
        room: &str,
        issuer: &PublicKey,
        tariff_pin: &Digest,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let bytes = read_private_verified(&path)?;
        let state: EarningLedgerFile = serde_json::from_slice(&bytes)?;
        let tariff = state.verify_and_extract_tariff(Some((room, issuer, tariff_pin)))?;
        Ok(Self {
            path,
            tariff,
            state,
        })
    }

    /// Open and pin-verify an existing ledger, or create a new one if absent.
    pub fn open_or_create(path: impl AsRef<Path>, tariff: &VerifiedPilotTariff) -> Result<Self> {
        let path_ref = path.as_ref();
        let _ = ledger_parent(path_ref)?;
        if path_exists_no_follow(path_ref)? {
            Self::open_and_verify_pinned(
                path_ref,
                &tariff.claims().room,
                &tariff.claims().issuer,
                tariff.id(),
            )
        } else {
            Self::create(path_ref, tariff)
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn tariff(&self) -> &VerifiedPilotTariff {
        &self.tariff
    }

    pub fn offered_receipts(&self) -> u64 {
        self.state.offered_receipts
    }

    pub fn verified_eligible_receipts(&self) -> u64 {
        self.state.verified_eligible_receipts
    }

    pub fn non_earning_receipts(&self) -> u64 {
        self.state.non_earning_receipts
    }

    pub fn duplicate_receipts_rejected(&self) -> u64 {
        self.state.duplicate_receipts_rejected
    }

    pub fn requested_bytes_total(&self) -> u64 {
        self.state.requested_bytes_total
    }

    pub fn transmitted_bytes_total(&self) -> u64 {
        self.state.transmitted_bytes_total
    }

    pub fn retried_bytes_total(&self) -> u64 {
        self.state.retried_bytes_total
    }

    pub fn accepted_bytes_total(&self) -> u64 {
        self.state.accepted_bytes_total
    }

    pub fn earned_turns_total(&self) -> u64 {
        self.state.earned_turns_total
    }

    pub fn cap_clipped_turns_total(&self) -> u64 {
        self.state.cap_clipped_turns_total
    }

    pub fn participant_earned_on_day(&self, participant_id: &str, utc_day: u64) -> u64 {
        self.state
            .participants
            .get(participant_id)
            .map(|p| p.earned_on_day(utc_day))
            .unwrap_or(0)
    }

    pub fn participant_remaining_daily_cap(&self, participant_id: &str, utc_day: u64) -> u64 {
        self.tariff
            .claims()
            .linked_device_daily_cap_turns
            .saturating_sub(self.participant_earned_on_day(participant_id, utc_day))
    }

    pub fn participant_linked_devices(&self, participant_id: &str) -> Vec<String> {
        self.state
            .participants
            .get(participant_id)
            .map(|p| p.linked_devices.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn recorded_receipt(&self, receipt_id: &str) -> Option<&RecordedOutcomeEntry> {
        self.state.seen_receipts.get(receipt_id)
    }

    /// Verify and record one signed outcome receipt under ADR-05 rules:
    ///
    /// - Cryptographic signature and tariff binding fail closed before state
    ///   changes.
    /// - Duplicate `receipt_id` (across cold reopen or provider/supplier
    ///   transitions) is idempotently rejected with strictly `0` turns earned
    ///   and without double-counting offered/byte totals.
    /// - Enforces `max_linked_devices` per `participant_id` and rejects
    ///   re-binding an already-linked `device_id` to a different participant.
    /// - Any receipt with `status != OutcomeStatus::VerifiedEligible` records
    ///   audit telemetry and earns strictly `0` turns.
    /// - Multiple linked devices of one `participant_id` share one combined
    ///   daily cap (`linked_device_daily_cap_turns`) per UTC day.
    pub fn record_outcome(
        &mut self,
        receipt: &SignedOutcomeReceipt,
    ) -> Result<OutcomeCreditDecision> {
        let receipt_digest = receipt.verify(&self.tariff)?;
        let tariff_claims = self.tariff.claims();
        ensure!(
            tariff_claims.verified_outcome_only,
            "ADR-05 tariff must enforce verified_outcome_only = true"
        );
        let claims = &receipt.claims;
        let daily_cap = tariff_claims.linked_device_daily_cap_turns;

        // Idempotent replay protection on receipt_id across cold reopen and
        // supplier/provider changes.
        if self.state.seen_receipts.contains_key(&claims.receipt_id) {
            let mut next = self.state.clone();
            next.duplicate_receipts_rejected = next
                .duplicate_receipts_rejected
                .checked_add(1)
                .context("Duplicate receipt counter overflow")?;
            let bytes = encode_ledger(&next)?;
            write_private_atomic(&self.path, &bytes)?;
            self.state = next;

            let participant_day_earned =
                self.participant_earned_on_day(&claims.participant_id, claims.utc_day);
            return Ok(OutcomeCreditDecision {
                receipt_id: claims.receipt_id.clone(),
                receipt_digest,
                participant_id: claims.participant_id.clone(),
                device_id: claims.device_id.clone(),
                provider_id: claims.provider_id.clone(),
                utc_day: claims.utc_day,
                status: claims.status,
                accepted: false,
                duplicate_replay: true,
                raw_calculated_turns: 0,
                credited_turns: 0,
                cap_clipped_turns: 0,
                participant_day_earned_turns: participant_day_earned,
                remaining_daily_cap_turns: daily_cap.saturating_sub(participant_day_earned),
            });
        }

        // Fail closed if device_id is already linked to another participant.
        if let Some(existing_owner) = self.state.device_owners.get(&claims.device_id) {
            ensure!(
                existing_owner == &claims.participant_id,
                "Device is already linked to another participant"
            );
        }

        let raw_calculated_turns =
            self.tariff
                .quote_verified_turns(claims.class, claims.eligible_units, claims.status)?;

        let mut next = self.state.clone();
        let participant = next
            .participants
            .entry(claims.participant_id.clone())
            .or_default();

        if !participant.linked_devices.contains(&claims.device_id) {
            ensure!(
                participant.linked_devices.len() < usize::from(tariff_claims.max_linked_devices),
                "Participant has reached max_linked_devices cap"
            );
            participant.linked_devices.insert(claims.device_id.clone());
        }
        next.device_owners
            .insert(claims.device_id.clone(), claims.participant_id.clone());

        let day_key = claims.utc_day.to_string();
        let already_earned_today = participant.earned_on_day(claims.utc_day);
        let remaining_before = daily_cap.saturating_sub(already_earned_today);
        let credited_turns = if claims.status.earns_credit() {
            raw_calculated_turns.min(remaining_before)
        } else {
            0
        };
        let cap_clipped_turns = if claims.status.earns_credit() {
            raw_calculated_turns.saturating_sub(credited_turns)
        } else {
            0
        };

        let day_entry = participant.daily_earned_turns.entry(day_key).or_insert(0);
        *day_entry = day_entry
            .checked_add(credited_turns)
            .context("Participant daily earned turns overflow")?;
        let participant_day_earned_turns = *day_entry;
        let remaining_daily_cap_turns = daily_cap.saturating_sub(participant_day_earned_turns);

        participant
            .providers_seen
            .insert(claims.provider_id.clone());
        participant.offered_receipts = participant
            .offered_receipts
            .checked_add(1)
            .context("Participant offered receipt counter overflow")?;
        participant.requested_bytes_total = participant
            .requested_bytes_total
            .checked_add(claims.observation.requested_bytes)
            .context("Participant requested bytes overflow")?;
        participant.transmitted_bytes_total = participant
            .transmitted_bytes_total
            .checked_add(claims.observation.transmitted_bytes)
            .context("Participant transmitted bytes overflow")?;
        participant.retried_bytes_total = participant
            .retried_bytes_total
            .checked_add(claims.observation.retried_bytes)
            .context("Participant retried bytes overflow")?;
        participant.accepted_bytes_total = participant
            .accepted_bytes_total
            .checked_add(claims.observation.accepted_bytes)
            .context("Participant accepted bytes overflow")?;
        participant.earned_turns_total = participant
            .earned_turns_total
            .checked_add(credited_turns)
            .context("Participant earned turns overflow")?;

        next.offered_receipts = next
            .offered_receipts
            .checked_add(1)
            .context("Offered receipt counter overflow")?;
        if claims.status.earns_credit() {
            next.verified_eligible_receipts = next
                .verified_eligible_receipts
                .checked_add(1)
                .context("Verified receipt counter overflow")?;
        } else {
            next.non_earning_receipts = next
                .non_earning_receipts
                .checked_add(1)
                .context("Non-earning receipt counter overflow")?;
        }
        next.requested_bytes_total = next
            .requested_bytes_total
            .checked_add(claims.observation.requested_bytes)
            .context("Requested bytes counter overflow")?;
        next.transmitted_bytes_total = next
            .transmitted_bytes_total
            .checked_add(claims.observation.transmitted_bytes)
            .context("Transmitted bytes counter overflow")?;
        next.retried_bytes_total = next
            .retried_bytes_total
            .checked_add(claims.observation.retried_bytes)
            .context("Retried bytes counter overflow")?;
        next.accepted_bytes_total = next
            .accepted_bytes_total
            .checked_add(claims.observation.accepted_bytes)
            .context("Accepted bytes counter overflow")?;
        next.earned_turns_total = next
            .earned_turns_total
            .checked_add(credited_turns)
            .context("Earned turns counter overflow")?;
        next.cap_clipped_turns_total = next
            .cap_clipped_turns_total
            .checked_add(cap_clipped_turns)
            .context("Clipped turns counter overflow")?;
        next.providers_seen.insert(claims.provider_id.clone());
        next.seen_receipts.insert(
            claims.receipt_id.clone(),
            RecordedOutcomeEntry {
                receipt_digest: receipt_digest.clone(),
                participant_id: claims.participant_id.clone(),
                device_id: claims.device_id.clone(),
                provider_id: claims.provider_id.clone(),
                class: claims.class,
                eligible_units: claims.eligible_units,
                status: claims.status,
                observation: claims.observation.clone(),
                utc_day: claims.utc_day,
                credited_turns,
                cap_clipped_turns,
            },
        );

        let bytes = encode_ledger(&next)?;
        write_private_atomic(&self.path, &bytes)?;
        self.state = next;

        Ok(OutcomeCreditDecision {
            receipt_id: claims.receipt_id.clone(),
            receipt_digest,
            participant_id: claims.participant_id.clone(),
            device_id: claims.device_id.clone(),
            provider_id: claims.provider_id.clone(),
            utc_day: claims.utc_day,
            status: claims.status,
            accepted: true,
            duplicate_replay: false,
            raw_calculated_turns,
            credited_turns,
            cap_clipped_turns,
            participant_day_earned_turns,
            remaining_daily_cap_turns,
        })
    }

    pub fn audit_summary(&self) -> EarningLedgerAuditSummary {
        let claims = self.tariff.claims();
        let participants = self
            .state
            .participants
            .iter()
            .map(|(participant_id, state)| ParticipantAuditSummary {
                participant_id: participant_id.clone(),
                linked_devices: state.linked_devices.iter().cloned().collect(),
                providers_seen: state.providers_seen.iter().cloned().collect(),
                offered_receipts: state.offered_receipts,
                requested_bytes_total: state.requested_bytes_total,
                transmitted_bytes_total: state.transmitted_bytes_total,
                retried_bytes_total: state.retried_bytes_total,
                accepted_bytes_total: state.accepted_bytes_total,
                earned_turns_total: state.earned_turns_total,
            })
            .collect();
        EarningLedgerAuditSummary {
            tariff_id: self.tariff.id().clone(),
            room: claims.room.clone(),
            linked_device_daily_cap_turns: claims.linked_device_daily_cap_turns,
            max_linked_devices: claims.max_linked_devices,
            verified_outcome_only: claims.verified_outcome_only,
            offered_receipts: self.state.offered_receipts,
            verified_eligible_receipts: self.state.verified_eligible_receipts,
            non_earning_receipts: self.state.non_earning_receipts,
            duplicate_receipts_rejected: self.state.duplicate_receipts_rejected,
            requested_bytes_total: self.state.requested_bytes_total,
            transmitted_bytes_total: self.state.transmitted_bytes_total,
            retried_bytes_total: self.state.retried_bytes_total,
            accepted_bytes_total: self.state.accepted_bytes_total,
            earned_turns_total: self.state.earned_turns_total,
            cap_clipped_turns_total: self.state.cap_clipped_turns_total,
            providers_seen: self.state.providers_seen.iter().cloned().collect(),
            participants,
        }
    }
}

// ============================================================================
// Private Atomic Persistence Helpers (0700 Directory, 0600 File, No Symlinks)
// ============================================================================

fn encode_ledger<T: Serialize>(state: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(state)?;
    ensure!(
        bytes.len() <= MAX_LEDGER_BYTES,
        "Private ledger exceeds maximum byte limit"
    );
    Ok(bytes)
}

fn reject_raw_dot_or_nul(path: &Path) -> Result<()> {
    let raw = path.as_os_str().as_encoded_bytes();
    ensure!(!raw.is_empty(), "Private ledger path must not be empty");
    ensure!(
        !raw.contains(&0),
        "Private ledger path must not contain NUL bytes"
    );
    ensure!(
        !raw.split(|b| *b == b'/' || *b == b'\\')
            .any(|seg| seg == b"." || seg == b".."),
        "Private ledger path must not contain dot or parent directory aliases"
    );
    Ok(())
}

fn ledger_parent(path: &Path) -> Result<PathBuf> {
    reject_raw_dot_or_nul(path)?;
    ensure!(
        path.components().all(|c| matches!(
            c,
            Component::RootDir | Component::Prefix(_) | Component::Normal(_)
        )),
        "Private ledger path must not contain dot or parent directory aliases"
    );
    ensure!(
        path.file_name().is_some(),
        "Private ledger path must include a file name"
    );
    let abs = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    reject_raw_dot_or_nul(&abs)?;
    let parent = abs
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("Private ledger path requires a parent directory")?;
    Ok(parent.to_path_buf())
}

fn path_exists_no_follow(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn verify_private_dir_metadata(metadata: &fs::Metadata) -> Result<()> {
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "Private ledger directory must be an actual non-symlink directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o7777 == 0o700,
            "Private ledger directory must be owned by the current user with mode 0700"
        );
    }
    Ok(())
}

fn verify_private_file_metadata(metadata: &fs::Metadata) -> Result<()> {
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "Private ledger file must be a regular non-symlink file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o600
                && metadata.nlink() == 1,
            "Private ledger file must be owned mode 0600 without hardlink aliases"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn is_controlled_ancestor_dir(meta: &fs::Metadata, euid: libc::uid_t) -> bool {
    use std::os::unix::fs::MetadataExt;
    (meta.uid() == 0 || meta.uid() == euid)
        && ((meta.mode() & 0o022) == 0 || (meta.uid() == 0 && (meta.mode() & 0o1000) != 0))
}

#[cfg(unix)]
fn verify_dir_chain_unix(dir: &Path, create_if_missing: bool) -> Result<()> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::MetadataExt,
        },
    };

    let euid = unsafe { libc::geteuid() };
    let mut components = dir.components();
    ensure!(
        matches!(components.next(), Some(Component::RootDir)),
        "Private ledger parent path must start at filesystem root"
    );
    let mut normals = Vec::new();
    for component in components {
        match component {
            Component::Normal(seg) => normals.push(seg),
            _ => bail!("Private ledger parent path contains invalid component"),
        }
    }
    ensure!(
        !normals.is_empty(),
        "Private ledger parent directory cannot be filesystem root"
    );

    let dir_flags =
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: `c"/"` is NUL-terminated and flags open `/` read-only without following symlinks.
    let root_fd = unsafe { libc::openat(libc::AT_FDCWD, c"/".as_ptr(), dir_flags) };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("Failed to open root directory for private ledger");
    }
    // SAFETY: `root_fd` is a newly opened owned descriptor.
    let mut current = unsafe { File::from_raw_fd(root_fd) };
    let root_meta = current.metadata()?;
    ensure!(
        root_meta.is_dir() && is_controlled_ancestor_dir(&root_meta, euid),
        "Private ledger root ancestor is not controlled"
    );

    for (idx, seg) in normals.iter().enumerate() {
        let is_final = idx + 1 == normals.len();
        let c_seg = CString::new(seg.as_encoded_bytes())
            .context("Private ledger directory segment contains NUL byte")?;
        // SAFETY: `current` is an open directory fd and `c_seg` is a single NUL-terminated segment.
        let mut fd = unsafe { libc::openat(current.as_raw_fd(), c_seg.as_ptr(), dir_flags) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound && create_if_missing {
                // SAFETY: `current` is an already-verified controlled directory fd.
                let rc = unsafe { libc::mkdirat(current.as_raw_fd(), c_seg.as_ptr(), 0o700) };
                if rc == 0 {
                    current.sync_all()?;
                } else {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(mk_err.into());
                    }
                }
                // SAFETY: `current` and `c_seg` remain live; `O_NOFOLLOW | O_DIRECTORY` refuses symlinks.
                fd = unsafe { libc::openat(current.as_raw_fd(), c_seg.as_ptr(), dir_flags) };
                if fd < 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("Private ledger directory open after creation failed");
                }
            } else {
                return Err(err).context("Private ledger directory traversal failed");
            }
        }
        // SAFETY: `fd` is a newly opened owned descriptor.
        let next = unsafe { File::from_raw_fd(fd) };
        let meta = next.metadata()?;
        ensure!(
            meta.is_dir(),
            "Private ledger path component must be a directory"
        );
        if is_final {
            verify_private_dir_metadata(&meta)?;
        } else {
            ensure!(
                is_controlled_ancestor_dir(&meta, euid),
                "Private ledger ancestor must be controlled or root-owned sticky"
            );
        }
        current = next;
    }

    let link_meta = fs::symlink_metadata(dir)?;
    verify_private_dir_metadata(&link_meta)?;
    let held_meta = current.metadata()?;
    ensure!(
        held_meta.dev() == link_meta.dev() && held_meta.ino() == link_meta.ino(),
        "Private ledger directory changed during verification"
    );
    Ok(())
}

#[cfg(not(unix))]
fn create_dir_0700_recursive(dir: &Path) -> Result<()> {
    let mut missing = Vec::new();
    let mut cursor = dir.to_path_buf();
    while !path_exists_no_follow(&cursor)? {
        missing.push(cursor.clone());
        cursor = match cursor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => bail!("Missing root directory for private ledger"),
        };
    }
    let existing = fs::symlink_metadata(&cursor)?;
    ensure!(
        existing.is_dir() && !existing.file_type().is_symlink(),
        "Existing ancestor of private ledger directory must be a non-symlink directory"
    );
    for to_create in missing.into_iter().rev() {
        fs::DirBuilder::new().create(&to_create)?;
        let sync_target = to_create
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("Missing parent directory during private ledger directory creation")?;
        sync_directory(sync_target, true)?;
    }
    Ok(())
}

fn ensure_private_parent_dir(path: &Path, create_if_missing: bool) -> Result<PathBuf> {
    let parent = ledger_parent(path)?;
    #[cfg(unix)]
    {
        verify_dir_chain_unix(&parent, create_if_missing)?;
    }
    #[cfg(not(unix))]
    {
        if create_if_missing && !path_exists_no_follow(&parent)? {
            create_dir_0700_recursive(&parent)?;
        }
        let meta = fs::symlink_metadata(&parent)?;
        verify_private_dir_metadata(&meta)?;
    }
    Ok(parent)
}

fn sync_directory(directory: &Path, no_follow: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = if no_follow {
            libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NONBLOCK
        } else {
            libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NONBLOCK
        };
        options.custom_flags(flags);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let _ = no_follow;
        options.custom_flags(0x0200_0000 | 0x0020_0000);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = no_follow;
    let handle = options.open(directory)?;
    ensure!(
        handle.metadata()?.is_dir(),
        "Private ledger parent must be a directory"
    );
    handle.sync_all()?;
    Ok(())
}

fn create_private_temp_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path)?;
    verify_private_file_metadata(&file.metadata()?)?;
    Ok(file)
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() <= MAX_LEDGER_BYTES,
        "Private ledger exceeds maximum byte limit"
    );
    let parent = ensure_private_parent_dir(path, false)?;
    let raw_name = path
        .file_name()
        .context("Private ledger file name required")?;
    let target = parent.join(raw_name);
    if path_exists_no_follow(&target)? {
        verify_private_file_metadata(&fs::symlink_metadata(&target)?)?;
    }
    let file_name = raw_name.to_string_lossy();
    let temporary = parent.join(format!(".{file_name}.{}.tmp", crate::id()));
    let result = (|| -> Result<()> {
        let mut file = create_private_temp_file(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        verify_private_file_metadata(&fs::symlink_metadata(&temporary)?)?;
        fs::rename(&temporary, &target)?;
        sync_directory(&parent, true)?;
        verify_private_file_metadata(&fs::symlink_metadata(&target)?)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn read_private_verified(path: &Path) -> Result<Vec<u8>> {
    let parent = ensure_private_parent_dir(path, false)?;
    let target = parent.join(
        path.file_name()
            .context("Private ledger file name required")?,
    );
    let link_meta = fs::symlink_metadata(&target)?;
    verify_private_file_metadata(&link_meta)?;

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(&target)?;
    let fd_meta = file.metadata()?;
    verify_private_file_metadata(&fd_meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            fd_meta.dev() == link_meta.dev() && fd_meta.ino() == link_meta.ino(),
            "Private ledger file was replaced during open"
        );
    }
    ensure!(
        fd_meta.len() <= MAX_LEDGER_BYTES as u64,
        "Private ledger file exceeds maximum byte limit"
    );
    let mut bytes = Vec::new();
    file.take((MAX_LEDGER_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_LEDGER_BYTES,
        "Private ledger file exceeds maximum byte limit"
    );
    Ok(bytes)
}
