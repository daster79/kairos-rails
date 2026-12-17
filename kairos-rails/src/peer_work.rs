//! Explicit local work over bounded approved input; no downloaded-code runner.
//!
//! Linux child address-space/total-CPU limits fail closed. Parent stop/resume
//! scheduling targets one child's wall-time duty cycle, with scheduler and
//! initial-exec overshoot; it is neither a hard CPU quota nor device accounting.
//! Fixed compiled tasks receive no keys, paths to open, or inherited environment.
//! Supported Linux ABIs deny socket/I/O-ring syscalls and close inherited
//! descriptors above stderr at exec. This is not a filesystem sandbox, complete
//! information-flow isolation or distributed useful-work proof.
use crate::{peer_governance::Digest, search};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    io::{Read, Write},
    path::PathBuf,
    process::{ExitStatus, Stdio},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::{watch, OwnedSemaphorePermit, Semaphore},
};
use zeroize::Zeroizing;

pub const MAX_DOCUMENTS: usize = 32;
pub const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
pub const MAX_TEXT_BYTES: usize = 512 * 1024;
pub const MAX_INPUT_BYTES: usize = 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 128 * 1024;
pub const MAX_HITS: usize = 12;
pub const MAX_PASSAGES: usize = 4096;
pub const MIN_ADDRESS_SPACE_MIB: u64 = 64;
pub const MAX_ADDRESS_SPACE_MIB: u64 = 256;
pub const MAX_WALL_MS: u64 = 15_000;
pub const MAX_CPU_SECONDS: u64 = 2;
pub const DUTY_WINDOW_MS: u64 = 100;
const USAGE_SAMPLE_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskDocument {
    pub id: Digest,
    pub title: String,
    pub source: String,
    pub version: Digest,
    pub text: String,
}
impl TaskDocument {
    pub fn new(id: Digest, title: String, source: String, text: String) -> Result<Self> {
        let document = Self {
            id,
            title,
            source,
            version: Digest::hash(text.as_bytes()),
            text,
        };
        document.validate()?;
        Ok(document)
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            self.title.len() <= 1024 && self.source.len() <= 1024,
            "Work citation metadata exceeds limit"
        );
        ensure!(
            self.text.len() <= MAX_DOCUMENT_BYTES,
            "Work document exceeds limit"
        );
        ensure!(
            Digest::hash(self.text.as_bytes()) == self.version,
            "Work document version mismatch"
        );
        Ok(())
    }
}

/// Extend only with other fixed compiled operations and their strict fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Operation {
    #[serde(rename = "cited_search")]
    CitedSearch { query: String },
}
impl Operation {
    pub(crate) fn service_kind(&self) -> crate::peer_service_time::ServiceKind {
        match self {
            Self::CitedSearch { .. } => crate::peer_service_time::ServiceKind::CitedSearch,
        }
    }
    fn query(&self) -> &str {
        match self {
            Self::CitedSearch { query } => query,
        }
    }
    fn validate(&self) -> Result<()> {
        // Reuse query validation without indexing documents.
        search::Index::with_limit(vec![], 0)?.search(self.query())?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskInput {
    pub version: u8,
    pub job_id: Digest,
    pub generation: u64,
    pub release_id: Digest,
    pub operation: Operation,
    pub documents: Vec<TaskDocument>,
}
impl TaskInput {
    pub fn new(
        job_id: Digest,
        generation: u64,
        release_id: Digest,
        operation: Operation,
        documents: Vec<TaskDocument>,
    ) -> Result<Self> {
        let input = Self {
            version: 1,
            job_id,
            generation,
            release_id,
            operation,
            documents,
        };
        input.validate()?;
        Ok(input)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "Unsupported work input version");
        self.operation.validate()?;
        ensure!(
            !self.documents.is_empty() && self.documents.len() <= MAX_DOCUMENTS,
            "Work requires 1 to 32 explicit documents"
        );
        let mut ids = BTreeSet::new();
        let mut bytes = 0usize;
        for document in &self.documents {
            document.validate()?;
            ensure!(ids.insert(&document.id), "Duplicate work document identity");
            bytes = bytes
                .checked_add(document.text.len())
                .context("Work text size overflow")?;
            ensure!(bytes <= MAX_TEXT_BYTES, "Work corpus exceeds limit");
        }
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_INPUT_BYTES,
            "Work input exceeds serialized limit"
        );
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        let mut raw = b"kairos-local-work-input-v1\0".to_vec();
        raw.extend(serde_json::to_vec(self)?);
        Ok(Digest::hash(raw))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskHit {
    pub id: Digest,
    pub title: String,
    pub source: String,
    pub version: Digest,
    pub paragraph: usize,
    pub start: usize,
    pub end: usize,
    pub text: String,
}
impl TryFrom<search::Hit> for TaskHit {
    type Error = anyhow::Error;
    fn try_from(hit: search::Hit) -> Result<Self> {
        Ok(Self {
            id: Digest::parse(hit.id)?,
            title: hit.title,
            source: hit.source,
            version: Digest::parse(hit.version)?,
            paragraph: hit.paragraph,
            start: hit.start,
            end: hit.end,
            text: hit.text,
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum TaskResult {
    #[serde(rename = "cited_search")]
    CitedSearch { hits: Vec<TaskHit> },
}
impl TaskResult {
    pub fn hits(&self) -> &[TaskHit] {
        match self {
            Self::CitedSearch { hits } => hits,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskOutput {
    pub version: u8,
    pub job_id: Digest,
    pub generation: u64,
    pub release_id: Digest,
    pub input_id: Digest,
    pub result: TaskResult,
    pub cpu_micros: u64,
    pub wall_micros: u64,
}
impl TaskOutput {
    /// Verify evidence/provenance, not search optimality or remote useful work.
    pub fn verify(&self, input: &TaskInput) -> Result<()> {
        input.validate()?;
        ensure!(
            self.version == 1
                && self.job_id == input.job_id
                && self.generation == input.generation
                && self.release_id == input.release_id
                && self.input_id == input.id()?,
            "Work result context mismatch"
        );
        let (Operation::CitedSearch { .. }, TaskResult::CitedSearch { hits }) =
            (&input.operation, &self.result);
        ensure!(hits.len() <= MAX_HITS, "Work result exceeds hit limit");
        ensure!(
            self.cpu_micros <= (MAX_CPU_SECONDS + 1) * 1_000_000
                && self.wall_micros <= (MAX_WALL_MS + 1000) * 1000,
            "Work telemetry exceeds task bounds"
        );
        let documents: BTreeMap<_, _> = input
            .documents
            .iter()
            .map(|document| (&document.id, document))
            .collect();
        let mut quotes = BTreeSet::new();
        let paragraphs = regex::Regex::new(r"\n\s*\n").expect("constant regex");
        for hit in hits {
            let document = documents
                .get(&hit.id)
                .context("Unknown work citation document")?;
            ensure!(
                hit.title == document.title
                    && hit.source == document.source
                    && hit.version == document.version,
                "Work citation metadata mismatch"
            );
            ensure!(
                hit.paragraph > 0 && hit.start < hit.end && hit.text.len() <= 4800,
                "Invalid work quotation bounds"
            );
            let utf16 = document.text.encode_utf16().collect::<Vec<_>>();
            let quote = utf16
                .get(hit.start..hit.end)
                .context("Work quotation outside document")?;
            ensure!(
                String::from_utf16(quote)? == hit.text && search::utf16_len(&hit.text) <= 1200,
                "Work quotation does not match approved input"
            );
            let mut paragraph = 1usize;
            let mut byte_cursor = 0;
            let mut utf16_cursor = 0;
            for separator in paragraphs.find_iter(&document.text) {
                let begin = utf16_cursor
                    + search::utf16_len(&document.text[byte_cursor..separator.start()]);
                let end = begin + search::utf16_len(separator.as_str());
                byte_cursor = separator.end();
                utf16_cursor = end;
                if end <= hit.start {
                    paragraph += 1;
                } else {
                    ensure!(
                        hit.end <= begin,
                        "Work quotation crosses paragraph boundary"
                    );
                    break;
                }
            }
            ensure!(
                hit.paragraph == paragraph,
                "Work citation paragraph mismatch"
            );
            ensure!(
                quotes.insert((&hit.id, hit.start, hit.end)),
                "Duplicate work quotation"
            );
        }
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_OUTPUT_BYTES,
            "Work output exceeds serialized limit"
        );
        Ok(())
    }
}

pub fn parse_input(raw: &[u8]) -> Result<TaskInput> {
    ensure!(raw.len() <= MAX_INPUT_BYTES, "Work input exceeds limit");
    let shape: serde_json::Value = serde_json::from_slice(raw)?;
    ensure!(
        shape.is_object()
            && shape["operation"].is_object()
            && shape["documents"]
                .as_array()
                .is_some_and(|items| items.iter().all(serde_json::Value::is_object)),
        "Work input requires JSON objects"
    );
    let input: TaskInput = serde_json::from_slice(raw)?;
    input.validate()?;
    Ok(input)
}
pub fn parse_output(raw: &[u8], input: &TaskInput) -> Result<TaskOutput> {
    ensure!(raw.len() <= MAX_OUTPUT_BYTES, "Work output exceeds limit");
    let shape: serde_json::Value = serde_json::from_slice(raw)?;
    ensure!(
        shape.is_object() && shape["result"].is_object(),
        "Work output requires JSON objects"
    );
    match shape["result"]["kind"].as_str() {
        Some("cited_search") => ensure!(
            shape["result"]["hits"]
                .as_array()
                .is_some_and(|items| items.iter().all(serde_json::Value::is_object)),
            "Work hits require JSON objects"
        ),
        _ => anyhow::bail!("Unsupported work result operation"),
    }
    let output: TaskOutput = serde_json::from_slice(raw)?;
    output.verify(input)?;
    Ok(output)
}

/// Synchronous fixed operation; called before constructing any Tokio runtime.
pub fn task(input: &TaskInput) -> Result<TaskOutput> {
    input.validate()?;
    let wall = Instant::now();
    let cpu = cpu_time::ProcessTime::now();
    let documents = input
        .documents
        .iter()
        .map(|document| search::Document {
            id: document.id.as_str().into(),
            title: document.title.clone(),
            source: document.source.clone(),
            version: document.version.as_str().into(),
            text: document.text.clone(),
        })
        .collect::<Vec<_>>();
    let result = match &input.operation {
        Operation::CitedSearch { query } => {
            let hits = search::Index::with_limit(documents, MAX_PASSAGES)?
                .search(query)?
                .into_iter()
                .map(TaskHit::try_from)
                .collect::<Result<Vec<_>>>()?;
            TaskResult::CitedSearch { hits }
        }
    };
    let output = TaskOutput {
        version: 1,
        job_id: input.job_id.clone(),
        generation: input.generation,
        release_id: input.release_id.clone(),
        input_id: input.id()?,
        result,
        cpu_micros: micros(cpu.elapsed()),
        wall_micros: micros(wall.elapsed()),
    };
    output.verify(input)?;
    Ok(output)
}
pub fn task_stdio() -> Result<()> {
    // The hidden CLI cannot bypass the supervisor's unsupported-platform
    // refusal. Reject before environment/input inspection or fixed task work.
    ensure!(crate::peer_network_filter::SUPPORTED, "Unsupported work platform");
    ensure!(
        std::env::vars_os().next().is_none(),
        "Work task requires an empty environment"
    );
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    let output = task(&parse_input(&raw)?)?;
    let encoded = Zeroizing::new(serde_json::to_vec(&output)?);
    ensure!(
        encoded.len() <= MAX_OUTPUT_BYTES,
        "Work output exceeds limit"
    );
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&encoded)?;
    stdout.flush()?;
    Ok(())
}
fn micros(duration: Duration) -> u64 {
    duration.as_micros().min(u128::from(u64::MAX)) as u64
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gate {
    pub contribution_enabled: bool,
    pub session_active: bool,
    pub cpu_percent: u8,
    pub ram_mib: u64,
    pub release_id: Option<Digest>,
    pub authority_available: bool,
    pub library_current: bool,
    pub lease_until: Option<Instant>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Capability {
    pub supported: bool,
    pub platform: &'static str,
    pub cpu_scope: &'static str,
    pub memory_scope: &'static str,
    pub device_wide: bool,
    pub filesystem_network_sandbox: bool,
    pub socket_syscall_confinement: bool,
    pub notes: &'static str,
}
pub fn capability() -> Capability {
    Capability { supported: crate::peer_network_filter::SUPPORTED, platform: std::env::consts::OS, cpu_scope: "one_child_wall_duty_cycle", memory_scope: "linux_child_address_space", device_wide: false, filesystem_network_sandbox: false, socket_syscall_confinement: crate::peer_network_filter::SUPPORTED, notes: "100-ms parent stop/resume duty cycle permits scheduler and initial-exec overshoot. Total CPU/address-space limits and socket/I/O-ring syscall confinement fail closed. Descriptors above stderr close on exec. No device-wide quota, filesystem sandbox, complete information-flow isolation, reward or useful-work proof; Linux x86-64, AArch64 and RISC-V 64 adapters are supported." }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GateView {
    pub ready: bool,
    pub reason: &'static str,
    pub cpu_percent: u8,
    pub address_space_mib: u64,
}
/// Request authorization is independent of volunteering this device's compute.
/// Its authority/library/session fields must still come from the caller's fresh
/// healthy governance gate; this projection is not a governance freshness oracle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RequestGateView {
    pub ready: bool,
    pub reason: &'static str,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RequestView {
    pub scope: Digest,
    pub generation: u64,
    pub gate: RequestGateView,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Control {
    Enable,
    Disable,
    Cancel,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Running,
    Canceling,
    Completed,
    Canceled,
    Deadline,
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    SpawnFailed,
    ChildFailed,
    InputPipe,
    OutputLimit,
    InvalidOutput,
    SupervisorFailed,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LocalReceipt {
    pub measurement_scope: &'static str,
    pub parent_wall_micros: u64,
    pub child_cpu_micros: Option<u64>,
    pub child_wall_micros: Option<u64>,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub cpu_percent: u8,
    pub address_space_mib: u64,
    pub duty_window_ms: u64,
    pub rewards_issued: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct JobView {
    pub id: Digest,
    pub status: JobStatus,
    pub query: String,
    pub document_count: usize,
    pub release_id: Digest,
    pub generation: u64,
    pub result: Option<TaskResult>,
    pub receipt: Option<LocalReceipt>,
    pub error: Option<Failure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_usage: Option<crate::peer_usage::UsageView>,
}
fn is_false(value: &bool) -> bool {
    !*value
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkView {
    pub supported: bool,
    pub enabled: bool,
    pub capability: Capability,
    pub generation: u64,
    pub scope: Digest,
    pub revision: Digest,
    pub gate: GateView,
    /// Includes terminal failures whose durable worker cleanup is unresolved.
    pub execution_blocked: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub draining: bool,
    pub job: Option<JobView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_budget: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_limits: Option<serde_json::Value>,
}
macro_rules! safe_error {
    ($name:ident, $message:literal) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name;
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($message)
            }
        }
        impl Error for $name {}
    };
}
safe_error!(
    BusyWork,
    "A local work child is still active; no jobs are queued"
);
safe_error!(
    StaleScope,
    "Local work scope changed; refresh before starting"
);
safe_error!(
    StaleJob,
    "The local work job changed; refresh before canceling"
);
safe_error!(
    WorkUnavailable,
    "Local work is unavailable under its current gates or platform"
);

/// Supervisor-owned cleanup bound to one admitted fixed job. Resource usage is
/// explicitly the last successful parent observation, never final accounting.
#[derive(Clone, Debug)]
pub(crate) struct CleanupView {
    pub job: Digest,
    pub generation: u64,
    pub release_id: Digest,
    pub status: JobStatus,
    pub spawned: bool,
    pub receipt: Option<LocalReceipt>,
    pub last_observed_usage: Option<crate::peer_usage::UsageView>,
}

/// One owned charged execution. Private fields and no Clone prevent callers
/// from manufacturing or duplicating dispatch permission. Drop never releases.
pub(crate) struct ServiceJobPin {
    owner: Arc<Inner>,
    nonce: Digest,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ServiceDispatch {
    Waiting,
    RejectedWithoutChild,
    Admitted,
    RestartUnknown,
}
struct ServicePinState {
    nonce: Digest,
    account_scope: Digest,
    job: Digest,
    binding: Digest,
    declaration: Option<crate::peer_service_job::JobBinding>,
    reservation: Option<Digest>,
    dispatch: ServiceDispatch,
    dispatch_at_ms: Option<u64>,
}
/// Historical settlement evidence remains owner-only across gate closure. It
/// cannot renew current useful-result acceptance or return plaintext output.
pub(crate) struct ServiceCleanup {
    pub cleanup: CleanupView,
    pub verified_result: Option<Digest>,
}

/// Private retained attribution of cleanup checked by the actual local
/// supervisor. Serialization belongs only to encrypted ledger history; this
/// record is not a public cleanup capability or independent remote attestation.
pub(crate) const MAX_WORKER_CLEANUP_BYTES: usize = 4096;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkerCleanupRecord {
    version: u8,
    account_scope: Digest,
    quote: Digest,
    job_binding: Digest,
    receipt: Digest,
    worker: crate::peer_governance::PublicKey,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    worker_scope: crate::peer_remote_work::WorkScope,
    supervisor: Digest,
    execution_token: Digest,
    statement: Digest,
}
impl WorkerCleanupRecord {
    pub(crate) fn verify_retained(
        &self,
        scope: &crate::peer_turns::Scope,
        quote: &crate::peer_service_job::ServiceQuote,
        receipt: &crate::peer_turns::SignedWorkerReceipt,
        statement: &crate::peer_service_job::SignedSettlement,
    ) -> Result<()> {
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_WORKER_CLEANUP_BYTES,
            "Retained worker cleanup exceeds its bounded allowance"
        );
        ensure!(self.version == 1 && self.account_scope == scope.id()?
            && self.quote == quote.quote_id && self.job_binding == quote.claims.job_binding
            && self.receipt == Digest::hash(receipt.canonical_bytes()?)
            && self.worker == quote.claims.proposal.job.executor
            && self.worker_scope == quote.claims.proposal.job.executor_work
            && self.worker_scope.id == Digest::hash(format!("kairos-local-work-scope-v1\0{}:{}",
                self.supervisor.as_str(), self.worker_scope.generation))
            && self.statement == statement.id()?,
            "Retained worker cleanup attribution differs from exact account, receipt, work or terminal");
        Ok(())
    }
}
/// Only the actual WorkManager can construct this borrowed cleanup proof.
/// Holding its mutex across the account mutation prevents cleanup/release from
/// changing while the credit decision is made. No Clone or Serialize exists.
pub(crate) struct WorkerSettlementProof<'a> {
    owner: &'a Arc<Inner>,
    pin: &'a ServiceJobPin,
    state: MutexGuard<'a, State>,
}
impl WorkerSettlementProof<'_> {
    pub(crate) fn retain(
        &self,
        scope: &crate::peer_turns::Scope,
        quote: &crate::peer_service_job::ServiceQuote,
        receipt: &crate::peer_turns::SignedWorkerReceipt,
        statement: &crate::peer_service_job::SignedSettlement,
    ) -> Result<WorkerCleanupRecord> {
        use crate::peer_service_job::ServiceOutcome;
        ensure!(
            Arc::ptr_eq(self.owner, &self.pin.owner),
            "Cleanup proof belongs to another actual worker"
        );
        let current = self
            .state
            .service_pin
            .as_ref()
            .context("Actual worker cleanup token absent")?;
        let declaration = current
            .declaration
            .as_ref()
            .context("Restart cannot assert actual cleanup")?;
        ensure!(
            current.nonce == self.pin.nonce
                && current.account_scope == scope.id()?
                && declaration == &quote.claims.proposal.job
                && current.binding == quote.claims.job_binding
                && current.reservation.as_ref() == Some(&statement.claims.reservation)
                && !self.state.active,
            "Actual owned worker cleanup differs from retained quote or child remains active"
        );
        let (outcome, elapsed, output) = match current.dispatch {
            ServiceDispatch::RejectedWithoutChild => (ServiceOutcome::NotStarted, 0, None),
            ServiceDispatch::Admitted => {
                let job = self
                    .state
                    .job
                    .as_ref()
                    .filter(|job| job.id == current.job)
                    .context("Actual supervised job absent")?;
                ensure!(
                    job.generation == declaration.executor_work.generation
                        && job.release_id == declaration.approved_release,
                    "Actual supervised job generation or release differs"
                );
                let spawned = self
                    .state
                    .execution_spawned
                    .context("Actual worker spawn fact absent")?;
                if !spawned {
                    (ServiceOutcome::NotStarted, 0, None)
                } else {
                    let outcome = match job.status {
                        JobStatus::Completed => ServiceOutcome::Completed,
                        JobStatus::Canceled => ServiceOutcome::CanceledReaped,
                        JobStatus::Deadline | JobStatus::Failed => ServiceOutcome::FailedReaped,
                        _ => anyhow::bail!("Actual worker is not reaped and terminal"),
                    };
                    let elapsed = job
                        .receipt
                        .as_ref()
                        .context("Actual parent supervision receipt absent")?
                        .parent_wall_micros;
                    let output = if outcome == ServiceOutcome::Completed {
                        let mut bytes = b"kairos-accepted-work-result-v1\0".to_vec();
                        bytes.extend(serde_json::to_vec(
                            job.result
                                .as_ref()
                                .context("Actual verified result absent")?,
                        )?);
                        Some(Digest::hash(bytes))
                    } else {
                        None
                    };
                    (outcome, elapsed, output)
                }
            }
            _ => anyhow::bail!("Actual worker cleanup is unresolved"),
        };
        let resources = &statement.claims.resources;
        ensure!(
            statement.claims.outcome == outcome
                && statement.claims.output == output
                && resources.elapsed_micros == elapsed
                && resources.cpu_micros == 0
                && resources.ram_mib_micros == 0
                && resources.transferred_bytes == 0,
            "Signed terminal differs from actual owned cleanup and measured scope"
        );
        if outcome == ServiceOutcome::NotStarted {
            ensure!(
                statement.claims.interval.is_none(),
                "Actual never-started terminal cannot declare execution time"
            );
        } else {
            let interval = statement
                .claims
                .interval
                .as_ref()
                .context("Actual terminal interval absent")?;
            ensure!(
                Some(interval.started_at_ms) == current.dispatch_at_ms
                    && interval.elapsed_micros == elapsed,
                "Signed terminal interval differs from actual owned dispatch"
            );
        }
        let record = WorkerCleanupRecord {
            version: 1,
            account_scope: current.account_scope.clone(),
            quote: quote.quote_id.clone(),
            job_binding: current.binding.clone(),
            receipt: Digest::hash(receipt.canonical_bytes()?),
            worker: declaration.executor.clone(),
            worker_scope: declaration.executor_work.clone(),
            supervisor: self.owner.nonce.clone(),
            execution_token: self.pin.nonce.clone(),
            statement: statement.id()?,
        };
        record.verify_retained(scope, quote, receipt, statement)?;
        Ok(record)
    }
}

/// Caller independently selects these pins; incoming receipt fields do not
/// select a worker identity, quote, work generation or actual account floor.
#[derive(Clone, Debug)]
pub struct WitnessedWorkerSelection {
    pub witness: crate::peer_turns::AccountWitnessSelection,
    pub quote: Digest,
    pub binding: crate::peer_service_job::JobBinding,
    pub worker_identity: crate::peer_governance::PublicKey,
}
/// One actual supervisor owner. No Clone, Deserialize or public constructor.
/// Dropping or an admission error never refunds or re-enables a spent claim.
pub struct WitnessedServiceExecution {
    pin: ServiceJobPin,
    admission: Result<WorkView>,
    authority_stop: Option<Result<()>>,
}
impl WitnessedServiceExecution {
    /// A failed projection cannot establish that no child exists. Use the
    /// supervisor-owned no-child/cleanup methods before signed settlement.
    /// Reports only whether an authority-loss stop check succeeded. This is
    /// never proof of reaping; retain this owner until actual cleanup resolves.
    pub fn authority_stop_checked(&self) -> Option<bool> {
        self.authority_stop.as_ref().map(Result::is_ok)
    }
    pub fn admission(&self) -> Result<&WorkView> {
        self.admission.as_ref().map_err(|_| {
            anyhow::anyhow!(
                "Witnessed worker admission unavailable; inspect its actual owned cleanup"
            )
        })
    }
}
/// Only the owned, reaped fixed-worker supervisor constructs these facts.
/// Last observed CPU/RAM remains a lower observation, not final accounting.
pub struct WitnessedServiceCleanup {
    retained: ServiceCleanup,
}
impl WitnessedServiceCleanup {
    pub fn job(&self) -> &Digest {
        &self.retained.cleanup.job
    }
    pub fn generation(&self) -> u64 {
        self.retained.cleanup.generation
    }
    pub fn release(&self) -> &Digest {
        &self.retained.cleanup.release_id
    }
    pub fn spawned(&self) -> bool {
        self.retained.cleanup.spawned
    }
    pub fn status(&self) -> JobStatus {
        self.retained.cleanup.status
    }
    pub fn receipt(&self) -> Option<&LocalReceipt> {
        self.retained.cleanup.receipt.as_ref()
    }
    pub fn verified_result(&self) -> Option<&Digest> {
        self.retained.verified_result.as_ref()
    }
    pub fn last_observed_usage(&self) -> Option<&crate::peer_usage::UsageView> {
        self.retained.cleanup.last_observed_usage.as_ref()
    }
}

struct State {
    enabled: bool,
    draining: bool,
    generation: u64,
    gate: Gate,
    lease_expired: bool,
    job: Option<JobView>,
    output: Option<TaskOutput>,
    active: bool,
    execution_spawned: Option<bool>,
    #[cfg(test)]
    test_service_projection_failure: bool,
    service_pin: Option<ServicePinState>,
}
struct Inner {
    state: Mutex<State>,
    semaphore: Arc<Semaphore>,
    cancel: watch::Sender<u64>,
    nonce: Digest,
    executable: PathBuf,
    device_budget: Option<crate::peer_device_budget::Config>,
    budget_class: Option<crate::peer_device_budget::BudgetClass>,
    cgroup: Option<crate::peer_cgroup::Config>,
    cgroup_view: Option<serde_json::Value>,
    #[cfg(test)]
    test_command: Option<fn(Limits) -> Command>,
    #[cfg(test)]
    test_before_prepare_spawn: Option<std::sync::mpsc::Sender<()>>,
    #[cfg(test)]
    test_spawn_prepared: Option<std::sync::mpsc::Sender<()>>,
    #[cfg(all(test, target_os = "linux"))]
    test_spawn_marker: Option<Arc<std::fs::File>>,
}
#[derive(Clone)]
pub struct WorkManager {
    inner: Arc<Inner>,
}
impl WorkManager {
    pub fn new() -> Result<Self> {
        Self::new_with_device_budget(None)
    }
    pub fn new_with_device_budget(
        device_budget: Option<crate::peer_device_budget::Config>,
    ) -> Result<Self> {
        Self::new_with_resource_limits(device_budget, None)
    }
    /// Construct a work manager bound to an explicit device-budget fairness partition.
    pub fn new_with_device_budget_class(
        device_budget: Option<crate::peer_device_budget::Config>,
        budget_class: Option<crate::peer_device_budget::BudgetClass>,
    ) -> Result<Self> {
        Self::new_with_resource_limits_and_budget_class(device_budget, None, budget_class)
    }
    /// Cgroup configuration is explicit and must describe a healthy existing
    /// kernel leaf. Views reuse this safe projection; every spawn checks again.
    pub fn new_with_resource_limits(
        device_budget: Option<crate::peer_device_budget::Config>,
        cgroup: Option<crate::peer_cgroup::Config>,
    ) -> Result<Self> {
        Self::new_with_resource_limits_and_budget_class(device_budget, cgroup, None)
    }
    /// Construct a work manager with explicit cgroup limits and device-budget partition class.
    pub fn new_with_resource_limits_and_budget_class(
        device_budget: Option<crate::peer_device_budget::Config>,
        cgroup: Option<crate::peer_cgroup::Config>,
        budget_class: Option<crate::peer_device_budget::BudgetClass>,
    ) -> Result<Self> {
        if let Some(class) = &budget_class {
            class.validate()?;
        }
        let cgroup_view = cgroup
            .as_ref()
            .map(crate::peer_cgroup::prepare_join)
            .transpose()?
            .map(|prepared| prepared.public_view());
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).expect("OS randomness unavailable");
        let (cancel, _) = watch::channel(0);
        Ok(Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    enabled: false,
                    draining: false,
                    generation: 0,
                    gate: Gate::default(),
                    lease_expired: false,
                    job: None,
                    output: None,
                    active: false,
                    execution_spawned: None,
                    #[cfg(test)]
                    test_service_projection_failure: false,
                    service_pin: None,
                }),
                semaphore: Arc::new(Semaphore::new(1)),
                cancel,
                nonce: Digest::hash(nonce),
                executable: std::env::current_exe()?,
                device_budget,
                budget_class,
                cgroup,
                cgroup_view,
                #[cfg(test)]
                test_command: None,
                #[cfg(test)]
                test_before_prepare_spawn: None,
                #[cfg(test)]
                test_spawn_prepared: None,
                #[cfg(all(test, target_os = "linux"))]
                test_spawn_marker: None,
            }),
        })
    }
    pub fn view(&self) -> Result<WorkView> {
        let mut state = self.inner.lock()?;
        self.inner.refresh_lease(&mut state)?;
        self.inner.view(&state)
    }
    /// Read-only access to requesting work from an explicitly trusted worker.
    /// This never enables or admits a local child, including on other platforms.
    pub fn request_view(&self) -> Result<RequestView> {
        let mut state = self.inner.lock()?;
        self.inner.refresh_lease(&mut state)?;
        Ok(self.inner.request_view(&state))
    }
    /// Capture both access domains from the same refreshed epoch. Consumers
    /// must not combine independently read generations around a consent change.
    pub fn access_views(&self) -> Result<(WorkView, RequestView)> {
        let mut state = self.inner.lock()?;
        self.inner.refresh_lease(&mut state)?;
        Ok((self.inner.view(&state)?, self.inner.request_view(&state)))
    }
    pub fn update_gate(&self, gate: Gate) -> Result<WorkView> {
        ensure!(
            gate.cpu_percent <= 100 && gate.ram_mib <= 1_048_576,
            "Invalid saved work budget"
        );
        let mut state = self.inner.lock()?;
        self.inner.refresh_lease(&mut state)?;
        let expired = gate
            .lease_until
            .is_some_and(|until| until <= Instant::now());
        let changed = !same_gate(&state.gate, &gate) || state.lease_expired != expired;
        state.gate = gate;
        state.lease_expired = expired;
        if changed {
            self.inner.cancel(&mut state)?;
        }
        self.inner.view(&state)
    }
    pub fn control(&self, control: Control, job_id: Option<&Digest>) -> Result<WorkView> {
        let mut state = self.inner.lock()?;
        self.inner.refresh_lease(&mut state)?;
        if let Some(id) = job_id {
            ensure!(
                control == Control::Cancel,
                "Job ID is only valid for cancellation"
            );
            if state.job.as_ref().map(|job| &job.id) != Some(id) {
                return Err(StaleJob.into());
            }
        }
        match control {
            Control::Enable if !state.enabled => {
                state.enabled = true;
                self.inner.cancel(&mut state)?;
            }
            Control::Disable => {
                state.enabled = false;
                self.inner.cancel(&mut state)?;
            }
            Control::Cancel => {
                self.inner.cancel(&mut state)?;
            }
            Control::Enable => {}
        }
        self.inner.view(&state)
    }
    /// Withdraw local consent mid-job: disable opt-in and contribution gate,
    /// revoke the active epoch, discard any retained output, and signal any
    /// active child to terminate and reap before releasing shared budget slots.
    pub fn withdraw_consent(&self) -> Result<WorkView> {
        let mut state = self.inner.lock()?;
        self.inner.refresh_lease(&mut state)?;
        state.enabled = false;
        state.gate.contribution_enabled = false;
        self.inner.cancel(&mut state)?;
        self.inner.view(&state)
    }
    /// Withdraw consent and wait up to `timeout` for any active child to be
    /// killed, reaped, and its device budget reservation released.
    pub async fn withdraw_consent_and_wait(&self, timeout: Duration) -> Result<WorkView> {
        self.withdraw_consent()?;
        self.wait_until_inactive(
            timeout,
            "Timed out waiting for child reap after consent withdrawal",
        )
        .await
    }
    /// Enter stop-new drain: refuse new job admissions immediately while letting
    /// any currently running job finish or be explicitly canceled cleanly.
    pub fn begin_drain(&self) -> Result<WorkView> {
        let mut state = self.inner.lock()?;
        self.inner.refresh_lease(&mut state)?;
        state.draining = true;
        self.inner.view(&state)
    }
    /// Exit stop-new drain mode on this work manager.
    pub fn clear_drain(&self) -> Result<WorkView> {
        let mut state = self.inner.lock()?;
        self.inner.refresh_lease(&mut state)?;
        state.draining = false;
        self.inner.view(&state)
    }
    /// Report whether this work manager is currently in stop-new drain mode.
    pub fn is_draining(&self) -> Result<bool> {
        let mut state = self.inner.lock()?;
        self.inner.refresh_lease(&mut state)?;
        Ok(state.draining)
    }
    /// Enter stop-new drain and wait up to `timeout` for any active child to
    /// complete or, when `cancel_on_timeout` is true, cancel and reap it cleanly.
    pub async fn drain(&self, timeout: Duration, cancel_on_timeout: bool) -> Result<WorkView> {
        self.begin_drain()?;
        match self
            .wait_until_inactive(timeout, "Timed out draining active work")
            .await
        {
            Ok(view) => Ok(view),
            Err(_) if cancel_on_timeout => {
                self.control(Control::Cancel, None)?;
                self.wait_until_inactive(
                    timeout.max(Duration::from_secs(2)),
                    "Timed out waiting for canceled work child cleanup",
                )
                .await
            }
            Err(error) => Err(error),
        }
    }
    async fn wait_until_inactive(
        &self,
        timeout: Duration,
        timeout_message: &'static str,
    ) -> Result<WorkView> {
        let deadline = tokio::time::Instant::now().checked_add(timeout);
        loop {
            if !self.child_active()? {
                return self.view();
            }
            if let Some(limit) = deadline {
                if tokio::time::Instant::now() >= limit {
                    anyhow::bail!("{timeout_message}");
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    /// Reclaim orphaned `Phase::Spawning` device reservations whose spawning
    /// owner process is confirmed dead on the same or prior boot.
    pub fn reclaim_stalled_device_spawns(&self) -> Result<usize> {
        match &self.inner.device_budget {
            Some(config) => crate::peer_device_budget::reclaim_stalled_spawns(&config.directory),
            None => Ok(0),
        }
    }
    pub fn start(
        &self,
        expected_scope: &Digest,
        query: &str,
        documents: Vec<TaskDocument>,
    ) -> Result<WorkView> {
        self.start_task(
            expected_scope,
            Operation::CitedSearch {
                query: query.into(),
            },
            documents,
        )
    }
    pub fn start_task(
        &self,
        expected_scope: &Digest,
        operation: Operation,
        documents: Vec<TaskDocument>,
    ) -> Result<WorkView> {
        self.start_task_with_device_revision(expected_scope, None, operation, documents)
    }
    /// A local dispatch may retain the device reservation revision it reviewed.
    /// The actual reservation rechecks that selection under the shared lock.
    pub(crate) fn start_task_with_device_revision(
        &self,
        expected_scope: &Digest,
        expected_device_revision: Option<&Digest>,
        operation: Operation,
        documents: Vec<TaskDocument>,
    ) -> Result<WorkView> {
        let (generation, release_id) = {
            let mut state = self.inner.lock()?;
            self.inner.refresh_lease(&mut state)?;
            if &self.inner.scope(&state) != expected_scope {
                return Err(StaleScope.into());
            }
            if expected_device_revision.is_some() && self.inner.device_budget.is_none() {
                return Err(crate::peer_device_budget::StaleBudgetRevision.into());
            }
            if !self.inner.gate_view(&state).ready || state.draining {
                return Err(WorkUnavailable.into());
            }
            if state.active || state.service_pin.is_some() {
                return Err(BusyWork.into());
            }
            (
                state.generation,
                state.gate.release_id.clone().ok_or(WorkUnavailable)?,
            )
        };
        let mut random = [0; 32];
        getrandom::fill(&mut random).expect("OS randomness unavailable");
        let input = TaskInput::new(
            Digest::hash(random),
            generation,
            release_id,
            operation,
            documents,
        )?;
        self.start_prepared_with_device_revision(expected_scope, input, expected_device_revision)
    }
    /// Admit an already authenticated request using the recipient's current
    /// scope. The actual child consumes these exact validated input bytes.
    pub(crate) fn start_prepared(
        &self,
        expected_scope: &Digest,
        input: TaskInput,
    ) -> Result<WorkView> {
        self.start_prepared_with_device_revision(expected_scope, input, None)
    }
    fn start_prepared_with_device_revision(
        &self,
        expected_scope: &Digest,
        input: TaskInput,
        expected_device_revision: Option<&Digest>,
    ) -> Result<WorkView> {
        let mut state = self.inner.lock()?;
        if state.service_pin.is_some() {
            return Err(BusyWork.into());
        }
        self.admit_prepared(
            &mut state,
            expected_scope,
            input,
            false,
            expected_device_revision,
        )
    }
    fn admit_prepared(
        &self,
        state: &mut State,
        expected_scope: &Digest,
        input: TaskInput,
        service: bool,
        expected_device_revision: Option<&Digest>,
    ) -> Result<WorkView> {
        input.validate()?;
        tokio::runtime::Handle::try_current().map_err(|_| WorkUnavailable)?;
        self.inner.refresh_lease(state)?;
        if state.generation != input.generation
            || &self.inner.scope(state) != expected_scope
            || state.gate.release_id.as_ref() != Some(&input.release_id)
        {
            return Err(StaleScope.into());
        }
        if let Some(config) = &self.inner.cgroup {
            config.check_sharing_budget(state.gate.cpu_percent, state.gate.ram_mib)?;
        }
        if !self.inner.gate_view(state).ready || state.draining {
            return Err(WorkUnavailable.into());
        }
        if state.active {
            return Err(BusyWork.into());
        }
        if state.job.as_ref().is_some_and(|job| job.id == input.job_id) {
            return Err(StaleJob.into());
        }
        let limits = Limits {
            cpu_percent: state.gate.cpu_percent,
            address_space_mib: state.gate.ram_mib.min(MAX_ADDRESS_SPACE_MIB),
            sharing_ram_mib: state.gate.ram_mib,
            wall: Duration::from_millis(MAX_WALL_MS),
        };
        // An explicitly configured group may be stricter than this job, but
        // may not grant a harder CPU/RAM ceiling above the user's current
        // sharing choice. Refuse before reservation, job state or child spawn.
        if let Some(config) = &self.inner.cgroup {
            config.check_sharing_budget(limits.cpu_percent, limits.sharing_ram_mib)?;
        }
        let permit = self
            .inner
            .semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| BusyWork)?;
        // Shared reservations are acquired before any child or running-job state
        // is published. Other room processes using the same private policy cannot
        // admit aggregate duty targets/address-space limits above that policy.
        let device_lease = self
            .inner
            .device_budget
            .as_ref()
            .map(
                |config| match (expected_device_revision, self.inner.budget_class.as_ref()) {
                    (Some(revision), Some(class)) => {
                        crate::peer_device_budget::acquire_at_revision_with_class(
                            &config.directory,
                            &config.policy,
                            revision,
                            &input.job_id,
                            limits.cpu_percent,
                            limits.address_space_mib,
                            class,
                        )
                    }
                    (None, Some(class)) => crate::peer_device_budget::acquire_with_class(
                        &config.directory,
                        &config.policy,
                        &input.job_id,
                        limits.cpu_percent,
                        limits.address_space_mib,
                        class,
                    ),
                    (Some(revision), None) => crate::peer_device_budget::acquire_at_revision(
                        &config.directory,
                        &config.policy,
                        revision,
                        &input.job_id,
                        limits.cpu_percent,
                        limits.address_space_mib,
                    ),
                    (None, None) => crate::peer_device_budget::acquire(
                        &config.directory,
                        &config.policy,
                        &input.job_id,
                        limits.cpu_percent,
                        limits.address_space_mib,
                    ),
                },
            )
            .transpose()?;
        state.active = true;
        state.execution_spawned = None;
        state.output = None;
        state.job = Some(JobView {
            id: input.job_id.clone(),
            status: JobStatus::Running,
            query: input.operation.query().into(),
            document_count: input.documents.len(),
            release_id: input.release_id.clone(),
            generation: input.generation,
            result: None,
            receipt: None,
            error: None,
            resource_usage: None,
        });
        if service {
            // This transition occurs before spawn; a later projection failure
            // cannot be misrepresented as a synchronous no-child rejection.
            state.service_pin.as_mut().ok_or(WorkUnavailable)?.dispatch = ServiceDispatch::Admitted;
        }
        let inner = self.inner.clone();
        tokio::spawn(async move {
            supervise(inner, permit, input, limits, device_lease).await;
        });
        #[cfg(test)]
        if service && state.test_service_projection_failure {
            state.test_service_projection_failure = false;
            return Err(WorkUnavailable.into());
        }
        self.inner.view(state)
    }
    pub(crate) fn pin_service_job(
        &self,
        ledger: &crate::peer_turns::Ledger,
        binding: &crate::peer_service_job::JobBinding,
        at_ms: u64,
    ) -> Result<ServiceJobPin> {
        binding.validate()?;
        let account_scope = ledger.selected_scope()?.id()?;
        let retained = ledger.service_execution_blocker(at_ms)?;
        let mut state = self.inner.lock()?;
        ensure!(
            !state.active && state.service_pin.is_none(),
            "Worker execution is retained"
        );
        if let Some(retained) = retained {
            state.service_pin = Some(ServicePinState {
                nonce: Digest::hash(b"retained-service-restart-no-dispatch"),
                account_scope,
                job: retained.job,
                binding: retained.job_binding,
                declaration: None,
                reservation: Some(retained.reservation),
                dispatch: ServiceDispatch::RestartUnknown,
                dispatch_at_ms: None,
            });
            anyhow::bail!("Retained service execution requires independently established cleanup");
        }
        let mut raw = [0; 32];
        getrandom::fill(&mut raw).expect("OS randomness unavailable");
        let nonce = Digest::hash(raw);
        state.service_pin = Some(ServicePinState {
            nonce: nonce.clone(),
            account_scope,
            job: binding.job.clone(),
            binding: binding.id()?,
            declaration: Some(binding.clone()),
            reservation: None,
            dispatch: ServiceDispatch::Waiting,
            dispatch_at_ms: None,
        });
        Ok(ServiceJobPin {
            owner: self.inner.clone(),
            nonce,
        })
    }
    fn check_service_pin<'a>(
        &self,
        state: &'a State,
        pin: &ServiceJobPin,
    ) -> Result<&'a ServicePinState> {
        ensure!(
            Arc::ptr_eq(&pin.owner, &self.inner),
            "Wrong service worker owner"
        );
        let current = state
            .service_pin
            .as_ref()
            .context("No retained service execution")?;
        ensure!(current.nonce == pin.nonce, "Stale service owner token");
        Ok(current)
    }
    /// Owner-only release for a service pin whose reservation was cleanly rejected
    /// before commit (zero child spawned and zero durable reservation written).
    pub(crate) fn unpin_unreserved_service_job(&self, pin: ServiceJobPin) -> Result<()> {
        let mut state = self.inner.lock()?;
        let current = self.check_service_pin(&state, &pin)?;
        ensure!(
            current.dispatch == ServiceDispatch::Waiting
                && current.reservation.is_none()
                && !state.active,
            "Only an unreserved waiting service pin with no active child can be unpinned"
        );
        state.service_pin = None;
        Ok(())
    }
    /// Owner-only no-child transition when a durable reservation exists but dispatch
    /// fails before starting any supervisor/child (e.g. post-reserve clock regression),
    /// enabling normal `ServiceOutcome::NotStarted` full-refund settlement and release.
    pub(crate) fn reject_reserved_service_without_child(
        &self,
        pin: &ServiceJobPin,
        ledger: &crate::peer_turns::Ledger,
        at_ms: u64,
    ) -> Result<()> {
        let mut state = self.inner.lock()?;
        let current = self.check_service_pin(&state, pin)?;
        ensure!(
            current.dispatch == ServiceDispatch::Waiting && !state.active,
            "Service dispatch was already attempted"
        );
        let account = current.account_scope.clone();
        let declaration = current
            .declaration
            .clone()
            .context("Restart cannot authorize dispatch")?;
        let binding = current.binding.clone();
        ensure!(
            ledger.selected_scope()?.id()? == account,
            "Service account differs from pinned account"
        );
        let status = ledger.service_status(&declaration.job, at_ms)?;
        ensure!(
            status.status == "durable_unresolved_hold"
                && status.job == declaration.job
                && status.job_binding == binding
                && status.terminal.is_none()
                && status.uncertain_terminal.is_none(),
            "Exact protected service hold required"
        );
        let retained = state.service_pin.as_mut().ok_or(WorkUnavailable)?;
        retained.dispatch = ServiceDispatch::RejectedWithoutChild;
        retained.reservation = Some(status.reservation);
        Ok(())
    }
    pub(crate) fn start_reserved_service(
        &self,
        pin: &mut ServiceJobPin,
        ledger: &crate::peer_turns::Ledger,
        expected_scope: &Digest,
        input: TaskInput,
        at_ms: u64,
    ) -> Result<WorkView> {
        let mut state = self.inner.lock()?;
        let current = self.check_service_pin(&state, pin)?;
        ensure!(
            current.dispatch == ServiceDispatch::Waiting,
            "Service dispatch was already attempted"
        );
        let account = current.account_scope.clone();
        let declaration = current
            .declaration
            .clone()
            .context("Restart cannot authorize dispatch")?;
        let binding = current.binding.clone();
        // All failures from here are supervisor-owned no-child facts. Ordinary
        // admission remains blocked, and the token cannot retry this attempt.
        state.service_pin.as_mut().ok_or(WorkUnavailable)?.dispatch =
            ServiceDispatch::RejectedWithoutChild;
        ensure!(
            ledger.selected_scope()?.id()? == account,
            "Service account differs from pinned account"
        );
        let status = ledger.service_status(&declaration.job, at_ms)?;
        ensure!(
            status.status == "durable_unresolved_hold"
                && status.job == declaration.job
                && status.job_binding == binding
                && status.terminal.is_none()
                && status.uncertain_terminal.is_none(),
            "Exact protected service hold required"
        );
        state
            .service_pin
            .as_mut()
            .ok_or(WorkUnavailable)?
            .reservation = Some(status.reservation);
        let kind = input.operation.service_kind();
        ensure!(
            input.job_id == declaration.job
                && input.id()? == declaration.input
                && input.release_id == declaration.approved_release
                && kind == declaration.kind
                && input.generation == declaration.executor_work.generation
                && expected_scope == &declaration.executor_work.id,
            "Input differs from the exact charged job binding"
        );
        ensure!(
            status.pending_maximum_resources.elapsed_micros >= Self::service_wall_budget_micros(),
            "Reservation does not cover the configured supervision wall target"
        );
        let deadline = ledger.service_reservation_deadline(&declaration.job)?;
        let target_end = at_ms
            .checked_add(Self::service_wall_budget_micros().div_ceil(1000))
            .context("Service supervision deadline overflow")?;
        ensure!(
            target_end <= deadline,
            "Retained reservation deadline does not cover the configured supervision wall target"
        );
        state
            .service_pin
            .as_mut()
            .ok_or(WorkUnavailable)?
            .dispatch_at_ms = Some(at_ms);
        self.admit_prepared(&mut state, expected_scope, input, true, None)
    }
    /// Execute one explicitly selected, issuer-authorized member reservation.
    /// A fresh actual witnessed account consumes the durable claim before the
    /// fixed child can start. This adapter dispatches locally; it is not remote
    /// routing, global credit consensus or a generic executable launcher.
    pub fn start_witnessed_service(
        &self,
        owner: &mut crate::peer_turns::SharedAccountOwner,
        receipt: &crate::peer_turns::SignedWorkerReceipt,
        selected: &WitnessedWorkerSelection,
        input: TaskInput,
        worker_key: &p256::ecdsa::SigningKey,
        at_ms: u64,
    ) -> Result<WitnessedServiceExecution> {
        input.validate()?;
        selected.binding.validate()?;
        ensure!(
            crate::peer_governance::PublicKey::from_signing_key(worker_key)
                == selected.worker_identity
                && selected.binding.executor == selected.worker_identity,
            "Worker private identity differs from independently selected executor"
        );
        let mut state = self.inner.lock()?;
        self.inner.refresh_lease(&mut state)?;
        ensure!(
            !state.active && state.service_pin.is_none(),
            "Worker execution is already retained"
        );
        ensure!(
            self.inner.gate_view(&state).ready && !state.draining,
            "Current local contribution gate is unavailable"
        );
        ensure!(
            selected.binding.executor_work.id == self.inner.scope(&state)
                && selected.binding.executor_work.generation == state.generation
                && input.generation == state.generation
                && input.job_id == selected.binding.job
                && input.id()? == selected.binding.input
                && input.release_id == selected.binding.approved_release,
            "Selected charged work differs from current worker scope, generation or exact input"
        );
        let kind = input.operation.service_kind();
        ensure!(
            kind == selected.binding.kind,
            "Selected service operation differs from actual input"
        );
        // Keep the actual worker mutex across fresh account claim so another
        // handle cannot change its generation or admit ordinary work between
        // these checks and retaining the new supervisor pin.
        tokio::runtime::Handle::try_current().map_err(|_| WorkUnavailable)?;
        let binding_id = selected.binding.id()?;
        let mut raw = [0; 32];
        getrandom::fill(&mut raw)?;
        let nonce = Digest::hash(raw);
        let permit = owner.claim_worker_execution(
            receipt,
            &selected.witness,
            &selected.quote,
            &selected.binding,
            &selected.worker_identity,
            at_ms,
        )?;
        state.service_pin = Some(ServicePinState {
            nonce: nonce.clone(),
            account_scope: permit.account_scope().clone(),
            job: permit.binding().job.clone(),
            binding: binding_id,
            declaration: Some(permit.binding().clone()),
            reservation: Some(permit.reservation().clone()),
            dispatch: ServiceDispatch::Waiting,
            dispatch_at_ms: None,
        });
        let mut pin = ServiceJobPin {
            owner: self.inner.clone(),
            nonce,
        };
        drop(state);
        // Always return the actual pin after the durable claim. A late error
        // after spawn must remain distinguishable from supervisor no-child.
        let admission = owner.with_worker_ledger(|ledger| {
            self.start_reserved_service(
                &mut pin,
                ledger,
                &selected.binding.executor_work.id,
                input,
                at_ms,
            )
        });
        let authority_stop = if admission.is_err() && owner.selection().is_err() {
            Some(self.stop_witnessed_on_authority_loss(&pin))
        } else {
            None
        };
        Ok(WitnessedServiceExecution {
            pin,
            admission,
            authority_stop,
        })
    }
    /// User cancellation is bound to this original opaque execution owner,
    /// rather than an incoming job ID. It remains available when an authority
    /// or selected quota becomes unavailable. It grants no work, result,
    /// earning, refund, release or proof of reaping: retain the execution and
    /// use its existing actual cleanup and signed settlement path.
    ///
    /// The original job epoch is revoked once, including after completion, so
    /// previously accepted output cannot be observed as currently useful work.
    /// Historical terminal/cleanup facts remain intact. Repeating cancellation
    /// cannot advance the epoch again or affect a later unrelated execution.
    pub fn cancel_witnessed_service(&self, execution: &WitnessedServiceExecution) -> Result<()> {
        let mut state = self.inner.lock()?;
        let generation = {
            let retained = self.check_service_pin(&state, &execution.pin)?;
            match retained.dispatch {
                ServiceDispatch::RejectedWithoutChild => return Ok(()),
                ServiceDispatch::Admitted => {}
                ServiceDispatch::Waiting | ServiceDispatch::RestartUnknown => {
                    anyhow::bail!("Original worker dispatch remains unresolved; retain its owner");
                }
            }
            let declared = retained
                .declaration
                .as_ref()
                .context("Original admitted worker declaration is absent")?;
            let job = state
                .job
                .as_ref()
                .filter(|job| job.id == retained.job)
                .context("Original admitted worker job is absent")?;
            ensure!(
                job.generation == declared.executor_work.generation
                    && job.release_id == declared.approved_release,
                "Original cancellation differs from the actual owned worker generation or release"
            );
            job.generation
        };
        if state.generation == generation {
            self.inner.cancel(&mut state)?;
        }
        Ok(())
    }
    fn stop_witnessed_on_authority_loss(&self, pin: &ServiceJobPin) -> Result<()> {
        let mut state = self.inner.lock()?;
        let retained = self.check_service_pin(&state, pin)?;
        let job = retained.job.clone();
        let admitted = retained.dispatch == ServiceDispatch::Admitted;
        if admitted && state.active {
            ensure!(
                state.job.as_ref().map(|current| &current.id) == Some(&job),
                "Owned authority stop differs from actual supervised job"
            );
            self.inner.cancel(&mut state)?;
        }
        Ok(())
    }
    /// Poll while the fixed worker is active, on a blocking worker rather than
    /// the UI thread. Fresh storage/signature/lifetime refusal requests stop of
    /// this exact owned job; it never refunds or proves child reaping.
    pub fn refresh_witnessed_service(
        &self,
        execution: &WitnessedServiceExecution,
        owner: &crate::peer_turns::SharedAccountOwner,
        at_ms: u64,
    ) -> Result<()> {
        let (account, job, binding, reservation) = {
            let state = self.inner.lock()?;
            let pin = self.check_service_pin(&state, &execution.pin)?;
            (
                pin.account_scope.clone(),
                pin.job.clone(),
                pin.binding.clone(),
                pin.reservation
                    .clone()
                    .context("Owned worker reservation absent")?,
            )
        };
        let authority = owner.check_running_worker(&account, &job, &binding, &reservation, at_ms);
        if authority.is_err() {
            self.stop_witnessed_on_authority_loss(&execution.pin)?;
        }
        authority
    }
    pub fn witnessed_service_no_child(
        &self,
        execution: &WitnessedServiceExecution,
    ) -> Result<bool> {
        self.service_no_child(&execution.pin)
    }
    pub fn witnessed_service_cleanup(
        &self,
        execution: &WitnessedServiceExecution,
    ) -> Result<Option<WitnessedServiceCleanup>> {
        self.service_cleanup(&execution.pin)
            .map(|value| value.map(|retained| WitnessedServiceCleanup { retained }))
    }
    /// Credit a claimed reservation only after this exact owning supervisor
    /// proves real reaping or actual never-started state. The opaque proof holds
    /// the worker mutex through guarded durable accounting; no caller cleanup
    /// assertion, signature alone, or serialized proof can release turns.
    pub fn settle_witnessed_service(
        &self,
        execution: &WitnessedServiceExecution,
        owner: &mut crate::peer_turns::SharedAccountOwner,
        statement: &crate::peer_service_job::SignedSettlement,
        at_ms: u64,
    ) -> Result<crate::peer_turns::SettleOutcome> {
        let state = self.inner.lock()?;
        self.check_service_pin(&state, &execution.pin)?;
        let proof = WorkerSettlementProof {
            owner: &self.inner,
            pin: &execution.pin,
            state,
        };
        owner.settle_claimed_service(statement, at_ms, &proof)
    }
    /// Account settlement and actual supervisor cleanup are both mandatory.
    /// A receipt/error/drop never substitutes for a protected normal terminal.
    pub fn release_witnessed_service(
        &self,
        execution: &WitnessedServiceExecution,
        owner: &crate::peer_turns::SharedAccountOwner,
        at_ms: u64,
    ) -> Result<()> {
        owner.with_worker_ledger(|ledger| self.release_service_job(&execution.pin, ledger, at_ms))
    }
    pub(crate) fn service_wall_budget_micros() -> u64 {
        MAX_WALL_MS * 1000
    }
    /// Arms one fixed late projection fault in native tests only. Sibling
    /// runtime fixtures can exercise actual ambiguous delivery after spawn.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn fail_next_service_projection_for_test(&self) -> Result<()> {
        let mut state = self.inner.lock()?;
        ensure!(
            !state.active && state.service_pin.is_none(),
            "Test worker is already retained"
        );
        state.test_service_projection_failure = true;
        Ok(())
    }
    /// Fresh service-owner barrier only. Unrelated ordinary active work keeps
    /// its legacy semantics. Poisoned owner state refuses instead of clearing.
    pub(crate) fn service_execution_retained(&self) -> Result<bool> {
        Ok(self.inner.lock()?.service_pin.is_some())
    }
    /// Owner-only scheduling fact. Even a later HTTP/view error cannot turn
    /// an admitted supervisor into NotStarted; cleanup still decides outcome.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn service_admitted(&self, pin: &ServiceJobPin) -> Result<bool> {
        let state = self.inner.lock()?;
        Ok(self.check_service_pin(&state, pin)?.dispatch == ServiceDispatch::Admitted)
    }
    pub(crate) fn service_no_child(&self, pin: &ServiceJobPin) -> Result<bool> {
        let state = self.inner.lock()?;
        Ok(self.check_service_pin(&state, pin)?.dispatch == ServiceDispatch::RejectedWithoutChild)
    }
    pub(crate) fn service_cleanup(&self, pin: &ServiceJobPin) -> Result<Option<ServiceCleanup>> {
        let state = self.inner.lock()?;
        let retained = self.check_service_pin(&state, pin)?;
        if retained.dispatch != ServiceDispatch::Admitted || state.active {
            return Ok(None);
        }
        let view = state
            .job
            .as_ref()
            .filter(|job| job.id == retained.job)
            .context("Pinned supervisor job disappeared")?;
        let spawned = state
            .execution_spawned
            .context("Supervisor spawn fact absent")?;
        let result_id = view
            .result
            .as_ref()
            .map(|result| {
                let mut bytes = b"kairos-accepted-work-result-v1\0".to_vec();
                bytes.extend(serde_json::to_vec(result)?);
                Ok::<_, anyhow::Error>(Digest::hash(bytes))
            })
            .transpose()?;
        Ok(Some(ServiceCleanup {
            cleanup: CleanupView {
                job: view.id.clone(),
                generation: view.generation,
                release_id: view.release_id.clone(),
                status: view.status,
                spawned,
                receipt: view.receipt.clone(),
                last_observed_usage: view.resource_usage.clone(),
            },
            verified_result: result_id,
        }))
    }
    pub(crate) fn block_retained_service(
        &self,
        ledger: &crate::peer_turns::Ledger,
        at_ms: u64,
    ) -> Result<()> {
        let account_scope = ledger.selected_scope()?.id()?;
        let retained = ledger.service_execution_blocker(at_ms)?;
        let mut state = self.inner.lock()?;
        ensure!(
            !state.active && state.service_pin.is_none(),
            "Worker execution is retained"
        );
        if let Some(retained) = retained {
            state.service_pin = Some(ServicePinState {
                nonce: Digest::hash(b"retained-service-restart-no-dispatch"),
                account_scope,
                job: retained.job,
                binding: retained.job_binding,
                declaration: None,
                reservation: Some(retained.reservation),
                dispatch: ServiceDispatch::RestartUnknown,
                dispatch_at_ms: None,
            });
        }
        Ok(())
    }
    pub(crate) fn release_service_job(
        &self,
        pin: &ServiceJobPin,
        ledger: &crate::peer_turns::Ledger,
        at_ms: u64,
    ) -> Result<()> {
        let mut state = self.inner.lock()?;
        let retained = self.check_service_pin(&state, pin)?;
        ensure!(
            ledger.selected_scope()?.id()? == retained.account_scope,
            "Service account differs from pinned account"
        );
        let status = ledger.service_status(&retained.job, at_ms)?;
        ensure!(
            status.status == "durable_normal_settlement"
                && status.job_binding == retained.binding
                && retained.reservation.as_ref() == Some(&status.reservation)
                && status.uncertain_terminal.is_none(),
            "Exact protected normal settlement required"
        );
        let audit = status.terminal.context("Protected normal audit absent")?;
        let expected = match retained.dispatch {
            ServiceDispatch::RejectedWithoutChild => {
                crate::peer_service_job::ServiceOutcome::NotStarted
            }
            ServiceDispatch::Admitted => {
                ensure!(!state.active, "Actual worker cleanup is unresolved");
                let job = state
                    .job
                    .as_ref()
                    .filter(|job| job.id == retained.job)
                    .context("Pinned supervisor job disappeared")?;
                if !state
                    .execution_spawned
                    .context("Supervisor spawn fact absent")?
                {
                    crate::peer_service_job::ServiceOutcome::NotStarted
                } else {
                    match job.status {
                        JobStatus::Completed => crate::peer_service_job::ServiceOutcome::Completed,
                        JobStatus::Canceled => {
                            crate::peer_service_job::ServiceOutcome::CanceledReaped
                        }
                        JobStatus::Deadline | JobStatus::Failed => {
                            crate::peer_service_job::ServiceOutcome::FailedReaped
                        }
                        _ => anyhow::bail!("Worker is not terminal"),
                    }
                }
            }
            _ => anyhow::bail!("No independently established worker cleanup"),
        };
        ensure!(
            audit.outcome == expected,
            "Protected settlement differs from actual execution outcome"
        );
        let terminal = ledger
            .service_normal_terminal(&retained.job)?
            .context("Protected terminal statement absent")?;
        ensure!(
            terminal.id()? == audit.statement_id && terminal.claims.outcome == expected,
            "Protected terminal statement differs from its audit"
        );
        let no_child = expected == crate::peer_service_job::ServiceOutcome::NotStarted;
        let elapsed = if no_child {
            0
        } else {
            state
                .job
                .as_ref()
                .and_then(|job| job.receipt.as_ref())
                .context("Actual supervision receipt absent")?
                .parent_wall_micros
        };
        let resources = &terminal.claims.resources;
        ensure!(
            resources.elapsed_micros == elapsed
                && resources.cpu_micros == 0
                && resources.ram_mib_micros == 0
                && resources.transferred_bytes == 0,
            "Protected terminal differs from the measured supervision scope"
        );
        let expected_output = if expected == crate::peer_service_job::ServiceOutcome::Completed {
            let result = state
                .job
                .as_ref()
                .and_then(|job| job.result.as_ref())
                .context("Actual verified result absent")?;
            let mut bytes = b"kairos-accepted-work-result-v1\0".to_vec();
            bytes.extend(serde_json::to_vec(result)?);
            Some(Digest::hash(bytes))
        } else {
            None
        };
        ensure!(
            terminal.claims.output == expected_output,
            "Protected terminal output differs from actual result"
        );
        if no_child {
            ensure!(
                terminal.claims.interval.is_none(),
                "A no-child terminal cannot declare execution time"
            );
        } else {
            let interval = terminal
                .claims
                .interval
                .as_ref()
                .context("Execution interval absent")?;
            ensure!(
                interval.elapsed_micros == elapsed
                    && Some(interval.started_at_ms) == retained.dispatch_at_ms,
                "Protected interval differs from owned dispatch and supervision"
            );
        }
        state.service_pin = None;
        Ok(())
    }
    /// Return only output parsed and verified from the reaped native child.
    /// Gate changes invalidate this retained value before publication.
    pub fn completed_output(&self, job: &Digest) -> Result<Option<TaskOutput>> {
        let mut state = self.inner.lock()?;
        self.inner.refresh_lease(&mut state)?;
        if state.active
            || !self.inner.gate_view(&state).ready
            || !state
                .job
                .as_ref()
                .is_some_and(|view| &view.id == job && view.status == JobStatus::Completed)
        {
            return Ok(None);
        }
        Ok(state
            .output
            .as_ref()
            .filter(|output| &output.job_id == job && output.generation == state.generation)
            .cloned())
    }
    /// Terminal presentation alone cannot prove child cleanup: a failed wait
    /// deliberately keeps the active slot reserved. Only its owner records reap.
    pub fn child_reaped(&self, job: &Digest) -> Result<bool> {
        let state = self.inner.lock()?;
        Ok(!state.active && state.job.as_ref().is_some_and(|view| &view.id == job))
    }
    /// A terminal view or signed remote statement cannot supply this fact.
    /// Only successful reap and durable shared-capacity cleanup release active.
    pub(crate) fn cleanup_view(&self, job: &Digest) -> Result<Option<CleanupView>> {
        let state = self.inner.lock()?;
        Ok(state
            .job
            .as_ref()
            .filter(|view| !state.active && state.execution_spawned.is_some() && &view.id == job)
            .map(|view| CleanupView {
                job: view.id.clone(),
                generation: view.generation,
                release_id: view.release_id.clone(),
                status: view.status,
                spawned: state.execution_spawned.unwrap_or(false),
                receipt: view.receipt.clone(),
                last_observed_usage: view.resource_usage.clone(),
            }))
    }
    pub fn child_active(&self) -> Result<bool> {
        Ok(self.inner.lock()?.active)
    }
}
fn same_gate(a: &Gate, b: &Gate) -> bool {
    a.contribution_enabled == b.contribution_enabled
        && a.session_active == b.session_active
        && a.cpu_percent == b.cpu_percent
        && a.ram_mib == b.ram_mib
        && a.release_id == b.release_id
        && a.authority_available == b.authority_available
        && a.library_current == b.library_current
        // Lease revocation/restoration advances the common request/worker epoch.
        // Ordinary live heartbeat extensions preserve the existing scope.
        && a.lease_until.is_some() == b.lease_until.is_some()
}
impl Inner {
    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| WorkUnavailable.into())
    }
    fn remember_usage(&self, input: &TaskInput, usage: crate::peer_usage::UsageView) {
        if let Ok(mut state) = self.lock() {
            if let Some(job) = state
                .job
                .as_mut()
                .filter(|job| job.id == input.job_id && job.generation == input.generation)
            {
                // Cancellation advances the manager epoch while retaining this
                // job's original identity. Keep its final valid observation.
                job.resource_usage = Some(usage);
            }
        }
    }
    fn cancel(&self, state: &mut State) -> Result<()> {
        state.generation = state.generation.checked_add(1).ok_or(WorkUnavailable)?;
        state.output = None;
        if state.active {
            if let Some(job) = state.job.as_mut() {
                job.status = JobStatus::Canceling;
            }
        }
        self.cancel.send_replace(state.generation);
        Ok(())
    }
    fn refresh_lease(&self, state: &mut State) -> Result<()> {
        if !state.lease_expired
            && state
                .gate
                .lease_until
                .is_some_and(|until| until <= Instant::now())
        {
            state.lease_expired = true;
            self.cancel(state)?;
        }
        Ok(())
    }
    fn current(&self, generation: u64) -> bool {
        let Ok(mut state) = self.lock() else {
            return false;
        };
        self.refresh_lease(&mut state).is_ok()
            && state.generation == generation
            && self.gate_view(&state).ready
    }
    fn scope(&self, state: &State) -> Digest {
        Digest::hash(format!(
            "kairos-local-work-scope-v1\0{}:{}",
            self.nonce.as_str(),
            state.generation
        ))
    }
    fn gate_view(&self, state: &State) -> GateView {
        let reason = if !crate::peer_network_filter::SUPPORTED {
            "unsupported_platform"
        } else if !state.enabled {
            "work_opt_in_off"
        } else if !state.gate.contribution_enabled {
            "contribution_paused"
        } else if !state.gate.session_active {
            "session_inactive"
        } else if state.lease_expired {
            "session_lease_expired"
        } else if state.gate.cpu_percent == 0 {
            "cpu_budget_zero"
        } else if state.gate.ram_mib < MIN_ADDRESS_SPACE_MIB {
            "address_space_budget_too_small"
        } else if !state.gate.authority_available {
            "authority_unavailable"
        } else if !state.gate.library_current {
            "library_restart_required"
        } else if state.gate.release_id.is_none() {
            "approved_library_missing"
        } else if self.cgroup.as_ref().is_some_and(|config| {
            config
                .check_sharing_budget(state.gate.cpu_percent, state.gate.ram_mib)
                .is_err()
        }) {
            "configured_hard_budget_exceeds_selected_choice"
        } else {
            "ready"
        };
        GateView {
            ready: reason == "ready",
            reason,
            cpu_percent: state.gate.cpu_percent,
            address_space_mib: state.gate.ram_mib.min(MAX_ADDRESS_SPACE_MIB),
        }
    }
    fn request_view(&self, state: &State) -> RequestView {
        let reason = if !state.gate.session_active {
            "session_inactive"
        } else if state.gate.lease_until.is_none() {
            "session_lease_missing"
        } else if state.lease_expired {
            "session_lease_expired"
        } else if !state.gate.authority_available {
            "authority_unavailable"
        } else if !state.gate.library_current {
            "library_restart_required"
        } else if state.gate.release_id.is_none() {
            "approved_library_missing"
        } else {
            "ready"
        };
        RequestView {
            scope: self.scope(state),
            generation: state.generation,
            gate: RequestGateView {
                ready: reason == "ready",
                reason,
            },
        }
    }
    fn view(&self, state: &State) -> Result<WorkView> {
        let mut view = WorkView {
            supported: crate::peer_network_filter::SUPPORTED,
            enabled: state.enabled,
            capability: capability(),
            generation: state.generation,
            scope: self.scope(state),
            revision: self.nonce.clone(),
            gate: self.gate_view(state),
            execution_blocked: state.active || state.service_pin.is_some(),
            draining: state.draining,
            job: state.job.clone(),
            device_budget: self.device_budget.as_ref().map(|config| {
                let mut value = serde_json::json!({
                    "policy":config.policy,
                    "scope":"shared Kairos Rails duty-target and address-space reservations",
                    "hard_instantaneous_cpu_quota":false,
                    "resident_ram_quota":false
                });
                if let Some(class) = &self.budget_class {
                    value["budget_class"] = serde_json::json!(class);
                }
                value
            }),
            cgroup_limits: self.cgroup_view.clone(),
        };
        let mut projection = serde_json::to_value(&view)?;
        projection
            .as_object_mut()
            .ok_or(WorkUnavailable)?
            .remove("revision");
        let mut raw = b"kairos-local-work-view-v1\0".to_vec();
        raw.extend(serde_json::to_vec(&projection)?);
        view.revision = Digest::hash(raw);
        Ok(view)
    }
}

#[derive(Clone, Copy)]
struct Limits {
    cpu_percent: u8,
    address_space_mib: u64,
    sharing_ram_mib: u64,
    wall: Duration,
}

struct Execution {
    status: JobStatus,
    output: Option<TaskOutput>,
    failure: Option<Failure>,
    input_bytes: usize,
    output_bytes: usize,
    elapsed: Duration,
    reaped: bool,
    spawned: bool,
}

struct UsageMonitor {
    sampler: Option<crate::peer_usage::Sampler>,
    next_sample: Instant,
}
impl UsageMonitor {
    fn new(pid: u32) -> Self {
        Self {
            // Unsupported platforms, an exited child or unavailable procfs
            // must never change the fixed task's success/failure semantics.
            sampler: crate::peer_usage::Sampler::new(pid).ok(),
            next_sample: Instant::now(),
        }
    }
    fn sample(&mut self, inner: &Inner, input: &TaskInput, final_sample: bool) {
        let now = Instant::now();
        if !final_sample && now < self.next_sample {
            return;
        }
        self.next_sample = now + USAGE_SAMPLE_INTERVAL;
        // Procfs reads happen before taking State's lock. UI views only clone
        // the last valid observation, including after failure/cancel/reaping.
        if let Some(usage) = self.sampler.as_mut().and_then(|sampler| sampler.sample()) {
            inner.remember_usage(input, usage);
        }
    }

    fn try_wait_owned(
        &mut self,
        child: &mut tokio::process::Child,
        inner: &Inner,
        input: &TaskInput,
    ) -> std::io::Result<Option<ExitStatus>> {
        #[cfg(target_os = "linux")]
        if let Some(pid) = child.id().and_then(|pid| i32::try_from(pid).ok()) {
            // Leave the exact child waitable until the final sample is taken.
            // Tokio's Child remains the sole reaper.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            } == 0
            {
                let waited = unsafe { info.si_pid() };
                if waited == 0 {
                    return Ok(None);
                }
                if waited == pid
                    && info.si_code == libc::CLD_EXITED
                    && unsafe { info.si_status() } == 0
                {
                    if let Some(usage) = self
                        .sampler
                        .as_mut()
                        .and_then(|sampler| sampler.sample_before_reap())
                    {
                        inner.remember_usage(input, usage);
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (inner, input);
        child.try_wait()
    }
}
async fn supervise(
    inner: Arc<Inner>,
    permit: OwnedSemaphorePermit,
    input: TaskInput,
    limits: Limits,
    mut device_lease: Option<crate::peer_device_budget::Lease>,
) {
    let mut execution =
        execute_with_device_lease(&inner, &input, limits, device_lease.as_mut()).await;
    let cleanup_complete = execution.reaped
        && device_lease.as_mut().is_none_or(|lease| {
            // One owner performs exactly one cleanup attempt after the execution
            // fact is established. Failed/ambiguous durable cleanup blocks this
            // manager even if Lease::drop later retries its retained reservation.
            if execution.spawned {
                lease.mark_child_reaped().is_ok()
            } else {
                lease.release_without_child().is_ok()
            }
        });
    if !cleanup_complete {
        execution.status = JobStatus::Failed;
        execution.output = None;
        execution.failure = Some(Failure::SupervisorFailed);
    }
    // Execution owns and reaps its child before releasing this admission. An
    // HTTP future never owns this task, so its cancellation cannot free a slot.
    if let Ok(mut state) = inner.lock() {
        if state.job.as_ref().is_some_and(|job| job.id == input.job_id) {
            if inner.refresh_lease(&mut state).is_err()
                || state.generation != input.generation
                || !inner.gate_view(&state).ready
            {
                execution.output = None;
                if cleanup_complete {
                    execution.status = JobStatus::Canceled;
                    execution.failure = None;
                }
            }
            state.execution_spawned = Some(execution.spawned);
            state.active = !cleanup_complete;
            state.output = if cleanup_complete && execution.status == JobStatus::Completed {
                execution.output.clone()
            } else {
                None
            };
            if let Some(job) = state.job.as_mut() {
                job.status = execution.status;
                job.result = execution
                    .output
                    .as_ref()
                    .map(|output| output.result.clone());
                job.error = execution.failure;
                job.receipt = Some(LocalReceipt {
                    measurement_scope: "local_process_telemetry_not_useful_work_proof",
                    parent_wall_micros: micros(execution.elapsed),
                    child_cpu_micros: execution.output.as_ref().map(|output| output.cpu_micros),
                    child_wall_micros: execution.output.as_ref().map(|output| output.wall_micros),
                    input_bytes: execution.input_bytes,
                    output_bytes: execution.output_bytes,
                    cpu_percent: limits.cpu_percent,
                    address_space_mib: limits.address_space_mib,
                    duty_window_ms: DUTY_WINDOW_MS,
                    rewards_issued: false,
                });
            }
        }
    }
    if cleanup_complete {
        drop(permit);
    } else {
        permit.forget();
    }
}

fn command(executable: &std::path::Path, limits: Limits) -> Result<Command> {
    let mut command = child_command(executable, limits)?;
    command.arg("peer-work-task");
    Ok(command)
}
fn child_command(executable: &std::path::Path, limits: Limits) -> Result<Command> {
    ensure!(
        crate::peer_network_filter::SUPPORTED,
        "Unsupported work platform"
    );
    // Allocate the immutable BPF before fork. Installation and descriptor
    // cleanup in the pre_exec child use only async-signal-safe system calls.
    let network_filter = crate::peer_network_filter::NetworkFilter::new()?;
    let mut command = Command::new(executable);
    command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(target_os = "linux")]
    {
        let parent = i32::try_from(std::process::id())?;
        let memory = limits
            .address_space_mib
            .checked_mul(1024 * 1024)
            .context("Work memory limit overflow")?;
        // All closure operations are async-signal-safe; no allocator, locks or
        // runtime are entered between fork and exec.
        unsafe {
            command.pre_exec(move || {
                if libc::setpgid(0, 0) != 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
                }
                // Shared work yields scheduling weight to the device owner's
                // foreground threads. This changes only the forked child;
                // cpu_percent remains the existing fraction of ONE CPU.
                if libc::syscall(libc::SYS_setpriority, libc::PRIO_PROCESS, 0, 19) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // Raw Linux getpriority returns 20 - nice, hence 1 for nice19.
                // Refuse execution if a selected host cannot enforce it.
                if libc::syscall(libc::SYS_getpriority, libc::PRIO_PROCESS, 0) != 1 {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }
                let memory = libc::rlimit {
                    rlim_cur: memory,
                    rlim_max: memory,
                };
                let cpu = libc::rlimit {
                    rlim_cur: MAX_CPU_SECONDS,
                    rlim_max: MAX_CPU_SECONDS,
                };
                let core = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_AS, &memory) != 0
                    || libc::setrlimit(libc::RLIMIT_CPU, &cpu) != 0
                    || libc::setrlimit(libc::RLIMIT_CORE, &core) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                network_filter.install(-1)
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (limits, network_filter);
    Ok(command)
}
fn signal(pid: u32, stop: bool) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let pid = i32::try_from(pid).map_err(|_| std::io::Error::from_raw_os_error(libc::ESRCH))?;
        if unsafe { libc::kill(pid, if stop { libc::SIGSTOP } else { libc::SIGCONT }) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pid, stop);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Unsupported work platform",
        ))
    }
}

async fn execute_with_device_lease(
    inner: &Arc<Inner>,
    input: &TaskInput,
    limits: Limits,
    device_lease: Option<&mut crate::peer_device_budget::Lease>,
) -> Execution {
    let started = Instant::now();
    let encoded = match serde_json::to_vec(input) {
        Ok(raw) if raw.len() <= MAX_INPUT_BYTES => Zeroizing::new(raw),
        _ => {
            return execution(JobStatus::Failed, Some(Failure::InputPipe), 0, 0, started);
        }
    };
    let input_bytes = encoded.len();
    if !inner.current(input.generation) {
        return execution(JobStatus::Canceled, None, input_bytes, 0, started);
    }
    let mut cancel = inner.cancel.subscribe();
    let command = match command(&inner.executable, limits) {
        Ok(command) => command,
        Err(_) => {
            return execution(
                JobStatus::Failed,
                Some(Failure::SpawnFailed),
                input_bytes,
                0,
                started,
            );
        }
    };
    #[cfg(test)]
    let command = inner
        .test_command
        .map_or(command, |factory| factory(limits));
    execute_command_with_device_lease(
        inner,
        input,
        limits,
        command,
        encoded,
        started,
        &mut cancel,
        device_lease,
    )
    .await
}

/// `Command` is constructed only by the fixed current-executable path in
/// production. Keeping the supervisor separate permits hostile child fixtures
/// in unit tests without exposing an executable-path API to callers.
#[cfg(all(test, target_os = "linux"))]
async fn execute_command(
    inner: &Arc<Inner>,
    input: &TaskInput,
    limits: Limits,
    command: Command,
    encoded: Zeroizing<Vec<u8>>,
    started: Instant,
    cancel: &mut watch::Receiver<u64>,
) -> Execution {
    execute_command_with_device_lease(
        inner, input, limits, command, encoded, started, cancel, None,
    )
    .await
}

fn execution_stop(
    inner: &Inner,
    generation: u64,
    cancel: &watch::Receiver<u64>,
    deadline: tokio::time::Instant,
) -> Option<JobStatus> {
    if !inner.current(generation) || *cancel.borrow() != generation {
        Some(JobStatus::Canceled)
    } else if tokio::time::Instant::now() >= deadline {
        Some(JobStatus::Deadline)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_command_with_device_lease(
    inner: &Arc<Inner>,
    input: &TaskInput,
    limits: Limits,
    mut command: Command,
    encoded: Zeroizing<Vec<u8>>,
    started: Instant,
    cancel: &mut watch::Receiver<u64>,
    mut device_lease: Option<&mut crate::peer_device_budget::Lease>,
) -> Execution {
    let input_bytes = encoded.len();
    let deadline = tokio::time::Instant::now() + limits.wall;
    if let Some(status) = execution_stop(inner, input.generation, cancel, deadline) {
        return execution(status, None, input_bytes, 0, started);
    }
    #[cfg(test)]
    if let Some(signal) = &inner.test_before_prepare_spawn {
        let _ = signal.send(());
    }
    if let Some(lease) = device_lease.as_mut() {
        if lease.prepare_spawn().is_err() {
            return execution(
                JobStatus::Failed,
                Some(Failure::SupervisorFailed),
                input_bytes,
                0,
                started,
            );
        }
    }
    #[cfg(test)]
    if let Some(signal) = &inner.test_spawn_prepared {
        let _ = signal.send(());
    }
    // A durable reservation write may wait on another cooperating room. It
    // cannot carry an earlier consent check across that wait into a new child.
    if let Some(status) = execution_stop(inner, input.generation, cancel, deadline) {
        return execution(status, None, input_bytes, 0, started);
    }
    // Inspect the live group after the durable wait and retain its attachment FD.
    let prepared_join = match inner
        .cgroup
        .as_ref()
        .map(|config| {
            config.check_sharing_budget(limits.cpu_percent, limits.sharing_ram_mib)?;
            crate::peer_cgroup::prepare_join(config)
        })
        .transpose()
    {
        Ok(prepared) => prepared,
        Err(_) => {
            return execution(
                JobStatus::Failed,
                Some(Failure::SupervisorFailed),
                input_bytes,
                0,
                started,
            );
        }
    };
    #[cfg(target_os = "linux")]
    if let Some(prepared) = &prepared_join {
        // Kernel inspection may have outlived the current consent or deadline.
        if let Some(status) = execution_stop(inner, input.generation, cancel, deadline) {
            return execution(status, None, input_bytes, 0, started);
        }
        let fd = prepared.raw_fd();
        // This hook follows command/test-factory construction. Its held FD
        // survives through spawn; the child uses only async-signal-safe calls
        // before exec, and cannot execute a task after a failed attachment.
        unsafe {
            command.pre_exec(move || {
                let written = libc::write(fd, b"0".as_ptr().cast(), 1);
                if written < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if written != 1 {
                    return Err(std::io::Error::from_raw_os_error(libc::EIO));
                }
                Ok(())
            });
        }
    }
    #[cfg(all(test, target_os = "linux"))]
    if let Some(marker) = &inner.test_spawn_marker {
        use std::os::fd::AsRawFd;
        let fd = marker.as_raw_fd();
        unsafe {
            command.pre_exec(move || {
                if libc::write(fd, b"x".as_ptr().cast(), 1) != 1 {
                    return Err(std::io::Error::from_raw_os_error(libc::EIO));
                }
                Ok(())
            });
        }
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_) => {
            return execution(
                JobStatus::Failed,
                Some(Failure::SpawnFailed),
                input_bytes,
                0,
                started,
            );
        }
    };
    let Some(pid) = child.id() else {
        let _ = child.start_kill();
        let reaped = child.wait().await.is_ok();
        let mut result = execution(
            JobStatus::Failed,
            Some(Failure::SupervisorFailed),
            input_bytes,
            0,
            started,
        );
        result.reaped = reaped;
        result.spawned = true;
        return result;
    };
    let mut usage = UsageMonitor::new(pid);
    usage.sample(inner, input, false);
    if let Some(lease) = device_lease.as_mut() {
        if lease.bind_child(pid).is_err() {
            usage.sample(inner, input, true);
            let _ = child.start_kill();
            let reaped = child.wait().await.is_ok();
            let mut result = execution(
                JobStatus::Failed,
                Some(Failure::SupervisorFailed),
                input_bytes,
                0,
                started,
            );
            result.reaped = reaped;
            result.spawned = true;
            return result;
        }
    }
    // The durable bind may wait. Reobserve the exact original cgroup before
    // taking the pipes, and recheck consent and deadline after kernel reads.
    let mut stopped = execution_stop(inner, input.generation, cancel, deadline);
    let confinement_failed = if let (None, Some(prepared)) = (stopped, prepared_join.as_ref()) {
        let failed = prepared.verify_child(pid).is_err();
        stopped = execution_stop(inner, input.generation, cancel, deadline);
        failed
    } else {
        false
    };
    #[cfg(target_os = "linux")]
    drop(prepared_join);
    if stopped.is_some() || confinement_failed {
        usage.sample(inner, input, true);
        let _ = child.start_kill();
        let reaped = child.wait().await.is_ok();
        let mut result = execution(
            stopped.unwrap_or(JobStatus::Failed),
            stopped.is_none().then_some(Failure::SupervisorFailed),
            input_bytes,
            0,
            started,
        );
        result.reaped = reaped;
        result.spawned = true;
        return result;
    }
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        usage.sample(inner, input, true);
        let _ = child.start_kill();
        let reaped = child.wait().await.is_ok();
        let mut result = execution(
            JobStatus::Failed,
            Some(Failure::SupervisorFailed),
            input_bytes,
            0,
            started,
        );
        result.reaped = reaped;
        result.spawned = true;
        return result;
    };
    let writer_inner = inner.clone();
    let writer_generation = input.generation;
    let mut writer_cancel = cancel.clone();
    let mut writer = tokio::spawn(async move {
        let mut written = 0;
        while written < encoded.len() {
            if let Some(status) =
                execution_stop(&writer_inner, writer_generation, &writer_cancel, deadline)
            {
                let kind = if status == JobStatus::Deadline {
                    std::io::ErrorKind::TimedOut
                } else {
                    std::io::ErrorKind::Interrupted
                };
                return Err(std::io::Error::new(
                    kind,
                    "Child input authorization expired",
                ));
            }
            let count = tokio::select! {
                biased;
                _ = writer_cancel.changed() => { return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "Child input canceled")); }
                _ = tokio::time::sleep_until(deadline) => { return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "Child input deadline exceeded")); }
                result = stdin.write(&encoded[written..]) => result?,
            };
            if count == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "Child input pipe closed",
                ));
            }
            written += count;
        }
        if let Some(status) =
            execution_stop(&writer_inner, writer_generation, &writer_cancel, deadline)
        {
            let kind = if status == JobStatus::Deadline {
                std::io::ErrorKind::TimedOut
            } else {
                std::io::ErrorKind::Interrupted
            };
            return Err(std::io::Error::new(
                kind,
                "Child input authorization expired",
            ));
        }
        tokio::select! {
            biased;
            _ = writer_cancel.changed() => Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "Child input canceled")),
            _ = tokio::time::sleep_until(deadline) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "Child input deadline exceeded")),
            result = stdin.shutdown() => result,
        }
    });
    let mut reader = tokio::spawn(async move {
        let mut raw = Vec::new();
        stdout
            .take((MAX_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .await
            .map_err(|_| Failure::InvalidOutput)?;
        if raw.len() > MAX_OUTPUT_BYTES {
            return Err(Failure::OutputLimit);
        }
        Ok::<_, Failure>(raw)
    });
    let mut writer_done = false;
    let mut reader_done = false;
    let mut raw = None;
    let mut exit: Option<ExitStatus> = None;
    let mut output_bytes = 0;
    let mut ticker = tokio::time::interval(Duration::from_millis(10));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let on = Duration::from_millis(u64::from(limits.cpu_percent));
    let off = Duration::from_millis(DUTY_WINDOW_MS - u64::from(limits.cpu_percent));
    let mut paused = false;
    let mut phase = tokio::time::Instant::now() + on;
    let (status, failure) = loop {
        if !inner.current(input.generation) || *cancel.borrow() != input.generation {
            break (JobStatus::Canceled, None);
        }
        if tokio::time::Instant::now() >= deadline {
            break (JobStatus::Deadline, None);
        }
        if let Some(status) = exit {
            if !status.success() {
                break (JobStatus::Failed, Some(Failure::ChildFailed));
            }
            if writer_done && reader_done {
                break (JobStatus::Completed, None);
            }
        }
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() != input.generation { break (JobStatus::Canceled, None); }
            }
            _ = tokio::time::sleep_until(deadline) => { break (JobStatus::Deadline, None); }
            result = &mut writer, if !writer_done => {
                writer_done = true;
                if !matches!(result, Ok(Ok(()))) { break (JobStatus::Failed, Some(Failure::InputPipe)); }
            }
            result = &mut reader, if !reader_done => {
                reader_done = true;
                match result {
                    Ok(Ok(bytes)) => { output_bytes = bytes.len(); raw = Some(bytes); }
                    Ok(Err(failure)) => { break (JobStatus::Failed, Some(failure)); }
                    Err(_) => { break (JobStatus::Failed, Some(Failure::InvalidOutput)); }
                }
            }
            _ = tokio::time::sleep_until(phase), if limits.cpu_percent < 100 && exit.is_none() => {
                paused = !paused;
                if signal(pid, paused).is_err() {
                    usage.sample(inner, input, true);
                    match usage.try_wait_owned(&mut child, inner, input) {
                        Ok(Some(status)) => { exit = Some(status); }
                        _ => { break (JobStatus::Failed, Some(Failure::SupervisorFailed)); }
                    }
                }
                phase = tokio::time::Instant::now() + if paused { off } else { on };
            }
            _ = ticker.tick(), if exit.is_none() => {
                usage.sample(inner, input, false);
                match usage.try_wait_owned(&mut child, inner, input) {
                    Ok(status) => { exit = status; }
                    Err(_) => { break (JobStatus::Failed, Some(Failure::SupervisorFailed)); }
                }
            }
        }
    };
    // SIGKILL works on a stopped child. A reap that cannot complete keeps the
    // permit occupied rather than claiming cancellation has released capacity.
    if exit.is_none() {
        usage.sample(inner, input, true);
        let _ = child.start_kill();
        if child.wait().await.is_err() {
            writer.abort();
            reader.abort();
            if !writer_done {
                let _ = writer.await;
            }
            if !reader_done {
                let _ = reader.await;
            }
            let mut result = execution(
                JobStatus::Failed,
                Some(Failure::SupervisorFailed),
                input_bytes,
                output_bytes,
                started,
            );
            result.reaped = false;
            result.spawned = true;
            return result;
        }
    }
    writer.abort();
    reader.abort();
    if !writer_done {
        let _ = writer.await;
    }
    if !reader_done {
        let _ = reader.await;
    }
    let mut result = execution(status, failure, input_bytes, output_bytes, started);
    result.spawned = true;
    if status == JobStatus::Completed {
        match raw
            .as_deref()
            .and_then(|bytes| parse_output(bytes, input).ok())
        {
            Some(output) => {
                result.output = Some(output);
            }
            None => {
                result.status = JobStatus::Failed;
                result.failure = Some(Failure::InvalidOutput);
            }
        }
    }
    result
}
fn execution(
    status: JobStatus,
    failure: Option<Failure>,
    input_bytes: usize,
    output_bytes: usize,
    started: Instant,
) -> Execution {
    Execution {
        status,
        output: None,
        failure,
        input_bytes,
        output_bytes,
        elapsed: started.elapsed(),
        reaped: true,
        spawned: false,
    }
}

#[cfg(all(test, target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
mod sharing_budget_tests;

#[cfg(all(test, not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))))]
mod unsupported_platform_tests {
    use super::*;

    fn enabled() -> Result<(WorkManager, WorkView)> {
        let manager = WorkManager::new()?;
        manager.update_gate(Gate {
            contribution_enabled: true,
            session_active: true,
            cpu_percent: 100,
            ram_mib: 256,
            release_id: Some(Digest::hash("unsupported-platform selected release")),
            authority_available: true,
            library_current: true,
            lease_until: Some(Instant::now() + Duration::from_secs(60)),
        })?;
        let view = manager.control(Control::Enable, None)?;
        Ok((manager, view))
    }

    fn assert_unchanged_without_execution(manager: &WorkManager, before: &WorkView) -> Result<()> {
        assert_eq!(&manager.view()?, before);
        assert!(before.job.is_none());
        assert!(!before.execution_blocked);
        let state = manager.inner.lock()?;
        assert!(!state.active);
        assert!(state.job.is_none());
        assert!(state.output.is_none());
        assert!(state.execution_spawned.is_none());
        assert!(state.service_pin.is_none());
        assert_eq!(manager.inner.semaphore.available_permits(), 1);
        Ok(())
    }

    #[test]
    fn selected_device_revision_refuses_an_unconfigured_budget_without_admission() -> Result<()> {
        let (manager, before) = enabled()?;
        let refusal = manager
            .start_task_with_device_revision(
                &before.scope,
                Some(&Digest::hash(b"selected device reservation")),
                Operation::CitedSearch {
                    query: "science".into(),
                },
                vec![],
            )
            .unwrap_err();
        assert!(refusal.is::<crate::peer_device_budget::StaleBudgetRevision>());
        assert_unchanged_without_execution(&manager, &before)
    }

    #[tokio::test]
    async fn valid_enabled_gates_refuse_ordinary_and_prepared_work_before_execution() -> Result<()>
    {
        let (manager, before) = enabled()?;
        assert!(before.enabled);
        assert!(!before.supported);
        assert!(!before.capability.socket_syscall_confinement);
        assert!(!before.gate.ready);
        assert_eq!(before.gate.reason, "unsupported_platform");
        // Requesting another trusted worker remains separate from executing on
        // this device. A healthy request projection cannot grant local compute.
        assert!(manager.request_view()?.gate.ready);
        let document = TaskDocument::new(
            Digest::hash("unsupported-platform valid work document"),
            "Science".into(),
            "science.md".into(),
            "science astronomy".into(),
        )?;
        let error = manager
            .start(&before.scope, "science", vec![document.clone()])
            .unwrap_err();
        assert!(error.is::<WorkUnavailable>());
        assert_unchanged_without_execution(&manager, &before)?;
        let input = TaskInput::new(
            Digest::hash("unsupported-platform prepared job"),
            before.generation,
            Digest::hash("unsupported-platform selected release"),
            Operation::CitedSearch {
                query: "science".into(),
            },
            vec![document],
        )?;
        let error = manager.start_prepared(&before.scope, input).unwrap_err();
        assert!(error.is::<WorkUnavailable>());
        assert_unchanged_without_execution(&manager, &before)
    }

    #[test]
    fn child_constructor_refuses_unsupported_confinement() -> Result<()> {
        let (manager, before) = enabled()?;
        let error = child_command(
            &std::env::current_exe()?,
            Limits {
                cpu_percent: 100,
                address_space_mib: 256,
                sharing_ram_mib: 256,
                wall: Duration::from_millis(MAX_WALL_MS),
            },
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "Unsupported work platform");
        assert_unchanged_without_execution(&manager, &before)
    }
}

#[cfg(all(test, target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
mod tests {
    use super::*;
    use crate::crypto;

    fn document() -> Result<TaskDocument> {
        TaskDocument::new(
            Digest::hash(b"document"),
            "Science".into(),
            "science.md".into(),
            "science astronomy".into(),
        )
    }
    fn ready(manager: &WorkManager) -> Result<WorkView> {
        manager.update_gate(Gate {
            contribution_enabled: true,
            session_active: true,
            cpu_percent: 100,
            ram_mib: 256,
            release_id: Some(Digest::hash(b"release")),
            authority_available: true,
            library_current: true,
            lease_until: None,
        })?;
        manager.control(Control::Enable, None)
    }
    fn fixture_command(mode: &str, limits: Limits) -> Command {
        let mut command = child_command(&std::env::current_exe().unwrap(), limits).unwrap();
        command.args([
            "--exact",
            "peer_work::tests::fixture_entry",
            "--nocapture",
            "--test-threads=1",
        ]);
        command.env("PEER_WORK_TEST_MODE", mode);
        command
    }
    fn stalled(limits: Limits) -> Command {
        fixture_command("stall", limits)
    }
    fn settlement_complete(limits: Limits) -> Command {
        let mut command = fixture_command("settlement_complete", limits);
        unsafe {
            command.pre_exec(|| {
                if libc::dup2(libc::STDOUT_FILENO, 100) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if null < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let copied = libc::dup2(null, libc::STDOUT_FILENO);
                libc::close(null);
                if copied < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
    }
    fn malformed(limits: Limits) -> Command {
        fixture_command("malformed", limits)
    }
    fn consume_fixture_input() -> Result<()> {
        let mut raw = Vec::new();
        std::io::stdin()
            .take((MAX_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        parse_input(&raw)?;
        Ok(())
    }
    fn environment(limits: Limits) -> Command {
        fixture_command("environment", limits)
    }
    fn crashed(limits: Limits) -> Command {
        fixture_command("crash", limits)
    }
    fn usage_stalled(limits: Limits) -> Command {
        fixture_command("usage_stall", limits)
    }
    fn usage_failed(limits: Limits) -> Command {
        fixture_command("usage_failure", limits)
    }
    fn unspawnable(_: Limits) -> Command {
        Command::new("")
    }
    fn canceled_must_not_construct_child(_: Limits) -> Command {
        panic!("Canceled reservation reached child command construction")
    }
    fn device_manager(
        config: Option<crate::peer_device_budget::Config>,
        factory: fn(Limits) -> Command,
        release: &str,
        cpu_percent: u8,
    ) -> Result<WorkManager> {
        device_manager_with_class(config, None, factory, release, cpu_percent, 256)
    }
    fn device_manager_with_class(
        config: Option<crate::peer_device_budget::Config>,
        budget_class: Option<crate::peer_device_budget::BudgetClass>,
        factory: fn(Limits) -> Command,
        release: &str,
        cpu_percent: u8,
        ram_mib: u64,
    ) -> Result<WorkManager> {
        let mut manager = WorkManager::new_with_device_budget_class(config, budget_class)?;
        Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(factory);
        manager.update_gate(Gate {
            contribution_enabled: true,
            session_active: true,
            cpu_percent,
            ram_mib,
            release_id: Some(Digest::hash(release)),
            authority_available: true,
            library_current: true,
            lease_until: None,
        })?;
        manager.control(Control::Enable, None)?;
        Ok(manager)
    }
    async fn bound_child(config: &crate::peer_device_budget::Config, job: &Digest) -> Result<u32> {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let record: serde_json::Value = serde_json::from_slice(&std::fs::read(
                    config.directory.join("reservations.json"),
                )?)?;
                if let Some(pid) = record["entries"].as_array().and_then(|entries| {
                    entries
                        .iter()
                        .find(|entry| entry["job"].as_str() == Some(job.as_str()))
                        .and_then(|entry| entry["child"]["pid"].as_u64())
                }) {
                    return Ok::<_, anyhow::Error>(u32::try_from(pid)?);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .context("Worker did not durably bind its real child")?
    }

    /// Native subprocess fixture. Ordinary invocation exercises no mode; the
    /// tests below invoke exact fixed modes, never caller-selected executables.
    #[test]
    fn fixture_entry() -> Result<()> {
        match std::env::var("PEER_WORK_TEST_MODE").as_deref() {
            Ok("settlement_complete") => {
                // The fixed production task requires an empty child environment.
                std::env::remove_var("PEER_WORK_TEST_MODE");
                // Only this fixed mode restores the actual output pipe after
                // harness banners. The production fixed task validates input.
                ensure!(
                    unsafe { libc::dup2(100, libc::STDOUT_FILENO) } >= 0,
                    "Fixture output restore failed"
                );
                unsafe {
                    libc::close(100);
                }
                task_stdio()?;
                std::process::exit(0);
            }

            Ok("background_priority") => {
                ensure!(
                    unsafe { libc::syscall(libc::SYS_getpriority, libc::PRIO_PROCESS, 0) } == 1,
                    "Shared child must execute at Linux niceness19"
                );
                let mut memory: libc::rlimit = unsafe { std::mem::zeroed() };
                let mut cpu: libc::rlimit = unsafe { std::mem::zeroed() };
                ensure!(
                    unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut memory) } == 0
                        && unsafe { libc::getrlimit(libc::RLIMIT_CPU, &mut cpu) } == 0,
                    "Shared child resource limits unavailable"
                );
                ensure!(
                    memory.rlim_cur == 256 * 1024 * 1024
                        && memory.rlim_max == 256 * 1024 * 1024
                        && cpu.rlim_cur == MAX_CPU_SECONDS
                        && cpu.rlim_max == MAX_CPU_SECONDS,
                    "Background priority must not alter existing memory/CPU maxima"
                );
            }
            Ok("stall") => loop {
                std::thread::sleep(Duration::from_secs(1));
            },
            Ok("oversize") => {
                std::io::stdout()
                    .lock()
                    .write_all(&vec![b'x'; MAX_OUTPUT_BYTES + 1])?;
                std::io::stdout().flush()?;
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
            Ok("crash") => std::process::exit(37),
            Ok("memory") => {
                let mut bytes = Vec::with_capacity(512 * 1024 * 1024);
                bytes.resize(512 * 1024 * 1024, 1u8);
                std::hint::black_box(bytes);
            }
            Ok("cpu") => loop {
                std::hint::black_box(crypto::hash(b"fixed CPU-limit fixture"));
            },
            Ok(mode @ ("usage_stall" | "usage_failure")) => {
                let mut bytes = vec![0u8; 24 * 1024 * 1024];
                for page in bytes.chunks_mut(4096) {
                    page[0] = 1;
                }
                std::hint::black_box(&bytes);
                let started = Instant::now();
                loop {
                    std::hint::black_box(crypto::hash(&bytes[..4096]));
                    if mode == "usage_failure" && started.elapsed() >= Duration::from_millis(300) {
                        std::process::exit(37);
                    }
                }
            }
            Ok("environment") => {
                for key in [
                    "KAIROS_TEST_OWNER_TOKEN",
                    "KAIROS_TEST_HOST_TOKEN",
                    "KAIROS_TEST_SERVICE_PASSWORD",
                    "KAIROS_TEST_GOVERNOR_PASSPHRASE",
                    "KAIROS_TEST_DELIVERY_PASSPHRASE",
                    "KAIROS_TEST_EVENT_AUTHOR_PASSPHRASE",
                    "KAIROS_TEST_DEVICE_KEY_PASSPHRASE",
                    "PEER_WORK_TEST_SECRET",
                ] {
                    assert!(std::env::var_os(key).is_none());
                }
                consume_fixture_input()?;
                println!("not a work JSON result");
            }
            Ok("network_confinement") => {
                let inherited: i32 = std::env::var("PEER_WORK_TEST_INHERITED_FD")?.parse()?;
                assert_eq!(unsafe { libc::fcntl(inherited, libc::F_GETFD) }, -1);
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EBADF)
                );
                // Check real syscall failures for both IP families and Unix
                // sockets. DNS cannot create its usual UDP/TCP socket either.
                for family in [libc::AF_INET, libc::AF_INET6, libc::AF_UNIX] {
                    for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM] {
                        assert_eq!(unsafe { libc::socket(family, kind, 0) }, -1);
                        assert_eq!(
                            std::io::Error::last_os_error().raw_os_error(),
                            Some(libc::EPERM)
                        );
                    }
                }
                assert_eq!(
                    unsafe {
                        libc::syscall(
                            libc::SYS_io_uring_setup,
                            1u32,
                            std::ptr::null::<libc::c_void>(),
                        )
                    },
                    -1
                );
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EPERM)
                );
                assert_eq!(
                    unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
                    1
                );
            }
            Ok("environment_parent") => {
                assert_eq!(
                    std::env::var("PEER_WORK_TEST_SECRET")?,
                    "synthetic-private-value"
                );
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async {
                        let mut manager = WorkManager::new()?;
                        Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(environment);
                        let view = ready(&manager)?;
                        manager.start(&view.scope, "science", vec![document()?])?;
                        let view = terminal(&manager).await?;
                        assert_eq!(view.job.unwrap().error, Some(Failure::InvalidOutput));
                        Ok::<_, anyhow::Error>(())
                    })?;
            }
            Ok("malformed") => {
                // Wait for the input writer to close its pipe so this fixture
                // exercises invalid output rather than racing an input error.
                consume_fixture_input()?;
                println!("not a work JSON result");
            }
            Ok(_) => anyhow::bail!("Unknown fixed fixture mode"),
            Err(_) => {}
        }
        Ok(())
    }
    async fn terminal(manager: &WorkManager) -> Result<WorkView> {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let view = manager.view()?;
                if view.job.as_ref().is_some_and(|job| {
                    !matches!(job.status, JobStatus::Running | JobStatus::Canceling)
                }) {
                    return Ok(view);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .context("Worker did not terminate")?
    }
    async fn fixture(mode: &str, wall: Duration, cpu_percent: u8) -> Result<Execution> {
        let manager = WorkManager::new()?;
        let view = ready(&manager)?;
        let input = TaskInput::new(
            Digest::hash(b"fixture-job"),
            view.generation,
            Digest::hash(b"release"),
            Operation::CitedSearch {
                query: "science".into(),
            },
            vec![document()?],
        )?;
        let limits = Limits {
            cpu_percent,
            address_space_mib: 256,
            sharing_ram_mib: 256,
            wall,
        };
        let command = fixture_command(mode, limits);
        let mut cancel = manager.inner.cancel.subscribe();
        Ok(execute_command(
            &manager.inner,
            &input,
            limits,
            command,
            Zeroizing::new(serde_json::to_vec(&input)?),
            Instant::now(),
            &mut cancel,
        )
        .await)
    }

    async fn measured_job(manager: &WorkManager) -> Result<JobView> {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(job) = manager.view()?.job {
                    if job.resource_usage.as_ref().is_some_and(|usage| {
                        usage.samples >= 2
                            && usage.cpu_micros > 0
                            && usage
                                .resident_bytes
                                .is_some_and(|bytes| bytes >= 16 * 1024 * 1024)
                    }) {
                        return Ok::<_, anyhow::Error>(job);
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .context("Worker did not publish its owned child's CPU/RSS samples")?
    }

    #[tokio::test]
    async fn live_child_usage_is_cached_and_retained_after_cancel_and_reap() -> Result<()> {
        let manager = device_manager(None, usage_stalled, "usage-release", 100)?;
        let view = manager.view()?;
        let started = manager
            .start(&view.scope, "science", vec![document()?])?
            .job
            .unwrap();
        assert!(started.resource_usage.is_none());
        let running = measured_job(&manager).await?;
        assert_eq!(running.status, JobStatus::Running);
        let observed = running.resource_usage.unwrap();
        assert_eq!(
            observed.measurement_scope,
            "linux_owned_child_procfs_samples"
        );
        assert!(observed.peak_resident_bytes.unwrap() >= observed.resident_bytes.unwrap());
        // The native child continues, but this current-thread task performs no
        // await: synchronous view reads must reuse exactly the cached sample.
        for _ in 0..32 {
            assert_eq!(
                manager.view()?.job.unwrap().resource_usage.as_ref(),
                Some(&observed)
            );
        }
        manager.control(Control::Cancel, Some(&started.id))?;
        let canceled = terminal(&manager).await?.job.unwrap();
        assert_eq!(canceled.status, JobStatus::Canceled);
        assert!(canceled.result.is_none());
        assert!(manager.completed_output(&started.id)?.is_none());
        let retained = canceled.resource_usage.unwrap();
        assert!(retained.samples >= observed.samples);
        assert!(retained.cpu_micros >= observed.cpu_micros);
        assert!(retained.observed_wall_micros >= observed.observed_wall_micros);
        assert!(retained.peak_resident_bytes.unwrap() >= observed.peak_resident_bytes.unwrap());
        assert!(manager.child_reaped(&started.id)?);
        assert_eq!(manager.inner.semaphore.available_permits(), 1);
        let receipt = canceled.receipt.unwrap();
        assert!(receipt.child_cpu_micros.is_none());
        assert!(!receipt.rewards_issued);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            manager.view()?.job.unwrap().resource_usage.as_ref(),
            Some(&retained)
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_child_retains_usage_and_new_job_rejects_stale_samples() -> Result<()> {
        let manager = device_manager(None, usage_failed, "usage-release", 100)?;
        let view = manager.view()?;
        let first = TaskInput::new(
            Digest::hash(b"first-usage-job"),
            view.generation,
            Digest::hash(b"usage-release"),
            Operation::CitedSearch {
                query: "science".into(),
            },
            vec![document()?],
        )?;
        manager.start_prepared(&view.scope, first.clone())?;
        let failed = terminal(&manager).await?.job.unwrap();
        assert_eq!(failed.status, JobStatus::Failed);
        assert_eq!(failed.error, Some(Failure::ChildFailed));
        let retained = failed.resource_usage.unwrap();
        assert!(retained.samples >= 2);
        assert!(retained.cpu_micros > 0);
        assert!(retained
            .peak_resident_bytes
            .is_some_and(|bytes| bytes >= 16 * 1024 * 1024));
        assert!(manager.child_reaped(&first.job_id)?);
        assert_eq!(manager.inner.semaphore.available_permits(), 1);
        assert!(failed.result.is_none());
        assert!(failed.receipt.unwrap().child_cpu_micros.is_none());
        let mut unavailable = UsageMonitor {
            sampler: None,
            next_sample: Instant::now(),
        };
        unavailable.sample(&manager.inner, &first, true);
        assert_eq!(
            manager.view()?.job.unwrap().resource_usage.as_ref(),
            Some(&retained)
        );

        let view = manager.view()?;
        let second = TaskInput::new(
            Digest::hash(b"second-usage-job"),
            view.generation,
            Digest::hash(b"usage-release"),
            Operation::CitedSearch {
                query: "science".into(),
            },
            vec![document()?],
        )?;
        assert_eq!(first.generation, second.generation);
        let fresh = manager
            .start_prepared(&view.scope, second.clone())?
            .job
            .unwrap();
        assert!(fresh.resource_usage.is_none());
        unavailable.sample(&manager.inner, &second, true);
        assert!(manager.view()?.job.unwrap().resource_usage.is_none());
        manager.inner.remember_usage(&first, retained.clone());
        assert!(manager.view()?.job.unwrap().resource_usage.is_none());
        let mut wrong_generation = second.clone();
        wrong_generation.generation += 1;
        manager.inner.remember_usage(&wrong_generation, retained);
        assert!(manager.view()?.job.unwrap().resource_usage.is_none());
        // No await has allowed the new supervisor to spawn. Its cancellation
        // must leave an absent observation rather than synthesizing zero use.
        manager.control(Control::Cancel, Some(&second.job_id))?;
        let canceled = terminal(&manager).await?.job.unwrap();
        assert!(canceled.resource_usage.is_none());
        assert!(serde_json::to_value(&canceled)?
            .get("resource_usage")
            .is_none());
        assert!(manager.child_reaped(&second.job_id)?);
        Ok(())
    }

    #[tokio::test]
    async fn deadline_oversized_stdout_crash_and_bad_json_are_reaped() -> Result<()> {
        let result = fixture("stall", Duration::from_millis(100), 20).await?;
        assert_eq!(result.status, JobStatus::Deadline);
        assert!(result.reaped);
        let result = fixture("oversize", Duration::from_secs(2), 100).await?;
        assert_eq!(result.failure, Some(Failure::OutputLimit));
        assert!(result.reaped);
        let result = fixture("crash", Duration::from_secs(2), 100).await?;
        assert_eq!(result.status, JobStatus::Failed);
        assert!(result.reaped);
        let result = fixture("malformed", Duration::from_secs(2), 100).await?;
        assert_eq!(result.failure, Some(Failure::InvalidOutput));
        assert!(result.reaped);
        Ok(())
    }
    #[tokio::test]
    async fn actual_linux_address_space_and_total_cpu_caps_kill_the_fixed_fixture() -> Result<()> {
        let memory = fixture("memory", Duration::from_secs(4), 100).await?;
        assert_eq!(memory.status, JobStatus::Failed);
        assert!(memory.reaped);
        let cpu = fixture("cpu", Duration::from_secs(6), 100).await?;
        assert_eq!(cpu.status, JobStatus::Failed);
        assert!(cpu.reaped);
        assert!(cpu.elapsed >= Duration::from_secs(1));
        assert!(cpu.elapsed < Duration::from_secs(6));
        Ok(())
    }
    #[tokio::test]
    async fn explicit_cancel_and_gate_closure_keep_one_slot_until_the_child_is_reaped() -> Result<()>
    {
        for close_gate in [false, true] {
            let mut manager = WorkManager::new()?;
            Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
            let view = ready(&manager)?;
            let view = manager.start(&view.scope, "science", vec![document()?])?;
            assert!(manager
                .start(&view.scope, "science", vec![document()?])
                .err()
                .unwrap()
                .downcast_ref::<BusyWork>()
                .is_some());
            tokio::time::sleep(Duration::from_millis(50)).await;
            if close_gate {
                let mut gate = manager.inner.lock()?.gate.clone();
                gate.contribution_enabled = false;
                manager.update_gate(gate)?;
            } else {
                manager.control(Control::Cancel, view.job.as_ref().map(|job| &job.id))?;
            }
            let completed = terminal(&manager).await?;
            assert_eq!(completed.job.unwrap().status, JobStatus::Canceled);
            assert_eq!(manager.inner.semaphore.available_permits(), 1);
            assert!(!manager.inner.lock()?.active);
        }
        Ok(())
    }
    mod witnessed_service {
        use super::*;
        include!("peer_work_witnessed_service_tests.rs");
    }

    // Explicit synthetic issuer policy for owner lifecycle tests. No earnings,
    // production pricing or invented resource samples are imported.
    const SERVICE_AT: u64 = 30 * 86_400_000 + 1000;
    const SERVICE_PRIVATE: [u8; 32] = [79; 32];
    struct ServiceFixture {
        temp: tempfile::TempDir,
        scope: crate::peer_turns::Scope,
        policy: crate::peer_service_time::VerifiedServicePolicy,
        input: TaskInput,
        binding: crate::peer_service_job::JobBinding,
        quote: crate::peer_service_job::ServiceQuote,
        ledger: crate::peer_turns::Ledger,
    }
    fn service_resources(elapsed_micros: u64) -> crate::peer_service_time::ServiceResourceTime {
        crate::peer_service_time::ServiceResourceTime {
            elapsed_micros,
            cpu_micros: 0,
            ram_mib_micros: 0,
            transferred_bytes: 0,
        }
    }
    impl ServiceFixture {
        fn new(manager: &WorkManager) -> Result<Self> {
            use crate::peer_governance::PublicKey;
            use crate::peer_service_time::{
                ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
                ServiceTariff, SignedServicePolicy,
            };
            let temp = tempfile::tempdir()?;
            let issuer = p256::ecdsa::SigningKey::from_slice(&[77; 32])?;
            let member =
                PublicKey::from_signing_key(&p256::ecdsa::SigningKey::from_slice(&[78; 32])?);
            let signed = SignedServicePolicy::issue(
                ServicePolicyClaims {
                    version: 1,
                    room: "synthetic_worker_settlement_pin".into(),
                    issuer: PublicKey::from_signing_key(&issuer),
                    tariffs: vec![ServiceTariff {
                        kind: ServiceKind::CitedSearch,
                        weights: service_resources(1),
                        weighted_resource_time_per_turn: 1_000_000,
                        max_resources: service_resources(15_000_000),
                        max_turns_per_job: 100,
                        ram_basis: RamBasis::ReservedAddressSpaceDuration,
                        outcomes: OutcomeRules {
                            completed: ChargeBasis::NoCharge,
                            not_started: ChargeBasis::NoCharge,
                            canceled_reaped: ChargeBasis::NoCharge,
                            failed_reaped: ChargeBasis::NoCharge,
                            uncertain_closed: ChargeBasis::NoCharge,
                        },
                    }],
                    fairness: FairUse {
                        max_concurrent_jobs: 1,
                        max_jobs_per_window: 100,
                        max_turns_per_window: 1000,
                        max_consumed_resources: service_resources(300_000_000),
                        max_reservation_lifetime_ms: 30_000,
                        max_settlement_delay_ms: 60_000,
                    },
                },
                &issuer,
            )?;
            let policy = signed.verify(
                &signed.claims.room,
                &signed.claims.issuer,
                &signed.claims.id()?,
            )?;
            let mut account_policy = crate::peer_turns::Policy::new(100, 3)?;
            account_policy.service = Some(crate::peer_turns::ServicePin {
                policy_id: policy.id().clone(),
            });
            let scope = crate::peer_turns::Scope {
                room: signed.claims.room,
                member: member.clone(),
                issuer: PublicKey::from_signing_key(&issuer),
                policy: account_policy,
            };
            let mut ledger = crate::peer_turns::Ledger::create_with_service_policy(
                &temp.path().join("account"),
                &SERVICE_PRIVATE,
                &scope,
                &policy,
            )?;
            ledger.claim_charis(SERVICE_AT)?;
            let view = ready(manager)?;
            let input = TaskInput::new(
                Digest::hash(b"owned-service-job"),
                view.generation,
                view.job
                    .as_ref()
                    .map(|job| job.release_id.clone())
                    .unwrap_or_else(|| Digest::hash(b"release")),
                Operation::CitedSearch {
                    query: "science".into(),
                },
                vec![document()?],
            )?;
            let work_scope = crate::peer_remote_work::WorkScope::new(view.scope, view.generation)?;
            let binding = crate::peer_service_job::JobBinding {
                job: input.job_id.clone(),
                input: input.id()?,
                kind: ServiceKind::CitedSearch,
                genesis: Digest::hash(b"fixture-governed-genesis"),
                checkpoint: Digest::hash(b"checkpoint"),
                epoch: 7,
                approved_release: input.release_id.clone(),
                requester_work: work_scope.clone(),
                executor: member,
                executor_work: work_scope,
                request: None,
            };
            let quote = ledger.quote_service_reservation(
                &crate::peer_service_job::ServiceProposal {
                    job: binding.clone(),
                    maximum_resources: service_resources(15_000_000),
                    expires_at_ms: SERVICE_AT + 30_000,
                },
                SERVICE_AT,
            )?;
            Ok(Self {
                temp,
                scope,
                policy,
                input,
                binding,
                quote,
                ledger,
            })
        }
        fn reserve(&mut self) -> Result<()> {
            let consent = crate::peer_service_job::ServiceConsent {
                quote_id: self.quote.quote_id.clone(),
                maximum_turns: self.quote.claims.maximum_turns,
            };
            assert!(matches!(
                self.ledger
                    .reserve_service(&self.quote, &consent, SERVICE_AT)?,
                crate::peer_turns::ReserveOutcome::Reserved { .. }
            ));
            Ok(())
        }
        fn settle(
            &mut self,
            outcome: crate::peer_service_job::ServiceOutcome,
            elapsed: u64,
            output: Option<Digest>,
        ) -> Result<()> {
            use crate::peer_service_job::{
                ServiceContext, ServiceInterval, ServiceOutcome, SettlementClaims,
                SignedSettlement, TerminalContext,
            };
            let status = self.ledger.service_status(&self.input.job_id, SERVICE_AT)?;
            let context = ServiceContext::new(&self.scope, &self.policy)?;
            let checked = self
                .quote
                .check(&context, &self.quote.quote_id, SERVICE_AT)?;
            let terminal = TerminalContext::new(&context, &checked, &status.reservation)?;
            let issued = SERVICE_AT + elapsed.div_ceil(1000) + 1;
            let statement = SignedSettlement::issue(
                SettlementClaims {
                    version: 1,
                    account_scope: self.quote.claims.account_scope.clone(),
                    service_policy: self.quote.claims.service_policy.clone(),
                    reservation: status.reservation,
                    job_binding: self.quote.claims.job_binding.clone(),
                    original_window_start_ms: self.quote.claims.window_start_ms,
                    outcome,
                    resources: service_resources(elapsed),
                    interval: (outcome != ServiceOutcome::NotStarted).then_some(ServiceInterval {
                        started_at_ms: SERVICE_AT,
                        elapsed_micros: elapsed,
                    }),
                    output,
                    issued_at_ms: issued,
                    issuer: self.scope.issuer.clone(),
                },
                &terminal,
                &p256::ecdsa::SigningKey::from_slice(&[77; 32])?,
            )?;
            self.ledger.settle_service(&statement, issued)?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn service_pin_blocks_all_unpriced_admission_and_drop_keeps_block() -> Result<()> {
        let manager = WorkManager::new()?;
        let fixture = ServiceFixture::new(&manager)?;
        let pin = manager.pin_service_job(&fixture.ledger, &fixture.binding, SERVICE_AT)?;
        assert!(manager
            .start_prepared(&fixture.binding.executor_work.id, fixture.input.clone())
            .is_err());
        assert!(manager
            .start(
                &fixture.binding.executor_work.id,
                "science",
                vec![document()?]
            )
            .is_err());
        assert!(manager.view()?.execution_blocked);
        drop(pin);
        assert!(manager
            .start_prepared(&fixture.binding.executor_work.id, fixture.input.clone())
            .is_err());
        assert!(manager.view()?.job.is_none());
        assert!(!manager.child_active()?);
        Ok(())
    }

    #[tokio::test]
    async fn service_pin_one_attempt_needs_actual_hold_and_reaps_real_child() -> Result<()> {
        let manager = WorkManager::new()?;
        let fixture = ServiceFixture::new(&manager)?;
        let mut pin = manager.pin_service_job(&fixture.ledger, &fixture.binding, SERVICE_AT)?;
        assert!(manager
            .start_reserved_service(
                &mut pin,
                &fixture.ledger,
                &fixture.binding.executor_work.id,
                fixture.input.clone(),
                SERVICE_AT
            )
            .is_err());
        assert!(manager.service_no_child(&pin)?);
        assert!(manager
            .start_reserved_service(
                &mut pin,
                &fixture.ledger,
                &fixture.binding.executor_work.id,
                fixture.input.clone(),
                SERVICE_AT
            )
            .is_err());
        assert!(manager.view()?.job.is_none());
        let mut manager = WorkManager::new()?;
        Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
        let mut fixture = ServiceFixture::new(&manager)?;
        let mut pin = manager.pin_service_job(&fixture.ledger, &fixture.binding, SERVICE_AT)?;
        fixture.reserve()?;
        manager.start_reserved_service(
            &mut pin,
            &fixture.ledger,
            &fixture.binding.executor_work.id,
            fixture.input.clone(),
            SERVICE_AT,
        )?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        manager.control(Control::Cancel, Some(&fixture.input.job_id))?;
        assert_eq!(
            terminal(&manager).await?.job.unwrap().status,
            JobStatus::Canceled
        );
        assert!(manager.child_reaped(&fixture.input.job_id)?);
        assert!(!manager.service_no_child(&pin)?);
        assert!(manager
            .start_reserved_service(
                &mut pin,
                &fixture.ledger,
                &fixture.binding.executor_work.id,
                fixture.input.clone(),
                SERVICE_AT
            )
            .is_err());
        assert!(manager
            .start_prepared(&manager.view()?.scope, fixture.input.clone())
            .is_err());
        assert!(manager.view()?.execution_blocked);
        Ok(())
    }

    #[tokio::test]
    async fn service_pin_historical_completed_digest_is_parent_verified_after_gate_closure(
    ) -> Result<()> {
        let mut manager = WorkManager::new()?;
        Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(settlement_complete);
        let mut fixture = ServiceFixture::new(&manager)?;
        let mut pin = manager.pin_service_job(&fixture.ledger, &fixture.binding, SERVICE_AT)?;
        fixture.reserve()?;
        manager.start_reserved_service(
            &mut pin,
            &fixture.ledger,
            &fixture.binding.executor_work.id,
            fixture.input.clone(),
            SERVICE_AT,
        )?;
        assert_eq!(
            terminal(&manager).await?.job.unwrap().status,
            JobStatus::Completed
        );
        let output = manager
            .completed_output(&fixture.input.job_id)?
            .context("Actual output absent")?;
        output.verify(&fixture.input)?;
        let actual = manager
            .service_cleanup(&pin)?
            .context("Actual cleanup absent")?;
        assert!(actual.cleanup.spawned);
        assert_eq!(actual.cleanup.job, fixture.input.job_id);
        let accepted = actual.verified_result.context("Actual digest absent")?;
        manager.control(Control::Disable, None)?;
        assert!(manager.completed_output(&fixture.input.job_id)?.is_none());
        let historical = manager
            .service_cleanup(&pin)?
            .context("Historical cleanup absent")?;
        assert_eq!(historical.cleanup.status, JobStatus::Completed);
        assert_eq!(historical.verified_result.as_ref(), Some(&accepted));
        assert!(manager.view()?.execution_blocked);
        Ok(())
    }

    #[tokio::test]
    async fn service_pin_no_child_is_owned_and_release_requires_guarded_normal_terminal(
    ) -> Result<()> {
        use crate::peer_service_job::ServiceOutcome;
        let manager = WorkManager::new()?;
        let mut fixture = ServiceFixture::new(&manager)?;
        let mut pin = manager.pin_service_job(&fixture.ledger, &fixture.binding, SERVICE_AT)?;
        fixture.reserve()?;
        assert!(!manager.service_no_child(&pin)?);
        assert!(manager
            .release_service_job(&pin, &fixture.ledger, SERVICE_AT)
            .is_err());
        manager.control(Control::Disable, None)?;
        assert!(manager
            .start_reserved_service(
                &mut pin,
                &fixture.ledger,
                &fixture.binding.executor_work.id,
                fixture.input.clone(),
                SERVICE_AT
            )
            .is_err());
        assert!(manager.service_no_child(&pin)?);
        assert!(manager
            .start_reserved_service(
                &mut pin,
                &fixture.ledger,
                &fixture.binding.executor_work.id,
                fixture.input.clone(),
                SERVICE_AT
            )
            .is_err());
        assert!(manager.view()?.job.is_none());
        fixture.settle(ServiceOutcome::NotStarted, 0, None)?;
        let path = fixture.temp.path().join("account/ledger.bin");
        let bytes = std::fs::read(&path)?;
        let mut corrupt = bytes.clone();
        *corrupt.last_mut().context("Empty protected ledger")? ^= 1;
        std::fs::write(&path, corrupt)?;
        assert!(manager
            .release_service_job(&pin, &fixture.ledger, SERVICE_AT + 1)
            .is_err());
        assert!(manager.view()?.execution_blocked);
        std::fs::write(&path, bytes)?;
        manager.release_service_job(&pin, &fixture.ledger, SERVICE_AT + 1)?;
        assert!(!manager.view()?.execution_blocked);
        assert!(manager.cleanup_view(&fixture.input.job_id)?.is_none());
        Ok(())
    }
    #[tokio::test]
    async fn service_pin_actual_completed_result_survives_gate_closure_until_exact_settlement(
    ) -> Result<()> {
        use crate::peer_service_job::ServiceOutcome;
        let mut manager = WorkManager::new()?;
        Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(settlement_complete);
        let mut fixture = ServiceFixture::new(&manager)?;
        let mut pin = manager.pin_service_job(&fixture.ledger, &fixture.binding, SERVICE_AT)?;
        fixture.reserve()?;
        manager.start_reserved_service(
            &mut pin,
            &fixture.ledger,
            &fixture.binding.executor_work.id,
            fixture.input.clone(),
            SERVICE_AT,
        )?;
        let completed = terminal(&manager).await?;
        assert_eq!(completed.job.as_ref().unwrap().status, JobStatus::Completed);
        let actual = manager
            .completed_output(&fixture.input.job_id)?
            .context("Actual completed output absent")?;
        actual.verify(&fixture.input)?;
        let evidence = manager
            .service_cleanup(&pin)?
            .context("Actual cleanup absent")?;
        assert!(evidence.cleanup.spawned);
        assert_eq!(evidence.cleanup.status, JobStatus::Completed);
        let accepted = evidence
            .verified_result
            .context("Verified result digest absent")?;
        manager.control(Control::Disable, None)?;
        assert!(manager.completed_output(&fixture.input.job_id)?.is_none());
        let historical = manager
            .service_cleanup(&pin)?
            .context("Historical actual cleanup absent")?;
        assert_eq!(historical.cleanup.status, JobStatus::Completed);
        assert_eq!(historical.verified_result.as_ref(), Some(&accepted));
        assert!(manager.view()?.execution_blocked);
        assert!(manager
            .release_service_job(&pin, &fixture.ledger, SERVICE_AT)
            .is_err());
        let elapsed = evidence
            .cleanup
            .receipt
            .context("Actual parent receipt absent")?
            .parent_wall_micros;
        assert!(elapsed > 0);
        fixture.settle(ServiceOutcome::Completed, elapsed, Some(accepted))?;
        manager.release_service_job(
            &pin,
            &fixture.ledger,
            SERVICE_AT + elapsed.div_ceil(1000) + 1,
        )?;
        assert!(!manager.view()?.execution_blocked);
        let resumed = ready(&manager)?;
        manager.start(&resumed.scope, "astronomy", vec![document()?])?;
        terminal(&manager).await?;
        Ok(())
    }
    #[tokio::test]
    async fn service_pin_late_projection_failure_cannot_claim_no_child_or_release_early(
    ) -> Result<()> {
        use crate::peer_device_budget::{Config, Policy};
        use crate::peer_service_job::ServiceOutcome;
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 512)?,
        };
        let mut manager = WorkManager::new_with_device_budget(Some(config.clone()))?;
        let inner = Arc::get_mut(&mut manager.inner).unwrap();
        inner.test_command = Some(stalled);
        manager.fail_next_service_projection_for_test()?;
        let mut fixture = ServiceFixture::new(&manager)?;
        let mut pin = manager.pin_service_job(&fixture.ledger, &fixture.binding, SERVICE_AT)?;
        fixture.reserve()?;
        assert!(manager
            .start_reserved_service(
                &mut pin,
                &fixture.ledger,
                &fixture.binding.executor_work.id,
                fixture.input.clone(),
                SERVICE_AT
            )
            .is_err());
        assert!(manager.service_admitted(&pin)?);
        assert!(manager.service_execution_retained()?);
        assert!(!manager.service_no_child(&pin)?);
        assert!(manager.service_cleanup(&pin)?.is_none());
        assert!(manager
            .release_service_job(&pin, &fixture.ledger, SERVICE_AT)
            .is_err());
        let pid = bound_child(&config, &fixture.input.job_id).await?;
        assert!(std::fs::metadata(format!("/proc/{pid}")).is_ok());
        manager.control(Control::Cancel, Some(&fixture.input.job_id))?;
        assert_eq!(
            terminal(&manager).await?.job.unwrap().status,
            JobStatus::Canceled
        );
        assert!(std::fs::metadata(format!("/proc/{pid}")).is_err());
        let actual = manager
            .service_cleanup(&pin)?
            .context("Actual cleanup absent")?;
        assert!(actual.cleanup.spawned);
        assert_eq!(actual.cleanup.status, JobStatus::Canceled);
        assert!(manager.view()?.execution_blocked);
        let elapsed = actual
            .cleanup
            .receipt
            .context("Actual receipt absent")?
            .parent_wall_micros;
        fixture.settle(ServiceOutcome::CanceledReaped, elapsed, None)?;
        manager.release_service_job(
            &pin,
            &fixture.ledger,
            SERVICE_AT + elapsed.div_ceil(1000) + 1,
        )?;
        assert!(!manager.view()?.execution_blocked);
        Ok(())
    }
    #[tokio::test]
    async fn service_pin_actual_retained_near_deadline_refuses_before_supervisor_or_device_lease(
    ) -> Result<()> {
        use crate::peer_device_budget::{Config, Policy};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 512)?,
        };
        let mut manager = WorkManager::new_with_device_budget(Some(config.clone()))?;
        Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(settlement_complete);
        let mut fixture = ServiceFixture::new(&manager)?;
        let mut pin = manager.pin_service_job(&fixture.ledger, &fixture.binding, SERVICE_AT)?;
        fixture.reserve()?;
        let before = std::fs::read(fixture.temp.path().join("account/ledger.bin"))?;
        let actual_deadline = fixture
            .ledger
            .service_reservation_deadline(&fixture.input.job_id)?;
        assert_eq!(actual_deadline, fixture.quote.claims.proposal.expires_at_ms);
        let late = actual_deadline - WorkManager::service_wall_budget_micros().div_ceil(1000) + 1;
        assert!(manager
            .start_reserved_service(
                &mut pin,
                &fixture.ledger,
                &fixture.binding.executor_work.id,
                fixture.input.clone(),
                late
            )
            .is_err());
        assert!(manager.service_no_child(&pin)?);
        assert!(!manager.service_admitted(&pin)?);
        assert!(manager.view()?.job.is_none());
        assert!(!config.directory.exists());
        assert!(manager.cleanup_view(&fixture.input.job_id)?.is_none());
        assert_eq!(
            std::fs::read(fixture.temp.path().join("account/ledger.bin"))?,
            before
        );
        assert_eq!(
            fixture
                .ledger
                .service_status(&fixture.input.job_id, late)?
                .status,
            "durable_unresolved_hold"
        );
        assert!(manager
            .start_reserved_service(
                &mut pin,
                &fixture.ledger,
                &fixture.binding.executor_work.id,
                fixture.input.clone(),
                SERVICE_AT
            )
            .is_err());
        assert!(manager.view()?.execution_blocked);
        Ok(())
    }
    #[tokio::test]
    async fn service_pin_fresh_service_only_guard_preserves_unrelated_actual_native_work(
    ) -> Result<()> {
        use crate::peer_device_budget::{Config, Policy};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 512)?,
        };
        let manager = device_manager(Some(config.clone()), stalled, "release", 100)?;
        assert!(!manager.service_execution_retained()?);
        let initial = manager.view()?;
        let job = manager
            .start(&initial.scope, "science", vec![document()?])?
            .job
            .unwrap();
        let pid = bound_child(&config, &job.id).await?;
        assert!(manager.child_active()?);
        assert!(
            !manager.service_execution_retained()?,
            "An unrelated actual child is not a service pin"
        );
        manager.control(Control::Cancel, Some(&job.id))?;
        terminal(&manager).await?;
        assert!(std::fs::metadata(format!("/proc/{pid}")).is_err());
        let fixture = ServiceFixture::new(&manager)?;
        let pin = manager.pin_service_job(&fixture.ledger, &fixture.binding, SERVICE_AT)?;
        assert!(manager.service_execution_retained()?);
        assert!(!manager.child_active()?);
        let another_handle = manager.clone();
        drop(pin);
        assert!(
            another_handle.service_execution_retained()?,
            "Dropping its owner cannot clear the service block"
        );
        assert!(another_handle
            .start(&another_handle.view()?.scope, "science", vec![document()?])
            .is_err());
        let poisoned = WorkManager::new()?;
        let thread_handle = poisoned.clone();
        assert!(std::thread::spawn(move || {
            let _lock = thread_handle.inner.state.lock().unwrap();
            panic!("Fixed poisoned worker-owner state fixture");
        })
        .join()
        .is_err());
        assert!(
            poisoned.service_execution_retained().is_err(),
            "Poison cannot project a false barrier"
        );
        Ok(())
    }
    #[tokio::test]
    async fn service_pin_restart_pending_hold_never_dispatches_again() -> Result<()> {
        let manager = WorkManager::new()?;
        let mut fixture = ServiceFixture::new(&manager)?;
        let pin = manager.pin_service_job(&fixture.ledger, &fixture.binding, SERVICE_AT)?;
        fixture.reserve()?;
        drop(pin);
        let ServiceFixture {
            temp,
            scope,
            input,
            binding,
            ledger,
            ..
        } = fixture;
        drop(ledger);
        let reopened = crate::peer_turns::Ledger::open(
            &temp.path().join("account"),
            &SERVICE_PRIVATE,
            &scope,
        )?;
        let restarted = WorkManager::new()?;
        ready(&restarted)?;
        restarted.block_retained_service(&reopened, SERVICE_AT + 1)?;
        let current = restarted.view()?;
        assert!(current.execution_blocked);
        assert!(restarted
            .start_prepared(&current.scope, input.clone())
            .is_err());
        assert!(restarted
            .start(&current.scope, "science", vec![document()?])
            .is_err());
        assert!(restarted
            .pin_service_job(&reopened, &binding, SERVICE_AT + 1)
            .is_err());
        assert!(restarted.cleanup_view(&input.job_id)?.is_none());
        assert!(restarted.view()?.job.is_none());
        assert_eq!(
            reopened
                .service_status(&input.job_id, SERVICE_AT + 1)?
                .status,
            "durable_unresolved_hold"
        );
        Ok(())
    }

    #[tokio::test]
    async fn durable_cleanup_failure_withholds_reap_and_blocks_new_work_after_real_cancel(
    ) -> Result<()> {
        use crate::peer_device_budget::{Config, Policy};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 512)?,
        };
        let manager = device_manager(Some(config.clone()), stalled, "cleanup-failure", 40)?;
        let view = manager.view()?;
        let job = manager
            .start(&view.scope, "science", vec![document()?])?
            .job
            .unwrap();
        let pid = bound_child(&config, &job.id).await?;
        let record = config.directory.join("reservations.json");
        let retained = std::fs::read(&record)?;
        // Real child is running while durable shared accounting becomes unreadable.
        std::fs::write(&record, b"{")?;
        manager.control(Control::Cancel, Some(&job.id))?;
        terminal(&manager).await?;
        assert!(std::fs::metadata(format!("/proc/{pid}")).is_err());
        assert!(!manager.child_reaped(&job.id)?);
        assert!(manager.cleanup_view(&job.id)?.is_none());
        assert_eq!(manager.inner.semaphore.available_permits(), 0);
        assert!(manager.child_active()?);
        // Restoring bytes is not a cleanup acknowledgement by this supervisor.
        std::fs::write(&record, retained)?;
        let current = manager.view()?;
        assert!(manager
            .start(&current.scope, "science", vec![document()?])
            .unwrap_err()
            .is::<BusyWork>());
        assert!(!manager.child_reaped(&job.id)?);
        assert!(manager.completed_output(&job.id)?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn successful_cleanup_view_retains_exact_original_binding_after_cancel() -> Result<()> {
        let mut manager = WorkManager::new()?;
        Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
        let view = ready(&manager)?;
        let job = manager
            .start(&view.scope, "science", vec![document()?])?
            .job
            .unwrap();
        assert!(manager.cleanup_view(&job.id)?.is_none());
        manager.control(Control::Cancel, Some(&job.id))?;
        terminal(&manager).await?;
        let cleanup = manager
            .cleanup_view(&job.id)?
            .context("Supervisor cleanup fact absent")?;
        assert_eq!(cleanup.job, job.id);
        assert_eq!(cleanup.generation, job.generation);
        assert_eq!(cleanup.release_id, job.release_id);
        assert_eq!(cleanup.status, JobStatus::Canceled);
        assert!(
            !cleanup
                .receipt
                .context("Terminal receipt absent")?
                .rewards_issued
        );
        assert!(manager
            .cleanup_view(&Digest::hash(b"another-job"))?
            .is_none());
        Ok(())
    }

    #[tokio::test]
    async fn leased_child_expires_without_any_store_or_external_poll() -> Result<()> {
        let mut manager = WorkManager::new()?;
        Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
        ready(&manager)?;
        let mut gate = manager.inner.lock()?.gate.clone();
        gate.lease_until = Some(Instant::now() + Duration::from_millis(75));
        let view = manager.update_gate(gate)?;
        manager.start(&view.scope, "science", vec![document()?])?;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let view = terminal(&manager).await?;
        assert_eq!(view.job.unwrap().status, JobStatus::Canceled);
        assert_eq!(view.gate.reason, "session_lease_expired");
        assert_eq!(manager.inner.semaphore.available_permits(), 1);
        Ok(())
    }
    #[test]
    fn inherited_private_environment_is_absent_in_the_shared_child_command() -> Result<()> {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "peer_work::tests::fixture_entry",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("PEER_WORK_TEST_MODE", "environment_parent")
            .env("PEER_WORK_TEST_SECRET", "synthetic-private-value")
            .env("KAIROS_TEST_OWNER_TOKEN", "synthetic-invitation")
            .env("KAIROS_TEST_HOST_TOKEN", "synthetic-host-token")
            .env("KAIROS_TEST_SERVICE_PASSWORD", "synthetic-password")
            .env("KAIROS_TEST_GOVERNOR_PASSPHRASE", "synthetic-governor-password")
            .env("KAIROS_TEST_DELIVERY_PASSPHRASE", "synthetic-delivery-password")
            .env(
                "KAIROS_TEST_EVENT_AUTHOR_PASSPHRASE",
                "synthetic-event-author-password",
            )
            .env(
                "KAIROS_TEST_DEVICE_KEY_PASSPHRASE",
                "synthetic-device-key-password",
            )
            .output()?;
        assert!(
            output.status.success(),
            "Environment fixture failed: {}",
            output.status
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-private-value"));
        Ok(())
    }
    #[tokio::test]
    async fn shared_child_command_denies_real_socket_syscalls_and_revokes_inherited_socket(
    ) -> Result<()> {
        use std::os::fd::{AsRawFd, FromRawFd};
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        // Leave the test-only output marker at fd 100 alone, while staying
        // within ordinary 256/1024 descriptor limits. F_DUPFD selects a free
        // slot and never overwrites another test's descriptor.
        let inherited_fd = unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_DUPFD, 128) };
        ensure!(
            inherited_fd >= 128,
            "Duplicate actual owned loopback socket"
        );
        let _inherited = unsafe { std::os::fd::OwnedFd::from_raw_fd(inherited_fd) };
        let limits = Limits {
            cpu_percent: 100,
            address_space_mib: 256,
            sharing_ram_mib: 256,
            wall: Duration::from_secs(5),
        };
        let mut command = fixture_command("network_confinement", limits);
        command.env("PEER_WORK_TEST_INHERITED_FD", inherited_fd.to_string());
        let output = tokio::time::timeout(Duration::from_secs(5), command.output())
            .await
            .context("Confined worker socket probe deadline")??;
        ensure!(
            output.status.success(),
            "Confined worker socket probe failed: {}",
            output.status
        );
        Ok(())
    }
    #[tokio::test]
    async fn shared_child_background_priority_is_actual_and_parent_priority_and_limits_are_preserved(
    ) -> Result<()> {
        let parent_before = unsafe { libc::syscall(libc::SYS_getpriority, libc::PRIO_PROCESS, 0) };
        ensure!(
            (1..=40).contains(&parent_before),
            "Parent scheduling priority unavailable"
        );
        let limits = Limits {
            cpu_percent: 20,
            address_space_mib: 256,
            sharing_ram_mib: 256,
            wall: Duration::from_secs(5),
        };
        let output = tokio::time::timeout(
            Duration::from_secs(5),
            fixture_command("background_priority", limits).output(),
        )
        .await
        .context("Background-priority child deadline")??;
        ensure!(
            output.status.success(),
            "Original background-priority child failed"
        );
        ensure!(
            unsafe { libc::syscall(libc::SYS_getpriority, libc::PRIO_PROCESS, 0) } == parent_before,
            "Shared child launch changed the parent foreground priority"
        );
        Ok(())
    }

    #[tokio::test]
    async fn completed_child_with_malformed_output_keeps_no_result_or_reward() -> Result<()> {
        let mut manager = WorkManager::new()?;
        Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(malformed);
        let view = ready(&manager)?;
        manager.start(&view.scope, "science", vec![document()?])?;
        let view = terminal(&manager).await?;
        let job = view.job.unwrap();
        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(job.error, Some(Failure::InvalidOutput));
        assert!(job.result.is_none());
        assert!(!job.receipt.unwrap().rewards_issued);
        Ok(())
    }

    #[tokio::test]
    async fn unavailable_cgroup_preflight_does_not_create_a_ready_manager_or_shared_reservations(
    ) -> Result<()> {
        use crate::{
            peer_cgroup,
            peer_device_budget::{Config as DeviceConfig, Policy},
        };
        let temp = tempfile::tempdir()?;
        let cgroup_directory = temp.path().join("ordinary-directory");
        std::fs::create_dir(&cgroup_directory)?;
        let device = DeviceConfig {
            directory: temp.path().join("must-not-be-created"),
            policy: Policy::new(100, 256)?,
        };
        let cgroup = peer_cgroup::Config {
            version: 1,
            directory: cgroup_directory,
            cpu_percent: 20,
            memory_mib: 256,
        };
        assert!(
            WorkManager::new_with_resource_limits(Some(device.clone()), Some(cgroup))
                .err()
                .unwrap()
                .is::<peer_cgroup::CgroupUnavailable>()
        );
        assert!(!device.directory.exists());
        let legacy = WorkManager::new_with_device_budget(Some(device.clone()))?;
        assert!(legacy.view()?.cgroup_limits.is_none());
        assert!(serde_json::to_value(legacy.view()?)?
            .get("cgroup_limits")
            .is_none());
        assert!(!device.directory.exists());
        Ok(())
    }

    #[tokio::test]
    async fn current_cgroup_validation_failure_releases_device_lease_without_child_or_reward(
    ) -> Result<()> {
        use crate::{
            peer_cgroup,
            peer_device_budget::{self as device, Config, Policy},
        };
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 256)?,
        };
        let mut manager =
            device_manager(Some(config.clone()), unspawnable, "cgroup-revalidated", 100)?;
        // Emulate a now-unavailable startup-verified path. This test-only
        // injection cannot bypass the mandatory actual inspection at spawn.
        let changed = temp.path().join("replaced-by-ordinary-directory");
        std::fs::create_dir(&changed)?;
        let (prepared_tx, prepared_rx) = std::sync::mpsc::channel();
        let inner = Arc::get_mut(&mut manager.inner).unwrap();
        inner.test_spawn_prepared = Some(prepared_tx);
        inner.cgroup = Some(peer_cgroup::Config {
            version: 1,
            directory: changed,
            cpu_percent: 20,
            memory_mib: 256,
        });
        inner.cgroup_view = Some(
            serde_json::json!({"status":"kernel_limits_verified","validation_scope":"inspection_snapshot"}),
        );
        let before = manager.view()?;
        manager.start(&before.scope, "science", vec![document()?])?;
        let job = terminal(&manager).await?.job.unwrap();
        // The supervisor reaches this boundary only after durable preparation.
        prepared_rx.try_recv()?;
        assert_eq!(manager.inner.lock()?.execution_spawned, Some(false));
        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(job.error, Some(Failure::SupervisorFailed));
        assert!(job.resource_usage.is_none());
        assert!(job.result.is_none());
        let receipt = job.receipt.unwrap();
        assert!(receipt.child_cpu_micros.is_none());
        assert_eq!(receipt.output_bytes, 0);
        assert!(!receipt.rewards_issued);
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 0);
        assert_eq!(manager.inner.semaphore.available_permits(), 1);
        assert!(!manager.child_active()?);
        assert_eq!(manager.view()?.cgroup_limits, before.cgroup_limits);
        Ok(())
    }

    #[tokio::test]
    async fn distinct_rooms_share_device_caps_and_cancel_reap_releases_capacity() -> Result<()> {
        use crate::peer_device_budget::{self as device, BudgetExceeded, Config, Policy};
        for (cpu_cap, memory_cap, requested_cpu) in [(80, 512, 60), (80, 384, 40)] {
            let temp = tempfile::tempdir()?;
            let config = Config {
                directory: temp.path().join("device"),
                policy: Policy::new(cpu_cap, memory_cap)?,
            };
            let first = device_manager(
                Some(config.clone()),
                stalled,
                "astronomy-room",
                requested_cpu,
            )?;
            let second = device_manager(
                Some(config.clone()),
                stalled,
                "nordic-law-room",
                requested_cpu,
            )?;
            let first_view = first.view()?;
            let first_job = first
                .start(&first_view.scope, "science", vec![document()?])?
                .job
                .unwrap();
            let first_pid = bound_child(&config, &first_job.id).await?;
            assert!(std::fs::metadata(format!("/proc/{first_pid}")).is_ok());
            let second_view = second.view()?;
            assert!(second
                .start(&second_view.scope, "science", vec![document()?])
                .err()
                .unwrap()
                .is::<BudgetExceeded>());
            assert!(second.view()?.job.is_none());
            assert!(!second.inner.lock()?.active);
            assert_eq!(second.inner.semaphore.available_permits(), 1);
            let reserved = device::view(&config.directory)?;
            assert_eq!(reserved.reserved_jobs, 1);
            assert_eq!(reserved.reserved_cpu_percent, u16::from(requested_cpu));
            assert_eq!(reserved.reserved_address_space_mib, 256);

            first.control(Control::Cancel, Some(&first_job.id))?;
            let first_done = terminal(&first).await?;
            assert_eq!(first_done.job.unwrap().status, JobStatus::Canceled);
            assert_eq!(device::view(&config.directory)?.reserved_jobs, 0);
            let second_job = second
                .start(&second_view.scope, "science", vec![document()?])?
                .job
                .unwrap();
            bound_child(&config, &second_job.id).await?;
            second.control(Control::Cancel, Some(&second_job.id))?;
            assert_eq!(
                terminal(&second).await?.job.unwrap().status,
                JobStatus::Canceled
            );
            assert_eq!(device::view(&config.directory)?.reserved_jobs, 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn selected_device_revision_refuses_a_second_room_before_reserving_or_spawning(
    ) -> Result<()> {
        use crate::peer_device_budget::{self as device, Config, Policy, StaleBudgetRevision};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 512)?,
        };
        let mut seed = device::acquire(
            &config.directory,
            &config.policy,
            &Digest::hash(b"initial budget family"),
            30,
            256,
        )?;
        seed.release_without_child()?;
        let selected = device::view(&config.directory)?;
        let first = device_manager(
            Some(config.clone()),
            canceled_must_not_construct_child,
            "astronomy-room",
            30,
        )?;
        let second = device_manager(
            Some(config.clone()),
            canceled_must_not_construct_child,
            "nordic-law-room",
            30,
        )?;
        let first_job = first
            .start(&first.view()?.scope, "science", vec![document()?])?
            .job
            .unwrap();
        let current = device::view(&config.directory)?;
        assert_eq!(current.reserved_jobs, 1);
        assert_ne!(current.revision, selected.revision);

        let before = second.view()?;
        let record = config.directory.join("reservations.json");
        let raw = std::fs::read(&record)?;
        let start_second = |revision| {
            second.start_task_with_device_revision(
                &before.scope,
                Some(revision),
                Operation::CitedSearch {
                    query: "science".into(),
                },
                vec![document()?],
            )
        };
        assert!(start_second(&selected.revision)
            .unwrap_err()
            .is::<StaleBudgetRevision>());
        assert_eq!(std::fs::read(&record)?, raw);
        assert_eq!(second.view()?, before);
        assert_eq!(second.inner.semaphore.available_permits(), 1);

        let second_job = start_second(&current.revision)?.job.unwrap();
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 2);
        // The current-thread test hasn't polled either supervisor yet.
        first.control(Control::Cancel, Some(&first_job.id))?;
        second.control(Control::Cancel, Some(&second_job.id))?;
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 2);
        for manager in [&first, &second] {
            assert_eq!(
                terminal(manager).await?.job.unwrap().status,
                JobStatus::Canceled
            );
        }
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 0);
        Ok(())
    }

    #[tokio::test]
    async fn device_budget_directory_substitution_before_supervisor_refuses_actual_spawn_and_stays_blocked(
    ) -> Result<()> {
        use crate::peer_device_budget::{self as device, Config, Policy};
        use std::{
            fs,
            os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        };
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 256)?,
        };
        let mut manager = device_manager(
            Some(config.clone()),
            stalled,
            "retained-device-directory",
            100,
        )?;
        let marker = Arc::new(
            fs::File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(temp.path().join("child-spawn.marker"))?,
        );
        Arc::get_mut(&mut manager.inner).unwrap().test_spawn_marker = Some(marker.clone());
        let before = manager.view()?;
        let admitted = manager
            .start(&before.scope, "science", vec![document()?])?
            .job
            .unwrap();
        // This current-thread test has not awaited. The actual reservation is
        // durable while its original supervisor has not polled or spawned.
        let retained = fs::read(config.directory.join("reservations.json"))?;
        let original = temp.path().join("original-device");
        fs::rename(&config.directory, &original)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&config.directory)?;
        for name in ["budget.lock", "reservations.json"] {
            fs::copy(original.join(name), config.directory.join(name))?;
        }
        assert_eq!(
            fs::read(config.directory.join("reservations.json"))?,
            retained
        );
        let done = terminal(&manager).await?.job.unwrap();
        assert_eq!(done.id, admitted.id);
        assert_eq!(done.status, JobStatus::Failed);
        assert_eq!(done.error, Some(Failure::SupervisorFailed));
        assert_eq!(marker.metadata()?.len(), 0);
        assert!(done.result.is_none() && done.resource_usage.is_none());
        let receipt = done.receipt.unwrap();
        assert!(receipt.child_cpu_micros.is_none());
        assert_eq!(receipt.output_bytes, 0);
        assert!(!receipt.rewards_issued);
        assert_eq!(manager.inner.lock()?.execution_spawned, Some(false));
        assert_eq!(manager.inner.semaphore.available_permits(), 0);
        assert!(manager.child_active()?); // Conservatively retained cleanup, not a live-child assertion.
        assert_eq!(fs::read(original.join("reservations.json"))?, retained);
        assert_eq!(
            fs::read(config.directory.join("reservations.json"))?,
            retained
        );
        let replacement = temp.path().join("replacement-device");
        fs::rename(&config.directory, &replacement)?;
        fs::rename(&original, &config.directory)?;
        manager.control(Control::Disable, None)?;
        manager.control(Control::Enable, None)?;
        let restored = manager.view()?;
        assert!(manager
            .start(&restored.scope, "science", vec![document()?])
            .is_err());
        assert_eq!(manager.inner.semaphore.available_permits(), 0);
        assert_eq!(marker.metadata()?.len(), 0);
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 1);
        assert_eq!(
            fs::read(config.directory.join("reservations.json"))?,
            retained
        );
        assert_eq!(fs::read(replacement.join("reservations.json"))?, retained);
        Ok(())
    }

    #[tokio::test]
    async fn cancellation_during_durable_prepare_resumes_without_spawning_or_publishing_input(
    ) -> Result<()> {
        use crate::peer_device_budget::{self as device, Config, Policy};
        use std::{fs::File, os::unix::fs::OpenOptionsExt};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 256)?,
        };
        let mut manager = device_manager(
            Some(config.clone()),
            stalled,
            "canceled-durable-prepare",
            100,
        )?;
        let marker = Arc::new(
            File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(temp.path().join("child-spawn.marker"))?,
        );
        let (boundary_tx, boundary_rx) = std::sync::mpsc::channel();
        let (prepared_tx, prepared_rx) = std::sync::mpsc::channel();
        let inner = Arc::get_mut(&mut manager.inner).unwrap();
        inner.test_before_prepare_spawn = Some(boundary_tx);
        inner.test_spawn_prepared = Some(prepared_tx);
        inner.test_spawn_marker = Some(marker.clone());
        let before = manager.view()?;
        let job = manager
            .start(&before.scope, "science", vec![document()?])?
            .job
            .unwrap();
        // This current-thread test has not awaited: admission is durable while
        // the queued supervisor has not run yet. Hold the actual budget lock.
        let held = File::options()
            .read(true)
            .write(true)
            .open(config.directory.join("budget.lock"))?;
        held.try_lock()?;
        let controller_manager = manager.clone();
        let controller_job = job.id.clone();
        let controller = std::thread::spawn(move || -> Result<()> {
            // The signal proves the initial epoch check already passed. Cancel
            // before unlocking, so prepare completes with stale consent.
            boundary_rx.recv_timeout(Duration::from_secs(1))?;
            controller_manager.control(Control::Cancel, Some(&controller_job))?;
            held.unlock()?;
            Ok(())
        });
        let done = terminal(&manager).await?.job.unwrap();
        controller
            .join()
            .map_err(|_| anyhow::anyhow!("Budget lock controller failed"))??;
        // A timed-out lock acquisition must not make this regression pass.
        prepared_rx.recv_timeout(Duration::from_secs(1))?;
        assert_eq!(done.status, JobStatus::Canceled);
        assert_eq!(marker.metadata()?.len(), 0);
        assert!(done.resource_usage.is_none());
        assert!(done.result.is_none());
        let receipt = done.receipt.unwrap();
        assert!(receipt.child_cpu_micros.is_none());
        assert_eq!(receipt.output_bytes, 0);
        assert!(!receipt.rewards_issued);
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 0);
        assert_eq!(manager.inner.semaphore.available_permits(), 1);
        assert!(!manager.child_active()?);
        Ok(())
    }

    #[tokio::test]
    async fn cancellation_before_supervisor_poll_releases_reserved_device_capacity_without_spawn(
    ) -> Result<()> {
        use crate::peer_device_budget::{self as device, Config, Policy};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 256)?,
        };
        let manager = device_manager(
            Some(config.clone()),
            canceled_must_not_construct_child,
            "canceled-before-spawn",
            100,
        )?;
        let view = manager.view()?;
        let job = manager
            .start(&view.scope, "science", vec![document()?])?
            .job
            .unwrap();
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 1);
        // This current-thread test performs no await between start and cancel;
        // the queued supervisor cannot have constructed or spawned a child.
        manager.control(Control::Cancel, Some(&job.id))?;
        let done = terminal(&manager).await?.job.unwrap();
        assert_eq!(done.status, JobStatus::Canceled);
        assert!(done.result.is_none());
        let receipt = done.receipt.unwrap();
        assert!(receipt.child_cpu_micros.is_none());
        assert_eq!(receipt.output_bytes, 0);
        assert!(!receipt.rewards_issued);
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 0);
        assert_eq!(manager.inner.semaphore.available_permits(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn malformed_crashed_and_unspawnable_children_release_shared_budget_without_rewards(
    ) -> Result<()> {
        use crate::peer_device_budget::{self as device, Config, Policy};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 256)?,
        };
        for (name, factory) in [
            ("malformed", malformed as fn(Limits) -> Command),
            ("crashed", crashed as fn(Limits) -> Command),
            ("unspawnable", unspawnable as fn(Limits) -> Command),
        ] {
            let manager = device_manager(Some(config.clone()), factory, name, 100)?;
            let view = manager.view()?;
            manager.start(&view.scope, "science", vec![document()?])?;
            let done = terminal(&manager).await?.job.unwrap();
            assert_eq!(done.status, JobStatus::Failed);
            assert!(done.result.is_none());
            assert!(!done.receipt.unwrap().rewards_issued);
            if name == "unspawnable" {
                assert_eq!(done.error, Some(Failure::SpawnFailed));
            }
            assert_eq!(device::view(&config.directory)?.reserved_jobs, 0);
            assert_eq!(manager.inner.semaphore.available_permits(), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn unconfigured_device_budget_keeps_independent_room_workers_and_discloses_no_shared_cap(
    ) -> Result<()> {
        let first = device_manager(None, stalled, "unconfigured-first-room", 100)?;
        let second = device_manager(None, stalled, "unconfigured-second-room", 100)?;
        let first_view = first.view()?;
        let second_view = second.view()?;
        assert!(first_view.device_budget.is_none() && second_view.device_budget.is_none());
        let first_job = first
            .start(&first_view.scope, "science", vec![document()?])?
            .job
            .unwrap();
        let second_job = second
            .start(&second_view.scope, "science", vec![document()?])?
            .job
            .unwrap();
        tokio::time::sleep(Duration::from_millis(75)).await;
        assert!(first.inner.lock()?.active && second.inner.lock()?.active);
        first.control(Control::Cancel, Some(&first_job.id))?;
        second.control(Control::Cancel, Some(&second_job.id))?;
        assert_eq!(
            terminal(&first).await?.job.unwrap().status,
            JobStatus::Canceled
        );
        assert_eq!(
            terminal(&second).await?.job.unwrap().status,
            JobStatus::Canceled
        );
        assert!(first.view()?.device_budget.is_none() && second.view()?.device_budget.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn prepared_request_rejects_wrong_release_generation_and_scope_before_reserving_or_spawn(
    ) -> Result<()> {
        use crate::peer_device_budget::{Config, Policy};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("must-not-be-created"),
            policy: Policy::new(100, 256)?,
        };
        let manager = device_manager(
            Some(config.clone()),
            canceled_must_not_construct_child,
            "prepared-authority",
            100,
        )?;
        let before = manager.view()?;
        let input = TaskInput::new(
            Digest::hash(b"prepared-admission-job"),
            before.generation,
            Digest::hash(b"prepared-authority"),
            Operation::CitedSearch {
                query: "science".into(),
            },
            vec![document()?],
        )?;
        let mut wrong_release = input.clone();
        wrong_release.release_id = Digest::hash(b"different-selected-release");
        let mut old_generation = input.clone();
        old_generation.generation = before.generation - 1;
        for request in [wrong_release, old_generation] {
            assert!(manager
                .start_prepared(&before.scope, request)
                .err()
                .unwrap()
                .is::<StaleScope>());
            assert_eq!(manager.view()?, before);
            assert!(!config.directory.exists());
        }
        assert!(manager
            .start_prepared(&Digest::hash(b"different-recipient-scope"), input.clone())
            .err()
            .unwrap()
            .is::<StaleScope>());
        let mut invalid = input;
        invalid.documents[0].version = Digest::hash(b"altered-document-version");
        assert!(manager.start_prepared(&before.scope, invalid).is_err());
        assert_eq!(manager.view()?, before);
        assert_eq!(manager.inner.semaphore.available_permits(), 1);
        assert!(!config.directory.exists());
        assert!(manager
            .completed_output(&Digest::hash(b"prepared-admission-job"))?
            .is_none());
        Ok(())
    }

    #[tokio::test]
    async fn prepared_input_preserves_request_identity_and_canceled_child_has_no_completed_output(
    ) -> Result<()> {
        use crate::peer_device_budget::{Config, Policy};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 256)?,
        };
        let manager = device_manager(
            Some(config.clone()),
            stalled,
            "prepared-selected-release",
            100,
        )?;
        let before = manager.view()?;
        let input = TaskInput::new(
            Digest::hash(b"preserved-remote-request-job"),
            before.generation,
            Digest::hash(b"prepared-selected-release"),
            Operation::CitedSearch {
                query: "science".into(),
            },
            vec![document()?],
        )?;
        let input_id = input.id()?;
        let admitted = manager.start_prepared(&before.scope, input.clone())?;
        let job = admitted.job.unwrap();
        assert_eq!(job.id, input.job_id);
        assert_eq!(job.generation, input.generation);
        assert_eq!(job.release_id, input.release_id);
        assert_eq!(job.document_count, input.documents.len());
        assert_eq!(input.id()?, input_id);
        bound_child(&config, &input.job_id).await?;
        assert!(manager.completed_output(&input.job_id)?.is_none());
        assert!(manager
            .completed_output(&Digest::hash(b"other-job"))?
            .is_none());
        manager.control(Control::Cancel, Some(&input.job_id))?;
        let canceled = terminal(&manager).await?;
        assert_eq!(canceled.job.unwrap().status, JobStatus::Canceled);
        assert!(manager.completed_output(&input.job_id)?.is_none());
        assert!(manager.inner.lock()?.output.is_none());
        let mut next_gate = manager.inner.lock()?.gate.clone();
        next_gate.release_id = Some(Digest::hash(b"new-selected-release"));
        let next = manager.update_gate(next_gate)?;
        assert!(manager
            .start_prepared(&next.scope, input.clone())
            .err()
            .unwrap()
            .is::<StaleScope>());
        assert!(manager.completed_output(&input.job_id)?.is_none());
        assert_eq!(
            crate::peer_device_budget::view(&config.directory)?.reserved_jobs,
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_prepared_child_cannot_publish_telemetry_as_output_or_repeat_current_job(
    ) -> Result<()> {
        use crate::peer_device_budget::{Config, Policy};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 256)?,
        };
        let manager = device_manager(
            Some(config.clone()),
            malformed,
            "prepared-failure-release",
            100,
        )?;
        let before = manager.view()?;
        let input = TaskInput::new(
            Digest::hash(b"prepared-failure-job"),
            before.generation,
            Digest::hash(b"prepared-failure-release"),
            Operation::CitedSearch {
                query: "science".into(),
            },
            vec![document()?],
        )?;
        manager.start_prepared(&before.scope, input.clone())?;
        let finished = terminal(&manager).await?;
        let failed = finished.job.as_ref().unwrap();
        assert_eq!(failed.id, input.job_id);
        assert_eq!(failed.status, JobStatus::Failed);
        assert_eq!(failed.error, Some(Failure::InvalidOutput));
        assert!(failed.result.is_none());
        assert!(manager.completed_output(&input.job_id)?.is_none());
        let receipt = failed.receipt.as_ref().unwrap();
        assert!(receipt.output_bytes > 0);
        assert!(receipt.child_cpu_micros.is_none() && receipt.child_wall_micros.is_none());
        assert!(!receipt.rewards_issued);
        assert!(manager.inner.lock()?.output.is_none());
        assert!(manager
            .start_prepared(&finished.scope, input.clone())
            .err()
            .unwrap()
            .is::<StaleJob>());
        assert_eq!(manager.view()?, finished);
        assert_eq!(
            crate::peer_device_budget::view(&config.directory)?.reserved_jobs,
            0
        );
        let mut another = input.clone();
        another.job_id = Digest::hash(b"new-prepared-failure-job");
        manager.start_prepared(&finished.scope, another.clone())?;
        assert_eq!(terminal(&manager).await?.job.unwrap().id, another.job_id);
        assert!(manager.completed_output(&input.job_id)?.is_none());
        assert!(manager.completed_output(&another.job_id)?.is_none());
        assert_eq!(
            crate::peer_device_budget::view(&config.directory)?.reserved_jobs,
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn fairness_work_managers_enforce_common_pool_floor_and_per_room_caps_with_real_children(
    ) -> Result<()> {
        use crate::peer_device_budget::{
            self as device, BudgetClass, BudgetExceeded, CommonPoolFloorReserved, Config,
            FairnessPolicy, Policy, RoomFairnessExceeded,
        };
        use std::os::unix::fs::DirBuilderExt;
        let temp = tempfile::tempdir()?;
        let parent = temp.path().join("private");
        std::fs::DirBuilder::new().mode(0o700).create(&parent)?;
        let config = Config {
            directory: parent.join("device"),
            policy: Policy::new(100, 512)?
                .with_fairness(FairnessPolicy::new(30, 128, 40, 256).with_job_bounds(1, Some(1)))?,
        };
        let room_a1 = device_manager_with_class(
            Some(config.clone()),
            Some(BudgetClass::interest_room("room-a")?),
            stalled,
            "room-a-1",
            40,
            256,
        )?;
        let room_a2 = device_manager_with_class(
            Some(config.clone()),
            Some(BudgetClass::interest_room("room-a")?),
            stalled,
            "room-a-2",
            20,
            64,
        )?;
        let room_b = device_manager_with_class(
            Some(config.clone()),
            Some(BudgetClass::interest_room("room-b")?),
            stalled,
            "room-b",
            40,
            256,
        )?;
        let common_pool = device_manager_with_class(
            Some(config.clone()),
            Some(BudgetClass::CommonPoolFloor),
            stalled,
            "common-pool",
            30,
            128,
        )?;

        let job_a = room_a1
            .start(&room_a1.view()?.scope, "science", vec![document()?])?
            .job
            .unwrap();
        let pid_a = bound_child(&config, &job_a.id).await?;
        assert!(std::fs::metadata(format!("/proc/{pid_a}")).is_ok());

        // Second concurrent job in room-a is blocked by per-room cap even when total budget has room.
        let room_a_cap = room_a2
            .start(&room_a2.view()?.scope, "science", vec![document()?])
            .unwrap_err();
        assert!(room_a_cap.is::<BudgetExceeded>());
        assert!(room_a_cap.is::<RoomFairnessExceeded>());

        // Room-b tries 40% CPU when 40% is used + 30% floor = 110% > 100%, blocked by floor.
        let floor_err = room_b
            .start(&room_b.view()?.scope, "science", vec![document()?])
            .unwrap_err();
        assert!(floor_err.is::<BudgetExceeded>());
        assert!(floor_err.is::<CommonPoolFloorReserved>());

        // Common-pool floor task succeeds in the protected 30% / 128 MiB slice.
        let job_pool = common_pool
            .start(&common_pool.view()?.scope, "science", vec![document()?])?
            .job
            .unwrap();
        let pid_pool = bound_child(&config, &job_pool.id).await?;
        assert!(std::fs::metadata(format!("/proc/{pid_pool}")).is_ok());

        room_a1
            .withdraw_consent_and_wait(Duration::from_secs(3))
            .await?;
        common_pool
            .withdraw_consent_and_wait(Duration::from_secs(3))
            .await?;
        assert!(std::fs::metadata(format!("/proc/{pid_a}")).is_err());
        assert!(std::fs::metadata(format!("/proc/{pid_pool}")).is_err());
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 0);
        Ok(())
    }

    #[tokio::test]
    async fn mid_job_withdraw_consent_and_wait_kills_reaps_bound_child_releases_budget_and_blocks_output(
    ) -> Result<()> {
        use crate::peer_device_budget::{self as device, Config, Policy};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 256)?,
        };
        let manager = device_manager(Some(config.clone()), stalled, "withdraw-release", 50)?;
        let view = manager.view()?;
        let started = manager
            .start(&view.scope, "science", vec![document()?])?
            .job
            .unwrap();
        let pid = bound_child(&config, &started.id).await?;
        assert!(std::fs::metadata(format!("/proc/{pid}")).is_ok());

        let withdrawn = manager
            .withdraw_consent_and_wait(Duration::from_secs(3))
            .await?;
        assert!(!withdrawn.enabled);
        assert!(!withdrawn.gate.ready);
        assert!(std::fs::metadata(format!("/proc/{pid}")).is_err());
        assert!(manager.child_reaped(&started.id)?);
        assert!(!manager.child_active()?);
        let job = withdrawn.job.unwrap();
        assert_eq!(job.status, JobStatus::Canceled);
        assert!(job.result.is_none());
        assert!(manager.completed_output(&started.id)?.is_none());
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 0);
        assert_eq!(manager.inner.semaphore.available_permits(), 1);
        assert!(manager
            .start(&withdrawn.scope, "science", vec![document()?])
            .unwrap_err()
            .is::<WorkUnavailable>());
        Ok(())
    }

    #[tokio::test]
    async fn stop_new_drain_completes_active_child_or_cancels_on_timeout_with_zero_budget(
    ) -> Result<()> {
        use crate::peer_device_budget::{self as device, Config, Policy};
        let temp = tempfile::tempdir()?;
        let config = Config {
            directory: temp.path().join("device"),
            policy: Policy::new(100, 256)?,
        };

        // Case 1: active completing job finishes cleanly during stop-new drain.
        let manager = device_manager(
            Some(config.clone()),
            settlement_complete,
            "drain-complete",
            100,
        )?;
        let before = manager.view()?;
        let job = manager
            .start(&before.scope, "science", vec![document()?])?
            .job
            .unwrap();
        let draining = manager.begin_drain()?;
        assert!(draining.draining);
        assert!(manager.is_draining()?);
        assert!(manager
            .start(&draining.scope, "science", vec![document()?])
            .unwrap_err()
            .is::<WorkUnavailable>());
        let finished = manager.drain(Duration::from_secs(3), false).await?;
        assert_eq!(finished.job.unwrap().status, JobStatus::Completed);
        assert!(manager.completed_output(&job.id)?.is_some());
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 0);

        // Case 2: stalled active job cancels cleanly on drain timeout and releases budget.
        let stalled_manager = device_manager(Some(config.clone()), stalled, "drain-cancel", 100)?;
        let stalled_before = stalled_manager.view()?;
        let stalled_job = stalled_manager
            .start(&stalled_before.scope, "science", vec![document()?])?
            .job
            .unwrap();
        let pid = bound_child(&config, &stalled_job.id).await?;
        assert!(std::fs::metadata(format!("/proc/{pid}")).is_ok());
        let canceled = stalled_manager
            .drain(Duration::from_millis(50), true)
            .await?;
        assert!(std::fs::metadata(format!("/proc/{pid}")).is_err());
        assert_eq!(canceled.job.unwrap().status, JobStatus::Canceled);
        assert!(stalled_manager.completed_output(&stalled_job.id)?.is_none());
        assert_eq!(device::view(&config.directory)?.reserved_jobs, 0);
        Ok(())
    }
}
