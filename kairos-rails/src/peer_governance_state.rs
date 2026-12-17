//! Encrypted, SQL-free local governance checkpoint and certificate journal.
//!
//! This is an offline Unix filesystem adapter, not consensus, fork recovery,
//! signing, room admission, key rotation, chat enforcement, or reward accounting.
//! Authority is rebuilt only from an independently pinned bootstrap and complete
//! verified certificates. Room-root encryption provides confidentiality, never
//! governor authority. A newer externally trusted floor is necessary to detect
//! restoration of an entire older, otherwise valid journal.
//! Complete certificate evidence is retained only within the configured caps.
//! A verified fork that cannot fit instead durably sets an explicit overflow
//! freeze flag; its complete incoming certificate is not falsely reported as
//! retained. There is no automatic recovery or clearing of that flag.
//!
//! Private directories, no-follow opens, process locks, content fingerprints and
//! inode checks reject ordinary corruption/replacement. They do not protect
//! against a privileged adversary racing every filesystem operation, or provide
//! a portable immutable directory-handle snapshot. Disk guards are synchronous;
//! a future peer adapter should perform them away from its UI/event-loop thread.
use crate::{
    crypto,
    peer_governance::{
        Certificate, Checkpoint, Digest, ObserverColdState, PinnedGenesis, PublicKey,
        SharedRecoveryFloor, SignedObserverObservation,
    },
};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{ensure, Context, Result};
use p256::ecdsa::SigningKey;
use serde::{
    de::{self, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

pub const MAX_JOURNAL_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_CERTIFICATES: usize = 512;
pub const SNAPSHOT_VERSION: u8 = 1;
const VERSION: u8 = 1;
const PROCESS: &str = "process.lock";
const JOURNAL: &str = "journal.bin";
const MAGIC: &[u8] = b"KRS-GOV-JOURNAL\x01";
const KEY_DOMAIN: &[u8] = b"KRS-governance-checkpoint-journal-v1";
const PURPOSE: &str = "governance-checkpoint-journal-v1";
const SNAPSHOT_CHAIN_DOMAIN: &str = "KRS-governance-journal-compacted-chain-v1";
const SNAPSHOT_ID_DOMAIN: &str = "KRS-governance-journal-checkpoint-snapshot-v1";
#[cfg(unix)]
const COMMIT_TEMP_PREFIX: &str = ".commit-";
#[cfg(unix)]
const COMMIT_TEMP_SUFFIX: &str = ".tmp";
#[cfg(unix)]
const MAX_ORPHANED_TEMP_FILES: usize = 64;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

/// An externally trusted minimum accepted-chain checkpoint, not authority by
/// deserialization. Its exact ID and epoch must be found in the verified chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointFloor {
    pub epoch: u64,
    pub checkpoint: Digest,
}
impl CheckpointFloor {
    pub fn new(epoch: u64, checkpoint: Digest) -> Self {
        Self { epoch, checkpoint }
    }
    pub fn from_checkpoint(checkpoint: &Checkpoint) -> Self {
        Self::new(checkpoint.epoch(), checkpoint.id().clone())
    }
}

/// Locally observed monotonic clock and declared replay generation bounds
/// supplied during cold-start observation against a `SharedRecoveryFloor`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedLocalBounds {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_generation: Option<u64>,
}

/// Limits may only reduce production caps. The byte cap includes the encrypted
/// envelope; the object cap counts unique complete certificate candidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalLimits {
    max_bytes: u64,
    max_objects: usize,
}
impl Default for JournalLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_JOURNAL_BYTES,
            max_objects: MAX_CERTIFICATES,
        }
    }
}
impl JournalLimits {
    pub fn new(max_bytes: u64, max_objects: usize) -> Result<Self> {
        ensure!(
            (64..=MAX_JOURNAL_BYTES).contains(&max_bytes),
            "Journal byte limit must only reduce the production cap"
        );
        ensure!(
            (1..=MAX_CERTIFICATES).contains(&max_objects),
            "Journal object limit must only reduce the production cap"
        );
        Ok(Self {
            max_bytes,
            max_objects,
        })
    }
    pub fn max_bytes(self) -> u64 {
        self.max_bytes
    }
    pub fn max_objects(self) -> usize {
        self.max_objects
    }
}

/// Typed error returned only when an otherwise intact, authenticated, and
/// cryptographically verified local journal fails to meet an externally trusted
/// checkpoint floor (whole-store rollback or divergent branch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorMismatchError {
    pub floor_epoch: u64,
    pub floor_checkpoint: Digest,
    pub observed_epoch: u64,
    pub observed_checkpoint: Digest,
}
impl fmt::Display for FloorMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Journal does not meet the exact independently trusted checkpoint floor (rollback or divergent branch)"
        )
    }
}
impl std::error::Error for FloorMismatchError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictEvidence {
    pub parent: Digest,
    /// Distinct candidate/checkpoint IDs, independent of signer subsets.
    pub successors: Vec<Digest>,
}

/// A cached audit view, not newly checked authority. The head is the previously
/// saved branch, never a fork selection. Use `checkpoint()` for sensitive work.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalView {
    pub epoch: u64,
    pub checkpoint: Digest,
    pub frozen: bool,
    pub certificates: usize,
    pub conflicts: Vec<ConflictEvidence>,
    pub write_failed: bool,
    pub evidence_overflowed: bool,
}

/// A guarded observation of one local journal. Different encrypted records
/// can represent the same evidence, and the digest conveys no shared freshness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalEvidenceAudit {
    pub view: JournalView,
    /// SHA-256 of the exact retained encrypted journal record.
    pub encrypted_record_sha256: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum ImportOutcome {
    Advanced {
        checkpoint: Digest,
        epoch: u64,
    },
    /// The incoming bundle was fully verified; the first complete valid bundle
    /// is retained. Alternate signer subsets are deliberately not accumulated.
    Duplicate {
        checkpoint: Digest,
    },
    ForkRecorded {
        parent: Digest,
    },
    /// A valid descendant of a known parent is retained while already frozen,
    /// without advancing or exposing sensitive authority.
    EvidenceRecorded {
        checkpoint: Digest,
    },
}

/// Explicit mid-commit fault-injection points for `GovernanceJournal` durable
/// writes. Only invoked via explicit `*_with_commit_fault_for_testing` methods;
/// normal production commit paths never invoke any hook or inspect environment
/// variables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovernanceCommitPoint {
    BeforeTempWrite,
    AfterTempWriteBeforeSync,
    AfterTempSyncBeforeRename,
    AfterRenameBeforeParentSync,
}

/// Verified, hash-chained prefix compaction anchor for `GovernanceJournal`.
///
/// Summarizes a contiguous, quorum-verified prefix of epoch certificates
/// `(1..=anchor_checkpoint.epoch())` so the journal can advance indefinitely
/// beyond `MAX_CERTIFICATES` while retaining bounded local storage.
///
/// Room-root encryption provides confidentiality, never authority: reopening a
/// compacted journal requires an independently pinned `CheckpointFloor` at or
/// above `quorum_floor_epoch` (`anchor_checkpoint.epoch()`) plus verification
/// of `anchor_certificate` and the retained suffix chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalCheckpointSnapshot {
    pub version: u8,
    pub genesis_id: Digest,
    #[serde(
        deserialize_with = "crate::peer_governance::constitutional::deserialize_verified_anchor_checkpoint"
    )]
    pub anchor_checkpoint: Checkpoint,
    /// Exact verified certificate that produced `anchor_checkpoint`.
    pub anchor_certificate: Certificate,
    pub archived_certificate_count: u64,
    pub archived_chain_digest: Digest,
    pub quorum_floor_epoch: u64,
    /// Canonical domain-separated SHA-256 digest binding every snapshot field.
    pub snapshot_digest: Digest,
}

impl JournalCheckpointSnapshot {
    fn compute_digest(
        version: u8,
        genesis_id: &Digest,
        anchor_checkpoint: &Checkpoint,
        anchor_certificate: &Certificate,
        archived_certificate_count: u64,
        archived_chain_digest: &Digest,
        quorum_floor_epoch: u64,
    ) -> Result<Digest> {
        let encoded = serde_json::to_vec(&(
            SNAPSHOT_ID_DOMAIN,
            version,
            genesis_id,
            anchor_checkpoint,
            anchor_certificate,
            archived_certificate_count,
            archived_chain_digest,
            quorum_floor_epoch,
        ))?;
        Ok(Digest::hash(&encoded))
    }

    fn new(
        genesis_id: Digest,
        anchor_checkpoint: Checkpoint,
        anchor_certificate: Certificate,
        archived_certificate_count: u64,
        archived_chain_digest: Digest,
    ) -> Result<Self> {
        let quorum_floor_epoch = anchor_checkpoint.epoch();
        let snapshot_digest = Self::compute_digest(
            SNAPSHOT_VERSION,
            &genesis_id,
            &anchor_checkpoint,
            &anchor_certificate,
            archived_certificate_count,
            &archived_chain_digest,
            quorum_floor_epoch,
        )?;
        Ok(Self {
            version: SNAPSHOT_VERSION,
            genesis_id,
            anchor_checkpoint,
            anchor_certificate,
            archived_certificate_count,
            archived_chain_digest,
            quorum_floor_epoch,
            snapshot_digest,
        })
    }

    pub fn anchor_floor(&self) -> CheckpointFloor {
        CheckpointFloor::from_checkpoint(&self.anchor_checkpoint)
    }

    pub fn validate(&self, genesis: &PinnedGenesis, pin: &Digest) -> Result<()> {
        ensure!(
            self.version == SNAPSHOT_VERSION,
            "Unsupported journal checkpoint snapshot version"
        );
        ensure!(
            &self.genesis_id == pin
                && self.anchor_checkpoint.genesis_id() == pin
                && self.anchor_checkpoint.room() == genesis.genesis.room,
            "Journal checkpoint snapshot belongs to another genesis or room"
        );
        ensure!(
            self.anchor_checkpoint.epoch() >= 1,
            "Journal checkpoint snapshot anchor epoch must be at least 1"
        );
        ensure!(
            self.quorum_floor_epoch == self.anchor_checkpoint.epoch(),
            "Journal checkpoint snapshot quorum_floor_epoch disagrees with anchor epoch"
        );
        ensure!(
            self.archived_certificate_count == self.anchor_checkpoint.epoch(),
            "Journal checkpoint snapshot archived_certificate_count disagrees with anchor epoch"
        );
        self.anchor_checkpoint.policy().validate()?;
        if let Some(anchor_release) = self.anchor_checkpoint.release() {
            anchor_release.validate()?;
        }
        self.anchor_certificate.validate()?;
        ensure!(
            !self.anchor_certificate.approvals.is_empty(),
            "Journal checkpoint snapshot anchor certificate lacks quorum approvals"
        );
        let cert_id = self.anchor_certificate.id()?;
        ensure!(
            &cert_id == self.anchor_checkpoint.id()
                && &self.anchor_certificate.candidate.genesis == pin
                && self.anchor_certificate.candidate.room == genesis.genesis.room
                && self.anchor_certificate.candidate.epoch == self.anchor_checkpoint.epoch()
                && self.anchor_certificate.candidate.policy == *self.anchor_checkpoint.policy()
                && self.anchor_certificate.candidate.epoch_secret.as_ref()
                    == self.anchor_checkpoint.epoch_secret()
                && self
                    .anchor_certificate
                    .candidate
                    .purpose_delegation
                    .as_ref()
                    == self.anchor_checkpoint.purpose_delegation(),
            "Journal checkpoint snapshot anchor certificate disagrees with anchor checkpoint"
        );
        if let Some(cert_release) = &self.anchor_certificate.candidate.release {
            ensure!(
                self.anchor_checkpoint.release() == Some(cert_release),
                "Journal checkpoint snapshot anchor release disagrees with anchor certificate"
            );
        }
        let expected_digest = Self::compute_digest(
            self.version,
            &self.genesis_id,
            &self.anchor_checkpoint,
            &self.anchor_certificate,
            self.archived_certificate_count,
            &self.archived_chain_digest,
            self.quorum_floor_epoch,
        )?;
        ensure!(
            self.snapshot_digest == expected_digest,
            "Journal checkpoint snapshot digest mismatch"
        );
        Ok(())
    }
}

fn initial_archived_chain_digest(pin: &Digest) -> Digest {
    Digest::hash(format!("{SNAPSHOT_CHAIN_DOMAIN}:genesis:{}", pin.as_str()).as_bytes())
}

fn fold_archived_chain_digest(prior: &Digest, archived: &[Certificate]) -> Result<Digest> {
    let mut acc = prior.clone();
    for cert in archived {
        let cert_id = cert.id()?;
        let step =
            serde_json::to_vec(&(SNAPSHOT_CHAIN_DOMAIN, &acc, cert.candidate.epoch, &cert_id))?;
        acc = Digest::hash(&step);
    }
    Ok(acc)
}

/// Receipt returned by `GovernanceJournal::compact_prefix`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalCompactionReceipt {
    pub snapshot: JournalCheckpointSnapshot,
    pub anchor_floor: CheckpointFloor,
    pub head_floor: CheckpointFloor,
    pub compacted_certificates: usize,
    pub retained_certificates: usize,
    pub archived_certificate_count: u64,
    pub archived_chain_digest: Digest,
}

/// Receipt returned by `GovernanceJournal::recover_orphaned_temps`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRecoveryReceipt {
    pub removed_temp_files: Vec<String>,
    pub verified_epoch: u64,
    pub verified_checkpoint: Digest,
    pub encrypted_record_sha256: Digest,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    genesis: Digest,
    room: String,
    /// Only an expected replay result, never a deserialized Checkpoint.
    tip: Digest,
    /// Fail-closed denial only, never checkpoint authority. Always serialized:
    /// false -> true shortens a valid record, preserving room for this flag.
    evidence_overflowed: bool,
    /// Optional verified compaction anchor. Omitted for uncompacted journals
    /// so their serialized representation remains byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    compacted_anchor: Option<JournalCheckpointSnapshot>,
    #[serde(deserialize_with = "bounded_certificates")]
    certificates: Vec<Certificate>,
}
fn bounded_certificates<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<Certificate>, D::Error> {
    struct Certificates;
    impl<'de> Visitor<'de> for Certificates {
        type Value = Vec<Certificate>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("at most 512 complete certificates")
        }
        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut certificates = Vec::new();
            while certificates.len() < MAX_CERTIFICATES {
                match sequence.next_element()? {
                    Some(certificate) => certificates.push(certificate),
                    None => return Ok(certificates),
                }
            }
            if sequence.next_element::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::custom("Journal certificate object cap exceeded"));
            }
            Ok(certificates)
        }
    }
    deserializer.deserialize_seq(Certificates)
}

#[derive(Clone)]
struct Replay {
    head: Checkpoint,
    known: BTreeMap<Digest, Checkpoint>,
    children: BTreeMap<Digest, BTreeSet<Digest>>,
    accepted: BTreeMap<u64, Digest>,
    frozen: bool,
}
impl Replay {
    fn bootstrap(genesis: &PinnedGenesis, pin: &Digest) -> Result<Self> {
        let head = genesis.verify(pin)?;
        let known = BTreeMap::from([(head.id().clone(), head.clone())]);
        let accepted = BTreeMap::from([(0, head.id().clone())]);
        Ok(Self {
            head,
            known,
            children: BTreeMap::new(),
            accepted,
            frozen: false,
        })
    }
    fn bootstrap_from_snapshot(
        genesis: &PinnedGenesis,
        pin: &Digest,
        snapshot: &JournalCheckpointSnapshot,
    ) -> Result<Self> {
        let _ = genesis.verify(pin)?;
        snapshot.validate(genesis, pin)?;
        let head = snapshot.anchor_checkpoint.clone();
        let known = BTreeMap::from([(head.id().clone(), head.clone())]);
        let accepted = BTreeMap::from([(head.epoch(), head.id().clone())]);
        Ok(Self {
            head,
            known,
            children: BTreeMap::new(),
            accepted,
            frozen: false,
        })
    }
    fn add(&mut self, genesis: &PinnedGenesis, certificate: &Certificate) -> Result<ImportOutcome> {
        certificate.validate()?;
        let parent_id = &certificate.candidate.parent;
        let parent = self
            .known
            .get(parent_id)
            .context("Unknown certificate parent; out-of-order imports are not queued")?;
        // Verify signatures/quorum/PoP even when this candidate ID is known.
        let checkpoint = certificate.verify(&genesis.genesis, parent)?;
        let id = checkpoint.id().clone();
        if self.known.contains_key(&id) {
            return Ok(ImportOutcome::Duplicate { checkpoint: id });
        }
        let children = self.children.entry(parent_id.clone()).or_default();
        children.insert(id.clone());
        let fork = children.len() > 1;
        self.known.insert(id.clone(), checkpoint.clone());
        if fork {
            self.frozen = true;
            return Ok(ImportOutcome::ForkRecorded {
                parent: parent_id.clone(),
            });
        }
        if !self.frozen {
            ensure!(
                parent_id == self.head.id(),
                "A historical certificate cannot roll the checkpoint back"
            );
            self.accepted.insert(checkpoint.epoch(), id.clone());
            self.head = checkpoint;
            Ok(ImportOutcome::Advanced {
                checkpoint: id,
                epoch: self.head.epoch(),
            })
        } else {
            Ok(ImportOutcome::EvidenceRecorded { checkpoint: id })
        }
    }
    fn floor(&self, floor: &CheckpointFloor) -> Result<()> {
        if self.accepted.get(&floor.epoch) != Some(&floor.checkpoint) {
            return Err(FloorMismatchError {
                floor_epoch: floor.epoch,
                floor_checkpoint: floor.checkpoint.clone(),
                observed_epoch: self.head.epoch(),
                observed_checkpoint: self.head.id().clone(),
            }
            .into());
        }
        Ok(())
    }
    fn conflicts(&self) -> Vec<ConflictEvidence> {
        self.children
            .iter()
            .filter(|(_, successors)| successors.len() > 1)
            .map(|(parent, successors)| ConflictEvidence {
                parent: parent.clone(),
                successors: successors.iter().cloned().collect(),
            })
            .collect()
    }
}
fn replay_record(
    record: &Record,
    genesis: &PinnedGenesis,
    pin: &Digest,
    limits: JournalLimits,
) -> Result<Replay> {
    ensure!(
        record.version == VERSION && &record.genesis == pin && record.room == genesis.genesis.room,
        "Journal belongs to another genesis, room or version"
    );
    ensure!(
        record.certificates.len() <= limits.max_objects,
        "Journal certificate object cap exceeded"
    );
    let mut replay = match &record.compacted_anchor {
        Some(snapshot) => Replay::bootstrap_from_snapshot(genesis, pin, snapshot)?,
        None => Replay::bootstrap(genesis, pin)?,
    };
    for certificate in &record.certificates {
        ensure!(
            !matches!(
                replay.add(genesis, certificate)?,
                ImportOutcome::Duplicate { .. }
            ),
            "Repeated candidate object in retained journal"
        );
    }
    ensure!(
        &record.tip == replay.head.id(),
        "Journal saved head differs from its verified replay"
    );
    Ok(replay)
}

fn absolute(path: &Path) -> Result<PathBuf> {
    crate::peer_private_file::reject_raw_dot_segments(path)?;
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    crate::peer_private_file::reject_raw_dot_segments(&path)?;
    ensure!(
        path.components().all(|part| matches!(
            part,
            Component::RootDir | Component::Prefix(_) | Component::Normal(_)
        )),
        "Journal paths must not use dot or parent aliases"
    );
    Ok(path)
}
fn directory_path(path: &Path, private: bool) -> Result<fs::Metadata> {
    let components: Vec<_> = path.components().collect();
    #[cfg(unix)]
    let count = components.len();
    let mut traversed = PathBuf::new();
    let mut last = None;
    for (index, component) in components.into_iter().enumerate() {
        #[cfg(not(unix))]
        let _ = index;
        traversed.push(component);
        let metadata = fs::symlink_metadata(&traversed)?;
        ensure!(
            metadata.is_dir() && !metadata.file_type().is_symlink(),
            "Journal directory path must not contain symlinks"
        );
        #[cfg(unix)]
        if index + 1 < count || !private {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                (metadata.uid() == 0 || metadata.uid() == unsafe { libc::geteuid() })
                    && (metadata.mode() & 0o022 == 0
                        || (metadata.uid() == 0 && metadata.mode() & 0o1000 != 0)),
                "Journal directory ancestors must be controlled or root-owned sticky directories"
            );
        }
        last = Some(metadata);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // The final component observation also supplies private policy and the
        // caller's held-inode check. No observation survives this guard or any
        // clock/application callback; pathname operations are still not atomic.
        let metadata = last.context("Journal directory path must not be empty")?;
        if private {
            ensure!(
                metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o7777 == 0o700,
                "Journal directory must be private and owned by the current user"
            );
        }
        Ok(metadata)
    }
    #[cfg(not(unix))]
    {
        let _ = (private, last);
        anyhow::bail!("Governance journal requires a Unix filesystem with private permissions and stable lock identity");
    }
}
fn private_metadata(metadata: &fs::Metadata) -> Result<()> {
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "Journal entries must be regular files without symlinks"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o600
                && metadata.nlink() == 1,
            "Journal entries must be private, owned mode-0600 regular files without hardlink aliases"
        );
    }
    Ok(())
}
fn private_file(path: &Path, create: bool) -> Result<File> {
    if !create {
        private_metadata(&fs::symlink_metadata(path)?)?;
    }
    let mut options = OpenOptions::new();
    options.read(true).write(create).create_new(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    private_metadata(&file.metadata()?)?;
    #[cfg(unix)]
    crate::peer_private_file::require_no_extended_acl(&file)?;
    Ok(file)
}
fn directory_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    ensure!(file.metadata()?.is_dir(), "A journal directory is required");
    Ok(file)
}
fn same_file(held: &File, metadata: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let held = held.metadata()?;
        ensure!(
            held.dev() == metadata.dev() && held.ino() == metadata.ino(),
            "Journal directory or process lock was replaced"
        );
    }
    #[cfg(not(unix))]
    {
        let _ = (held, metadata);
    }
    Ok(())
}
#[cfg(unix)]
fn file_identity(metadata: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}
fn entries_matching(directory: &Path, expected: &BTreeSet<std::ffi::OsString>) -> Result<()> {
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        private_metadata(&fs::symlink_metadata(entry.path())?)?;
        ensure!(names.insert(entry.file_name()), "Repeated journal entry");
        ensure!(
            names.len() <= expected.len(),
            "Partial or unexpected journal entries; explicit restoration is required"
        );
    }
    ensure!(
        &names == expected,
        "Incomplete journal; explicit restoration is required"
    );
    Ok(())
}
fn entries(directory: &Path) -> Result<()> {
    entries_matching(directory, &BTreeSet::from([PROCESS.into(), JOURNAL.into()]))
}
#[cfg(unix)]
fn is_orphaned_commit_temp_name(name: &std::ffi::OsStr) -> bool {
    let Some(text) = name.to_str() else {
        return false;
    };
    let Some(inner) = text
        .strip_prefix(COMMIT_TEMP_PREFIX)
        .and_then(|rest| rest.strip_suffix(COMMIT_TEMP_SUFFIX))
    else {
        return false;
    };
    (1..=128).contains(&inner.len())
        && inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
#[cfg(unix)]
fn verify_private_temp_child_at(dir_fd: &File, c_name: &std::ffi::CString) -> Result<()> {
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
        "Orphaned journal commit temp file was replaced during verification"
    );
    private_metadata(&file.metadata()?)?;
    crate::peer_private_file::require_no_extended_acl(&file)?;
    Ok(())
}
fn read_record(directory: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut file = private_file(&directory.join(JOURNAL), false)?;
    ensure!(
        file.metadata()?.len() <= limit,
        "Encrypted journal exceeds byte cap"
    );
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "Encrypted journal grew past byte cap"
    );
    private_metadata(&file.metadata()?)?;
    #[cfg(unix)]
    crate::peer_private_file::require_no_extended_acl(&file)?;
    Ok(bytes)
}
fn aad(room: &str, pin: &Digest) -> String {
    format!("{room}:{PURPOSE}:{}", pin.as_str())
}
fn encrypt(record: &Record, key: &[u8], limits: JournalLimits) -> Result<Vec<u8>> {
    let plaintext = Zeroizing::new(serde_json::to_vec(record)?);
    let overhead = MAGIC.len() + NONCE_BYTES + TAG_BYTES;
    ensure!(
        plaintext.len() as u64 <= limits.max_bytes.saturating_sub(overhead as u64),
        "Encrypted journal exceeds byte cap"
    );
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("Invalid journal encryption key"))?;
    let mut nonce = [0; NONCE_BYTES];
    getrandom::fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("Cannot generate journal encryption nonce"))?;
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &plaintext,
                aad: aad(&record.room, &record.genesis).as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("Journal encryption failed"))?;
    let mut result = Vec::with_capacity(overhead + plaintext.len());
    result.extend(MAGIC);
    result.extend(nonce);
    result.extend(ciphertext);
    Ok(result)
}
fn decrypt(
    raw: &[u8],
    key: &[u8],
    room: &str,
    pin: &Digest,
    limits: JournalLimits,
) -> Result<Record> {
    ensure!(
        raw.len() as u64 <= limits.max_bytes && raw.len() >= MAGIC.len() + NONCE_BYTES + TAG_BYTES,
        "Encrypted journal has invalid length or exceeds byte cap"
    );
    ensure!(
        raw.starts_with(MAGIC),
        "Unsupported encrypted journal format"
    );
    let nonce = <[u8; NONCE_BYTES]>::try_from(&raw[MAGIC.len()..MAGIC.len() + NONCE_BYTES])?;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("Invalid journal encryption key"))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &raw[MAGIC.len() + NONCE_BYTES..],
                    aad: aad(room, pin).as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("Journal authentication failed"))?,
    );
    Ok(serde_json::from_slice(&plaintext)?)
}

struct LockedJournalRecord {
    directory: PathBuf,
    held_directory: File,
    process: crate::peer_process_lock::ProcessLock,
    #[cfg(unix)]
    journal_identity: (u64, u64),
    key: Zeroizing<[u8; 32]>,
    record: Record,
    replay: Replay,
    fingerprint: Digest,
}
impl LockedJournalRecord {
    fn verify_unchanged(&self, limits: JournalLimits) -> Result<()> {
        let directory = directory_path(&self.directory, true)?;
        same_file(&self.held_directory, &directory)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&self.held_directory)?;
        let process = fs::symlink_metadata(self.directory.join(PROCESS))?;
        private_metadata(&process)?;
        ensure!(process.len() == 0, "Corrupt governance process lock");
        same_file(&self.process, &process)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&self.process)?;
        entries(&self.directory)?;
        #[cfg(unix)]
        {
            let journal_meta = fs::symlink_metadata(self.directory.join(JOURNAL))?;
            private_metadata(&journal_meta)?;
            ensure!(
                file_identity(&journal_meta) == self.journal_identity,
                "Governance journal identity changed; explicit reopen/restoration is required"
            );
        }
        let raw = read_record(&self.directory, limits.max_bytes)?;
        ensure!(
            Digest::hash(&raw) == self.fingerprint,
            "Governance journal bytes changed; explicit reopen/restoration is required"
        );
        Ok(())
    }
}
fn read_and_replay_locked(
    directory: &Path,
    root: &[u8],
    genesis: &PinnedGenesis,
    pin: &Digest,
    limits: JournalLimits,
) -> Result<LockedJournalRecord> {
    ensure!(root.len() == 32, "Expected a 32-byte private room root");
    genesis.verify(pin)?;
    let key = crypto::derive(root, genesis.genesis.room.as_bytes(), KEY_DOMAIN)?;
    let directory = absolute(directory)?;
    directory_path(&directory, true)?;
    let held_directory = directory_file(&directory)?;
    #[cfg(unix)]
    crate::peer_private_file::require_no_extended_acl(&held_directory)?;
    let process = private_file(&directory.join(PROCESS), false)?;
    ensure!(
        process.metadata()?.len() == 0,
        "Corrupt governance process lock"
    );
    let process = crate::peer_process_lock::ProcessLock::acquire(process)
        .map_err(|_| anyhow::anyhow!("Another process owns this governance journal"))?;
    entries(&directory)?;
    #[cfg(unix)]
    let journal_identity = file_identity(&fs::symlink_metadata(directory.join(JOURNAL))?);
    let raw = read_record(&directory, limits.max_bytes)?;
    let fingerprint = Digest::hash(&raw);
    let record = decrypt(&raw, &*key, &genesis.genesis.room, pin, limits)?;
    let replay = replay_record(&record, genesis, pin, limits)?;
    Ok(LockedJournalRecord {
        directory,
        held_directory,
        process,
        #[cfg(unix)]
        journal_identity,
        key,
        record,
        replay,
        fingerprint,
    })
}

/// An exclusive local evidence store. It holds no governor signing key and
/// never calls approval/possession signing or the separate durable VoteLocks.
pub struct GovernanceJournal {
    directory: PathBuf,
    held_directory: File,
    process: crate::peer_process_lock::ProcessLock,
    #[cfg(unix)]
    journal_identity: Option<(u64, u64)>,
    genesis: PinnedGenesis,
    pin: Digest,
    key: Zeroizing<[u8; 32]>,
    record: Record,
    replay: Replay,
    fingerprint: Digest,
    limits: JournalLimits,
    write_max_bytes: Option<u64>,
    failed: bool,
}
impl GovernanceJournal {
    /// Limit future encrypted records without changing retained-history reads.
    /// One logical record is bounded, not total disk allocation: atomic commits
    /// hold both the old record and a separately bounded temporary replacement.
    /// A verified fork that cannot fit still requires a durable overflow freeze;
    /// if even that minimal record exceeds this cap, local authority fails closed
    /// until explicit reopen/recovery. No persistent freeze is claimed then.
    pub fn set_write_byte_limit(&mut self, bytes: u64) -> Result<()> {
        ensure!(
            (1..=self.limits.max_bytes).contains(&bytes),
            "Journal write byte limit must only reduce its existing byte cap"
        );
        self.write_max_bytes = Some(bytes);
        Ok(())
    }
    fn check_write_byte_limit(&self, bytes: &[u8]) -> Result<()> {
        ensure!(
            bytes.len() as u64 <= self.write_max_bytes.unwrap_or(self.limits.max_bytes),
            "Encrypted journal exceeds configured write byte limit"
        );
        Ok(())
    }
    /// Explicit fresh creation. Even an empty existing directory is rejected;
    /// partial creation is retained as an error requiring explicit restoration.
    pub fn create(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        pin: &Digest,
        floor: &CheckpointFloor,
        certificates: &[Certificate],
    ) -> Result<Self> {
        Self::create_with_limits(
            directory,
            root,
            genesis,
            pin,
            floor,
            certificates,
            JournalLimits::default(),
        )
    }
    pub fn create_with_limits(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        pin: &Digest,
        floor: &CheckpointFloor,
        certificates: &[Certificate],
        limits: JournalLimits,
    ) -> Result<Self> {
        Self::create_checked(
            directory,
            root,
            genesis,
            pin,
            None,
            floor,
            certificates,
            limits,
            &mut |_| Ok(()),
        )
    }

    /// Explicit fresh creation anchored on a verified `JournalCheckpointSnapshot`.
    /// Requires `floor.epoch >= snapshot.quorum_floor_epoch` and exact verification
    /// of the snapshot plus any trailing certificates chaining off `snapshot.anchor_checkpoint`.
    pub fn create_from_snapshot(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        pin: &Digest,
        snapshot: &JournalCheckpointSnapshot,
        floor: &CheckpointFloor,
        certificates: &[Certificate],
    ) -> Result<Self> {
        Self::create_from_snapshot_with_limits(
            directory,
            root,
            genesis,
            pin,
            snapshot,
            floor,
            certificates,
            JournalLimits::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_from_snapshot_with_limits(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        pin: &Digest,
        snapshot: &JournalCheckpointSnapshot,
        floor: &CheckpointFloor,
        certificates: &[Certificate],
        limits: JournalLimits,
    ) -> Result<Self> {
        Self::create_checked(
            directory,
            root,
            genesis,
            pin,
            Some(snapshot),
            floor,
            certificates,
            limits,
            &mut |_| Ok(()),
        )
    }

    /// Explicit fault-injection test hook for `GovernanceJournal::create_with_limits`.
    /// Production callers must use `create` or `create_with_limits`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_with_commit_fault_for_testing(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        pin: &Digest,
        floor: &CheckpointFloor,
        certificates: &[Certificate],
        limits: JournalLimits,
        at: &mut impl FnMut(GovernanceCommitPoint) -> Result<()>,
    ) -> Result<Self> {
        Self::create_checked(
            directory,
            root,
            genesis,
            pin,
            None,
            floor,
            certificates,
            limits,
            at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_checked(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        pin: &Digest,
        compacted_anchor: Option<&JournalCheckpointSnapshot>,
        floor: &CheckpointFloor,
        certificates: &[Certificate],
        limits: JournalLimits,
        at: &mut impl FnMut(GovernanceCommitPoint) -> Result<()>,
    ) -> Result<Self> {
        ensure!(root.len() == 32, "Expected a 32-byte private room root");
        ensure!(
            certificates.len() <= limits.max_objects,
            "Journal certificate object cap exceeded"
        );
        let mut replay = match compacted_anchor {
            Some(snapshot) => Replay::bootstrap_from_snapshot(genesis, pin, snapshot)?,
            None => Replay::bootstrap(genesis, pin)?,
        };
        for certificate in certificates {
            ensure!(
                !matches!(
                    replay.add(genesis, certificate)?,
                    ImportOutcome::Duplicate { .. }
                ),
                "Repeated candidate object in bootstrap journal"
            );
        }
        if compacted_anchor.is_some_and(|snapshot| floor.epoch < snapshot.quorum_floor_epoch) {
            return Err(FloorMismatchError {
                floor_epoch: floor.epoch,
                floor_checkpoint: floor.checkpoint.clone(),
                observed_epoch: replay.head.epoch(),
                observed_checkpoint: replay.head.id().clone(),
            }
            .into());
        }
        replay.floor(floor)?;
        let record = Record {
            version: VERSION,
            genesis: pin.clone(),
            room: genesis.genesis.room.clone(),
            tip: replay.head.id().clone(),
            evidence_overflowed: false,
            compacted_anchor: compacted_anchor.cloned(),
            certificates: certificates.to_vec(),
        };
        let key = crypto::derive(root, record.room.as_bytes(), KEY_DOMAIN)?;
        // Validate all size/authentication/floor conditions before creating files.
        let raw = encrypt(&record, &*key, limits)?;
        let directory = absolute(directory)?;
        let parent = directory
            .parent()
            .context("Journal directory parent required")?;
        directory_path(parent, false)?;
        let held_parent = directory_file(parent)?;
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&directory)
            .context("Fresh journal requires a new absent directory")?;
        // The new directory's name is an entry in its parent. Syncing only the
        // new directory would not durably commit that name across power loss.
        held_parent.sync_all()?;
        directory_path(&directory, true)?;
        let held_directory = directory_file(&directory)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&held_directory)?;
        let process = private_file(&directory.join(PROCESS), true)?;
        let process = crate::peer_process_lock::ProcessLock::acquire(process)
            .map_err(|_| anyhow::anyhow!("Another process owns this governance journal"))?;
        process.sync_all()?;
        held_directory.sync_all()?;
        let mut journal = Self {
            directory,
            held_directory,
            process,
            #[cfg(unix)]
            journal_identity: None,
            genesis: genesis.clone(),
            pin: pin.clone(),
            key,
            record,
            replay,
            fingerprint: Digest::hash(&raw),
            limits,
            write_max_bytes: None,
            failed: false,
        };
        journal.write_atomic_checked(&raw, true, at)?;
        journal.check_disk()?;
        Ok(journal)
    }
    /// Reopen retained state only. Missing/deleted/partial stores cannot silently
    /// initialize, and valid old backups must still meet the external floor.
    pub fn open(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        pin: &Digest,
        floor: &CheckpointFloor,
    ) -> Result<Self> {
        Self::open_with_limits(
            directory,
            root,
            genesis,
            pin,
            floor,
            JournalLimits::default(),
        )
    }
    pub fn open_with_limits(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        pin: &Digest,
        floor: &CheckpointFloor,
        limits: JournalLimits,
    ) -> Result<Self> {
        let locked = read_and_replay_locked(directory, root, genesis, pin, limits)?;
        if locked
            .record
            .compacted_anchor
            .as_ref()
            .is_some_and(|snapshot| floor.epoch < snapshot.quorum_floor_epoch)
        {
            return Err(FloorMismatchError {
                floor_epoch: floor.epoch,
                floor_checkpoint: floor.checkpoint.clone(),
                observed_epoch: locked.replay.head.epoch(),
                observed_checkpoint: locked.replay.head.id().clone(),
            }
            .into());
        }
        locked.replay.floor(floor)?;
        let journal = Self {
            directory: locked.directory,
            held_directory: locked.held_directory,
            process: locked.process,
            #[cfg(unix)]
            journal_identity: Some(locked.journal_identity),
            genesis: genesis.clone(),
            pin: pin.clone(),
            key: locked.key,
            record: locked.record,
            replay: locked.replay,
            fingerprint: locked.fingerprint,
            limits,
            write_max_bytes: None,
            failed: false,
        };
        journal.check_disk()?;
        Ok(journal)
    }

    /// Explicitly recover from an interrupted commit (`SIGKILL` before rename)
    /// under exclusive process lock.
    ///
    /// Normal `open()` remains strictly fail-closed when `.commit-*.tmp` stage
    /// files exist. This method first authenticates, decrypts, replays, and
    /// floor-checks the primary `journal.bin`, verifies that every extra entry
    /// is an unaliased mode-0600 `.commit-*.tmp` regular file owned by the
    /// current user, unlinks those verified stage files via `unlinkat`, and
    /// fsyncs the directory. Fails closed without deleting any file on any error.
    pub fn recover_orphaned_temps(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        pin: &Digest,
        floor: &CheckpointFloor,
    ) -> Result<JournalRecoveryReceipt> {
        Self::recover_orphaned_temps_with_limits(
            directory,
            root,
            genesis,
            pin,
            floor,
            JournalLimits::default(),
        )
    }

    pub fn recover_orphaned_temps_with_limits(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        pin: &Digest,
        floor: &CheckpointFloor,
        limits: JournalLimits,
    ) -> Result<JournalRecoveryReceipt> {
        #[cfg(not(unix))]
        {
            let _ = (directory, root, genesis, pin, floor, limits);
            anyhow::bail!("Governance journal requires a Unix filesystem with private permissions and stable lock identity")
        }
        #[cfg(unix)]
        {
            use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
            ensure!(root.len() == 32, "Expected a 32-byte private room root");
            genesis.verify(pin)?;
            let key = crypto::derive(root, genesis.genesis.room.as_bytes(), KEY_DOMAIN)?;
            let directory = absolute(directory)?;
            let dir_meta = directory_path(&directory, true)?;
            let held_directory = directory_file(&directory)?;
            same_file(&held_directory, &dir_meta)?;
            crate::peer_private_file::require_no_extended_acl(&held_directory)?;

            let process = private_file(&directory.join(PROCESS), false)?;
            ensure!(
                process.metadata()?.len() == 0,
                "Corrupt governance process lock"
            );
            let process = crate::peer_process_lock::ProcessLock::acquire(process)
                .map_err(|_| anyhow::anyhow!("Another process owns this governance journal"))?;

            // Inventory all entries and ensure only process.lock, journal.bin, and
            // verified private .commit-*.tmp stage files are present.
            let mut saw_process = false;
            let mut saw_journal = false;
            let mut orphan_temps: Vec<(String, std::ffi::CString)> = Vec::new();
            for entry in fs::read_dir(&directory)? {
                let entry = entry?;
                let name = entry.file_name();
                if name == std::ffi::OsStr::new(PROCESS) {
                    saw_process = true;
                    continue;
                }
                if name == std::ffi::OsStr::new(JOURNAL) {
                    saw_journal = true;
                    continue;
                }
                ensure!(
                    is_orphaned_commit_temp_name(&name),
                    "Unexpected non-commit entry in governance journal; explicit restoration is required"
                );
                ensure!(
                    orphan_temps.len() < MAX_ORPHANED_TEMP_FILES,
                    "Governance journal contains too many orphaned commit temp files"
                );
                let c_name = std::ffi::CString::new(name.as_bytes())
                    .context("Orphaned journal temp filename contains interior NUL")?;
                verify_private_temp_child_at(&held_directory, &c_name)?;
                let name_str = name
                    .to_str()
                    .context("Orphaned journal temp filename must be valid UTF-8")?
                    .to_owned();
                orphan_temps.push((name_str, c_name));
            }
            ensure!(
                saw_process && saw_journal,
                "Incomplete governance journal; explicit restoration is required"
            );

            // Authenticate, decrypt, replay, and floor-check journal.bin BEFORE
            // unlinking any orphaned stage file.
            let raw = read_record(&directory, limits.max_bytes)?;
            let fingerprint = Digest::hash(&raw);
            let record = decrypt(&raw, &*key, &genesis.genesis.room, pin, limits)?;
            let replay = replay_record(&record, genesis, pin, limits)?;
            if record
                .compacted_anchor
                .as_ref()
                .is_some_and(|snapshot| floor.epoch < snapshot.quorum_floor_epoch)
            {
                return Err(FloorMismatchError {
                    floor_epoch: floor.epoch,
                    floor_checkpoint: floor.checkpoint.clone(),
                    observed_epoch: replay.head.epoch(),
                    observed_checkpoint: replay.head.id().clone(),
                }
                .into());
            }
            replay.floor(floor)?;

            // Re-verify held directory and process lock before unlinking.
            same_file(&held_directory, &directory_path(&directory, true)?)?;
            let proc_meta = fs::symlink_metadata(directory.join(PROCESS))?;
            private_metadata(&proc_meta)?;
            same_file(&process, &proc_meta)?;

            orphan_temps.sort_by(|left, right| left.0.cmp(&right.0));
            let mut removed_temp_files = Vec::with_capacity(orphan_temps.len());
            for (name_str, c_name) in orphan_temps {
                verify_private_temp_child_at(&held_directory, &c_name)?;
                // SAFETY: `held_directory` and `c_name` are live and verified to refer to a private regular temp file.
                if unsafe { libc::unlinkat(held_directory.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                removed_temp_files.push(name_str);
            }
            if !removed_temp_files.is_empty() {
                held_directory.sync_all()?;
            }

            entries(&directory)?;
            let after_raw = read_record(&directory, limits.max_bytes)?;
            ensure!(
                Digest::hash(&after_raw) == fingerprint,
                "Governance journal bytes changed during orphaned temp recovery"
            );

            Ok(JournalRecoveryReceipt {
                removed_temp_files,
                verified_epoch: replay.head.epoch(),
                verified_checkpoint: replay.head.id().clone(),
                encrypted_record_sha256: fingerprint,
            })
        }
    }

    /// Cold-start read-only observation of a local encrypted journal against an
    /// independently pinned `SharedRecoveryFloor`.
    ///
    /// An intact, authenticated journal that fails the floor check emits a signed
    /// `ObserverColdState::RollbackOrBranchRefused` without mutating disk.
    /// Corruption, wrong keys, symlinks, hardlinks, permission violations, active
    /// locks, omitted required floor bounds, or invalid pins fail hard with `Err`.
    pub fn cold_observe_against_floor(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        floor: &SharedRecoveryFloor,
        recovery_challenge: Digest,
        observer_key: &SigningKey,
    ) -> Result<SignedObserverObservation> {
        Self::cold_observe_against_floor_with_bounds(
            directory,
            root,
            genesis,
            floor,
            recovery_challenge,
            ObservedLocalBounds::default(),
            observer_key,
        )
    }

    /// Cold-start read-only observation of a local encrypted journal against an
    /// independently pinned `SharedRecoveryFloor` and locally observed clock and
    /// replay-generation bounds.
    ///
    /// Emits a signed `ObserverColdState::RollbackOrBranchRefused` without
    /// mutating disk when the intact journal fails the checkpoint floor OR when
    /// observed local bounds are strictly below the floor's bounds. Returns `Err`
    /// if the floor requires bounds that are omitted.
    pub fn cold_observe_against_floor_with_bounds(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        floor: &SharedRecoveryFloor,
        recovery_challenge: Digest,
        observed_bounds: ObservedLocalBounds,
        observer_key: &SigningKey,
    ) -> Result<SignedObserverObservation> {
        Self::cold_observe_against_floor_with_limits(
            directory,
            root,
            genesis,
            floor,
            recovery_challenge,
            observed_bounds,
            observer_key,
            JournalLimits::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cold_observe_against_floor_with_limits(
        directory: &Path,
        root: &[u8],
        genesis: &PinnedGenesis,
        floor: &SharedRecoveryFloor,
        recovery_challenge: Digest,
        observed_bounds: ObservedLocalBounds,
        observer_key: &SigningKey,
        limits: JournalLimits,
    ) -> Result<SignedObserverObservation> {
        floor.id()?;
        let genesis_checkpoint = genesis.verify(&floor.genesis_pin)?;
        ensure!(
            genesis.genesis.room == floor.room,
            "Genesis room does not match shared recovery floor"
        );
        if floor.floor_epoch == 0 {
            floor.validate(&genesis_checkpoint)?;
        }
        let observer = PublicKey::from_signing_key(observer_key);
        ensure!(
            floor.required_observers.contains(&observer),
            "Signing key is not an authorized observer for this shared recovery floor"
        );
        if floor.minimum_clock_ms.is_some() {
            ensure!(
                observed_bounds.clock_ms.is_some(),
                "Shared recovery floor requires observed local clock_ms bound"
            );
        }
        if floor.minimum_replay_generation.is_some() {
            ensure!(
                observed_bounds.replay_generation.is_some(),
                "Shared recovery floor requires observed local replay_generation bound"
            );
        }
        let locked = read_and_replay_locked(directory, root, genesis, &floor.genesis_pin, limits)?;
        locked.verify_unchanged(limits)?;

        let clock_regressed = matches!(
            (floor.minimum_clock_ms, observed_bounds.clock_ms),
            (Some(min_ms), Some(obs_ms)) if obs_ms < min_ms
        );
        let replay_generation_regressed = matches!(
            (
                floor.minimum_replay_generation,
                observed_bounds.replay_generation,
            ),
            (Some(min_gen), Some(obs_gen)) if obs_gen < min_gen
        );

        let checkpoint_floor = floor.checkpoint_floor();
        let state = match locked.replay.floor(&checkpoint_floor) {
            Err(error) if error.is::<FloorMismatchError>() => {
                ObserverColdState::RollbackOrBranchRefused {
                    observed_encrypted_record_sha256: locked.fingerprint.clone(),
                    floor_epoch: floor.floor_epoch,
                    floor_checkpoint: floor.floor_checkpoint.clone(),
                }
            }
            Err(error) => return Err(error),
            Ok(()) => {
                let floor_checkpoint = locked
                    .replay
                    .known
                    .get(&floor.floor_checkpoint)
                    .context("Verified floor checkpoint missing from journal replay")?;
                floor.validate(floor_checkpoint)?;
                if clock_regressed || replay_generation_regressed {
                    ObserverColdState::RollbackOrBranchRefused {
                        observed_encrypted_record_sha256: locked.fingerprint.clone(),
                        floor_epoch: floor.floor_epoch,
                        floor_checkpoint: floor.floor_checkpoint.clone(),
                    }
                } else {
                    let frozen = locked.replay.frozen || locked.record.evidence_overflowed;
                    let conflicts = locked.replay.conflicts();
                    let view = JournalView {
                        epoch: locked.replay.head.epoch(),
                        checkpoint: locked.replay.head.id().clone(),
                        frozen,
                        certificates: locked.record.certificates.len(),
                        conflicts: conflicts.clone(),
                        write_failed: false,
                        evidence_overflowed: locked.record.evidence_overflowed,
                    };
                    if frozen {
                        ObserverColdState::Frozen {
                            view,
                            encrypted_record_sha256: locked.fingerprint.clone(),
                            conflicts,
                            evidence_overflowed: locked.record.evidence_overflowed,
                            conflict_certificates: locked.record.certificates.clone(),
                            observed_clock_ms: observed_bounds.clock_ms,
                            observed_replay_generation: observed_bounds.replay_generation,
                        }
                    } else {
                        ObserverColdState::Healthy {
                            view,
                            encrypted_record_sha256: locked.fingerprint.clone(),
                            head_certificates: locked.record.certificates.clone(),
                            observed_clock_ms: observed_bounds.clock_ms,
                            observed_replay_generation: observed_bounds.replay_generation,
                        }
                    }
                }
            }
        };
        let observation = SignedObserverObservation::sign(
            floor,
            genesis,
            recovery_challenge,
            state,
            observer_key,
        )?;
        locked.verify_unchanged(limits)?;
        Ok(observation)
    }
    #[cfg(unix)]
    pub(crate) fn require_original_lock(
        &self,
        expected: &crate::peer_private_file::PrivateFileIdentity,
    ) -> Result<()> {
        use crate::peer_private_file::PrivateFileIdentity;

        self.identity()?;
        ensure!(
            PrivateFileIdentity::from_files(&self.process, &self.held_directory)? == *expected,
            "Governance journal differs from the selected original lock and directory"
        );
        self.identity()
    }

    fn identity(&self) -> Result<()> {
        let directory = directory_path(&self.directory, true)?;
        same_file(&self.held_directory, &directory)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&self.held_directory)?;
        let process = fs::symlink_metadata(self.directory.join(PROCESS))?;
        private_metadata(&process)?;
        ensure!(process.len() == 0, "Corrupt governance process lock");
        same_file(&self.process, &process)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&self.process)?;
        Ok(())
    }
    fn check_disk(&self) -> Result<()> {
        self.identity()?;
        entries(&self.directory)?;
        #[cfg(unix)]
        if let Some(expected_id) = self.journal_identity {
            let journal_meta = fs::symlink_metadata(self.directory.join(JOURNAL))?;
            private_metadata(&journal_meta)?;
            ensure!(
                file_identity(&journal_meta) == expected_id,
                "Governance journal identity changed; explicit reopen/restoration is required"
            );
        }
        let raw = read_record(&self.directory, self.limits.max_bytes)?;
        ensure!(
            Digest::hash(&raw) == self.fingerprint,
            "Governance journal bytes changed; explicit reopen/restoration is required"
        );
        Ok(())
    }
    fn write_atomic_checked(
        &mut self,
        bytes: &[u8],
        creating: bool,
        at: &mut impl FnMut(GovernanceCommitPoint) -> Result<()>,
    ) -> Result<()> {
        // Ordinary capacity rejection precedes temp creation and poisoning.
        self.check_write_byte_limit(bytes)?;
        if let Err(error) = self.identity() {
            self.failed = true;
            return Err(error);
        }
        let temporary = self.directory.join(format!(".commit-{}.tmp", crate::id()));
        // Never silently delete an interrupted temporary file. Its presence on
        // reopen makes partial writes an explicit restoration error.
        let result = (|| -> Result<()> {
            at(GovernanceCommitPoint::BeforeTempWrite)?;
            let mut file = private_file(&temporary, true)?;
            file.write_all(bytes)?;
            at(GovernanceCommitPoint::AfterTempWriteBeforeSync)?;
            file.sync_all()?;
            at(GovernanceCommitPoint::AfterTempSyncBeforeRename)?;
            self.identity()?;
            let temp_meta = fs::symlink_metadata(&temporary)?;
            private_metadata(&temp_meta)?;
            same_file(&file, &temp_meta)?;
            #[cfg(unix)]
            crate::peer_private_file::require_no_extended_acl(&file)?;
            let temp_name = temporary
                .file_name()
                .context("Temporary journal filename required")?
                .to_os_string();
            if creating {
                entries_matching(
                    &self.directory,
                    &BTreeSet::from([PROCESS.into(), temp_name]),
                )?;
            } else {
                entries_matching(
                    &self.directory,
                    &BTreeSet::from([PROCESS.into(), JOURNAL.into(), temp_name]),
                )?;
                let journal_meta = fs::symlink_metadata(self.directory.join(JOURNAL))?;
                private_metadata(&journal_meta)?;
                #[cfg(unix)]
                if let Some(expected_id) = self.journal_identity {
                    ensure!(
                        file_identity(&journal_meta) == expected_id,
                        "Governance journal was replaced before commit; explicit reopen/restoration is required"
                    );
                }
                ensure!(
                    Digest::hash(read_record(&self.directory, self.limits.max_bytes)?)
                        == self.fingerprint,
                    "Governance journal bytes changed before commit; explicit reopen/restoration is required"
                );
            }
            fs::rename(&temporary, self.directory.join(JOURNAL))?;
            at(GovernanceCommitPoint::AfterRenameBeforeParentSync)?;
            self.held_directory.sync_all()?;
            self.identity()?;
            entries(&self.directory)?;
            ensure!(
                Digest::hash(read_record(&self.directory, self.limits.max_bytes)?)
                    == Digest::hash(bytes),
                "Committed governance journal changed before exposure"
            );
            #[cfg(unix)]
            {
                let committed_meta = fs::symlink_metadata(self.directory.join(JOURNAL))?;
                private_metadata(&committed_meta)?;
                self.journal_identity = Some(file_identity(&committed_meta));
            }
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    /// Publish sensitive authority only while the journal is healthy, unchanged
    /// on disk, and has no distinct certified successors for any known parent.
    pub fn checkpoint(&self) -> Result<&Checkpoint> {
        ensure!(
            !self.failed,
            "Governance journal commit failed; explicit reopen is required"
        );
        self.check_disk()?;
        ensure!(
            !self.record.evidence_overflowed,
            "Governance journal is frozen: verified fork evidence exceeded retention capacity"
        );
        ensure!(
            !self.replay.frozen,
            "Governance journal is frozen by conflicting certified successors"
        );
        Ok(&self.replay.head)
    }

    /// Independently pinned parent of the actual healthy head.
    pub(crate) fn current_parent(&self, selected_parent: &Digest) -> Result<&Checkpoint> {
        let head = self.checkpoint()?;
        let epoch = head.epoch().checked_sub(1).context("Head has no parent")?;
        ensure!(
            self.replay.accepted.get(&epoch) == Some(selected_parent),
            "Different selected current parent"
        );
        self.replay
            .known
            .get(selected_parent)
            .context("Current parent absent")
    }

    /// Inspect the current checkpoint and an exact ancestor on its accepted chain.
    #[cfg(unix)]
    pub(crate) fn with_accepted_checkpoint<T>(
        &self,
        id: &Digest,
        inspect: impl FnOnce(&Checkpoint, &Checkpoint) -> Result<T>,
    ) -> Result<T> {
        let current = self.checkpoint()?;
        let selected = self
            .replay
            .known
            .get(id)
            .filter(|checkpoint| self.replay.accepted.get(&checkpoint.epoch()) == Some(id))
            .context("Selected checkpoint is absent from the accepted journal chain")?;
        inspect(current, selected)
    }

    /// Guarded audit metadata. Unlike `checkpoint()`, this permits a frozen
    /// saved head for display; it never returns usable Checkpoint authority.
    pub fn audit(&self) -> Result<JournalView> {
        ensure!(
            !self.failed,
            "Governance journal commit failed; explicit reopen is required"
        );
        self.check_disk()?;
        Ok(self.view())
    }
    /// Observe the saved view and the exact local encrypted-record digest under
    /// the existing audit guard. A frozen saved head remains available for audit.
    pub fn audit_with_evidence(&self) -> Result<JournalEvidenceAudit> {
        let view = self.audit()?;
        Ok(JournalEvidenceAudit {
            view,
            encrypted_record_sha256: self.fingerprint.clone(),
        })
    }

    /// Cached audit data only; it intentionally does not perform blocking I/O.
    pub fn view(&self) -> JournalView {
        JournalView {
            epoch: self.replay.head.epoch(),
            checkpoint: self.replay.head.id().clone(),
            frozen: self.is_frozen(),
            certificates: self.record.certificates.len(),
            conflicts: self.replay.conflicts(),
            write_failed: self.failed,
            evidence_overflowed: self.record.evidence_overflowed,
        }
    }
    pub fn certificates(&self) -> &[Certificate] {
        &self.record.certificates
    }
    pub fn compacted_anchor(&self) -> Option<&JournalCheckpointSnapshot> {
        self.record.compacted_anchor.as_ref()
    }
    pub fn archived_certificate_count(&self) -> u64 {
        self.record
            .compacted_anchor
            .as_ref()
            .map_or(0, |snapshot| snapshot.archived_certificate_count)
    }
    pub fn total_certificate_count(&self) -> u64 {
        self.archived_certificate_count()
            .saturating_add(self.record.certificates.len() as u64)
    }
    pub fn conflicts(&self) -> Vec<ConflictEvidence> {
        self.replay.conflicts()
    }
    pub fn is_frozen(&self) -> bool {
        self.replay.frozen || self.record.evidence_overflowed
    }
    pub fn genesis_pin(&self) -> &Digest {
        &self.pin
    }
    pub fn accepted_checkpoint_at(&self, epoch: u64) -> Option<&Digest> {
        self.replay.accepted.get(&epoch)
    }

    /// Compact a verified contiguous prefix of retained certificates into a
    /// hash-chained `JournalCheckpointSnapshot` anchor, retaining the trailing
    /// `keep_tail` certificates so the journal can advance indefinitely past
    /// `MAX_CERTIFICATES` without unbounded storage growth.
    ///
    /// Fails closed if the journal is poisoned, frozen, evidence-overflowed, or
    /// if `keep_tail >= self.certificates().len()`. After compaction, operators
    /// must pin their external anti-rollback `CheckpointFloor` at or above
    /// `receipt.anchor_floor` (`snapshot.quorum_floor_epoch`).
    pub fn compact_prefix(&mut self, keep_tail: usize) -> Result<JournalCompactionReceipt> {
        self.compact_prefix_checked(keep_tail, &mut |_| Ok(()))
    }

    /// Explicit fault-injection test hook for `GovernanceJournal::compact_prefix`.
    /// Production callers must use `compact_prefix`.
    pub fn compact_prefix_with_commit_fault_for_testing(
        &mut self,
        keep_tail: usize,
        at: &mut impl FnMut(GovernanceCommitPoint) -> Result<()>,
    ) -> Result<JournalCompactionReceipt> {
        self.compact_prefix_checked(keep_tail, at)
    }

    fn compact_prefix_checked(
        &mut self,
        keep_tail: usize,
        at: &mut impl FnMut(GovernanceCommitPoint) -> Result<()>,
    ) -> Result<JournalCompactionReceipt> {
        ensure!(
            !self.failed,
            "Governance journal commit failed; explicit reopen is required"
        );
        if let Err(error) = self.check_disk() {
            self.failed = true;
            return Err(error);
        }
        ensure!(
            !self.record.evidence_overflowed && !self.replay.frozen,
            "Cannot compact a frozen or evidence-overflowed governance journal"
        );
        ensure!(
            keep_tail < self.record.certificates.len(),
            "Compaction keep_tail must be strictly less than retained certificate count"
        );

        let archive_len = self.record.certificates.len() - keep_tail;
        let (archived_prefix, retained_tail) = self.record.certificates.split_at(archive_len);

        // Independently re-verify the prefix from the current anchor/genesis
        // before folding it into the new snapshot anchor.
        let mut verify_prefix = match &self.record.compacted_anchor {
            Some(prior) => Replay::bootstrap_from_snapshot(&self.genesis, &self.pin, prior)?,
            None => Replay::bootstrap(&self.genesis, &self.pin)?,
        };
        for certificate in archived_prefix {
            let outcome = verify_prefix.add(&self.genesis, certificate)?;
            ensure!(
                matches!(outcome, ImportOutcome::Advanced { .. }),
                "Compacted prefix certificate must strictly advance the healthy chain"
            );
        }
        let anchor_checkpoint = verify_prefix.head;
        let anchor_certificate = archived_prefix
            .last()
            .context("Compaction requires at least one certificate to archive")?
            .clone();

        let (prior_count, prior_digest) = match &self.record.compacted_anchor {
            Some(prior) => (
                prior.archived_certificate_count,
                prior.archived_chain_digest.clone(),
            ),
            None => (0u64, initial_archived_chain_digest(&self.pin)),
        };
        let archived_certificate_count = prior_count
            .checked_add(archived_prefix.len() as u64)
            .context("Archived certificate count overflow")?;
        let archived_chain_digest = fold_archived_chain_digest(&prior_digest, archived_prefix)?;
        let snapshot = JournalCheckpointSnapshot::new(
            self.pin.clone(),
            anchor_checkpoint,
            anchor_certificate,
            archived_certificate_count,
            archived_chain_digest.clone(),
        )?;
        snapshot.validate(&self.genesis, &self.pin)?;

        // Verify the retained suffix chains cleanly off the new snapshot anchor
        // and reaches the exact current verified head.
        let mut next_replay = Replay::bootstrap_from_snapshot(&self.genesis, &self.pin, &snapshot)?;
        for certificate in retained_tail {
            let outcome = next_replay.add(&self.genesis, certificate)?;
            ensure!(
                matches!(outcome, ImportOutcome::Advanced { .. }),
                "Retained suffix certificate failed verification against compacted anchor"
            );
        }
        ensure!(
            next_replay.head.id() == self.replay.head.id()
                && next_replay.head.epoch() == self.replay.head.epoch()
                && !next_replay.frozen,
            "Compacted journal replay head disagrees with current verified head"
        );

        let next_record = Record {
            version: VERSION,
            genesis: self.pin.clone(),
            room: self.genesis.genesis.room.clone(),
            tip: next_replay.head.id().clone(),
            evidence_overflowed: false,
            compacted_anchor: Some(snapshot.clone()),
            certificates: retained_tail.to_vec(),
        };
        let raw = encrypt(&next_record, &*self.key, self.limits)?;
        self.check_write_byte_limit(&raw)?;
        self.write_atomic_checked(&raw, false, at)?;
        self.record = next_record;
        self.replay = next_replay;
        self.fingerprint = Digest::hash(&raw);

        Ok(JournalCompactionReceipt {
            anchor_floor: snapshot.anchor_floor(),
            head_floor: CheckpointFloor::from_checkpoint(&self.replay.head),
            snapshot,
            compacted_certificates: archive_len,
            retained_certificates: self.record.certificates.len(),
            archived_certificate_count,
            archived_chain_digest,
        })
    }
    /// Verify and durably persist peer-supplied certified fork evidence so a
    /// cross-observer split-brain freeze survives cold restarts. Never advances
    /// a healthy journal unless the supplied certificates establish a verified fork.
    pub fn apply_peer_conflict_evidence(
        &mut self,
        certificates: &[Certificate],
    ) -> Result<Vec<ImportOutcome>> {
        self.apply_peer_conflict_evidence_checked(certificates, &mut |_| Ok(()))
    }

    /// Explicit fault-injection test hook for `GovernanceJournal::apply_peer_conflict_evidence`.
    /// Production callers must use `apply_peer_conflict_evidence`.
    pub fn apply_peer_conflict_evidence_with_commit_fault_for_testing(
        &mut self,
        certificates: &[Certificate],
        at: &mut impl FnMut(GovernanceCommitPoint) -> Result<()>,
    ) -> Result<Vec<ImportOutcome>> {
        self.apply_peer_conflict_evidence_checked(certificates, at)
    }

    fn apply_peer_conflict_evidence_checked(
        &mut self,
        certificates: &[Certificate],
        at: &mut impl FnMut(GovernanceCommitPoint) -> Result<()>,
    ) -> Result<Vec<ImportOutcome>> {
        ensure!(
            !self.failed,
            "Governance journal commit failed; explicit reopen is required"
        );
        if let Err(error) = self.check_disk() {
            self.failed = true;
            return Err(error);
        }
        ensure!(
            !self.record.evidence_overflowed,
            "Governance journal evidence overflow is frozen; separate explicit recovery is required"
        );
        ensure!(
            !certificates.is_empty() && certificates.len() <= MAX_CERTIFICATES,
            "Peer conflict evidence requires between 1 and {MAX_CERTIFICATES} certificates"
        );
        let mut ordered = certificates.to_vec();
        for certificate in &ordered {
            certificate.validate()?;
        }
        ordered.sort_by_key(|certificate| certificate.candidate.epoch);
        let mut probe = self.replay.clone();
        for certificate in &ordered {
            probe.add(&self.genesis, certificate)?;
        }
        ensure!(
            probe.frozen,
            "Peer conflict evidence does not establish a verified governance fork"
        );
        let mut outcomes = Vec::with_capacity(ordered.len());
        for certificate in &ordered {
            match self.import_checked(certificate, at) {
                Ok(outcome) => outcomes.push(outcome),
                Err(error) => {
                    if !self.is_frozen() && !self.failed {
                        return self.freeze_overflow_checked(error, at).map(|outcome| {
                            outcomes.push(outcome);
                            outcomes
                        });
                    }
                    return Err(error);
                }
            }
        }
        ensure!(
            self.is_frozen(),
            "Governance journal did not enter frozen state after applying verified fork evidence"
        );
        Ok(outcomes)
    }
    /// Verify an immediate successor without changing retained authority.
    pub(crate) fn verify_successor(&self, certificate: &Certificate) -> Result<Checkpoint> {
        let verified = certificate.verify(&self.genesis.genesis, self.checkpoint()?);
        self.checkpoint()?;
        verified
    }
    /// Verify, durably commit, then expose the result. Rejected certificates and
    /// ordinary capacity errors leave the saved journal unchanged. A verified
    /// fork that cannot fit durably freezes through an explicit overflow flag.
    /// Duplicate identities still check disk and fully verify their bundle.
    pub fn import(&mut self, certificate: &Certificate) -> Result<ImportOutcome> {
        self.import_checked(certificate, &mut |_| Ok(()))
    }

    /// Explicit fault-injection test hook for `GovernanceJournal::import`.
    /// Production callers must use `import`.
    pub fn import_with_commit_fault_for_testing(
        &mut self,
        certificate: &Certificate,
        at: &mut impl FnMut(GovernanceCommitPoint) -> Result<()>,
    ) -> Result<ImportOutcome> {
        self.import_checked(certificate, at)
    }

    fn import_checked(
        &mut self,
        certificate: &Certificate,
        at: &mut impl FnMut(GovernanceCommitPoint) -> Result<()>,
    ) -> Result<ImportOutcome> {
        ensure!(
            !self.failed,
            "Governance journal commit failed; explicit reopen is required"
        );
        if let Err(error) = self.check_disk() {
            self.failed = true;
            return Err(error);
        }
        ensure!(
            !self.record.evidence_overflowed,
            "Governance journal evidence overflow is frozen; separate explicit recovery is required"
        );
        let mut replay = self.replay.clone();
        let outcome = replay.add(&self.genesis, certificate)?;
        if matches!(outcome, ImportOutcome::Duplicate { .. }) {
            return Ok(outcome);
        }
        if self.record.certificates.len() >= self.limits.max_objects {
            let error = anyhow::anyhow!("Journal certificate object cap exceeded");
            if matches!(outcome, ImportOutcome::ForkRecorded { .. }) {
                return self.freeze_overflow_checked(error, at);
            }
            return Err(error);
        }
        let mut record = self.record.clone();
        record.certificates.push(certificate.clone());
        record.tip = replay.head.id().clone();
        let raw = match encrypt(&record, &*self.key, self.limits) {
            Ok(raw) => raw,
            Err(error) if matches!(outcome, ImportOutcome::ForkRecorded { .. }) => {
                return self.freeze_overflow_checked(error, at);
            }
            Err(error) => return Err(error),
        };
        if let Err(error) = self.check_write_byte_limit(&raw) {
            if matches!(outcome, ImportOutcome::ForkRecorded { .. }) {
                return self.freeze_overflow_checked(error, at);
            }
            return Err(error);
        }
        self.write_atomic_checked(&raw, false, at)?;
        self.record = record;
        self.replay = replay;
        self.fingerprint = Digest::hash(&raw);
        Ok(outcome)
    }
    fn freeze_overflow_checked(
        &mut self,
        error: anyhow::Error,
        at: &mut impl FnMut(GovernanceCommitPoint) -> Result<()>,
    ) -> Result<ImportOutcome> {
        let mut record = self.record.clone();
        record.evidence_overflowed = true;
        let raw = match encrypt(&record, &*self.key, self.limits) {
            Ok(raw) => raw,
            Err(freeze_error) => {
                self.failed = true;
                return Err(freeze_error.context("Cannot persist certified fork overflow freeze"));
            }
        };
        if let Err(freeze_error) = self.write_atomic_checked(&raw, false, at) {
            // Observing a verified fork may never leave usable local authority,
            // even when the user's cap forbids persisting the minimal freeze.
            self.failed = true;
            return Err(freeze_error.context("Cannot persist certified fork overflow freeze"));
        }
        self.record = record;
        self.fingerprint = Digest::hash(&raw);
        Err(error.context(
            "Verified fork could not be retained; durable evidence-overflow freeze recorded",
        ))
    }
}

#[cfg(all(test, unix))]
mod directory_tests;
