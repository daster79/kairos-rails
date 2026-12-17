//! Explicit durable retention of one already verified public admission grant.
//!
//! This adapter establishes filesystem integrity, not policy authority. Callers
//! must verify the retained grant against the actual current healthy checkpoint
//! and actual peer chat identity before startup or installation. It contains no
//! private key and never refreshes, signs or revokes grants. A complete valid old
//! filesystem backup can restore an older grant; there is no external freshness
//! witness here. The Unix adapter cannot exclude privileged ancestor swaps.
#[cfg(unix)]
use crate::peer_private_file::{PrivateFile, PrivateFileIdentity};
use crate::{
    peer_admission::{BindingGrant, MAX_GRANT_BYTES},
    peer_governance::Digest,
};
use anyhow::{ensure, Context, Result};
use std::{
    cell::Cell,
    collections::BTreeSet,
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

const PROCESS: &str = "process.lock";
const RECORD: &str = "grant.json";

/// Retained state has failed or cannot be inspected safely. No path or stored
/// public grant is included in this control-facing error.
#[derive(Debug)]
pub struct Unavailable;
impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Installed admission state unavailable; explicit verified reopen is required")
    }
}
impl Error for Unavailable {}

fn unavailable(_: anyhow::Error) -> anyhow::Error {
    Unavailable.into()
}

/// Explicit mid-commit fault-injection points for `State` durable commits.
/// Only invoked via explicit `*_with_commit_fault_for_testing` methods; normal
/// production commit paths never invoke any hook or inspect environment
/// variables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionCommitPoint {
    BeforeTempWrite,
    AfterTempWriteBeforeSync,
    AfterTempSyncBeforeRename,
    AfterRenameBeforeParentSync,
}

/// One locked, private directory containing only a public canonical grant and
/// its empty process lock. Mutations expose memory only after durable readback.
pub struct State {
    directory: PathBuf,
    held_directory: File,
    process: crate::peer_process_lock::ProcessLock,
    #[cfg(unix)]
    record_identity: Option<(u64, u64)>,
    fingerprint: Digest,
    grant: BindingGrant,
    failed: Cell<bool>,
}
/// Exact custody and contents of the single installed admission record.
#[cfg(unix)]
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdmissionBinding {
    lock: PrivateFileIdentity,
    record: PrivateFileIdentity,
    record_sha256: Digest,
    record_bytes: usize,
}

/// Passive original descriptors survive release of the exclusive State owner.
#[cfg(unix)]
pub(crate) struct AdmissionWitnesses {
    lock: PrivateFile,
    record: PrivateFile,
    binding: AdmissionBinding,
}

#[cfg(unix)]
impl AdmissionWitnesses {
    pub(crate) fn binding(&self) -> &AdmissionBinding {
        &self.binding
    }

    pub(crate) fn guard(&mut self) -> Result<()> {
        self.lock.guard_owner_only_parent()?;
        ensure!(
            self.lock.identity()? == self.binding.lock && self.lock.read(0)?.is_empty(),
            "Original guarded admission lock changed"
        );
        self.record.guard_owner_only_parent()?;
        ensure!(
            self.record.identity()? == self.binding.record,
            "Original guarded admission record identity changed"
        );
        let observed = self.record.read(self.binding.record_bytes)?;
        ensure!(
            observed.len() == self.binding.record_bytes
                && Digest::hash(observed) == self.binding.record_sha256,
            "Original guarded admission record bytes changed"
        );
        entries(
            self.lock
                .path()
                .parent()
                .context("Original admission directory required")?,
            false,
        )?;
        ensure!(
            self.lock.identity()? == self.binding.lock,
            "Original guarded admission directory changed"
        );
        Ok(())
    }
}

impl State {
    /// Explicit first installation. The directory must be absent; partial or
    /// existing state is never overwritten or initialized implicitly.
    pub fn create(directory: &Path, grant: &BindingGrant) -> Result<Self> {
        let bytes = checked_grant(grant)?;
        Self::create_checked(directory, grant, &bytes, &mut |_| Ok(())).map_err(unavailable)
    }

    /// Explicit fault-injection test hook for `State::create`. Production
    /// callers must use `State::create`.
    pub fn create_with_commit_fault_for_testing(
        directory: &Path,
        grant: &BindingGrant,
        at: &mut impl FnMut(AdmissionCommitPoint) -> Result<()>,
    ) -> Result<Self> {
        let bytes = checked_grant(grant)?;
        Self::create_checked(directory, grant, &bytes, at).map_err(unavailable)
    }

    fn create_checked(
        directory: &Path,
        grant: &BindingGrant,
        bytes: &[u8],
        at: &mut impl FnMut(AdmissionCommitPoint) -> Result<()>,
    ) -> Result<Self> {
        let directory = absolute(directory)?;
        let parent = directory
            .parent()
            .context("State directory parent required")?;
        directory_path(parent, false)?;
        let held_parent = directory_file(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt};
            let parent_meta = held_parent.metadata()?;
            ensure!(
                parent_meta.uid() == unsafe { libc::geteuid() } && parent_meta.mode() & 0o022 == 0,
                "Admission parent directory must be owned and not writable by other users"
            );
            same_file(&held_parent, &fs::symlink_metadata(parent)?)?;
            fs::DirBuilder::new().mode(0o700).create(&directory)?;
        }
        #[cfg(not(unix))]
        {
            fs::DirBuilder::new().create(&directory)?;
        }
        // Commit the new directory's entry in its parent, not only its contents.
        held_parent.sync_all()?;
        directory_path(&directory, true)?;
        let held_directory = directory_file(&directory)?;
        let process = private_file(&directory.join(PROCESS), true)?;
        let process = crate::peer_process_lock::ProcessLock::acquire(process)?;
        process.sync_all()?;
        held_directory.sync_all()?;
        let mut state = Self {
            directory,
            held_directory,
            process,
            #[cfg(unix)]
            record_identity: None,
            fingerprint: Digest::hash(bytes),
            grant: grant.clone(),
            failed: Cell::new(false),
        };
        state.write_atomic_checked(bytes, true, at)?;
        state.guard()?;
        Ok(state)
    }

    /// Reopen exactly retained state. Missing files, temporary files and partial
    /// directories fail closed; this operation creates and deletes nothing.
    pub fn open(directory: &Path) -> Result<Self> {
        Self::open_checked(directory).map_err(unavailable)
    }

    fn open_checked(directory: &Path) -> Result<Self> {
        let directory = absolute(directory)?;
        directory_path(&directory, true)?;
        let held_directory = directory_file(&directory)?;
        let process = private_file(&directory.join(PROCESS), false)?;
        ensure!(
            process.metadata()?.len() == 0,
            "Nonempty admission process lock"
        );
        let process = crate::peer_process_lock::ProcessLock::acquire(process)?;
        entries(&directory, false)?;
        #[cfg(unix)]
        let record_identity = {
            let record_meta = fs::symlink_metadata(directory.join(RECORD))?;
            private_metadata(&record_meta)?;
            Some(file_identity(&record_meta))
        };
        let bytes = read_record(&directory)?;
        let grant = BindingGrant::from_bytes(&bytes)?;
        let state = Self {
            directory,
            held_directory,
            process,
            #[cfg(unix)]
            record_identity,
            fingerprint: Digest::hash(bytes),
            grant,
            failed: Cell::new(false),
        };
        state.guard()?;
        Ok(state)
    }

    #[cfg(unix)]
    pub(crate) fn open_original(
        directory: &Path,
        expected_lock: &PrivateFileIdentity,
    ) -> Result<(Self, AdmissionWitnesses)> {
        let state = Self::open(directory)?;
        let held_lock = PrivateFileIdentity::from_files(&state.process, &state.held_directory)?;
        ensure!(
            &held_lock == expected_lock,
            "Guarded admission lock or directory differs from the independently selected original"
        );
        let lock = PrivateFile::open(&state.directory.join(PROCESS), false)?;
        ensure!(
            lock.identity()? == held_lock,
            "Guarded admission witness differs from the acquired lock"
        );
        let mut record = PrivateFile::open(&state.directory.join(RECORD), false)?;
        let record_identity = record.identity()?;
        let raw = record.read(MAX_GRANT_BYTES)?;
        ensure!(
            record_identity.same_parent(&held_lock) && Digest::hash(&raw) == state.fingerprint,
            "Guarded admission record differs from the acquired state"
        );
        let mut witnesses = AdmissionWitnesses {
            lock,
            record,
            binding: AdmissionBinding {
                lock: held_lock,
                record: record_identity,
                record_sha256: state.fingerprint.clone(),
                record_bytes: raw.len(),
            },
        };
        witnesses.guard()?;
        state.guard()?;
        Ok((state, witnesses))
    }

    /// Public retained data only. Integrity is checked even for a cached read;
    /// callers still need a fresh actual authority/identity/expiry verification.
    pub fn grant(&self) -> Result<&BindingGrant> {
        if let Err(error) = self.guard() {
            self.failed.set(true);
            return Err(unavailable(error));
        }
        Ok(&self.grant)
    }

    /// Retain a caller-verified active grant without changing peer authority.
    /// Identical grants still check disk integrity. I/O ambiguity poisons this
    /// writer until explicit verified reopen; interrupted temporary files remain.
    pub fn install(&mut self, grant: &BindingGrant) -> Result<Digest> {
        self.install_checked(grant, &mut |_| Ok(()))
    }

    /// Explicit fault-injection test hook for `State::install`. Production
    /// callers must use `State::install`.
    pub fn install_with_commit_fault_for_testing(
        &mut self,
        grant: &BindingGrant,
        at: &mut impl FnMut(AdmissionCommitPoint) -> Result<()>,
    ) -> Result<Digest> {
        self.install_checked(grant, at)
    }

    fn install_checked(
        &mut self,
        grant: &BindingGrant,
        at: &mut impl FnMut(AdmissionCommitPoint) -> Result<()>,
    ) -> Result<Digest> {
        let bytes = checked_grant(grant)?;
        let id = grant.id()?;
        if let Err(error) = self.guard() {
            self.failed.set(true);
            return Err(unavailable(error));
        }
        ensure!(
            grant.claims.genesis == self.grant.claims.genesis
                && grant.claims.room == self.grant.claims.room
                && grant.claims.chat_key == self.grant.claims.chat_key,
            "Replacement admission grant differs from installed genesis, room or chat key"
        );
        ensure!(
            grant.claims.epoch >= self.grant.claims.epoch
                && grant.claims.issued_at_ms >= self.grant.claims.issued_at_ms,
            "Replacement admission grant regresses installed epoch or issuance timestamp"
        );
        if bytes == self.grant.to_bytes()? {
            return Ok(id);
        }
        if let Err(error) = self.write_atomic_checked(&bytes, false, at) {
            self.failed.set(true);
            return Err(unavailable(error));
        }
        self.grant = grant.clone();
        self.fingerprint = Digest::hash(bytes);
        Ok(id)
    }

    fn identity(&self) -> Result<()> {
        let directory = directory_path(&self.directory, true)?;
        same_file(&self.held_directory, &directory)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&self.held_directory)?;
        let metadata = fs::symlink_metadata(self.directory.join(PROCESS))?;
        private_metadata(&metadata)?;
        ensure!(metadata.len() == 0, "Nonempty admission process lock");
        same_file(&self.process, &metadata)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&self.process)?;
        #[cfg(unix)]
        if let Some(expected_id) = self.record_identity {
            let record_meta = fs::symlink_metadata(self.directory.join(RECORD))?;
            private_metadata(&record_meta)?;
            ensure!(
                file_identity(&record_meta) == expected_id,
                "Installed admission record identity changed; verified reopen required"
            );
        }
        Ok(())
    }

    fn guard(&self) -> Result<()> {
        ensure!(
            !self.failed.get(),
            "Admission writer failed; verified reopen required"
        );
        self.identity()?;
        entries(&self.directory, false)?;
        ensure!(
            Digest::hash(read_record(&self.directory)?) == self.fingerprint,
            "Installed admission bytes changed; verified reopen required"
        );
        Ok(())
    }

    fn write_atomic_checked(
        &mut self,
        bytes: &[u8],
        creating: bool,
        at: &mut impl FnMut(AdmissionCommitPoint) -> Result<()>,
    ) -> Result<()> {
        ensure!(
            bytes.len() <= MAX_GRANT_BYTES,
            "Admission record exceeds bound"
        );
        self.identity()?;
        entries(&self.directory, creating)?;
        if !creating {
            ensure!(
                Digest::hash(read_record(&self.directory)?) == self.fingerprint,
                "Installed admission bytes changed before commit"
            );
        }
        let temporary = self.directory.join(format!(".commit-{}.tmp", crate::id()));
        at(AdmissionCommitPoint::BeforeTempWrite)?;
        let mut file = private_file(&temporary, true)?;
        file.write_all(bytes)?;
        at(AdmissionCommitPoint::AfterTempWriteBeforeSync)?;
        file.sync_all()?;
        at(AdmissionCommitPoint::AfterTempSyncBeforeRename)?;
        // Recheck the held directory/lock, temporary file, and old record before the commit point.
        self.identity()?;
        let temp_meta = fs::symlink_metadata(&temporary)?;
        private_metadata(&temp_meta)?;
        same_file(&file, &temp_meta)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&file)?;
        let temp_name = temporary
            .file_name()
            .context("Temporary admission filename required")?
            .to_os_string();
        if creating {
            entries_matching(
                &self.directory,
                &BTreeSet::from([PROCESS.into(), temp_name]),
            )?;
            ensure!(
                fs::symlink_metadata(self.directory.join(RECORD))
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                "Unexpected admission record during first installation"
            );
        } else {
            entries_matching(
                &self.directory,
                &BTreeSet::from([PROCESS.into(), RECORD.into(), temp_name]),
            )?;
            ensure!(
                Digest::hash(read_record(&self.directory)?) == self.fingerprint,
                "Installed admission bytes changed during commit"
            );
        }
        fs::rename(&temporary, self.directory.join(RECORD))?;
        at(AdmissionCommitPoint::AfterRenameBeforeParentSync)?;
        self.held_directory.sync_all()?;
        #[cfg(unix)]
        {
            let committed_meta = fs::symlink_metadata(self.directory.join(RECORD))?;
            private_metadata(&committed_meta)?;
            same_file(&file, &committed_meta)?;
            self.record_identity = Some(file_identity(&committed_meta));
        }
        self.identity()?;
        entries(&self.directory, false)?;
        ensure!(
            Digest::hash(read_record(&self.directory)?) == Digest::hash(bytes),
            "Committed admission record changed before exposure"
        );
        Ok(())
    }
}

fn checked_grant(grant: &BindingGrant) -> Result<Vec<u8>> {
    let bytes = grant.to_bytes()?;
    BindingGrant::from_bytes(&bytes)?;
    Ok(bytes)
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
        "Admission paths must not contain dot or parent aliases"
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
            "Admission paths require actual directories without symlinks"
        );
        #[cfg(unix)]
        if index + 1 < count || !private {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                (metadata.uid() == 0 || metadata.uid() == unsafe { libc::geteuid() })
                    && (metadata.mode() & 0o022 == 0
                        || (metadata.uid() == 0 && metadata.mode() & 0o1000 != 0)),
                "Admission directory ancestors must be controlled or root-owned sticky directories"
            );
        }
        last = Some(metadata);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = last.context("Admission directory path must not be empty")?;
        if private {
            ensure!(
                metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o7777 == 0o700,
                "Admission directory must be owned and private"
            );
        }
        Ok(metadata)
    }
    #[cfg(not(unix))]
    {
        let _ = (private, last);
        anyhow::bail!("Installed admission requires Unix private-file and lock identity support");
    }
}

fn private_metadata(metadata: &fs::Metadata) -> Result<()> {
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "Admission entries must be regular files"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o600
                && metadata.nlink() == 1,
            "Admission files must be owned, private mode-0600 regular files without hardlink aliases"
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
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    private_metadata(&file.metadata()?)?;
    #[cfg(unix)]
    {
        same_file(&file, &fs::symlink_metadata(path)?)?;
        crate::peer_private_file::require_no_extended_acl(&file)?;
    }
    Ok(file)
}

fn directory_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(
            libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        );
    }
    let file = options.open(path)?;
    ensure!(file.metadata()?.is_dir(), "Admission directory required");
    #[cfg(unix)]
    {
        same_file(&file, &fs::symlink_metadata(path)?)?;
        crate::peer_private_file::require_no_extended_acl(&file)?;
    }
    Ok(file)
}

fn same_file(held: &File, metadata: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let held = held.metadata()?;
        ensure!(
            held.dev() == metadata.dev() && held.ino() == metadata.ino(),
            "Admission directory or lock was replaced"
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
        ensure!(
            names.insert(entry.file_name()) && names.len() <= expected.len(),
            "Unexpected or interrupted admission entries"
        );
    }
    ensure!(
        &names == expected,
        "Incomplete admission state requires explicit restoration"
    );
    Ok(())
}

fn entries(directory: &Path, creating: bool) -> Result<()> {
    let expected = if creating {
        BTreeSet::from([PROCESS.into()])
    } else {
        BTreeSet::from([PROCESS.into(), RECORD.into()])
    };
    entries_matching(directory, &expected)
}

fn read_record(directory: &Path) -> Result<Vec<u8>> {
    let record_path = directory.join(RECORD);
    let mut file = private_file(&record_path, false)?;
    ensure!(
        file.metadata()?.len() <= MAX_GRANT_BYTES as u64,
        "Admission record exceeds bound"
    );
    #[cfg(unix)]
    crate::peer_private_file::require_no_extended_acl(&file)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_GRANT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_GRANT_BYTES,
        "Admission record grew beyond bound"
    );
    private_metadata(&file.metadata()?)?;
    #[cfg(unix)]
    {
        same_file(&file, &fs::symlink_metadata(&record_path)?)?;
        crate::peer_private_file::require_no_extended_acl(&file)?;
    }
    Ok(bytes)
}
