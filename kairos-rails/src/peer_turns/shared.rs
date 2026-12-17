//! One explicitly selected room account authority with a separately retained
//! encrypted append-only witness. This is single-issuer ordering, not Byzantine
//! consensus. Restoring only the account cannot bypass its current witness;
//! restoring both stores and their selected external floor remains a separate
//! rollback problem. No transport, work execution or automatic reward exists.
use super::*;
use crate::{peer_private_file::PrivateFile, peer_process_lock::ProcessLock};
use std::{
    cell::{Cell, RefCell},
    error::Error,
};

pub const MAX_WITNESS_RECORD_BYTES: usize = 4096;
pub const MAX_WITNESS_HISTORY_BYTES: u64 = 16 * 1024 * 1024;
const WITNESS_MAGIC: &[u8] = b"KAIROS-TIME-ACCOUNT-WITNESS\x01";
const WITNESS_DOMAIN: &[u8] = b"kairos-time-account-witness-v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedAccountUnavailable;
impl fmt::Display for SharedAccountUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Shared account authority unavailable; review independently retained witness and account recovery selections")
    }
}
impl Error for SharedAccountUnavailable {}
fn unavailable(_: anyhow::Error) -> anyhow::Error {
    SharedAccountUnavailable.into()
}

/// A stable logical head, independent of random encrypted-record nonces and
/// time-varying balance views. These public declarations are not permission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountHead {
    pub entries: u64,
    pub revision: Digest,
}
impl AccountHead {
    pub(super) fn of(ledger: &Ledger) -> Result<Self> {
        Self::from_replay(&ledger.record, &ledger.replay)
    }
    pub(super) fn from_replay(record: &Record, replay: &Replay) -> Result<Self> {
        Ok(Self {
            entries: u64::try_from(record.entries.len())?,
            revision: replay
                .logical_revision
                .clone()
                .context("Account logical prefix absent")?,
        })
    }
}

/// Complete immutable witness identity, chosen independently of incoming
/// requests. The salt is public; it is not the user's secret passphrase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountWitnessPins {
    pub account_scope: Digest,
    pub witness_id: Digest,
    pub bootstrap_revision: Digest,
    pub password_salt: Digest,
}
/// Exact selected floor for retained-only reopen. A reader must retain this
/// separately and must not replace it with a head offered by another peer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountWitnessSelection {
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub pins: AccountWitnessPins,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub head: AccountHead,
    pub record_id: Digest,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessRecord {
    version: u8,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pins: AccountWitnessPins,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    head: AccountHead,
    previous: Option<Digest>,
}
impl WitnessRecord {
    fn id(&self) -> Result<Digest> {
        Ok(Digest::hash(canonical(
            "kairos-time-account-witness-record-v1",
            self,
        )?))
    }
}
struct RetainedWitnessFile {
    access: RefCell<PrivateFile>,
    fingerprint: Digest,
    bytes: usize,
}

/// Held exclusively by the facade's Ledger. Every successful, denied or
/// duplicate ledger call checks actual independently selected witness files.
/// A partial append or mismatch poisons this owner; bytes are never repaired.
pub(super) struct AccountWitness {
    directory: PathBuf,
    held_directory: ProcessLock,
    pins: AccountWitnessPins,
    key: Zeroizing<[u8; 32]>,
    retained: Vec<RetainedWitnessFile>,
    latest: AccountWitnessSelection,
    failed: Cell<bool>,
}
fn password_key(passphrase: &str, pins: &AccountWitnessPins) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(
        !passphrase.is_empty() && passphrase.len() <= 4096,
        "Explicit bounded witness passphrase required"
    );
    let mut key = Zeroizing::new([0; 32]);
    openssl::pkcs5::scrypt(
        passphrase.as_bytes(),
        &hex::decode(pins.password_salt.as_str())?,
        32768,
        8,
        1,
        64 * 1024 * 1024,
        key.as_mut(),
    )?;
    Ok(key)
}
fn witness_name(sequence: u64) -> String {
    format!("{sequence:016x}.witness")
}
fn witness_aad(pins: &AccountWitnessPins) -> Result<Vec<u8>> {
    let mut bytes = WITNESS_DOMAIN.to_vec();
    bytes.extend(serde_json::to_vec(pins)?);
    Ok(bytes)
}
fn seal_witness(record: &WitnessRecord, key: &[u8]) -> Result<Vec<u8>> {
    let plain = Zeroizing::new(serde_json::to_vec(record)?);
    ensure!(
        plain.len() + WITNESS_MAGIC.len() + 28 <= MAX_WITNESS_RECORD_BYTES,
        "Witness record exceeds bound"
    );
    let cipher = Aes256Gcm::new_from_slice(key)?;
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce)?;
    let encrypted = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &plain,
                aad: &witness_aad(&record.pins)?,
            },
        )
        .map_err(|_| anyhow::anyhow!("Witness encryption failed"))?;
    let mut bytes = WITNESS_MAGIC.to_vec();
    bytes.extend(nonce);
    bytes.extend(encrypted);
    Ok(bytes)
}
fn open_witness(bytes: &[u8], key: &[u8], pins: &AccountWitnessPins) -> Result<WitnessRecord> {
    ensure!(
        bytes.len() <= MAX_WITNESS_RECORD_BYTES
            && bytes.len() >= WITNESS_MAGIC.len() + 28
            && bytes.starts_with(WITNESS_MAGIC),
        "Invalid bounded witness record"
    );
    let nonce: [u8; 12] = bytes[WITNESS_MAGIC.len()..WITNESS_MAGIC.len() + 12].try_into()?;
    let cipher = Aes256Gcm::new_from_slice(key)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &bytes[WITNESS_MAGIC.len() + 12..],
                    aad: &witness_aad(pins)?,
                },
            )
            .map_err(|_| anyhow::anyhow!("Witness authentication failed"))?,
    );
    let record: WitnessRecord = serde_json::from_slice(&plain)?;
    ensure!(
        serde_json::to_vec(&record)?.as_slice() == plain.as_slice()
            && record.version == 1
            && &record.pins == pins
            && record.head.entries <= MAX_ENTRIES as u64,
        "Noncanonical or mismatched witness record"
    );
    Ok(record)
}
fn private_witness_parent(directory: &Path) -> Result<File> {
    controlled_parent_directory(directory)
        .context("Witness parent must be independently controlled")
}
fn distinct_directories(account: &Path, witness: &Path) -> Result<()> {
    ensure!(
        account != witness && !account.starts_with(witness) && !witness.starts_with(account),
        "Account and witness directories must be separate and non-nested"
    );
    Ok(())
}
impl AccountWitness {
    fn create(
        directory: &Path,
        passphrase: &str,
        scope: &Scope,
        head: &AccountHead,
    ) -> Result<Self> {
        ensure!(
            head.entries == 0,
            "New shared authority requires a new empty account"
        );
        let directory = absolute(directory)?;
        let held_parent = private_witness_parent(&directory)?;
        ensure!(
            !directory.try_exists()?,
            "Witness destination already exists"
        );
        let mut id = [0; 32];
        let mut salt = [0; 32];
        getrandom::fill(&mut id)?;
        getrandom::fill(&mut salt)?;
        let pins = AccountWitnessPins {
            account_scope: scope.id()?,
            witness_id: Digest::parse(hex::encode(id))?,
            bootstrap_revision: head.revision.clone(),
            password_salt: Digest::parse(hex::encode(salt))?,
        };
        let key = password_key(passphrase, &pins)?;
        let record = WitnessRecord {
            version: 1,
            pins: pins.clone(),
            head: head.clone(),
            previous: None,
        };
        let bytes = seal_witness(&record, &key[..])?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&directory)?;
        }
        ensure!(cfg!(unix), "Witness requires Unix private storage");
        same_file(
            &held_parent,
            &fs::symlink_metadata(directory.parent().unwrap())?,
        )?;
        held_parent.sync_all()?;
        directory_path(&directory, true)?;
        let held_directory = ProcessLock::acquire(directory_file(&directory)?)
            .map_err(|_| anyhow::anyhow!("Another owner holds the account witness"))?;
        let mut access = PrivateFile::open(&directory.join(witness_name(0)), true)?;
        access.write_new(&bytes, MAX_WITNESS_RECORD_BYTES)?;
        let latest = AccountWitnessSelection {
            pins: pins.clone(),
            head: head.clone(),
            record_id: record.id()?,
        };
        let witness = Self {
            directory,
            held_directory,
            pins,
            key,
            retained: vec![RetainedWitnessFile {
                access: RefCell::new(access),
                fingerprint: Digest::hash(&bytes),
                bytes: bytes.len(),
            }],
            latest,
            failed: Cell::new(false),
        };
        witness.check_identity()?;
        Ok(witness)
    }
    fn open(
        directory: &Path,
        passphrase: &str,
        selected: &AccountWitnessSelection,
        scope: &Scope,
    ) -> Result<Self> {
        ensure!(
            selected.pins.account_scope == scope.id()?
                && selected.head.entries <= MAX_ENTRIES as u64,
            "Witness selection differs from account scope or bound"
        );
        let directory = absolute(directory)?;
        let _held_parent = private_witness_parent(&directory)?;
        directory_path(&directory, true)?;
        let held_directory = ProcessLock::acquire(directory_file(&directory)?)
            .map_err(|_| anyhow::anyhow!("Another owner holds the account witness"))?;
        let key = password_key(passphrase, &selected.pins)?;
        let mut retained = Vec::new();
        let mut prior = None;
        let mut latest = None;
        for sequence in 0..=selected.head.entries {
            let mut access = PrivateFile::open(&directory.join(witness_name(sequence)), false)?;
            let bytes = access.read(MAX_WITNESS_RECORD_BYTES)?;
            let record = open_witness(&bytes, &key[..], &selected.pins)?;
            ensure!(
                record.head.entries == sequence
                    && record.previous == prior
                    && (sequence != 0 || record.head.revision == selected.pins.bootstrap_revision),
                "Witness sequence, predecessor or bootstrap differs"
            );
            let id = record.id()?;
            prior = Some(id.clone());
            latest = Some(AccountWitnessSelection {
                pins: selected.pins.clone(),
                head: record.head,
                record_id: id,
            });
            retained.push(RetainedWitnessFile {
                access: RefCell::new(access),
                fingerprint: Digest::hash(&bytes),
                bytes: bytes.len(),
            });
        }
        ensure!(
            latest.as_ref() == Some(selected),
            "Selected witness floor differs from retained history"
        );
        let witness = Self {
            directory,
            held_directory,
            pins: selected.pins.clone(),
            key,
            retained,
            latest: selected.clone(),
            failed: Cell::new(false),
        };
        witness.check_identity()?;
        Ok(witness)
    }
    fn check_identity(&self) -> Result<()> {
        let previously_failed = self.failed.get();
        let result = (|| {
            let _held_parent = private_witness_parent(&self.directory)?;
            directory_path(&self.directory, true)?;
            same_file(
                &self.held_directory,
                &fs::symlink_metadata(&self.directory)?,
            )?;
            let mut names = BTreeSet::new();
            let mut total = 0_u64;
            for entry in fs::read_dir(&self.directory)? {
                let entry = entry?;
                let metadata = fs::symlink_metadata(entry.path())?;
                private_metadata(&metadata)?;
                total = total
                    .checked_add(metadata.len())
                    .context("Witness history size overflow")?;
                ensure!(
                    metadata.len() <= MAX_WITNESS_RECORD_BYTES as u64
                        && total <= MAX_WITNESS_HISTORY_BYTES,
                    "Witness history size bound exceeded"
                );
                names.insert(entry.file_name());
                ensure!(
                    names.len() <= MAX_ENTRIES + 1,
                    "Witness history count exceeded"
                );
            }
            let expected = (0..self.retained.len())
                .map(|n| witness_name(n as u64).into())
                .collect::<BTreeSet<std::ffi::OsString>>();
            ensure!(
                names == expected,
                "Witness inventory changed or has an unresolved append"
            );
            Ok(())
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result?;
        ensure!(!previously_failed, "Witness owner is poisoned");
        Ok(())
    }
    fn check_files(&mut self) -> Result<()> {
        self.check_identity()?;
        let result = (|| {
            for retained in &mut self.retained {
                let bytes = retained
                    .access
                    .try_borrow_mut()
                    .map_err(|_| anyhow::anyhow!("Witness record is busy"))?
                    .read(MAX_WITNESS_RECORD_BYTES)?;
                ensure!(
                    bytes.len() == retained.bytes && Digest::hash(bytes) == retained.fingerprint,
                    "Retained witness bytes changed"
                );
            }
            self.check_identity()
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
    pub(super) fn check_current(&self, scope: &Scope, head: &AccountHead) -> Result<()> {
        // Independently observe actual held files even when identity/account
        // checks or a previous sticky refusal already deny this owner.
        let identity = self.check_identity();
        let logical = (|| {
            ensure!(
                self.pins.account_scope == scope.id()? && &self.latest.head == head,
                "Witness/account head mismatch; unresolved recovery is explicit"
            );
            Ok(())
        })();
        let observed = self.observe_retained_files();
        let final_identity = self.check_identity();
        if identity.is_err() || logical.is_err() || observed.is_err() || final_identity.is_err() {
            self.failed.set(true);
        }
        identity?;
        logical?;
        observed?;
        final_identity
    }
    // Separate from logical head and sticky refusal checks so a mismatching
    // interrupted append never skips the actual held byte/inode observation.
    fn observe_retained_files(&self) -> Result<()> {
        let result = (|| {
            for retained in &self.retained {
                let bytes = retained
                    .access
                    .try_borrow_mut()
                    .map_err(|_| anyhow::anyhow!("Witness record is busy"))?
                    .read(MAX_WITNESS_RECORD_BYTES)?;
                ensure!(
                    bytes.len() == retained.bytes && Digest::hash(bytes) == retained.fingerprint,
                    "Actual witness record differs from held selection"
                );
            }
            Ok(())
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
    pub(super) fn commit_intent(
        &mut self,
        scope: &Scope,
        before: &AccountHead,
        after: &AccountHead,
    ) -> Result<()> {
        self.check_current(scope, before)?;
        self.check_files()?;
        let result = (|| {
            ensure!(
                after.entries
                    == before
                        .entries
                        .checked_add(1)
                        .context("Witness sequence overflow")?
                    && after.entries <= MAX_ENTRIES as u64
                    && after.revision != before.revision,
                "Witness requires one exact successor entry"
            );
            let record = WitnessRecord {
                version: 1,
                pins: self.pins.clone(),
                head: after.clone(),
                previous: Some(self.latest.record_id.clone()),
            };
            let bytes = seal_witness(&record, &self.key[..])?;
            ensure!(
                self.retained
                    .iter()
                    .try_fold(bytes.len() as u64, |total, file| total
                        .checked_add(file.bytes as u64)
                        .context("Witness history size overflow"))?
                    <= MAX_WITNESS_HISTORY_BYTES,
                "Witness append would exceed retained history bound"
            );
            let mut access =
                PrivateFile::open(&self.directory.join(witness_name(after.entries)), true)?;
            access.write_new(&bytes, MAX_WITNESS_RECORD_BYTES)?;
            self.retained.push(RetainedWitnessFile {
                access: RefCell::new(access),
                fingerprint: Digest::hash(&bytes),
                bytes: bytes.len(),
            });
            self.latest = AccountWitnessSelection {
                pins: self.pins.clone(),
                head: after.clone(),
                record_id: record.id()?,
            };
            self.check_files()?;
            Ok(())
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
}

/// Sole local owner of one issuer-account ledger and its independently retained
/// witness. No raw Ledger, key, mutable balance or bypass callback is exposed.
/// The facade does not dispatch jobs or provide distributed consensus.
pub struct SharedAccountOwner {
    ledger: Ledger,
    failed: Cell<bool>,
}
fn shared_authority_scope(scope: &Scope) -> Result<()> {
    scope.validate()?;
    ensure!(
        scope.member != scope.issuer,
        "Shared account member and issuer must be independently selected distinct keys"
    );
    Ok(())
}
impl SharedAccountOwner {
    pub fn create(
        account: &Path,
        private_key: &[u8],
        scope: &Scope,
        service_policy: &VerifiedServicePolicy,
        witness: &Path,
        passphrase: &str,
    ) -> Result<Self> {
        Self::create_checked(
            account,
            private_key,
            scope,
            service_policy,
            witness,
            passphrase,
        )
        .map_err(unavailable)
    }
    fn create_checked(
        account: &Path,
        private_key: &[u8],
        scope: &Scope,
        service_policy: &VerifiedServicePolicy,
        witness: &Path,
        passphrase: &str,
    ) -> Result<Self> {
        shared_authority_scope(scope)?;
        let account = absolute(account)?;
        let witness = absolute(witness)?;
        distinct_directories(&account, &witness)?;
        let _ = private_witness_parent(&witness)?;
        ensure!(!witness.try_exists()?, "Witness destination already exists");
        ensure!(
            !passphrase.is_empty() && passphrase.len() <= 4096,
            "Explicit bounded witness passphrase required"
        );
        ensure!(
            scope.policy.charis_approval.is_some(),
            "Shared faucet requires independently selected eligibility approval"
        );
        let mut ledger =
            Ledger::create_with_service_policy(&account, private_key, scope, service_policy)?;
        let retained =
            AccountWitness::create(&witness, passphrase, scope, &AccountHead::of(&ledger)?)?;
        ledger.witness = Some(retained);
        ledger.guard()?;
        Ok(Self {
            ledger,
            failed: Cell::new(false),
        })
    }
    pub fn open(
        account: &Path,
        private_key: &[u8],
        scope: &Scope,
        witness: &Path,
        passphrase: &str,
        selected: &AccountWitnessSelection,
    ) -> Result<Self> {
        Self::open_checked(account, private_key, scope, witness, passphrase, selected)
            .map_err(unavailable)
    }
    fn open_checked(
        account: &Path,
        private_key: &[u8],
        scope: &Scope,
        witness: &Path,
        passphrase: &str,
        selected: &AccountWitnessSelection,
    ) -> Result<Self> {
        shared_authority_scope(scope)?;
        let account = absolute(account)?;
        let witness = absolute(witness)?;
        distinct_directories(&account, &witness)?;
        ensure!(
            scope.policy.charis_approval.is_some(),
            "Shared faucet requires independently selected eligibility approval"
        );
        let retained = AccountWitness::open(&witness, passphrase, selected, scope)?;
        let mut ledger = Ledger::open(&account, private_key, scope)?;
        retained.check_current(scope, &AccountHead::of(&ledger)?)?;
        ledger.witness = Some(retained);
        ledger.guard()?;
        Ok(Self {
            ledger,
            failed: Cell::new(false),
        })
    }
    fn guard_owned(&self) -> Result<()> {
        // The witness must observe its actual retained files even if the
        // account guard failed first or the facade has already been poisoned.
        let account = self.ledger.guard();
        let witness = match self.ledger.witness.as_ref() {
            Some(witness) => AccountHead::of(&self.ledger)
                .and_then(|head| witness.check_current(&self.ledger.record.scope, &head)),
            None => Err(anyhow::anyhow!("Shared witness absent")),
        };
        if account.is_err() || witness.is_err() {
            self.failed.set(true);
        }
        account?;
        witness?;
        ensure!(!self.failed.get(), "Shared account facade is poisoned");
        Ok(())
    }
    fn guarded_read<T>(&self, read: impl FnOnce(&Ledger) -> Result<T>) -> Result<T> {
        self.guard_owned().map_err(unavailable)?;
        let result = read(&self.ledger);
        self.guard_owned().map_err(unavailable)?;
        result.map_err(unavailable)
    }
    fn guarded_mutation<T>(&mut self, mutate: impl FnOnce(&mut Ledger) -> Result<T>) -> Result<T> {
        self.guard_owned().map_err(unavailable)?;
        let result = mutate(&mut self.ledger);
        self.guard_owned().map_err(unavailable)?;
        result.map_err(unavailable)
    }
    pub fn selection(&self) -> Result<AccountWitnessSelection> {
        self.guarded_read(|ledger| {
            Ok(ledger
                .witness
                .as_ref()
                .context("Shared witness absent")?
                .latest
                .clone())
        })
    }
    pub fn view(&self, at_ms: u64) -> Result<View> {
        self.guarded_read(|ledger| ledger.view(at_ms))
    }
    pub fn claim_charis_approved(
        &mut self,
        grant: &SignedCharisGrant,
        at_ms: u64,
    ) -> Result<CharisOutcome> {
        self.guarded_mutation(|ledger| ledger.claim_charis_approved(grant, at_ms))
    }
    /// Explicit issuer-attested rested-only account enrollment. Original witness
    /// brackets signing and every successful/denied/duplicate acceptance.
    pub fn issue_rested_enrollment(
        &self,
        policy: &crate::peer_time_policy::VerifiedPolicy,
        issuer: &SigningKey,
        at_ms: u64,
    ) -> Result<crate::peer_time_policy::rested_claim::SignedEnrollment> {
        self.guarded_read(|ledger| ledger.issue_rested_enrollment(policy, issuer, at_ms))
    }
    pub fn accept_rested_enrollment(
        &mut self,
        grant: &crate::peer_time_policy::rested_claim::SignedEnrollment,
        at_ms: u64,
    ) -> Result<RestedOutcome> {
        self.guarded_mutation(|ledger| ledger.accept_rested_enrollment(grant, at_ms))
    }
    pub fn issue_rested_recharge(
        &self,
        issuer: &SigningKey,
        end_ms: u64,
        issued_at_ms: u64,
    ) -> Result<crate::peer_time_policy::rested_claim::SignedRecharge> {
        self.guarded_read(|ledger| ledger.issue_rested_recharge(issuer, end_ms, issued_at_ms))
    }
    pub fn accept_rested_recharge(
        &mut self,
        grant: &crate::peer_time_policy::rested_claim::SignedRecharge,
        at_ms: u64,
    ) -> Result<RestedOutcome> {
        self.guarded_mutation(|ledger| ledger.accept_rested_recharge(grant, at_ms))
    }
    pub fn rested_status(&self, at_ms: u64) -> Result<RestedStatus> {
        self.guarded_read(|ledger| ledger.rested_status(at_ms))
    }
    /// Explicit versioned mixed-pool enrollment under the original witness.
    pub fn issue_mixed_enrollment(
        &self,
        policy: &VerifiedMixedPolicy,
        issuer: &SigningKey,
        at_ms: u64,
    ) -> Result<MixedEnrollment> {
        self.guarded_read(|ledger| ledger.issue_mixed_enrollment(policy, issuer, at_ms))
    }
    pub fn accept_mixed_enrollment(
        &mut self,
        enrollment: &MixedEnrollment,
        at_ms: u64,
    ) -> Result<MixedOutcome> {
        self.guarded_mutation(|ledger| ledger.accept_mixed_enrollment(enrollment, at_ms))
    }
    pub fn issue_mixed_recharge(
        &self,
        issuer: &SigningKey,
        end_ms: u64,
        issued_at_ms: u64,
    ) -> Result<crate::peer_time_policy::rested_claim::SignedRecharge> {
        self.guarded_read(|ledger| ledger.issue_mixed_recharge(issuer, end_ms, issued_at_ms))
    }
    pub fn accept_mixed_recharge(
        &mut self,
        grant: &crate::peer_time_policy::rested_claim::SignedRecharge,
        at_ms: u64,
    ) -> Result<MixedOutcome> {
        self.guarded_mutation(|ledger| ledger.accept_mixed_recharge(grant, at_ms))
    }
    pub fn mixed_status(&self, at_ms: u64) -> Result<MixedStatus> {
        self.guarded_read(|ledger| ledger.mixed_status(at_ms))
    }
    pub fn mixed_reservation_audit(&self, job: &Digest) -> Result<Option<MixedReservationAudit>> {
        self.guarded_read(|ledger| ledger.mixed_reservation_audit(job))
    }
    pub fn accept(&mut self, receipt: &Receipt, at_ms: u64) -> Result<AcceptOutcome> {
        self.guarded_mutation(|ledger| ledger.accept(receipt, at_ms))
    }
    /// Historical private signed CPU declaration, explicitly selected per-job
    /// policy, and original enrolled mixed-v2 account/witness. No receipt,
    /// reservation, current worker authority or credit is created by quoting.
    pub fn prepare_recorded_cpu_earning_quote(
        &self,
        evidence: &crate::peer_contribution::SignedCitedSearchCpuEvidence,
        selected_policy: &Digest,
        at_ms: u64,
    ) -> Result<crate::peer_contribution::PreparedCpuEarningQuote> {
        self.guarded_read(|ledger| {
            ledger.prepare_recorded_cpu_earning_quote(evidence, selected_policy, at_ms)
        })
    }
    /// Separately issuer-signed exact evidence/receipt/pin, atomically retained
    /// under the original witness. This opt-in uses issuer-attested samples;
    /// it supplies no live execution, independent resource truth or global floor.
    pub fn accept_recorded_cpu_earning(
        &mut self,
        import: &crate::peer_contribution::SignedCitedSearchCpuEarningImport,
        selected_policy: &Digest,
        at_ms: u64,
    ) -> Result<AcceptOutcome> {
        self.guarded_mutation(|ledger| {
            ledger.accept_recorded_cpu_earning(import, selected_policy, at_ms)
        })
    }
    /// Explicit unsigned preparation from original samples and pinned-issuer
    /// eligibility. Checks retained meter floors and actual combined Chronos;
    /// reserves nothing and conveys no release approval or execution permission.
    pub fn prepare_meter_earning_quote(
        &self,
        first: &crate::peer_contribution_meter::LocalSample,
        last: &crate::peer_contribution_meter::LocalSample,
        signed: &crate::peer_contribution_meter::SignedEligibility,
        approved_release: &Digest,
        at_ms: u64,
    ) -> Result<crate::peer_contribution_meter::PreparedMeterSharingQuote> {
        self.guarded_read(|ledger| {
            ledger.prepare_meter_earning_quote(first, last, signed, approved_release, at_ms)
        })
    }
    /// Verify and atomically retain the exact original sample pair, separately
    /// signed eligibility and time receipt with the current witness. The issuer
    /// remains responsible for resource usefulness; this does not approve work.
    pub fn accept_meter_earning(
        &mut self,
        import: &crate::peer_contribution_meter::MeterEarningImport,
        at_ms: u64,
    ) -> Result<AcceptOutcome> {
        self.guarded_mutation(|ledger| ledger.accept_meter_earning(import, at_ms))
    }
    /// Recipient-requested exact bytes and explicit issuer approval, checked
    /// against current witnessed sequence/carry. No receipt is signed or reserved.
    pub fn prepare_verified_delivery_quote(
        &self,
        first: &crate::peer_contribution_meter::LocalSample,
        last: &crate::peer_contribution_meter::LocalSample,
        approved: &crate::peer_contribution_meter::ApprovedUsefulDelivery,
        at_ms: u64,
    ) -> Result<crate::peer_contribution_meter::PreparedMeterSharingQuote> {
        self.guarded_read(|ledger| {
            ledger.prepare_verified_delivery_quote(first, last, approved, at_ms)
        })
    }
    /// Distinct opt-in import retains complete requested-content proof and its
    /// approval with original samples/receipt. This grants no CPU/storage time,
    /// release approval, transport route or independent-operator assertion.
    pub fn accept_verified_delivery_earning(
        &mut self,
        import: &crate::peer_contribution_meter::VerifiedDeliveryEarningImport,
        at_ms: u64,
    ) -> Result<AcceptOutcome> {
        self.guarded_mutation(|ledger| ledger.accept_verified_delivery_earning(import, at_ms))
    }
    /// Unsigned caller-declared sharing preparation under the same retained
    /// account and independent witness. No sequence or balance is reserved;
    /// the facade's sticky refusal remains retained after storage restoration.
    pub fn prepare_sharing_quote(
        &self,
        input: &SharingQuoteInput,
        at_ms: u64,
    ) -> Result<PreparedSharingQuote> {
        self.guarded_read(|ledger| ledger.prepare_sharing_quote(input, at_ms))
    }
    /// Bind historical selected-issuer meter eligibility to this actual current
    /// account and original witness. This unsigned preparation neither imports
    /// credit nor supplies durable source-stream floors or execution approval.
    pub fn prepare_accepted_meter_sharing_quote(
        &self,
        accepted: &crate::peer_contribution_meter::AcceptedMeterInterval,
        approved_release: &Digest,
        at_ms: u64,
    ) -> Result<crate::peer_contribution_meter::PreparedMeterSharingQuote> {
        self.guarded_read(|ledger| {
            ledger.prepare_accepted_meter_sharing_quote(accepted, approved_release, at_ms)
        })
    }
    /// Prospective measured sharing review under the actual independent account
    /// witness. This forwards current supervisor checks and never signs/mints.
    pub fn prepare_useful_sharing_review(
        &self,
        work: &crate::peer_work::WorkManager,
        job: &Digest,
        accepted_result: &Digest,
        input: &crate::peer_contribution::UsefulSharingReviewInput,
        at_ms: u64,
    ) -> Result<crate::peer_contribution::PreparedUsefulSharingReview> {
        self.guarded_read(|ledger| {
            ledger.prepare_useful_sharing_review(work, job, accepted_result, input, at_ms)
        })
    }
    /// Explicit issuer signing while the original selected witness brackets the
    /// current account and supervisor. This authorizes usefulness only; it does
    /// not issue a credit receipt, append history or reserve a sequence.
    pub fn issue_useful_sharing_acceptance(
        &self,
        work: &crate::peer_work::WorkManager,
        job: &Digest,
        accepted_result: &Digest,
        input: &crate::peer_contribution::UsefulSharingReviewInput,
        issuer: &SigningKey,
        at_ms: u64,
    ) -> Result<crate::peer_contribution::SignedUsefulAcceptance> {
        self.guarded_read(|ledger| {
            ledger.issue_useful_sharing_acceptance(work, job, accepted_result, input, issuer, at_ms)
        })
    }
    /// Verify selected issuer usefulness, current work and retained accounting
    /// while the original independently selected witness brackets all reads.
    pub fn prepare_accepted_sharing_quote(
        &self,
        work: &crate::peer_work::WorkManager,
        job: &Digest,
        acceptance: &crate::peer_contribution::SignedUsefulAcceptance,
        at_ms: u64,
    ) -> Result<crate::peer_contribution::PreparedUsefulSharingQuote> {
        self.guarded_read(|ledger| {
            ledger.prepare_accepted_sharing_quote(work, job, acceptance, at_ms)
        })
    }
    pub fn quote_service_reservation(
        &self,
        proposal: &ServiceProposal,
        at_ms: u64,
    ) -> Result<ServiceQuote> {
        self.guarded_read(|ledger| ledger.quote_service_reservation(proposal, at_ms))
    }
    pub fn service_status(&self, job: &Digest, at_ms: u64) -> Result<ServiceJobView> {
        self.guarded_read(|ledger| ledger.service_status(job, at_ms))
    }
}

/// Member-authenticated consent to an exact actual-account quote. The member
/// cannot appoint an issuer, supply a balance, set a price or credit itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountServiceConsentClaims {
    pub version: u8,
    pub account_scope: Digest,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub selected: AccountWitnessSelection,
    pub member: PublicKey,
    pub job: Digest,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub consent: ServiceConsent,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}
impl AccountServiceConsentClaims {
    fn shape(&self) -> Result<()> {
        ensure!(
            self.version == 1
                && self.selected.pins.account_scope == self.account_scope
                && self.selected.head.entries <= MAX_ENTRIES as u64,
            "Invalid witnessed member consent scope or version"
        );
        time(self.issued_at_ms)?;
        time(self.expires_at_ms)?;
        ensure!(
            self.issued_at_ms < self.expires_at_ms,
            "Member consent requires positive expiry interval"
        );
        self.consent.canonical_bytes()?;
        Ok(())
    }
    fn check(
        &self,
        scope: &Scope,
        selected: &AccountWitnessSelection,
        quote: &ServiceQuote,
        at_ms: u64,
    ) -> Result<()> {
        self.shape()?;
        scope.validate()?;
        time(at_ms)?;
        ServiceQuote::parse_canonical(&quote.canonical_bytes()?)?;
        ensure!(self.account_scope == scope.id()? && self.member == scope.member && &self.selected == selected
            && self.job == quote.claims.proposal.job.job
            && self.consent.quote_id == quote.quote_id && self.consent.maximum_turns == quote.claims.maximum_turns
            && quote.claims.account_scope == self.account_scope && quote.claims.retained_revision == selected.head.revision,
            "Member consent differs from independently selected witness/account/member/job/quote/ceiling");
        ensure!(
            quote.claims.quoted_at_ms <= self.issued_at_ms
                && self.issued_at_ms <= at_ms
                && at_ms < self.expires_at_ms
                && self.expires_at_ms <= quote.claims.proposal.expires_at_ms,
            "Member consent is not current within the exact quoted job lifetime"
        );
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAccountServiceConsent {
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub claims: AccountServiceConsentClaims,
    pub signature: Signature,
}
impl SignedAccountServiceConsent {
    pub fn issue(
        claims: AccountServiceConsentClaims,
        scope: &Scope,
        selected: &AccountWitnessSelection,
        quote: &ServiceQuote,
        member: &SigningKey,
    ) -> Result<Self> {
        claims.check(scope, selected, quote, claims.issued_at_ms)?;
        ensure!(
            scope.member == PublicKey::from_signing_key(member),
            "Service consent signer differs from account member"
        );
        let signature: EcdsaSignature = member.sign(&canonical(
            "kairos-witnessed-account-member-service-consent-v1",
            &claims,
        )?);
        let signature = signature.normalize_s();
        let value = Self {
            claims,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        value.canonical_bytes()?;
        Ok(value)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.shape()?;
        let raw = serde_json::to_vec(self)?;
        ensure!(
            raw.len() <= MAX_RECEIPT_BYTES,
            "Signed member service consent exceeds bound"
        );
        Ok(raw)
    }
    pub fn parse_canonical(raw: &[u8]) -> Result<Self> {
        ensure!(
            raw.len() <= MAX_RECEIPT_BYTES && raw.first() == Some(&b'{'),
            "Signed member service consent requires a bounded object"
        );
        let value: Self = serde_json::from_slice(raw)?;
        ensure!(
            value.canonical_bytes()? == raw,
            "Noncanonical signed member service consent"
        );
        Ok(value)
    }
    pub fn verify(
        &self,
        scope: &Scope,
        selected: &AccountWitnessSelection,
        quote: &ServiceQuote,
        at_ms: u64,
    ) -> Result<()> {
        self.canonical_bytes()?;
        self.claims.check(scope, selected, quote, at_ms)?;
        let key = VerifyingKey::from_sec1_bytes(&hex::decode(scope.member.as_str())?)?;
        let signature =
            EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(self.signature.as_str())?)?;
        key.verify(
            &canonical(
                "kairos-witnessed-account-member-service-consent-v1",
                &self.claims,
            )?,
            &signature,
        )
        .context("Invalid independently selected member service-consent signature")
    }
}
impl AccountWitness {
    fn selected_ancestor(&self, selected: &AccountWitnessSelection) -> Result<()> {
        self.check_identity()?;
        ensure!(
            selected.pins == self.pins && selected.head.entries <= self.latest.head.entries,
            "Requested historical witness differs from independently held authority"
        );
        let retained = self
            .retained
            .get(usize::try_from(selected.head.entries)?)
            .context("Historical witness absent")?;
        let bytes = retained
            .access
            .try_borrow_mut()
            .map_err(|_| anyhow::anyhow!("Witness record busy"))?
            .read(MAX_WITNESS_RECORD_BYTES)?;
        ensure!(
            Digest::hash(&bytes) == retained.fingerprint,
            "Historical witness bytes changed"
        );
        let record = open_witness(&bytes, &self.key[..], &self.pins)?;
        ensure!(
            record.head == selected.head && record.id()? == selected.record_id,
            "Selected historical head differs from actual protected witness"
        );
        self.check_identity()
    }
}
impl SharedAccountOwner {
    /// Member signature authenticates an exact bounded request. Only this
    /// freshly witnessed owner reserves against its retained account. Duplicate
    /// audit data never gives a second dispatch or a fresh service allocation.
    pub fn reserve_member_service(
        &mut self,
        quote: &ServiceQuote,
        request: &SignedAccountServiceConsent,
        at_ms: u64,
    ) -> Result<ReserveOutcome> {
        self.guarded_mutation(|ledger| {
            let witness = ledger.witness.as_ref().context("Shared witness absent")?;
            witness.selected_ancestor(&request.claims.selected)?;
            request.verify(&ledger.record.scope, &request.claims.selected, quote, at_ms)?;
            ledger.reserve_service(quote, &request.claims.consent, at_ms)
        })
    }
    /// The selected issuer's terminal settles accounting, not worker cleanup.
    /// A requester cannot supply unsigned resources or release its own hold.
    pub fn settle_service(
        &mut self,
        statement: &SignedSettlement,
        at_ms: u64,
    ) -> Result<SettleOutcome> {
        self.guarded_mutation(|ledger| ledger.settle_service(statement, at_ms))
    }
    /// Called only by the actual owning supervisor while its opaque proof
    /// retains the worker mutex. Eager account/witness guards bracket refunds.
    pub(crate) fn settle_claimed_service(
        &mut self,
        statement: &SignedSettlement,
        at_ms: u64,
        proof: &crate::peer_work::WorkerSettlementProof<'_>,
    ) -> Result<SettleOutcome> {
        self.guarded_mutation(|ledger| {
            ledger.settle_service_with_cleanup(statement, at_ms, Some(proof))
        })
    }
    pub fn reconcile_service(
        &mut self,
        statement: &SignedUncertainClose,
        at_ms: u64,
    ) -> Result<UncertainCloseOutcome> {
        self.guarded_mutation(|ledger| ledger.reconcile_service(statement, at_ms))
    }
}

impl SharedAccountOwner {
    /// Commit one exact issuer authorization to the unresolved member hold.
    /// The receipt is signed only after durable account and witness readback.
    /// A lost receipt/signing error cannot be retried to mint another receipt.
    pub fn authorize_worker(
        &mut self,
        authorization: &SignedWorkerAuthorization,
        issuer: &SigningKey,
        at_ms: u64,
    ) -> Result<WorkerAuthorizationOutcome> {
        self.authorize_worker_checked(authorization, issuer, at_ms, &mut |_| Ok(()))
    }
    fn authorize_worker_checked(
        &mut self,
        authorization: &SignedWorkerAuthorization,
        issuer: &SigningKey,
        at_ms: u64,
        at: &mut impl FnMut(CommitPoint) -> Result<()>,
    ) -> Result<WorkerAuthorizationOutcome> {
        self.guarded_mutation(|ledger| {
            let authorization = SignedWorkerAuthorization::parse_canonical(&authorization.canonical_bytes()?)?;
            let job = &authorization.claims.member_consent.claims.job;
            let reserve = ledger.replay.service_jobs.get(job).context("Unknown member service reserve")?;
            authorization.verify_declaration(&ledger.record.scope, &reserve.quote, at_ms)?;
            ensure!(PublicKey::from_signing_key(issuer) == ledger.record.scope.issuer,
                "Worker receipt signer differs from independently selected issuer");
            let witness = ledger.witness.as_ref().context("Shared witness absent")?;
            witness.selected_ancestor(&authorization.claims.member_consent.claims.selected)?;
            witness.selected_ancestor(&authorization.claims.selected)?;
            if let Some(previous) = &reserve.worker_authorization {
                ensure!(previous == &authorization, "Conflicting retained lifetime worker authorization");
                return Ok(WorkerAuthorizationOutcome::Duplicate { authorization: previous.id()? });
            }
            ensure!(authorization.claims.selected == witness.latest,
                "Authorization head differs from independently retained current witness");
            ensure!(ledger.record.entries.len().checked_add(4).context("Worker entry headroom overflow")? <= ledger.limits.max_entries,
                "Worker authorization must retain receipt, claim and terminal slots");
            let required_bytes = (serde_json::to_vec(&ledger.record)?.len() as u64)
                .checked_add(authorization.canonical_bytes()?.len() as u64)
                .and_then(|bytes| bytes.checked_add(2 * MAX_RECEIPT_BYTES as u64 + 1024))
                .and_then(|bytes| bytes.checked_add(MAGIC.len() as u64 + 28))
                .and_then(|bytes| bytes.checked_add(terminal_entry_allowance().ok()?))
                .and_then(|bytes| bytes.checked_add(crate::peer_work::MAX_WORKER_CLEANUP_BYTES as u64 + 512))
                .context("Worker byte headroom overflow")?;
            ensure!(required_bytes <= ledger.limits.max_bytes && required_bytes <= ledger.write_max_bytes.unwrap_or(ledger.limits.max_bytes),
                "Worker authorization must retain bounded receipt, claim and terminal byte headroom");
            ledger.append_checked(Entry::ServiceWorkerAuthorize { at_ms, statement: Box::new(authorization.clone()) }, at)?;
            // append() readback and both real held stores must succeed BEFORE
            // signature creation. Public sign_declaration alone is no permission.
            ledger.guard()?;
            let selected = ledger.witness.as_ref().context("Shared witness absent")?.latest.clone();
            ensure!(ledger.replay.service_jobs.get(job)
                .and_then(|reserve| reserve.worker_authorization.as_ref()) == Some(&authorization),
                "Worker authorization readback differs");
            let receipt = SignedWorkerReceipt::sign_declaration(WorkerReceiptClaims {
                version: 1, account_scope: ledger.record.scope.id()?,
                authorization: authorization.id()?, selected, issued_at_ms: at_ms,
            }, &ledger.record.scope, issuer)?;
            // Retain that exact signed receipt before publishing it. A lost
            // signing/receipt-write attempt leaves only authorization audit;
            // another incoming signed declaration cannot renew permission.
            ledger.append_checked(Entry::ServiceWorkerReceipt { at_ms, receipt: Box::new(receipt.clone()) }, at)?;
            ledger.guard()?;
            ensure!(ledger.replay.service_jobs.get(job)
                .and_then(|reserve| reserve.worker_receipt.as_ref()) == Some(&receipt),
                "Signed worker receipt readback differs");
            Ok(WorkerAuthorizationOutcome::Issued { receipt: Box::new(receipt) })
        })
    }
    /// Fresh, independently selected actual authority is mandatory. Receipt
    /// verification consumes a durable claim before any worker can be started.
    /// This is crate-only; public callers cannot receive a dispatch permit.
    pub(crate) fn claim_worker_execution(
        &mut self,
        receipt: &SignedWorkerReceipt,
        selected: &AccountWitnessSelection,
        expected_quote: &Digest,
        expected_binding: &crate::peer_service_job::JobBinding,
        worker: &PublicKey,
        at_ms: u64,
    ) -> Result<super::worker::WorkerExecutionPermit> {
        self.claim_worker_execution_checked(
            receipt,
            selected,
            expected_quote,
            expected_binding,
            worker,
            (at_ms, &mut |_| Ok(())),
        )
    }
    fn claim_worker_execution_checked(
        &mut self,
        receipt: &SignedWorkerReceipt,
        selected: &AccountWitnessSelection,
        expected_quote: &Digest,
        expected_binding: &crate::peer_service_job::JobBinding,
        worker: &PublicKey,
        control: (u64, &mut impl FnMut(CommitPoint) -> Result<()>),
    ) -> Result<super::worker::WorkerExecutionPermit> {
        let (at_ms, at) = control;
        self.guarded_mutation(|ledger| {
            expected_binding.validate()?;
            receipt.verify_declaration(&ledger.record.scope)?;
            let witness = ledger.witness.as_ref().context("Shared witness absent")?;
            ensure!(&witness.latest == selected,
                "Worker requires independently selected exact current account head");
            witness.selected_ancestor(&receipt.claims.selected)?;
            let reserve = ledger.replay.service_jobs.get(&expected_binding.job).context("Unknown worker job")?;
            let authorization = reserve.worker_authorization.as_ref().context("Worker authorization absent")?;
            ensure!(authorization.id()? == receipt.claims.authorization
                && reserve.worker_receipt.as_ref() == Some(receipt)
                && reserve.quote.quote_id == *expected_quote
                && reserve.quote.claims.proposal.job == *expected_binding
                && &expected_binding.executor == worker,
                "Worker receipt differs from independently selected quote, work, generation or identity");
            witness.selected_ancestor(&authorization.claims.selected)?;
            witness.selected_ancestor(&authorization.claims.member_consent.claims.selected)?;
            ensure!(at_ms.checked_add(reserve.quote.claims.proposal.maximum_resources.elapsed_micros.div_ceil(1000))
                .context("Worker consent deadline overflow")? <= authorization.claims.expires_at_ms,
                "Worker authorization no longer covers its full consented execution duration");
            let reservation = reserve.reservation.clone();
            ledger.append_checked(Entry::ServiceWorkerClaim { at_ms, receipt: Box::new(receipt.clone()) }, at)?;
            ledger.guard()?;
            ensure!(ledger.replay.service_jobs.get(&expected_binding.job)
                .and_then(|reserve| reserve.worker_claim.as_ref()) == Some(receipt),
                "Worker claim readback differs");
            Ok(super::worker::WorkerExecutionPermit {
                binding: expected_binding.clone(), account_scope: ledger.record.scope.id()?, reservation,
            })
        })
    }
    /// Revalidate an already consumed local worker claim; never renew it.
    /// The running-job caller supplies its local clock and polls this on an
    /// admitted blocking worker. Observed refusal must stop the owned worker.
    pub(crate) fn check_running_worker(
        &self,
        account: &Digest,
        job: &Digest,
        binding: &Digest,
        reservation: &Digest,
        at_ms: u64,
    ) -> Result<()> {
        self.guarded_read(|ledger| {
            time(at_ms)?;
            ensure!(
                &ledger.record.scope.id()? == account,
                "Running worker account differs"
            );
            let reserve = ledger
                .replay
                .service_jobs
                .get(job)
                .context("Running worker reservation absent")?;
            let authorization = reserve
                .worker_authorization
                .as_ref()
                .context("Running worker authorization absent")?;
            let receipt = reserve
                .worker_receipt
                .as_ref()
                .context("Running worker receipt absent")?;
            authorization.verify_declaration(&ledger.record.scope, &reserve.quote, at_ms)?;
            receipt.verify_declaration(&ledger.record.scope)?;
            ensure!(
                ledger.replay.active_service.as_ref() == Some(job)
                    && reserve.terminal.is_none()
                    && &reserve.reservation == reservation
                    && &reserve.quote.claims.job_binding == binding
                    && reserve.worker_claim.as_ref() == Some(receipt),
                "Running worker claim is resolved or differs from protected history"
            );
            Ok(())
        })
    }
    /// Internal fixed-worker bridge. No public Ledger or arbitrary authority
    /// callback escapes this facade; actual held stores are checked twice.
    pub(crate) fn with_worker_ledger<T>(
        &self,
        operation: impl FnOnce(&Ledger) -> Result<T>,
    ) -> Result<T> {
        self.guarded_read(operation)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::peer_service_time::{
        FairUse, OutcomeRules, RamBasis, ServicePolicyClaims, ServiceTariff,
    };

    fn service_resource(elapsed: u64) -> ServiceResourceTime {
        ServiceResourceTime {
            elapsed_micros: elapsed,
            cpu_micros: 0,
            ram_mib_micros: 0,
            transferred_bytes: 0,
        }
    }
    fn fixture() -> Result<(
        tempfile::TempDir,
        Scope,
        VerifiedServicePolicy,
        SigningKey,
        SignedCharisGrant,
    )> {
        let temporary = tempfile::tempdir()?;
        let issuer = SigningKey::from_slice(&[96; 32])?;
        let mut policy = Policy::new(7, 3)?;
        policy.charis_approval = Some(CharisApproval {
            eligibility_policy: Digest::hash(b"synthetic independent witness eligibility policy"),
        });
        let signed = SignedServicePolicy::issue(
            ServicePolicyClaims {
                version: 1,
                room: "synthetic_witnessed_authority_room".into(),
                issuer: PublicKey::from_signing_key(&issuer),
                tariffs: vec![ServiceTariff {
                    kind: ServiceKind::CitedSearch,
                    weights: service_resource(1),
                    weighted_resource_time_per_turn: 1000,
                    max_resources: service_resource(1_000_000),
                    max_turns_per_job: 1000,
                    ram_basis: RamBasis::ReservedAddressSpaceDuration,
                    outcomes: OutcomeRules {
                        completed: ChargeBasis::AttestedResourceTime,
                        not_started: ChargeBasis::NoCharge,
                        canceled_reaped: ChargeBasis::NoCharge,
                        failed_reaped: ChargeBasis::AttestedResourceTime,
                        uncertain_closed: ChargeBasis::ReservationCeiling,
                    },
                }],
                fairness: FairUse {
                    max_concurrent_jobs: 1,
                    max_jobs_per_window: 100,
                    max_turns_per_window: 1000,
                    max_consumed_resources: service_resource(1_000_000_000),
                    max_reservation_lifetime_ms: 1000,
                    max_settlement_delay_ms: 60_000,
                },
            },
            &issuer,
        )?;
        let installed = signed.verify(
            &signed.claims.room,
            &signed.claims.issuer,
            &signed.claims.id()?,
        )?;
        policy.service = Some(ServicePin {
            policy_id: installed.id().clone(),
        });
        let scope = Scope {
            room: signed.claims.room,
            member: PublicKey::from_signing_key(&SigningKey::from_slice(&[97; 32])?),
            issuer: PublicKey::from_signing_key(&issuer),
            policy,
        };
        let grant = SignedCharisGrant::issue(
            CharisGrantClaims {
                version: 1,
                account_scope: scope.id()?,
                eligibility_policy: scope
                    .policy
                    .charis_approval
                    .as_ref()
                    .unwrap()
                    .eligibility_policy
                    .clone(),
                eligibility_decision: Digest::hash(
                    b"synthetic witness issuer-approved eligibility",
                ),
                window_start_ms: 0,
                issued_at_ms: 1000,
                expires_at_ms: 2000,
            },
            &scope,
            &issuer,
        )?;
        Ok((temporary, scope, installed, issuer, grant))
    }
    fn owner(
        temporary: &tempfile::TempDir,
        scope: &Scope,
        installed: &VerifiedServicePolicy,
    ) -> Result<SharedAccountOwner> {
        SharedAccountOwner::create(
            &temporary.path().join("account"),
            &[0x98; 32],
            scope,
            installed,
            &temporary.path().join("independent-witness"),
            "explicit synthetic independent witness passphrase",
        )
    }

    #[test]
    fn witnessed_account_creation_is_explicit_distinct_and_reopen_requires_complete_selected_floor(
    ) -> Result<()> {
        let (temporary, scope, installed, _, grant) = fixture()?;
        let account = temporary.path().join("account");
        let witness = temporary.path().join("independent-witness");
        let mut owned = owner(&temporary, &scope, &installed)?;
        let bootstrap = owned.selection()?;
        assert_eq!(bootstrap.head.entries, 0);
        assert_eq!(owned.view(1000)?.balance, 0);
        assert_eq!(
            owned.claim_charis_approved(&grant, 1000)?,
            CharisOutcome::Granted { amount: 7 }
        );
        let current = owned.selection()?;
        assert_eq!(current.head.entries, 1);
        assert_ne!(bootstrap.head.revision, current.head.revision);
        drop(owned);
        assert!(SharedAccountOwner::open(
            &account,
            &[0x98; 32],
            &scope,
            &witness,
            "wrong passphrase",
            &current
        )
        .is_err());
        assert!(SharedAccountOwner::open(
            &account,
            &[0x98; 32],
            &scope,
            &witness,
            "explicit synthetic independent witness passphrase",
            &bootstrap
        )
        .is_err());
        let mut reopened = SharedAccountOwner::open(
            &account,
            &[0x98; 32],
            &scope,
            &witness,
            "explicit synthetic independent witness passphrase",
            &current,
        )?;
        let before = fs::read(account.join(RECORD))?;
        assert_eq!(
            reopened.claim_charis_approved(&grant, 1001)?,
            CharisOutcome::Duplicate
        );
        assert_eq!(reopened.selection()?, current);
        assert_eq!(fs::read(account.join(RECORD))?, before);
        assert!(!reopened.view(1001)?.global_consensus);
        Ok(())
    }

    #[test]
    fn current_independent_witness_rejects_restored_account_bytes_and_never_repairs_them(
    ) -> Result<()> {
        let (temporary, scope, installed, _, grant) = fixture()?;
        let account = temporary.path().join("account");
        let witness = temporary.path().join("independent-witness");
        let mut owned = owner(&temporary, &scope, &installed)?;
        let old = fs::read(account.join(RECORD))?;
        owned.claim_charis_approved(&grant, 1000)?;
        let current = owned.selection()?;
        let new = fs::read(account.join(RECORD))?;
        drop(owned);
        fs::write(account.join(RECORD), &old)?;
        assert!(SharedAccountOwner::open(
            &account,
            &[0x98; 32],
            &scope,
            &witness,
            "explicit synthetic independent witness passphrase",
            &current
        )
        .is_err());
        assert_eq!(fs::read(account.join(RECORD))?, old);
        fs::write(account.join(RECORD), &new)?;
        let restored = SharedAccountOwner::open(
            &account,
            &[0x98; 32],
            &scope,
            &witness,
            "explicit synthetic independent witness passphrase",
            &current,
        )?;
        assert_eq!(restored.view(1000)?.balance, 7);
        assert_eq!(restored.selection()?, current);
        Ok(())
    }

    #[test]
    fn independently_retained_newer_floor_rejects_restoration_of_both_account_and_witness(
    ) -> Result<()> {
        use std::os::unix::fs::MetadataExt;

        #[derive(Debug, PartialEq, Eq)]
        struct RetainedFile {
            path: PathBuf,
            device: u64,
            inode: u64,
            mode: u32,
            links: u64,
            bytes: Vec<u8>,
        }
        fn retained_files(directory: &Path) -> Result<Vec<RetainedFile>> {
            let mut files = Vec::new();
            for entry in fs::read_dir(directory)? {
                let path = entry?.path();
                let metadata = fs::symlink_metadata(&path)?;
                ensure!(metadata.is_file(), "Expected original fixture files");
                files.push(RetainedFile {
                    bytes: fs::read(&path)?,
                    path,
                    device: metadata.dev(),
                    inode: metadata.ino(),
                    mode: metadata.mode(),
                    links: metadata.nlink(),
                });
            }
            files.sort_by(|left, right| left.path.cmp(&right.path));
            Ok(files)
        }

        let (temporary, scope, installed, _, grant) = fixture()?;
        let account = temporary.path().join("account");
        let witness = temporary.path().join("independent-witness");
        let mut owned = owner(&temporary, &scope, &installed)?;
        let bootstrap = owned.selection()?;
        let old_account = fs::read(account.join(RECORD))?;
        let old_witness = fs::read(witness.join(witness_name(0)))?;
        assert_eq!(bootstrap.head.entries, 0);
        assert_eq!(
            owned.claim_charis_approved(&grant, 1000)?,
            CharisOutcome::Granted { amount: 7 }
        );
        // This newer selection is retained independently before either store
        // is restored. It is never selected from the later survivor inventory.
        let current = owned.selection()?;
        assert_eq!(current.head.entries, 1);
        assert_ne!(current, bootstrap);
        drop(owned);

        fs::write(account.join(RECORD), &old_account)?;
        fs::write(witness.join(witness_name(0)), &old_witness)?;
        fs::remove_file(witness.join(witness_name(1)))?;
        let before_account = retained_files(&account)?;
        let before_witness = retained_files(&witness)?;
        assert_eq!(before_account.len(), 2);
        assert_eq!(before_witness.len(), 1);
        for _ in 0..2 {
            assert!(SharedAccountOwner::open(
                &account,
                &[0x98; 32],
                &scope,
                &witness,
                "explicit synthetic independent witness passphrase",
                &current
            )
            .is_err());
            assert_eq!(retained_files(&account)?, before_account);
            assert_eq!(retained_files(&witness)?, before_witness);
        }
        // Restoring the independent selection itself remains outside this
        // local defense. This test grants no global clone/rollback protection.
        Ok(())
    }

    #[test]
    fn cloned_account_cannot_compete_for_same_witness_and_old_clone_stays_denied_after_owner_drop(
    ) -> Result<()> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let (temporary, scope, installed, _, grant) = fixture()?;
        let mut owned = owner(&temporary, &scope, &installed)?;
        let bootstrap = owned.selection()?;
        let clone = temporary.path().join("copied-account");
        fs::DirBuilder::new().mode(0o700).create(&clone)?;
        for name in [RECORD, PROCESS] {
            fs::copy(
                temporary.path().join("account").join(name),
                clone.join(name),
            )?;
            fs::set_permissions(clone.join(name), fs::Permissions::from_mode(0o600))?;
        }
        let witness = temporary.path().join("independent-witness");
        assert!(SharedAccountOwner::open(
            &clone,
            &[0x98; 32],
            &scope,
            &witness,
            "explicit synthetic independent witness passphrase",
            &bootstrap
        )
        .is_err());
        owned.claim_charis_approved(&grant, 1000)?;
        let current = owned.selection()?;
        drop(owned);
        let before = fs::read(clone.join(RECORD))?;
        assert!(SharedAccountOwner::open(
            &clone,
            &[0x98; 32],
            &scope,
            &witness,
            "explicit synthetic independent witness passphrase",
            &current
        )
        .is_err());
        assert_eq!(fs::read(clone.join(RECORD))?, before);
        Ok(())
    }

    #[test]
    fn witness_substitution_error_is_sticky_even_after_exact_file_bytes_are_restored() -> Result<()>
    {
        let (temporary, scope, installed, _, grant) = fixture()?;
        let mut owned = owner(&temporary, &scope, &installed)?;
        let file = temporary
            .path()
            .join("independent-witness")
            .join(witness_name(0));
        let original = fs::read(&file)?;
        let mut changed = original.clone();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(&file, changed)?;
        assert!(owned.claim_charis_approved(&grant, 1000).is_err());
        fs::write(&file, original)?;
        assert!(owned.selection().is_err());
        assert!(owned.view(1000).is_err());
        assert!(owned.claim_charis_approved(&grant, 1000).is_err());
        Ok(())
    }

    #[test]
    fn witness_intent_before_failed_account_commit_is_preserved_and_reopen_cannot_adopt_or_repair(
    ) -> Result<()> {
        let (temporary, scope, installed, _, grant) = fixture()?;
        let mut owned = owner(&temporary, &scope, &installed)?;
        let bootstrap = owned.selection()?;
        let original = fs::read(temporary.path().join("account").join(RECORD))?;
        // Actual parent's durable write hook: the witness append completes,
        // then account I/O is denied before creating its temporary output.
        let entry = Entry::ApprovedCharis {
            at_ms: 1000,
            grant: Box::new(grant),
        };
        let result = owned.ledger.guarded_service_mutation(|ledger| {
            ledger.append_checked(entry, &mut |point| {
                if point == CommitPoint::BeforeCreate {
                    anyhow::bail!("Synthetic account I/O failure after actual witness commit");
                }
                Ok(())
            })
        });
        assert!(result.is_err());
        assert!(owned.selection().is_err());
        assert_eq!(
            fs::read(temporary.path().join("account").join(RECORD))?,
            original
        );
        let pending = temporary
            .path()
            .join("independent-witness")
            .join(witness_name(1));
        assert!(pending.is_file());
        let pending_bytes = fs::read(&pending)?;
        drop(owned);
        assert!(SharedAccountOwner::open(
            &temporary.path().join("account"),
            &[0x98; 32],
            &scope,
            &temporary.path().join("independent-witness"),
            "explicit synthetic independent witness passphrase",
            &bootstrap
        )
        .is_err());
        assert_eq!(fs::read(&pending)?, pending_bytes);
        assert_eq!(
            fs::read(temporary.path().join("account").join(RECORD))?,
            original
        );
        Ok(())
    }

    fn proposal(scope: &Scope, label: &[u8]) -> Result<ServiceProposal> {
        use crate::{peer_remote_work::WorkScope, peer_service_job::JobBinding};
        Ok(ServiceProposal {
            job: JobBinding {
                job: Digest::hash(label),
                input: Digest::hash(b"synthetic witnessed member input"),
                kind: ServiceKind::CitedSearch,
                genesis: Digest::hash(b"synthetic witnessed genesis"),
                checkpoint: Digest::hash(b"synthetic witnessed checkpoint"),
                epoch: 1,
                approved_release: Digest::hash(b"synthetic witnessed approved release"),
                requester_work: WorkScope::new(Digest::hash(b"synthetic member scope"), 1)?,
                executor: scope.member.clone(),
                executor_work: WorkScope::new(Digest::hash(b"synthetic executor scope"), 1)?,
                request: None,
            },
            maximum_resources: service_resource(1500),
            expires_at_ms: 2000,
        })
    }
    fn member_consent(
        owned: &SharedAccountOwner,
        scope: &Scope,
        quote: &ServiceQuote,
    ) -> Result<SignedAccountServiceConsent> {
        let selected = owned.selection()?;
        SignedAccountServiceConsent::issue(
            AccountServiceConsentClaims {
                version: 1,
                account_scope: scope.id()?,
                selected: selected.clone(),
                member: scope.member.clone(),
                job: quote.claims.proposal.job.job.clone(),
                consent: ServiceConsent {
                    quote_id: quote.quote_id.clone(),
                    maximum_turns: quote.claims.maximum_turns,
                },
                issued_at_ms: quote.claims.quoted_at_ms,
                expires_at_ms: quote.claims.proposal.expires_at_ms,
            },
            scope,
            &selected,
            quote,
            &SigningKey::from_slice(&[97; 32])?,
        )
    }

    #[test]
    fn witnessed_member_reservation_is_exact_once_only_and_reopen_refuses_old_floors() -> Result<()>
    {
        let (temporary, scope, installed, _, grant) = fixture()?;
        let mut owned = owner(&temporary, &scope, &installed)?;
        owned.claim_charis_approved(&grant, 1000)?;
        let before = owned.selection()?;
        let declared = proposal(&scope, b"actual member first reservation")?;
        let quote = owned.quote_service_reservation(&declared, 1000)?;
        let request = member_consent(&owned, &scope, &quote)?;
        assert_eq!(quote.claims.maximum_turns, 2);
        assert!(matches!(
            owned.reserve_member_service(&quote, &request, 1000)?,
            ReserveOutcome::Reserved { .. }
        ));
        let current = owned.selection()?;
        assert_eq!(current.head.entries, before.head.entries + 1);
        let bytes = fs::read(temporary.path().join("account").join(RECORD))?;
        assert!(matches!(
            owned.reserve_member_service(&quote, &request, 1001)?,
            ReserveOutcome::Duplicate { .. }
        ));
        assert_eq!(owned.selection()?, current);
        assert_eq!(
            fs::read(temporary.path().join("account").join(RECORD))?,
            bytes
        );
        assert_eq!(owned.view(1001)?.balance, 5);
        assert!(
            !owned
                .service_status(&declared.job.job, 1001)?
                .execution_permission
        );
        drop(owned);
        assert!(SharedAccountOwner::open(
            &temporary.path().join("account"),
            &[0x98; 32],
            &scope,
            &temporary.path().join("independent-witness"),
            "explicit synthetic independent witness passphrase",
            &before
        )
        .is_err());
        let mut reopened = SharedAccountOwner::open(
            &temporary.path().join("account"),
            &[0x98; 32],
            &scope,
            &temporary.path().join("independent-witness"),
            "explicit synthetic independent witness passphrase",
            &current,
        )?;
        assert!(matches!(
            reopened.reserve_member_service(&quote, &request, 1001)?,
            ReserveOutcome::Duplicate { .. }
        ));
        assert_eq!(reopened.selection()?, current);
        Ok(())
    }

    #[test]
    fn witnessed_member_cannot_supply_balance_set_price_change_quote_or_use_issuer_as_member(
    ) -> Result<()> {
        let (temporary, scope, installed, issuer, grant) = fixture()?;
        let mut owned = owner(&temporary, &scope, &installed)?;
        owned.claim_charis_approved(&grant, 1000)?;
        let quote = owned
            .quote_service_reservation(&proposal(&scope, b"member signature refusal")?, 1000)?;
        let request = member_consent(&owned, &scope, &quote)?;
        let before = owned.selection()?;
        assert!(SignedAccountServiceConsent::issue(
            request.claims.clone(),
            &scope,
            &before,
            &quote,
            &issuer
        )
        .is_err());
        for case in 0..4 {
            let mut forged = request.clone();
            match case {
                0 => forged.claims.consent.maximum_turns = 1,
                1 => forged.claims.job = Digest::hash(b"different job"),
                2 => {
                    forged.claims.selected.head.revision =
                        Digest::hash(b"incoming forged balance head")
                }
                _ => forged.claims.issued_at_ms = 999,
            }
            assert!(owned.reserve_member_service(&quote, &forged, 1000).is_err());
            assert_eq!(owned.selection()?, before);
        }
        assert!(owned
            .reserve_member_service(&quote, &request, 2000)
            .is_err());
        assert_eq!(owned.view(1000)?.balance, 7);
        assert!(matches!(
            owned.reserve_member_service(&quote, &request, 1000)?,
            ReserveOutcome::Reserved { .. }
        ));
        Ok(())
    }

    #[test]
    fn witnessed_signed_member_consent_wire_is_bounded_canonical_and_object_only() -> Result<()> {
        let (temporary, scope, installed, _, grant) = fixture()?;
        let mut owned = owner(&temporary, &scope, &installed)?;
        owned.claim_charis_approved(&grant, 1000)?;
        let quote = owned.quote_service_reservation(
            &proposal(&scope, b"signed consent canonical grammar")?,
            1000,
        )?;
        let request = member_consent(&owned, &scope, &quote)?;
        let bytes = request.canonical_bytes()?;
        assert_eq!(
            SignedAccountServiceConsent::parse_canonical(&bytes)?,
            request
        );
        let duplicate = String::from_utf8(bytes.clone())?.replacen(
            "\"version\":1",
            "\"version\":1,\"version\":1",
            1,
        );
        assert!(SignedAccountServiceConsent::parse_canonical(duplicate.as_bytes()).is_err());
        let mut alias: serde_json::Value = serde_json::from_slice(&bytes)?;
        alias["claims"]["consent"] =
            serde_json::json!([quote.quote_id, quote.claims.maximum_turns]);
        assert!(
            SignedAccountServiceConsent::parse_canonical(&serde_json::to_vec(&alias)?).is_err()
        );
        let mut unknown: serde_json::Value = serde_json::from_slice(&bytes)?;
        unknown["claims"]["balance"] = serde_json::json!(1_000_000);
        assert!(
            SignedAccountServiceConsent::parse_canonical(&serde_json::to_vec(&unknown)?).is_err()
        );
        assert!(
            SignedAccountServiceConsent::parse_canonical(&vec![b' '; MAX_RECEIPT_BYTES + 1])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn witnessed_issuer_terminal_releases_actual_hold_once_and_retains_fraction_after_reopen(
    ) -> Result<()> {
        use crate::peer_service_job::{ServiceInterval, SettlementClaims};
        let (temporary, scope, installed, issuer, grant) = fixture()?;
        let mut owned = owner(&temporary, &scope, &installed)?;
        owned.claim_charis_approved(&grant, 1000)?;
        let declared = proposal(&scope, b"witnessed settled exact original job")?;
        let quote = owned.quote_service_reservation(&declared, 1000)?;
        let request = member_consent(&owned, &scope, &quote)?;
        let reservation = match owned.reserve_member_service(&quote, &request, 1000)? {
            ReserveOutcome::Reserved { reservation } => reservation,
            _ => anyhow::bail!("Initial actual reserve required"),
        };
        let context = ServiceContext::new(&scope, &installed)?;
        let checked = quote.check(&context, &quote.quote_id, 1000)?;
        let terminal = TerminalContext::new(&context, &checked, &reservation)?;
        let statement = SignedSettlement::issue(
            SettlementClaims {
                version: 1,
                account_scope: scope.id()?,
                service_policy: installed.id().clone(),
                reservation,
                job_binding: declared.job.id()?,
                original_window_start_ms: 0,
                outcome: ServiceOutcome::Completed,
                resources: service_resource(750),
                interval: Some(ServiceInterval {
                    started_at_ms: 1000,
                    elapsed_micros: 750,
                }),
                output: Some(Digest::hash(b"issuer selected useful output")),
                issued_at_ms: 1001,
                issuer: scope.issuer.clone(),
            },
            &terminal,
            &issuer,
        )?;
        // Service costs use cumulative ceilings, distinct from earning floors:
        // ceil(1500/1000) holds two turns; ceil(750/1000) consumes one and
        // returns the unused one, leaving the original seven minus one.
        assert_eq!(quote.claims.maximum_turns, 2);
        let expected_first =
            installed.quote(ServiceKind::CitedSearch, &service_resource(750), 0)?;
        assert_eq!(expected_first.amount, 1);
        let first_audit = match owned.settle_service(&statement, 1001)? {
            SettleOutcome::Settled { audit } => audit,
            _ => anyhow::bail!("First actual signed settlement required"),
        };
        assert_eq!(
            (
                first_audit.maximum_held_turns,
                first_audit.charged_turns,
                first_audit.refunded_turns
            ),
            (2, 1, 1)
        );
        let current = owned.selection()?;
        let bytes = fs::read(temporary.path().join("account").join(RECORD))?;
        assert!(matches!(
            owned.settle_service(&statement, 1001)?,
            SettleOutcome::Duplicate { .. }
        ));
        assert_eq!(owned.selection()?, current);
        assert_eq!(
            fs::read(temporary.path().join("account").join(RECORD))?,
            bytes
        );
        assert_eq!(owned.view(1001)?.balance, 6);
        drop(owned);
        let mut reopened = SharedAccountOwner::open(
            &temporary.path().join("account"),
            &[0x98; 32],
            &scope,
            &temporary.path().join("independent-witness"),
            "explicit synthetic independent witness passphrase",
            &current,
        )?;
        assert!(matches!(
            reopened.settle_service(&statement, 1001)?,
            SettleOutcome::Duplicate { .. }
        ));
        let mut next = proposal(&scope, b"next exact witnessed job")?;
        next.maximum_resources = service_resource(250);
        let next_quote = reopened.quote_service_reservation(&next, 1001)?;
        // The retained first 750 plus the next 250 reach exactly one turn:
        // ceil(1000/1000) - ceil(750/1000) == 0. Reopen must retain this
        // fraction; independently rounding every job would charge a second turn.
        let expected_next =
            installed.quote(ServiceKind::CitedSearch, &service_resource(250), 750)?;
        assert_eq!(
            (
                expected_next.turns_before,
                expected_next.turns_after,
                expected_next.amount
            ),
            (1, 1, 0)
        );
        assert_eq!(next_quote.claims.maximum_turns, 0);
        assert_eq!(reopened.selection()?, current);
        let next_request = member_consent(&reopened, &scope, &next_quote)?;
        let next_reservation =
            match reopened.reserve_member_service(&next_quote, &next_request, 1001)? {
                ReserveOutcome::Reserved { reservation } => reservation,
                _ => anyhow::bail!("Second actual exact reservation required"),
            };
        let next_checked = next_quote.check(&context, &next_quote.quote_id, 1001)?;
        let next_terminal = TerminalContext::new(&context, &next_checked, &next_reservation)?;
        let next_statement = SignedSettlement::issue(
            SettlementClaims {
                version: 1,
                account_scope: scope.id()?,
                service_policy: installed.id().clone(),
                reservation: next_reservation,
                job_binding: next.job.id()?,
                original_window_start_ms: 0,
                outcome: ServiceOutcome::Completed,
                resources: service_resource(250),
                interval: Some(ServiceInterval {
                    started_at_ms: 1001,
                    elapsed_micros: 250,
                }),
                output: Some(Digest::hash(b"second explicitly accepted useful output")),
                issued_at_ms: 1002,
                issuer: scope.issuer.clone(),
            },
            &next_terminal,
            &issuer,
        )?;
        let second_audit = match reopened.settle_service(&next_statement, 1002)? {
            SettleOutcome::Settled { audit } => audit,
            _ => anyhow::bail!("Second actual issuer settlement required"),
        };
        assert_eq!(
            (
                second_audit.maximum_held_turns,
                second_audit.charged_turns,
                second_audit.refunded_turns
            ),
            (0, 0, 0)
        );
        let final_selection = reopened.selection()?;
        let final_bytes = fs::read(temporary.path().join("account").join(RECORD))?;
        assert!(matches!(
            reopened.settle_service(&next_statement, 1002)?,
            SettleOutcome::Duplicate { .. }
        ));
        assert_eq!(reopened.selection()?, final_selection);
        assert_eq!(
            fs::read(temporary.path().join("account").join(RECORD))?,
            final_bytes
        );
        drop(reopened);
        let final_owner = SharedAccountOwner::open(
            &temporary.path().join("account"),
            &[0x98; 32],
            &scope,
            &temporary.path().join("independent-witness"),
            "explicit synthetic independent witness passphrase",
            &final_selection,
        )?;
        assert_eq!(final_owner.view(1002)?.balance, 6);
        assert_eq!(
            final_owner
                .ledger
                .replay
                .service_accounting
                .weighted(ServiceKind::CitedSearch),
            1000
        );
        assert_eq!(
            final_owner.ledger.replay.service_accounting.charged_turns,
            1
        );
        assert_eq!(
            final_owner.ledger.replay.service_accounting.resources,
            service_resource(1000)
        );
        assert_eq!(final_owner.selection()?, final_selection);
        Ok(())
    }
    #[test]
    fn witnessed_authority_rejects_aliased_member_issuer_before_creation_or_retained_open(
    ) -> Result<()> {
        let (temporary, mut scope, installed, _, _) = fixture()?;
        scope.member = scope.issuer.clone();
        // Existing legacy scope validity is preserved; the new shared facade
        // requires separate requester and issuer roles before filesystem work.
        scope.validate()?;
        let account = temporary.path().join("aliased-account");
        let witness_path = temporary.path().join("aliased-witness");
        assert!(SharedAccountOwner::create(
            &account,
            &[0x99; 32],
            &scope,
            &installed,
            &witness_path,
            "explicit synthetic aliased-role passphrase"
        )
        .is_err());
        assert!(!account.exists() && !witness_path.exists());
        // Independently create a valid legacy account and witness to ensure
        // facade reopen rejects aliased roles rather than relying on absence.
        let ledger = Ledger::create_with_service_policy(&account, &[0x99; 32], &scope, &installed)?;
        let witness = AccountWitness::create(
            &witness_path,
            "explicit synthetic aliased-role passphrase",
            &scope,
            &AccountHead::of(&ledger)?,
        )?;
        let selected = witness.latest.clone();
        let account_bytes = fs::read(account.join(RECORD))?;
        let witness_bytes = fs::read(witness_path.join(witness_name(0)))?;
        drop(ledger);
        drop(witness);
        assert!(SharedAccountOwner::open(
            &account,
            &[0x99; 32],
            &scope,
            &witness_path,
            "explicit synthetic aliased-role passphrase",
            &selected
        )
        .is_err());
        assert_eq!(fs::read(account.join(RECORD))?, account_bytes);
        assert_eq!(fs::read(witness_path.join(witness_name(0)))?, witness_bytes);
        Ok(())
    }
    #[test]
    fn witnessed_read_storage_failure_stays_denied_after_exact_account_bytes_are_restored(
    ) -> Result<()> {
        for method in 0..4 {
            let (temporary, scope, installed, _, grant) = fixture()?;
            let mut owned = owner(&temporary, &scope, &installed)?;
            owned.claim_charis_approved(&grant, 1000)?;
            let selected = owned.selection()?;
            let path = temporary.path().join("account").join(RECORD);
            let original = fs::read(&path)?;
            let mut corrupt = original.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            fs::write(&path, &corrupt)?;
            match method {
                0 => assert!(owned.view(1000).is_err()),
                1 => assert!(owned.selection().is_err()),
                2 => assert!(owned
                    .quote_service_reservation(&proposal(&scope, b"corrupt read quote")?, 1000)
                    .is_err()),
                _ => assert!(owned
                    .service_status(&Digest::hash(b"absent status"), 1000)
                    .is_err()),
            }
            assert!(owned.failed.get());
            fs::write(&path, &original)?;
            assert!(owned.view(1000).is_err());
            assert!(owned.selection().is_err());
            assert!(owned.claim_charis_approved(&grant, 1000).is_err());
            assert_eq!(fs::read(&path)?, original);
            drop(owned);
            let reopened = SharedAccountOwner::open(
                &temporary.path().join("account"),
                &[0x98; 32],
                &scope,
                &temporary.path().join("independent-witness"),
                "explicit synthetic independent witness passphrase",
                &selected,
            )?;
            assert_eq!(reopened.view(1000)?.balance, 7);
        }
        Ok(())
    }

    #[test]
    fn witnessed_account_initial_error_and_prior_facade_poison_still_inspect_actual_witness(
    ) -> Result<()> {
        for (prior_poison, inode_replacement) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let (temporary, scope, installed, _, grant) = fixture()?;
            let mut owned = owner(&temporary, &scope, &installed)?;
            owned.claim_charis_approved(&grant, 1000)?;
            let account = temporary.path().join("account").join(RECORD);
            let original_account = fs::read(&account)?;
            let mut corrupt_account = original_account.clone();
            *corrupt_account.last_mut().unwrap() ^= 1;
            fs::write(&account, &corrupt_account)?;
            if prior_poison {
                assert!(owned.view(1000).is_err());
                assert!(owned.failed.get());
                fs::write(&account, &original_account)?;
                assert!(!owned.ledger.witness.as_ref().unwrap().failed.get());
            }
            let witness = temporary
                .path()
                .join("independent-witness")
                .join(witness_name(1));
            let original_witness = fs::read(&witness)?;
            let previous_inode = witness.with_extension("held-original");
            if inode_replacement {
                fs::rename(&witness, &previous_inode)?;
                let mut replacement = private_file(&witness, true)?;
                replacement.write_all(&original_witness)?;
                replacement.sync_all()?;
                // Move the original outside the selected witness inventory;
                // inventory alone remains intact, so the held inode matters.
                fs::rename(&previous_inode, temporary.path().join("held-original"))?;
            } else {
                let mut corrupt_witness = original_witness.clone();
                *corrupt_witness.last_mut().unwrap() ^= 1;
                fs::write(&witness, &corrupt_witness)?;
            }
            assert!(owned.selection().is_err());
            // Account failure or prior facade poison cannot skip this actual
            // independent witness observation and its permanent refusal state.
            assert!(owned.ledger.witness.as_ref().unwrap().failed.get());
            fs::write(&account, &original_account)?;
            fs::write(&witness, &original_witness)?;
            assert!(owned.view(1000).is_err());
            assert!(owned.claim_charis_approved(&grant, 1000).is_err());
        }
        Ok(())
    }

    #[test]
    fn witnessed_denied_and_successful_calculations_postcheck_actual_account_and_poison(
    ) -> Result<()> {
        for denied in [false, true] {
            let (temporary, scope, installed, _, _) = fixture()?;
            let owned = owner(&temporary, &scope, &installed)?;
            let path = temporary.path().join("account").join(RECORD);
            let original = fs::read(&path)?;
            let result = owned.guarded_read(|_| {
                let mut corrupt = original.clone();
                *corrupt.last_mut().unwrap() ^= 1;
                fs::write(&path, &corrupt)?;
                if denied {
                    Err(anyhow::anyhow!("Synthetic business denial"))
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err());
            assert!(owned.failed.get());
            fs::write(&path, &original)?;
            assert!(owned.selection().is_err());
        }
        Ok(())
    }

    #[test]
    fn witnessed_business_signature_quote_expiry_denials_do_not_poison_intact_owner() -> Result<()>
    {
        let (temporary, scope, installed, _, grant) = fixture()?;
        let mut owned = owner(&temporary, &scope, &installed)?;
        owned.claim_charis_approved(&grant, 1000)?;
        let selected = owned.selection()?;
        let quote = owned
            .quote_service_reservation(&proposal(&scope, b"healthy business refusal")?, 1000)?;
        let request = member_consent(&owned, &scope, &quote)?;
        let mut forged = request.clone();
        forged.claims.job = Digest::hash(b"changed signed job");
        assert!(owned.reserve_member_service(&quote, &forged, 1000).is_err());
        assert!(owned
            .reserve_member_service(&quote, &request, 2000)
            .is_err());
        let mut excessive = proposal(&scope, b"excessive immutable quote")?;
        excessive.maximum_resources = service_resource(1_000_001);
        assert!(owned.quote_service_reservation(&excessive, 1000).is_err());
        assert!(!owned.failed.get());
        assert_eq!(owned.selection()?, selected);
        assert_eq!(owned.view(1000)?.balance, 7);
        assert!(matches!(
            owned.reserve_member_service(&quote, &request, 1000)?,
            ReserveOutcome::Reserved { .. }
        ));
        Ok(())
    }
    #[test]
    fn witnessed_logical_mismatch_still_observes_actual_held_successor_bytes() -> Result<()> {
        let (temporary, scope, installed, _, _) = fixture()?;
        let mut owned = owner(&temporary, &scope, &installed)?;
        let before = AccountHead::of(&owned.ledger)?;
        let after = AccountHead {
            entries: before.entries + 1,
            revision: Digest::hash(b"synthetic denied account append candidate"),
        };
        let witness = owned.ledger.witness.as_mut().unwrap();
        // The real append-only witness commits before its associated account
        // write. A denied account commit deliberately leaves the old account.
        witness.commit_intent(&scope, &before, &after)?;
        assert!(witness.check_current(&scope, &before).is_err());
        let successor = temporary
            .path()
            .join("independent-witness")
            .join(witness_name(1));
        let mut bytes = fs::read(&successor)?;
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&successor, bytes)?;
        // This lower observation has no logical/sticky early return. Its exact
        // actual-byte error proves the successor is read despite refusal.
        let error = witness.observe_retained_files().unwrap_err();
        assert!(error.to_string().contains("Actual witness record differs"));
        assert!(owned.selection().is_err());
        Ok(())
    }
    include!("witnessed_preparation_tests.rs");

    mod worker_declaration {
        use super::*;
        include!("worker_declaration_tests.rs");
    }

    mod worker_account {
        use super::*;
        include!("worker_account_tests.rs");
    }
}
