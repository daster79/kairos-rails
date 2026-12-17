//! Independent passphrase-protected governance keys and durable approval slots.
//! A slot must be reserved successfully before the caller releases a signature.
use crate::{crypto, peer_governance::Digest};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use p256::ecdsa::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

pub const MAX_PASSPHRASE_BYTES: usize = 4096;
pub const MAX_LOCK_SLOTS: usize = 10_000;
const MAX_KEY_BYTES: u64 = 16_384;
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
const KEY_DOMAIN: &str = "kairos-governor-key-v1";
const KEY_PURPOSE: &str = "signer";
const SCRYPT_N: u64 = 32_768;
const SCRYPT_R: u64 = 8;
const SCRYPT_P: u64 = 1;
const SCRYPT_MAXMEM: u64 = 64 * 1024 * 1024;
const MARKER: &str = "governor.json";
const HISTORY: &str = "votes.json";
const PROCESS: &str = "process.lock";

fn lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn canonical_public(value: &str) -> Result<()> {
    ensure!(
        lowercase_hex(value, 66),
        "Expected a canonical compressed governor key"
    );
    let bytes = hex::decode(value)?;
    ensure!(
        [2, 3].contains(&bytes[0]),
        "Expected a compressed governor key"
    );
    let key = VerifyingKey::from_sec1_bytes(&bytes)?;
    ensure!(
        hex::encode(key.to_sec1_point(true).as_bytes()) == value,
        "Noncanonical governor key"
    );
    Ok(())
}

fn public(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_sec1_point(true).as_bytes())
}

fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}
impl FileId {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                dev: metadata.dev(),
                ino: metadata.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            Self {}
        }
    }
}

fn generate_signing_key() -> Result<SigningKey> {
    let mut candidate = Zeroizing::new([0u8; 32]);
    for _ in 0..64 {
        getrandom::fill(candidate.as_mut_slice())
            .map_err(|_| anyhow::anyhow!("Governor signing key entropy unavailable"))?;
        if let Ok(key) = SigningKey::from_slice(candidate.as_slice()) {
            return Ok(key);
        }
    }
    anyhow::bail!("Unable to sample a valid P-256 governor signing key")
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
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
        "Governance path must not contain dot or parent aliases"
    );
    Ok(path)
}

fn absolute_file(path: &Path) -> Result<PathBuf> {
    let path = absolute_path(path)?;
    ensure!(path.file_name().is_some(), "Governance filename required");
    Ok(path)
}

fn same_metadata(held: &fs::Metadata, observed: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            held.dev() == observed.dev() && held.ino() == observed.ino(),
            "Governance file or directory was replaced"
        );
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (held, observed);
        anyhow::bail!(
            "Governance signer custody requires a Unix filesystem with private permissions and stable lock identity"
        )
    }
}

fn same_file(file: &File, metadata: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        let held = file.metadata()?;
        same_metadata(&held, metadata)
    }
    #[cfg(not(unix))]
    {
        let _ = (file, metadata);
        anyhow::bail!(
            "Governance signer custody requires a Unix filesystem with private permissions and stable lock identity"
        )
    }
}

fn controlled_directory(path: &Path, exact_0700: bool) -> Result<fs::Metadata> {
    let absolute = absolute_path(path)?;
    let components: Vec<_> = absolute.components().collect();
    ensure!(!components.is_empty(), "Governance directory required");
    #[cfg(not(unix))]
    {
        let _ = (components, exact_0700);
        anyhow::bail!(
            "Governance signer custody requires a Unix filesystem with private permissions and stable lock identity"
        )
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        let mut component_path = PathBuf::new();
        let mut final_metadata = None;
        for (index, component) in components.iter().enumerate() {
            component_path.push(component);
            if matches!(component, Component::Prefix(_)) {
                continue;
            }
            let is_final = index + 1 == components.len();
            let metadata = fs::symlink_metadata(&component_path)?;
            ensure!(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                "Governance directory must not use symlinks"
            );
            if is_final {
                let mode_ok = if exact_0700 {
                    metadata.mode() & 0o7777 == 0o700
                } else {
                    metadata.mode() & 0o022 == 0
                };
                ensure!(
                    metadata.uid() == euid && mode_ok,
                    "Governance directory must be owned and properly restricted"
                );
                final_metadata = Some(metadata);
            } else {
                ensure!(
                    (metadata.uid() == 0 || metadata.uid() == euid)
                        && (metadata.mode() & 0o022 == 0
                            || (metadata.uid() == 0 && metadata.mode() & 0o1000 != 0)),
                    "Governance ancestor directories must be controlled or root-owned sticky"
                );
            }
        }
        final_metadata.context("Governance directory required")
    }
}

fn open_directory(directory: &Path) -> Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options.read(true).custom_flags(
            libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        );
        let held = options.open(directory)?;
        ensure!(held.metadata()?.is_dir(), "Governance directory required");
        Ok(held)
    }
    #[cfg(not(unix))]
    {
        let _ = directory;
        anyhow::bail!(
            "Governance signer custody requires a Unix filesystem with private permissions and stable lock identity"
        )
    }
}

fn sync_directory(directory: &Path, exact_0700: bool) -> Result<()> {
    #[cfg(unix)]
    {
        let metadata = controlled_directory(directory, exact_0700)?;
        let held = open_directory(directory)?;
        same_file(&held, &metadata)?;
        crate::peer_private_file::require_no_extended_acl(&held)?;
        held.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (directory, exact_0700);
        anyhow::bail!(
            "Governance signer custody requires a Unix filesystem with private permissions and stable lock identity"
        )
    }
}

fn check_private_file_metadata(metadata: &fs::Metadata, exact_0600: bool) -> Result<()> {
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "A regular nonsymlink governance file is required"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        let mode = metadata.mode() & 0o7777;
        let mode_ok = if exact_0600 {
            mode == 0o600
        } else {
            // VoteLocks child files reside inside a strictly mode-0700 owner-only
            // directory with no extended ACL; allow backup restoration written
            // under normal umasks (e.g. 0644/0664) while rejecting special bits,
            // execute bits, and world-writable modes.
            mode & 0o7113 == 0
        };
        ensure!(
            metadata.uid() == euid && metadata.nlink() == 1 && mode_ok,
            "Governance file must be owned, unaliased and private"
        );
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = exact_0600;
        anyhow::bail!(
            "Governance signer custody requires a Unix filesystem with private permissions and stable lock identity"
        )
    }
}

fn check_private_file(path: &Path, file: &File, exact_0600: bool) -> Result<()> {
    let held = file.metadata()?;
    check_private_file_metadata(&held, exact_0600)?;
    let observed = fs::symlink_metadata(path)?;
    check_private_file_metadata(&observed, exact_0600)?;
    same_metadata(&held, &observed)?;
    #[cfg(unix)]
    crate::peer_private_file::require_no_extended_acl(file)?;
    Ok(())
}

fn private_file(path: &Path, create: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "A regular governance file is required"
    );
    Ok(file)
}

fn open_readonly_regular(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "A regular governance file is required"
    );
    Ok(file)
}

fn read_bounded_file(file: &mut File, max: u64) -> Result<Vec<u8>> {
    ensure!(
        file.metadata()?.len() <= max,
        "Governance file exceeds size limit"
    );
    file.seek(SeekFrom::Start(0))?;
    let bound = max
        .checked_add(1)
        .context("Governance size limit overflow")?;
    let mut bytes = Vec::new();
    file.take(bound).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= max,
        "Governance file grew beyond size limit"
    );
    Ok(bytes)
}

fn write_new(
    path: &Path,
    parent_dir: &Path,
    exact_0700_parent: bool,
    bytes: &[u8],
) -> Result<File> {
    let mut file = private_file(path, true)?;
    check_private_file(path, &file, true)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    sync_directory(parent_dir, exact_0700_parent)?;
    ensure!(
        read_bounded_file(&mut file, bytes.len() as u64)? == bytes,
        "Governance file write readback differs"
    );
    check_private_file(path, &file, true)?;
    Ok(file)
}

fn entries_matching(directory: &Path, expected: &[&str]) -> Result<()> {
    let mut actual = fs::read_dir(directory)?
        .map(|entry| entry.map(|item| item.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut expected: Vec<OsString> = expected.iter().map(OsString::from).collect();
    actual.sort();
    expected.sort();
    ensure!(
        actual == expected,
        "Governor vote directory is incomplete or contains unexpected entries"
    );
    Ok(())
}

#[cfg(unix)]
fn rename_child(directory: &File, old_name: &str, new_name: &str) -> Result<()> {
    use std::{ffi::CString, os::fd::AsRawFd};
    let old_c = CString::new(old_name)?;
    let new_c = CString::new(new_name)?;
    // SAFETY: directory descriptor and NUL-terminated child names remain live for renameat.
    let status = unsafe {
        libc::renameat(
            directory.as_raw_fd(),
            old_c.as_ptr(),
            directory.as_raw_fd(),
            new_c.as_ptr(),
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

fn passphrase_key(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(
        !passphrase.is_empty() && passphrase.len() <= MAX_PASSPHRASE_BYTES,
        "Passphrase must contain 1–4096 UTF-8 bytes"
    );
    let mut key = Zeroizing::new([0; 32]);
    openssl::pkcs5::scrypt(
        passphrase.as_bytes(),
        salt,
        SCRYPT_N,
        SCRYPT_R,
        SCRYPT_P,
        SCRYPT_MAXMEM,
        key.as_mut(),
    )?;
    Ok(key)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scrypt {
    n: u64,
    r: u64,
    p: u64,
    maxmem: u64,
    salt: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ciphertext {
    iv: String,
    data: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    version: u8,
    public_key: String,
    scrypt: Scrypt,
    ciphertext: Ciphertext,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateKey<'a> {
    version: u8,
    public_key: &'a str,
    private_key: &'a str,
}

pub struct EncryptedKey {
    key: SigningKey,
}
impl EncryptedKey {
    /// Create a dedicated independent governor key; never replace an existing file.
    pub fn create(path: &Path, passphrase: &str) -> Result<Self> {
        let path = absolute_file(path)?;
        let parent_dir = path.parent().context("Governance file parent required")?;
        let parent_meta = controlled_directory(parent_dir, false)?;
        let held_parent = open_directory(parent_dir)?;
        same_file(&held_parent, &parent_meta)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&held_parent)?;
        ensure!(!present(&path)?, "Governor key already exists");
        let mut salt = [0; 32];
        getrandom::fill(&mut salt)
            .map_err(|_| anyhow::anyhow!("Governor key salt entropy unavailable"))?;
        let password_key = passphrase_key(passphrase, &salt)?;
        let key = generate_signing_key()?;
        let public_key = public(&key);
        let scalar = Zeroizing::new(key.to_bytes());
        let scalar_hex = Zeroizing::new(hex::encode(&scalar[..]));
        let plaintext = Zeroizing::new(serde_json::to_vec(&PrivateKey {
            version: 1,
            public_key: &public_key,
            private_key: scalar_hex.as_str(),
        })?);
        let ciphertext = crypto::encrypt_bytes(
            crypto::CipherSuite::Aes256Gcm,
            password_key.as_slice(),
            KEY_DOMAIN,
            KEY_PURPOSE,
            &plaintext,
        )?;
        let record = KeyFile {
            version: 1,
            public_key,
            scrypt: Scrypt {
                n: SCRYPT_N,
                r: SCRYPT_R,
                p: SCRYPT_P,
                maxmem: SCRYPT_MAXMEM,
                salt: hex::encode(salt),
            },
            ciphertext: Ciphertext {
                iv: ciphertext.iv,
                data: ciphertext.data,
            },
        };
        let bytes = serde_json::to_vec(&record)?;
        ensure!(
            bytes.len() as u64 <= MAX_KEY_BYTES,
            "Governor key exceeds size limit"
        );
        same_file(&held_parent, &controlled_directory(parent_dir, false)?)?;
        write_new(&path, parent_dir, false, &bytes)?;
        same_file(&held_parent, &controlled_directory(parent_dir, false)?)?;
        Ok(Self { key })
    }

    pub fn load(path: &Path, passphrase: &str) -> Result<Self> {
        let path = absolute_file(path)?;
        let parent_dir = path.parent().context("Governance file parent required")?;
        let parent_meta = controlled_directory(parent_dir, false)?;
        let held_parent = open_directory(parent_dir)?;
        same_file(&held_parent, &parent_meta)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&held_parent)?;
        check_private_file_metadata(&fs::symlink_metadata(&path)?, true)?;
        let mut file = open_readonly_regular(&path)?;
        check_private_file(&path, &file, true)?;
        let bytes = read_bounded_file(&mut file, MAX_KEY_BYTES)?;
        check_private_file(&path, &file, true)?;
        same_file(&held_parent, &controlled_directory(parent_dir, false)?)?;
        Self::load_bytes(&bytes, passphrase)
    }

    /// Decode an exact bounded record from a caller that holds its private file.
    pub(crate) fn load_bytes(bytes: &[u8], passphrase: &str) -> Result<Self> {
        ensure!(
            bytes.len() as u64 <= MAX_KEY_BYTES,
            "Governor key exceeds size limit"
        );
        ensure!(
            bytes.first() == Some(&b'{'),
            "Governor key must use canonical JSON object encoding"
        );
        let record: KeyFile = serde_json::from_slice(bytes)?;
        ensure!(
            serde_json::to_vec(&record)? == bytes,
            "Governor key must use canonical JSON encoding"
        );
        ensure!(record.version == 1, "Unsupported governor key version");
        canonical_public(&record.public_key)?;
        ensure!(
            record.scrypt.n == SCRYPT_N
                && record.scrypt.r == SCRYPT_R
                && record.scrypt.p == SCRYPT_P
                && record.scrypt.maxmem == SCRYPT_MAXMEM,
            "Unsupported governor key derivation parameters"
        );
        ensure!(
            lowercase_hex(&record.scrypt.salt, 64),
            "Invalid governor key salt"
        );
        let salt = hex::decode(&record.scrypt.salt)?;
        for encoded in [&record.ciphertext.iv, &record.ciphertext.data] {
            ensure!(
                STANDARD.encode(STANDARD.decode(encoded)?) == *encoded,
                "Noncanonical governor ciphertext encoding"
            );
        }
        ensure!(
            STANDARD.decode(&record.ciphertext.iv)?.len() == 12
                && STANDARD.decode(&record.ciphertext.data)?.len() >= 16,
            "Invalid governor ciphertext"
        );
        let password_key = passphrase_key(passphrase, &salt)?;
        let encrypted = crypto::Encrypted {
            iv: record.ciphertext.iv.clone(),
            data: record.ciphertext.data.clone(),
            suite: None,
            salt: None,
        };
        let plaintext: Zeroizing<Vec<u8>> =
            encrypted.decrypt_bytes(&password_key, KEY_DOMAIN, KEY_PURPOSE)?;
        let secret: PrivateKey<'_> = serde_json::from_slice(&plaintext)?;
        ensure!(
            secret.version == 1,
            "Unsupported private governor key version"
        );
        ensure!(
            lowercase_hex(secret.private_key, 64),
            "Invalid canonical private governor key"
        );
        canonical_public(secret.public_key)?;
        let scalar = Zeroizing::new(hex::decode(secret.private_key)?);
        let key = SigningKey::from_slice(&scalar)?;
        ensure!(
            public(&key) == secret.public_key && secret.public_key == record.public_key,
            "Governor public/private key mismatch"
        );
        Ok(Self { key })
    }

    pub fn public(&self) -> String {
        public(&self.key)
    }

    /// The CLI must reserve its durable slot before invoking approval signing.
    pub fn signing_key(&self) -> &SigningKey {
        &self.key
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Metadata {
    version: u8,
    public_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Slot {
    genesis: String,
    epoch: u64,
    candidate: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct History {
    version: u8,
    public_key: String,
    slots: Vec<Slot>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    min_floor_epoch: BTreeMap<Digest, u64>,
}

fn validate_slot(genesis: &str, epoch: u64, candidate: &str) -> Result<()> {
    ensure!(
        lowercase_hex(genesis, 64) && lowercase_hex(candidate, 64),
        "Expected canonical lowercase governance hashes"
    );
    ensure!(epoch >= 1, "Approval epoch must be at least one");
    Ok(())
}

fn validate_history(history: &History, public_key: &str) -> Result<HashMap<(String, u64), String>> {
    ensure!(
        history.version == 1 && history.public_key == public_key,
        "Governor vote history metadata mismatch"
    );
    ensure!(
        history.slots.len() <= MAX_LOCK_SLOTS,
        "Governor vote slot limit reached"
    );
    ensure!(
        history.min_floor_epoch.len() <= MAX_LOCK_SLOTS,
        "Governor compacted genesis floor limit reached"
    );
    for (genesis_id, &floor) in &history.min_floor_epoch {
        Digest::parse(genesis_id.as_str())?;
        ensure!(
            floor >= 1,
            "Governor compacted genesis floor epoch must be at least one"
        );
    }
    let mut slots = HashMap::new();
    for slot in &history.slots {
        validate_slot(&slot.genesis, slot.epoch, &slot.candidate)?;
        let genesis_digest = Digest::parse(&slot.genesis)?;
        if let Some(&floor) = history.min_floor_epoch.get(&genesis_digest) {
            ensure!(
                slot.epoch > floor,
                "Governor vote slot cannot lie at or below compacted genesis floor"
            );
        }
        ensure!(
            slots
                .insert((slot.genesis.clone(), slot.epoch), slot.candidate.clone())
                .is_none(),
            "Duplicate governor approval slot"
        );
    }
    Ok(slots)
}

fn auto_compact_history(history: &mut History) -> Result<usize> {
    let mut bounds: BTreeMap<String, (u64, Option<u64>)> = BTreeMap::new();
    for slot in &history.slots {
        bounds
            .entry(slot.genesis.clone())
            .and_modify(|(max_ep, second_ep)| {
                if slot.epoch > *max_ep {
                    *second_ep = Some(*max_ep);
                    *max_ep = slot.epoch;
                } else if slot.epoch < *max_ep && second_ep.is_none_or(|prev| slot.epoch > prev) {
                    *second_ep = Some(slot.epoch);
                }
            })
            .or_insert((slot.epoch, None));
    }
    let mut updated_floors: HashMap<String, u64> = history
        .min_floor_epoch
        .iter()
        .map(|(genesis_id, &floor)| (genesis_id.as_str().to_owned(), floor))
        .collect();
    for (genesis_str, (_max_ep, second_ep)) in bounds {
        let Some(compact_floor) = second_ep else {
            continue;
        };
        let genesis_digest = Digest::parse(&genesis_str)?;
        if !history.min_floor_epoch.contains_key(&genesis_digest)
            && history.min_floor_epoch.len() >= MAX_LOCK_SLOTS
        {
            continue;
        }
        let next_floor = history
            .min_floor_epoch
            .get(&genesis_digest)
            .copied()
            .unwrap_or(0)
            .max(compact_floor);
        history.min_floor_epoch.insert(genesis_digest, next_floor);
        updated_floors.insert(genesis_str, next_floor);
    }
    let before = history.slots.len();
    history.slots.retain(|slot| {
        updated_floors
            .get(&slot.genesis)
            .is_none_or(|&floor| slot.epoch > floor)
    });
    Ok(before - history.slots.len())
}

pub struct VoteLocks {
    directory: PathBuf,
    #[cfg_attr(not(unix), allow(dead_code))]
    held_directory: File,
    metadata: Metadata,
    marker_digest: Digest,
    marker_id: FileId,
    history: History,
    history_digest: Digest,
    history_id: FileId,
    slots: HashMap<(String, u64), String>,
    #[cfg_attr(not(unix), allow(dead_code))]
    process: crate::peer_process_lock::ProcessLock,
    failed: bool,
}
impl VoteLocks {
    pub fn open(directory: &Path, public_key: &str) -> Result<Self> {
        canonical_public(public_key)?;
        let directory = absolute_path(directory)?;
        if !present(&directory)? {
            let parent_dir = directory
                .parent()
                .context("Governance directory parent required")?;
            let parent_meta = controlled_directory(parent_dir, false)?;
            let held_parent = open_directory(parent_dir)?;
            same_file(&held_parent, &parent_meta)?;
            #[cfg(unix)]
            crate::peer_private_file::require_no_extended_acl(&held_parent)?;
            #[cfg(unix)]
            let mut builder = fs::DirBuilder::new();
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&directory)?;
            held_parent.sync_all()?;
            same_file(&held_parent, &controlled_directory(parent_dir, false)?)?;
        }
        let dir_meta = controlled_directory(&directory, true)?;
        let held_directory = open_directory(&directory)?;
        same_file(&held_directory, &dir_meta)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&held_directory)?;
        let marker_path = directory.join(MARKER);
        let history_path = directory.join(HISTORY);
        let process_path = directory.join(PROCESS);
        let marker_exists = present(&marker_path)?;
        let history_exists = present(&history_path)?;
        let process_exists = present(&process_path)?;
        let retained = marker_exists || history_exists || process_exists;
        ensure!(
            !retained || (marker_exists && history_exists && process_exists),
            "Incomplete retained governor vote history; restore its backup"
        );
        if retained {
            entries_matching(&directory, &[MARKER, HISTORY, PROCESS])?;
            check_private_file_metadata(&fs::symlink_metadata(&process_path)?, false)?;
        } else {
            entries_matching(&directory, &[])?;
        }
        let process = private_file(&process_path, !retained)?;
        check_private_file(&process_path, &process, !retained)?;
        ensure!(
            process.metadata()?.len() == 0,
            "Corrupt governor process lock"
        );
        let process = crate::peer_process_lock::ProcessLock::acquire(process)
            .map_err(|_| anyhow::anyhow!("Another process owns this governor vote directory"))?;
        check_private_file(&process_path, &process, !retained)?;
        same_file(&held_directory, &controlled_directory(&directory, true)?)?;
        let metadata = Metadata {
            version: 1,
            public_key: public_key.into(),
        };
        let (marker_digest, marker_id, history, history_digest, history_id) = if retained {
            entries_matching(&directory, &[MARKER, HISTORY, PROCESS])?;
            check_private_file_metadata(&fs::symlink_metadata(&marker_path)?, false)?;
            let mut marker_file = open_readonly_regular(&marker_path)?;
            check_private_file(&marker_path, &marker_file, false)?;
            let marker_bytes = read_bounded_file(&mut marker_file, MAX_KEY_BYTES)?;
            check_private_file(&marker_path, &marker_file, false)?;
            ensure!(
                marker_bytes.first() == Some(&b'{'),
                "Governor signer metadata must use canonical JSON object"
            );
            let stored: Metadata = serde_json::from_slice(&marker_bytes)?;
            ensure!(
                serde_json::to_vec(&stored)? == marker_bytes && stored == metadata,
                "Governor directory belongs to a different signer or version"
            );
            let marker_digest = Digest::hash(&marker_bytes);
            let marker_id = FileId::from_metadata(&marker_file.metadata()?);

            check_private_file_metadata(&fs::symlink_metadata(&history_path)?, false)?;
            let mut history_file = open_readonly_regular(&history_path)?;
            check_private_file(&history_path, &history_file, false)?;
            let history_bytes = read_bounded_file(&mut history_file, MAX_STATE_BYTES)?;
            check_private_file(&history_path, &history_file, false)?;
            ensure!(
                history_bytes.first() == Some(&b'{'),
                "Governor vote history must use canonical JSON object"
            );
            let history: History = serde_json::from_slice(&history_bytes)?;
            ensure!(
                serde_json::to_vec(&history)? == history_bytes,
                "Governor vote history must use canonical JSON"
            );
            let history_digest = Digest::hash(&history_bytes);
            let history_id = FileId::from_metadata(&history_file.metadata()?);
            (
                marker_digest,
                marker_id,
                history,
                history_digest,
                history_id,
            )
        } else {
            process.sync_all()?;
            held_directory.sync_all()?;
            let marker_bytes = serde_json::to_vec(&metadata)?;
            ensure!(
                marker_bytes.len() as u64 <= MAX_KEY_BYTES,
                "Governor signer metadata exceeds size limit"
            );
            let marker_file = write_new(&marker_path, &directory, true, &marker_bytes)?;
            let marker_digest = Digest::hash(&marker_bytes);
            let marker_id = FileId::from_metadata(&marker_file.metadata()?);
            let history = History {
                version: 1,
                public_key: public_key.into(),
                slots: vec![],
                min_floor_epoch: BTreeMap::new(),
            };
            let history_bytes = serde_json::to_vec(&history)?;
            ensure!(
                history_bytes.len() as u64 <= MAX_STATE_BYTES,
                "Governor vote history exceeds size limit"
            );
            let history_file = write_new(&history_path, &directory, true, &history_bytes)?;
            let history_digest = Digest::hash(&history_bytes);
            let history_id = FileId::from_metadata(&history_file.metadata()?);
            (
                marker_digest,
                marker_id,
                history,
                history_digest,
                history_id,
            )
        };
        let slots = validate_history(&history, public_key)?;
        let locks = Self {
            directory,
            held_directory,
            metadata,
            marker_digest,
            marker_id,
            history,
            history_digest,
            history_id,
            slots,
            process,
            failed: false,
        };
        locks.check_disk()?;
        Ok(locks)
    }

    fn check_disk(&self) -> Result<()> {
        let dir_meta = controlled_directory(&self.directory, true)?;
        same_file(&self.held_directory, &dir_meta)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&self.held_directory)?;
        entries_matching(&self.directory, &[MARKER, HISTORY, PROCESS])?;

        let process_path = self.directory.join(PROCESS);
        check_private_file(&process_path, &self.process, false)?;
        ensure!(
            self.process.metadata()?.len() == 0,
            "Governor process lock changed"
        );

        let marker_path = self.directory.join(MARKER);
        let mut marker_file = open_readonly_regular(&marker_path)?;
        check_private_file(&marker_path, &marker_file, false)?;
        ensure!(
            FileId::from_metadata(&marker_file.metadata()?) == self.marker_id,
            "Governor signer metadata file was replaced"
        );
        let marker_bytes = read_bounded_file(&mut marker_file, MAX_KEY_BYTES)?;
        check_private_file(&marker_path, &marker_file, false)?;
        ensure!(
            Digest::hash(&marker_bytes) == self.marker_digest
                && marker_bytes.first() == Some(&b'{'),
            "Governor signer metadata changed"
        );
        let metadata: Metadata = serde_json::from_slice(&marker_bytes)?;
        ensure!(
            serde_json::to_vec(&metadata)? == marker_bytes && metadata == self.metadata,
            "Governor signer metadata changed"
        );

        let history_path = self.directory.join(HISTORY);
        let mut history_file = open_readonly_regular(&history_path)?;
        check_private_file(&history_path, &history_file, false)?;
        ensure!(
            FileId::from_metadata(&history_file.metadata()?) == self.history_id,
            "Governor vote history file was replaced"
        );
        let history_bytes = read_bounded_file(&mut history_file, MAX_STATE_BYTES)?;
        check_private_file(&history_path, &history_file, false)?;
        ensure!(
            Digest::hash(&history_bytes) == self.history_digest
                && history_bytes.first() == Some(&b'{'),
            "Governor vote history changed; reopen after restoring it"
        );
        let history: History = serde_json::from_slice(&history_bytes)?;
        ensure!(
            serde_json::to_vec(&history)? == history_bytes && history == self.history,
            "Governor vote history changed; reopen after restoring it"
        );

        same_file(
            &self.held_directory,
            &controlled_directory(&self.directory, true)?,
        )?;
        Ok(())
    }

    fn atomic_replace_history(&self, bytes: &[u8]) -> Result<FileId> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random)
            .map_err(|_| anyhow::anyhow!("Governor temporary file entropy unavailable"))?;
        let temp_name = format!("{HISTORY}.{}.tmp", hex::encode(random));
        let temporary = self.directory.join(&temp_name);
        let history_path = self.directory.join(HISTORY);
        let marker_path = self.directory.join(MARKER);
        let process_path = self.directory.join(PROCESS);

        // Create and sync temp file exclusively with mode 0600. Interrupted
        // temporaries are intentionally preserved on error so reopen fails closed.
        let mut temp_file = private_file(&temporary, true)?;
        check_private_file(&temporary, &temp_file, true)?;
        temp_file.write_all(bytes)?;
        temp_file.sync_all()?;
        check_private_file(&temporary, &temp_file, true)?;
        ensure!(
            read_bounded_file(&mut temp_file, MAX_STATE_BYTES)? == bytes,
            "Governor temporary vote history readback differs"
        );
        check_private_file(&temporary, &temp_file, true)?;

        // Pre-rename CAS: verify held directory, entry set, process lock,
        // marker identity/digest, and current history identity/digest.
        let dir_meta = controlled_directory(&self.directory, true)?;
        same_file(&self.held_directory, &dir_meta)?;
        #[cfg(unix)]
        crate::peer_private_file::require_no_extended_acl(&self.held_directory)?;
        entries_matching(
            &self.directory,
            &[MARKER, HISTORY, PROCESS, temp_name.as_str()],
        )?;
        check_private_file(&process_path, &self.process, false)?;
        ensure!(
            self.process.metadata()?.len() == 0,
            "Governor process lock changed before commit"
        );
        {
            let mut current_marker = open_readonly_regular(&marker_path)?;
            check_private_file(&marker_path, &current_marker, false)?;
            ensure!(
                FileId::from_metadata(&current_marker.metadata()?) == self.marker_id,
                "Governor signer metadata was replaced before commit"
            );
            let marker_bytes = read_bounded_file(&mut current_marker, MAX_KEY_BYTES)?;
            ensure!(
                Digest::hash(&marker_bytes) == self.marker_digest,
                "Governor signer metadata changed before commit"
            );
            check_private_file(&marker_path, &current_marker, false)?;
        }
        {
            let mut current_history = open_readonly_regular(&history_path)?;
            check_private_file(&history_path, &current_history, false)?;
            ensure!(
                FileId::from_metadata(&current_history.metadata()?) == self.history_id,
                "Governor vote history was replaced before commit"
            );
            let current_bytes = read_bounded_file(&mut current_history, MAX_STATE_BYTES)?;
            ensure!(
                Digest::hash(&current_bytes) == self.history_digest,
                "Governor vote history changed before commit"
            );
            check_private_file(&history_path, &current_history, false)?;
        }
        check_private_file(&temporary, &temp_file, true)?;
        let new_history_id = FileId::from_metadata(&temp_file.metadata()?);

        #[cfg(unix)]
        {
            rename_child(&self.held_directory, &temp_name, HISTORY)?;
            self.held_directory.sync_all()?;
            let post_dir_meta = controlled_directory(&self.directory, true)?;
            same_file(&self.held_directory, &post_dir_meta)?;
            crate::peer_private_file::require_no_extended_acl(&self.held_directory)?;
            entries_matching(&self.directory, &[MARKER, HISTORY, PROCESS])?;

            let mut reopened = open_readonly_regular(&history_path)?;
            check_private_file(&history_path, &reopened, true)?;
            same_file(&temp_file, &reopened.metadata()?)?;
            ensure!(
                FileId::from_metadata(&reopened.metadata()?) == new_history_id,
                "Promoted governor vote history identity differs"
            );
            ensure!(
                read_bounded_file(&mut temp_file, MAX_STATE_BYTES)? == bytes,
                "Promoted governor vote history held readback differs"
            );
            ensure!(
                read_bounded_file(&mut reopened, MAX_STATE_BYTES)? == bytes,
                "Promoted governor vote history readback differs"
            );
            check_private_file(&history_path, &reopened, true)?;
            Ok(new_history_id)
        }
        #[cfg(not(unix))]
        {
            let _ = (temp_name, temporary, temp_file, new_history_id);
            anyhow::bail!(
                "Governance signer custody requires a Unix filesystem with private permissions and stable lock identity"
            )
        }
    }

    /// Return the number of individual `(genesis, epoch)` slots currently retained.
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Return the compacted monotonic floor epoch for `genesis_id`, if any.
    /// Every epoch `<= floor` is permanently refused by `reserve`.
    pub fn genesis_floor(&self, genesis_id: &Digest) -> Option<u64> {
        self.history.min_floor_epoch.get(genesis_id).copied()
    }

    /// Compact historical slots for `genesis_id` at or below `floor_epoch` into a
    /// permanent monotonic high-water floor `min_floor_epoch[genesis_id] = max(existing, floor_epoch)`.
    ///
    /// Returns the number of individual slots freed. Every epoch `<= min_floor_epoch[genesis_id]`
    /// is permanently refused by future `reserve` calls across cold reopens, preserving
    /// non-equivocation strictly while preventing `MAX_LOCK_SLOTS` exhaustion.
    pub fn compact_genesis_floor(
        &mut self,
        genesis_id: &Digest,
        floor_epoch: u64,
    ) -> Result<usize> {
        ensure!(
            !self.failed,
            "Governor vote write failed; reopen before compacting"
        );
        Digest::parse(genesis_id.as_str())?;
        ensure!(
            floor_epoch >= 1,
            "Compacted genesis floor epoch must be at least one"
        );
        if let Err(error) = self.check_disk() {
            self.failed = true;
            return Err(error);
        }
        ensure!(
            self.history.min_floor_epoch.contains_key(genesis_id)
                || self.history.min_floor_epoch.len() < MAX_LOCK_SLOTS,
            "Governor compacted genesis floor limit reached"
        );
        let mut history = self.history.clone();
        let new_floor = history
            .min_floor_epoch
            .get(genesis_id)
            .copied()
            .unwrap_or(0)
            .max(floor_epoch);
        history
            .min_floor_epoch
            .insert(genesis_id.clone(), new_floor);
        let before = history.slots.len();
        history
            .slots
            .retain(|slot| slot.genesis != genesis_id.as_str() || slot.epoch > new_floor);
        let pruned = before - history.slots.len();
        if history == self.history {
            return Ok(0);
        }
        let next_slots = validate_history(&history, &self.metadata.public_key)?;
        let bytes = serde_json::to_vec(&history)?;
        ensure!(
            bytes.len() as u64 <= MAX_STATE_BYTES,
            "Governor vote history exceeds size limit"
        );
        let new_history_id = match self.atomic_replace_history(&bytes) {
            Ok(id) => id,
            Err(error) => {
                self.failed = true;
                return Err(error);
            }
        };
        self.history_digest = Digest::hash(&bytes);
        self.history_id = new_history_id;
        self.slots = next_slots;
        self.history = history;
        if let Err(error) = self.check_disk() {
            self.failed = true;
            return Err(error);
        }
        Ok(pruned)
    }

    /// Reserve `(genesis, epoch)` before signing. Parent releases are deliberately
    /// absent from this key: changing parents cannot authorize a conflicting vote.
    /// Returns false for the same already-reserved candidate, without rewriting it.
    pub fn reserve(&mut self, genesis: &str, epoch: u64, candidate: &str) -> Result<bool> {
        ensure!(
            !self.failed,
            "Governor vote write failed; reopen before approving"
        );
        validate_slot(genesis, epoch, candidate)?;
        let genesis_digest = Digest::parse(genesis)?;
        if let Err(error) = self.check_disk() {
            self.failed = true;
            return Err(error);
        }
        if let Some(&floor) = self.history.min_floor_epoch.get(&genesis_digest) {
            ensure!(
                epoch > floor,
                "Governor vote epoch {epoch} is at or below compacted genesis floor {floor}"
            );
        }
        let key = (genesis.to_owned(), epoch);
        if let Some(existing) = self.slots.get(&key) {
            ensure!(
                existing == candidate,
                "Governor already approved another candidate in this genesis/epoch slot"
            );
            return Ok(false);
        }
        let mut history = self.history.clone();
        if history.slots.len() >= MAX_LOCK_SLOTS {
            let _ = auto_compact_history(&mut history)?;
            ensure!(
                history.slots.len() < MAX_LOCK_SLOTS,
                "Governor vote slot limit reached"
            );
            if let Some(&floor) = history.min_floor_epoch.get(&genesis_digest) {
                ensure!(
                    epoch > floor,
                    "Governor vote epoch {epoch} is at or below compacted genesis floor {floor}"
                );
            }
        }
        history.slots.push(Slot {
            genesis: genesis.into(),
            epoch,
            candidate: candidate.into(),
        });
        let next_slots = validate_history(&history, &self.metadata.public_key)?;
        let bytes = serde_json::to_vec(&history)?;
        ensure!(
            bytes.len() as u64 <= MAX_STATE_BYTES,
            "Governor vote history exceeds size limit"
        );
        let new_history_id = match self.atomic_replace_history(&bytes) {
            Ok(id) => id,
            Err(error) => {
                self.failed = true;
                return Err(error);
            }
        };
        self.history_digest = Digest::hash(&bytes);
        self.history_id = new_history_id;
        self.slots = next_slots;
        self.history = history;
        if let Err(error) = self.check_disk() {
            self.failed = true;
            return Err(error);
        }
        Ok(true)
    }
}
