//! Protected retention of an ordinary generated device delivery identity.
//!
//! This child module authenticates a dedicated fixed key envelope before
//! privately reconstructing the generated-only parent wrapper. No public raw
//! scalar import/export, unchecked key borrow, Clone, signing interface, room
//! authority, delegated purpose key, online service or native enablement exists.
//! Actual participation still needs the parent's current journal/grant/clock
//! checks. Identity persistence does not preserve opaque pending exchanges.
//!
//! Controlled mode-0600 files are created once and loaded under an independent
//! public pin. Retained file identity/exact bytes are checked before and after
//! trusted bounded synchronous calculations, including calculation errors. A
//! failed file check permanently drops the cached private key. These checks are
//! not privileged-filesystem isolation, newest-backup proof, deadlines, callback
//! side-effect rollback or a claim that every underlying secret copy is erased.
use super::DeviceDeliveryPrivateKey;
use crate::{
    peer_epoch_secret::{DeliveryPrivateKey, DeliveryPublicKey},
    peer_governance::Digest,
    peer_private_file::PrivateFile,
};
use aes_gcm::{
    aead::{AeadInOut, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use anyhow::{anyhow, ensure, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde::{Deserialize, Serialize};
use std::{error::Error, fmt, path::Path};
use zeroize::Zeroizing;

pub const MAX_PASSPHRASE_BYTES: usize = 4096;
pub const MAX_KEY_BYTES: usize = 16 * 1024;
const VERSION: u8 = 1;
const DOMAIN: &str = "kairos-ordinary-device-delivery-key-v1";
const RECORD_DOMAIN: &str = "kairos-ordinary-device-delivery-record-v1";
const MAGIC: &[u8] = b"KAIROS-ORDINARY-DEVICE-KEY\x01";
const PRIVATE_BYTES: usize = MAGIC.len() + 65 + 32;
const CIPHERTEXT_BYTES: usize = PRIVATE_BYTES + 16;
const SCRYPT_N: u64 = 32_768;
const SCRYPT_R: u64 = 8;
const SCRYPT_P: u64 = 1;
const SCRYPT_MAXMEM: u64 = 64 * 1024 * 1024;

/// Safe denial omits paths, passphrases, plaintext and encrypted record contents.
#[derive(Debug)]
pub struct Unavailable;
impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ordinary device key unavailable; explicit pinned reopen is required")
    }
}
impl Error for Unavailable {}
fn unavailable(_: anyhow::Error) -> anyhow::Error {
    Unavailable.into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Purpose {
    #[serde(rename = "ordinary-device-delivery")]
    OrdinaryDeviceDelivery,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Profile {
    #[serde(rename = "scrypt32768-r8-p1-aes256gcm")]
    Scrypt32768Aes256Gcm,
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
struct Header {
    version: u8,
    purpose: Purpose,
    profile: Profile,
    public_key: DeliveryPublicKey,
    scrypt: Scrypt,
    iv: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    header: Header,
    ciphertext: String,
}

/// Public identity/audit facts, not current room authority or newest-file proof.
/// The receipt's self-computed record ID is not an independently trusted floor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKeyReceipt {
    pub version: u8,
    pub public_key: DeliveryPublicKey,
    pub record_id: Digest,
}

/// Retained checked opaque device key. A file failure permanently removes the
/// key; restoring bytes cannot revive this instance. Reopen is explicit.
pub struct EncryptedDeviceDeliveryKey {
    private: PrivateFile,
    encrypted_bytes: Vec<u8>,
    receipt: DeviceKeyReceipt,
    key: Option<DeviceDeliveryPrivateKey>,
}
impl fmt::Debug for EncryptedDeviceDeliveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedDeviceDeliveryKey")
            .field("receipt", &self.receipt)
            .field("key", &"<redacted>")
            .field("poisoned", &self.key.is_none())
            .finish()
    }
}
impl EncryptedDeviceDeliveryKey {
    /// Generate a fresh independent device key, never store an arbitrary key or
    /// replace an existing entry. Parent directory must already be controlled.
    /// Ambiguous interrupted writes remain for explicit inspection/recovery.
    pub fn create(path: &Path, passphrase: &str) -> Result<Self> {
        Self::create_checked(path, passphrase).map_err(unavailable)
    }
    fn create_checked(path: &Path, passphrase: &str) -> Result<Self> {
        valid_passphrase(passphrase)?;
        preflight_owner_only_new(path)?;
        let mut salt = [0; 32];
        getrandom::fill(&mut salt).map_err(|_| anyhow!("Device key salt entropy unavailable"))?;
        let password_key = password_key(passphrase, &salt)?;
        let key = DeviceDeliveryPrivateKey::generate()?;
        let mut iv = [0; 12];
        getrandom::fill(&mut iv).map_err(|_| anyhow!("Device key nonce entropy unavailable"))?;
        let header = Header {
            version: VERSION,
            purpose: Purpose::OrdinaryDeviceDelivery,
            profile: Profile::Scrypt32768Aes256Gcm,
            public_key: key.public_key().clone(),
            scrypt: Scrypt {
                n: SCRYPT_N,
                r: SCRYPT_R,
                p: SCRYPT_P,
                maxmem: SCRYPT_MAXMEM,
                salt: hex::encode(salt),
            },
            iv: STANDARD.encode(iv),
        };
        let mut plaintext = private_payload(&key)?;
        let ciphertext = seal(&header, &password_key, plaintext.as_mut_slice())?;
        let record = Record {
            header,
            ciphertext: STANDARD.encode(ciphertext),
        };
        let bytes = serde_json::to_vec(&record)?;
        ensure!(
            bytes.len() <= MAX_KEY_BYTES,
            "Device key record exceeds byte bound"
        );
        let mut private = PrivateFile::open(path, true)?;
        private.guard_owner_only_parent()?;
        private.write_new(&bytes, MAX_KEY_BYTES)?;
        private.guard_owner_only_parent()?;
        ensure!(
            private.read(bytes.len())? == bytes,
            "Created device key bytes changed"
        );
        private.guard_owner_only_parent()?;
        let receipt = receipt(key.public_key(), &bytes);
        Ok(Self {
            private,
            encrypted_bytes: bytes,
            receipt,
            key: Some(key),
        })
    }

    /// Authenticate an existing device-only record with an independently chosen
    /// public pin. This never creates, repairs, overwrites or auto-selects a pin.
    pub fn load(path: &Path, passphrase: &str, expected: &DeliveryPublicKey) -> Result<Self> {
        Self::load_checked(path, passphrase, expected).map_err(unavailable)
    }
    fn load_checked(path: &Path, passphrase: &str, expected: &DeliveryPublicKey) -> Result<Self> {
        valid_passphrase(passphrase)?;
        DeliveryPublicKey::parse(expected.as_str())?;
        let mut private = PrivateFile::open(path, false)?;
        private.guard_owner_only_parent()?;
        let bytes = private.read(MAX_KEY_BYTES)?;
        private.guard_owner_only_parent()?;
        let key_result = open_record(&bytes, passphrase, expected);
        // Inspect actual held file/bytes even if parsing/decryption failed. Any
        // recovered temporary key is dropped if this final check denies.
        let final_check = private
            .guard_owner_only_parent()
            .and_then(|()| private.read(bytes.len()))
            .and_then(|current| {
                ensure!(current == bytes, "Device key bytes changed during reopen");
                private.guard_owner_only_parent()
            });
        final_check?;
        let key = key_result?;
        let receipt = receipt(expected, &bytes);
        Ok(Self {
            private,
            encrypted_bytes: bytes,
            receipt,
            key: Some(key),
        })
    }

    pub fn public_key(&self) -> &DeliveryPublicKey {
        &self.receipt.public_key
    }
    pub fn receipt(&self) -> &DeviceKeyReceipt {
        &self.receipt
    }

    fn check(&mut self) -> Result<()> {
        let result = (|| {
            ensure!(
                self.key.is_some(),
                "Device key instance is permanently poisoned"
            );
            self.private.guard_owner_only_parent()?;
            ensure!(
                self.private.read(self.encrypted_bytes.len())? == self.encrypted_bytes,
                "Retained device key bytes changed"
            );
            self.private.guard_owner_only_parent()?;
            Ok(())
        })();
        if result.is_err() {
            self.key = None;
        }
        result
    }
    /// Borrow only the opaque parent key for a trusted bounded synchronous
    /// calculation. Rechecks run on errors. Defer persistent/external side
    /// effects until success; this provides no transaction or side-effect undo.
    /// Higher-ranked borrows cannot escape in T; no scalar accessor is exposed.
    pub fn with_device_key<T>(
        &mut self,
        calculate: impl for<'a> FnOnce(&'a DeviceDeliveryPrivateKey) -> Result<T>,
    ) -> Result<T> {
        self.check().map_err(unavailable)?;
        let result = calculate(self.key.as_ref().expect("Checked retained device key"));
        let final_check = self.check();
        final_check.map_err(unavailable)?;
        result.map_err(unavailable)
    }
}

fn preflight_owner_only_new(path: &Path) -> Result<()> {
    PrivateFile::preflight_new(path)?;
    #[cfg(unix)]
    {
        use std::{
            fs::OpenOptions,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        let parent = absolute
            .parent()
            .ok_or_else(|| anyhow!("Private state parent required"))?;
        let held_parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(parent)?;
        let held_meta = held_parent.metadata()?;
        let path_meta = std::fs::symlink_metadata(parent)?;
        ensure!(
            held_meta.is_dir()
                && !path_meta.file_type().is_symlink()
                && held_meta.dev() == path_meta.dev()
                && held_meta.ino() == path_meta.ino()
                && held_meta.uid() == unsafe { libc::geteuid() }
                && held_meta.mode() & 0o7777 == 0o700,
            "Private attempt directory must be mode 0700"
        );
        crate::peer_private_file::require_no_extended_acl(&held_parent)?;
    }
    Ok(())
}

fn receipt(public: &DeliveryPublicKey, bytes: &[u8]) -> DeviceKeyReceipt {
    let mut context = Vec::with_capacity(RECORD_DOMAIN.len() + 1 + bytes.len());
    context.extend_from_slice(RECORD_DOMAIN.as_bytes());
    context.push(0);
    context.extend_from_slice(bytes);
    DeviceKeyReceipt {
        version: VERSION,
        public_key: public.clone(),
        record_id: Digest::hash(context),
    }
}
fn valid_passphrase(passphrase: &str) -> Result<()> {
    ensure!(
        !passphrase.is_empty() && passphrase.len() <= MAX_PASSPHRASE_BYTES,
        "Passphrase must contain 1-4096 UTF-8 bytes"
    );
    Ok(())
}
fn password_key(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    valid_passphrase(passphrase)?;
    ensure!(salt.len() == 32, "Invalid device key salt length");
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
fn fixed_standard(encoded: &str, size: usize) -> Result<Vec<u8>> {
    ensure!(
        encoded.len() == size.div_ceil(3) * 4,
        "Invalid device ciphertext encoded length"
    );
    let raw = STANDARD.decode(encoded)?;
    ensure!(
        raw.len() == size && STANDARD.encode(&raw) == encoded,
        "Noncanonical device ciphertext"
    );
    Ok(raw)
}
fn validate_header(header: &Header, expected: &DeliveryPublicKey) -> Result<()> {
    ensure!(
        header.version == VERSION && &header.public_key == expected,
        "Device envelope differs from version or independent pin"
    );
    DeliveryPublicKey::parse(header.public_key.as_str())?;
    ensure!(
        header.scrypt.n == SCRYPT_N
            && header.scrypt.r == SCRYPT_R
            && header.scrypt.p == SCRYPT_P
            && header.scrypt.maxmem == SCRYPT_MAXMEM,
        "Unsupported device password profile"
    );
    ensure!(
        header.scrypt.salt.len() == 64
            && header
                .scrypt
                .salt
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "Invalid canonical salt"
    );
    fixed_standard(&header.iv, 12)?;
    Ok(())
}
fn associated_data(header: &Header) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(header)?;
    ensure!(raw.len() <= MAX_KEY_BYTES, "Device header exceeds bound");
    let mut aad = Vec::with_capacity(DOMAIN.len() + 1 + raw.len());
    aad.extend_from_slice(DOMAIN.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&raw);
    Ok(aad)
}
fn private_payload(key: &DeviceDeliveryPrivateKey) -> Result<Zeroizing<Vec<u8>>> {
    let public = URL_SAFE_NO_PAD.decode(key.public_key().as_str())?;
    ensure!(public.len() == 65, "Invalid private payload public point");
    let scalar = key.inner.secret_bytes();
    // Fixed initialized allocation never grows after containing the scalar.
    let mut payload = Zeroizing::new(vec![0; PRIVATE_BYTES]);
    payload[..MAGIC.len()].copy_from_slice(MAGIC);
    payload[MAGIC.len()..MAGIC.len() + 65].copy_from_slice(&public);
    payload[MAGIC.len() + 65..].copy_from_slice(scalar.as_slice());
    Ok(payload)
}
fn seal(header: &Header, key: &[u8; 32], plaintext: &mut [u8]) -> Result<Vec<u8>> {
    ensure!(
        plaintext.len() == PRIVATE_BYTES,
        "Invalid fixed private device payload"
    );
    let iv: [u8; 12] = fixed_standard(&header.iv, 12)?
        .try_into()
        .map_err(|_| anyhow!("Invalid device IV"))?;
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("Invalid device encryption key"))?;
    let nonce = Nonce::from(iv);
    let tag = cipher
        .encrypt_inout_detached(
            &nonce,
            &associated_data(header)?,
            (&mut plaintext[..]).into(),
        )
        .map_err(|_| anyhow!("Device key encryption failed"))?;
    let mut encrypted = plaintext.to_vec();
    encrypted.extend_from_slice(&tag);
    Ok(encrypted)
}
fn open_record(
    bytes: &[u8],
    passphrase: &str,
    expected: &DeliveryPublicKey,
) -> Result<DeviceDeliveryPrivateKey> {
    ensure!(
        bytes.len() <= MAX_KEY_BYTES,
        "Device key input exceeds bound"
    );
    let record: Record = serde_json::from_slice(bytes)?;
    ensure!(
        serde_json::to_vec(&record)? == bytes,
        "Device key JSON must use canonical typed encoding"
    );
    validate_header(&record.header, expected)?;
    let ciphertext = fixed_standard(&record.ciphertext, CIPHERTEXT_BYTES)?;
    let salt = hex::decode(&record.header.scrypt.salt)?;
    let key = password_key(passphrase, &salt)?;
    let iv: [u8; 12] = fixed_standard(&record.header.iv, 12)?
        .try_into()
        .map_err(|_| anyhow!("Invalid device IV"))?;
    let nonce = Nonce::from(iv);
    let cipher = Aes256Gcm::new_from_slice(key.as_slice())
        .map_err(|_| anyhow!("Invalid device decryption key"))?;
    let mut plaintext = Zeroizing::new(vec![0; PRIVATE_BYTES]);
    plaintext.copy_from_slice(&ciphertext[..PRIVATE_BYTES]);
    let tag: [u8; 16] = ciphertext[PRIVATE_BYTES..]
        .try_into()
        .map_err(|_| anyhow!("Invalid device tag"))?;
    cipher
        .decrypt_inout_detached(
            &nonce,
            &associated_data(&record.header)?,
            plaintext.as_mut_slice().into(),
            &Tag::from(tag),
        )
        .map_err(|_| anyhow!("Device key authentication failed"))?;
    ensure!(
        plaintext[..MAGIC.len()] == *MAGIC,
        "Invalid private device purpose/version"
    );
    let private_public = DeliveryPublicKey::parse(
        URL_SAFE_NO_PAD.encode(&plaintext[MAGIC.len()..MAGIC.len() + 65]),
    )?;
    ensure!(
        &private_public == expected,
        "Private device public pin differs"
    );
    let inner = DeliveryPrivateKey::from_secret_bytes(&plaintext[MAGIC.len() + 65..])?;
    ensure!(
        inner.public_key() == expected,
        "Device public/private key mismatch"
    );
    Ok(DeviceDeliveryPrivateKey { inner })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{cell::Cell, fs};

    fn authenticated_record(
        key: &DeviceDeliveryPrivateKey,
        modify: impl FnOnce(&mut [u8]),
    ) -> Result<Vec<u8>> {
        let salt = [0x72; 32];
        let header = Header {
            version: VERSION,
            purpose: Purpose::OrdinaryDeviceDelivery,
            profile: Profile::Scrypt32768Aes256Gcm,
            public_key: key.public_key().clone(),
            scrypt: Scrypt {
                n: SCRYPT_N,
                r: SCRYPT_R,
                p: SCRYPT_P,
                maxmem: SCRYPT_MAXMEM,
                salt: hex::encode(salt),
            },
            iv: STANDARD.encode([0x41; 12]),
        };
        let password_key = password_key("synthetic device password", &salt)?;
        let mut payload = private_payload(key)?;
        modify(payload.as_mut_slice());
        let ciphertext = seal(&header, &password_key, payload.as_mut_slice())?;
        Ok(serde_json::to_vec(&Record {
            header,
            ciphertext: STANDARD.encode(ciphertext),
        })?)
    }

    #[test]
    fn authenticated_fixed_plaintext_rejects_wrong_magic_public_point_scalar_and_zero_scalar(
    ) -> Result<()> {
        let key = DeviceDeliveryPrivateKey::generate()?;
        let other = DeviceDeliveryPrivateKey::generate()?;
        let other_public = URL_SAFE_NO_PAD.decode(other.public_key().as_str())?;
        let other_scalar = other.inner.secret_bytes();
        for change in 0..4 {
            let bytes = authenticated_record(&key, |payload| match change {
                0 => payload[0] ^= 1,
                1 => payload[MAGIC.len()..MAGIC.len() + 65].copy_from_slice(&other_public),
                2 => payload[MAGIC.len() + 65..].copy_from_slice(other_scalar.as_slice()),
                _ => payload[MAGIC.len() + 65..].fill(0),
            })?;
            let error = open_record(&bytes, "synthetic device password", key.public_key())
                .expect_err("Authenticated inconsistent plaintext must fail");
            assert_ne!(error.to_string(), "Device key authentication failed");
            if change == 0 {
                assert_eq!(error.to_string(), "Invalid private device purpose/version");
            }
            if change == 1 {
                assert_eq!(error.to_string(), "Private device public pin differs");
            }
            if change == 2 {
                assert_eq!(error.to_string(), "Device public/private key mismatch");
            }
        }
        Ok(())
    }

    #[test]
    fn unknown_profile_or_excessive_work_is_rejected_before_scrypt_invocation() -> Result<()> {
        let key = DeviceDeliveryPrivateKey::generate()?;
        let raw = authenticated_record(&key, |_| {})?;
        for name in ["n", "r", "p", "maxmem"] {
            let mut record: Record = serde_json::from_slice(&raw)?;
            match name {
                "n" => record.header.scrypt.n = u64::MAX,
                "r" => record.header.scrypt.r = u64::MAX,
                "p" => record.header.scrypt.p = u64::MAX,
                _ => record.header.scrypt.maxmem = u64::MAX,
            }
            // Directly exercises the mandatory cheap validation that precedes
            // the sole KDF call; no user-provided cost ever reaches scrypt.
            assert_eq!(
                validate_header(&record.header, key.public_key())
                    .expect_err("Unsupported work must fail")
                    .to_string(),
                "Unsupported device password profile"
            );
            assert!(open_record(
                &serde_json::to_vec(&record)?,
                "synthetic device password",
                key.public_key()
            )
            .is_err());
        }
        Ok(())
    }

    #[test]
    fn file_postcheck_runs_on_callback_error_and_permanently_drops_cached_scalar() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("device.key");
        let mut stored = EncryptedDeviceDeliveryKey::create(&path, "synthetic device password")?;
        let bytes = fs::read(&path)?;
        let called = Cell::new(false);
        let error = stored
            .with_device_key::<()>(|_| {
                called.set(true);
                fs::remove_file(&path)?;
                Err(anyhow!(
                    "synthetic callback failure including private local path"
                ))
            })
            .expect_err("Final file check must fail");
        assert!(called.get());
        assert_eq!(error.to_string(), Unavailable.to_string());
        assert!(stored.key.is_none());
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut replacement = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        replacement.write_all(&bytes)?;
        let entered = Cell::new(false);
        assert!(stored
            .with_device_key(|_| {
                entered.set(true);
                Ok(())
            })
            .is_err());
        assert!(!entered.get());
        assert!(stored.key.is_none());
        Ok(())
    }

    #[test]
    fn encrypted_record_and_safe_debug_omit_real_synthetic_scalar_plaintext_and_password(
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("device.key");
        let passphrase = "synthetic device password marker absent from record";
        let stored = EncryptedDeviceDeliveryKey::create(&path, passphrase)?;
        let key = stored.key.as_ref().expect("Controlled newly generated key");
        let scalar = key.inner.secret_bytes();
        let plain = private_payload(key)?;
        let bytes = fs::read(&path)?;
        let record_text = std::str::from_utf8(&bytes)?;
        let debug = format!("{stored:?}");
        for text in [record_text, debug.as_str()] {
            assert!(!text.contains(passphrase));
            assert!(!text.contains(&hex::encode(scalar.as_slice())));
            assert!(!text.contains(&STANDARD.encode(scalar.as_slice())));
            assert!(!text.contains(&URL_SAFE_NO_PAD.encode(scalar.as_slice())));
            assert!(!text.contains(&STANDARD.encode(plain.as_slice())));
        }
        assert!(debug.contains("<redacted>"));
        Ok(())
    }
}
