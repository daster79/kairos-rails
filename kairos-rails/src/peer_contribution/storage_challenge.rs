//! Actual held-private-file readability at fresh bounded challenge observations.
//! This proves neither continuous retention nor disk allocation, availability to
//! another device or a storage-time integral. It deliberately creates no earning
//! claim or eligibility; endpoint checks cannot supply those missing quantities.
use crate::{peer_governance::Digest, peer_private_file::PrivateFile};
use anyhow::{ensure, Result};
use std::{
    path::Path,
    time::{Duration, Instant},
};

const MAX_CHALLENGE_BYTES: usize = 16 * 1024;
const MAX_CHALLENGE_LIFETIME: Duration = Duration::from_secs(5);

/// Original held file and one fresh challenge nonce. No Clone/Serialize or
/// Deserialize can restore the file descriptor or manufacture an observation.
pub struct StorageReadChallenge {
    file: PrivateFile,
    selected_object: Digest,
    selected_bytes: usize,
    nonce: Digest,
    began: Instant,
}
fn check_bytes(bytes: &[u8], expected: &Digest, count: usize) -> Result<()> {
    ensure!(
        bytes.len() == count && Digest::hash(bytes) == *expected,
        "Actual private storage bytes differ from independently selected object"
    );
    Ok(())
}
impl StorageReadChallenge {
    /// Pins must be independently selected before opening an untrusted path.
    /// Existing original private-file owner/ancestor/link/identity checks apply.
    pub fn begin(path: &Path, selected_object: Digest, selected_bytes: usize) -> Result<Self> {
        ensure!(
            (1..=MAX_CHALLENGE_BYTES).contains(&selected_bytes),
            "Storage readability challenge exceeds bounded positive object"
        );
        let began = Instant::now();
        let mut file = PrivateFile::open(path, false)?;
        let initial = file.read_zeroizing(MAX_CHALLENGE_BYTES)?;
        check_bytes(&initial, &selected_object, selected_bytes)?;
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("Storage challenge randomness unavailable"))?;
        ensure!(
            began.elapsed() < MAX_CHALLENGE_LIFETIME,
            "Original storage readability challenge expired"
        );
        Ok(Self {
            file,
            selected_object,
            selected_bytes,
            nonce: Digest::hash(nonce),
            began,
        })
    }
    /// One attempt consumes the original owner. Both fresh file reads are eager
    /// on refusal. A restored path cannot retry or renew this consumed challenge.
    pub fn finish(mut self) -> Result<VerifiedStorageRead> {
        let before = self.file.read_zeroizing(MAX_CHALLENGE_BYTES);
        let attempted = (|| -> Result<Digest> {
            ensure!(
                self.began.elapsed() < MAX_CHALLENGE_LIFETIME,
                "Original storage readability challenge expired"
            );
            let bytes = before
                .as_ref()
                .map_err(|_| anyhow::anyhow!("Original private storage read unavailable"))?;
            check_bytes(bytes, &self.selected_object, self.selected_bytes)?;
            let mut response = zeroize::Zeroizing::new(
                b"kairos-original-private-storage-read-challenge-v1\0".to_vec(),
            );
            response.extend(serde_json::to_vec(&(
                &self.nonce,
                &self.selected_object,
                self.selected_bytes,
            ))?);
            response.extend(bytes.iter());
            Ok(Digest::hash(response.as_slice()))
        })();
        let after = self.file.read_zeroizing(MAX_CHALLENGE_BYTES);
        let after = after?;
        check_bytes(&after, &self.selected_object, self.selected_bytes)?;
        ensure!(
            before?.as_slice() == after.as_slice(),
            "Private storage changed during challenge calculation"
        );
        ensure!(
            self.began.elapsed() < MAX_CHALLENGE_LIFETIME,
            "Original storage readability challenge returned late"
        );
        Ok(VerifiedStorageRead {
            object: self.selected_object,
            bytes: self.selected_bytes,
            challenge: self.nonce,
            response: attempted?,
        })
    }
}
/// NonClone/nonDeserialize exact readable-object fact. No caller can turn this
/// instant observation into CPU/storage duration or automatic reward approval.
pub struct VerifiedStorageRead {
    object: Digest,
    bytes: usize,
    challenge: Digest,
    response: Digest,
}
impl VerifiedStorageRead {
    pub fn object(&self) -> &Digest {
        &self.object
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    pub fn challenge(&self) -> &Digest {
        &self.challenge
    }
    pub fn response(&self) -> &Digest {
        &self.response
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };
    fn file() -> Result<(tempfile::TempDir, std::path::PathBuf, Vec<u8>)> {
        let temp = tempfile::tempdir()?;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
        let path = fs::canonicalize(temp.path())?.join("selected-original-ciphertext");
        let bytes = b"synthetic exact selected ciphertext bytes".to_vec();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?
            .write_all(&bytes)?;
        Ok((temp, path, bytes))
    }
    #[test]
    fn actual_original_private_reads_answer_fresh_challenges_without_storage_time_claims(
    ) -> Result<()> {
        let (_temp, path, bytes) = file()?;
        let object = Digest::hash(&bytes);
        let first = StorageReadChallenge::begin(&path, object.clone(), bytes.len())?.finish()?;
        let second = StorageReadChallenge::begin(&path, object.clone(), bytes.len())?.finish()?;
        assert_eq!(first.object(), &object);
        assert_eq!(first.bytes(), bytes.len());
        assert_ne!(first.challenge(), second.challenge());
        assert_ne!(first.response(), second.response());
        assert_eq!(fs::read(path)?, bytes);
        Ok(())
    }
    #[test]
    fn changed_content_or_replaced_original_inode_cannot_answer_retained_challenge() -> Result<()> {
        for replacement in [false, true] {
            let (_temp, path, bytes) = file()?;
            let challenge = StorageReadChallenge::begin(&path, Digest::hash(&bytes), bytes.len())?;
            if replacement {
                fs::rename(&path, path.with_extension("retained-old"))?;
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?
                    .write_all(&bytes)?;
            } else {
                fs::write(&path, b"changed original ciphertext")?;
            }
            assert!(challenge.finish().is_err());
        }
        Ok(())
    }
    #[test]
    fn unsafe_physical_file_and_wrong_selected_content_refuse_before_any_earning_fact() -> Result<()>
    {
        let (_temp, path, bytes) = file()?;
        assert!(StorageReadChallenge::begin(
            &path,
            Digest::hash(b"wrong selected content"),
            bytes.len()
        )
        .is_err());
        assert!(StorageReadChallenge::begin(&path, Digest::hash(&bytes), 0).is_err());
        let challenge = StorageReadChallenge::begin(&path, Digest::hash(&bytes), bytes.len())?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(challenge.finish().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        // This is a new explicit challenge, not revival of the consumed one.
        StorageReadChallenge::begin(&path, Digest::hash(&bytes), bytes.len())?.finish()?;
        Ok(())
    }
}
