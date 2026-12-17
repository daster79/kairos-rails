//! Private ownership of one successfully acquired process lock.
use std::fs::{File, TryLockError};

pub(crate) struct ProcessLock(File);
impl ProcessLock {
    pub(crate) fn acquire(file: File) -> Result<Self, TryLockError> {
        file.try_lock()?;
        Ok(Self(file))
    }
    pub(crate) fn blocking(file: File) -> std::io::Result<Self> {
        file.lock()?;
        Ok(Self(file))
    }
}
impl std::ops::Deref for ProcessLock {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}
impl Drop for ProcessLock {
    fn drop(&mut self) {
        // A forked helper can retain the same open-file description before exec.
        // Ownership ends here, even while an inherited CLOEXEC descriptor lives.
        let _ = self.0.unlock();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io;
    use std::os::unix::fs::OpenOptionsExt;

    fn file(path: &std::path::Path) -> io::Result<File> {
        File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
    }

    #[test]
    fn owner_drop_releases_with_a_live_same_description_duplicate() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("process.lock");
        let owner = ProcessLock::acquire(file(&path)?).map_err(io::Error::other)?;
        let duplicate = owner.try_clone()?;
        assert!(matches!(
            ProcessLock::acquire(file(&path)?),
            Err(TryLockError::WouldBlock)
        ));
        drop(owner);
        let next = ProcessLock::acquire(file(&path)?).map_err(io::Error::other)?;
        drop(duplicate);
        assert!(matches!(
            ProcessLock::acquire(file(&path)?),
            Err(TryLockError::WouldBlock)
        ));
        drop(next);
        ProcessLock::acquire(file(&path)?).map_err(io::Error::other)?;
        Ok(())
    }

    #[test]
    fn rejected_owner_scope_releases_with_a_live_duplicate() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("process.lock");
        let mut duplicate = None;
        let rejected: io::Result<()> = (|| {
            let owner = ProcessLock::acquire(file(&path)?).map_err(io::Error::other)?;
            duplicate = Some(owner.try_clone()?);
            Err(io::Error::other(
                "Synthetic post-acquisition validation refusal",
            ))
        })();
        assert!(rejected.is_err());
        let duplicate = duplicate.expect("The rejected scope acquired a lock");
        let next = ProcessLock::acquire(file(&path)?).map_err(io::Error::other)?;
        drop(duplicate);
        assert!(matches!(
            ProcessLock::acquire(file(&path)?),
            Err(TryLockError::WouldBlock)
        ));
        drop(next);
        Ok(())
    }
}
