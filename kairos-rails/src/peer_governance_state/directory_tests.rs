use super::*;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

#[allow(dead_code)]
mod fixture {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/device_binding_fixture.rs"
    ));
}

#[test]
fn directory_observation_keeps_private_policy_and_rejects_symlink_spellings() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("private");
    fs::create_dir(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    let observed = directory_path(&path, true)?;
    assert!(observed.is_dir() && !observed.file_type().is_symlink());
    assert_eq!(observed.uid(), unsafe { libc::geteuid() });
    assert_eq!(observed.mode() & 0o077, 0);
    let held = directory_file(&path)?;
    same_file(&held, &observed)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    assert_eq!(
        directory_path(&path, true).unwrap_err().to_string(),
        "Journal directory must be private and owned by the current user"
    );
    directory_path(&path, false)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    directory_path(&path, true)?;
    let link = temp.path().join("alias");
    symlink(&path, &link)?;
    fs::create_dir(path.join("child"))?;
    for spelling in [
        link.clone(),
        PathBuf::from(format!("{}/", link.display())),
        link.join("."),
        link.join("child"),
    ] {
        assert_eq!(
            directory_path(&spelling, true).unwrap_err().to_string(),
            "Journal directory path must not contain symlinks"
        );
    }
    fs::write(temp.path().join("ordinary-file"), b"fixture")?;
    assert!(directory_path(&temp.path().join("ordinary-file"), true).is_err());
    Ok(())
}

#[test]
fn fresh_directory_and_process_replacements_deny_and_poison_without_writes() -> Result<()> {
    let fixture = fixture::Fixture::new()?;
    let temp = tempfile::tempdir()?;
    for replace_directory in [true, false] {
        let path = temp.path().join(replace_directory.to_string());
        let mut journal = fixture.journal(&path)?;
        let original_saved = fs::read(path.join(JOURNAL))?;
        let moved = temp.path().join(format!("original-{replace_directory}"));
        if replace_directory {
            fs::rename(&path, &moved)?;
            drop(fixture.journal(&path)?);
        } else {
            fs::rename(path.join(PROCESS), &moved)?;
            fs::write(path.join(PROCESS), b"")?;
            fs::set_permissions(path.join(PROCESS), fs::Permissions::from_mode(0o600))?;
        }
        let saved = fs::read(path.join(JOURNAL))?;
        assert_eq!(
            journal.checkpoint().unwrap_err().to_string(),
            "Journal directory or process lock was replaced"
        );
        assert!(journal.import(&fixture.certificate).is_err());
        assert!(journal.view().write_failed);
        assert_eq!(fs::read(path.join(JOURNAL))?, saved);
        if replace_directory {
            assert_eq!(fs::read(moved.join(JOURNAL))?, original_saved);
            fs::rename(&path, temp.path().join("replacement"))?;
            fs::rename(&moved, &path)?;
        } else {
            fs::remove_file(path.join(PROCESS))?;
            fs::rename(&moved, path.join(PROCESS))?;
        }
        // Restoring the old pathname never clears a poisoned writer.
        assert!(journal.checkpoint().is_err());
        assert!(journal.import(&fixture.certificate).is_err());
        assert_eq!(fs::read(path.join(JOURNAL))?, original_saved);
        drop(journal);
        let reopened = GovernanceJournal::open(
            &path,
            &fixture::JOURNAL_ROOT,
            &fixture.genesis,
            fixture.parent.id(),
            &CheckpointFloor::from_checkpoint(&fixture.checkpoint),
        )?;
        assert_eq!(reopened.checkpoint()?.id(), fixture.checkpoint.id());
    }
    Ok(())
}
