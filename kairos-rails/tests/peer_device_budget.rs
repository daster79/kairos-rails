#![cfg(target_os = "linux")]

use anyhow::{Context, Result};
use kairos_rails::{
    peer_device_budget::{
        self as budget, BudgetBusy, BudgetCapacityUnavailable, BudgetClass, BudgetDraining,
        BudgetExceeded, CommonPoolFloorReserved, Config, FairnessPolicy, Policy, PolicyConflict,
        RoomFairnessExceeded,
    },
    peer_governance::Digest,
};
use serde_json::{json, Value};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};

fn job(name: &str) -> Digest {
    Digest::hash(name)
}
fn read_record(directory: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(
        directory.join("reservations.json"),
    )?)?)
}
fn change_record(directory: &Path, change: impl FnOnce(&mut Value)) -> Result<()> {
    let mut record = read_record(directory)?;
    change(&mut record);
    fs::write(
        directory.join("reservations.json"),
        serde_json::to_vec(&record)?,
    )?;
    Ok(())
}

#[test]
fn aggregate_room_targets_and_address_space_are_reserved_before_any_child_exists() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(70, 128)?;
    let mut first = budget::acquire(&directory, &policy, &job("room-a"), 35, 64)?;
    let mut second = budget::acquire(&directory, &policy, &job("room-b"), 35, 64)?;
    let snapshot = budget::view(&directory)?;
    assert_eq!(snapshot.reserved_jobs, 2);
    assert_eq!(snapshot.reserved_cpu_percent, 70);
    assert_eq!(snapshot.reserved_address_space_mib, 128);
    assert!(!snapshot.hard_cpu_quota && !snapshot.rss_limit);
    let exhausted = budget::acquire(&directory, &policy, &job("room-c"), 1, 1)
        .err()
        .expect("the existing reservations consume the remaining capacity");
    assert!(exhausted.is::<BudgetExceeded>());
    assert!(exhausted.is::<BudgetCapacityUnavailable>());
    first.release_without_child()?;
    let mut third = budget::acquire(&directory, &policy, &job("room-c"), 35, 64)?;
    second.release_without_child()?;
    third.release_without_child()?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    Ok(())
}

#[test]
fn rejected_first_request_leaves_a_valid_empty_budget_and_policy_changes_require_idle_state(
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(20, 64)?;
    for (cpu, memory) in [(21, 64), (20, 65)] {
        let oversized = budget::acquire(&directory, &policy, &job("too-large"), cpu, memory)
            .err()
            .expect("the claim cannot fit the configured policy");
        assert!(oversized.is::<BudgetExceeded>());
        assert!(!oversized.is::<BudgetCapacityUnavailable>());
    }
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    let mut lease = budget::acquire(&directory, &policy, &job("accepted"), 20, 64)?;
    let replacement = Policy::new(40, 128)?;
    assert!(
        budget::acquire(&directory, &replacement, &job("policy-conflict"), 20, 64)
            .err()
            .unwrap()
            .is::<PolicyConflict>()
    );
    lease.release_without_child()?;
    let mut next = budget::acquire(&directory, &replacement, &job("new-policy"), 40, 128)?;
    assert_eq!(budget::view(&directory)?.policy, replacement);
    next.release_without_child()?;
    for (cpu, memory) in [
        (0, 64),
        (101, 64),
        (20, 0),
        (20, budget::MAX_ADDRESS_SPACE_MIB + 1),
    ] {
        assert!(Policy::new(cpu, memory).is_err());
    }
    Ok(())
}

#[test]
fn dropping_ambiguous_lease_does_not_free_capacity_or_allow_job_identity_reuse() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(20, 64)?;
    let lease = budget::acquire(&directory, &policy, &job("retained"), 20, 64)?;
    drop(lease);
    assert_eq!(budget::view(&directory)?.reserved_jobs, 1);
    assert!(budget::acquire(&directory, &policy, &job("retained"), 20, 64).is_err());
    assert!(
        budget::acquire(&directory, &policy, &job("different"), 20, 64)
            .err()
            .unwrap()
            .is::<BudgetExceeded>()
    );
    Ok(())
}

#[test]
fn stale_cleanup_uses_process_start_identity_and_retains_unresolved_spawn() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(20, 64)?;
    let lease = budget::acquire(&directory, &policy, &job("old-pid-generation"), 20, 64)?;
    drop(lease);
    change_record(&directory, |record| {
        let ticks = record["entries"][0]["owner"]["start_ticks"]
            .as_u64()
            .unwrap();
        record["entries"][0]["owner"]["start_ticks"] = json!(ticks + 1);
    })?;
    // The PID still belongs to this live test process; its retained start time
    // is deliberately different, modelling PID reuse rather than a dead PID.
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    let mut unresolved = budget::acquire(&directory, &policy, &job("interrupted-spawn"), 20, 64)?;
    unresolved.prepare_spawn()?;
    drop(unresolved);
    change_record(&directory, |record| {
        let ticks = record["entries"][0]["owner"]["start_ticks"]
            .as_u64()
            .unwrap();
        record["entries"][0]["owner"]["start_ticks"] = json!(ticks + 1);
    })?;
    let snapshot = budget::view(&directory)?;
    assert_eq!(snapshot.reserved_jobs, 1);
    assert_eq!(snapshot.unresolved_spawns, 1);
    assert!(
        budget::acquire(&directory, &policy, &job("must-wait"), 20, 64)
            .err()
            .unwrap()
            .is::<BudgetExceeded>()
    );
    Ok(())
}

#[test]
fn actual_child_must_be_reaped_and_child_identity_survives_stale_owner_identity() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(20, 64)?;
    let mut lease = budget::acquire(&directory, &policy, &job("actual-child"), 20, 64)?;
    lease.prepare_spawn()?;
    let mut child = spawn_fixture(temp.path(), &directory, "sleep")?;
    lease.bind_child(child.0.id())?;
    assert!(lease.mark_child_reaped().is_err());
    assert!(lease.release_without_child().is_err());
    assert_eq!(budget::view(&directory)?.reserved_jobs, 1);
    child.kill_and_reap()?;
    lease.mark_child_reaped()?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);

    let mut retained =
        budget::acquire(&directory, &policy, &job("stale-owner-live-child"), 20, 64)?;
    retained.prepare_spawn()?;
    let mut child = spawn_fixture(temp.path(), &directory, "sleep")?;
    retained.bind_child(child.0.id())?;
    drop(retained);
    change_record(&directory, |record| {
        let ticks = record["entries"][0]["owner"]["start_ticks"]
            .as_u64()
            .unwrap();
        record["entries"][0]["owner"]["start_ticks"] = json!(ticks + 1);
    })?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 1);
    child.kill_and_reap()?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    Ok(())
}

#[test]
fn unrelated_process_cannot_be_bound_and_failed_spawn_can_be_released_explicitly() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(20, 64)?;
    let mut lease = budget::acquire(&directory, &policy, &job("failed-spawn"), 20, 64)?;
    assert!(lease.bind_child(std::process::id()).is_err());
    lease.prepare_spawn()?;
    assert!(lease.bind_child(std::process::id()).is_err());
    lease.release_without_child()?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    assert!(lease.prepare_spawn().is_err());
    Ok(())
}

#[test]
fn one_actual_child_cannot_satisfy_two_independent_device_reservations() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(40, 128)?;
    let mut first = budget::acquire(&directory, &policy, &job("first-child-owner"), 20, 64)?;
    let mut second = budget::acquire(&directory, &policy, &job("second-child-owner"), 20, 64)?;
    first.prepare_spawn()?;
    second.prepare_spawn()?;
    let mut child = spawn_fixture(temp.path(), &directory, "sleep")?;
    first.bind_child(child.0.id())?;
    let before = fs::read(directory.join("reservations.json"))?;
    assert!(second.bind_child(child.0.id()).is_err());
    assert_eq!(fs::read(directory.join("reservations.json"))?, before);
    let snapshot = budget::view(&directory)?;
    assert_eq!(snapshot.reserved_jobs, 2);
    assert_eq!(snapshot.reserved_cpu_percent, 40);
    assert_eq!(snapshot.reserved_address_space_mib, 128);
    assert_eq!(snapshot.unresolved_spawns, 1);
    second.release_without_child()?;
    assert!(first.mark_child_reaped().is_err());
    child.kill_and_reap()?;
    first.mark_child_reaped()?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    Ok(())
}

#[test]
fn corrupt_child_identity_and_duplicate_binding_are_refused_without_pruning() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(40, 128)?;
    let first = budget::acquire(&directory, &policy, &job("first-record-child"), 20, 64)?;
    let second = budget::acquire(&directory, &policy, &job("second-record-child"), 20, 64)?;
    drop((first, second));
    let retained = fs::read(directory.join("reservations.json"))?;
    for case in 0..4 {
        fs::write(directory.join("reservations.json"), &retained)?;
        change_record(&directory, |record| {
            let owner = record["entries"][0]["owner"].clone();
            let child = json!({"pid": i32::MAX as u32, "start_ticks": 1});
            record["entries"][0]["phase"] = json!("bound");
            record["entries"][0]["child"] = child.clone();
            match case {
                0 => record["entries"][0]["owner"]["pid"] = json!(u32::MAX),
                1 => record["entries"][0]["child"]["pid"] = json!(u32::MAX),
                2 => {
                    record["entries"][0]["child"] = owner;
                    record["entries"][0]["child"]["start_ticks"] = json!(1);
                }
                _ => {
                    record["entries"][1]["phase"] = json!("bound");
                    record["entries"][1]["child"] = child;
                }
            }
        })?;
        let malformed = fs::read(directory.join("reservations.json"))?;
        assert!(budget::view(&directory).is_err());
        assert!(budget::acquire(&directory, &policy, &job("corrupt-not-reset"), 1, 1).is_err());
        assert_eq!(fs::read(directory.join("reservations.json"))?, malformed);
    }
    fs::write(directory.join("reservations.json"), &retained)?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 2);
    Ok(())
}

#[test]
fn concurrent_room_admissions_never_exceed_shared_caps() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(100, 320)?;
    let mut initialization = budget::acquire(&directory, &policy, &job("initialize"), 1, 1)?;
    initialization.release_without_child()?;
    let start = Arc::new(Barrier::new(9));
    let mut handles = Vec::new();
    for index in 0..8 {
        let start = start.clone();
        let directory = directory.clone();
        let policy = policy.clone();
        handles.push(std::thread::spawn(
            move || -> Result<Option<budget::Lease>> {
                start.wait();
                let until = Instant::now() + Duration::from_secs(2);
                loop {
                    match budget::acquire(
                        &directory,
                        &policy,
                        &job(&format!("concurrent-{index}")),
                        20,
                        64,
                    ) {
                        Ok(lease) => return Ok(Some(lease)),
                        Err(error) if error.is::<BudgetBusy>() && Instant::now() < until => {
                            std::thread::sleep(Duration::from_millis(2))
                        }
                        Err(error) if error.is::<BudgetExceeded>() => return Ok(None),
                        Err(error) => return Err(error),
                    }
                }
            },
        ));
    }
    start.wait();
    let mut leases = Vec::new();
    for handle in handles {
        if let Some(lease) = handle.join().unwrap()? {
            leases.push(lease);
        }
    }
    assert_eq!(leases.len(), 5);
    let snapshot = budget::view(&directory)?;
    assert_eq!(snapshot.reserved_cpu_percent, 100);
    assert_eq!(snapshot.reserved_address_space_mib, 320);
    for lease in &mut leases {
        lease.release_without_child()?;
    }
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    Ok(())
}

#[test]
fn actual_separate_process_reservation_blocks_another_room_and_is_reclaimed_after_exit(
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let mut child = spawn_fixture(temp.path(), &directory, "reserve")?;
    wait_ready(temp.path(), &mut child)?;
    let policy = Policy::new(100, 256)?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 1);
    assert!(
        budget::acquire(&directory, &policy, &job("other-room"), 50, 64)
            .err()
            .unwrap()
            .is::<BudgetExceeded>()
    );
    child.kill_and_reap()?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    let mut lease = budget::acquire(&directory, &policy, &job("after-owner-exit"), 100, 256)?;
    lease.release_without_child()?;
    Ok(())
}

#[test]
fn actual_separate_process_file_lock_fails_promptly_without_mutating_the_record() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(100, 256)?;
    let mut lease = budget::acquire(&directory, &policy, &job("initial"), 1, 1)?;
    lease.release_without_child()?;
    let before = fs::read(directory.join("reservations.json"))?;
    let mut child = spawn_fixture(temp.path(), &directory, "lock")?;
    wait_ready(temp.path(), &mut child)?;
    let started = Instant::now();
    assert!(budget::acquire(&directory, &policy, &job("busy"), 1, 1)
        .err()
        .unwrap()
        .is::<BudgetBusy>());
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(fs::read(directory.join("reservations.json"))?, before);
    child.kill_and_reap()?;
    Ok(())
}

#[test]
fn symlinks_hardlinks_loose_permissions_and_corrupt_records_never_reset_accounting() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let policy = Policy::new(20, 64)?;
    let directory = temp.path().join("device");
    let lease = budget::acquire(&directory, &policy, &job("retained"), 20, 64)?;
    drop(lease);
    let record = directory.join("reservations.json");
    let before = fs::read(&record)?;
    let alias = temp.path().join("alias");
    symlink(&directory, &alias)?;
    assert!(budget::view(&alias).is_err());
    fs::hard_link(&record, temp.path().join("hardlink"))?;
    assert!(budget::view(&directory).is_err());
    fs::remove_file(temp.path().join("hardlink"))?;
    fs::set_permissions(&record, fs::Permissions::from_mode(0o644))?;
    assert!(budget::view(&directory).is_err());
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600))?;
    assert_eq!(fs::read(&record)?, before);
    fs::write(&record, b"{truncated")?;
    assert!(budget::view(&directory).is_err());
    assert!(budget::acquire(&directory, &policy, &job("not-reset"), 1, 1).is_err());
    assert_eq!(fs::read(&record)?, b"{truncated");
    fs::write(&record, &before)?;
    fs::remove_file(&record)?;
    assert!(budget::acquire(&directory, &policy, &job("missing-not-new"), 1, 1).is_err());
    assert!(!record.exists());
    Ok(())
}

#[test]
fn config_is_strict_bounded_and_resolves_relative_device_directory() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("device.json");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(br#"{"directory":"device","policy":{"version":1,"cpu_percent":20,"address_space_mib":256}}"#)?;
    let config = Config::load(&path)?;
    assert_eq!(config.directory, temp.path().join("device"));
    assert_eq!(config.policy, Policy::new(20, 256)?);
    for raw in [
        r#"{"directory":"device","directory":"other","policy":{"version":1,"cpu_percent":20,"address_space_mib":256}}"#,
        r#"{"directory":"device","policy":{"version":1,"cpu_percent":20,"cpu_percent":100,"address_space_mib":256}}"#,
        r#"{"directory":"device","policy":[1,20,256]}"#,
        r#"{"directory":"../device","policy":{"version":1,"cpu_percent":20,"address_space_mib":256}}"#,
        r#"{"directory":"device","policy":{"version":1,"cpu_percent":20,"address_space_mib":256},"extra":true}"#,
    ] {
        fs::write(&path, raw)?;
        assert!(Config::load(&path).is_err());
    }
    fs::write(&path, vec![b' '; budget::MAX_CONFIG_BYTES + 1])?;
    assert!(Config::load(&path).is_err());
    Ok(())
}

#[test]
fn special_permission_bits_never_authorize_private_device_budget_files() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(20, 64)?;
    let lease = budget::acquire(&directory, &policy, &job("retained-special-bits"), 20, 64)?;
    drop(lease);
    let record = directory.join("reservations.json");
    let before = fs::read(&record)?;
    for (path, private_mode) in [
        (&record, 0o600),
        (&directory.join("budget.lock"), 0o600),
        (&directory, 0o700),
    ] {
        for special in [0o1000, 0o2000, 0o4000] {
            fs::set_permissions(path, fs::Permissions::from_mode(private_mode | special))?;
            assert!(budget::view(&directory).is_err());
            assert!(
                budget::acquire(&directory, &policy, &job("denied-special-bits"), 1, 1).is_err()
            );
            fs::set_permissions(path, fs::Permissions::from_mode(private_mode))?;
            assert_eq!(fs::read(&record)?, before);
        }
    }
    let config = temp.path().join("config.json");
    fs::write(&config, serde_json::to_vec(&Config { directory, policy })?)?;
    for special in [0o1000, 0o2000, 0o4000] {
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600 | special))?;
        assert!(Config::load(&config).is_err());
    }
    Ok(())
}

#[test]
fn fifo_config_and_retained_record_fail_promptly_in_actual_processes() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(20, 64)?;
    let lease = budget::acquire(&directory, &policy, &job("fifo-record"), 20, 64)?;
    drop(lease);
    let record = directory.join("reservations.json");
    let before = fs::read(&record)?;
    // Keep the preserved evidence outside the strict two-name budget directory.
    fs::rename(&record, temp.path().join("preserved-record"))?;
    let config = temp.path().join("config.fifo");
    for path in [&record, &config] {
        let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        anyhow::ensure!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0);
    }
    for (path, mode) in [
        (&config, "load_fifo_config"),
        (&directory, "view_fifo_record"),
    ] {
        let mut child = spawn_fixture(temp.path(), path, mode)?;
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(status) = child.0.try_wait()? {
                anyhow::ensure!(status.success(), "FIFO refusal fixture failed");
                break;
            }
            anyhow::ensure!(
                Instant::now() < until,
                "FIFO refusal blocked before type validation"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert_eq!(fs::read(temp.path().join("preserved-record"))?, before);
    fs::remove_file(&record)?;
    fs::rename(temp.path().join("preserved-record"), &record)?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 1);
    Ok(())
}

fn clone_device_directory(directory: &Path, preserved: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::DirBuilderExt;
    let retained = fs::read(directory.join("reservations.json"))?;
    fs::rename(directory, preserved)?;
    fs::DirBuilder::new().mode(0o700).create(directory)?;
    for name in ["budget.lock", "reservations.json"] {
        fs::copy(preserved.join(name), directory.join(name))?;
    }
    assert_eq!(fs::read(directory.join("reservations.json"))?, retained);
    Ok(retained)
}

#[test]
fn retained_lease_refuses_identical_directory_substitution_and_cannot_heal_after_restore(
) -> Result<()> {
    for prepared in [false, true] {
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("device");
        let policy = Policy::new(20, 64)?;
        let mut lease = budget::acquire(&directory, &policy, &job("retained-directory"), 20, 64)?;
        if prepared {
            lease.prepare_spawn()?;
        }
        let original = temp.path().join("original-device");
        let retained = clone_device_directory(&directory, &original)?;
        if prepared {
            assert!(lease.release_without_child().is_err());
        } else {
            assert!(lease.prepare_spawn().is_err());
        }
        assert!(lease.release_without_child().is_err());
        assert_eq!(fs::read(original.join("reservations.json"))?, retained);
        assert_eq!(fs::read(directory.join("reservations.json"))?, retained);
        let replacement = temp.path().join("replacement-device");
        fs::rename(&directory, &replacement)?;
        fs::rename(&original, &directory)?;
        assert!(lease.prepare_spawn().is_err());
        assert!(lease.release_without_child().is_err());
        assert_eq!(fs::read(directory.join("reservations.json"))?, retained);
        assert_eq!(budget::view(&directory)?.reserved_jobs, 1);
        assert!(
            budget::acquire(&directory, &policy, &job("must-retain-capacity"), 1, 1)
                .err()
                .context("Original reservation still occupies capacity")?
                .is::<BudgetExceeded>()
        );
    }
    Ok(())
}

#[test]
fn retained_lease_cannot_release_reaped_real_child_into_a_substituted_directory() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("device");
    let policy = Policy::new(20, 64)?;
    let mut lease = budget::acquire(&directory, &policy, &job("retained-reaped-child"), 20, 64)?;
    lease.prepare_spawn()?;
    let mut child = spawn_fixture(temp.path(), &directory, "sleep")?;
    lease.bind_child(child.0.id())?;
    child.kill_and_reap()?;
    let original = temp.path().join("original-device");
    let retained = clone_device_directory(&directory, &original)?;
    assert!(lease.mark_child_reaped().is_err());
    assert_eq!(fs::read(original.join("reservations.json"))?, retained);
    assert_eq!(fs::read(directory.join("reservations.json"))?, retained);
    let replacement = temp.path().join("replacement-device");
    fs::rename(&directory, &replacement)?;
    fs::rename(&original, &directory)?;
    assert!(lease.mark_child_reaped().is_err());
    assert_eq!(budget::view(&directory)?.reserved_jobs, 1);
    assert_eq!(fs::read(directory.join("reservations.json"))?, retained);
    Ok(())
}

struct FixtureChild(Child);
impl FixtureChild {
    fn kill_and_reap(&mut self) -> Result<()> {
        if self.0.try_wait()?.is_none() {
            self.0.kill()?;
        }
        self.0.wait()?;
        Ok(())
    }
}
impl Drop for FixtureChild {
    fn drop(&mut self) {
        let _ = self.kill_and_reap();
    }
}
fn spawn_fixture(temp: &Path, directory: &Path, mode: &str) -> Result<FixtureChild> {
    let ready = temp.join("ready");
    if ready.exists() {
        fs::remove_file(&ready)?;
    }
    Ok(FixtureChild(
        Command::new(std::env::current_exe()?)
            .args([
                "--ignored",
                "--exact",
                "device_budget_process_fixture",
                "--nocapture",
            ])
            .env("TING_TEST_DEVICE_DIRECTORY", directory)
            .env("TING_TEST_DEVICE_READY", ready)
            .env("TING_TEST_DEVICE_MODE", mode)
            .current_dir(temp)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    ))
}
fn wait_ready(temp: &Path, child: &mut FixtureChild) -> Result<()> {
    let until = Instant::now() + Duration::from_secs(3);
    while !temp.join("ready").exists() {
        anyhow::ensure!(
            child.0.try_wait()?.is_none(),
            "Device budget fixture exited before readiness"
        );
        anyhow::ensure!(
            Instant::now() < until,
            "Device budget fixture readiness timed out"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// Only the integration tests above invoke this fixed test-binary fixture.
#[test]
#[ignore = "Internal fixed child fixture, invoked by separate-process integration tests"]
fn device_budget_process_fixture() -> Result<()> {
    let directory = PathBuf::from(
        std::env::var_os("TING_TEST_DEVICE_DIRECTORY")
            .context("Internal fixture device path required")?,
    );
    let ready = PathBuf::from(
        std::env::var_os("TING_TEST_DEVICE_READY")
            .context("Internal fixture readiness path required")?,
    );
    let mode = std::env::var("TING_TEST_DEVICE_MODE")?;
    if mode == "load_fifo_config" {
        anyhow::ensure!(Config::load(&directory).is_err(), "FIFO config accepted");
        return Ok(());
    }
    if mode == "view_fifo_record" {
        anyhow::ensure!(budget::view(&directory).is_err(), "FIFO record accepted");
        return Ok(());
    }
    let _lease = if mode == "reserve" {
        Some(budget::acquire(
            &directory,
            &Policy::new(100, 256)?,
            &job("separate-process-room"),
            60,
            128,
        )?)
    } else if mode == "prepare_spawn" {
        let mut lease = budget::acquire_with_class(
            &directory,
            &Policy::new(100, 256)?,
            &job("stalled-spawning-process"),
            60,
            128,
            &BudgetClass::interest_room("crashed-room")?,
        )?;
        lease.prepare_spawn()?;
        Some(lease)
    } else {
        None
    };
    let _lock = if mode == "lock" {
        let lock = File::options()
            .read(true)
            .write(true)
            .open(directory.join("budget.lock"))?;
        lock.lock()?;
        Some(lock)
    } else {
        None
    };
    anyhow::ensure!(
        ["reserve", "prepare_spawn", "lock", "sleep"].contains(&mode.as_str()),
        "Invalid internal fixture mode"
    );
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(ready)?;
    file.write_all(b"ready")?;
    file.sync_all()?;
    std::thread::sleep(Duration::from_secs(20));
    Ok(())
}

fn private_dir(parent: &Path, name: &str) -> Result<PathBuf> {
    let dir = parent.join(name);
    DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

#[test]
fn common_pool_floor_is_protected_against_interest_room_starvation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let parent = private_dir(temp.path(), "fairness-floor")?;
    let directory = parent.join("device");
    let policy = Policy::new(100, 512)?
        .with_fairness(FairnessPolicy::new(30, 128, 70, 384).with_job_bounds(1, None))?;

    let mut room_a = budget::acquire_with_class(
        &directory,
        &policy,
        &job("room-a-burst"),
        60,
        256,
        &BudgetClass::interest_room("room-a")?,
    )?;
    // Remaining capacity is 40% CPU / 256 MiB, of which 30% CPU / 128 MiB is floored for CommonPoolFloor.
    let starved = budget::acquire_with_class(
        &directory,
        &policy,
        &job("room-b-encroach"),
        20,
        128,
        &BudgetClass::interest_room("room-b")?,
    )
    .err()
    .context("Interest room must not consume capacity reserved for common-pool floor")?;
    assert!(starved.is::<BudgetExceeded>());
    assert!(starved.is::<BudgetCapacityUnavailable>());
    assert!(starved.is::<CommonPoolFloorReserved>());

    // An interest-room request that stays outside the 30% / 128 MiB floor still fits.
    let mut room_b_fit = budget::acquire_with_class(
        &directory,
        &policy,
        &job("room-b-fits"),
        10,
        128,
        &BudgetClass::interest_room("room-b")?,
    )?;

    // The common-pool floor task is guaranteed admission even when interest rooms hit their ceiling.
    let mut common = budget::acquire_with_class(
        &directory,
        &policy,
        &job("common-pool-task"),
        30,
        128,
        &BudgetClass::CommonPoolFloor,
    )?;
    let snap = budget::view(&directory)?;
    assert_eq!(snap.reserved_jobs, 3);
    assert_eq!(snap.reserved_cpu_percent, 100);
    assert_eq!(snap.reserved_address_space_mib, 512);
    assert_eq!(snap.common_pool.as_ref().unwrap().reserved_jobs, 1);
    assert_eq!(snap.interest_rooms.as_ref().unwrap().reserved_jobs, 2);

    room_b_fit.release_without_child()?;
    room_a.release_without_child()?;
    common.release_without_child()?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    Ok(())
}

#[test]
fn two_room_fairness_enforces_per_room_caps_and_policy_agreement() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let parent = private_dir(temp.path(), "two-room")?;
    let directory = parent.join("device");
    let policy = Policy::new(100, 512)?
        .with_fairness(FairnessPolicy::new(20, 128, 40, 256).with_job_bounds(1, Some(1)))?;
    let conflicting = Policy::new(100, 512)?
        .with_fairness(FairnessPolicy::new(10, 64, 50, 256).with_job_bounds(1, Some(2)))?;

    let mut room_a_1 = budget::acquire_with_class(
        &directory,
        &policy,
        &job("room-a-first"),
        30,
        128,
        &BudgetClass::interest_room("room-a")?,
    )?;

    // Different FairnessPolicy on active directory must trigger PolicyConflict.
    assert!(budget::acquire_with_class(
        &directory,
        &conflicting,
        &job("conflict-room"),
        10,
        64,
        &BudgetClass::interest_room("room-b")?,
    )
    .err()
    .unwrap()
    .is::<PolicyConflict>());

    // Second job in room-a hits per-room job cap (Some(1)), even with spare CPU/RAM.
    let room_a_second = budget::acquire_with_class(
        &directory,
        &policy,
        &job("room-a-second"),
        10,
        64,
        &BudgetClass::interest_room("room-a")?,
    )
    .err()
    .context("Busy room-a must be capped")?;
    assert!(room_a_second.is::<BudgetExceeded>());
    assert!(room_a_second.is::<BudgetCapacityUnavailable>());
    assert!(room_a_second.is::<RoomFairnessExceeded>());

    // Second independent room succeeds within its own fair ceiling.
    let mut room_b = budget::acquire_with_class(
        &directory,
        &policy,
        &job("room-b-first"),
        40,
        256,
        &BudgetClass::interest_room("room-b")?,
    )?;
    // Unattributed acquire cannot starve common-pool floor either.
    let unattributed = budget::acquire(&directory, &policy, &job("unattributed-burst"), 10, 64)
        .err()
        .unwrap();
    assert!(unattributed.is::<BudgetExceeded>());
    assert!(unattributed.is::<CommonPoolFloorReserved>());

    room_a_1.release_without_child()?;
    room_b.release_without_child()?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    Ok(())
}

#[test]
fn reclaim_stalled_spawns_recovers_dead_same_and_prior_boot_only_never_live_owner() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let parent = private_dir(temp.path(), "spawning-recovery")?;
    let directory = parent.join("device");
    let mut child = spawn_fixture(temp.path(), &directory, "prepare_spawn")?;
    wait_ready(temp.path(), &mut child)?;

    // While the spawning owner process is alive, recovery MUST NOT reclaim it.
    assert_eq!(budget::view(&directory)?.unresolved_spawns, 1);
    assert_eq!(budget::reclaim_stalled_spawns(&directory)?, 0);
    assert_eq!(budget::view(&directory)?.reserved_jobs, 1);

    // Once the spawning owner dies and is reaped, automatic view retains it conservatively,
    // while explicit reclaim_stalled_spawns reclaims the orphaned Phase::Spawning entry.
    child.kill_and_reap()?;
    assert_eq!(budget::view(&directory)?.unresolved_spawns, 1);
    assert_eq!(budget::reclaim_stalled_spawns(&directory)?, 1);
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    assert_eq!(budget::view(&directory)?.unresolved_spawns, 0);

    // Prior-boot record with a matching live PID+ticks is still definitively dead and reclaimed.
    let policy = Policy::new(100, 256)?;
    let mut prior_boot = budget::acquire(&directory, &policy, &job("prior-boot-spawn"), 50, 128)?;
    prior_boot.prepare_spawn()?;
    drop(prior_boot);
    change_record(&directory, |record| {
        record["boot_id"] = json!("00000000-0000-4000-8000-000000000000");
    })?;
    assert_eq!(budget::reclaim_stalled_spawns(&directory)?, 1);
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
    Ok(())
}

#[test]
fn shared_drain_blocks_new_acquisitions_while_allowing_in_flight_leases_to_finish() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let parent = private_dir(temp.path(), "drain")?;
    let directory = parent.join("device");
    let policy = Policy::new(100, 256)?;
    let mut active = budget::acquire_with_class(
        &directory,
        &policy,
        &job("in-flight-job"),
        50,
        128,
        &BudgetClass::interest_room("room-a")?,
    )?;
    let selected_rev = budget::view(&directory)?.revision;

    let draining = budget::begin_drain(&directory)?;
    assert!(draining.draining);
    assert!(budget::is_draining(&directory)?);
    assert_ne!(draining.revision, selected_rev);

    // New admissions fail with BudgetDraining + BudgetCapacityUnavailable.
    let refused = budget::acquire_with_class(
        &directory,
        &policy,
        &job("stop-new-job"),
        20,
        64,
        &BudgetClass::CommonPoolFloor,
    )
    .err()
    .context("Draining directory must refuse new reservations")?;
    assert!(refused.is::<BudgetDraining>());
    assert!(refused.is::<BudgetCapacityUnavailable>());

    // Stale pre-drain revision still reports StaleBudgetRevision.
    assert!(budget::acquire_at_revision_with_class(
        &directory,
        &policy,
        &selected_rev,
        &job("stale-rev-during-drain"),
        20,
        64,
        &BudgetClass::CommonPoolFloor,
    )
    .err()
    .unwrap()
    .is::<budget::StaleBudgetRevision>());

    // In-flight lease finishes its spawn/bind/reap lifecycle cleanly during drain.
    active.prepare_spawn()?;
    let mut child = spawn_fixture(temp.path(), &directory, "sleep")?;
    active.bind_child(child.0.id())?;
    child.kill_and_reap()?;
    active.mark_child_reaped()?;
    assert_eq!(budget::view(&directory)?.reserved_jobs, 0);

    let cleared = budget::clear_drain(&directory)?;
    assert!(!cleared.draining);
    let mut resumed = budget::acquire(&directory, &policy, &job("after-clear-drain"), 20, 64)?;
    resumed.release_without_child()?;
    Ok(())
}

#[test]
fn fairness_config_load_and_persisted_legacy_record_compat() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let parent = private_dir(temp.path(), "config-compat")?;
    let path = parent.join("device.json");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(
        br#"{"directory":"device","policy":{"version":1,"cpu_percent":100,"address_space_mib":512,"fairness":{"common_pool_floor_cpu_percent":25,"common_pool_floor_address_space_mib":128,"max_interest_room_cpu_percent":50,"max_interest_room_address_space_mib":256,"common_pool_floor_jobs":1,"max_interest_room_jobs":2}}}"#,
    )?;
    let config = Config::load(&path)?;
    assert_eq!(
        config.policy,
        Policy::new(100, 512)?
            .with_fairness(FairnessPolicy::new(25, 128, 50, 256).with_job_bounds(1, Some(2)))?
    );

    // Invalid fairness JSON (exceeds policy or non-object shape) must fail closed.
    for bad in [
        r#"{"directory":"device","policy":{"version":1,"cpu_percent":100,"address_space_mib":512,"fairness":[25,128,50,256]}}"#,
        r#"{"directory":"device","policy":{"version":1,"cpu_percent":20,"address_space_mib":512,"fairness":{"common_pool_floor_cpu_percent":25,"common_pool_floor_address_space_mib":128,"max_interest_room_cpu_percent":20,"max_interest_room_address_space_mib":256}}}"#,
        r#"{"directory":"device","policy":{"version":1,"cpu_percent":100,"address_space_mib":512,"fairness":{"common_pool_floor_cpu_percent":25,"common_pool_floor_address_space_mib":128,"max_interest_room_cpu_percent":50,"max_interest_room_address_space_mib":256,"extra":true}}}"#,
    ] {
        fs::write(&path, bad)?;
        assert!(Config::load(&path).is_err());
    }
    Ok(())
}
