#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]

use anyhow::{Context, Result};
use kairos_rails::{
    peer_device_budget::{
        self as budget, BudgetCapacityUnavailable, BudgetClass, BudgetDraining, BudgetExceeded,
        CommonPoolFloorReserved, Config, FairnessPolicy, PartitionUsage, Policy,
        RoomFairnessExceeded,
    },
    peer_governance::Digest,
    peer_work::{
        parse_output, Control, Gate, JobStatus, Operation, StaleScope, TaskDocument, TaskInput,
        WorkManager, WorkUnavailable,
    },
};
use serde_json::{json, Value};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    future::Future,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn run_async<F: Future<Output = Result<()>>>(future: F) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(future)
}

fn private_dir(parent: &Path, name: &str) -> Result<PathBuf> {
    let dir = parent.join(name);
    DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

fn doc() -> Result<TaskDocument> {
    TaskDocument::new(
        Digest::hash(b"fairness-withdrawal-doc"),
        "Fairness Evidence".into(),
        "notes/fairness.md".into(),
        "Science requires fair resource partitions and immediate consent withdrawal.".into(),
    )
}

fn ready_gate(cpu_percent: u8, ram_mib: u64, release: &str) -> Gate {
    Gate {
        contribution_enabled: true,
        session_active: true,
        cpu_percent,
        ram_mib,
        release_id: Some(Digest::hash(release)),
        authority_available: true,
        library_current: true,
        lease_until: Some(Instant::now() + Duration::from_secs(180)),
    }
}

fn enabled_manager(
    config: Config,
    budget_class: Option<BudgetClass>,
    cpu_percent: u8,
    ram_mib: u64,
    release: &str,
) -> Result<WorkManager> {
    let manager = WorkManager::new_with_device_budget_class(Some(config), budget_class)?;
    manager.update_gate(ready_gate(cpu_percent, ram_mib, release))?;
    manager.control(Control::Enable, None)?;
    Ok(manager)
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
                "fairness_withdrawal_process_fixture",
                "--nocapture",
            ])
            .env("KAIROS_RAILS_TEST_DEVICE_DIRECTORY", directory)
            .env("KAIROS_RAILS_TEST_DEVICE_READY", ready)
            .env("KAIROS_RAILS_TEST_DEVICE_MODE", mode)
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
            "Fixture process exited before readiness"
        );
        anyhow::ensure!(Instant::now() < until, "Fixture readiness timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

#[test]
#[ignore = "Internal child fixture invoked by fairness and withdrawal integration tests"]
fn fairness_withdrawal_process_fixture() -> Result<()> {
    let directory = PathBuf::from(
        std::env::var_os("KAIROS_RAILS_TEST_DEVICE_DIRECTORY")
            .context("Fixture device directory required")?,
    );
    let ready = PathBuf::from(
        std::env::var_os("KAIROS_RAILS_TEST_DEVICE_READY").context("Fixture readiness path required")?,
    );
    let mode = std::env::var("KAIROS_RAILS_TEST_DEVICE_MODE")?;
    let _lease = if mode == "prepare_spawn" {
        let mut lease = budget::acquire_with_class(
            &directory,
            &Policy::new(100, 256)?,
            &Digest::hash(b"stalled-owner-job"),
            60,
            128,
            &BudgetClass::interest_room("stalled-room")?,
        )?;
        lease.prepare_spawn()?;
        Some(lease)
    } else {
        anyhow::ensure!(mode == "sleep", "Invalid fixture mode");
        None
    };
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

#[test]
fn common_pool_floor_blocks_interest_room_starvation() -> Result<()> {
    run_async(async {
        let temp = tempfile::tempdir()?;
        let parent = private_dir(temp.path(), "floor-test")?;
        let directory = parent.join("device");
        let policy = Policy::new(100, 512)?.with_fairness(FairnessPolicy::new(40, 256, 60, 256))?;
        let config = Config {
            directory: directory.clone(),
            policy,
        };

        let room_a = enabled_manager(
            config.clone(),
            Some(BudgetClass::interest_room("room-a")?),
            60,
            256,
            "release-a",
        )?;
        let room_b = enabled_manager(
            config.clone(),
            Some(BudgetClass::interest_room("room-b")?),
            20,
            128,
            "release-b",
        )?;
        let common_pool = enabled_manager(
            config.clone(),
            Some(BudgetClass::CommonPoolFloor),
            40,
            256,
            "release-pool",
        )?;

        let room_a_view = room_a.view()?;
        let job_a = room_a
            .start(&room_a_view.scope, "fair", vec![doc()?])?
            .job
            .context("room-a job expected")?;
        assert_eq!(budget::view(&directory)?.reserved_jobs, 1);

        // room-b cannot consume capacity reserved for the 40% / 256 MiB common-pool floor.
        let room_b_view = room_b.view()?;
        let starved = room_b
            .start(&room_b_view.scope, "fair", vec![doc()?])
            .err()
            .context("Interest room burst must not starve common-pool floor")?;
        assert!(starved.is::<BudgetExceeded>());
        assert!(starved.is::<BudgetCapacityUnavailable>());
        assert!(starved.is::<CommonPoolFloorReserved>());
        assert!(room_b.view()?.job.is_none());
        assert!(!room_b.child_active()?);

        // Common-pool floor task is still guaranteed admission.
        let pool_view = common_pool.view()?;
        let job_pool = common_pool
            .start(&pool_view.scope, "fair", vec![doc()?])?
            .job
            .context("common-pool job expected")?;

        let snap = budget::view(&directory)?;
        assert_eq!(snap.reserved_jobs, 2);
        assert_eq!(snap.reserved_cpu_percent, 100);
        assert_eq!(snap.reserved_address_space_mib, 512);
        assert_eq!(
            snap.common_pool,
            Some(PartitionUsage {
                reserved_jobs: 1,
                reserved_cpu_percent: 40,
                reserved_address_space_mib: 256,
            })
        );
        assert_eq!(
            snap.interest_rooms,
            Some(PartitionUsage {
                reserved_jobs: 1,
                reserved_cpu_percent: 60,
                reserved_address_space_mib: 256,
            })
        );

        room_a
            .withdraw_consent_and_wait(Duration::from_secs(3))
            .await?;
        common_pool
            .withdraw_consent_and_wait(Duration::from_secs(3))
            .await?;
        assert!(room_a.child_reaped(&job_a.id)?);
        assert!(common_pool.child_reaped(&job_pool.id)?);
        assert_eq!(budget::view(&directory)?.reserved_jobs, 0);

        // After room-a releases, room-b can safely run outside the floor.
        let room_b_started = room_b.start(&room_b_view.scope, "fair", vec![doc()?])?;
        assert!(room_b_started.job.is_some());
        room_b
            .withdraw_consent_and_wait(Duration::from_secs(3))
            .await?;
        assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
        Ok(())
    })
}

#[test]
fn per_room_fairness_cap_preserves_second_room_admission() -> Result<()> {
    run_async(async {
        let temp = tempfile::tempdir()?;
        // Part 1: Per-room slot ceiling across two handles for the same room.
        let parent_slots = private_dir(temp.path(), "per-room-slots")?;
        let dir_slots = parent_slots.join("device");
        let slot_policy = Policy::new(100, 512)?
            .with_fairness(FairnessPolicy::new(20, 128, 40, 256).with_job_bounds(1, Some(1)))?;
        let cfg_slots = Config {
            directory: dir_slots.clone(),
            policy: slot_policy,
        };

        let alpha_1 = enabled_manager(
            cfg_slots.clone(),
            Some(BudgetClass::interest_room("room-alpha")?),
            30,
            128,
            "rel-alpha-1",
        )?;
        let alpha_2 = enabled_manager(
            cfg_slots.clone(),
            Some(BudgetClass::interest_room("room-alpha")?),
            10,
            64,
            "rel-alpha-2",
        )?;
        let beta = enabled_manager(
            cfg_slots.clone(),
            Some(BudgetClass::interest_room("room-beta")?),
            40,
            256,
            "rel-beta",
        )?;
        let common = enabled_manager(
            cfg_slots.clone(),
            Some(BudgetClass::CommonPoolFloor),
            20,
            128,
            "rel-common",
        )?;

        alpha_1.start(&alpha_1.view()?.scope, "fair", vec![doc()?])?;
        let capped = alpha_2
            .start(&alpha_2.view()?.scope, "fair", vec![doc()?])
            .err()
            .context("Second job in same room must hit per-room cap")?;
        assert!(capped.is::<BudgetExceeded>());
        assert!(capped.is::<BudgetCapacityUnavailable>());
        assert!(capped.is::<RoomFairnessExceeded>());

        // Second concurrent room and common-pool floor are both preserved.
        beta.start(&beta.view()?.scope, "fair", vec![doc()?])?;
        common.start(&common.view()?.scope, "fair", vec![doc()?])?;
        let snap = budget::view(&dir_slots)?;
        assert_eq!(snap.reserved_jobs, 3);
        assert_eq!(snap.reserved_cpu_percent, 90);
        assert_eq!(snap.reserved_address_space_mib, 512);

        for mgr in [&alpha_1, &beta, &common] {
            mgr.withdraw_consent_and_wait(Duration::from_secs(3))
                .await?;
        }
        assert_eq!(budget::view(&dir_slots)?.reserved_jobs, 0);

        // Part 2: Per-room CPU ceiling without a job-count cap.
        let parent_cpu = private_dir(temp.path(), "per-room-cpu")?;
        let dir_cpu = parent_cpu.join("device");
        let cpu_policy =
            Policy::new(100, 512)?.with_fairness(FairnessPolicy::new(20, 128, 40, 256))?;
        let cfg_cpu = Config {
            directory: dir_cpu.clone(),
            policy: cpu_policy,
        };
        let gamma_1 = enabled_manager(
            cfg_cpu.clone(),
            Some(BudgetClass::interest_room("room-gamma")?),
            25,
            128,
            "rel-gamma-1",
        )?;
        let gamma_2 = enabled_manager(
            cfg_cpu.clone(),
            Some(BudgetClass::interest_room("room-gamma")?),
            20,
            64,
            "rel-gamma-2",
        )?;
        let delta = enabled_manager(
            cfg_cpu.clone(),
            Some(BudgetClass::interest_room("room-delta")?),
            40,
            256,
            "rel-delta",
        )?;

        gamma_1.start(&gamma_1.view()?.scope, "fair", vec![doc()?])?;
        let cpu_capped = gamma_2
            .start(&gamma_2.view()?.scope, "fair", vec![doc()?])
            .err()
            .context("Room CPU ceiling must block excess admission in room-gamma")?;
        assert!(cpu_capped.is::<BudgetExceeded>());
        assert!(cpu_capped.is::<RoomFairnessExceeded>());
        delta.start(&delta.view()?.scope, "fair", vec![doc()?])?;
        assert_eq!(budget::view(&dir_cpu)?.reserved_jobs, 2);

        gamma_1
            .withdraw_consent_and_wait(Duration::from_secs(3))
            .await?;
        delta
            .withdraw_consent_and_wait(Duration::from_secs(3))
            .await?;
        assert_eq!(budget::view(&dir_cpu)?.reserved_jobs, 0);
        Ok(())
    })
}

#[test]
fn stalled_spawning_reservation_reclaimed_only_after_owner_death() -> Result<()> {
    run_async(async {
        let temp = tempfile::tempdir()?;
        let parent = private_dir(temp.path(), "stalled-spawn")?;
        let directory = parent.join("device");
        let config = Config {
            directory: directory.clone(),
            policy: Policy::new(100, 256)?,
        };

        let mut owner = spawn_fixture(temp.path(), &directory, "prepare_spawn")?;
        wait_ready(temp.path(), &mut owner)?;

        let manager = enabled_manager(
            config.clone(),
            Some(BudgetClass::interest_room("recovery-room")?),
            60,
            128,
            "rel-recovery",
        )?;

        // While the spawning owner process is alive, recovery MUST refuse to reclaim it.
        assert_eq!(budget::view(&directory)?.unresolved_spawns, 1);
        assert_eq!(manager.reclaim_stalled_device_spawns()?, 0);
        assert_eq!(budget::view(&directory)?.reserved_jobs, 1);
        let blocked = manager
            .start(&manager.view()?.scope, "fair", vec![doc()?])
            .err()
            .context("Live Phase::Spawning reservation must continue holding budget")?;
        assert!(blocked.is::<BudgetExceeded>());

        // Kill and reap the spawning owner process; conservative view still retains until recovery.
        owner.kill_and_reap()?;
        assert_eq!(budget::view(&directory)?.unresolved_spawns, 1);
        assert_eq!(manager.reclaim_stalled_device_spawns()?, 1);
        let snap = budget::view(&directory)?;
        assert_eq!(snap.reserved_jobs, 0);
        assert_eq!(snap.unresolved_spawns, 0);

        // Once recovered, new work is cleanly admitted and released.
        manager.start(&manager.view()?.scope, "fair", vec![doc()?])?;
        manager
            .withdraw_consent_and_wait(Duration::from_secs(3))
            .await?;
        assert_eq!(budget::view(&directory)?.reserved_jobs, 0);

        // Prior-boot orphaned Phase::Spawning entry is also reclaimed safely.
        let mut prior_boot = budget::acquire(
            &directory,
            &config.policy,
            &Digest::hash(b"prior-boot"),
            50,
            128,
        )?;
        prior_boot.prepare_spawn()?;
        drop(prior_boot);
        let record_path = directory.join("reservations.json");
        let mut record: Value = serde_json::from_slice(&fs::read(&record_path)?)?;
        record["boot_id"] = json!("00000000-0000-4000-8000-000000000000");
        fs::write(&record_path, serde_json::to_vec(&record)?)?;
        assert_eq!(manager.reclaim_stalled_device_spawns()?, 1);
        assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
        Ok(())
    })
}

#[test]
fn mid_job_consent_withdrawal_kills_reaps_releases_budget_and_blocks_output() -> Result<()> {
    run_async(async {
        let temp = tempfile::tempdir()?;
        let parent = private_dir(temp.path(), "withdraw")?;
        let directory = parent.join("device");
        let policy = Policy::new(100, 256)?;
        let config = Config {
            directory: directory.clone(),
            policy: policy.clone(),
        };

        // Part 1: WorkManager mid-job consent withdrawal revokes scope, refuses new admissions,
        // cleans up reservation/slot, and unconditionally blocks job output.
        let manager = enabled_manager(
            config.clone(),
            Some(BudgetClass::interest_room("withdraw-room")?),
            50,
            128,
            "rel-withdraw",
        )?;
        let before = manager.view()?;
        let started = manager
            .start(&before.scope, "fair", vec![doc()?])?
            .job
            .context("Started job required")?;
        assert_eq!(budget::view(&directory)?.reserved_jobs, 1);
        assert!(manager.child_active()?);

        let withdrawn = manager
            .withdraw_consent_and_wait(Duration::from_secs(3))
            .await?;
        assert!(!withdrawn.enabled);
        assert!(!withdrawn.gate.ready);
        assert!(!manager.child_active()?);
        assert!(manager.child_reaped(&started.id)?);
        let job = withdrawn.job.as_ref().context("Terminal job required")?;
        assert_eq!(job.status, JobStatus::Canceled);
        assert!(job.result.is_none());
        assert!(manager.completed_output(&started.id)?.is_none());
        assert_eq!(budget::view(&directory)?.reserved_jobs, 0);

        // Stop-new: old scope is stale and current withdrawn scope is unavailable.
        assert!(manager
            .start(&before.scope, "fair", vec![doc()?])
            .unwrap_err()
            .is::<StaleScope>());
        assert!(manager
            .start(&withdrawn.scope, "fair", vec![doc()?])
            .unwrap_err()
            .is::<WorkUnavailable>());

        // Re-enabling consent later cannot revive the withdrawn job's output.
        manager.update_gate(ready_gate(50, 128, "rel-withdraw"))?;
        manager.control(Control::Enable, None)?;
        assert!(manager.completed_output(&started.id)?.is_none());

        // Also verify Control::Disable and update_gate(contribution_enabled=false) withdraw cleanly.
        let second_view = manager.view()?;
        let second_job = manager
            .start(&second_view.scope, "fair", vec![doc()?])?
            .job
            .context("Second job required")?;
        let mut paused_gate = ready_gate(50, 128, "rel-withdraw");
        paused_gate.contribution_enabled = false;
        manager.update_gate(paused_gate)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        while manager.child_active()? {
            anyhow::ensure!(Instant::now() < deadline, "Child cleanup timed out");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(manager.completed_output(&second_job.id)?.is_none());
        assert_eq!(budget::view(&directory)?.reserved_jobs, 0);

        // Part 2: Real live OS child bound to device lease is killed (SIGKILL), reaped in /proc,
        // and its device budget is released only after reaping; kairos-rails peer-work-task runs cleanly
        // only when consent has not been withdrawn.
        let mut lease = budget::acquire_with_class(
            &directory,
            &policy,
            &Digest::hash(b"live-bound-kill"),
            50,
            128,
            &BudgetClass::interest_room("withdraw-room")?,
        )?;
        lease.prepare_spawn()?;
        let mut child = spawn_fixture(temp.path(), &directory, "sleep")?;
        wait_ready(temp.path(), &mut child)?;
        let pid = child.0.id();
        lease.bind_child(pid)?;
        assert!(fs::metadata(format!("/proc/{pid}")).is_ok());
        assert!(lease.mark_child_reaped().is_err());

        child.kill_and_reap()?;
        assert!(fs::metadata(format!("/proc/{pid}")).is_err());
        lease.mark_child_reaped()?;
        assert_eq!(budget::view(&directory)?.reserved_jobs, 0);

        // Verify real `kairos-rails peer-work-task` produces verifiable output normally, while
        // WorkManager consent withdrawal discards any output on the supervisor boundary.
        let input = TaskInput::new(
            Digest::hash(b"real-rails-task"),
            manager.view()?.generation,
            Digest::hash("rel-withdraw"),
            Operation::CitedSearch {
                query: "fair".into(),
            },
            vec![doc()?],
        )?;
        let mut worker_child = Command::new(env!("CARGO_BIN_EXE_kairos-rails"))
            .arg("peer-work-task")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        worker_child
            .stdin
            .take()
            .context("worker stdin required")?
            .write_all(&serde_json::to_vec(&input)?)?;
        let output = worker_child.wait_with_output()?;
        assert!(output.status.success());
        let parsed = parse_output(&output.stdout, &input)?;
        assert!(!parsed.result.hits().is_empty());
        Ok(())
    })
}

#[test]
fn stop_new_drain_completes_or_cancels_cleanly_and_restores_zero_active_budget() -> Result<()> {
    run_async(async {
        let temp = tempfile::tempdir()?;
        let parent = private_dir(temp.path(), "stop-new-drain")?;
        let directory = parent.join("device");
        let policy = Policy::new(100, 512)?.with_fairness(FairnessPolicy::new(20, 128, 60, 256))?;
        let config = Config {
            directory: directory.clone(),
            policy: policy.clone(),
        };

        let room_a = enabled_manager(
            config.clone(),
            Some(BudgetClass::interest_room("room-a")?),
            50,
            256,
            "rel-drain-a",
        )?;
        let room_b = enabled_manager(
            config.clone(),
            Some(BudgetClass::interest_room("room-b")?),
            30,
            128,
            "rel-drain-b",
        )?;

        // Start active work in room-a, then enter stop-new drain across both WorkManager and budget.
        room_a.start(&room_a.view()?.scope, "fair", vec![doc()?])?;
        let draining_view = room_a.begin_drain()?;
        assert!(draining_view.draining);
        assert!(room_a.is_draining()?);
        assert!(room_a
            .start(&draining_view.scope, "fair", vec![doc()?])
            .unwrap_err()
            .is::<WorkUnavailable>());

        let snap = budget::begin_drain(&directory)?;
        assert!(snap.draining);
        assert!(budget::is_draining(&directory)?);
        let room_b_err = room_b
            .start(&room_b.view()?.scope, "fair", vec![doc()?])
            .err()
            .context("Shared drain must refuse new admissions in room-b")?;
        assert!(room_b_err.is::<BudgetDraining>());
        assert!(room_b_err.is::<BudgetCapacityUnavailable>());

        // Drain room-a cleanly (completes or cancels on timeout) and verify zero active budget.
        let drained = room_a.drain(Duration::from_millis(100), true).await?;
        assert!(drained.draining);
        assert!(!room_a.child_active()?);
        assert_eq!(budget::view(&directory)?.reserved_jobs, 0);

        // In-flight lease acquired before drain can finish a real `kairos-rails peer-work-task` cleanly
        // during drain while new acquisitions remain refused.
        budget::clear_drain(&directory)?;
        room_a.clear_drain()?;
        let mut in_flight = budget::acquire_with_class(
            &directory,
            &policy,
            &Digest::hash(b"in-flight-complete-during-drain"),
            40,
            128,
            &BudgetClass::CommonPoolFloor,
        )?;
        budget::begin_drain(&directory)?;
        let stop_new = budget::acquire_with_class(
            &directory,
            &policy,
            &Digest::hash(b"blocked-during-drain"),
            20,
            64,
            &BudgetClass::interest_room("room-b")?,
        )
        .err()
        .context("Stop-new drain must block new reservations")?;
        assert!(stop_new.is::<BudgetDraining>());

        in_flight.prepare_spawn()?;
        let input = TaskInput::new(
            Digest::hash(b"in-flight-complete-during-drain"),
            1,
            Digest::hash("rel-drain-a"),
            Operation::CitedSearch {
                query: "fair".into(),
            },
            vec![doc()?],
        )?;
        let mut child = Command::new(env!("CARGO_BIN_EXE_kairos-rails"))
            .arg("peer-work-task")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        in_flight.bind_child(child.id())?;
        child
            .stdin
            .take()
            .context("child stdin required")?
            .write_all(&serde_json::to_vec(&input)?)?;
        let output = child.wait_with_output()?;
        assert!(output.status.success());
        parse_output(&output.stdout, &input)?;
        in_flight.mark_child_reaped()?;

        assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
        budget::clear_drain(&directory)?;
        assert!(!budget::is_draining(&directory)?);
        Ok(())
    })
}

#[test]
fn withdraw_consent_and_drain_handle_duration_max_without_instant_overflow() -> Result<()> {
    run_async(async {
        let temp = tempfile::tempdir()?;
        let parent = private_dir(temp.path(), "duration-max")?;
        let directory = parent.join("device");
        let policy = Policy::new(100, 256)?;
        let config = Config {
            directory: directory.clone(),
            policy,
        };

        // Idle WorkManager: both drain(Duration::MAX, false/true) and
        // withdraw_consent_and_wait(Duration::MAX) must complete cleanly without panicking.
        let idle = enabled_manager(
            config.clone(),
            Some(BudgetClass::CommonPoolFloor),
            50,
            128,
            "rel-duration-max-idle",
        )?;
        let drained_idle = idle.drain(Duration::MAX, false).await?;
        assert!(drained_idle.draining);
        assert!(!idle.child_active()?);
        let drained_idle_cancel = idle.drain(Duration::MAX, true).await?;
        assert!(drained_idle_cancel.draining);
        assert!(!idle.child_active()?);
        let withdrawn_idle = idle.withdraw_consent_and_wait(Duration::MAX).await?;
        assert!(!withdrawn_idle.enabled);
        assert!(!withdrawn_idle.gate.ready);
        assert!(!idle.child_active()?);
        assert!(!directory.exists());

        // Active completing WorkManager: drain(Duration::MAX, false) polls cleanly until inactive.
        let completing = enabled_manager(
            config.clone(),
            Some(BudgetClass::interest_room("duration-max-drain")?),
            50,
            128,
            "rel-duration-max-drain",
        )?;
        let before_drain = completing.view()?;
        completing.start(&before_drain.scope, "fair", vec![doc()?])?;
        let drained = tokio::time::timeout(
            Duration::from_secs(10),
            completing.drain(Duration::MAX, false),
        )
        .await
        .context("Completing manager drain(Duration::MAX, false) timed out")??;
        assert!(drained.draining);
        assert!(!completing.child_active()?);
        assert_eq!(budget::view(&directory)?.reserved_jobs, 0);

        // Active WorkManager: withdraw_consent_and_wait(Duration::MAX) cancels, reaps, and releases.
        let withdrawing = enabled_manager(
            config,
            Some(BudgetClass::interest_room("duration-max-withdraw")?),
            50,
            128,
            "rel-duration-max-withdraw",
        )?;
        let before_withdraw = withdrawing.view()?;
        withdrawing.start(&before_withdraw.scope, "fair", vec![doc()?])?;
        let withdrawn = tokio::time::timeout(
            Duration::from_secs(10),
            withdrawing.withdraw_consent_and_wait(Duration::MAX),
        )
        .await
        .context("Active manager withdraw_consent_and_wait(Duration::MAX) timed out")??;
        assert!(!withdrawn.enabled);
        assert!(!withdrawn.gate.ready);
        assert!(!withdrawing.child_active()?);
        assert_eq!(budget::view(&directory)?.reserved_jobs, 0);
        Ok(())
    })
}
