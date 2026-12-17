//! Actual control/admission/pre-spawn refusals, not delegated-kernel quota tests.
use super::*;
use crate::peer_cgroup::{CgroupSharingBudgetExceeded, Config};

fn selected(config: Config) -> Result<WorkManager> {
    let mut manager = WorkManager::new()?;
    // A test-only selected config bypasses constructor kernel inspection solely
    // to exercise the production comparison before any kernel/child operation.
    // No successful kernel inspection or child execution is represented here.
    Arc::get_mut(&mut manager.inner).unwrap().cgroup = Some(config);
    manager.update_gate(Gate {
        contribution_enabled: true,
        session_active: true,
        cpu_percent: 20,
        ram_mib: 128,
        release_id: Some(Digest::hash("actual selected resource release")),
        authority_available: true,
        library_current: true,
        lease_until: None,
    })?;
    manager.control(Control::Enable, None)?;
    Ok(manager)
}
fn config(cpu_percent: u8, memory_mib: u64) -> Config {
    Config {
        version: 1,
        directory: PathBuf::from("/selected-comparison-only-group-must-not-be-opened"),
        cpu_percent,
        memory_mib,
    }
}
fn document() -> Result<TaskDocument> {
    TaskDocument::new(
        Digest::hash("actual bounded resource input"),
        "Resource check".into(),
        "selected local input".into(),
        "science resource sharing".into(),
    )
}

#[tokio::test]
async fn hard_budget_actual_admission_refuses_before_job_reservation_or_child() -> Result<()> {
    for selected_config in [config(21, 128), config(20, 129)] {
        let manager = selected(selected_config)?;
        let before = manager.view()?;
        assert!(!before.gate.ready);
        assert_eq!(
            before.gate.reason,
            "configured_hard_budget_exceeds_selected_choice"
        );
        assert!(manager
            .start(&before.scope, "science", vec![document()?])
            .unwrap_err()
            .is::<WorkUnavailable>());
        let input = TaskInput::new(
            Digest::hash("actual selected resource prepared job"),
            before.generation,
            Digest::hash("actual selected resource release"),
            Operation::CitedSearch {
                query: "science".into(),
            },
            vec![document()?],
        )?;
        let error = manager.start_prepared(&before.scope, input).unwrap_err();
        assert!(error.is::<CgroupSharingBudgetExceeded>());
        let after = manager.view()?;
        assert!(after.job.is_none());
        assert!(!manager.inner.lock()?.active);
        assert!(!after.execution_blocked);
        assert_eq!(after.generation, before.generation);
        assert_eq!(after.scope, before.scope);
        assert!(!manager.service_execution_retained()?);
    }
    Ok(())
}

#[tokio::test]
async fn hard_budget_actual_spawn_boundary_rechecks_original_captured_choice() -> Result<()> {
    use std::os::fd::AsRawFd;
    for selected_config in [config(21, 128), config(20, 129)] {
        let mut manager = WorkManager::new()?;
        Arc::get_mut(&mut manager.inner).unwrap().cgroup = Some(selected_config.clone());
        manager.update_gate(Gate {
            contribution_enabled: true,
            session_active: true,
            cpu_percent: selected_config.cpu_percent,
            ram_mib: selected_config.memory_mib,
            release_id: Some(Digest::hash("actual selected resource release")),
            authority_available: true,
            library_current: true,
            lease_until: None,
        })?;
        manager.control(Control::Enable, None)?;
        let current = manager.view()?;
        assert!(current.gate.ready);
        let input = TaskInput::new(
            Digest::hash("bounded original capture resource task"),
            current.generation,
            Digest::hash("actual selected resource release"),
            Operation::CitedSearch {
                query: "science".into(),
            },
            vec![document()?],
        )?;
        let limits = Limits {
            cpu_percent: 20,
            address_space_mib: 128,
            sharing_ram_mib: 128,
            wall: Duration::from_secs(1),
        };
        let marker = tempfile::tempfile()?;
        let fd = marker.as_raw_fd();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 0"]);
        // If an actual pre-exec child were incorrectly reached, its marker
        // would physically advance this parent's held file before exec.
        unsafe {
            command.pre_exec(move || {
                if libc::write(fd, b"x".as_ptr().cast(), 1) != 1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut cancel = manager.inner.cancel.subscribe();
        let executed = execute_command_with_device_lease(
            &manager.inner,
            &input,
            limits,
            command,
            Zeroizing::new(serde_json::to_vec(&input)?),
            Instant::now(),
            &mut cancel,
            None,
        )
        .await;
        assert_eq!(executed.status, JobStatus::Failed);
        assert_eq!(executed.failure, Some(Failure::SupervisorFailed));
        assert!(!executed.spawned);
        assert!(executed.reaped);
        assert_eq!(executed.output_bytes, 0);
        assert!(executed.output.is_none());
        assert_eq!(marker.metadata()?.len(), 0);
        assert!(manager.view()?.job.is_none());
    }
    Ok(())
}
