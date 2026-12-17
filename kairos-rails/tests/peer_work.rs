use anyhow::Result;
use kairos_rails::{
    peer_governance::Digest,
    peer_work::{
        capability, parse_input, parse_output, task, Control, Gate, Operation, StaleJob,
        StaleScope, TaskDocument, TaskInput, TaskResult, WorkManager, WorkUnavailable,
        MAX_DOCUMENT_BYTES, MAX_INPUT_BYTES, MAX_OUTPUT_BYTES, MAX_TEXT_BYTES,
    },
};
use serde_json::json;
use std::{
    io::Write,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn document(index: u8, text: &str) -> Result<TaskDocument> {
    TaskDocument::new(
        Digest::hash([index]),
        format!("Document {index}"),
        format!("notes/{index}.md"),
        text.into(),
    )
}
fn input() -> Result<TaskInput> {
    TaskInput::new(
        Digest::hash(b"job"),
        7,
        Digest::hash(b"approved-release"),
        Operation::CitedSearch {
            query: "science".into(),
        },
        vec![
            document(
                1,
                "🌌 Exact science citations.\r\n\r\nLater science and 法律.",
            )?,
            document(2, "Astronomy science.\n\nOther text.")?,
        ],
    )
}
fn ready_gate() -> Gate {
    Gate {
        contribution_enabled: true,
        session_active: true,
        cpu_percent: 20,
        ram_mib: 128,
        release_id: Some(Digest::hash(b"approved-release")),
        authority_available: true,
        library_current: true,
        lease_until: Some(Instant::now() + Duration::from_secs(180)),
    }
}

fn request_only_gate() -> Gate {
    Gate {
        contribution_enabled: false,
        cpu_percent: 0,
        ram_mib: 0,
        ..ready_gate()
    }
}

#[test]
fn request_only_live_access_never_enables_or_starts_local_compute() -> Result<()> {
    let manager = WorkManager::new()?;
    manager.update_gate(request_only_gate())?;
    let (worker, requester) = manager.access_views()?;
    assert!(requester.gate.ready);
    assert_eq!(requester.gate.reason, "ready");
    assert_eq!(requester.scope, worker.scope);
    assert_eq!(requester.generation, worker.generation);
    assert!(!worker.enabled && !worker.gate.ready);
    assert!(worker.job.is_none());
    assert!(manager
        .start(&requester.scope, "science", input()?.documents)
        .unwrap_err()
        .is::<WorkUnavailable>());
    for _ in 0..3 {
        assert_eq!(manager.request_view()?, requester);
        let (worker, same_requester) = manager.access_views()?;
        assert_eq!(same_requester, requester);
        assert!(!worker.enabled && !worker.gate.ready);
        assert!(worker.job.is_none());
    }
    let public = serde_json::to_value(&requester)?;
    assert_eq!(public.as_object().unwrap().len(), 3);
    for field in [
        "enabled",
        "supported",
        "capability",
        "job",
        "device_budget",
        "cpu_percent",
        "ram_mib",
    ] {
        assert!(
            public.get(field).is_none(),
            "Requester must not expose {field}"
        );
    }
    assert!(
        !serde_json::to_string(&requester)?.contains(std::env::current_exe()?.to_str().unwrap())
    );
    Ok(())
}

#[test]
fn request_access_closes_for_each_session_lease_authority_and_library_failure() -> Result<()> {
    for expected in [
        "session_inactive",
        "session_lease_missing",
        "session_lease_expired",
        "authority_unavailable",
        "library_restart_required",
        "approved_library_missing",
    ] {
        let manager = WorkManager::new()?;
        let mut gate = request_only_gate();
        match expected {
            "session_inactive" => gate.session_active = false,
            "session_lease_missing" => gate.lease_until = None,
            "session_lease_expired" => {
                gate.lease_until = Some(Instant::now() - Duration::from_secs(1))
            }
            "authority_unavailable" => gate.authority_available = false,
            "library_restart_required" => gate.library_current = false,
            _ => gate.release_id = None,
        }
        manager.update_gate(gate)?;
        let (worker, requester) = manager.access_views()?;
        assert!(!requester.gate.ready, "{expected}");
        assert_eq!(requester.gate.reason, expected);
        assert_eq!(requester.scope, worker.scope);
        assert_eq!(requester.generation, worker.generation);
        assert_eq!(manager.request_view()?, requester);
        assert!(!worker.enabled && worker.job.is_none());
    }
    Ok(())
}

#[test]
fn request_lease_requirement_does_not_change_legacy_worker_readiness() -> Result<()> {
    let manager = WorkManager::new()?;
    let mut gate = ready_gate();
    gate.lease_until = None;
    manager.update_gate(gate)?;
    manager.control(Control::Enable, None)?;
    let (worker, requester) = manager.access_views()?;
    assert!(worker.enabled);
    assert_eq!(worker.gate.ready, capability().supported);
    assert!(!requester.gate.ready);
    assert_eq!(requester.gate.reason, "session_lease_missing");
    assert!(worker.job.is_none());
    Ok(())
}

#[test]
fn request_access_views_refresh_passive_lease_expiry_once_in_one_epoch() -> Result<()> {
    let manager = WorkManager::new()?;
    let mut gate = request_only_gate();
    let deadline = Instant::now() + Duration::from_millis(250);
    gate.lease_until = Some(deadline);
    manager.update_gate(gate)?;
    let (before_worker, before_requester) = manager.access_views()?;
    assert!(before_requester.gate.ready);
    std::thread::sleep(
        deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(1),
    );
    // No update_gate or tracker poll is needed to revoke an elapsed lease.
    let (worker, requester) = manager.access_views()?;
    assert!(!requester.gate.ready);
    assert_eq!(requester.gate.reason, "session_lease_expired");
    assert_eq!(requester.generation, before_requester.generation + 1);
    assert_ne!(requester.scope, before_requester.scope);
    assert_eq!(requester.scope, worker.scope);
    assert_eq!(requester.generation, worker.generation);
    assert_eq!(before_worker.scope, before_requester.scope);
    assert_eq!(manager.request_view()?, requester);
    assert_eq!(manager.access_views()?.1, requester);
    assert!(!worker.enabled && worker.job.is_none());
    Ok(())
}

#[test]
fn request_scopes_share_conservative_consent_epochs_and_differ_across_restarts() -> Result<()> {
    let manager = WorkManager::new()?;
    manager.update_gate(request_only_gate())?;
    let before = manager.request_view()?;
    assert!(before.gate.ready);
    manager.control(Control::Enable, None)?;
    let enabled = manager.request_view()?;
    assert!(enabled.gate.ready);
    assert!(enabled.generation > before.generation);
    assert_ne!(enabled.scope, before.scope);
    manager.control(Control::Disable, None)?;
    let disabled = manager.request_view()?;
    assert!(disabled.gate.ready);
    assert!(disabled.generation > enabled.generation);
    assert_ne!(disabled.scope, enabled.scope);
    let mut gate = request_only_gate();
    gate.cpu_percent = 12;
    manager.update_gate(gate)?;
    let budget_change = manager.request_view()?;
    assert!(budget_change.gate.ready);
    assert!(budget_change.generation > disabled.generation);
    assert_ne!(budget_change.scope, disabled.scope);
    assert!(manager.view()?.job.is_none());
    assert!(!manager.view()?.enabled);
    let first_process = WorkManager::new()?;
    let second_process = WorkManager::new()?;
    first_process.update_gate(request_only_gate())?;
    second_process.update_gate(request_only_gate())?;
    let first = first_process.request_view()?;
    let second = second_process.request_view()?;
    assert_eq!(first.generation, second.generation);
    assert_ne!(first.scope, second.scope);
    assert!(first.gate.ready && second.gate.ready);
    Ok(())
}

#[test]
fn lease_loss_and_restore_cannot_revive_an_old_request_scope_but_heartbeats_preserve_it(
) -> Result<()> {
    let manager = WorkManager::new()?;
    let mut gate = request_only_gate();
    manager.update_gate(gate.clone())?;
    let original = manager.request_view()?;
    gate.lease_until = Some(Instant::now() + Duration::from_secs(240));
    manager.update_gate(gate.clone())?;
    assert_eq!(manager.request_view()?, original);
    gate.lease_until = None;
    manager.update_gate(gate.clone())?;
    let revoked = manager.request_view()?;
    assert!(!revoked.gate.ready);
    assert_eq!(revoked.gate.reason, "session_lease_missing");
    assert!(revoked.generation > original.generation);
    assert_ne!(revoked.scope, original.scope);
    gate.lease_until = Some(Instant::now() + Duration::from_secs(180));
    manager.update_gate(gate)?;
    let (worker, restored) = manager.access_views()?;
    assert!(restored.gate.ready);
    assert!(restored.generation > revoked.generation);
    assert_ne!(restored.scope, revoked.scope);
    assert_ne!(restored.scope, original.scope);
    assert_eq!(restored.scope, worker.scope);
    assert!(!worker.enabled && worker.job.is_none());
    Ok(())
}

#[test]
fn fixed_task_roundtrip_binds_exact_citations_and_local_telemetry() -> Result<()> {
    let input = input()?;
    let encoded = serde_json::to_vec(&input)?;
    assert_eq!(parse_input(&encoded)?, input);
    let output = task(&input)?;
    assert_eq!(output.input_id, input.id()?);
    assert_eq!(output.job_id, input.job_id);
    assert_eq!(output.release_id, input.release_id);
    assert_eq!(output.generation, 7);
    assert!(!output.result.hits().is_empty());
    assert_eq!(parse_output(&serde_json::to_vec(&output)?, &input)?, output);
    for hit in output.result.hits() {
        let original = input
            .documents
            .iter()
            .find(|document| document.id == hit.id)
            .unwrap();
        let utf16 = original.text.encode_utf16().collect::<Vec<_>>();
        assert_eq!(String::from_utf16(&utf16[hit.start..hit.end])?, hit.text);
        assert_eq!(hit.version, original.version);
    }
    Ok(())
}

#[test]
fn context_metadata_offsets_paragraph_duplicates_and_telemetry_forgery_reject() -> Result<()> {
    let input = input()?;
    let good = task(&input)?;
    let encoded = serde_json::to_value(&good)?;
    for (field, value) in [
        ("job_id", json!(Digest::hash(b"other job"))),
        ("release_id", json!(Digest::hash(b"other release"))),
        ("generation", json!(8)),
        ("input_id", json!(Digest::hash(b"other input"))),
        ("cpu_micros", json!(u64::MAX)),
        ("wall_micros", json!(u64::MAX)),
    ] {
        let mut forged = encoded.clone();
        forged[field] = value;
        assert!(parse_output(&serde_json::to_vec(&forged)?, &input).is_err());
    }
    for (field, value) in [
        ("id", json!(Digest::hash(b"unknown document"))),
        ("title", json!("wrong title")),
        ("source", json!("wrong source")),
        ("version", json!(Digest::hash(b"other version"))),
        ("text", json!("invented quote")),
        ("start", json!(1_000_000)),
        ("end", json!(1_000_000)),
        ("paragraph", json!(999)),
    ] {
        let mut forged = encoded.clone();
        forged["result"]["hits"][0][field] = value;
        assert!(parse_output(&serde_json::to_vec(&forged)?, &input).is_err());
    }
    let mut duplicate = good.clone();
    let TaskResult::CitedSearch { hits } = &mut duplicate.result;
    hits.push(hits[0].clone());
    assert!(duplicate.verify(&input).is_err());
    Ok(())
}

#[test]
fn task_shapes_unknown_and_duplicate_fields_are_strict_in_original_bytes() -> Result<()> {
    let input = input()?;
    let mut value = serde_json::to_value(&input)?;
    value["operation"] = json!({"kind":"unavailable_operation","query":"science"});
    assert!(parse_input(&serde_json::to_vec(&value)?).is_err());
    value = serde_json::to_value(&input)?;
    value["unexpected"] = json!(true);
    assert!(parse_input(&serde_json::to_vec(&value)?).is_err());
    value = serde_json::to_value(&input)?;
    value["documents"][0]["root"] = json!("not accepted");
    assert!(parse_input(&serde_json::to_vec(&value)?).is_err());
    let positional = json!([
        1,
        input.job_id,
        input.generation,
        input.release_id,
        input.operation,
        input.documents
    ]);
    assert!(parse_input(&serde_json::to_vec(&positional)?).is_err());
    value = serde_json::to_value(&input)?;
    value["documents"][0] = json!([
        input.documents[0].id,
        input.documents[0].title,
        input.documents[0].source,
        input.documents[0].version,
        input.documents[0].text
    ]);
    assert!(parse_input(&serde_json::to_vec(&value)?).is_err());
    let raw =
        serde_json::to_string(&input)?.replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
    assert!(parse_input(raw.as_bytes()).is_err());
    let output = task(&input)?;
    let mut value = serde_json::to_value(&output)?;
    value["result"]["kind"] = json!("unavailable_operation");
    assert!(parse_output(&serde_json::to_vec(&value)?, &input).is_err());
    value = serde_json::to_value(&output)?;
    value["result"]["hits"][0]["root"] = json!("not accepted");
    assert!(parse_output(&serde_json::to_vec(&value)?, &input).is_err());
    assert!(parse_input(&vec![b' '; MAX_INPUT_BYTES + 1]).is_err());
    assert!(parse_output(&vec![b' '; MAX_OUTPUT_BYTES + 1], &input).is_err());
    Ok(())
}

#[test]
fn input_bounds_include_metadata_identity_version_text_and_serialized_escaping() -> Result<()> {
    let good = input()?;
    let mut bad = good.clone();
    bad.version = 2;
    assert!(bad.validate().is_err());
    let mut bad = good.clone();
    bad.documents.clear();
    assert!(bad.validate().is_err());
    let mut bad = good.clone();
    bad.documents.push(bad.documents[0].clone());
    assert!(bad.validate().is_err());
    let mut bad = good.clone();
    bad.documents[0].version = Digest::hash(b"wrong");
    assert!(bad.validate().is_err());
    let mut bad = good.clone();
    bad.documents[0].title = "x".repeat(1025);
    assert!(bad.validate().is_err());
    let mut bad = good.clone();
    bad.operation = Operation::CitedSearch {
        query: "🌌".repeat(101),
    };
    assert!(bad.validate().is_err());
    assert!(document(1, &"x".repeat(MAX_DOCUMENT_BYTES + 1)).is_err());
    let mut bad = good.clone();
    bad.documents = (0..=MAX_TEXT_BYTES / MAX_DOCUMENT_BYTES)
        .map(|index| document(index as u8, &"x".repeat(MAX_DOCUMENT_BYTES)))
        .collect::<Result<_>>()?;
    assert!(bad.validate().is_err());
    let mut bad = good.clone();
    bad.documents = (0..3)
        .map(|index| document(index, &"\0".repeat(MAX_DOCUMENT_BYTES)))
        .collect::<Result<_>>()?;
    assert!(
        bad.documents
            .iter()
            .map(|document| document.text.len())
            .sum::<usize>()
            < MAX_TEXT_BYTES
    );
    assert!(bad.validate().is_err());
    Ok(())
}

#[test]
fn work_opt_in_is_separate_and_public_scope_has_no_executable_path() -> Result<()> {
    let manager = WorkManager::new()?;
    let first = manager.view()?;
    assert!(!first.enabled);
    assert!(!first.gate.ready);
    assert!(first.job.is_none());
    let offered = manager.update_gate(ready_gate())?;
    assert!(!offered.enabled);
    assert!(!offered.gate.ready);
    let enabled = manager.control(Control::Enable, None)?;
    assert!(enabled.enabled);
    assert_eq!(enabled.gate.ready, capability().supported);
    assert!(enabled.job.is_none());
    assert_ne!(first.scope, enabled.scope);
    assert_eq!(manager.view()?, enabled);
    let view = serde_json::to_string(&enabled)?;
    assert!(!view.contains(std::env::current_exe()?.to_str().unwrap()));
    assert!(!enabled.capability.device_wide);
    assert!(!enabled.capability.filesystem_network_sandbox);
    let other = WorkManager::new()?;
    other.update_gate(ready_gate())?;
    other.control(Control::Enable, None)?;
    assert_ne!(other.view()?.scope, enabled.scope);
    Ok(())
}

#[tokio::test]
async fn stale_scope_and_closed_gates_do_not_admit_jobs() -> Result<()> {
    let manager = WorkManager::new()?;
    manager.update_gate(ready_gate())?;
    let enabled = manager.control(Control::Enable, None)?;
    let documents = input()?.documents;
    let paused = manager.control(Control::Disable, None)?;
    let error = manager
        .start(&enabled.scope, "science", documents.clone())
        .err()
        .unwrap();
    assert!(error.downcast_ref::<StaleScope>().is_some());
    let error = manager
        .start(&paused.scope, "science", documents.clone())
        .err()
        .unwrap();
    assert!(error.downcast_ref::<WorkUnavailable>().is_some());
    assert!(manager.view()?.job.is_none());
    assert!(manager
        .control(Control::Cancel, Some(&Digest::hash(b"unknown job")))
        .err()
        .unwrap()
        .downcast_ref::<StaleJob>()
        .is_some());
    Ok(())
}

#[test]
fn heartbeat_extensions_preserve_scope_but_expiry_and_active_budget_changes_invalidate(
) -> Result<()> {
    let manager = WorkManager::new()?;
    let mut gate = ready_gate();
    manager.update_gate(gate.clone())?;
    let initial = manager.control(Control::Enable, None)?;
    gate.lease_until = Some(Instant::now() + Duration::from_secs(240));
    assert_eq!(manager.update_gate(gate.clone())?.scope, initial.scope);
    gate.cpu_percent = 12;
    let changed = manager.update_gate(gate.clone())?;
    assert_ne!(changed.scope, initial.scope);
    gate.lease_until = Some(Instant::now() - Duration::from_millis(1));
    let expired = manager.update_gate(gate)?;
    assert_ne!(expired.scope, changed.scope);
    assert!(!expired.gate.ready);
    assert_eq!(manager.view()?.scope, expired.scope);
    Ok(())
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
#[test]
fn actual_hidden_child_roundtrip_and_inherited_environment_rejection() -> Result<()> {
    {
        let input = input()?;
        let mut child = Command::new(env!("CARGO_BIN_EXE_kairos-rails"))
            .arg("peer-work-task")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&input)?)?;
        let result = child.wait_with_output()?;
        assert!(result.status.success());
        parse_output(&result.stdout, &input)?;
    }
    let result = Command::new(env!("CARGO_BIN_EXE_kairos-rails"))
        .arg("peer-work-task")
        .env_clear()
        .env("KAIROS_TEST_OWNER_TOKEN", "synthetic-private-value")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()?;
    assert!(!result.status.success());
    assert!(!String::from_utf8_lossy(&result.stdout).contains("synthetic-private-value"));
    Ok(())
}

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))))]
#[test]
fn unsupported_hidden_child_refuses_before_input_and_environment() -> Result<()>
{
    const SECRET: &str = "synthetic-private-value";
    assert!(!capability().supported);
    {
        let input = input()?;
        let encoded = serde_json::to_vec(&input)?;
        for inherited in [false, true] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_kairos-rails"));
            command
                .arg("peer-work-task")
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if inherited {
                command.env("KAIROS_TEST_OWNER_TOKEN", SECRET);
            }
            let mut child = command.spawn()?;
            let written = child.stdin.take().unwrap().write_all(&encoded);
            // Early platform refusal may close stdin before the valid input
            // is written. Reap the original child before inspecting that race.
            let result = child.wait_with_output()?;
            if let Err(error) = written {
                assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
            }
            assert_eq!(result.status.code(), Some(1));
            assert!(result.stdout.is_empty());
            assert_eq!(result.stderr, b"Kairos Rails: Unsupported work platform\n");
            assert!(!String::from_utf8_lossy(&result.stdout).contains(SECRET));
            assert!(!String::from_utf8_lossy(&result.stderr).contains(SECRET));
        }
    }
    Ok(())
}

#[test]
fn worker_cli_refuses_extra_arguments_before_reading_input() -> Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_kairos-rails"))
        .args(["peer-work-task", "unexpected"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        b"Kairos Rails: Expected peer-work-task with no additional arguments\n"
    );
    Ok(())
}
