use anyhow::Result;
use kairos_rails::activation::{self, Binding, Tracker};
use serde_json::json;

fn binding() -> Binding {
    Binding {
        hash: "a".repeat(40),
        room_url: "http://localhost:8787/?room=room-test-123&popout=1".into(),
    }
}
fn snapshot(state: &str) -> serde_json::Value {
    json!([{"hash":"a".repeat(40),"state":state}])
}

#[test]
fn activates_on_add_resume_and_readd_without_opening_on_every_poll() -> Result<()> {
    let mut tracker = Tracker::default();
    let bindings = [binding()];
    assert_eq!(
        tracker
            .poll(&snapshot("checkingResumeData"), &bindings)?
            .len(),
        1
    );
    assert!(tracker.poll(&snapshot("checkingUP"), &bindings)?.is_empty());
    assert!(tracker.poll(&snapshot("uploading"), &bindings)?.is_empty());
    assert!(tracker.poll(&snapshot("pausedUP"), &bindings)?.is_empty());
    assert_eq!(tracker.poll(&snapshot("stalledUP"), &bindings)?.len(), 1);
    assert!(tracker.poll(&json!([]), &bindings)?.is_empty());
    assert_eq!(tracker.poll(&snapshot("downloading"), &bindings)?.len(), 1);
    Ok(())
}

#[test]
fn unknown_torrents_and_stopped_torrents_do_not_open_rooms() -> Result<()> {
    let mut tracker = Tracker::default();
    assert!(tracker.poll(&snapshot("uploading"), &[])?.is_empty());
    assert!(tracker
        .poll(&snapshot("stoppedUP"), &[binding()])?
        .is_empty());
    assert!(tracker.poll(&snapshot("error"), &[binding()])?.is_empty());
    Ok(())
}

#[test]
fn saved_bindings_exclude_secrets_and_unsafe_destinations() -> Result<()> {
    let temp = tempfile::tempdir()?;
    activation::attach(
        temp.path(),
        &"A".repeat(40),
        "http://localhost:8787/?room=room-test-123",
    )?;
    assert_eq!(activation::load(temp.path())?[0].hash, "a".repeat(40));
    for value in [
        "javascript:alert(1)",
        "file:///tmp/payload",
        "http://example.org/?room=room-test-123",
        "https://example.org/?room=room-test-123#key=secret",
        "https://example.org/?room=room-test-123&key=secret",
    ] {
        assert!(activation::room_url(value).is_err());
    }
    assert!(activation::torrent_hash("../../payload").is_err());
    Ok(())
}

#[test]
fn descriptor_is_data_and_cannot_select_programs_or_hosts() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let file = temp.path().join("room.json");
    std::fs::write(
        &file,
        serde_json::to_vec(
            &json!({"format":"kairos-encrypted-library-v1","room":"room-test-123","script":"evil.exe","host":"https://untrusted.example/"}),
        )?,
    )?;
    assert_eq!(
        activation::descriptor_url(&file, "http://localhost:8787/")?,
        binding().room_url
    );
    std::fs::write(
        &file,
        serde_json::to_vec(&json!({"format":"kairos-encrypted-library-v1","room":"../../bad"}))?,
    )?;
    assert!(activation::descriptor_url(&file, "http://localhost:8787/").is_err());
    Ok(())
}

#[test]
fn concurrent_attaches_preserve_every_binding() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|scope| -> Result<()> {
        let mut writers = Vec::new();
        for i in 0..16 {
            let barrier = &barrier;
            let dir = temp.path();
            writers.push(scope.spawn(move || {
                barrier.wait();
                activation::attach(
                    dir,
                    &format!("{i:040x}"),
                    "http://localhost:8787/?room=room-test-123",
                )
            }));
        }
        for writer in writers {
            writer.join().unwrap()?;
        }
        Ok(())
    })?;
    let bindings = activation::load(temp.path())?;
    assert_eq!(bindings.len(), 16);
    for i in 0..16 {
        assert!(bindings
            .iter()
            .any(|binding| binding.hash == format!("{i:040x}")));
    }
    Ok(())
}

#[cfg(unix)]
mod opener_children {
    use super::*;
    use kairos_rails::activation::{FailureCallback, Launcher};
    use std::{
        io::Write,
        process::{Child, Command, Stdio},
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc, Arc, Mutex,
        },
        time::Duration,
    };

    fn child(script: &str) -> Result<Child> {
        // Only these trusted test programs use a shell; production uses direct arguments.
        Ok(Command::new("sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?)
    }

    fn assert_reaped(pid: u32) {
        #[cfg(target_os = "linux")]
        assert!(
            !std::path::Path::new("/proc").join(pid.to_string()).exists(),
            "the opener child must be reaped, not left as a zombie"
        );
        #[cfg(not(target_os = "linux"))]
        let _ = pid;
    }

    #[test]
    fn immediate_failed_child_returns_error_and_is_reaped() -> Result<()> {
        let child = child("exit 7")?;
        let pid = child.id();
        let failures = Arc::new(AtomicUsize::new(0));
        let observed = failures.clone();
        assert!(activation::observe_child_startup(child, move || {
            observed.fetch_add(1, Ordering::SeqCst);
        })
        .is_err());
        assert_eq!(failures.load(Ordering::SeqCst), 0);
        assert_reaped(pid);
        Ok(())
    }

    #[test]
    fn successful_relay_exit_does_not_report_failure() -> Result<()> {
        let child = child("exit 0")?;
        let pid = child.id();
        let (failure, observed) = mpsc::channel();
        activation::observe_child_startup(child, move || failure.send(()).unwrap())?;
        assert!(matches!(
            observed.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        assert_reaped(pid);
        Ok(())
    }

    #[test]
    fn running_child_late_failure_is_reported_once_after_reaping() -> Result<()> {
        let mut child = child("read proceed; exit 9")?;
        let pid = child.id();
        let mut input = child.stdin.take().unwrap();
        let (failure, observed) = mpsc::channel();
        activation::observe_child_startup(child, move || failure.send(()).unwrap())?;
        assert!(matches!(
            observed.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        input.write_all(b"continue\n")?;
        drop(input);
        observed.recv_timeout(Duration::from_secs(3))?;
        // Receiving the callback's message can precede its sender being dropped.
        // Wait for closure, still rejecting any unexpected second callback.
        assert!(matches!(
            observed.recv_timeout(Duration::from_secs(3)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
        assert_reaped(pid);
        Ok(())
    }

    #[test]
    fn running_child_success_is_reaped_without_failure_callback() -> Result<()> {
        let mut child = child("read proceed; exit 0")?;
        let pid = child.id();
        let mut input = child.stdin.take().unwrap();
        let (failure, observed) = mpsc::channel();
        activation::observe_child_startup(child, move || failure.send(()).unwrap())?;
        input.write_all(b"continue\n")?;
        drop(input);
        assert!(matches!(
            observed.recv_timeout(Duration::from_secs(3)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
        assert_reaped(pid);
        Ok(())
    }

    #[test]
    fn early_failure_leaves_launcher_available_for_retry() -> Result<()> {
        let launcher = Launcher::with_observed_opener(|_, callback| {
            activation::observe_child_startup(child("exit 4")?, callback)
        });
        let failures = Arc::new(AtomicUsize::new(0));
        for at in [1000, 1001] {
            let failures = failures.clone();
            assert!(launcher
                .launch_observed("hash", "unused", at, move || {
                    failures.fetch_add(1, Ordering::SeqCst);
                })
                .is_err());
        }
        assert_eq!(failures.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn late_child_failure_clears_only_its_current_launcher_entry() -> Result<()> {
        let inputs = Arc::new(Mutex::new(Vec::new()));
        let opener_inputs = inputs.clone();
        let launcher = Launcher::with_observed_opener(move |_, callback| {
            let mut child = child("read proceed; exit 7")?;
            opener_inputs
                .lock()
                .unwrap()
                .push(child.stdin.take().unwrap());
            activation::observe_child_startup(child, callback)
        });
        let (failed, observed) = mpsc::channel();
        let first_failure = failed.clone();
        assert!(launcher.launch_observed("hash", "unused", 1000, move || {
            first_failure.send(1).unwrap();
        })?);
        assert!(!launcher.launch("hash", "unused", 1001)?);
        launcher.forget("hash");
        assert!(launcher.launch_observed("hash", "unused", 1000, move || {
            failed.send(2).unwrap();
        })?);
        inputs.lock().unwrap().remove(0).write_all(b"continue\n")?;
        assert_eq!(observed.recv_timeout(Duration::from_secs(3))?, 1);
        // Even an identical timestamp must not let the old child erase the new launch.
        assert!(!launcher.launch("hash", "unused", 1001)?);
        inputs.lock().unwrap().remove(0).write_all(b"continue\n")?;
        assert_eq!(observed.recv_timeout(Duration::from_secs(3))?, 2);
        // Both callbacks must finish and close their senders; message delivery
        // alone does not synchronize the callback's final destructor.
        assert!(matches!(
            observed.recv_timeout(Duration::from_secs(3)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
        Ok(())
    }

    #[test]
    fn late_failure_removes_coalescing_entry_and_invokes_callback_once() -> Result<()> {
        let callbacks = Arc::new(Mutex::new(Vec::<FailureCallback>::new()));
        let opener_callbacks = callbacks.clone();
        let launcher = Launcher::with_observed_opener(move |_, callback| {
            opener_callbacks.lock().unwrap().push(callback);
            Ok(())
        });
        let failures = Arc::new(AtomicUsize::new(0));
        let observed = failures.clone();
        assert!(launcher.launch_observed("hash", "unused", 1000, move || {
            observed.fetch_add(1, Ordering::SeqCst);
        })?);
        assert!(!launcher.launch("hash", "unused", 1001)?);
        callbacks.lock().unwrap().remove(0)();
        assert_eq!(failures.load(Ordering::SeqCst), 1);
        assert!(launcher.launch("hash", "unused", 1001)?);
        Ok(())
    }

    #[test]
    fn synchronous_old_failure_cannot_remove_newer_launch() -> Result<()> {
        let calls = Arc::new(AtomicUsize::new(0));
        let opener_calls = calls.clone();
        let (started, wait_started) = mpsc::channel();
        let (release, wait_release) = mpsc::channel();
        let wait_release = Mutex::new(wait_release);
        let launcher = Arc::new(Launcher::with_opener(move |_| {
            if opener_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                started.send(()).unwrap();
                wait_release.lock().unwrap().recv().unwrap();
                anyhow::bail!("trusted fixture startup failure");
            }
            Ok(())
        }));
        let first_launcher = launcher.clone();
        let first = std::thread::spawn(move || first_launcher.launch("hash", "unused", 1000));
        wait_started.recv_timeout(Duration::from_secs(3))?;
        launcher.forget("hash");
        assert!(launcher.launch("hash", "unused", 1000)?);
        release.send(())?;
        assert!(first.join().unwrap().is_err());
        assert!(!launcher.launch("hash", "unused", 1001)?);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        Ok(())
    }
}
