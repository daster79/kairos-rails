//! Parent observations of one ordinary same-UID, directly owned Linux child.
//!
//! These bounded procfs samples are neither resource enforcement nor useful-work
//! proof. CPU is the kernel's sampled lifetime user+system tick count, with an
//! optional scheduler runtime sample before natural reap. Memory is
//! the reported process RSS and the largest VmHWM successfully observed. Short
//! processes can finish between samples. Missing memory fields stay unknown,
//! including for zombies, and reaping/identity changes stop observation.
use anyhow::Result;
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UsageView {
    pub measurement_scope: &'static str,
    pub samples: u64,
    pub cpu_micros: u64,
    pub resident_bytes: Option<u64>,
    pub peak_resident_bytes: Option<u64>,
    pub observed_wall_micros: u64,
}

pub struct Sampler {
    #[cfg(target_os = "linux")]
    state: linux::State,
}
impl Sampler {
    pub fn new(pid: u32) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                state: linux::State::new(pid)?,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            anyhow::bail!("Owned child resource samples require Linux")
        }
    }
    /// Failure returns no new observation and permanently disables this sampler.
    /// A caller may retain its previous, explicitly last-observed snapshot.
    pub fn sample(&mut self) -> Option<UsageView> {
        #[cfg(target_os = "linux")]
        {
            self.state.sample(false)
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn sample_before_reap(&mut self) -> Option<UsageView> {
        self.state.sample(true)
    }
}

pub const RECONCILIATION_SCOPE: &str = "procfs_vs_cgroup_v2_leaf_snapshot";

/// Honest reconciliation between procfs child observations (`UsageView`) and
/// a cgroup v2 leaf accounting snapshot without mutating `UsageView` or
/// fabricating absent metrics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UsageReconciliation {
    pub procfs_cpu_micros: u64,
    pub cgroup_cpu_micros: u64,
    pub cgroup_minus_procfs_cpu_micros: i64,
    pub cpu_underreported_by_procfs: bool,
    pub procfs_peak_resident_bytes: Option<u64>,
    pub cgroup_memory_peak_bytes: Option<u64>,
    pub cgroup_memory_current_bytes: u64,
    pub oom_events_observed: u64,
    pub oom_kills_observed: u64,
    pub throttled_usec: u64,
    pub reconciled_within_tolerance: bool,
    pub reconciliation_scope: &'static str,
}

/// Reconciles procfs `UsageView` against a cgroup v2 leaf snapshot using exact
/// overflow-safe bounds. Absent `memory.peak` or `peak_resident_bytes` stays `None`
/// and does not cause spurious divergence.
pub fn reconcile_with_cgroup(
    procfs: &UsageView,
    cgroup: &crate::peer_cgroup::CgroupAccountingSnapshot,
    tolerance_cpu_micros: u64,
    tolerance_memory_bytes: u64,
) -> UsageReconciliation {
    let procfs_cpu_micros = procfs.cpu_micros;
    let cgroup_cpu_micros = cgroup.cpu.usage_usec;
    let delta = i128::from(cgroup_cpu_micros) - i128::from(procfs_cpu_micros);
    let cgroup_minus_procfs_cpu_micros = i64::try_from(delta).unwrap_or(if delta.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    });
    let cpu_underreported_by_procfs = cgroup_cpu_micros > procfs_cpu_micros;
    let cpu_diverges = procfs_cpu_micros.abs_diff(cgroup_cpu_micros) > tolerance_cpu_micros;
    let memory_diverges = match (procfs.peak_resident_bytes, cgroup.memory_peak_bytes) {
        (Some(procfs_peak), Some(cgroup_peak)) => {
            procfs_peak.abs_diff(cgroup_peak) > tolerance_memory_bytes
        }
        _ => false,
    };
    let oom_events_observed = cgroup.events.oom;
    let oom_kills_observed = cgroup.events.oom_kill;
    let reconciled_within_tolerance = oom_kills_observed == 0 && !cpu_diverges && !memory_diverges;

    UsageReconciliation {
        procfs_cpu_micros,
        cgroup_cpu_micros,
        cgroup_minus_procfs_cpu_micros,
        cpu_underreported_by_procfs,
        procfs_peak_resident_bytes: procfs.peak_resident_bytes,
        cgroup_memory_peak_bytes: cgroup.memory_peak_bytes,
        cgroup_memory_current_bytes: cgroup.memory_current_bytes,
        oom_events_observed,
        oom_kills_observed,
        throttled_usec: cgroup.cpu.throttled_usec.unwrap_or(0),
        reconciled_within_tolerance,
        reconciliation_scope: RECONCILIATION_SCOPE,
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use anyhow::{ensure, Context, Result};
    use std::{
        fs::{File, OpenOptions},
        io::Read,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::{MetadataExt, OpenOptionsExt},
        },
        time::Instant,
    };

    const SCOPE: &str = "linux_owned_child_procfs_samples";
    const MAX_STAT_BYTES: usize = 16 * 1024;
    #[derive(Debug)]
    struct Stat {
        pid: u32,
        parent: u32,
        start_ticks: u64,
        cpu_ticks: u64,
    }
    fn unsigned(raw: &str) -> Result<u64> {
        ensure!(
            !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()),
            "Invalid unsigned procfs field"
        );
        Ok(raw.parse()?)
    }
    fn pid(raw: &str) -> Result<u32> {
        let pid = u32::try_from(unsigned(raw)?)?;
        ensure!(pid > 0 && pid <= i32::MAX as u32, "Invalid procfs PID");
        Ok(pid)
    }
    fn parse_stat(raw: &[u8]) -> Result<Stat> {
        ensure!(
            !raw.is_empty() && raw.len() <= MAX_STAT_BYTES,
            "Invalid procfs stat size"
        );
        let open = raw
            .iter()
            .position(|byte| *byte == b'(')
            .context("Missing procfs command")?;
        let close = raw
            .iter()
            .rposition(|byte| *byte == b')')
            .context("Missing procfs command terminator")?;
        ensure!(
            open > 1 && close >= open && raw[open - 1] == b' ',
            "Invalid procfs command framing"
        );
        let process_pid = pid(std::str::from_utf8(&raw[..open - 1])?)?;
        let fields = std::str::from_utf8(&raw[close + 1..])?
            .split_ascii_whitespace()
            .collect::<Vec<_>>();
        ensure!(
            fields.len() >= 20
                && fields[0].len() == 1
                && b"RSDZTtXxKWPI".contains(&fields[0].as_bytes()[0]),
            "Incomplete or invalid procfs stat"
        );
        let parent = pid(fields[1])?;
        let cpu_ticks = unsigned(fields[11])?
            .checked_add(unsigned(fields[12])?)
            .context("Procfs CPU ticks overflow")?;
        let start_ticks = unsigned(fields[19])?;
        ensure!(start_ticks > 0, "Invalid procfs process start identity");
        Ok(Stat {
            pid: process_pid,
            parent,
            start_ticks,
            cpu_ticks,
        })
    }
    #[cfg(test)]
    fn stat(pid: u32, parent: u32, start: u64, user: &str, system: &str) -> Vec<u8> {
        let mut fields = vec!["0".to_owned(); 20];
        fields[0] = "S".into();
        fields[1] = parent.to_string();
        fields[11] = user.into();
        fields[12] = system.into();
        fields[19] = start.to_string();
        format!("{pid} (name with ) spaces) {}\n", fields.join(" ")).into_bytes()
    }

    #[test]
    fn cpu_counter_parser_handles_command_delimiters_and_exact_fields() -> Result<()> {
        let observed = parse_stat(&stat(23, 17, 91, "4", "6"))?;
        assert_eq!(
            (
                observed.pid,
                observed.parent,
                observed.start_ticks,
                observed.cpu_ticks
            ),
            (23, 17, 91, 10)
        );
        Ok(())
    }
    #[test]
    fn cpu_counter_parser_rejects_malformed_identity_ticks_and_oversized_reads() {
        for raw in [
            stat(0, 17, 91, "4", "6"),
            stat(23, 0, 91, "4", "6"),
            stat(23, 17, 0, "4", "6"),
            stat(23, 17, 91, "-1", "6"),
            stat(23, 17, 91, "18446744073709551615", "1"),
            b"23 (broken) S 17".to_vec(),
            vec![b'x'; MAX_STAT_BYTES + 1],
        ] {
            assert!(parse_stat(&raw).is_err());
        }
    }

    const MAX_STATUS_BYTES: usize = 64 * 1024;
    struct Status {
        pid: u32,
        tgid: u32,
        parent: u32,
        uids: [u32; 4],
        resident: Option<u64>,
        peak: Option<u64>,
    }
    fn kib(raw: &str) -> Result<u64> {
        let fields = raw.split_ascii_whitespace().collect::<Vec<_>>();
        ensure!(
            fields.len() == 2 && fields[1] == "kB",
            "Procfs memory must use exact kB units"
        );
        unsigned(fields[0])?
            .checked_mul(1024)
            .context("Procfs memory bytes overflow")
    }
    fn parse_status(raw: &[u8]) -> Result<Status> {
        ensure!(
            !raw.is_empty() && raw.len() <= MAX_STATUS_BYTES,
            "Invalid procfs status size"
        );
        let mut process_pid = None;
        let mut tgid = None;
        let mut parent = None;
        let mut uids = None;
        let mut resident = None;
        let mut peak = None;
        for line in std::str::from_utf8(raw)?.lines() {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            match name {
                "Pid" => {
                    ensure!(process_pid.is_none(), "Duplicate procfs PID");
                    process_pid = Some(pid(value.trim())?);
                }
                "Tgid" => {
                    ensure!(tgid.is_none(), "Duplicate procfs TGID");
                    tgid = Some(pid(value.trim())?);
                }
                "PPid" => {
                    ensure!(parent.is_none(), "Duplicate procfs parent");
                    parent = Some(pid(value.trim())?);
                }
                "Uid" => {
                    ensure!(uids.is_none(), "Duplicate procfs UID");
                    let fields = value.split_ascii_whitespace().collect::<Vec<_>>();
                    ensure!(fields.len() == 4, "Invalid procfs UID tuple");
                    uids = Some([
                        u32::try_from(unsigned(fields[0])?)?,
                        u32::try_from(unsigned(fields[1])?)?,
                        u32::try_from(unsigned(fields[2])?)?,
                        u32::try_from(unsigned(fields[3])?)?,
                    ]);
                }
                "VmRSS" => {
                    ensure!(resident.is_none(), "Duplicate procfs RSS");
                    resident = Some(kib(value)?);
                }
                "VmHWM" => {
                    ensure!(peak.is_none(), "Duplicate procfs memory peak");
                    peak = Some(kib(value)?);
                }
                _ => {}
            }
        }
        Ok(Status {
            pid: process_pid.context("Procfs PID required")?,
            tgid: tgid.context("Procfs TGID required")?,
            parent: parent.context("Procfs parent required")?,
            uids: uids.context("Procfs UID required")?,
            resident,
            peak,
        })
    }
    #[cfg(test)]
    fn status(pid: u32, parent: u32, uid: u32, memory: &str) -> Vec<u8> {
        format!("Name:\tfixture\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{parent}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n{memory}").into_bytes()
    }

    #[test]
    fn memory_parser_preserves_units_and_unknown_zombie_fields() -> Result<()> {
        let observed = parse_status(&status(23, 17, 11, "VmRSS:\t3 kB\nVmHWM:\t5 kB\n"))?;
        assert_eq!(
            (observed.pid, observed.tgid, observed.parent, observed.uids),
            (23, 23, 17, [11; 4])
        );
        assert_eq!((observed.resident, observed.peak), (Some(3072), Some(5120)));
        let exited = parse_status(&status(23, 17, 11, ""))?;
        assert_eq!((exited.resident, exited.peak), (None, None));
        Ok(())
    }
    #[test]
    fn memory_parser_rejects_bad_units_overflow_duplicate_and_missing_identity_fields() {
        for memory in [
            "VmRSS:\t-1 kB\n",
            "VmRSS:\t1 KiB\n",
            "VmHWM:\t1 KB\n",
            "VmRSS:\t1 kB extra\n",
            "VmRSS:\t18446744073709551615 kB\n",
            "VmRSS:\t1 kB\nVmRSS:\t2 kB\n",
        ] {
            assert!(parse_status(&status(23, 17, 11, memory)).is_err());
        }
        assert!(parse_status(b"Pid: 23\n").is_err());
        assert!(parse_status(&vec![b'x'; MAX_STATUS_BYTES + 1]).is_err());
    }
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Identity {
        pid: u32,
        parent: u32,
        uid: u32,
        start_ticks: u64,
    }
    struct Observation {
        identity: Identity,
        cpu_ticks: u64,
        scheduled_cpu_micros: Option<u64>,
        resident: Option<u64>,
        peak: Option<u64>,
    }

    fn validate_stat(stat: &Stat, expected: &Identity) -> Result<()> {
        ensure!(
            stat.pid == expected.pid
                && stat.parent == expected.parent
                && stat.start_ticks == expected.start_ticks,
            "Owned child process identity changed"
        );
        Ok(())
    }
    fn validate(
        before: &Stat,
        after: &Stat,
        status: Status,
        expected: &Identity,
        uids: (u32, u32),
    ) -> Result<Observation> {
        for stat in [before, after] {
            validate_stat(stat, expected)?;
        }
        ensure!(
            uids == (expected.uid, expected.uid)
                && status.pid == expected.pid
                && status.tgid == expected.pid
                && status.parent == expected.parent
                && status.uids == [expected.uid; 4],
            "Owned child process ownership changed"
        );
        ensure!(
            after.cpu_ticks >= before.cpu_ticks,
            "Procfs CPU ticks regressed"
        );
        Ok(Observation {
            identity: expected.clone(),
            cpu_ticks: after.cpu_ticks,
            scheduled_cpu_micros: None,
            resident: status.resident,
            peak: status.peak,
        })
    }
    fn scheduled_cpu_micros(raw: &[u8]) -> Result<u64> {
        let mut fields = std::str::from_utf8(raw)?.split_ascii_whitespace();
        let runtime = unsigned(fields.next().context("Scheduler CPU runtime required")?)?;
        unsigned(fields.next().context("Scheduler runqueue time required")?)?;
        unsigned(
            fields
                .next()
                .context("Scheduler timeslice count required")?,
        )?;
        ensure!(fields.next().is_none(), "Unexpected scheduler fields");
        Ok(runtime / 1_000)
    }

    #[test]
    fn scheduler_sample_floors_runtime_and_refuses_malformed_fields() -> Result<()> {
        assert_eq!(scheduled_cpu_micros(b"1234567 0 5\n")?, 1_234);
        assert_eq!(scheduled_cpu_micros(b"0 0 0\n")?, 0);
        for invalid in [b"-1 0 1".as_slice(), b"1 0", b"1 0 1 0", b"1 x 1"] {
            assert!(scheduled_cpu_micros(invalid).is_err());
        }
        Ok(())
    }
    fn cpu_micros(ticks: u64, hertz: u64) -> Result<u64> {
        ensure!(
            (1..=1_000_000).contains(&hertz),
            "Invalid kernel CPU tick frequency"
        );
        Ok(u64::try_from(
            u128::from(ticks) * 1_000_000 / u128::from(hertz),
        )?)
    }

    #[test]
    fn procfs_identity_checks_reject_reuse_changed_parent_uid_and_thread_identity() -> Result<()> {
        let expected = Identity {
            pid: 23,
            parent: 17,
            uid: 11,
            start_ticks: 91,
        };
        let before = parse_stat(&stat(23, 17, 91, "4", "6"))?;
        let after = parse_stat(&stat(23, 17, 91, "5", "7"))?;
        let observation = validate(
            &before,
            &after,
            parse_status(&status(23, 17, 11, "VmRSS:\t3 kB\nVmHWM:\t5 kB\n"))?,
            &expected,
            (11, 11),
        )?;
        assert_eq!(observation.identity, expected);
        assert_eq!(observation.cpu_ticks, 12);
        assert_eq!(observation.resident, Some(3072));
        assert_eq!(observation.peak, Some(5120));
        // The first stat alone must reject non-owned or reused processes,
        // without requiring a status observation to establish ownership.
        for wrong_first in [
            stat(24, 17, 91, "4", "6"),
            stat(23, 18, 91, "4", "6"),
            stat(23, 17, 92, "4", "6"),
        ] {
            assert!(validate_stat(&parse_stat(&wrong_first)?, &expected).is_err());
        }
        for wrong in [
            stat(24, 17, 91, "5", "7"),
            stat(23, 18, 91, "5", "7"),
            stat(23, 17, 92, "5", "7"),
            stat(23, 17, 91, "1", "1"),
        ] {
            assert!(validate(
                &before,
                &parse_stat(&wrong)?,
                parse_status(&status(23, 17, 11, ""))?,
                &expected,
                (11, 11)
            )
            .is_err());
        }
        assert!(validate(
            &before,
            &after,
            parse_status(&status(23, 17, 12, ""))?,
            &expected,
            (11, 11)
        )
        .is_err());
        assert!(validate(
            &before,
            &after,
            parse_status(&status(23, 17, 11, ""))?,
            &expected,
            (11, 12)
        )
        .is_err());
        let thread = status(23, 17, 11, "");
        let thread = String::from_utf8(thread)?.replace("Tgid:\t23", "Tgid:\t24");
        assert!(validate(
            &before,
            &after,
            parse_status(thread.as_bytes())?,
            &expected,
            (11, 11)
        )
        .is_err());
        Ok(())
    }
    #[test]
    fn procfs_memory_units_overflow_duplicates_and_missing_values_are_unambiguous() -> Result<()> {
        for memory in [
            "VmRSS:\t-1 kB\n",
            "VmRSS:\t1 KiB\n",
            "VmHWM:\t1 KB\n",
            "VmRSS:\t1 kB extra\n",
            "VmRSS:\t18446744073709551615 kB\n",
            "VmRSS:\t1 kB\nVmRSS:\t2 kB\n",
        ] {
            assert!(parse_status(&status(23, 17, 11, memory)).is_err());
        }
        let zombie = parse_status(&status(23, 17, 11, ""))?;
        assert!(zombie.resident.is_none() && zombie.peak.is_none());
        assert!(parse_stat(&stat(23, 17, 91, "18446744073709551615", "1")).is_err());
        assert!(parse_stat(&stat(23, 17, 91, "-1", "1")).is_err());
        assert!(parse_stat(&vec![b'x'; MAX_STAT_BYTES + 1]).is_err());
        assert!(parse_status(&vec![b'x'; MAX_STATUS_BYTES + 1]).is_err());
        assert_eq!(cpu_micros(123, 100)?, 1_230_000);
        assert!(cpu_micros(u64::MAX, 1).is_err());
        assert!(cpu_micros(1, 0).is_err());
        Ok(())
    }
    fn read_at(directory: &File, name: &std::ffi::CStr, bound: usize, uid: u32) -> Result<Vec<u8>> {
        let descriptor = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut file = unsafe { File::from_raw_fd(descriptor) };
        let metadata = file.metadata()?;
        // Linux can change a non-dumpable/exiting child's procfs files to root
        // ownership while its pinned process directory and status UID remain
        // the child's. File ownership is only a preliminary bound: the caller
        // checks the actual child UID and exact identity before/after reading.
        ensure!(
            metadata.is_file() && (metadata.uid() == uid || metadata.uid() == 0),
            "Procfs file ownership changed"
        );
        let mut raw = Vec::new();
        (&mut file).take((bound + 1) as u64).read_to_end(&mut raw)?;
        ensure!(raw.len() <= bound, "Procfs data exceeds its bound");
        Ok(raw)
    }
    fn observe(process_pid: u32, expected: Option<&Identity>) -> Result<Observation> {
        observe_with_scheduler(process_pid, expected, false)
    }
    fn observe_with_scheduler(
        process_pid: u32,
        expected: Option<&Identity>,
        include_scheduler: bool,
    ) -> Result<Observation> {
        ensure!(
            process_pid > 0 && process_pid <= i32::MAX as u32,
            "Invalid owned child PID"
        );
        let owner_pid = std::process::id();
        let owner_uid = unsafe { libc::geteuid() };
        if let Some(expected) = expected {
            ensure!(
                expected.parent == owner_pid && expected.uid == owner_uid,
                "Sampler owner changed"
            );
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(format!("/proc/{process_pid}"))?;
        let metadata_before = directory.metadata()?;
        ensure!(
            metadata_before.is_dir() && metadata_before.uid() == owner_uid,
            "Owned child procfs directory required"
        );
        let before = parse_stat(&read_at(&directory, c"stat", MAX_STAT_BYTES, owner_uid)?)?;
        let identity = Identity {
            pid: process_pid,
            parent: owner_pid,
            uid: owner_uid,
            start_ticks: before.start_ticks,
        };
        let expected = expected.unwrap_or(&identity);
        // Authorize this directly owned incarnation before opening status.
        // Repeat these checks after the memory read to reject lifecycle races.
        validate_stat(&before, expected)?;
        let status = parse_status(&read_at(
            &directory,
            c"status",
            MAX_STATUS_BYTES,
            owner_uid,
        )?)?;
        let scheduled = if include_scheduler {
            read_at(&directory, c"schedstat", 128, owner_uid)
                .and_then(|raw| scheduled_cpu_micros(&raw))
                .ok()
        } else {
            None
        };
        let after = parse_stat(&read_at(&directory, c"stat", MAX_STAT_BYTES, owner_uid)?)?;
        let metadata_after = directory.metadata()?;
        ensure!(
            metadata_after.is_dir()
                && metadata_before.dev() == metadata_after.dev()
                && metadata_before.ino() == metadata_after.ino(),
            "Owned child procfs directory changed"
        );
        let mut observation = validate(
            &before,
            &after,
            status,
            expected,
            (metadata_before.uid(), metadata_after.uid()),
        )?;
        observation.scheduled_cpu_micros = scheduled;
        Ok(observation)
    }

    #[cfg(test)]
    mod native_reads {
        use super::*;
        use std::process::{Child, Command, Stdio};
        use std::time::Duration;
        struct Guard(Child);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        #[test]
        fn bounded_observation_is_owned_before_status_and_stops_after_reap() -> Result<()> {
            assert!(observe(std::process::id(), None).is_err());
            assert!(observe(0, None).is_err());
            let mut owned = Guard(
                Command::new(std::env::current_exe()?)
                    .args([
                        "--exact",
                        "peer_usage::linux::native_reads::child_fixture",
                        "--test-threads=1",
                    ])
                    .env_clear()
                    .env("TING_PROCFS_READ_FIXTURE", "1")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );
            let first = observe(owned.0.id(), None)?;
            assert_eq!(first.identity.parent, std::process::id());
            let mut other = first.identity.clone();
            other.start_ticks += 1;
            assert!(observe(owned.0.id(), Some(&other)).is_err());
            owned.0.kill()?;
            let until = Instant::now() + Duration::from_secs(1);
            loop {
                let exited = observe(owned.0.id(), Some(&first.identity))?;
                if exited.resident.is_none() {
                    break;
                }
                ensure!(
                    Instant::now() < until,
                    "Exiting child memory should become unavailable"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            owned.0.wait()?;
            assert!(observe(first.identity.pid, Some(&first.identity)).is_err());
            Ok(())
        }
        #[test]
        fn child_fixture() {
            if std::env::var("TING_PROCFS_READ_FIXTURE").as_deref() == Ok("1") {
                std::thread::sleep(Duration::from_secs(15));
            }
        }
    }
    pub(super) struct State {
        identity: Identity,
        hertz: u64,
        captured: Instant,
        samples: u64,
        last_cpu_ticks: u64,
        peak: Option<u64>,
        unavailable: bool,
    }
    impl State {
        pub(super) fn new(pid: u32) -> Result<Self> {
            let captured = Instant::now();
            let hertz = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) })?;
            let first = observe(pid, None)?;
            cpu_micros(first.cpu_ticks, hertz)?;
            Ok(Self {
                identity: first.identity,
                hertz,
                captured,
                samples: 0,
                last_cpu_ticks: first.cpu_ticks,
                peak: first.peak,
                unavailable: false,
            })
        }
        pub(super) fn sample(&mut self, include_scheduler: bool) -> Option<UsageView> {
            if self.unavailable {
                return None;
            }
            let result = (|| -> Result<UsageView> {
                let observation = observe_with_scheduler(
                    self.identity.pid,
                    Some(&self.identity),
                    include_scheduler,
                )?;
                ensure!(
                    observation.cpu_ticks >= self.last_cpu_ticks,
                    "Observed CPU ticks regressed"
                );
                let cpu_micros = cpu_micros(observation.cpu_ticks, self.hertz)?
                    .max(observation.scheduled_cpu_micros.unwrap_or(0));
                let samples = self
                    .samples
                    .checked_add(1)
                    .context("Usage sample count overflow")?;
                let wall = u64::try_from(self.captured.elapsed().as_micros())?;
                let peak = match (self.peak, observation.peak) {
                    (Some(previous), Some(current)) => Some(previous.max(current)),
                    (previous, None) => previous,
                    (None, current) => current,
                };
                self.samples = samples;
                self.last_cpu_ticks = observation.cpu_ticks;
                self.peak = peak;
                Ok(UsageView {
                    measurement_scope: SCOPE,
                    samples,
                    cpu_micros,
                    resident_bytes: observation.resident,
                    peak_resident_bytes: peak,
                    observed_wall_micros: wall,
                })
            })();
            match result {
                Ok(view) => Some(view),
                Err(_) => {
                    self.unavailable = true;
                    None
                }
            }
        }
    }

    #[cfg(test)]
    use std::{
        process::{Child, Command, Stdio},
        time::Duration,
    };
    #[test]
    fn sampler_refuses_self_and_invalid_process_identifiers() {
        assert!(Sampler::new(std::process::id()).is_err());
        assert!(Sampler::new(0).is_err());
        assert!(Sampler::new(u32::MAX).is_err());
    }
    #[cfg(test)]
    struct OwnedChild(Child);
    #[cfg(test)]
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    #[cfg(test)]
    fn child(mode: &str) -> Result<OwnedChild> {
        Ok(OwnedChild(
            Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "peer_usage::linux::usage_child_fixture",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env_clear()
                .env("TING_USAGE_TEST_MODE", mode)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        ))
    }
    #[test]
    fn actual_owned_cpu_and_touched_memory_samples_survive_kill_until_reap() -> Result<()> {
        let mut sleeper = child("sleep")?;
        let mut sleeper_usage = Sampler::new(sleeper.0.id())?;
        std::thread::sleep(Duration::from_millis(50));
        let sleep_start = sleeper_usage
            .sample()
            .context("Sleep observation required")?;
        let mut worker = child("memory_cpu")?;
        let mut worker_usage = Sampler::new(worker.0.id())?;
        let until = Instant::now() + Duration::from_secs(4);
        let loaded = loop {
            let view = worker_usage
                .sample()
                .context("Running child observation required")?;
            if view.cpu_micros >= 20_000
                && view.resident_bytes.is_some_and(|rss| {
                    rss >= sleep_start.resident_bytes.unwrap_or(0) + 16 * 1024 * 1024
                })
            {
                break view;
            }
            ensure!(
                Instant::now() < until,
                "Touched memory/CPU were not observed"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(loaded.measurement_scope, SCOPE);
        assert!(loaded.samples > 0 && loaded.observed_wall_micros > 0);
        assert!(loaded.peak_resident_bytes.is_some());
        let sleep_end = sleeper_usage
            .sample()
            .context("Later sleep observation required")?;
        assert!(sleep_end.cpu_micros >= sleep_start.cpu_micros);
        assert!(sleep_end.cpu_micros - sleep_start.cpu_micros <= 20_000);
        worker.0.kill()?;
        let until = Instant::now() + Duration::from_secs(1);
        let zombie = loop {
            let view = worker_usage
                .sample()
                .context("Unreaped child identity should remain available")?;
            if view.resident_bytes.is_none() {
                break view;
            }
            ensure!(
                Instant::now() < until,
                "Exited child memory was not marked unknown"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(zombie.samples > loaded.samples);
        assert!(zombie.cpu_micros >= loaded.cpu_micros);
        assert!(zombie.peak_resident_bytes >= loaded.peak_resident_bytes);
        worker.0.wait()?;
        assert!(worker_usage.sample().is_none());
        assert!(worker_usage.sample().is_none());
        sleeper.0.kill()?;
        sleeper.0.wait()?;
        assert!(sleeper_usage.sample().is_none());
        let public = serde_json::to_string(&loaded)?;
        assert!(
            !public.contains("/proc")
                && !public.contains("start_ticks")
                && !public.contains("\"pid\"")
        );
        Ok(())
    }
    /// Fixed native subprocess fixture; normal suite invocation does no work.
    #[test]
    fn usage_child_fixture() -> Result<()> {
        match std::env::var("TING_USAGE_TEST_MODE").as_deref() {
            Ok("sleep") => std::thread::sleep(Duration::from_secs(20)),
            Ok("memory_cpu") => {
                let mut memory = vec![0u8; 24 * 1024 * 1024];
                for page in memory.chunks_mut(4096) {
                    page[0] = 1;
                }
                let until = Instant::now() + Duration::from_secs(20);
                let mut value = 1u64;
                while Instant::now() < until {
                    value = value.wrapping_mul(6364136223846793005).wrapping_add(1);
                    std::hint::black_box(value);
                    std::hint::black_box(&memory);
                }
            }
            Err(_) => {}
            _ => anyhow::bail!("Unknown fixed usage fixture"),
        }
        Ok(())
    }
}
