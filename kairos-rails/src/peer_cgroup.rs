//! Optional kernel limits for an explicitly configured managed-worker cgroup.
//!
//! The user supplies an existing dedicated cgroup v2 leaf with its policy
//! already installed. This adapter never writes limits, creates groups, moves
//! existing members or changes a parent. Shared same-UID membership is a trust
//! input; it does not identify arbitrary programs as Ting workers. A prepared
//! descriptor must attach only the actual owned child before task execution.
//! CPU bandwidth covers a fraction of one CPU over a 100-ms period. The memory
//! controller accounts more than RSS, including charged cache/kernel memory.
//! These limits cover managed group members, not all applications on a device.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    error::Error,
    fmt,
    path::{Path, PathBuf},
};

pub const MAX_CONFIG_BYTES: usize = 16 * 1024;
pub const MAX_TELEMETRY_BYTES: usize = 16 * 1024;
pub const MAX_MEMORY_MIB: u64 = 1_048_576;
pub const CPU_PERIOD_MICROS: u64 = 100_000;
const MAX_TELEMETRY_LINES: usize = 256;
#[cfg(target_os = "linux")]
const MAX_MEMBER_BYTES: usize = 16 * 1024;
#[cfg(any(target_os = "linux", test))]
const MAX_MEMBERS: usize = 1024;

macro_rules! cgroup_error {
    ($name:ident, $message:literal) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name;
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($message)
            }
        }
        impl Error for $name {}
    };
}
cgroup_error!(UnsupportedCgroup, "Managed worker cgroups require Linux");
cgroup_error!(CgroupUnavailable, "Managed worker cgroup is unavailable");
cgroup_error!(
    CgroupPolicyMismatch,
    "Managed worker cgroup limits do not match the configured policy"
);
cgroup_error!(
    CgroupSharingBudgetExceeded,
    "Configured hard worker limits exceed the selected sharing budget"
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u8,
    pub directory: PathBuf,
    /// Fraction of one CPU, matching the existing per-child duty target.
    pub cpu_percent: u8,
    pub memory_mib: u64,
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "Invalid managed worker cgroup version");
        ensure!(
            (1..=100).contains(&self.cpu_percent),
            "Invalid managed worker CPU fraction"
        );
        ensure!(
            (1..=MAX_MEMORY_MIB).contains(&self.memory_mib),
            "Invalid managed worker memory limit"
        );
        checked_absolute(&self.directory)?;
        ensure!(
            self.directory.is_absolute(),
            "Managed worker cgroup directory must be absolute"
        );
        Ok(())
    }
    /// Read a private bounded JSON object; a relative directory resolves beside
    /// this configuration. Kernel inspection is separate and required at spawn.
    pub fn load(path: &Path) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            linux::load(path)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            Err(UnsupportedCgroup.into())
        }
    }
    pub fn public_view(&self) -> Value {
        policy_view(self, "configured")
    }
    pub fn cpu_quota_micros(&self) -> u64 {
        u64::from(self.cpu_percent) * 1000
    }
    pub fn memory_max_bytes(&self) -> u64 {
        self.memory_mib.saturating_mul(1024 * 1024)
    }
    /// Pure policy comparison against the caller's actual sharing choice.
    /// Both CPU percentages mean a fraction of ONE CPU, as in the existing
    /// worker duty target; neither denotes a percentage of the entire device.
    /// This neither inspects a kernel group nor changes its policy. It does
    /// not prove execution, measured donation, physical RAM use or earnings.
    pub fn check_sharing_budget(&self, cpu_percent: u8, memory_mib: u64) -> Result<()> {
        self.validate()?;
        ensure!(
            (1..=100).contains(&cpu_percent) && (1..=MAX_MEMORY_MIB).contains(&memory_mib),
            "Selected sharing budget is unavailable or invalid"
        );
        if self.cpu_percent > cpu_percent || self.memory_mib > memory_mib {
            return Err(CgroupSharingBudgetExceeded.into());
        }
        Ok(())
    }
}
fn policy_view(config: &Config, status: &str) -> Value {
    json!({
        "status": status,
        "scope": "linux_cgroup_v2_shared_managed_workers",
        "cpu_scope": "one_cpu_bandwidth_per_100ms",
        "memory_scope": "cgroup_accounted_memory",
        "cpu_percent": config.cpu_percent,
        "cpu_period_micros": CPU_PERIOD_MICROS,
        "cpu_quota_micros": config.cpu_quota_micros(),
        "memory_max_bytes": config.memory_max_bytes(),
        "swap_max_bytes": 0,
        "kernel_limits_verified": status == "kernel_limits_verified",
        "validation_scope": "inspection_snapshot",
        "child_attachment_required_before_exec": true,
        "whole_device": false,
        "filesystem_network_sandbox": false,
    })
}

#[cfg(target_os = "linux")]
pub use linux::PreparedJoin;
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct PreparedJoin {
    _private: (),
}
#[cfg(not(target_os = "linux"))]
impl PreparedJoin {
    pub fn public_view(&self) -> Value {
        json!({"status":"unsupported","scope":"linux_cgroup_v2_shared_managed_workers", "kernel_limits_verified":false,"whole_device":false})
    }
    pub(crate) fn verify_child(&self, _pid: u32) -> Result<()> {
        Err(UnsupportedCgroup.into())
    }
}

/// Inspect the actual existing kernel group without writing its policy or
/// membership. Write-open permission at the destination does not prove kernel
/// migration permission at the source's common ancestor. The child's pre-exec
/// write must succeed before any fixed task may run.
pub fn prepare_join(config: &Config) -> Result<PreparedJoin> {
    config.validate()?;
    #[cfg(target_os = "linux")]
    {
        linux::prepare_join(config)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(UnsupportedCgroup.into())
    }
}
fn checked_absolute(path: &Path) -> Result<PathBuf> {
    use std::path::Component;
    let text = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("Managed worker path must be UTF-8"))?;
    ensure!(
        text.len() <= 4096
            && !text.is_empty()
            && !text.split('/').any(|part| matches!(part, "." | "..")),
        "Managed worker path must be bounded without dot aliases"
    );
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    ensure!(
        absolute
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "Invalid managed worker path"
    );
    Ok(absolute)
}

#[cfg(any(target_os = "linux", test))]
fn checked_members(members: &str, parent: u32, child: Option<u32>) -> Result<Vec<u32>> {
    let mut pids = Vec::new();
    for member in members.split_ascii_whitespace() {
        ensure!(
            pids.len() < MAX_MEMBERS,
            "Managed worker membership exceeds its bound"
        );
        let pid = member.parse::<u32>()?;
        ensure!(
            pid > 0 && pid <= i32::MAX as u32 && pid != parent,
            "Managed worker group must exclude this parent process"
        );
        pids.push(pid);
    }
    if let Some(pid) = child {
        ensure!(
            pids.contains(&pid),
            "Spawned worker is absent from the original cgroup"
        );
    }
    Ok(pids)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupCpuStat {
    pub usage_usec: u64,
    pub user_usec: u64,
    pub system_usec: u64,
    pub nr_periods: Option<u64>,
    pub nr_throttled: Option<u64>,
    pub throttled_usec: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupMemoryEvents {
    pub low: u64,
    pub high: u64,
    pub max: u64,
    pub oom: u64,
    pub oom_kill: u64,
    pub oom_group_kill: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupAccountingSnapshot {
    pub cpu: CgroupCpuStat,
    pub memory_current_bytes: u64,
    pub memory_peak_bytes: Option<u64>,
    pub events: CgroupMemoryEvents,
}

fn parse_unsigned_u64(raw: &str, label: &str) -> Result<u64> {
    ensure!(
        !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()),
        "Invalid unsigned cgroup {label} value"
    );
    raw.parse::<u64>()
        .with_context(|| format!("Overflow in cgroup {label} value"))
}

fn parse_kv_telemetry(
    raw: &[u8],
    label: &str,
    mut on_entry: impl FnMut(&str, u64) -> Result<()>,
) -> Result<()> {
    ensure!(
        !raw.is_empty() && raw.len() <= MAX_TELEMETRY_BYTES,
        "Cgroup {label} exceeds size bound or is empty"
    );
    let text =
        std::str::from_utf8(raw).with_context(|| format!("Cgroup {label} must be valid UTF-8"))?;
    let mut seen = BTreeSet::new();
    let mut count = 0usize;
    for line in text.lines() {
        if line
            .trim_matches(|ch: char| ch.is_ascii_whitespace())
            .is_empty()
        {
            continue;
        }
        count += 1;
        ensure!(
            count <= MAX_TELEMETRY_LINES,
            "Cgroup {label} exceeds field count bound"
        );
        let mut parts = line.split_ascii_whitespace();
        let key = parts
            .next()
            .with_context(|| format!("Missing key in cgroup {label}"))?;
        let val = parts
            .next()
            .with_context(|| format!("Missing value in cgroup {label}"))?;
        ensure!(
            parts.next().is_none(),
            "Unexpected extra field in cgroup {label}"
        );
        ensure!(
            !key.is_empty()
                && key.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
                }),
            "Invalid key in cgroup {label}"
        );
        ensure!(seen.insert(key), "Duplicate key '{key}' in cgroup {label}");
        let parsed = parse_unsigned_u64(val, label)?;
        on_entry(key, parsed)?;
    }
    Ok(())
}

/// Parses bounded cgroup v2 `cpu.stat` telemetry, rejecting duplicates, malformed values,
/// missing required fields, or `user_usec + system_usec` overflow.
pub fn parse_cpu_stat(raw: &[u8]) -> Result<CgroupCpuStat> {
    let mut usage_usec = None;
    let mut user_usec = None;
    let mut system_usec = None;
    let mut nr_periods = None;
    let mut nr_throttled = None;
    let mut throttled_usec = None;

    parse_kv_telemetry(raw, "cpu.stat", |key, value| {
        match key {
            "usage_usec" => usage_usec = Some(value),
            "user_usec" => user_usec = Some(value),
            "system_usec" => system_usec = Some(value),
            "nr_periods" => nr_periods = Some(value),
            "nr_throttled" => nr_throttled = Some(value),
            "throttled_usec" => throttled_usec = Some(value),
            _ => {}
        }
        Ok(())
    })?;

    let usage_usec = usage_usec.context("Missing required key 'usage_usec' in cgroup cpu.stat")?;
    let user_usec = user_usec.context("Missing required key 'user_usec' in cgroup cpu.stat")?;
    let system_usec =
        system_usec.context("Missing required key 'system_usec' in cgroup cpu.stat")?;
    user_usec
        .checked_add(system_usec)
        .context("cgroup cpu.stat user_usec + system_usec overflow")?;

    Ok(CgroupCpuStat {
        usage_usec,
        user_usec,
        system_usec,
        nr_periods,
        nr_throttled,
        throttled_usec,
    })
}

/// Parses bounded cgroup v2 `memory.events` telemetry, rejecting duplicates, malformed values,
/// or missing required keys.
pub fn parse_memory_events(raw: &[u8]) -> Result<CgroupMemoryEvents> {
    let mut low = None;
    let mut high = None;
    let mut max = None;
    let mut oom = None;
    let mut oom_kill = None;
    let mut oom_group_kill = None;

    parse_kv_telemetry(raw, "memory.events", |key, value| {
        match key {
            "low" => low = Some(value),
            "high" => high = Some(value),
            "max" => max = Some(value),
            "oom" => oom = Some(value),
            "oom_kill" => oom_kill = Some(value),
            "oom_group_kill" => oom_group_kill = Some(value),
            _ => {}
        }
        Ok(())
    })?;

    Ok(CgroupMemoryEvents {
        low: low.context("Missing required key 'low' in cgroup memory.events")?,
        high: high.context("Missing required key 'high' in cgroup memory.events")?,
        max: max.context("Missing required key 'max' in cgroup memory.events")?,
        oom: oom.context("Missing required key 'oom' in cgroup memory.events")?,
        oom_kill: oom_kill.context("Missing required key 'oom_kill' in cgroup memory.events")?,
        oom_group_kill,
    })
}

/// Parses a bounded cgroup v2 memory byte counter (`memory.current` / `memory.peak`),
/// returning `Ok(None)` for `"max"` and rejecting negative, malformed, or oversized inputs.
pub fn parse_memory_bytes(raw: &[u8]) -> Result<Option<u64>> {
    ensure!(
        !raw.is_empty() && raw.len() <= MAX_TELEMETRY_BYTES,
        "Cgroup memory telemetry exceeds size bound or is empty"
    );
    let text = std::str::from_utf8(raw)
        .context("Cgroup memory telemetry must be valid UTF-8")?
        .trim_matches(|ch: char| ch.is_ascii_whitespace());
    if text == "max" {
        return Ok(None);
    }
    parse_unsigned_u64(text, "memory").map(Some)
}

/// Reads bounded accounting telemetry from a real Linux cgroup v2 leaf directory or
/// an ordinary regular-file leaf directory using `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
/// and `openat` with regular-file verification.
pub fn read_accounting_snapshot(leaf_dir: &Path) -> Result<CgroupAccountingSnapshot> {
    #[cfg(unix)]
    {
        unix_telemetry::read_accounting_snapshot(leaf_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = leaf_dir;
        Err(UnsupportedCgroup.into())
    }
}

#[cfg(unix)]
mod unix_telemetry {
    use super::*;
    use std::{
        ffi::{CStr, CString},
        fs::File,
        io::Read,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{ffi::OsStrExt, fs::MetadataExt},
        },
    };

    fn open_leaf_directory(leaf_dir: &Path) -> Result<(File, std::fs::Metadata)> {
        let raw_bytes = leaf_dir.as_os_str().as_bytes();
        ensure!(
            !raw_bytes.is_empty() && raw_bytes.len() <= 4096,
            "Cgroup leaf directory path must be non-empty and bounded"
        );
        ensure!(
            !raw_bytes.contains(&0),
            "Cgroup leaf directory path contains interior NUL"
        );
        ensure!(
            !raw_bytes
                .split(|byte| *byte == b'/')
                .any(|seg| seg == b"." || seg == b".."),
            "Cgroup leaf directory path must not contain dot aliases"
        );
        let flags = libc::O_RDONLY
            | libc::O_DIRECTORY
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK;
        let mut held = if raw_bytes.starts_with(b"/") {
            // SAFETY: `c"/"` is a valid NUL-terminated path and `flags` uses safe read-only flags.
            let root_fd = unsafe { libc::openat(libc::AT_FDCWD, c"/".as_ptr(), flags) };
            if root_fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("Failed to open cgroup leaf root directory");
            }
            // SAFETY: `root_fd` is a newly opened descriptor owned exclusively by `File`.
            Some(unsafe { File::from_raw_fd(root_fd) })
        } else {
            ensure!(
                !raw_bytes
                    .split(|byte| *byte == b'/')
                    .any(|seg| seg.is_empty()),
                "Relative cgroup leaf directory path must not contain empty segments"
            );
            None
        };
        for seg in raw_bytes.split(|byte| *byte == b'/') {
            if seg.is_empty() {
                continue;
            }
            let c_seg = CString::new(seg)
                .map_err(|_| anyhow::anyhow!("Cgroup leaf directory path contains interior NUL"))?;
            let parent_fd = held.as_ref().map_or(libc::AT_FDCWD, |dir| dir.as_raw_fd());
            // SAFETY: `parent_fd` is either `AT_FDCWD` or an open directory fd, and `c_seg` is a
            // valid NUL-terminated single path component opened with read-only `O_NOFOLLOW` flags.
            let fd = unsafe { libc::openat(parent_fd, c_seg.as_ptr(), flags) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("Failed to open cgroup leaf directory");
            }
            // SAFETY: `fd` is a newly opened descriptor owned exclusively by `File`.
            held = Some(unsafe { File::from_raw_fd(fd) });
        }
        let file = held.context("Cgroup leaf directory path must resolve to a directory")?;
        let metadata = file.metadata()?;
        ensure!(metadata.is_dir(), "Cgroup leaf path must be a directory");
        Ok((file, metadata))
    }

    fn read_leaf_file(dir: &File, name: &CStr, optional: bool) -> Result<Option<Vec<u8>>> {
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        // SAFETY: `dir` is an open directory fd and `name` is a valid NUL-terminated file name.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if optional && err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err).with_context(|| {
                format!(
                    "Failed to open cgroup telemetry file {}",
                    name.to_string_lossy()
                )
            });
        }
        // SAFETY: `fd` is a newly opened descriptor owned exclusively by `file`.
        let mut file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file(),
            "Cgroup telemetry entry {} must be a regular file",
            name.to_string_lossy()
        );
        let mut bytes = Vec::new();
        (&mut file)
            .take((MAX_TELEMETRY_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= MAX_TELEMETRY_BYTES,
            "Cgroup telemetry file {} exceeds {} bytes",
            name.to_string_lossy(),
            MAX_TELEMETRY_BYTES
        );
        Ok(Some(bytes))
    }

    pub(super) fn read_accounting_snapshot(leaf_dir: &Path) -> Result<CgroupAccountingSnapshot> {
        let (dir_file, dir_meta_before) = open_leaf_directory(leaf_dir)?;
        let cpu_raw = read_leaf_file(&dir_file, c"cpu.stat", false)?
            .context("Missing required cgroup telemetry file cpu.stat")?;
        let cpu = parse_cpu_stat(&cpu_raw)?;

        let memory_current_raw = read_leaf_file(&dir_file, c"memory.current", false)?
            .context("Missing required cgroup telemetry file memory.current")?;
        let memory_current_bytes = parse_memory_bytes(&memory_current_raw)?
            .context("cgroup memory.current must be a numeric byte count, not \"max\"")?;

        let memory_peak_bytes = match read_leaf_file(&dir_file, c"memory.peak", true)? {
            Some(raw) => parse_memory_bytes(&raw)?,
            None => None,
        };

        let events_raw = read_leaf_file(&dir_file, c"memory.events", false)?
            .context("Missing required cgroup telemetry file memory.events")?;
        let events = parse_memory_events(&events_raw)?;

        let dir_meta_after = dir_file.metadata()?;
        ensure!(
            dir_meta_after.is_dir()
                && dir_meta_before.dev() == dir_meta_after.dev()
                && dir_meta_before.ino() == dir_meta_after.ino(),
            "Cgroup leaf directory changed during telemetry snapshot"
        );

        Ok(CgroupAccountingSnapshot {
            cpu,
            memory_current_bytes,
            memory_peak_bytes,
            events,
        })
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        ffi::CString,
        fs::{self, File},
        io::Read,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{ffi::OsStrExt, fs::MetadataExt},
        },
        path::Component,
    };

    pub struct PreparedJoin {
        directory: File,
        procs: File,
        config: Config,
    }
    impl PreparedJoin {
        /// Borrowed descriptor: retain this object through Command::spawn.
        /// The child may use libc::write(fd, b"0".as_ptr(), 1) in pre_exec;
        /// errors or short writes must abort spawn. CLOEXEC then closes it.
        pub fn raw_fd(&self) -> std::os::fd::RawFd {
            self.procs.as_raw_fd()
        }
        pub fn public_view(&self) -> Value {
            policy_view(&self.config, "kernel_limits_verified")
        }
        /// Reobserve the attached child and current policy from the original
        /// held group. This is a snapshot before the first private input.
        pub(crate) fn verify_child(&self, pid: u32) -> Result<()> {
            inspect_policy(&self.directory, &self.config)?;
            control_metadata(&self.directory, &self.procs)?;
            inspect_members(&self.directory, Some(pid))?;
            leaf(&self.directory)
        }
    }
    impl fmt::Debug for PreparedJoin {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("PreparedJoin")
                .field("policy", &self.public_view())
                .finish_non_exhaustive()
        }
    }

    fn directory(path: &Path) -> Result<File> {
        let path = checked_absolute(path)?;
        let root = CString::new("/")?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = unsafe { libc::open(root.as_ptr(), flags) };
        ensure!(fd >= 0, "Managed worker directory unavailable");
        let mut held = unsafe { File::from_raw_fd(fd) };
        for part in path.components() {
            if let Component::Normal(name) = part {
                let name = CString::new(name.as_bytes())?;
                let fd = unsafe { libc::openat(held.as_raw_fd(), name.as_ptr(), flags) };
                ensure!(fd >= 0, "Managed worker directory unavailable");
                held = unsafe { File::from_raw_fd(fd) };
            }
        }
        Ok(held)
    }
    fn open_at(directory: &File, name: &std::ffi::OsStr, write: bool) -> Result<File> {
        try_open_at(directory, name, write)?.ok_or_else(|| CgroupUnavailable.into())
    }
    fn try_open_at(directory: &File, name: &std::ffi::OsStr, write: bool) -> Result<Option<File>> {
        let name = CString::new(name.as_bytes())?;
        let flags = (if write {
            libc::O_WRONLY
        } else {
            libc::O_RDONLY
        }) | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK;
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(CgroupUnavailable.into());
        }
        Ok(Some(unsafe { File::from_raw_fd(fd) }))
    }
    fn read_bounded(file: &File, limit: usize) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= limit,
            "Managed worker input exceeds its bound"
        );
        Ok(bytes)
    }
    pub(super) fn load(path: &Path) -> Result<Config> {
        let path = checked_absolute(path)?;
        let parent = directory(
            path.parent()
                .ok_or_else(|| anyhow::anyhow!("Configuration parent required"))?,
        )?;
        let file = open_at(
            &parent,
            path.file_name()
                .ok_or_else(|| anyhow::anyhow!("Configuration filename required"))?,
            false,
        )?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o600
                && metadata.nlink() == 1,
            "Managed worker config must be a private owned regular file"
        );
        let bytes = read_bounded(&file, MAX_CONFIG_BYTES)?;
        ensure!(
            bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{'),
            "Managed worker config requires a JSON object"
        );
        let mut config: Config = serde_json::from_slice(&bytes)?;
        if !config.directory.is_absolute() {
            config.directory = path.parent().unwrap().join(&config.directory);
        }
        config.validate()?;
        Ok(config)
    }

    fn kernel(file: &File) -> Result<()> {
        let mut stats: libc::statfs = unsafe { std::mem::zeroed() };
        ensure!(
            unsafe { libc::fstatfs(file.as_raw_fd(), &mut stats) } == 0
                && stats.f_type as u64 == libc::CGROUP2_SUPER_MAGIC as u64,
            "Managed worker group must be actual cgroup v2"
        );
        Ok(())
    }
    fn leaf(directory: &File) -> Result<()> {
        kernel(directory)?;
        let metadata = directory.metadata()?;
        // kernfs links count the directory and its parent, plus child groups.
        ensure!(
            metadata.is_dir()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o022 == 0
                && metadata.nlink() == 2,
            "Managed worker group must be an owned dedicated leaf"
        );
        Ok(())
    }
    fn control_metadata(directory: &File, file: &File) -> Result<()> {
        kernel(file)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o022 == 0
                && metadata.nlink() == 1
                && metadata.dev() == directory.metadata()?.dev(),
            "Managed worker control must be an owned kernel file"
        );
        Ok(())
    }
    fn control(directory: &File, name: &str, write: bool) -> Result<File> {
        let file = open_at(directory, std::ffi::OsStr::new(name), write)?;
        control_metadata(directory, &file)?;
        Ok(file)
    }
    fn text(directory: &File, name: &str, bound: usize) -> Result<String> {
        let file = control(directory, name, false)?;
        Ok(String::from_utf8(read_bounded(&file, bound)?)?)
    }
    fn policy_matches(config: &Config, cpu: &str, memory: &str, swap: &str) -> Result<()> {
        let fields = cpu.split_ascii_whitespace().collect::<Vec<_>>();
        let valid = fields.len() == 2
            && fields[0].parse::<u64>().ok() == Some(config.cpu_quota_micros())
            && fields[1].parse::<u64>().ok() == Some(CPU_PERIOD_MICROS)
            && memory.trim().parse::<u64>().ok() == Some(config.memory_max_bytes())
            && swap.trim() == "0";
        if !valid {
            return Err(CgroupPolicyMismatch.into());
        }
        Ok(())
    }
    fn domain_leaf(kind: &str, subtree: &str, freeze: &str, events: &str) -> Result<()> {
        ensure!(
            kind.trim() == "domain",
            "Managed worker group must be an unthreaded domain"
        );
        ensure!(
            subtree.trim().is_empty(),
            "Managed worker group must not control a subtree"
        );
        ensure!(
            freeze.trim() == "0",
            "Managed worker group must not be frozen"
        );
        ensure!(
            events
                .lines()
                .any(|line| line.split_ascii_whitespace().collect::<Vec<_>>() == ["frozen", "0"]),
            "Managed worker group must not inherit freezing"
        );
        Ok(())
    }
    fn inspect_policy(directory: &File, config: &Config) -> Result<()> {
        leaf(directory)?;
        domain_leaf(
            &text(directory, "cgroup.type", 64)?,
            &text(directory, "cgroup.subtree_control", 256)?,
            &text(directory, "cgroup.freeze", 64)?,
            &text(directory, "cgroup.events", 256)?,
        )?;
        policy_matches(
            config,
            &text(directory, "cpu.max", 128)?,
            &text(directory, "memory.max", 128)?,
            &text(directory, "memory.swap.max", 128)?,
        )?;
        if let Some(burst) = try_open_at(directory, std::ffi::OsStr::new("cpu.max.burst"), false)? {
            control_metadata(directory, &burst)?;
            if String::from_utf8(read_bounded(&burst, 128)?)?.trim() != "0" {
                return Err(CgroupPolicyMismatch.into());
            }
        }
        Ok(())
    }
    fn inspect_members(directory: &File, child: Option<u32>) -> Result<()> {
        let members = text(directory, "cgroup.procs", MAX_MEMBER_BYTES)?;
        for pid in checked_members(&members, std::process::id(), child)? {
            ensure!(
                fs::metadata(format!("/proc/{pid}"))?.uid() == unsafe { libc::geteuid() },
                "Managed worker group has a different user's member"
            );
        }
        Ok(())
    }
    pub(super) fn prepare_join(config: &Config) -> Result<PreparedJoin> {
        let inspected = (|| -> Result<PreparedJoin> {
            let directory = directory(&config.directory)?;
            inspect_policy(&directory, config)?;
            inspect_members(&directory, None)?;
            let procs = control(&directory, "cgroup.procs", true)?;
            leaf(&directory)?;
            Ok(PreparedJoin {
                directory,
                procs,
                config: config.clone(),
            })
        })();
        inspected.map_err(|error| {
            if error.is::<CgroupPolicyMismatch>() {
                error
            } else {
                CgroupUnavailable.into()
            }
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn exact_kernel_policy_text_is_required() -> Result<()> {
            let config = Config {
                version: 1,
                directory: PathBuf::from("/not-used"),
                cpu_percent: 20,
                memory_mib: 256,
            };
            let memory = config.memory_max_bytes().to_string();
            policy_matches(&config, "20000 100000\n", &memory, "0\n")?;
            for (cpu, memory, swap) in [
                ("max 100000", memory.as_str(), "0"),
                ("20001 100000", memory.as_str(), "0"),
                ("20000 100001", memory.as_str(), "0"),
                ("20000 100000 extra", memory.as_str(), "0"),
                ("20000 100000", "max", "0"),
                ("20000 100000", "268435455", "0"),
                ("20000 100000", memory.as_str(), "max"),
                ("20000 100000", memory.as_str(), "1"),
            ] {
                assert!(policy_matches(&config, cpu, memory, swap)
                    .err()
                    .unwrap()
                    .is::<CgroupPolicyMismatch>());
            }
            Ok(())
        }
        #[test]
        fn threaded_enabled_and_frozen_shapes_are_not_valid_worker_leaves() -> Result<()> {
            domain_leaf("domain\n", "\n", "0\n", "populated 0\nfrozen 0\n")?;
            for (kind, subtree, freeze, events) in [
                ("threaded", "", "0", "frozen 0"),
                ("domain threaded", "", "0", "frozen 0"),
                ("domain", "cpu memory", "0", "frozen 0"),
                ("domain", "", "1", "frozen 1"),
                ("domain", "", "0", "frozen 1"),
                ("domain", "", "0", "populated 0"),
            ] {
                assert!(domain_leaf(kind, subtree, freeze, events).is_err());
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod observed_members_tests {
    use super::*;

    #[test]
    fn observed_members_require_the_exact_spawned_child() -> Result<()> {
        assert_eq!(checked_members("43\n42\n", 17, Some(42))?, [43, 42]);
        for observed in [
            "",
            "420\n43",
            "42\n17",
            "42\n0",
            "42\n2147483648",
            "42\ninvalid",
        ] {
            assert!(
                checked_members(observed, 17, Some(42)).is_err(),
                "{observed:?}"
            );
        }
        let crowded = format!("42 {}", "43 ".repeat(MAX_MEMBERS));
        assert!(checked_members(&crowded, 17, Some(42)).is_err());
        assert!(checked_members("", 17, None)?.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod selected_sharing_tests {
    use super::*;

    #[test]
    fn selected_sharing_budget_refuses_cpu_or_memory_above_actual_choice() -> Result<()> {
        let config = Config {
            version: 1,
            directory: PathBuf::from("/comparison-only-no-kernel-inspection"),
            cpu_percent: 20,
            memory_mib: 256,
        };
        for (cpu, memory) in [(19, 256), (20, 255), (19, 255)] {
            assert!(config
                .check_sharing_budget(cpu, memory)
                .unwrap_err()
                .is::<CgroupSharingBudgetExceeded>());
        }
        for (cpu, memory) in [(20, 256), (21, 257), (100, MAX_MEMORY_MIB)] {
            config.check_sharing_budget(cpu, memory)?;
        }
        Ok(())
    }

    #[test]
    fn selected_sharing_budget_never_treats_zero_or_invalid_choice_as_unlimited() -> Result<()> {
        let config = Config {
            version: 1,
            directory: PathBuf::from("/comparison-only-no-kernel-inspection"),
            cpu_percent: 20,
            memory_mib: 256,
        };
        for (cpu, memory) in [(0, 256), (101, 256), (20, 0), (20, MAX_MEMORY_MIB + 1)] {
            assert!(config.check_sharing_budget(cpu, memory).is_err());
        }
        let mut invalid = config;
        invalid.version = 2;
        assert!(invalid.check_sharing_budget(100, MAX_MEMORY_MIB).is_err());
        Ok(())
    }
}
