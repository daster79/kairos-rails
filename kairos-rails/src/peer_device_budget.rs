//! Cooperative local-device reservations shared by independently running rooms.
//!
//! A reservation adds configured child duty-cycle targets and address-space
//! ceilings. It is not an instantaneous CPU quota, a physical-RAM/RSS budget,
//! distributed accounting, or an operating-system sandbox. All cooperating Ting
//! processes must use the same private directory. Linux `/proc` start identities
//! and the boot ID prevent reclaiming a reservation by PID reuse alone.
//!
//! Acquire before spawning; call `prepare_spawn` immediately before spawn and
//! `bind_child` immediately afterwards. Retain the lease through an actual wait.
//! The lease pins its original directory across transactions; observed path
//! replacement stays denied after restoration and requires independent recovery.
//! Call `mark_child_reaped` only after successful reaping, or
//! `release_without_child` after proving that no child was spawned. Dropping an
//! ambiguous lease does not release it. An owner crash in the prepared-but-not-
//! bound window leaves a conservative reservation requiring manual recovery;
//! this closes the gap in which a child PID was never durably recorded.
use crate::peer_governance::Digest;
#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fmt,
    path::{Path, PathBuf},
};

pub const MAX_ADDRESS_SPACE_MIB: u64 = 1_048_576;
pub const MAX_RESERVATIONS: usize = 256;
pub const MAX_RECORD_BYTES: usize = 128 * 1024;
pub const MAX_CONFIG_BYTES: usize = 16 * 1024;
pub const MAX_ROOM_ID_BYTES: usize = 128;
/// Upper bound on requested retry time, excluding OS scheduling delays.
pub const MAX_LOCK_WAIT_MS: u64 = 50;

fn is_false(value: &bool) -> bool {
    !*value
}

macro_rules! budget_error {
    ($name:ident, $message:literal) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name;
        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str($message)
            }
        }
        impl Error for $name {}
    };
}
budget_error!(BudgetExceeded, "Shared local device budget is exhausted");
budget_error!(BudgetBusy, "Shared local device budget is busy");
budget_error!(
    BudgetCapacityUnavailable,
    "Current reservations leave insufficient shared device capacity"
);
budget_error!(BudgetDraining, "Shared local device budget is draining");
budget_error!(
    CommonPoolFloorReserved,
    "Remaining device capacity is reserved for the common-pool floor"
);
budget_error!(
    RoomFairnessExceeded,
    "Interest room exceeds its per-room shared device budget ceiling"
);
budget_error!(
    StaleBudgetRevision,
    "Shared local device budget differs from the selected revision"
);
budget_error!(
    PolicyConflict,
    "An active shared device budget uses a different policy"
);
budget_error!(
    UnsupportedDeviceBudget,
    "Exact shared device reservations require Linux"
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BudgetClass {
    CommonPoolFloor,
    InterestRoom { room_id: String },
}
impl BudgetClass {
    /// Construct a validated interest-room partition class.
    pub fn interest_room(room_id: impl Into<String>) -> Result<Self> {
        let class = Self::InterestRoom {
            room_id: room_id.into(),
        };
        class.validate()?;
        Ok(class)
    }
    pub fn validate(&self) -> Result<()> {
        if let Self::InterestRoom { room_id } = self {
            ensure!(
                !room_id.is_empty()
                    && room_id.len() <= MAX_ROOM_ID_BYTES
                    && !room_id.chars().any(char::is_control),
                "Invalid interest room budget identity"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FairnessPolicy {
    pub common_pool_floor_cpu_percent: u8,
    pub common_pool_floor_address_space_mib: u64,
    pub max_interest_room_cpu_percent: u8,
    pub max_interest_room_address_space_mib: u64,
    #[serde(default)]
    pub common_pool_floor_jobs: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_interest_room_jobs: Option<usize>,
}
impl FairnessPolicy {
    /// Configure cross-room fair ceilings and common-pool floor reserves in the same CPU/MiB units.
    pub fn new(
        common_pool_floor_cpu_percent: u8,
        common_pool_floor_address_space_mib: u64,
        max_interest_room_cpu_percent: u8,
        max_interest_room_address_space_mib: u64,
    ) -> Self {
        Self {
            common_pool_floor_cpu_percent,
            common_pool_floor_address_space_mib,
            max_interest_room_cpu_percent,
            max_interest_room_address_space_mib,
            common_pool_floor_jobs: 0,
            max_interest_room_jobs: None,
        }
    }
    /// Optionally enforce reservation-slot bounds alongside CPU/RAM bounds.
    pub fn with_job_bounds(
        mut self,
        common_pool_floor_jobs: usize,
        max_interest_room_jobs: Option<usize>,
    ) -> Self {
        self.common_pool_floor_jobs = common_pool_floor_jobs;
        self.max_interest_room_jobs = max_interest_room_jobs;
        self
    }
    pub fn validate(&self, policy: &Policy) -> Result<()> {
        ensure!(
            self.common_pool_floor_cpu_percent <= policy.cpu_percent,
            "Common-pool CPU floor exceeds device policy cap"
        );
        ensure!(
            self.common_pool_floor_address_space_mib <= policy.address_space_mib,
            "Common-pool address-space floor exceeds device policy cap"
        );
        ensure!(
            self.common_pool_floor_jobs <= MAX_RESERVATIONS,
            "Common-pool job floor exceeds maximum reservations"
        );
        ensure!(
            self.max_interest_room_cpu_percent <= policy.cpu_percent,
            "Per-room CPU ceiling exceeds device policy cap"
        );
        ensure!(
            self.max_interest_room_address_space_mib <= policy.address_space_mib,
            "Per-room address-space ceiling exceeds device policy cap"
        );
        if let Some(max_jobs) = self.max_interest_room_jobs {
            ensure!(
                max_jobs <= MAX_RESERVATIONS,
                "Per-room job cap exceeds maximum reservations"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u8,
    pub cpu_percent: u8,
    pub address_space_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fairness: Option<FairnessPolicy>,
}
impl Policy {
    pub fn new(cpu_percent: u8, address_space_mib: u64) -> Result<Self> {
        let policy = Self {
            version: 1,
            cpu_percent,
            address_space_mib,
            fairness: None,
        };
        policy.validate()?;
        Ok(policy)
    }
    /// Attach validated cross-room fairness and common-pool floor bounds.
    pub fn with_fairness(mut self, fairness: FairnessPolicy) -> Result<Self> {
        self.fairness = Some(fairness);
        self.validate()?;
        Ok(self)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 1 && (1..=100).contains(&self.cpu_percent),
            "Invalid shared CPU target cap"
        );
        ensure!(
            (1..=MAX_ADDRESS_SPACE_MIB).contains(&self.address_space_mib),
            "Invalid shared address-space cap"
        );
        if let Some(fairness) = &self.fairness {
            fairness.validate(self)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub directory: PathBuf,
    pub policy: Policy,
}
impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let path = linux::absolute(path)?;
            let raw = linux::read_config(&path)?;
            ensure!(
                raw.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{'),
                "Device budget config must be a JSON object"
            );
            let shape: serde_json::Value = serde_json::from_slice(&raw)?;
            ensure!(
                shape["policy"].is_object(),
                "Device budget policy must be a JSON object"
            );
            if let Some(fairness) = shape["policy"].get("fairness") {
                ensure!(
                    fairness.is_null() || fairness.is_object(),
                    "Device budget fairness policy must be a JSON object"
                );
            }
            let mut config: Self = serde_json::from_slice(&raw)?;
            config.policy.validate()?;
            if !config.directory.is_absolute() {
                config.directory = path
                    .parent()
                    .context("Device budget config parent required")?
                    .join(&config.directory);
            }
            config.directory = linux::absolute(&config.directory)?;
            Ok(config)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            Err(UnsupportedDeviceBudget.into())
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct PartitionUsage {
    pub reserved_jobs: usize,
    pub reserved_cpu_percent: u16,
    pub reserved_address_space_mib: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Snapshot {
    pub policy: Policy,
    pub reserved_jobs: usize,
    pub reserved_cpu_percent: u16,
    pub reserved_address_space_mib: u64,
    pub unresolved_spawns: usize,
    pub accounting_scope: &'static str,
    pub hard_cpu_quota: bool,
    pub rss_limit: bool,
    pub revision: Digest,
    #[serde(skip_serializing_if = "is_false")]
    pub draining: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub common_pool: Option<PartitionUsage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interest_rooms: Option<PartitionUsage>,
}

#[cfg(any(target_os = "linux", test))]
fn check_selected_revision(
    observed_policy: &Policy,
    observed_revision: &Digest,
    selected_policy: &Policy,
    selected_revision: &Digest,
) -> Result<()> {
    ensure!(observed_policy == selected_policy, PolicyConflict);
    ensure!(observed_revision == selected_revision, StaleBudgetRevision);
    Ok(())
}

#[cfg(target_os = "linux")]
pub use linux::{
    acquire, acquire_at_revision, acquire_at_revision_with_class, acquire_with_class, begin_drain,
    clear_drain, is_draining, reclaim_stalled_spawns, view, Lease,
};

#[cfg(not(target_os = "linux"))]
pub struct Lease;
#[cfg(not(target_os = "linux"))]
impl Lease {
    pub fn prepare_spawn(&mut self) -> Result<()> {
        Err(UnsupportedDeviceBudget.into())
    }
    pub fn bind_child(&mut self, _pid: u32) -> Result<()> {
        Err(UnsupportedDeviceBudget.into())
    }
    pub fn mark_child_reaped(&mut self) -> Result<()> {
        Err(UnsupportedDeviceBudget.into())
    }
    pub fn release_without_child(&mut self) -> Result<()> {
        Err(UnsupportedDeviceBudget.into())
    }
}
#[cfg(not(target_os = "linux"))]
pub fn acquire(
    _directory: &Path,
    _policy: &Policy,
    _job: &Digest,
    _cpu_percent: u8,
    _address_space_mib: u64,
) -> Result<Lease> {
    Err(UnsupportedDeviceBudget.into())
}
#[cfg(not(target_os = "linux"))]
pub fn acquire_with_class(
    _directory: &Path,
    _policy: &Policy,
    _job: &Digest,
    _cpu_percent: u8,
    _address_space_mib: u64,
    _budget_class: &BudgetClass,
) -> Result<Lease> {
    Err(UnsupportedDeviceBudget.into())
}
/// Acquire a reservation only if the existing budget still matches the selected revision.
#[cfg(not(target_os = "linux"))]
pub fn acquire_at_revision(
    _directory: &Path,
    _policy: &Policy,
    _expected_revision: &Digest,
    _job: &Digest,
    _cpu_percent: u8,
    _address_space_mib: u64,
) -> Result<Lease> {
    Err(UnsupportedDeviceBudget.into())
}
#[cfg(not(target_os = "linux"))]
pub fn acquire_at_revision_with_class(
    _directory: &Path,
    _policy: &Policy,
    _expected_revision: &Digest,
    _job: &Digest,
    _cpu_percent: u8,
    _address_space_mib: u64,
    _budget_class: &BudgetClass,
) -> Result<Lease> {
    Err(UnsupportedDeviceBudget.into())
}
#[cfg(not(target_os = "linux"))]
pub fn reclaim_stalled_spawns(_directory: &Path) -> Result<usize> {
    Err(UnsupportedDeviceBudget.into())
}
#[cfg(not(target_os = "linux"))]
pub fn begin_drain(_directory: &Path) -> Result<Snapshot> {
    Err(UnsupportedDeviceBudget.into())
}
#[cfg(not(target_os = "linux"))]
pub fn clear_drain(_directory: &Path) -> Result<Snapshot> {
    Err(UnsupportedDeviceBudget.into())
}
#[cfg(not(target_os = "linux"))]
pub fn is_draining(_directory: &Path) -> Result<bool> {
    Err(UnsupportedDeviceBudget.into())
}

#[cfg(not(target_os = "linux"))]
pub fn view(_directory: &Path) -> Result<Snapshot> {
    Err(UnsupportedDeviceBudget.into())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        collections::{BTreeMap, BTreeSet},
        ffi::CString,
        fs::{self, File, OpenOptions},
        io::{Read, Write},
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        },
        path::Component,
        time::{Duration, Instant},
    };

    const LOCK: &str = "budget.lock";
    const RECORD: &str = "reservations.json";

    #[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct ProcessIdentity {
        pid: u32,
        start_ticks: u64,
    }
    struct Process {
        identity: ProcessIdentity,
        parent: u32,
    }
    #[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    enum Phase {
        Reserved,
        Spawning,
        Bound,
    }
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Entry {
        job: Digest,
        token: Digest,
        owner: ProcessIdentity,
        child: Option<ProcessIdentity>,
        phase: Phase,
        cpu_percent: u8,
        address_space_mib: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        budget_class: Option<BudgetClass>,
    }
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Record {
        version: u8,
        boot_id: String,
        policy: Policy,
        #[serde(default, skip_serializing_if = "is_false")]
        draining: bool,
        entries: Vec<Entry>,
    }
    struct PartitionStats<'a> {
        total_cpu: u16,
        total_memory: u64,
        common_pool_cpu: u16,
        common_pool_memory: u64,
        common_pool_jobs: usize,
        interest_cpu: u16,
        interest_memory: u64,
        interest_jobs: usize,
        per_room: BTreeMap<&'a str, (u16, u64, usize)>,
        unattributed: (u16, u64, usize),
        has_attributed: bool,
    }
    fn partition_stats(entries: &[Entry]) -> Result<PartitionStats<'_>> {
        let mut total_cpu = 0u16;
        let mut total_memory = 0u64;
        let mut common_pool_cpu = 0u16;
        let mut common_pool_memory = 0u64;
        let mut common_pool_jobs = 0usize;
        let mut interest_cpu = 0u16;
        let mut interest_memory = 0u64;
        let mut interest_jobs = 0usize;
        let mut per_room: BTreeMap<&str, (u16, u64, usize)> = BTreeMap::new();
        let mut unattributed = (0u16, 0u64, 0usize);
        let mut has_attributed = false;
        for entry in entries {
            let entry_cpu = u16::from(entry.cpu_percent);
            total_cpu = total_cpu
                .checked_add(entry_cpu)
                .context("Device CPU accounting overflow")?;
            total_memory = total_memory
                .checked_add(entry.address_space_mib)
                .context("Device address-space accounting overflow")?;
            match &entry.budget_class {
                Some(BudgetClass::CommonPoolFloor) => {
                    has_attributed = true;
                    common_pool_cpu = common_pool_cpu
                        .checked_add(entry_cpu)
                        .context("Common-pool CPU accounting overflow")?;
                    common_pool_memory = common_pool_memory
                        .checked_add(entry.address_space_mib)
                        .context("Common-pool address-space accounting overflow")?;
                    common_pool_jobs += 1;
                }
                Some(BudgetClass::InterestRoom { room_id }) => {
                    has_attributed = true;
                    interest_cpu = interest_cpu
                        .checked_add(entry_cpu)
                        .context("Interest-room CPU accounting overflow")?;
                    interest_memory = interest_memory
                        .checked_add(entry.address_space_mib)
                        .context("Interest-room address-space accounting overflow")?;
                    interest_jobs += 1;
                    let bucket = per_room.entry(room_id.as_str()).or_insert((0, 0, 0));
                    bucket.0 = bucket
                        .0
                        .checked_add(entry_cpu)
                        .context("Per-room CPU accounting overflow")?;
                    bucket.1 = bucket
                        .1
                        .checked_add(entry.address_space_mib)
                        .context("Per-room address-space accounting overflow")?;
                    bucket.2 += 1;
                }
                None => {
                    interest_cpu = interest_cpu
                        .checked_add(entry_cpu)
                        .context("Interest-room CPU accounting overflow")?;
                    interest_memory = interest_memory
                        .checked_add(entry.address_space_mib)
                        .context("Interest-room address-space accounting overflow")?;
                    interest_jobs += 1;
                    unattributed.0 = unattributed
                        .0
                        .checked_add(entry_cpu)
                        .context("Unattributed CPU accounting overflow")?;
                    unattributed.1 = unattributed
                        .1
                        .checked_add(entry.address_space_mib)
                        .context("Unattributed address-space accounting overflow")?;
                    unattributed.2 += 1;
                }
            }
        }
        Ok(PartitionStats {
            total_cpu,
            total_memory,
            common_pool_cpu,
            common_pool_memory,
            common_pool_jobs,
            interest_cpu,
            interest_memory,
            interest_jobs,
            per_room,
            unattributed,
            has_attributed,
        })
    }
    fn check_fairness_admission(
        policy: &Policy,
        fairness: &FairnessPolicy,
        stats: &PartitionStats<'_>,
        total_jobs: usize,
        cpu_percent: u8,
        address_space_mib: u64,
        budget_class: Option<&BudgetClass>,
    ) -> Result<()> {
        if matches!(budget_class, Some(BudgetClass::CommonPoolFloor)) {
            return Ok(());
        }
        let unfilled_floor_cpu =
            u16::from(fairness.common_pool_floor_cpu_percent).saturating_sub(stats.common_pool_cpu);
        let unfilled_floor_memory = fairness
            .common_pool_floor_address_space_mib
            .saturating_sub(stats.common_pool_memory);
        let unfilled_floor_jobs = fairness
            .common_pool_floor_jobs
            .saturating_sub(stats.common_pool_jobs);

        let floor_cpu_ok = stats
            .total_cpu
            .checked_add(u16::from(cpu_percent))
            .and_then(|total| total.checked_add(unfilled_floor_cpu))
            .is_some_and(|total| total <= u16::from(policy.cpu_percent));
        if !floor_cpu_ok {
            if u16::from(cpu_percent) + u16::from(fairness.common_pool_floor_cpu_percent)
                > u16::from(policy.cpu_percent)
            {
                return Err(anyhow::Error::new(CommonPoolFloorReserved).context(BudgetExceeded));
            }
            return Err(anyhow::Error::new(BudgetCapacityUnavailable)
                .context(CommonPoolFloorReserved)
                .context(BudgetExceeded));
        }

        let floor_memory_ok = stats
            .total_memory
            .checked_add(address_space_mib)
            .and_then(|total| total.checked_add(unfilled_floor_memory))
            .is_some_and(|total| total <= policy.address_space_mib);
        if !floor_memory_ok {
            if address_space_mib
                .checked_add(fairness.common_pool_floor_address_space_mib)
                .is_none_or(|total| total > policy.address_space_mib)
            {
                return Err(anyhow::Error::new(CommonPoolFloorReserved).context(BudgetExceeded));
            }
            return Err(anyhow::Error::new(BudgetCapacityUnavailable)
                .context(CommonPoolFloorReserved)
                .context(BudgetExceeded));
        }

        if total_jobs + 1 + unfilled_floor_jobs > MAX_RESERVATIONS {
            if 1 + fairness.common_pool_floor_jobs > MAX_RESERVATIONS {
                return Err(anyhow::Error::new(CommonPoolFloorReserved).context(BudgetExceeded));
            }
            return Err(anyhow::Error::new(BudgetCapacityUnavailable)
                .context(CommonPoolFloorReserved)
                .context(BudgetExceeded));
        }

        let (room_cpu, room_memory, room_jobs) = match budget_class {
            Some(BudgetClass::InterestRoom { room_id }) => stats
                .per_room
                .get(room_id.as_str())
                .copied()
                .unwrap_or((0, 0, 0)),
            None => stats.unattributed,
            Some(BudgetClass::CommonPoolFloor) => unreachable!(),
        };

        if room_cpu + u16::from(cpu_percent) > u16::from(fairness.max_interest_room_cpu_percent) {
            if cpu_percent > fairness.max_interest_room_cpu_percent {
                return Err(anyhow::Error::new(RoomFairnessExceeded).context(BudgetExceeded));
            }
            return Err(anyhow::Error::new(BudgetCapacityUnavailable)
                .context(RoomFairnessExceeded)
                .context(BudgetExceeded));
        }
        if room_memory
            .checked_add(address_space_mib)
            .is_none_or(|total| total > fairness.max_interest_room_address_space_mib)
        {
            if address_space_mib > fairness.max_interest_room_address_space_mib {
                return Err(anyhow::Error::new(RoomFairnessExceeded).context(BudgetExceeded));
            }
            return Err(anyhow::Error::new(BudgetCapacityUnavailable)
                .context(RoomFairnessExceeded)
                .context(BudgetExceeded));
        }
        if let Some(max_jobs) = fairness.max_interest_room_jobs {
            if room_jobs + 1 > max_jobs {
                if max_jobs == 0 {
                    return Err(anyhow::Error::new(RoomFairnessExceeded).context(BudgetExceeded));
                }
                return Err(anyhow::Error::new(BudgetCapacityUnavailable)
                    .context(RoomFairnessExceeded)
                    .context(BudgetExceeded));
            }
        }
        Ok(())
    }
    impl Record {
        fn validate(&self) -> Result<()> {
            ensure!(
                self.version == 1 && valid_boot_id(&self.boot_id),
                "Invalid device budget record scope"
            );
            self.policy.validate()?;
            ensure!(
                self.entries.len() <= MAX_RESERVATIONS,
                "Too many device reservations"
            );
            let mut jobs = BTreeSet::new();
            let mut tokens = BTreeSet::new();
            let mut children = BTreeSet::new();
            for entry in &self.entries {
                ensure!(
                    jobs.insert(&entry.job) && tokens.insert(&entry.token),
                    "Duplicate device reservation identity"
                );
                ensure!(
                    entry.owner.pid > 0
                        && entry.owner.pid <= i32::MAX as u32
                        && entry.owner.start_ticks > 0
                        && entry.child.as_ref().is_none_or(|child| child.pid > 0
                            && child.pid <= i32::MAX as u32
                            && child.start_ticks > 0
                            && child.pid != entry.owner.pid),
                    "Invalid reservation process identity"
                );
                ensure!(
                    (entry.phase == Phase::Bound) == entry.child.is_some(),
                    "Invalid reservation child phase"
                );
                if let Some(child) = &entry.child {
                    ensure!(
                        children.insert((child.pid, child.start_ticks)),
                        "Owned child is bound to more than one device reservation"
                    );
                }
                ensure!(
                    (1..=100).contains(&entry.cpu_percent)
                        && (1..=MAX_ADDRESS_SPACE_MIB).contains(&entry.address_space_mib),
                    "Invalid device reservation budget"
                );
                if let Some(class) = &entry.budget_class {
                    class.validate()?;
                }
            }
            let stats = partition_stats(&self.entries)?;
            ensure!(
                stats.total_cpu <= u16::from(self.policy.cpu_percent)
                    && stats.total_memory <= self.policy.address_space_mib,
                "Retained reservations exceed the configured cap"
            );
            if let Some(fairness) = &self.policy.fairness {
                let unfilled_floor_cpu = u16::from(fairness.common_pool_floor_cpu_percent)
                    .saturating_sub(stats.common_pool_cpu);
                let unfilled_floor_memory = fairness
                    .common_pool_floor_address_space_mib
                    .saturating_sub(stats.common_pool_memory);
                let unfilled_floor_jobs = fairness
                    .common_pool_floor_jobs
                    .saturating_sub(stats.common_pool_jobs);
                ensure!(
                    stats
                        .total_cpu
                        .checked_add(unfilled_floor_cpu)
                        .is_some_and(|total| total <= u16::from(self.policy.cpu_percent))
                        && stats
                            .total_memory
                            .checked_add(unfilled_floor_memory)
                            .is_some_and(|total| total <= self.policy.address_space_mib)
                        && self.entries.len() + unfilled_floor_jobs <= MAX_RESERVATIONS,
                    "Retained reservations violate common-pool floor"
                );
                for (room_cpu, room_memory, room_jobs) in stats
                    .per_room
                    .values()
                    .copied()
                    .chain((stats.unattributed.2 > 0).then_some(stats.unattributed))
                {
                    ensure!(
                        room_cpu <= u16::from(fairness.max_interest_room_cpu_percent)
                            && room_memory <= fairness.max_interest_room_address_space_mib
                            && fairness
                                .max_interest_room_jobs
                                .is_none_or(|max_jobs| room_jobs <= max_jobs),
                        "Retained reservations exceed per-room fairness ceiling"
                    );
                }
            }
            Ok(())
        }
        fn prune(&mut self) -> Result<bool> {
            self.prune_entries(false).map(|(changed, _)| changed)
        }
        fn prune_entries(&mut self, reclaim_dead_spawning: bool) -> Result<(bool, usize)> {
            let boot = boot_id()?;
            if self.boot_id != boot {
                let reclaimed_spawning = self
                    .entries
                    .iter()
                    .filter(|entry| entry.phase == Phase::Spawning)
                    .count();
                self.boot_id = boot;
                self.entries.clear();
                return Ok((true, reclaimed_spawning));
            }
            let previous = self.entries.len();
            let mut reclaimed_spawning = 0usize;
            let mut keep = Vec::with_capacity(previous);
            for entry in self.entries.drain(..) {
                let owner_alive = alive(&entry.owner)?;
                let child_alive = entry
                    .child
                    .as_ref()
                    .map(alive)
                    .transpose()?
                    .unwrap_or(false);
                match entry.phase {
                    Phase::Spawning => {
                        // Without a durable child identity, an interrupted spawn cannot
                        // be proved gone in automatic view/acquire pruning merely because
                        // its owner PID disappeared. Explicit owner-death recovery reclaims
                        // only when the recorded owner on this boot is confirmed dead.
                        if owner_alive || child_alive || !reclaim_dead_spawning {
                            keep.push(entry);
                        } else {
                            reclaimed_spawning += 1;
                        }
                    }
                    Phase::Reserved | Phase::Bound => {
                        if owner_alive || child_alive {
                            keep.push(entry);
                        }
                    }
                }
            }
            self.entries = keep;
            Ok((previous != self.entries.len(), reclaimed_spawning))
        }
        fn revision(&self) -> Result<Digest> {
            Ok(Digest::hash(serde_json::to_vec(self)?))
        }
        fn snapshot(&self) -> Result<Snapshot> {
            let stats = partition_stats(&self.entries)?;
            let show_partitions = self.policy.fairness.is_some() || stats.has_attributed;
            Ok(Snapshot {
                policy: self.policy.clone(),
                reserved_jobs: self.entries.len(),
                reserved_cpu_percent: stats.total_cpu,
                reserved_address_space_mib: stats.total_memory,
                unresolved_spawns: self
                    .entries
                    .iter()
                    .filter(|entry| entry.phase == Phase::Spawning)
                    .count(),
                accounting_scope: "cooperative_local_process_reservations",
                hard_cpu_quota: false,
                rss_limit: false,
                revision: self.revision()?,
                draining: self.draining,
                common_pool: show_partitions.then_some(PartitionUsage {
                    reserved_jobs: stats.common_pool_jobs,
                    reserved_cpu_percent: stats.common_pool_cpu,
                    reserved_address_space_mib: stats.common_pool_memory,
                }),
                interest_rooms: show_partitions.then_some(PartitionUsage {
                    reserved_jobs: stats.interest_jobs,
                    reserved_cpu_percent: stats.interest_cpu,
                    reserved_address_space_mib: stats.interest_memory,
                }),
            })
        }
    }
    fn valid_boot_id(id: &str) -> bool {
        id.len() == 36
            && id.bytes().enumerate().all(|(index, byte)| {
                if [8, 13, 18, 23].contains(&index) {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                }
            })
    }
    fn boot_id() -> Result<String> {
        let raw = fs::read("/proc/sys/kernel/random/boot_id")?;
        ensure!(raw.len() <= 64, "Invalid Linux boot identity");
        let id = std::str::from_utf8(&raw)?.trim().to_owned();
        ensure!(valid_boot_id(&id), "Invalid Linux boot identity");
        Ok(id)
    }
    fn process(pid: u32) -> Result<Option<Process>> {
        ensure!(pid > 0 && pid <= i32::MAX as u32, "Invalid process PID");
        let directory = PathBuf::from(format!("/proc/{pid}"));
        let metadata = match fs::metadata(&directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        // A process owned by another user cannot be the persisted same-UID
        // identity. No kill(pid, 0) or PID-only liveness decision is used.
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Ok(None);
        }
        let raw = match fs::read(directory.join("stat")) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        ensure!(
            raw.len() <= 16 * 1024,
            "Linux process identity exceeds its bound"
        );
        let text = std::str::from_utf8(&raw)?;
        ensure!(
            text.starts_with(&format!("{pid} (")),
            "Unexpected Linux process identity"
        );
        let end = text
            .rfind(')')
            .context("Malformed Linux process identity")?;
        let fields = text[end + 1..].split_whitespace().collect::<Vec<_>>();
        ensure!(fields.len() >= 20, "Incomplete Linux process identity");
        let parent = fields[1].parse::<u32>()?;
        let start_ticks = fields[19].parse::<u64>()?;
        ensure!(start_ticks > 0, "Invalid Linux process start identity");
        Ok(Some(Process {
            identity: ProcessIdentity { pid, start_ticks },
            parent,
        }))
    }
    fn current() -> Result<ProcessIdentity> {
        Ok(process(std::process::id())?
            .context("Current Linux process identity unavailable")?
            .identity)
    }
    fn alive(identity: &ProcessIdentity) -> Result<bool> {
        Ok(process(identity.pid)?.is_some_and(|process| process.identity == *identity))
    }

    pub(super) fn absolute(path: &Path) -> Result<PathBuf> {
        let raw = path.to_str().context("Device budget path must be UTF-8")?;
        ensure!(
            raw.len() <= 4096 && !raw.split('/').any(|part| matches!(part, "." | "..")),
            "Device budget path must be bounded without dot aliases"
        );
        let path = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()?.join(path)
        };
        ensure!(
            path.components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
            "Invalid device budget path"
        );
        Ok(path)
    }
    fn walk(path: &Path, absent_leaf: bool) -> Result<()> {
        let mut walked = PathBuf::new();
        for component in path.components() {
            walked.push(component);
            let metadata = match fs::symlink_metadata(&walked) {
                Ok(metadata) => metadata,
                Err(error)
                    if absent_leaf
                        && walked == path
                        && error.kind() == std::io::ErrorKind::NotFound =>
                {
                    return Ok(())
                }
                Err(error) => return Err(error.into()),
            };
            ensure!(
                !metadata.file_type().is_symlink() && metadata.is_dir(),
                "Device budget directories must not contain symlinks"
            );
        }
        Ok(())
    }
    fn private_file(file: &File) -> Result<()> {
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o600
                && metadata.nlink() == 1,
            ProtectedFamilyDenied
        );
        Ok(())
    }
    pub(super) fn read_config(path: &Path) -> Result<Vec<u8>> {
        walk(
            path.parent().context("Device config parent required")?,
            false,
        )?;
        let file = OpenOptions::new()
            .read(true)
            // Reject a FIFO/device before reading without waiting for its peer.
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7022 == 0
                && metadata.nlink() == 1,
            "Device budget config must be owned and not writable by others"
        );
        read(file, MAX_CONFIG_BYTES)
    }
    fn read(mut file: File, bound: usize) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        (&mut file)
            .take((bound + 1) as u64)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= bound, "Device budget data exceeds its bound");
        Ok(bytes)
    }

    // A private actual-boundary marker, never derived from error text or an
    // incoming request. Only directory open/identity observations attach it;
    // ordinary transaction lock contention and record write/sync errors do not.
    #[derive(Debug)]
    struct DirectoryDenied;
    impl fmt::Display for DirectoryDenied {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("Actual device reservation directory unavailable")
        }
    }
    impl Error for DirectoryDenied {}

    // Separately report actual protected-family identity predicates. A record
    // decode/phase error or generic transaction write/sync IO is not this fact.
    #[derive(Debug)]
    struct ProtectedFamilyDenied;
    impl fmt::Display for ProtectedFamilyDenied {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("Actual device reservation protected family differs")
        }
    }
    impl Error for ProtectedFamilyDenied {}

    struct Directory {
        path: PathBuf,
        file: File,
    }
    impl Directory {
        fn open(path: &Path, create: bool) -> Result<(Self, bool)> {
            let path = absolute(path)?;
            walk(&path, create).context(DirectoryDenied)?;
            let present = path.try_exists().context(DirectoryDenied)?;
            let created = if !present {
                ensure!(create, DirectoryDenied);
                let parent = path.parent().context("Device budget parent required")?;
                let metadata = fs::metadata(parent)?;
                ensure!(
                    metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o022 == 0,
                    "Device budget parent must be owned and not writable by others"
                );
                match fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => {
                        File::open(parent)?.sync_all()?;
                        true
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
                    Err(error) => return Err(error.into()),
                }
            } else {
                false
            };
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
                .context(DirectoryDenied)?;
            let directory = Self { path, file };
            directory.check()?;
            Ok((directory, created))
        }
        fn check(&self) -> Result<()> {
            self.check_observed().context(DirectoryDenied)
        }
        fn check_observed(&self) -> Result<()> {
            walk(&self.path, false)?;
            let held = self.file.metadata()?;
            let named = fs::symlink_metadata(&self.path)?;
            ensure!(
                held.is_dir()
                    && held.uid() == unsafe { libc::geteuid() }
                    && held.mode() & 0o7777 == 0o700
                    && held.dev() == named.dev()
                    && held.ino() == named.ino(),
                "Private device budget directory changed"
            );
            Ok(())
        }
        fn open_file(&self, name: &str, flags: i32) -> Result<File> {
            let name = CString::new(name)?;
            let fd = unsafe {
                libc::openat(
                    self.file.as_raw_fd(),
                    name.as_ptr(),
                    // NONBLOCK has no effect on a regular file. It keeps a
                    // substituted FIFO from blocking before private_file.
                    flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let file = unsafe { File::from_raw_fd(fd) };
            private_file(&file)?;
            Ok(file)
        }
        fn names(&self) -> Result<()> {
            for entry in fs::read_dir(format!("/proc/self/fd/{}", self.file.as_raw_fd()))? {
                let name = entry?.file_name();
                ensure!(name == LOCK || name == RECORD, ProtectedFamilyDenied);
            }
            Ok(())
        }
    }
    struct TransactionLock(File);
    impl std::ops::Deref for TransactionLock {
        type Target = File;
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }
    impl Drop for TransactionLock {
        fn drop(&mut self) {
            // flock follows the open-file description across fork. Explicit
            // unlock ends this transaction even if an unrelated forked helper
            // still holds an inherited CLOEXEC descriptor before its exec.
            let _ = self.0.unlock();
        }
    }
    fn transaction_lock(file: File) -> Result<TransactionLock> {
        let started = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(TransactionLock(file)),
                Err(std::fs::TryLockError::WouldBlock) => {
                    let elapsed = started.elapsed();
                    let limit = Duration::from_millis(MAX_LOCK_WAIT_MS);
                    if elapsed >= limit {
                        return Err(BudgetBusy.into());
                    }
                    std::thread::sleep((limit - elapsed).min(Duration::from_millis(1)));
                }
                Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
            }
        }
    }
    struct Guard {
        directory: Directory,
        _lock: TransactionLock,
        record: Record,
        previous: Option<(u64, u64, Digest)>,
    }
    impl Guard {
        fn open(path: &Path, create: Option<&Policy>) -> Result<Self> {
            let (directory, new) = Directory::open(path, create.is_some())?;
            let flags = libc::O_RDWR | if new { libc::O_CREAT | libc::O_EXCL } else { 0 };
            let lock = directory.open_file(LOCK, flags)?;
            ensure!(lock.metadata()?.len() == 0, ProtectedFamilyDenied);
            let lock = transaction_lock(lock)?;
            directory.check()?;
            directory.names()?;
            let (record, previous) =
                if new {
                    (
                        Record {
                            version: 1,
                            boot_id: boot_id()?,
                            policy: create.context("Initial device policy required")?.clone(),
                            draining: false,
                            entries: Vec::new(),
                        },
                        None,
                    )
                } else {
                    let file = directory.open_file(RECORD, libc::O_RDONLY)?;
                    let metadata = file.metadata()?;
                    let bytes = read(file, MAX_RECORD_BYTES)?;
                    ensure!(
                        bytes.first() == Some(&b'{'),
                        "Device budget record must be an object"
                    );
                    let shape: serde_json::Value = serde_json::from_slice(&bytes)?;
                    ensure!(
                        shape["policy"].is_object()
                            && shape["policy"]
                                .get("fairness")
                                .is_none_or(|fairness| fairness.is_null() || fairness.is_object())
                            && shape
                                .get("draining")
                                .is_none_or(serde_json::Value::is_boolean)
                            && shape["entries"].as_array().is_some_and(|entries| entries
                                .iter()
                                .all(|entry| entry.as_object().is_some_and(|entry| entry
                                    .get("owner")
                                    .is_some_and(serde_json::Value::is_object)
                                    && entry.get("child").is_some_and(
                                        |child| child.is_null() || child.is_object()
                                    )
                                    && entry.get("budget_class").is_none_or(|class| {
                                        class.is_null() || class.is_object()
                                    })))),
                        "Device budget records require object identities"
                    );
                    let record: Record = serde_json::from_slice(&bytes)?;
                    (
                        record,
                        Some((metadata.dev(), metadata.ino(), Digest::hash(&bytes))),
                    )
                };
            record.validate()?;
            let mut guard = Self {
                directory,
                _lock: lock,
                record,
                previous,
            };
            if new {
                guard.save()?;
            }
            Ok(guard)
        }
        fn save(&mut self) -> Result<()> {
            self.record.validate()?;
            self.directory.check()?;
            let named_lock = self.directory.open_file(LOCK, libc::O_RDWR)?;
            let held_lock = self._lock.metadata()?;
            let named_lock = named_lock.metadata()?;
            ensure!(
                held_lock.dev() == named_lock.dev() && held_lock.ino() == named_lock.ino(),
                ProtectedFamilyDenied
            );
            match &self.previous {
                Some((device, inode, fingerprint)) => {
                    let file = self.directory.open_file(RECORD, libc::O_RDONLY)?;
                    let metadata = file.metadata()?;
                    ensure!(
                        metadata.dev() == *device
                            && metadata.ino() == *inode
                            && Digest::hash(read(file, MAX_RECORD_BYTES)?) == *fingerprint,
                        ProtectedFamilyDenied
                    );
                }
                None => ensure!(
                    !self.directory.path.join(RECORD).try_exists()?,
                    ProtectedFamilyDenied
                ),
            }
            let bytes = serde_json::to_vec(&self.record)?;
            ensure!(
                bytes.len() <= MAX_RECORD_BYTES,
                "Device budget record exceeds its bound"
            );
            let mut random = [0; 16];
            getrandom::fill(&mut random).expect("OS randomness unavailable");
            let temporary = format!("pending-{}", Digest::hash(random).as_str());
            let mut file = self
                .directory
                .open_file(&temporary, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
            let from = CString::new(temporary)?;
            let to = CString::new(RECORD)?;
            let result = (|| -> Result<()> {
                file.write_all(&bytes)?;
                file.sync_all()?;
                self.directory.check()?;
                if unsafe {
                    libc::renameat(
                        self.directory.file.as_raw_fd(),
                        from.as_ptr(),
                        self.directory.file.as_raw_fd(),
                        to.as_ptr(),
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
                self.directory.file.sync_all()?;
                let saved = self.directory.open_file(RECORD, libc::O_RDONLY)?;
                let metadata = saved.metadata()?;
                ensure!(
                    Digest::hash(read(saved, MAX_RECORD_BYTES)?) == Digest::hash(&bytes),
                    ProtectedFamilyDenied
                );
                self.previous = Some((metadata.dev(), metadata.ino(), Digest::hash(bytes)));
                Ok(())
            })();
            if result.is_err() {
                unsafe { libc::unlinkat(self.directory.file.as_raw_fd(), from.as_ptr(), 0) };
            }
            result
        }
    }

    #[cfg(test)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum LeaseTestBoundary {
        BeforeOpen,
        BeforeSave,
        AfterAttempt,
    }

    #[cfg(test)]
    type LeaseTestHook = Box<dyn FnMut(LeaseTestBoundary) -> Result<()> + Send>;

    /// The lease must remain owned by the supervisor until its child is reaped.
    pub struct Lease {
        // Keep the actual selected directory alive across transactions. A new
        // byte-identical directory at the same path is not this reservation.
        directory: Directory,
        directory_failed: bool,
        // Owned fixture hooks change actual private test directories only.
        // They supply no denial result or production/global callback.
        #[cfg(test)]
        test_directory_boundary: Option<LeaseTestHook>,
        job: Digest,
        token: Digest,
        owner: ProcessIdentity,
        release_authorized: bool,
        released: bool,
    }
    impl Lease {
        fn check_retained_directory(&mut self, transaction: Option<&Directory>) -> Result<()> {
            // Reobserve the actual held descriptor even after prior failure.
            // Restoring the path cannot heal an observed substitution.
            let checked = (|| {
                self.directory.check()?;
                if let Some(transaction) = transaction {
                    transaction.check()?;
                    let original = self.directory.file.metadata()?;
                    let opened = transaction.file.metadata()?;
                    ensure!(
                        original.dev() == opened.dev() && original.ino() == opened.ino(),
                        "Device transaction differs from the original reservation directory"
                    );
                }
                Ok::<_, anyhow::Error>(())
            })();
            self.directory_failed |= checked.is_err();
            checked?;
            ensure!(
                !self.directory_failed,
                "Original device reservation directory previously failed"
            );
            Ok(())
        }
        fn mutate(&mut self, operation: impl FnOnce(&mut Entry) -> Result<bool>) -> Result<()> {
            #[cfg(test)]
            let mut test_boundary = self.test_directory_boundary.take();
            let before = self.check_retained_directory(None);
            let attempted = (|| {
                before?;
                ensure!(
                    !self.released && current()? == self.owner,
                    "Device reservation owner changed"
                );
                #[cfg(test)]
                if let Some(hook) = test_boundary.as_mut() {
                    hook(LeaseTestBoundary::BeforeOpen)?;
                }
                let mut guard = Guard::open(&self.directory.path, None)?;
                // The reopening transaction must still resolve to this original
                // directory before it can change a phase or release capacity.
                self.check_retained_directory(Some(&guard.directory))?;
                ensure!(
                    guard.record.boot_id == boot_id()?,
                    "Device reservation boot changed"
                );
                let index = guard
                    .record
                    .entries
                    .iter()
                    .position(|entry| {
                        entry.job == self.job
                            && entry.token == self.token
                            && entry.owner == self.owner
                    })
                    .context("Device reservation is no longer retained")?;
                if operation(&mut guard.record.entries[index])? {
                    guard.record.entries.remove(index);
                }
                self.check_retained_directory(Some(&guard.directory))?;
                #[cfg(test)]
                if let Some(hook) = test_boundary.as_mut() {
                    hook(LeaseTestBoundary::BeforeSave)?;
                }
                guard.save()
            })();
            // Retain an actual nested directory/protected-family denial BEFORE
            // any subsequent
            // filesystem observation can see a restored original directory.
            self.directory_failed |= attempted.as_ref().is_err_and(|error| {
                error.is::<DirectoryDenied>() || error.is::<ProtectedFamilyDenied>()
            });
            #[cfg(test)]
            let restored = match test_boundary.as_mut() {
                Some(hook) => hook(LeaseTestBoundary::AfterAttempt),
                None => Ok(()),
            };
            // Cleanup and transaction errors still reobserve retained identity.
            // Ordinary lock contention does not poison a healthy directory.
            let after = self.check_retained_directory(None);
            after?;
            #[cfg(test)]
            restored?;
            attempted
        }
        pub fn prepare_spawn(&mut self) -> Result<()> {
            self.mutate(|entry| {
                ensure!(
                    entry.phase == Phase::Reserved,
                    "Device reservation already prepared"
                );
                entry.phase = Phase::Spawning;
                Ok(false)
            })
        }
        pub fn bind_child(&mut self, pid: u32) -> Result<()> {
            let child = process(pid)?.context("Spawned child identity unavailable")?;
            ensure!(
                child.parent == self.owner.pid && child.identity != self.owner,
                "Device reservation requires this owner's direct child"
            );
            self.mutate(|entry| {
                ensure!(
                    entry.phase == Phase::Spawning,
                    "Prepare device reservation before spawning"
                );
                entry.phase = Phase::Bound;
                entry.child = Some(child.identity);
                Ok(false)
            })
        }
        /// Caller has successfully waited/reaped its child. A still-existing
        /// exact child (including a zombie) prevents early release.
        pub fn mark_child_reaped(&mut self) -> Result<()> {
            let mut authorized = false;
            let result = self.mutate(|entry| {
                ensure!(
                    entry.phase != Phase::Reserved,
                    "Reservation has no attempted child spawn"
                );
                ensure!(
                    entry
                        .child
                        .as_ref()
                        .map(alive)
                        .transpose()?
                        .is_none_or(|alive| !alive),
                    "Child must be reaped before releasing its reservation"
                );
                authorized = true;
                Ok(true)
            });
            self.release_authorized = authorized && !self.directory_failed;
            self.released = result.is_ok();
            result
        }
        /// Caller has proved spawn never produced a child, including a failed
        /// `Command::spawn` whose internal error cleanup completed.
        pub fn release_without_child(&mut self) -> Result<()> {
            let mut authorized = false;
            let result = self.mutate(|entry| {
                ensure!(
                    entry.child.is_none(),
                    "Bound child must be reaped before release"
                );
                authorized = true;
                Ok(true)
            });
            self.release_authorized = authorized && !self.directory_failed;
            self.released = result.is_ok();
            result
        }
    }
    impl Drop for Lease {
        fn drop(&mut self) {
            if self.release_authorized && !self.released {
                let _ = self.mutate(|_| Ok(true));
            }
        }
    }
    pub fn acquire(
        directory: &Path,
        policy: &Policy,
        job: &Digest,
        cpu_percent: u8,
        address_space_mib: u64,
    ) -> Result<Lease> {
        acquire_inner(
            directory,
            policy,
            job,
            cpu_percent,
            address_space_mib,
            None,
            None,
        )
    }

    /// Reserve capacity attributed to a specific common-pool or interest-room partition.
    pub fn acquire_with_class(
        directory: &Path,
        policy: &Policy,
        job: &Digest,
        cpu_percent: u8,
        address_space_mib: u64,
        budget_class: &BudgetClass,
    ) -> Result<Lease> {
        acquire_inner(
            directory,
            policy,
            job,
            cpu_percent,
            address_space_mib,
            None,
            Some(budget_class),
        )
    }

    /// Reserve against the exact existing policy and revision from a selected
    /// snapshot. The comparison and reservation share one transaction lock.
    pub fn acquire_at_revision(
        directory: &Path,
        policy: &Policy,
        expected_revision: &Digest,
        job: &Digest,
        cpu_percent: u8,
        address_space_mib: u64,
    ) -> Result<Lease> {
        acquire_inner(
            directory,
            policy,
            job,
            cpu_percent,
            address_space_mib,
            Some(expected_revision),
            None,
        )
    }

    /// Reserve partition-attributed capacity against an exact selected snapshot revision.
    pub fn acquire_at_revision_with_class(
        directory: &Path,
        policy: &Policy,
        expected_revision: &Digest,
        job: &Digest,
        cpu_percent: u8,
        address_space_mib: u64,
        budget_class: &BudgetClass,
    ) -> Result<Lease> {
        acquire_inner(
            directory,
            policy,
            job,
            cpu_percent,
            address_space_mib,
            Some(expected_revision),
            Some(budget_class),
        )
    }

    fn acquire_inner(
        directory: &Path,
        policy: &Policy,
        job: &Digest,
        cpu_percent: u8,
        address_space_mib: u64,
        expected_revision: Option<&Digest>,
        budget_class: Option<&BudgetClass>,
    ) -> Result<Lease> {
        policy.validate()?;
        if let Some(class) = budget_class {
            class.validate()?;
        }
        ensure!(
            (1..=100).contains(&cpu_percent)
                && (1..=MAX_ADDRESS_SPACE_MIB).contains(&address_space_mib),
            "Invalid requested device reservation"
        );
        let owner = current()?;
        // A selected revision must already belong to an existing budget family.
        let mut guard = Guard::open(directory, expected_revision.is_none().then_some(policy))?;
        guard.record.prune()?;
        if let Some(expected_revision) = expected_revision {
            // A refusal here leaves the in-memory prune unsaved.
            check_selected_revision(
                &guard.record.policy,
                &guard.record.revision()?,
                policy,
                expected_revision,
            )?;
        } else if guard.record.policy != *policy {
            if !guard.record.entries.is_empty() {
                return Err(PolicyConflict.into());
            }
            guard.record.policy = policy.clone();
        }
        if guard.record.draining {
            return Err(anyhow::Error::new(BudgetCapacityUnavailable).context(BudgetDraining));
        }
        ensure!(
            !guard.record.entries.iter().any(|entry| &entry.job == job),
            "Device job is already reserved"
        );
        let stats = partition_stats(&guard.record.entries)?;
        if guard.record.entries.len() >= MAX_RESERVATIONS
            || stats.total_cpu + u16::from(cpu_percent) > u16::from(policy.cpu_percent)
            || stats
                .total_memory
                .checked_add(address_space_mib)
                .is_none_or(|total| total > policy.address_space_mib)
        {
            if cpu_percent > policy.cpu_percent || address_space_mib > policy.address_space_mib {
                return Err(BudgetExceeded.into());
            }
            // Keep the existing public budget error and distinguish a request
            // that would fit after other reservations release their capacity.
            return Err(anyhow::Error::new(BudgetCapacityUnavailable).context(BudgetExceeded));
        }
        if let Some(fairness) = &policy.fairness {
            check_fairness_admission(
                policy,
                fairness,
                &stats,
                guard.record.entries.len(),
                cpu_percent,
                address_space_mib,
                budget_class,
            )?;
        }
        let directory = Directory {
            path: guard.directory.path.clone(),
            file: guard.directory.file.try_clone()?,
        };
        directory.check()?;
        let mut random = [0; 32];
        getrandom::fill(&mut random).expect("OS randomness unavailable");
        let token = Digest::hash(random);
        guard.record.entries.push(Entry {
            job: job.clone(),
            token: token.clone(),
            owner: owner.clone(),
            child: None,
            phase: Phase::Reserved,
            cpu_percent,
            address_space_mib,
            budget_class: budget_class.cloned(),
        });
        guard.save()?;
        directory.check()?;
        Ok(Lease {
            directory,
            directory_failed: false,
            #[cfg(test)]
            test_directory_boundary: None,
            job: job.clone(),
            token,
            owner,
            release_authorized: false,
            released: false,
        })
    }
    pub fn view(directory: &Path) -> Result<Snapshot> {
        let mut guard = Guard::open(directory, None)?;
        if guard.record.prune()? {
            guard.save()?;
        }
        guard.record.snapshot()
    }
    /// Reclaim orphaned `Phase::Spawning` reservations whose recorded owner on the
    /// same or prior boot is confirmed dead via `/proc/<pid>/stat` + `boot_id`.
    /// Never reclaims a reservation whose spawning owner is still alive.
    pub fn reclaim_stalled_spawns(directory: &Path) -> Result<usize> {
        let mut guard = Guard::open(directory, None)?;
        let (changed, reclaimed) = guard.record.prune_entries(true)?;
        if changed {
            guard.save()?;
        }
        Ok(reclaimed)
    }
    fn set_draining(directory: &Path, draining: bool) -> Result<Snapshot> {
        let mut guard = Guard::open(directory, None)?;
        let pruned = guard.record.prune()?;
        if guard.record.draining != draining || pruned {
            guard.record.draining = draining;
            guard.save()?;
        }
        guard.record.snapshot()
    }
    /// Enter stop-new drain across all cooperating rooms sharing `directory`.
    pub fn begin_drain(directory: &Path) -> Result<Snapshot> {
        set_draining(directory, true)
    }
    /// Exit stop-new drain across all cooperating rooms sharing `directory`.
    pub fn clear_drain(directory: &Path) -> Result<Snapshot> {
        set_draining(directory, false)
    }
    /// Check whether the shared budget directory is currently draining.
    pub fn is_draining(directory: &Path) -> Result<bool> {
        Ok(view(directory)?.draining)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn acquire_at_revision_refuses_stale_capacity_review_without_changing_record() -> Result<()>
        {
            let temp = tempfile::tempdir()?;
            let directory = temp.path().join("device");
            let policy = Policy::new(50, 256)?;
            let job = Digest::hash(b"job selected before competing reservation");
            let missing_revision = Digest::hash(b"no budget family");
            assert!(
                acquire_at_revision(&directory, &policy, &missing_revision, &job, 20, 64).is_err()
            );
            assert!(!directory.exists());

            drop(Guard::open(&directory, Some(&policy))?);
            let selected = view(&directory)?;
            let mut competing = acquire(
                &directory,
                &policy,
                &Digest::hash(b"competing reservation"),
                20,
                64,
            )?;
            // A retained spawning slot still consumes capacity; no child starts.
            competing.prepare_spawn()?;
            let current = view(&directory)?;
            let saved = fs::read(directory.join(RECORD))?;
            assert_ne!(current.revision, selected.revision);
            assert_eq!(current.unresolved_spawns, 1);

            let refusal =
                acquire_at_revision(&directory, &policy, &selected.revision, &job, 20, 64)
                    .err()
                    .context("Changed budget must refuse the earlier revision")?;
            assert!(refusal.is::<StaleBudgetRevision>());
            assert_eq!(fs::read(directory.join(RECORD))?, saved);
            assert_eq!(view(&directory)?, current);

            let mut accepted =
                acquire_at_revision(&directory, &policy, &current.revision, &job, 20, 64)?;
            let after = view(&directory)?;
            assert_eq!(after.reserved_jobs, 2);
            assert_eq!(after.reserved_cpu_percent, 40);
            assert_eq!(after.reserved_address_space_mib, 128);
            assert_eq!(after.unresolved_spawns, 1);
            accepted.release_without_child()?;
            competing.release_without_child()?;
            Ok(())
        }

        #[test]
        fn transaction_unlocks_while_a_duplicate_descriptor_is_still_open() -> Result<()> {
            let temp = tempfile::tempdir()?;
            let directory = temp.path().join("device");
            let policy = Policy::new(20, 64)?;
            let guard = Guard::open(&directory, Some(&policy))?;
            // dup shares the same kernel open-file description as an FD
            // inherited across fork. Keep it alive while ending the parent's
            // transaction; this reproduces the lock-retention race without
            // inheriting unrelated locks from parallel tests.
            let duplicate = guard._lock.try_clone()?;
            drop(guard);
            let acquired = acquire(&directory, &policy, &Digest::hash(b"after-fork"), 20, 64);
            drop(duplicate);
            let mut lease = acquired?;
            lease.release_without_child()?;
            assert_eq!(view(&directory)?.reserved_jobs, 0);
            Ok(())
        }

        #[test]
        fn actual_nested_directory_denial_cannot_heal_before_final_lease_guard_or_drop(
        ) -> Result<()> {
            for selected in [LeaseTestBoundary::BeforeOpen, LeaseTestBoundary::BeforeSave] {
                let temp = tempfile::tempdir()?;
                let directory = temp.path().join("device");
                let policy = Policy::new(20, 64)?;
                let mut lease = acquire(
                    &directory,
                    &policy,
                    &Digest::hash(b"nested-directory-fault"),
                    20,
                    64,
                )?;
                let retained = fs::read(directory.join(RECORD))?;
                let preserved = temp.path().join("original-device");
                let replacement = temp.path().join("replacement-device");
                let hook_directory = directory.clone();
                let hook_preserved = preserved.clone();
                let hook_replacement = replacement.clone();
                let hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let hook_hit = hit.clone();
                let mut changed = false;
                lease.test_directory_boundary = Some(Box::new(move |boundary| {
                    if boundary == selected {
                        fs::rename(&hook_directory, &hook_preserved)?;
                        if selected == LeaseTestBoundary::BeforeSave {
                            fs::DirBuilder::new().mode(0o700).create(&hook_directory)?;
                            for name in [LOCK, RECORD] {
                                fs::copy(hook_preserved.join(name), hook_directory.join(name))?;
                            }
                        }
                        changed = true;
                        hook_hit.store(true, std::sync::atomic::Ordering::SeqCst);
                    } else if boundary == LeaseTestBoundary::AfterAttempt && changed {
                        if selected == LeaseTestBoundary::BeforeSave {
                            fs::rename(&hook_directory, &hook_replacement)?;
                        }
                        fs::rename(&hook_preserved, &hook_directory)?;
                    }
                    Ok(())
                }));
                // BeforeOpen fails in Directory::open; BeforeSave fails in
                // Guard::save's own actual Directory::check after authorization.
                assert!(lease.release_without_child().is_err());
                assert!(hit.load(std::sync::atomic::Ordering::SeqCst));
                lease.directory.check()?; // Actual original identity is restored.
                assert!(lease.directory_failed);
                assert!(!lease.release_authorized && !lease.released);
                assert_eq!(fs::read(directory.join(RECORD))?, retained);
                if selected == LeaseTestBoundary::BeforeSave {
                    assert_eq!(fs::read(replacement.join(RECORD))?, retained);
                }
                assert!(lease.prepare_spawn().is_err());
                assert!(lease.release_without_child().is_err());
                drop(lease);
                assert_eq!(fs::read(directory.join(RECORD))?, retained);
                assert_eq!(view(&directory)?.reserved_jobs, 1);
            }
            Ok(())
        }

        #[test]
        fn actual_nested_protected_file_identity_denial_cannot_heal_before_lease_release(
        ) -> Result<()> {
            for selected in [LOCK, RECORD] {
                let temp = tempfile::tempdir()?;
                let directory = temp.path().join("device");
                let policy = Policy::new(20, 64)?;
                let mut lease = acquire(
                    &directory,
                    &policy,
                    &Digest::hash(b"nested-file-fault"),
                    20,
                    64,
                )?;
                let retained = fs::read(directory.join(RECORD))?;
                let preserved = temp.path().join("original-protected-file");
                let replacement = temp.path().join("replacement-protected-file");
                let hook_path = directory.join(selected);
                let hook_preserved = preserved.clone();
                let hook_replacement = replacement.clone();
                let hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let hook_hit = hit.clone();
                let mut changed = false;
                lease.test_directory_boundary = Some(Box::new(move |boundary| {
                    if boundary == LeaseTestBoundary::BeforeSave {
                        fs::rename(&hook_path, &hook_preserved)?;
                        fs::copy(&hook_preserved, &hook_path)?;
                        changed = true;
                        hook_hit.store(true, std::sync::atomic::Ordering::SeqCst);
                    } else if boundary == LeaseTestBoundary::AfterAttempt && changed {
                        fs::rename(&hook_path, &hook_replacement)?;
                        fs::rename(&hook_preserved, &hook_path)?;
                    }
                    Ok(())
                }));
                // Guard::save observes its retained lock/record inode mismatch.
                // The original file is restored before the outer final check.
                assert!(lease.release_without_child().is_err());
                assert!(hit.load(std::sync::atomic::Ordering::SeqCst));
                lease.directory.check()?;
                assert!(lease.directory_failed);
                assert!(!lease.release_authorized && !lease.released);
                assert_eq!(fs::read(directory.join(RECORD))?, retained);
                assert!(lease.release_without_child().is_err());
                drop(lease);
                assert_eq!(fs::read(directory.join(RECORD))?, retained);
                assert_eq!(view(&directory)?.reserved_jobs, 1);
            }
            Ok(())
        }

        #[test]
        fn actual_lease_lock_busy_does_not_become_a_directory_denial() -> Result<()> {
            let temp = tempfile::tempdir()?;
            let directory = temp.path().join("device");
            let policy = Policy::new(20, 64)?;
            let mut lease = acquire(
                &directory,
                &policy,
                &Digest::hash(b"healthy-lock-busy"),
                20,
                64,
            )?;
            let retained = fs::read(directory.join(RECORD))?;
            let held = Guard::open(&directory, None)?;
            let error = lease
                .release_without_child()
                .err()
                .context("Held actual lock must be busy")?;
            assert!(error.is::<BudgetBusy>());
            assert!(!lease.directory_failed);
            assert_eq!(fs::read(directory.join(RECORD))?, retained);
            drop(held);
            lease.release_without_child()?;
            assert_eq!(view(&directory)?.reserved_jobs, 0);
            Ok(())
        }

        #[test]
        fn short_lock_contention_is_retried_before_abandoning_a_reservation() -> Result<()> {
            let temp = tempfile::tempdir()?;
            let directory = temp.path().join("device");
            let policy = Policy::new(20, 64)?;
            drop(Guard::open(&directory, Some(&policy))?);
            let held = File::options()
                .read(true)
                .write(true)
                .open(directory.join(LOCK))?;
            held.try_lock()?;
            let releasing = std::thread::spawn(move || -> Result<()> {
                std::thread::sleep(Duration::from_millis(10));
                held.unlock()?;
                Ok(())
            });
            let acquired = acquire(
                &directory,
                &policy,
                &Digest::hash(b"short-contention"),
                20,
                64,
            );
            releasing.join().unwrap()?;
            let mut lease = acquired?;
            lease.release_without_child()?;
            assert_eq!(view(&directory)?.reserved_jobs, 0);
            Ok(())
        }
    }
}

#[cfg(test)]
mod revision_tests {
    use super::*;

    #[test]
    fn acquire_at_revision_requires_exact_selected_policy_and_revision() -> Result<()> {
        let policy = Policy::new(30, 128)?;
        let different_policy = Policy::new(40, 128)?;
        let revision = Digest::hash(b"one observed revision");
        let different_revision = Digest::hash(b"other observed revision");

        check_selected_revision(&policy, &revision, &policy, &revision)?;
        assert!(
            check_selected_revision(&policy, &different_revision, &policy, &revision)
                .unwrap_err()
                .is::<StaleBudgetRevision>()
        );
        assert!(
            check_selected_revision(&policy, &revision, &different_policy, &revision)
                .unwrap_err()
                .is::<PolicyConflict>()
        );
        Ok(())
    }
}
