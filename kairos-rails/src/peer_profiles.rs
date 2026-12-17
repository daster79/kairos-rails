//! Explicit saved resource budgets, independent of schedules and contribution accounting.
//!
//! Sleep is a profile label; operating-system sleep suspends computation and is
//! neither detected nor controlled here. Selecting a profile never changes Timē.
use crate::peer::Settings;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Day,
    Away,
    Sleep,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub enabled: bool,
    pub cpu_percent: u8,
    pub ram_mib: u64,
    pub storage_mib: u64,
    pub upload_kib_per_sec: u64,
    pub download_kib_per_sec: u64,
}

/// The caller's concrete managed sharing reservation, not a measurement or an
/// earning claim. CPU is a fraction of one CPU; RAM is worker address space.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SharingDemand {
    pub cpu_percent: u8,
    pub address_space_mib: u64,
    pub preserved_storage_bytes: u64,
    pub upload_kib_per_sec: u64,
    pub download_kib_per_sec: u64,
}

/// Zero or paused profiles must never turn into `None` (unpaced) wire limits.
/// An application needs explicit blocked-traffic handling for this decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireAdmission {
    Blocked,
    Limited(crate::peer_bandwidth::Policy),
}
impl Budget {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            enabled: settings.enabled,
            cpu_percent: settings.cpu_percent,
            ram_mib: settings.ram_mib,
            storage_mib: settings.storage_mib,
            upload_kib_per_sec: settings.upload_kib_per_sec,
            download_kib_per_sec: settings.download_kib_per_sec,
        }
    }

    fn with_handle(&self, handle: String) -> Settings {
        Settings {
            handle,
            enabled: self.enabled,
            cpu_percent: self.cpu_percent,
            ram_mib: self.ram_mib,
            storage_mib: self.storage_mib,
            upload_kib_per_sec: self.upload_kib_per_sec,
            download_kib_per_sec: self.download_kib_per_sec,
        }
    }

    /// Reuse Settings' resource bounds without storing a per-profile handle.
    pub fn validate(&self) -> Result<()> {
        self.with_handle("profile".into()).validate()
    }

    /// Check all quantities against the currently selected voluntary caps before
    /// admission. This neither reserves resources nor proves useful sharing;
    /// callers must retain the reservation through actual cleanup and enforce
    /// the selected scope using their worker/storage/wire adapters.
    pub fn check_sharing_demand(&self, demand: &SharingDemand) -> Result<()> {
        self.validate()?;
        ensure!(self.enabled, "Resource sharing is paused");
        ensure!(
            demand.cpu_percent > 0
                || demand.address_space_mib > 0
                || demand.preserved_storage_bytes > 0
                || demand.upload_kib_per_sec > 0
                || demand.download_kib_per_sec > 0,
            "A sharing reservation must request a concrete resource"
        );
        let storage_bytes = self
            .storage_mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow::anyhow!("Selected storage cap overflow"))?;
        ensure!(
            demand.cpu_percent <= self.cpu_percent
                && demand.address_space_mib <= self.ram_mib
                && demand.preserved_storage_bytes <= storage_bytes
                && demand.upload_kib_per_sec <= self.upload_kib_per_sec
                && demand.download_kib_per_sec <= self.download_kib_per_sec,
            "Sharing reservation exceeds a selected CPU, RAM, storage or transfer cap"
        );
        Ok(())
    }

    /// Derive a bounded bidirectional managed-wire admission policy. Explicit
    /// startup limits remain ceilings even when a selected profile asks for more.
    /// A paused/zero direction refuses sharing instead of becoming unlimited.
    pub fn wire_admission(&self, ceiling: &crate::peer_bandwidth::Policy) -> Result<WireAdmission> {
        self.validate()?;
        ceiling.validate()?;
        if !self.enabled || self.upload_kib_per_sec == 0 || self.download_kib_per_sec == 0 {
            return Ok(WireAdmission::Blocked);
        }
        let minimum = |requested: u64, maximum: Option<u64>| {
            maximum.map_or(requested, |cap| requested.min(cap))
        };
        Ok(WireAdmission::Limited(crate::peer_bandwidth::Policy::new(
            Some(minimum(self.upload_kib_per_sec, ceiling.upload_kib_per_sec)),
            Some(minimum(
                self.download_kib_per_sec,
                ceiling.download_kib_per_sec,
            )),
        )?))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Modes {
    day: Budget,
    away: Budget,
    sleep: Budget,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfilesWire {
    version: u8,
    active: Mode,
    modes: Modes,
}

/// Saved profile shape. Deserialization validates its version and every budget.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "ProfilesWire")]
pub struct Profiles {
    version: u8,
    active: Mode,
    modes: Modes,
}
impl TryFrom<ProfilesWire> for Profiles {
    type Error = anyhow::Error;

    fn try_from(value: ProfilesWire) -> Result<Self> {
        let profiles = Self {
            version: value.version,
            active: value.active,
            modes: value.modes,
        };
        profiles.validate()?;
        Ok(profiles)
    }
}
impl Profiles {
    /// Migrate an explicit existing budget without inventing presets or enabling it.
    pub fn from_settings(settings: &Settings) -> Result<Self> {
        settings.validate()?;
        let budget = Budget::from_settings(settings);
        Ok(Self {
            version: 1,
            active: Mode::Day,
            modes: Modes {
                day: budget.clone(),
                away: budget.clone(),
                sleep: budget,
            },
        })
    }

    pub fn active_mode(&self) -> Mode {
        self.active
    }

    pub fn budget(&self, mode: Mode) -> &Budget {
        match mode {
            Mode::Day => &self.modes.day,
            Mode::Away => &self.modes.away,
            Mode::Sleep => &self.modes.sleep,
        }
    }

    pub fn active_budget(&self) -> &Budget {
        self.budget(self.active)
    }

    /// Editing an inactive profile leaves the selected profile unchanged.
    /// Returns whether the saved budget changed.
    pub fn update_mode(&mut self, mode: Mode, budget: Budget) -> Result<bool> {
        budget.validate()?;
        let existing = match mode {
            Mode::Day => &mut self.modes.day,
            Mode::Away => &mut self.modes.away,
            Mode::Sleep => &mut self.modes.sleep,
        };
        if *existing == budget {
            return Ok(false);
        }
        *existing = budget;
        Ok(true)
    }

    /// Select only in response to an explicit operator action.
    pub fn select(&mut self, mode: Mode) -> Result<bool> {
        self.validate()?;
        if self.active == mode {
            return Ok(false);
        }
        self.active = mode;
        Ok(true)
    }

    /// Keep ordinary settings edits in the current profile only.
    pub fn sync_settings(&mut self, settings: &Settings) -> Result<bool> {
        settings.validate()?;
        self.update_mode(self.active, Budget::from_settings(settings))
    }

    /// Apply the selected budget while retaining the common local profile handle.
    pub fn apply_to(&self, settings: &Settings) -> Settings {
        self.active_budget().with_handle(settings.handle.clone())
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "Unsupported resource profiles version");
        self.modes.day.validate()?;
        self.modes.away.validate()?;
        self.modes.sleep.validate()?;
        Ok(())
    }
}

/// An explicit conversion preview from a share of currently available CPU
/// scheduling capacity into the legacy ONE-CPU duty target. It is not a measured
/// hardware capacity, OS reservation, minimum performance or Timē entitlement.
/// The proposal remains capped at one CPU by the existing runtime/record format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WholeSchedulingCpuChoice {
    pub available_scheduling_cpus: u32,
    pub requested_capacity_percent: u8,
    pub foreground_reserve_percent: u8,
    pub proposed_one_cpu_percent: u8,
    /// Floor-rounded fraction of observed scheduling capacity, in 1/10000.
    pub effective_capacity_basis_points: u16,
    pub clamped_by_existing_single_cpu_ceiling: bool,
    /// A draft only: existing enabled/RAM/storage/transfer fields are retained.
    /// The caller must separately save/select it through ordinary local consent.
    pub proposed_budget: Budget,
}
impl Budget {
    /// `available_scheduling_cpus` comes from the caller's independent host
    /// observation. It is not a member's advertised global swarm capacity. This
    /// method changes no saved profile, worker, reservation, schedule or account.
    pub fn preview_whole_scheduling_cpu_share(
        &self,
        requested_capacity_percent: u8,
        foreground_reserve_percent: u8,
        available_scheduling_cpus: u32,
    ) -> Result<WholeSchedulingCpuChoice> {
        self.validate()?;
        ensure!(
            (1..=65_536).contains(&available_scheduling_cpus),
            "Observed scheduling parallelism is unavailable or exceeds the supported bound"
        );
        ensure!(
            requested_capacity_percent <= 100
                && foreground_reserve_percent <= 100
                && u16::from(requested_capacity_percent) + u16::from(foreground_reserve_percent)
                    <= 100,
            "Requested CPU share overlaps the explicitly reserved foreground capacity"
        );
        let requested_one_cpu_percent =
            u32::from(requested_capacity_percent) * available_scheduling_cpus;
        let proposed_one_cpu_percent = u8::try_from(requested_one_cpu_percent.min(100))?;
        let effective_capacity_basis_points =
            u16::try_from(u32::from(proposed_one_cpu_percent) * 100 / available_scheduling_cpus)?;
        let mut proposed_budget = self.clone();
        proposed_budget.cpu_percent = proposed_one_cpu_percent;
        Ok(WholeSchedulingCpuChoice {
            available_scheduling_cpus,
            requested_capacity_percent,
            foreground_reserve_percent,
            proposed_one_cpu_percent,
            effective_capacity_basis_points,
            clamped_by_existing_single_cpu_ceiling: requested_one_cpu_percent > 100,
            proposed_budget,
        })
    }

    /// Observe Rust's available scheduling parallelism (which may reflect
    /// affinity/container limits) for a local preview. It is not the total
    /// physical-core count, an instantaneous free-CPU sample or foreground load.
    pub fn observe_whole_scheduling_cpu_share(
        &self,
        requested_capacity_percent: u8,
        foreground_reserve_percent: u8,
    ) -> Result<WholeSchedulingCpuChoice> {
        let available = u32::try_from(std::thread::available_parallelism()?.get())?;
        self.preview_whole_scheduling_cpu_share(
            requested_capacity_percent,
            foreground_reserve_percent,
            available,
        )
    }
}
