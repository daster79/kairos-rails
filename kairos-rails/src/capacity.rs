//! Optional planning and prospective earning arithmetic for compatible pools.
//!
//! The caller supplies voluntary, locally bounded offers, approved demand and
//! completed observations in matching units. These calculations do not match
//! devices, assign work, authenticate observations, issue receipts, reserve a
//! room's credit budget or mutate an account.

use anyhow::{ensure, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityPlan {
    pub target_assigned: u64,
    pub unused: u64,
    pub assignments_to_release: u64,
}

/// Plan one compatible pool for the next interval. Offers are net of local
/// work, safety margins and commitments outside this pool; demand is approved
/// demand that can fit those offers. A reduction takes effect in the new
/// target immediately, including when all offers are withdrawn.
pub fn plan_capacity(offered: u64, approved_demand: u64, previously_assigned: u64) -> CapacityPlan {
    // ceil(95% of offered) equals offered minus floor(5% of offered).
    let target_assigned = approved_demand.min(offered - offered / 20);
    CapacityPlan {
        target_assigned,
        unused: offered - target_assigned,
        assignments_to_release: previously_assigned.saturating_sub(target_assigned),
    }
}

/// Additional research units permitted under the five-percent ceiling and
/// within the room's remaining total allocation. The caller identifies the
/// eligible pool and policy period, counts all research commitments in it and
/// supplies remaining allocation in the same units. Research units consume
/// the total allocation alongside other approved work.
pub fn research_headroom(
    eligible_pool_units: u64,
    committed_research_units: u64,
    remaining_allocation_units: u64,
) -> u64 {
    (eligible_pool_units / 20)
        .saturating_sub(committed_research_units)
        .min(remaining_allocation_units)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityObservation {
    pub start_ms: u64,
    pub end_ms: u64,
    pub eligible_resource_time: u64,
    pub occupied_resource_time: u64,
    pub further_approved_work_waiting: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuoteLimits {
    /// Maximum elapsed time after the observed interval ends.
    pub max_observation_age_ms: u64,
    pub bonus_enabled: bool,
    /// Room's uncommitted new-credit budget, in hundredths of a weighted unit.
    pub remaining_credit_hundredths: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EarningQuote {
    quoted_at_ms: u64,
    expires_at_ms: u64,
    bonus_percent: u8,
    max_weighted_units: u64,
}

/// Quote a bounded quantity of prospective work at a fixed rate. A stale
/// completed observation, a suspended bonus or no further approved work gives
/// the base rate. Return no quote when eligible capacity or the work bound is
/// zero, or the room's remaining credit budget cannot cover the full quote.
/// The caller must reserve the quoted maximum against the room's budget and
/// enforce its agreed interval at acceptance; this helper performs no hold.
pub fn prospective_quote(
    observation: CapacityObservation,
    limits: QuoteLimits,
    quoted_at_ms: u64,
    expires_at_ms: u64,
    max_weighted_units: u64,
) -> Result<Option<EarningQuote>> {
    ensure!(
        observation.start_ms < observation.end_ms && observation.end_ms <= quoted_at_ms,
        "A capacity observation must cover a completed positive interval"
    );
    ensure!(
        observation.occupied_resource_time <= observation.eligible_resource_time,
        "Occupied time exceeds eligible capacity"
    );
    ensure!(
        expires_at_ms > quoted_at_ms,
        "Quote interval must be positive"
    );

    if observation.eligible_resource_time == 0 || max_weighted_units == 0 {
        return Ok(None);
    }

    let fresh = quoted_at_ms - observation.end_ms <= limits.max_observation_age_ms;
    let bonus_percent =
        if fresh && limits.bonus_enabled && observation.further_approved_work_waiting {
            let idle = observation.eligible_resource_time - observation.occupied_resource_time;
            let idle_percent =
                u128::from(idle) * 100 / u128::from(observation.eligible_resource_time);
            idle_percent.saturating_sub(5).min(20) as u8
        } else {
            0
        };
    let quote = EarningQuote {
        quoted_at_ms,
        expires_at_ms,
        bonus_percent,
        max_weighted_units,
    };
    Ok((quote.max_credit_hundredths() <= limits.remaining_credit_hundredths).then_some(quote))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProjectedEarnings {
    pub turns: u128,
    pub remainder_hundredths: u128,
}

impl EarningQuote {
    pub fn quoted_at_ms(&self) -> u64 {
        self.quoted_at_ms
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    pub fn bonus_percent(&self) -> u8 {
        self.bonus_percent
    }

    pub fn max_weighted_units(&self) -> u64 {
        self.max_weighted_units
    }

    pub fn max_credit_hundredths(&self) -> u128 {
        u128::from(self.max_weighted_units) * (100 + u128::from(self.bonus_percent))
    }

    /// Arithmetic preview at the quoted rate, using only the supplied eligible
    /// weighted work. Account callers scale a legacy whole-unit remainder by
    /// 100 once, then pass the returned hundredths unchanged between quotes
    /// with the same divisor. A verified issuer and account still need to
    /// establish actual useful work, enforce limits and settle any credit.
    pub fn project(
        &self,
        eligible_weighted_units: u64,
        weighted_units_per_turn: u64,
        incoming_remainder_hundredths: u128,
    ) -> Result<ProjectedEarnings> {
        ensure!(
            eligible_weighted_units <= self.max_weighted_units,
            "Weighted work exceeds the quote bound"
        );
        ensure!(weighted_units_per_turn > 0, "Turn divisor must be positive");
        let divisor = u128::from(weighted_units_per_turn) * 100;
        ensure!(
            incoming_remainder_hundredths < divisor,
            "Remainder exceeds divisor"
        );
        let credit = u128::from(eligible_weighted_units) * (100 + u128::from(self.bonus_percent));
        let total = incoming_remainder_hundredths + credit;
        Ok(ProjectedEarnings {
            turns: total / divisor,
            remainder_hundredths: total % divisor,
        })
    }
}
