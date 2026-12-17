use kairos_rails::capacity::{
    plan_capacity, prospective_quote, research_headroom, CapacityObservation, CapacityPlan,
    EarningQuote, ProjectedEarnings, QuoteLimits,
};

const NOW: u64 = 60_000;

fn observation(eligible: u64, occupied: u64) -> CapacityObservation {
    CapacityObservation {
        start_ms: 0,
        end_ms: NOW,
        eligible_resource_time: eligible,
        occupied_resource_time: occupied,
        further_approved_work_waiting: true,
    }
}

fn limits() -> QuoteLimits {
    QuoteLimits {
        max_observation_age_ms: 1_000,
        bonus_enabled: true,
        remaining_credit_hundredths: u128::MAX,
    }
}

fn quote(eligible: u64, occupied: u64, max_weighted_units: u64) -> EarningQuote {
    prospective_quote(
        observation(eligible, occupied),
        limits(),
        NOW,
        NOW + 60_000,
        max_weighted_units,
    )
    .unwrap()
    .unwrap()
}

#[test]
fn allocation_table_and_capacity_withdrawal() {
    for (offered, demand, previous, assigned, unused, released) in [
        (1_000, 1_000, 0, 950, 50, 0),
        (2_000, 2_000, 950, 1_900, 100, 0),
        (600, 2_000, 1_900, 570, 30, 1_330),
        (600, 240, 570, 240, 360, 330),
        (0, 100, 240, 0, 0, 240),
        (100, 0, 0, 0, 100, 0),
        (19, 100, 0, 19, 0, 0),
        (21, 100, 0, 20, 1, 0),
        (
            u64::MAX,
            u64::MAX,
            0,
            u64::MAX - u64::MAX / 20,
            u64::MAX / 20,
            0,
        ),
    ] {
        assert_eq!(
            plan_capacity(offered, demand, previous),
            CapacityPlan {
                target_assigned: assigned,
                unused,
                assignments_to_release: released,
            }
        );
    }
}

#[test]
fn research_ceiling_counts_within_total_allocation() {
    assert_eq!(research_headroom(2_000, 0, 1_900), 100);
    assert_eq!(research_headroom(2_000, 0, 60), 60);
    assert!(research_headroom(2_000, 0, 60) < 80);
    assert_eq!(research_headroom(2_000, 90, 60), 10);
    assert_eq!(research_headroom(2_000, 100, 600), 0);
    assert_eq!(research_headroom(2_000, 110, 600), 0);
    assert_eq!(research_headroom(2_000, 0, 0), 0);
    assert_eq!(research_headroom(0, 0, 600), 0);
    assert_eq!(research_headroom(19, 0, 600), 0);
    assert_eq!(research_headroom(21, 0, 600), 1);
    assert_eq!(research_headroom(u64::MAX, 0, u64::MAX), u64::MAX / 20);
}

#[test]
fn earning_bonus_table_and_floor_rounding() {
    for (idle, bonus) in [
        (0, 0),
        (5, 0),
        (10, 5),
        (15, 10),
        (20, 15),
        (25, 20),
        (30, 20),
        (35, 20),
        (40, 20),
    ] {
        assert_eq!(quote(100, 100 - idle, 100).bonus_percent(), bonus);
    }
    assert_eq!(quote(13, 11, 100).bonus_percent(), 10);
    assert_eq!(quote(u64::MAX, 0, 100).bonus_percent(), 20);
}

#[test]
fn stale_queue_and_policy_changes_apply_to_future_quotes() {
    let observed = observation(100, 65);
    let original = quote(100, 65, 100);
    assert_eq!(original.quoted_at_ms(), NOW);
    assert_eq!(original.expires_at_ms(), NOW + 60_000);
    assert_eq!(original.max_weighted_units(), 100);
    assert_eq!(original.bonus_percent(), 20);

    let fresh_boundary = prospective_quote(observed, limits(), NOW + 1_000, NOW + 2_000, 100)
        .unwrap()
        .unwrap();
    assert_eq!(fresh_boundary.bonus_percent(), 20);
    let stale = prospective_quote(observed, limits(), NOW + 1_001, NOW + 2_000, 100)
        .unwrap()
        .unwrap();
    assert_eq!(stale.bonus_percent(), 0);

    let no_queue = CapacityObservation {
        further_approved_work_waiting: false,
        ..observed
    };
    let suspended = QuoteLimits {
        bonus_enabled: false,
        ..limits()
    };
    assert_eq!(
        prospective_quote(no_queue, limits(), NOW, NOW + 60_000, 100)
            .unwrap()
            .unwrap()
            .bonus_percent(),
        0
    );
    assert_eq!(
        prospective_quote(observed, suspended, NOW, NOW + 60_000, 100)
            .unwrap()
            .unwrap()
            .bonus_percent(),
        0
    );
    assert_eq!(quote(100, 95, 100).bonus_percent(), 0);
    assert_eq!(
        original.project(100, 100, 0).unwrap(),
        ProjectedEarnings {
            turns: 1,
            remainder_hundredths: 2_000
        }
    );
    assert_eq!(
        quote(100, 80, 100).project(100, 100, 0).unwrap(),
        ProjectedEarnings {
            turns: 1,
            remainder_hundredths: 1_500
        }
    );
}

#[test]
fn invalid_observations_and_zero_or_insufficient_limits() {
    assert!(
        prospective_quote(observation(0, 0), limits(), NOW, NOW + 1, 100)
            .unwrap()
            .is_none()
    );
    assert!(
        prospective_quote(observation(100, 0), limits(), NOW, NOW + 1, 0)
            .unwrap()
            .is_none()
    );
    assert!(prospective_quote(observation(0, 1), limits(), NOW, NOW + 1, 100).is_err());
    assert!(prospective_quote(observation(100, 101), limits(), NOW, NOW + 1, 100).is_err());
    assert!(prospective_quote(observation(100, 0), limits(), NOW - 1, NOW + 1, 100).is_err());
    assert!(prospective_quote(observation(100, 0), limits(), NOW, NOW, 100).is_err());
    let empty_interval = CapacityObservation {
        start_ms: NOW,
        ..observation(100, 0)
    };
    assert!(prospective_quote(empty_interval, limits(), NOW, NOW + 1, 100).is_err());

    for budget in [0, 11_999] {
        let bounded = QuoteLimits {
            remaining_credit_hundredths: budget,
            ..limits()
        };
        assert!(
            prospective_quote(observation(100, 0), bounded, NOW, NOW + 1, 100)
                .unwrap()
                .is_none()
        );
    }
    let bounded = QuoteLimits {
        remaining_credit_hundredths: 12_000,
        ..limits()
    };
    assert_eq!(
        prospective_quote(observation(100, 0), bounded, NOW, NOW + 1, 100)
            .unwrap()
            .unwrap()
            .max_credit_hundredths(),
        12_000
    );

    let base_only = QuoteLimits {
        remaining_credit_hundredths: 10_000,
        bonus_enabled: false,
        ..limits()
    };
    assert_eq!(
        prospective_quote(observation(100, 0), base_only, NOW, NOW + 1, 100)
            .unwrap()
            .unwrap()
            .max_credit_hundredths(),
        10_000
    );

    let exact_freshness = QuoteLimits {
        max_observation_age_ms: 0,
        ..limits()
    };
    assert_eq!(
        prospective_quote(observation(100, 0), exact_freshness, NOW, NOW + 1, 100)
            .unwrap()
            .unwrap()
            .bonus_percent(),
        20
    );
    assert_eq!(
        prospective_quote(observation(100, 0), exact_freshness, NOW + 1, NOW + 2, 100)
            .unwrap()
            .unwrap()
            .bonus_percent(),
        0
    );
}

#[test]
fn fraction_carry_persists_across_rate_changes_and_split_work() {
    let base = quote(100, 100, 100);
    let boosted = quote(100, 80, 100);
    let mut remainder = 75 * 100;
    let mut turns = 0;
    for _ in 0..20 {
        let projected = boosted.project(1, 100, remainder).unwrap();
        turns += projected.turns;
        remainder = projected.remainder_hundredths;
    }
    let combined = boosted.project(20, 100, 75 * 100).unwrap();
    assert_eq!(
        (turns, remainder),
        (combined.turns, combined.remainder_hundredths)
    );
    assert_eq!((turns, remainder), (0, 9_800));
    assert_eq!(
        base.project(2, 100, remainder).unwrap(),
        ProjectedEarnings {
            turns: 1,
            remainder_hundredths: 0
        }
    );
    assert_eq!(
        boosted.project(0, 100, 40).unwrap(),
        ProjectedEarnings {
            turns: 0,
            remainder_hundredths: 40
        }
    );
    assert!(boosted.project(101, 100, 0).is_err());
    assert!(boosted.project(0, 0, 0).is_err());
    assert!(boosted.project(0, 100, 10_000).is_err());

    let large = quote(u64::MAX, 0, u64::MAX);
    assert_eq!(large.max_credit_hundredths(), u128::from(u64::MAX) * 120);
    let projected = large
        .project(u64::MAX, u64::MAX, u128::from(u64::MAX) * 100 - 1)
        .unwrap();
    assert_eq!(projected.turns, 2);
    assert_eq!(
        projected.remainder_hundredths,
        u128::from(u64::MAX) * 20 - 1
    );
}
