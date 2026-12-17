use anyhow::Result;
use kairos_rails::{
    peer_chronos::{Contribution, Interval, Rates, ResourceTime, Sequence},
    peer_turns::MAX_VALUE,
};

#[test]
fn sequence_rejects_overlap_skips_wrong_carry_and_window_cap_without_mutation() -> Result<()> {
    let mut p = rates();
    p.weights = ResourceTime {
        sharing_ms: 1,
        ..Default::default()
    };
    p.max_credit_per_receipt = 1;
    p.max_credit_per_window = 1;
    let first = Contribution {
        rates: p.id()?,
        interval: Interval {
            sequence: 1,
            start_ms: 0,
            end_ms: 75,
        },
        resources: ResourceTime {
            sharing_ms: 75,
            ..Default::default()
        },
        carry_in: 0,
    };
    let (state, q) = Sequence::default().next(&first, &p, 0, 1000, 75)?;
    assert_eq!((q.amount, state.carry_resource_time), (0, 75));
    let next = Contribution {
        interval: Interval {
            sequence: 2,
            start_ms: 75,
            end_ms: 100,
        },
        resources: ResourceTime {
            sharing_ms: 25,
            ..Default::default()
        },
        carry_in: 75,
        ..first.clone()
    };
    let (full, q) = state.next(&next, &p, 0, 1000, 100)?;
    assert_eq!(q.amount, 1);
    for field in 0..3 {
        let mut bad = next.clone();
        match field {
            0 => bad.interval.sequence = 3,
            1 => {
                bad.interval.start_ms = 74;
                bad.interval.end_ms = 99
            }
            _ => bad.carry_in = 74,
        }
        assert!(state.next(&bad, &p, 0, 1000, 100).is_err());
    }
    let over = Contribution {
        interval: Interval {
            sequence: 3,
            start_ms: 100,
            end_ms: 200,
        },
        resources: ResourceTime {
            sharing_ms: 100,
            ..Default::default()
        },
        carry_in: 0,
        ..first
    };
    assert!(full.next(&over, &p, 0, 1000, 200).is_err());
    assert_eq!(
        (
            full.last_sequence,
            full.window_earned,
            full.window_sharing_ms
        ),
        (2, 1, 100)
    );
    let mut reset = full.clone();
    reset.new_window();
    assert_eq!(
        (
            reset.last_sequence,
            reset.last_end_ms,
            reset.window_earned,
            reset.carry_resource_time
        ),
        (2, 100, 0, 0)
    );
    Ok(())
}

#[test]
fn contributions_bind_exact_duration_rates_and_fractional_input() -> Result<()> {
    let p = rates();
    let mut c = Contribution {
        rates: p.id()?,
        interval: Interval {
            sequence: 1,
            start_ms: 10,
            end_ms: 31,
        },
        resources: ResourceTime {
            sharing_ms: 21,
            ..Default::default()
        },
        carry_in: 79,
    };
    let q = c.quote(&p, 0, 100, 31)?;
    assert_eq!((q.amount, q.carry_out), (1, 0));
    c.interval.end_ms += 1;
    assert!(c.quote(&p, 0, 100, 32).is_err());
    c.interval.end_ms -= 1;
    c.carry_in = 100;
    assert!(c.quote(&p, 0, 100, 31).is_err());
    c.carry_in = 0;
    c.rates = kairos_rails::peer_governance::Digest::hash("untrusted-rates");
    assert!(c.quote(&p, 0, 100, 31).is_err());
    Ok(())
}

#[test]
fn chronos_requires_positive_duration_and_one_current_issuance_window() -> Result<()> {
    let interval = Interval {
        sequence: 1,
        start_ms: 10,
        end_ms: 20,
    };
    interval.validate(0, 100, 20, 10)?;
    for (start, end, issued, sharing) in [
        (11, 100, 20, 10),
        (0, 20, 20, 10),
        (0, 100, 19, 10),
        (0, 100, 20, 9),
        (0, MAX_VALUE + 1, 20, 10),
    ] {
        assert!(interval.validate(start, end, issued, sharing).is_err());
    }
    for sequence in [0, MAX_VALUE + 1] {
        assert!(Interval {
            sequence,
            ..interval.clone()
        }
        .validate(0, 100, 20, 10)
        .is_err());
    }
    assert!(Interval {
        end_ms: 10,
        ..interval
    }
    .validate(0, 100, 20, 0)
    .is_err());
    Ok(())
}

pub fn rates() -> Rates {
    Rates {
        version: 1,
        weights: ResourceTime {
            sharing_ms: 1,
            cpu_ms: 2,
            ram_mib_ms: 3,
            storage_mib_ms: 4,
            served_bytes: 5,
        },
        max_resources: ResourceTime {
            sharing_ms: 10_000,
            cpu_ms: 20_000,
            ram_mib_ms: 100_000,
            storage_mib_ms: 100_000,
            served_bytes: 1_000_000,
        },
        resource_time_per_turn: 100,
        max_credit_per_receipt: 100_000,
        max_credit_per_window: 200_000,
    }
}
#[test]
fn exact_time_and_resource_weights_preserve_subturn_sharing() -> Result<()> {
    let policy = rates();
    let first = ResourceTime {
        sharing_ms: 21,
        cpu_ms: 2,
        ram_mib_ms: 3,
        storage_mib_ms: 4,
        served_bytes: 5,
    };
    let quote = policy.quote(&first, 0)?;
    assert_eq!((quote.amount, quote.carry_out), (0, 75));
    let next = policy.quote(
        &ResourceTime {
            sharing_ms: 25,
            ..ResourceTime::default()
        },
        quote.carry_out,
    )?;
    assert_eq!((next.amount, next.carry_out), (1, 0));
    assert_eq!(quote.weighted_resource_time, "75");
    Ok(())
}
#[test]
fn quotes_require_time_and_reject_invalid_caps_rates_and_carry() -> Result<()> {
    let policy = rates();
    assert!(policy
        .quote(
            &ResourceTime {
                served_bytes: 1,
                ..ResourceTime::default()
            },
            0
        )
        .is_err());
    let mut r = ResourceTime {
        sharing_ms: 1,
        ..ResourceTime::default()
    };
    assert!(policy.quote(&r, 100).is_err());
    r.served_bytes = 1_000_001;
    assert!(policy.quote(&r, 0).is_err());
    for field in 0..5 {
        let mut bad = policy.clone();
        match field {
            0 => bad.version = 2,
            1 => bad.weights = ResourceTime::default(),
            2 => bad.resource_time_per_turn = 0,
            3 => bad.max_credit_per_receipt = 0,
            _ => bad.max_credit_per_window = 1,
        }
        assert!(bad.validate().is_err());
    }
    Ok(())
}
#[test]
fn wide_exact_arithmetic_rejects_credit_overflow_without_rounding() -> Result<()> {
    let mut p = rates();
    p.weights.sharing_ms = MAX_VALUE;
    p.max_resources.sharing_ms = MAX_VALUE;
    p.resource_time_per_turn = MAX_VALUE;
    p.max_credit_per_receipt = MAX_VALUE;
    p.max_credit_per_window = MAX_VALUE;
    let r = ResourceTime {
        sharing_ms: MAX_VALUE,
        ..ResourceTime::default()
    };
    assert_eq!(p.quote(&r, 0)?.amount, MAX_VALUE);
    p.weights.cpu_ms = MAX_VALUE;
    p.max_resources.cpu_ms = MAX_VALUE;
    assert!(p
        .quote(
            &ResourceTime {
                cpu_ms: MAX_VALUE,
                ..r
            },
            0
        )
        .is_err());
    Ok(())
}
#[test]
fn rates_have_strict_fields_and_identity_covers_every_choice() -> Result<()> {
    let p = rates();
    let raw = serde_json::to_string(&p)?;
    let duplicate = raw.replace("\"version\":1", "\"version\":1,\"version\":1");
    assert!(serde_json::from_str::<Rates>(&duplicate).is_err());
    let mut bad = serde_json::to_value(&p)?;
    bad["weights"]["offer_percent"] = serde_json::json!(50);
    assert!(serde_json::from_value::<Rates>(bad).is_err());
    let mut other = p.clone();
    other.weights.cpu_ms += 1;
    assert_ne!(p.id()?, other.id()?);
    other = p.clone();
    other.max_credit_per_window += 1;
    assert_ne!(p.id()?, other.id()?);
    Ok(())
}
