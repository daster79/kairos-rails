//! Synthetic creator-selected test policies, not recommended production rates.
use kairos_rails::{
    peer_governance::{Digest, PublicKey},
    peer_service_time::{
        ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
        ServiceResourceTime, ServiceTariff, SignedServicePolicy, VerifiedServicePolicy,
        MAX_POLICY_BYTES,
    },
    peer_turns::MAX_VALUE,
    peer_work,
};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};

fn key(byte: u8) -> SigningKey {
    SigningKey::from_slice(&[byte; 32]).unwrap()
}
fn resources(elapsed: u64) -> ServiceResourceTime {
    ServiceResourceTime {
        elapsed_micros: elapsed,
        cpu_micros: 0,
        ram_mib_micros: 0,
        transferred_bytes: 0,
    }
}
fn claims() -> ServicePolicyClaims {
    ServicePolicyClaims {
        version: 1,
        room: "synthetic_service_room".into(),
        issuer: PublicKey::from_signing_key(&key(71)),
        tariffs: vec![ServiceTariff {
            kind: ServiceKind::CitedSearch,
            weights: resources(1),
            weighted_resource_time_per_turn: 1000,
            max_resources: resources(1_000_000),
            max_turns_per_job: 1000,
            ram_basis: RamBasis::ReservedAddressSpaceDuration,
            outcomes: OutcomeRules {
                completed: ChargeBasis::AttestedResourceTime,
                not_started: ChargeBasis::NoCharge,
                canceled_reaped: ChargeBasis::NoCharge,
                failed_reaped: ChargeBasis::AttestedResourceTime,
                uncertain_closed: ChargeBasis::ReservationCeiling,
            },
        }],
        fairness: FairUse {
            max_concurrent_jobs: 1,
            max_jobs_per_window: 1000,
            max_turns_per_window: 1_000_000,
            max_consumed_resources: resources(1_000_000_000),
            max_reservation_lifetime_ms: 1000,
            max_settlement_delay_ms: 60_000,
        },
    }
}
fn verified(claims: ServicePolicyClaims) -> VerifiedServicePolicy {
    let signed = SignedServicePolicy::issue(claims, &key(71)).unwrap();
    signed
        .verify(
            &signed.claims.room,
            &signed.claims.issuer,
            &signed.claims.id().unwrap(),
        )
        .unwrap()
}
fn parsed(value: Value) -> bool {
    SignedServicePolicy::parse_canonical(&serde_json::to_vec(&value).unwrap()).is_ok()
}

#[test]
fn policy_requires_independent_room_issuer_digest_and_authentic_signature() {
    let signed = SignedServicePolicy::issue(claims(), &key(71)).unwrap();
    let pin = signed.claims.id().unwrap();
    let verified = signed
        .verify(&signed.claims.room, &signed.claims.issuer, &pin)
        .unwrap();
    assert_eq!(verified.id(), &pin);
    assert_eq!(verified.envelope(), &signed);
    assert!(signed
        .verify("another_synthetic_room", &signed.claims.issuer, &pin)
        .is_err());
    assert!(signed
        .verify(
            &signed.claims.room,
            &PublicKey::from_signing_key(&key(72)),
            &pin
        )
        .is_err());
    assert!(signed
        .verify(
            &signed.claims.room,
            &signed.claims.issuer,
            &Digest::hash(b"wrong pin")
        )
        .is_err());
    let mut changed = signed.clone();
    changed.claims.tariffs[0].weighted_resource_time_per_turn = 1001;
    assert!(changed
        .verify(
            &changed.claims.room,
            &changed.claims.issuer,
            &changed.claims.id().unwrap()
        )
        .is_err());
    let mut different = claims();
    different.issuer = PublicKey::from_signing_key(&key(72));
    changed.signature = SignedServicePolicy::issue(different, &key(72))
        .unwrap()
        .signature;
    assert!(changed
        .verify(
            &changed.claims.room,
            &changed.claims.issuer,
            &changed.claims.id().unwrap()
        )
        .is_err());
    assert!(SignedServicePolicy::issue(claims(), &key(72)).is_err());
}

#[test]
fn canonical_policy_round_trip_and_four_kib_limit() {
    let signed = SignedServicePolicy::issue(claims(), &key(71)).unwrap();
    let raw = signed.canonical_bytes().unwrap();
    assert!(raw.len() < MAX_POLICY_BYTES);
    assert_eq!(SignedServicePolicy::parse_canonical(&raw).unwrap(), signed);
    let mut padded = raw.clone();
    padded.push(b'\n');
    assert!(SignedServicePolicy::parse_canonical(&padded).is_err());
    assert!(SignedServicePolicy::parse_canonical(&vec![b' '; MAX_POLICY_BYTES + 1]).is_err());
    let duplicate = String::from_utf8(raw.clone()).unwrap().replacen(
        "\"version\":1",
        "\"version\":1,\"version\":1",
        1,
    );
    assert!(SignedServicePolicy::parse_canonical(duplicate.as_bytes()).is_err());
    let altered_order = String::from_utf8(raw).unwrap().replacen(
        "\"version\":1,\"room\":\"synthetic_service_room\"",
        "\"room\":\"synthetic_service_room\",\"version\":1",
        1,
    );
    assert!(SignedServicePolicy::parse_canonical(altered_order.as_bytes()).is_err());
}

#[test]
fn parser_rejects_unknown_null_missing_unsafe_and_object_alias_fields() {
    let original =
        serde_json::to_value(SignedServicePolicy::issue(claims(), &key(71)).unwrap()).unwrap();
    assert!(parsed(original.clone()));
    let mut bad = original.clone();
    bad["extra"] = json!(true);
    assert!(!parsed(bad));
    let mut bad = original.clone();
    bad["claims"]["extra"] = json!(true);
    assert!(!parsed(bad));
    let mut bad = original.clone();
    bad["claims"]["tariffs"][0]["weights"]["extra"] = json!(0);
    assert!(!parsed(bad));
    let mut bad = original.clone();
    bad["claims"]["tariffs"][0]["outcomes"]["completed"] = Value::Null;
    assert!(!parsed(bad));
    let mut bad = original.clone();
    bad["claims"]["tariffs"][0]["weights"]["elapsed_micros"] = json!("1");
    assert!(!parsed(bad));
    let mut bad = original.clone();
    bad["claims"]["tariffs"][0]["weights"]["elapsed_micros"] = json!(1.0);
    assert!(!parsed(bad));
    let mut bad = original.clone();
    bad["claims"]["tariffs"][0]["weights"]["elapsed_micros"] = json!(MAX_VALUE + 1);
    assert!(!parsed(bad));
    let mut bad = original.clone();
    bad["claims"]["tariffs"][0]
        .as_object_mut()
        .unwrap()
        .remove("ram_basis");
    assert!(!parsed(bad));
    let mut bad = original.clone();
    bad["claims"]["fairness"] = Value::Null;
    assert!(!parsed(bad));
    let mut bad = original.clone();
    bad["claims"]["tariffs"][0]["weights"] = json!([1, 0, 0, 0]);
    assert!(!parsed(bad));
    let mut bad = original.clone();
    bad["claims"] = json!([
        1,
        "synthetic_service_room",
        original["claims"]["issuer"],
        original["claims"]["tariffs"],
        original["claims"]["fairness"]
    ]);
    assert!(!parsed(bad));
    let mut bad = original.clone();
    bad["claims"]["tariffs"][0] = json!([
        "cited_search",
        original["claims"]["tariffs"][0]["weights"],
        1000,
        original["claims"]["tariffs"][0]["max_resources"],
        1000,
        "reserved_address_space_duration",
        original["claims"]["tariffs"][0]["outcomes"]
    ]);
    assert!(!parsed(bad));
    let mut bad = original;
    bad["claims"]["tariffs"][0]["kind"] = json!("run_arbitrary_code");
    assert!(!parsed(bad));
}

#[test]
fn time_weight_is_fundamental_and_each_weight_has_explicit_capacity() {
    let mut bad = claims();
    bad.tariffs[0].weights = resources(0);
    assert!(bad.validate().is_err());
    let mut bad = claims();
    bad.tariffs[0].weights = resources(0);
    bad.tariffs[0].weights.transferred_bytes = 1;
    bad.tariffs[0].max_resources.transferred_bytes = 1;
    bad.fairness.max_consumed_resources.transferred_bytes = 1000;
    assert!(bad.validate().is_err());
    let mut bad = claims();
    bad.tariffs[0].weights.cpu_micros = 1;
    assert!(bad.validate().is_err());
    let mut cpu_time = claims();
    cpu_time.tariffs[0].weights = resources(0);
    cpu_time.tariffs[0].weights.cpu_micros = 1;
    cpu_time.tariffs[0].max_resources.cpu_micros = 1000;
    cpu_time.fairness.max_consumed_resources.cpu_micros = 1000;
    assert!(cpu_time.validate().is_ok());
    let mut ram_time = claims();
    ram_time.tariffs[0].weights = resources(0);
    ram_time.tariffs[0].weights.ram_mib_micros = 1;
    ram_time.tariffs[0].max_resources.ram_mib_micros = 1000;
    ram_time.fairness.max_consumed_resources.ram_mib_micros = 1000;
    ram_time.tariffs[0].ram_basis = RamBasis::OccupancyIntegral;
    assert!(ram_time.validate().is_ok());
}

#[test]
fn supported_tariff_list_is_explicit_sorted_unique_and_bounded() {
    let policy = verified(claims());
    assert!(policy.tariff(ServiceKind::VocabularyTrain).is_err());
    assert!(policy
        .quote(ServiceKind::VocabularyTrain, &resources(1), 0)
        .is_err());
    let mut bad = claims();
    bad.tariffs.clear();
    assert!(bad.validate().is_err());
    let mut bad = claims();
    bad.tariffs.push(bad.tariffs[0].clone());
    assert!(bad.validate().is_err());
    let mut both = claims();
    let mut training = both.tariffs[0].clone();
    training.kind = ServiceKind::VocabularyTrain;
    both.tariffs.push(training);
    assert!(both.validate().is_ok());
    both.tariffs.reverse();
    assert!(both.validate().is_err());
}

#[test]
fn explicit_outcomes_cannot_charge_not_started_or_claim_uncertain_measurement() {
    let mut bad = claims();
    bad.tariffs[0].outcomes.not_started = ChargeBasis::AttestedResourceTime;
    assert!(bad.validate().is_err());
    let mut bad = claims();
    bad.tariffs[0].outcomes.uncertain_closed = ChargeBasis::AttestedResourceTime;
    assert!(bad.validate().is_err());
    for index in 0..3 {
        let mut bad = claims();
        match index {
            0 => bad.tariffs[0].outcomes.completed = ChargeBasis::ReservationCeiling,
            1 => bad.tariffs[0].outcomes.canceled_reaped = ChargeBasis::ReservationCeiling,
            _ => bad.tariffs[0].outcomes.failed_reaped = ChargeBasis::ReservationCeiling,
        }
        assert!(bad.validate().is_err());
    }
    let mut explicit = claims();
    explicit.tariffs[0].outcomes.completed = ChargeBasis::NoCharge;
    explicit.tariffs[0].outcomes.uncertain_closed = ChargeBasis::NoCharge;
    assert!(explicit.validate().is_ok());
}

#[test]
fn configured_envelopes_cannot_expand_compiled_work_limits() {
    for field in 0..4 {
        let mut bad = claims();
        match field {
            0 => bad.tariffs[0].max_resources.elapsed_micros = peer_work::MAX_WALL_MS * 1000 + 1,
            1 => {
                bad.tariffs[0].max_resources.cpu_micros = peer_work::MAX_CPU_SECONDS * 1_000_000 + 1
            }
            2 => {
                bad.tariffs[0].max_resources.ram_mib_micros = peer_work::MAX_ADDRESS_SPACE_MIB
                    * bad.tariffs[0].max_resources.elapsed_micros
                    + 1
            }
            _ => {
                bad.tariffs[0].max_resources.transferred_bytes =
                    (peer_work::MAX_INPUT_BYTES + peer_work::MAX_OUTPUT_BYTES + 1) as u64
            }
        }
        assert!(bad
            .validate()
            .unwrap_err()
            .to_string()
            .contains("compiled work limits"));
    }
}

#[test]
fn version_room_safe_scalars_denominator_and_turn_caps_fail_closed() {
    let mut bad = claims();
    bad.version = 2;
    assert!(bad.validate().is_err());
    let mut bad = claims();
    bad.room = "too short".into();
    assert!(bad.validate().is_err());
    let mut bad = claims();
    bad.tariffs[0].weights.elapsed_micros = MAX_VALUE + 1;
    assert!(bad.validate().is_err());
    let mut bad = claims();
    bad.tariffs[0].weighted_resource_time_per_turn = 0;
    assert!(bad.validate().is_err());
    let mut bad = claims();
    bad.tariffs[0].weighted_resource_time_per_turn = MAX_VALUE + 1;
    assert!(bad.validate().is_err());
    let mut bad = claims();
    bad.tariffs[0].max_turns_per_job = 0;
    assert!(bad.validate().is_err());
    let mut bad = claims();
    bad.tariffs[0].max_turns_per_job = 999;
    assert!(bad.validate().is_err());
}

#[test]
fn fairness_caps_and_time_limits_are_explicit_and_bound_every_tariff() {
    let bad_values: [fn(&mut FairUse); 11] = [
        (|fair| fair.max_concurrent_jobs = 0),
        (|fair| fair.max_concurrent_jobs = 2),
        (|fair| fair.max_jobs_per_window = 0),
        (|fair| fair.max_jobs_per_window = MAX_VALUE + 1),
        (|fair| fair.max_turns_per_window = 999),
        (|fair| fair.max_consumed_resources.elapsed_micros = 999_999),
        (|fair| fair.max_reservation_lifetime_ms = 999),
        (|fair| fair.max_reservation_lifetime_ms = 0),
        (|fair| fair.max_reservation_lifetime_ms = 30_001),
        (|fair| fair.max_settlement_delay_ms = 0),
        (|fair| fair.max_settlement_delay_ms = MAX_VALUE + 1),
    ];
    for mutate in bad_values {
        let mut bad = claims();
        mutate(&mut bad.fairness);
        assert!(bad.validate().is_err());
    }
}

#[test]
fn quote_is_exact_checked_and_rejects_excess_declared_resources() {
    let policy = verified(claims());
    let quote = policy
        .quote(ServiceKind::CitedSearch, &resources(1001), 1001)
        .unwrap();
    assert_eq!(quote.amount, 1);
    assert_eq!(quote.turns_before, 2);
    assert_eq!(quote.turns_after, 3);
    assert_eq!(quote.weighted_resource_time, "1001");
    assert_eq!(quote.accounted_weighted_after, "2002");
    assert!(policy
        .quote(ServiceKind::CitedSearch, &resources(0), 0)
        .is_err());
    assert!(policy
        .quote(ServiceKind::CitedSearch, &resources(1_000_001), 0)
        .is_err());
    let mut undeclared = resources(1);
    undeclared.cpu_micros = 1;
    assert!(policy
        .quote(ServiceKind::CitedSearch, &undeclared, 0)
        .is_err());
    assert!(policy
        .quote(ServiceKind::CitedSearch, &resources(1), u128::MAX)
        .is_err());
    assert!(policy
        .quote(ServiceKind::CitedSearch, &resources(1), 1_000_000_000)
        .is_err());
}

#[test]
fn split_jobs_preserve_usage_and_have_no_per_job_rounding_inflation() {
    let policy = verified(claims());
    let whole = policy
        .quote(ServiceKind::CitedSearch, &resources(10_000), 0)
        .unwrap();
    let mut accounted = 0u128;
    let mut charged = 0u64;
    for _ in 0..10_000 {
        let quote = policy
            .quote(ServiceKind::CitedSearch, &resources(1), accounted)
            .unwrap();
        charged += quote.amount;
        accounted = quote.accounted_weighted_after.parse().unwrap();
    }
    assert_eq!(whole.amount, 10);
    assert_eq!(charged, whole.amount);
    assert_eq!(accounted.to_string(), whole.accounted_weighted_after);
    let zero = policy
        .quote(ServiceKind::CitedSearch, &resources(1), 1)
        .unwrap();
    assert_eq!(zero.amount, 0);
    assert_eq!(zero.accounted_weighted_after, "2");
}

#[test]
fn cpu_ram_and_transfer_weights_use_exact_units_and_wide_decimal_output() {
    let mut configured = claims();
    configured.tariffs[0].weights = ServiceResourceTime {
        elapsed_micros: MAX_VALUE,
        cpu_micros: 2,
        ram_mib_micros: 3,
        transferred_bytes: 4,
    };
    configured.tariffs[0].max_resources.cpu_micros = 10;
    configured.tariffs[0].max_resources.ram_mib_micros = 100;
    configured.tariffs[0].max_resources.transferred_bytes = 100;
    configured.tariffs[0].weighted_resource_time_per_turn = MAX_VALUE;
    configured.tariffs[0].max_turns_per_job = 1_000_001;
    configured.fairness.max_turns_per_window = MAX_VALUE;
    configured.fairness.max_consumed_resources.cpu_micros = 1000;
    configured.fairness.max_consumed_resources.ram_mib_micros = 1000;
    configured.fairness.max_consumed_resources.transferred_bytes = 1000;
    let policy = verified(configured);
    let declared = ServiceResourceTime {
        elapsed_micros: 1_000_000,
        cpu_micros: 2,
        ram_mib_micros: 3,
        transferred_bytes: 4,
    };
    let exact = u128::from(MAX_VALUE) * 1_000_000 + 4 + 9 + 16;
    let quote = policy
        .quote(ServiceKind::CitedSearch, &declared, 0)
        .unwrap();
    assert_eq!(quote.weighted_resource_time, exact.to_string());
    assert_eq!(quote.amount, 1_000_001);
    let json = serde_json::to_value(quote).unwrap();
    assert_eq!(
        json["weighted_resource_time"].as_str().unwrap(),
        exact.to_string()
    );
    assert!(json["accounted_weighted_after"].is_string());
}

#[test]
fn tariff_fractions_are_separate_and_pure_quote_does_not_mutate_policy() {
    let mut configured = claims();
    let mut training = configured.tariffs[0].clone();
    training.kind = ServiceKind::VocabularyTrain;
    training.weighted_resource_time_per_turn = 2000;
    configured.tariffs.push(training);
    let policy = verified(configured);
    let original = policy.envelope().canonical_bytes().unwrap();
    let search = policy
        .quote(ServiceKind::CitedSearch, &resources(1001), 0)
        .unwrap();
    let train = policy
        .quote(ServiceKind::VocabularyTrain, &resources(1001), 0)
        .unwrap();
    assert_eq!(search.amount, 2);
    assert_eq!(train.amount, 1);
    assert_eq!(policy.envelope().canonical_bytes().unwrap(), original);
    assert_eq!(
        policy
            .quote(ServiceKind::CitedSearch, &resources(1001), 0)
            .unwrap(),
        search
    );
}
