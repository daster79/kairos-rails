//! Regression & security proof suite for the v2 Kairos audit patches
//! (`fix/audit-v2-security` branch). Runs cleanly on Google Colab Linux x86_64.
use anyhow::Result;
use kairos_rails::{
    peer_adaptive_audit::{
        canonical_structured_outputs_equivalent, AdaptiveAuditPolicy, AuditCoordinator,
        AuditVerdict, PeerAuditState, SignedWorkExecutionReceipt, WorkExecutionClaims,
        BPS_DENOMINATOR as AUDIT_BPS, VERSION as AUDIT_VERSION,
    },
    peer_corpus_quarantine::{
        CorpusEndorsementClaims, CorpusOrigin, CorpusQuarantineJournal, CorpusSubmissionClaims,
        MemberTrustProfile, QuarantinePolicy, SignedCorpusEndorsement, SignedCorpusSubmission,
        VERSION as CORPUS_VERSION,
    },
    peer_earning_guards::{
        EarningGuardLedger, EarningGuardPolicy, RelayTransferClaims, SignedRelayTransferReceipt,
        VERSION as EARN_VERSION,
    },
    peer_governance::{Digest, Member, Policy, PublicKey, Quorums, Role},
    peer_prediction_calibration::{
        CalibrationPolicy, ForecastClaims, MarketOpenClaims, MarketOutcome,
        MarketResolutionClaims, PredictionCalibrationJournal, SignedForecast, SignedMarketOpen,
        SignedMarketResolution, VERSION as PRED_VERSION,
    },
    peer_staked_probation::{
        open_entry_pool_lineage, InviteVouchClaims, OpenProbationEnrollmentClaims, ProbationPolicy,
        SignedInviteVouch, SignedOpenProbationEnrollment, StakedProbationJournal,
        VERSION as PROB_VERSION,
    },
};
use p256::ecdsa::SigningKey;
use std::collections::BTreeSet;

fn key(seed: u8) -> SigningKey {
    let mut scalar = [0u8; 32];
    scalar[31] = seed;
    SigningKey::from_slice(&scalar).expect("valid P-256 scalar")
}

#[test]
fn c1_validate_bft_production_rejects_zero_fault_bound_on_multi_governor_rooms() -> Result<()> {
    let keys: Vec<PublicKey> = (1..=5).map(|i| PublicKey::from_signing_key(&key(i))).collect();
    let mut members: Vec<Member> = keys
        .iter()
        .map(|k| Member {
            key: k.clone(),
            roles: vec![Role::Member, Role::Governor],
        })
        .collect();
    members.sort_by(|a, b| a.key.cmp(&b.key));
    // Strict majority (f=0, q=3 on n=5) is blocked by validate_bft_production().
    let weak = Policy {
        members: members.clone(),
        fault_bound: 0,
        quorums: Quorums {
            admission: 3,
            roles: 3,
            owner: 3,
            policy: 3,
            release: 3,
        },
    };
    assert!(weak.validate().is_ok());
    assert!(weak.validate_bft_production().is_err());

    // True BFT (n=5, f=1, q=4) passes strict production validation.
    let strong = Policy {
        members,
        fault_bound: 1,
        quorums: Quorums {
            admission: 4,
            roles: 4,
            owner: 4,
            policy: 4,
            release: 4,
        },
    };
    strong.validate_bft_production()?;
    Ok(())
}

#[test]
fn c3_canonical_structured_equivalence_tolerates_fp_drift_and_rejects_cheats() -> Result<()> {
    // Same semantic answer with different key order, whitespace, and 1e-6 FP drift across CUDA/Metal:
    let cuda = r#"{"unit": "J", "value": 125.000001, "steps": [1.0, 2.5]}"#;
    let metal = r#"{"steps":[1.0000002, 2.4999998],"value":125.0,"unit":"J"}"#;
    assert!(canonical_structured_outputs_equivalent(cuda, metal, 1e-4, 1e-9)?);

    // Wrong numeric value (e.g. factor-of-2 m*v^2 cheat) MUST fail:
    let cheat_val = r#"{"unit": "J", "value": 250.0, "steps": [1.0, 2.5]}"#;
    assert!(!canonical_structured_outputs_equivalent(cuda, cheat_val, 1e-4, 1e-9)?);

    // Wrong unit MUST fail:
    let cheat_unit = r#"{"unit": "N", "value": 125.0, "steps": [1.0, 2.5]}"#;
    assert!(!canonical_structured_outputs_equivalent(cuda, cheat_unit, 1e-4, 1e-9)?);
    Ok(())
}

#[test]
fn c4_reputation_debt_prevents_rmin0_ev_bypass_and_work_gated_escrow_forfeits_unvested_only()
-> Result<()> {
    let genesis = Digest::hash(b"genesis-audit-v2-c4");
    let policy = AdaptiveAuditPolicy {
        version: AUDIT_VERSION,
        room: "kairos-c4-room".into(),
        genesis_id: genesis.clone(),
        base_rate_bps: 500,
        min_floor_bps: 200,
        probation_rate_bps: 2_500,
        clean_rep_gain: 1,
        divergence_rep_slash: 60,
        slash_audit_boost_bps: 5_000,
        clean_boost_decay_bps: 200,
    };
    let mut coord = AuditCoordinator::new(policy)?;
    let kw = key(10);
    let ka = key(11);
    let kt = key(12);
    let pw = PublicKey::from_signing_key(&kw);
    let pa = PublicKey::from_signing_key(&ka);
    let pt = PublicKey::from_signing_key(&kt);

    // Graduated worker starts at R=10 (< S=60). Previously R_min=0 clamping forgave 50 points!
    coord.upsert_peer(PeerAuditState {
        peer: pw.clone(),
        lineage_root: Digest::hash(b"lin-w"),
        reputation: 10,
        graduated: true,
        consecutive_clean_audits: 40,
        verified_jobs: 40,
        slash_count: 0,
        audit_boost_bps: 0,
    })?;
    coord.upsert_peer(PeerAuditState {
        peer: pa.clone(),
        lineage_root: Digest::hash(b"lin-a"),
        reputation: 100,
        graduated: true,
        consecutive_clean_audits: 40,
        verified_jobs: 40,
        slash_count: 0,
        audit_boost_bps: 0,
    })?;
    coord.upsert_peer(PeerAuditState {
        peer: pt.clone(),
        lineage_root: Digest::hash(b"lin-t"),
        reputation: 100,
        graduated: true,
        consecutive_clean_audits: 40,
        verified_jobs: 40,
        slash_count: 0,
        audit_boost_bps: 0,
    })?;
    assert!(coord.is_e1_dispatch_eligible(&pw));

    let inp = Digest::hash(b"job-input-1");
    let bad_out = Digest::hash(b"fake-lazy-output");
    let good_out = Digest::hash(b"honest-output");

    let rw = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: AUDIT_VERSION,
            room: "kairos-c4-room".into(),
            genesis_id: genesis.clone(),
            job_id: "job-audit-001".into(),
            input_sha256: inp.clone(),
            output_sha256: bad_out,
            boundary_hashes: vec![],
            executor: pw.clone(),
            completed_at_ms: 1000,
        },
        &kw,
    )?;
    let ra = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: AUDIT_VERSION,
            room: "kairos-c4-room".into(),
            genesis_id: genesis.clone(),
            job_id: "job-audit-001".into(),
            input_sha256: inp.clone(),
            output_sha256: good_out.clone(),
            boundary_hashes: vec![],
            executor: pa.clone(),
            completed_at_ms: 1001,
        },
        &ka,
    )?;
    let rt = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: AUDIT_VERSION,
            room: "kairos-c4-room".into(),
            genesis_id: genesis.clone(),
            job_id: "job-audit-001".into(),
            input_sha256: inp,
            output_sha256: good_out,
            boundary_hashes: vec![],
            executor: pt.clone(),
            completed_at_ms: 1002,
        },
        &kt,
    )?;

    let epoch_entropy = (0u64..100_000)
        .map(|i| Digest::hash(format!("audit-entropy-{i}").as_bytes()))
        .find(|ent| coord.should_audit_job("job-audit-001", &pw, ent).unwrap_or(false))
        .expect("find selecting epoch entropy");
    let res = coord.resolve_audited_job(&rw, &ra, Some(&rt), 1, &epoch_entropy, 1005)?;
    assert_eq!(res.verdict, AuditVerdict::WorkerSlashed);
    assert_eq!(res.slash_event.as_ref().unwrap().time_confiscated, 0);
    // Unburned 50-point shortfall MUST be carried in reputation_debt!
    assert_eq!(coord.reputation_debt(&pw), 50);
    assert!(!coord.is_e1_dispatch_eligible(&pw));
    assert_eq!(coord.compute_audit_rate_bps(&pw)?, AUDIT_BPS);

    // Snapshot roundtrip preserves reputation_debt!
    let snap = coord.export_snapshot()?;
    let restored = AuditCoordinator::restore_snapshot(
        &snap,
        &snap.snapshot_sha256,
        "kairos-c4-room",
        &genesis,
        coord.audit_seq(),
    )?;
    assert_eq!(restored.reputation_debt(&pw), 50);
    assert!(!restored.is_e1_dispatch_eligible(&pw));

    // Work-gated E1 escrow: settled Timē stays untouched while unvested escrow is forfeited!
    let mut ledger = EarningGuardLedger::new(EarningGuardPolicy::default_for_room(
        "kairos-c4-room",
        genesis,
    ))?;
    ledger.ensure_account(pw.clone())?;
    // Seed 500 settled Timē from honest past work:
    ledger.credit_verified_compute(&pw, 5)?;
    assert_eq!(ledger.account(&pw).unwrap().time_balance, 500);

    // Worker submits 40 unvested jobs inside W=75 window -> 0 vested yet, 4,000 in escrow:
    for _ in 0..40 {
        let (_pending, vested) = ledger.credit_verified_compute_escrowed(&pw, 1, 75)?;
        assert_eq!(vested, 0);
    }
    assert_eq!(ledger.unvested_e1_balance(&pw), 4_000);
    // Caught cheating: forfeit unvested escrow pre-settlement, keeping settled 500 intact!
    let forfeited = ledger.forfeit_unvested_e1_escrow(&pw)?;
    assert_eq!(forfeited, 4_000);
    assert_eq!(ledger.unvested_e1_balance(&pw), 0);
    assert_eq!(ledger.account(&pw).unwrap().time_balance, 500);
    Ok(())
}

#[test]
fn h4_h5_e2_pair_cap_escrow_demurrage_flat_decay_and_brier_guards() -> Result<()> {
    let genesis = Digest::hash(b"genesis-audit-v2-h4-h5");
    let mut ledger = EarningGuardLedger::new(EarningGuardPolicy::default_for_room(
        "kairos-h4h5-room",
        genesis.clone(),
    ))?;
    let k1 = key(21);
    let k2 = key(22);
    let p1 = PublicKey::from_signing_key(&k1);
    let p2 = PublicKey::from_signing_key(&k2);
    ledger.ensure_account(p1.clone())?;
    ledger.ensure_account(p2.clone())?;
    ledger.credit_verified_compute(&p1, 100)?; // 10,000 Timē
    ledger.credit_verified_compute(&p2, 100)?; // 10,000 Timē

    // H4: Per-pair E2 cap throttles OTC volume per epoch:
    let r1 = SignedRelayTransferReceipt::sign_both(
        RelayTransferClaims {
            version: EARN_VERSION,
            room: "kairos-h4h5-room".into(),
            genesis_id: genesis.clone(),
            receipt_id: "rcpt-pair-1".into(),
            relay: p1.clone(),
            receiver: p2.clone(),
            payload_sha256: Digest::hash(b"chunk-1"),
            units: 5,
            completed_at_ms: 1000,
        },
        &k1,
        &k2,
    )?;
    ledger.settle_relay_receipt_capped(&r1, 1, 5)?;
    let r2 = SignedRelayTransferReceipt::sign_both(
        RelayTransferClaims {
            version: EARN_VERSION,
            room: "kairos-h4h5-room".into(),
            genesis_id: genesis.clone(),
            receipt_id: "rcpt-pair-2".into(),
            relay: p1.clone(),
            receiver: p2.clone(),
            payload_sha256: Digest::hash(b"chunk-2"),
            units: 1,
            completed_at_ms: 1001,
        },
        &k1,
        &k2,
    )?;
    assert!(ledger.settle_relay_receipt_capped(&r2, 1, 5).is_err());

    // For exact multiples, a flat rate yields the same total across this split.
    let mut flat_single = EarningGuardLedger::new(EarningGuardPolicy::default_for_room(
        "kairos-flat-1",
        genesis.clone(),
    ))?;
    let kw_big = key(30);
    let pw_big = PublicKey::from_signing_key(&kw_big);
    flat_single.ensure_account(pw_big.clone())?;
    flat_single.credit_verified_compute(&pw_big, 100)?; // 10,000 Timē
    flat_single.escrow_stake(&pw_big, 5_000)?; // Park half in escrowed_time!
    let dec_single = flat_single.apply_flat_sybil_invariant_demurrage()?;
    // 1% of (5,000 liquid + 5,000 escrowed) = 100 Timē with sufficient liquid credit.
    assert_eq!(dec_single.get(&pw_big), Some(&100));

    let mut flat_split = EarningGuardLedger::new(EarningGuardPolicy::default_for_room(
        "kairos-flat-2",
        genesis.clone(),
    ))?;
    for s in 31..41u8 {
        let pk = PublicKey::from_signing_key(&key(s));
        flat_split.ensure_account(pk.clone())?;
        flat_split.credit_verified_compute(&pk, 10)?; // 10 x 1,000 = 10,000 Timē
    }
    let dec_split = flat_split.apply_flat_sybil_invariant_demurrage()?;
    let total_split_tax: u64 = dec_split.values().sum();
    assert_eq!(total_split_tax, 100);

    // H5 + Brier: Infinite market duration (`u64::MAX`) rejected & forecaster cannot resolve!
    let mut pred_pol = CalibrationPolicy::disabled_default("kairos-h4h5-room", genesis.clone());
    pred_pol.enabled = true;
    let mut pred = PredictionCalibrationJournal::new(pred_pol)?;
    let kg1 = key(41);
    let kg2 = key(42);
    let pg1 = PublicKey::from_signing_key(&kg1);
    let pg2 = PublicKey::from_signing_key(&kg2);
    pred.register_forecaster(pg1.clone(), true)?;

    // Reject market open exceeding 365 days:
    let bad_open = MarketOpenClaims {
        version: PRED_VERSION,
        room: "kairos-h4h5-room".into(),
        genesis_id: genesis.clone(),
        market_id: "mkt-eternal".into(),
        question: "Eternal escrow shelter?".into(),
        opener: pg1.clone(),
        opened_at_ms: 1_000,
        close_at_ms: u64::MAX,
    };
    assert!(bad_open.validate().is_err());

    // Valid market where governor `pg1` places a forecast, then attempts to resolve it -> REJECTED!
    let open = SignedMarketOpen::sign(
        MarketOpenClaims {
            version: PRED_VERSION,
            room: "kairos-h4h5-room".into(),
            genesis_id: genesis.clone(),
            market_id: "mkt-coi-001".into(),
            question: "Valid bounded question?".into(),
            opener: pg1.clone(),
            opened_at_ms: 1_000,
            close_at_ms: 10_000,
        },
        &kg1,
    )?;
    pred.open_market(&open, 1_000)?;
    let fc = SignedForecast::sign(
        ForecastClaims {
            version: PRED_VERSION,
            room: "kairos-h4h5-room".into(),
            genesis_id: genesis.clone(),
            market_id: "mkt-coi-001".into(),
            forecaster: pg1.clone(),
            prob_bps: 9_000,
            time_stake: 50,
            submitted_at_ms: 2_000,
        },
        &kg1,
    )?;
    pred.submit_forecast(&fc, 2_000)?;

    let govs: BTreeSet<PublicKey> = [pg1.clone(), pg2.clone()].into_iter().collect();
    let coi_res = SignedMarketResolution::create(
        MarketResolutionClaims {
            version: PRED_VERSION,
            room: "kairos-h4h5-room".into(),
            genesis_id: genesis.clone(),
            market_id: "mkt-coi-001".into(),
            outcome: MarketOutcome::Voided,
            resolved_at_ms: 3_000,
        },
        &[&kg1],
    )?;
    assert!(pred.resolve_market(&coi_res, &govs, 1, 3_000).is_err());

    // Disjoint governor `pg2` (not a forecaster) CAN cleanly resolve:
    let clean_res = SignedMarketResolution::create(
        MarketResolutionClaims {
            version: PRED_VERSION,
            room: "kairos-h4h5-room".into(),
            genesis_id: genesis,
            market_id: "mkt-coi-001".into(),
            outcome: MarketOutcome::Voided,
            resolved_at_ms: 3_000,
        },
        &[&kg2],
    )?;
    pred.resolve_market(&clean_res, &govs, 1, 3_000)?;
    Ok(())
}

#[test]
fn h8_open_entry_pool_blocks_4_sybil_bypass_and_bidirectional_slash_and_small_room_fallback()
-> Result<()> {
    let genesis = Digest::hash(b"genesis-audit-v2-h8");
    let prob_pol = ProbationPolicy::default_for_room("kairos-h8-room", genesis.clone());
    let mut prob = StakedProbationJournal::new(prob_pol)?;

    // 4 self-enrolled open-entry Sybils MUST all get the EXACT same OPEN_ENTRY_POOL lineage!
    let expected_pool = open_entry_pool_lineage("kairos-h8-room", &genesis);
    let sybils: Vec<(SigningKey, PublicKey)> = (50..54u8)
        .map(|s| {
            let sk = key(s);
            let pk = PublicKey::from_signing_key(&sk);
            (sk, pk)
        })
        .collect();
    for (sk, pk) in &sybils {
        let e = SignedOpenProbationEnrollment::sign(
            OpenProbationEnrollmentClaims {
                version: PROB_VERSION,
                room: "kairos-h8-room".into(),
                genesis_id: genesis.clone(),
                peer: pk.clone(),
                created_day: 10,
            },
            sk,
        )?;
        prob.enroll_open_probation(&e, 10)?;
        assert_eq!(prob.member(pk).unwrap().lineage_root, expected_pool);
    }

    // Feed those 4 Sybils into CorpusQuarantineJournal -> Sybil 2 CANNOT endorse Sybil 1!
    let mut cq = CorpusQuarantineJournal::new(QuarantinePolicy {
        version: CORPUS_VERSION,
        room: "kairos-h8-room".into(),
        genesis_id: genesis.clone(),
        endorsement_rep_threshold: 10,
        min_distinct_lineages: 3,
        contributor_poison_slash: 50,
        endorser_poison_slash: 25,
    })?;
    for (_, pk) in &sybils {
        cq.upsert_member(MemberTrustProfile {
            public_key: pk.clone(),
            lineage_root: expected_pool.clone(),
            reputation: 100,
            graduated: true,
        })?;
    }
    let sub = SignedCorpusSubmission::sign(
        CorpusSubmissionClaims {
            version: CORPUS_VERSION,
            room: "kairos-h8-room".into(),
            genesis_id: genesis.clone(),
            item_id: "poison-001".into(),
            content_sha256: Digest::hash(b"poisoned-corpus"),
            language: "en".into(),
            jurisdiction: Some("global".into()),
            expires_at_ms: None,
            origin: CorpusOrigin::DirectSubmission,
            contributor: sybils[0].1.clone(),
            submitted_at_ms: 86_400_000,
            attached_file_digests: vec![],
        },
        &sybils[0].0,
    )?;
    cq.submit_to_quarantine(&sub, 86_400_000)?;
    let sybil_end = SignedCorpusEndorsement::sign(
        CorpusEndorsementClaims {
            version: CORPUS_VERSION,
            room: "kairos-h8-room".into(),
            genesis_id: genesis.clone(),
            item_id: "poison-001".into(),
            content_sha256: Digest::hash(b"poisoned-corpus"),
            endorser: sybils[1].1.clone(),
            endorsed_at_ms: 86_400_001,
        },
        &sybils[1].0,
    )?;
    assert!(
        cq.endorse(&sybil_end, 86_400_001).is_err(),
        "Open-entry Sybils sharing OPEN_ENTRY_POOL must not endorse each other"
    );

    // Small-room fallback prevents deadlock in a 2-founder room via governor quorum:
    let k_gov1 = key(60);
    let k_gov2 = key(61);
    let pk_gov1 = PublicKey::from_signing_key(&k_gov1);
    let pk_gov2 = PublicKey::from_signing_key(&k_gov2);
    let govs: BTreeSet<PublicKey> = [pk_gov1.clone(), pk_gov2.clone()].into_iter().collect();
    let ed = cq.promote_small_room_by_governor_quorum("poison-001", &govs, &govs, 2)?;
    assert_eq!(ed, 2);

    // Bidirectional 3-hop slash & Day-370 residual bond floor (20% = 2000 bps):
    let k_r = key(70);
    let k_p = key(71);
    let k_c = key(72);
    let pr = PublicKey::from_signing_key(&k_r);
    let pp = PublicKey::from_signing_key(&k_p);
    let pc = PublicKey::from_signing_key(&k_c);
    prob.register_founder(pr.clone(), 1_000, 10)?;
    let v1 = SignedInviteVouch::sign(
        InviteVouchClaims {
            version: PROB_VERSION,
            room: "kairos-h8-room".into(),
            genesis_id: genesis.clone(),
            inviter: pr.clone(),
            invitee: pp.clone(),
            staked_reputation: 100,
            created_day: 10,
        },
        &k_r,
    )?;
    prob.apply_staked_invite(&v1, 10)?;
    for d in 0..9u64 {
        prob.record_verified_work(&pp, 1, 10 + d)?;
    }
    assert!(prob.record_verified_work(&pp, 2, 40)?);
    let v2 = SignedInviteVouch::sign(
        InviteVouchClaims {
            version: PROB_VERSION,
            room: "kairos-h8-room".into(),
            genesis_id: genesis,
            inviter: pp.clone(),
            invitee: pc.clone(),
            staked_reputation: 5,
            created_day: 40,
        },
        &k_p,
    )?;
    prob.apply_staked_invite(&v2, 40)?;
    // Slash leaf `pc` on Day 500 (past Day 365 cliff!) with 20% residual floor:
    let out = prob.slash_and_propagate_v2(&pc, 50, 500, 2_000)?;
    assert_eq!(out.time_confiscated, 0);
    assert_eq!(out.inviter_bond_burned, 1); // 20% of 5 = 1 burned even on Day 500!
    // BOTH parent (`pp`, hop 1) AND grandparent (`pr`, hop 2) MUST be flagged upward!
    assert!(out.flagged_descendants_bps.contains_key(&pp));
    assert!(out.flagged_descendants_bps.contains_key(&pr));
    Ok(())
}
