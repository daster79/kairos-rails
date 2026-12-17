//! Integration and adversarial tests for adaptive sampled-redundancy verification,
//! lineage-disjoint audit selection, reputation-only slashing, hash-chained slash logs,
//! and cold-reopen snapshot validation (`src/peer_adaptive_audit.rs`).
use anyhow::Result;
use kairos_rails::{
    peer_adaptive_audit::{
        parse_bounded, parse_bounded_snapshot, AdaptiveAuditPolicy, AuditCoordinator, AuditVerdict,
        PeerAuditState, SignedAuditSnapshotEnvelope, SignedWorkExecutionReceipt,
        WorkExecutionClaims, AUDIT_SNAPSHOT_DOMAIN, BPS_DENOMINATOR, VERSION,
    },
    peer_governance::{Digest, PublicKey},
};
use p256::ecdsa::SigningKey;

fn test_key(seed: u8) -> SigningKey {
    let mut scalar = [0u8; 32];
    scalar[31] = seed;
    SigningKey::from_slice(&scalar).expect("valid non-zero P-256 test scalar")
}

fn valid_policy(genesis: &Digest) -> AdaptiveAuditPolicy {
    AdaptiveAuditPolicy {
        version: VERSION,
        room: "kairos-compute-room-01".into(),
        genesis_id: genesis.clone(),
        base_rate_bps: 500,        // 5.00%
        min_floor_bps: 200,        // 2.00% hard floor
        probation_rate_bps: 2_500, // 25.00%
        clean_rep_gain: 1,
        divergence_rep_slash: 60, // 200 * (60 + 1) = 12_200 > 10_000 * 1 (strictly negative-EV)
        slash_audit_boost_bps: 5_000,
        clean_boost_decay_bps: 200,
    }
}

fn find_entropy(
    coord: &AuditCoordinator,
    job_id: &str,
    worker: &PublicKey,
    want_selected: bool,
) -> Result<Digest> {
    for nonce in 0..10_000u64 {
        let candidate = Digest::hash(format!("audit-entropy-{job_id}-{nonce}"));
        if coord.should_audit_job(job_id, worker, &candidate)? == want_selected {
            return Ok(candidate);
        }
    }
    anyhow::bail!("Could not find matching entropy for {job_id}")
}

fn rehash_snapshot(env: &mut SignedAuditSnapshotEnvelope) -> Result<()> {
    let raw = serde_json::to_vec(&env.snapshot)?;
    let mut buf = Vec::with_capacity(AUDIT_SNAPSHOT_DOMAIN.len() + 1 + raw.len());
    buf.extend_from_slice(AUDIT_SNAPSHOT_DOMAIN.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&raw);
    env.snapshot_sha256 = Digest::hash(buf);
    Ok(())
}

#[test]
fn policy_enforces_hard_2pct_floor_min_slash_boost_and_negative_ev_bound() -> Result<()> {
    let genesis = Digest::hash(b"genesis-audit-policy-01");

    // Floor below 200 bps (2%) MUST fail closed.
    let mut low_floor = valid_policy(&genesis);
    low_floor.min_floor_bps = 199;
    assert!(AuditCoordinator::new(low_floor).is_err());

    // M3: slash_audit_boost_bps below 2500 bps MUST fail closed.
    let mut weak_boost = valid_policy(&genesis);
    weak_boost.slash_audit_boost_bps = 2_499;
    assert!(AuditCoordinator::new(weak_boost).is_err());

    // Slash too small for negative-EV at 2% floor (200 * (49 + 1) = 10_000, not > 10_000) MUST fail.
    let mut weak_slash = valid_policy(&genesis);
    weak_slash.divergence_rep_slash = 49;
    assert!(AuditCoordinator::new(weak_slash).is_err());

    // Valid policy succeeds.
    let coord = AuditCoordinator::new(valid_policy(&genesis))?;
    assert_eq!(coord.policy().min_floor_bps, 200);

    // Unknown JSON field & duplicate JSON keys rejected.
    let bad_json = serde_json::json!({
        "version": 1,
        "room": "kairos-compute-room-01",
        "genesis_id": genesis.as_str(),
        "base_rate_bps": 500,
        "min_floor_bps": 200,
        "probation_rate_bps": 2500,
        "clean_rep_gain": 1,
        "divergence_rep_slash": 60,
        "slash_audit_boost_bps": 5000,
        "clean_boost_decay_bps": 200,
        "extra_field": 1
    });
    assert!(serde_json::from_value::<AdaptiveAuditPolicy>(bad_json).is_err());

    let dup_json = format!(
        r#"{{"version":1,"version":1,"room":"kairos-compute-room-01","genesis_id":"{}","base_rate_bps":500,"min_floor_bps":200,"probation_rate_bps":2500,"clean_rep_gain":1,"divergence_rep_slash":60,"slash_audit_boost_bps":5000,"clean_boost_decay_bps":200}}"#,
        genesis.as_str()
    );
    assert!(parse_bounded::<AdaptiveAuditPolicy>(dup_json.as_bytes()).is_err());
    Ok(())
}

#[test]
fn adaptive_floor_lineage_disjoint_tiebreak_m3_h7_m7_and_replay_guards() -> Result<()> {
    let genesis = Digest::hash(b"genesis-audit-room-02");
    let mut coord = AuditCoordinator::new(valid_policy(&genesis))?;

    let k_worker = test_key(1);
    let k_auditor = test_key(2);
    let k_tiebreak = test_key(3);
    let k_probation = test_key(4);
    let k_same_lin = test_key(5);
    let k_zero_rep = test_key(6);

    let pk_worker = PublicKey::from_signing_key(&k_worker);
    let pk_auditor = PublicKey::from_signing_key(&k_auditor);
    let pk_tiebreak = PublicKey::from_signing_key(&k_tiebreak);
    let pk_probation = PublicKey::from_signing_key(&k_probation);
    let pk_same_lin = PublicKey::from_signing_key(&k_same_lin);
    let pk_zero_rep = PublicKey::from_signing_key(&k_zero_rep);

    let lin_w = Digest::hash(b"lineage-worker");
    let lin_a = Digest::hash(b"lineage-auditor");
    let lin_t = Digest::hash(b"lineage-tiebreaker");
    let lin_p = Digest::hash(b"lineage-probation");
    let lin_z = Digest::hash(b"lineage-zero-rep");

    // M5: upsert_peer rejects audit_boost_bps > 10_000 and increments audit_seq.
    assert!(coord
        .upsert_peer(PeerAuditState {
            peer: pk_worker.clone(),
            lineage_root: lin_w.clone(),
            reputation: 100,
            graduated: true,
            consecutive_clean_audits: 0,
            verified_jobs: 0,
            slash_count: 0,
            audit_boost_bps: 10_001,
        })
        .is_err());
    assert_eq!(coord.audit_seq(), 0);

    coord.upsert_peer(PeerAuditState {
        peer: pk_worker.clone(),
        lineage_root: lin_w.clone(),
        reputation: 100,
        graduated: true,
        consecutive_clean_audits: 100_000,
        verified_jobs: 100_000,
        slash_count: 0,
        audit_boost_bps: 0,
    })?;
    assert_eq!(coord.audit_seq(), 1);
    coord.upsert_peer(PeerAuditState {
        peer: pk_auditor.clone(),
        lineage_root: lin_a,
        reputation: 100,
        graduated: true,
        consecutive_clean_audits: 10,
        verified_jobs: 10,
        slash_count: 0,
        audit_boost_bps: 0,
    })?;
    coord.upsert_peer(PeerAuditState {
        peer: pk_tiebreak.clone(),
        lineage_root: lin_t,
        reputation: 100,
        graduated: true,
        consecutive_clean_audits: 10,
        verified_jobs: 10,
        slash_count: 0,
        audit_boost_bps: 0,
    })?;
    coord.upsert_peer(PeerAuditState {
        peer: pk_probation.clone(),
        lineage_root: lin_p,
        reputation: 50,
        graduated: false,
        consecutive_clean_audits: 0,
        verified_jobs: 0,
        slash_count: 0,
        audit_boost_bps: 3_000,
    })?;
    coord.upsert_peer(PeerAuditState {
        peer: pk_same_lin.clone(),
        lineage_root: lin_w,
        reputation: 100,
        graduated: true,
        consecutive_clean_audits: 10,
        verified_jobs: 10,
        slash_count: 0,
        audit_boost_bps: 0,
    })?;
    coord.upsert_peer(PeerAuditState {
        peer: pk_zero_rep.clone(),
        lineage_root: lin_z,
        reputation: 0,
        graduated: true,
        consecutive_clean_audits: 0,
        verified_jobs: 5,
        slash_count: 1,
        audit_boost_bps: 0,
    })?;

    // H7: Probation peer with +3000 boost gets 2500 + 3000 = 5500 bps!
    assert_eq!(coord.compute_audit_rate_bps(&pk_probation)?, 5_500);
    // M3: Zero-reputation previously slashed peer gets 100% (10_000 bps) audit rate!
    assert_eq!(coord.compute_audit_rate_bps(&pk_zero_rep)?, BPS_DENOMINATOR);
    // Veteran with 100k clean streak NEVER drops below 2% floor.
    assert_eq!(coord.compute_audit_rate_bps(&pk_worker)?, 200);

    let in_dig = Digest::hash(b"input-payload-01");
    let good_out = Digest::hash(b"correct-output-01");
    let good_b = vec![Digest::hash(b"layer-01"), Digest::hash(b"layer-02")];
    let r_w_ok = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: VERSION,
            room: "kairos-compute-room-01".into(),
            genesis_id: genesis.clone(),
            job_id: "job-clean-0001".into(),
            input_sha256: in_dig.clone(),
            output_sha256: good_out.clone(),
            boundary_hashes: good_b.clone(),
            executor: pk_worker.clone(),
            completed_at_ms: 1_000,
        },
        &k_worker,
    )?;
    let r_a_ok = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: VERSION,
            room: "kairos-compute-room-01".into(),
            genesis_id: genesis.clone(),
            job_id: "job-clean-0001".into(),
            input_sha256: in_dig.clone(),
            output_sha256: good_out.clone(),
            boundary_hashes: good_b.clone(),
            executor: pk_auditor.clone(),
            completed_at_ms: 1_010,
        },
        &k_auditor,
    )?;

    let ent_unselected = find_entropy(&coord, "job-clean-0001", &pk_worker, false)?;
    let ent_selected = find_entropy(&coord, "job-clean-0001", &pk_worker, true)?;

    // D2: Unselected job entropy MUST fail closed.
    assert!(coord
        .resolve_audited_job(&r_w_ok, &r_a_ok, None, 1, &ent_unselected, 1_050)
        .is_err());

    // D2: Same-lineage auditor, probation auditor, and zero-rep auditor MUST fail closed.
    let r_same_lin = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            executor: pk_same_lin.clone(),
            ..r_a_ok.claims.clone()
        },
        &k_same_lin,
    )?;
    assert!(coord
        .resolve_audited_job(&r_w_ok, &r_same_lin, None, 1, &ent_selected, 1_050)
        .is_err());
    let r_prob = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            executor: pk_probation.clone(),
            ..r_a_ok.claims.clone()
        },
        &k_probation,
    )?;
    assert!(coord
        .resolve_audited_job(&r_w_ok, &r_prob, None, 1, &ent_selected, 1_050)
        .is_err());
    let r_zero = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            executor: pk_zero_rep.clone(),
            ..r_a_ok.claims.clone()
        },
        &k_zero_rep,
    )?;
    assert!(coord
        .resolve_audited_job(&r_w_ok, &r_zero, None, 1, &ent_selected, 1_050)
        .is_err());

    // D2: decided_at_ms < max(completed_at_ms) MUST fail closed.
    assert!(coord
        .resolve_audited_job(&r_w_ok, &r_a_ok, None, 1, &ent_selected, 1_009)
        .is_err());

    // Honest match succeeds, advances streak, reputation, and audit_seq.
    let res_ok = coord.resolve_audited_job(&r_w_ok, &r_a_ok, None, 1, &ent_selected, 1_050)?;
    assert_eq!(res_ok.verdict, AuditVerdict::MatchVerified);
    assert_eq!(res_ok.accepted_output_sha256, Some(good_out.clone()));
    assert_eq!(coord.peer_state(&pk_worker).unwrap().reputation, 101);

    // D2: Replay of already-resolved job_id MUST fail closed!
    assert!(coord
        .resolve_audited_job(&r_w_ok, &r_a_ok, None, 1, &ent_selected, 1_060)
        .is_err());

    // Worker fakes output on job-cheat-0002.
    let fake_out = Digest::hash(b"fabricated-output-02");
    let r_w_bad = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: VERSION,
            room: "kairos-compute-room-01".into(),
            genesis_id: genesis.clone(),
            job_id: "job-cheat-0002".into(),
            input_sha256: in_dig.clone(),
            output_sha256: fake_out,
            boundary_hashes: good_b.clone(),
            executor: pk_worker.clone(),
            completed_at_ms: 2_000,
        },
        &k_worker,
    )?;
    let r_a_real = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: VERSION,
            room: "kairos-compute-room-01".into(),
            genesis_id: genesis.clone(),
            job_id: "job-cheat-0002".into(),
            input_sha256: in_dig.clone(),
            output_sha256: good_out.clone(),
            boundary_hashes: good_b.clone(),
            executor: pk_auditor.clone(),
            completed_at_ms: 2_010,
        },
        &k_auditor,
    )?;
    let r_t_real = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: VERSION,
            room: "kairos-compute-room-01".into(),
            genesis_id: genesis.clone(),
            job_id: "job-cheat-0002".into(),
            input_sha256: in_dig.clone(),
            output_sha256: good_out.clone(),
            boundary_hashes: good_b.clone(),
            executor: pk_tiebreak.clone(),
            completed_at_ms: 2_020,
        },
        &k_tiebreak,
    )?;
    let ent_cheat = find_entropy(&coord, "job-cheat-0002", &pk_worker, true)?;

    // Divergence without tiebreaker or with same-lineage tiebreaker MUST fail closed.
    assert!(coord
        .resolve_audited_job(&r_w_bad, &r_a_real, None, 1, &ent_cheat, 2_050)
        .is_err());
    let r_t_same_lin = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            executor: pk_same_lin,
            ..r_t_real.claims.clone()
        },
        &k_same_lin,
    )?;
    assert!(coord
        .resolve_audited_job(
            &r_w_bad,
            &r_a_real,
            Some(&r_t_same_lin),
            1,
            &ent_cheat,
            2_050
        )
        .is_err());

    // Valid 3rd-peer tiebreak slashes worker reputation ONLY (time_confiscated == 0) & spikes boost to 5000.
    let res_cheat =
        coord.resolve_audited_job(&r_w_bad, &r_a_real, Some(&r_t_real), 1, &ent_cheat, 2_050)?;
    assert_eq!(res_cheat.verdict, AuditVerdict::WorkerSlashed);
    let slash = res_cheat.slash_event.expect("slash event recorded");
    assert_eq!(slash.reputation_burned, 60);
    assert_eq!(slash.time_confiscated, 0);
    assert_eq!(coord.peer_state(&pk_worker).unwrap().reputation, 41);
    assert_eq!(coord.peer_state(&pk_worker).unwrap().audit_boost_bps, 5_000);

    // M7: Dishonest auditor caught by tiebreaker matching honest worker -> AuditorSlashed
    // AND vindicated worker's audit_boost_bps decays by clean_boost_decay_bps (5000 -> 4800)!
    let r_w_honest = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: VERSION,
            room: "kairos-compute-room-01".into(),
            genesis_id: genesis.clone(),
            job_id: "job-audbad-0003".into(),
            input_sha256: in_dig.clone(),
            output_sha256: good_out.clone(),
            boundary_hashes: good_b.clone(),
            executor: pk_worker.clone(),
            completed_at_ms: 3_000,
        },
        &k_worker,
    )?;
    let r_a_false = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: VERSION,
            room: "kairos-compute-room-01".into(),
            genesis_id: genesis.clone(),
            job_id: "job-audbad-0003".into(),
            input_sha256: in_dig.clone(),
            output_sha256: Digest::hash(b"bogus-auditor-output"),
            boundary_hashes: good_b.clone(),
            executor: pk_auditor.clone(),
            completed_at_ms: 3_010,
        },
        &k_auditor,
    )?;
    let r_t_honest = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: VERSION,
            room: "kairos-compute-room-01".into(),
            genesis_id: genesis,
            job_id: "job-audbad-0003".into(),
            input_sha256: in_dig,
            output_sha256: good_out,
            boundary_hashes: good_b,
            executor: pk_tiebreak,
            completed_at_ms: 3_020,
        },
        &k_tiebreak,
    )?;
    let ent_audbad = find_entropy(&coord, "job-audbad-0003", &pk_worker, true)?;
    let res_aud = coord.resolve_audited_job(
        &r_w_honest,
        &r_a_false,
        Some(&r_t_honest),
        1,
        &ent_audbad,
        3_050,
    )?;
    assert_eq!(res_aud.verdict, AuditVerdict::AuditorSlashed);
    assert_eq!(res_aud.slash_event.unwrap().time_confiscated, 0);
    assert_eq!(coord.peer_state(&pk_auditor).unwrap().reputation, 40);
    assert_eq!(coord.peer_state(&pk_worker).unwrap().audit_boost_bps, 4_800);

    // B4: Prune resolved jobs below epoch 2 and retire a peer cleanly.
    assert_eq!(coord.prune_resolved_jobs_below_epoch(2)?, 3);
    assert_eq!(coord.resolved_job_count(), 0);
    assert!(coord
        .resolve_audited_job(&r_w_ok, &r_a_ok, None, 1, &ent_selected, 4_000)
        .is_err());
    coord.retire_peer(&pk_zero_rep)?;
    assert!(coord.peer_state(&pk_zero_rep).is_none());
    Ok(())
}

#[test]
fn boundary_hash_mismatch_tamper_and_snapshot_state_validation_are_enforced() -> Result<()> {
    let genesis = Digest::hash(b"genesis-audit-room-03");
    let mut coord = AuditCoordinator::new(valid_policy(&genesis))?;
    let k1 = test_key(11);
    let k2 = test_key(12);
    let k3 = test_key(13);
    for (idx, k) in [&k1, &k2, &k3].iter().enumerate() {
        coord.upsert_peer(PeerAuditState {
            peer: PublicKey::from_signing_key(k),
            lineage_root: Digest::hash(format!("lineage-root-{idx}")),
            reputation: 100,
            graduated: true,
            consecutive_clean_audits: 5,
            verified_jobs: 5,
            slash_count: 0,
            audit_boost_bps: 0,
        })?;
    }

    let in_d = Digest::hash(b"in-03");
    let same_out = Digest::hash(b"same-final-output");
    let pk1 = PublicKey::from_signing_key(&k1);

    let mut r1 = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: VERSION,
            room: "kairos-compute-room-01".into(),
            genesis_id: genesis.clone(),
            job_id: "job-bound-0001".into(),
            input_sha256: in_d.clone(),
            output_sha256: same_out.clone(),
            boundary_hashes: vec![Digest::hash(b"fake-layer-1")],
            executor: pk1.clone(),
            completed_at_ms: 100,
        },
        &k1,
    )?;
    let r2 = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: VERSION,
            room: "kairos-compute-room-01".into(),
            genesis_id: genesis.clone(),
            job_id: "job-bound-0001".into(),
            input_sha256: in_d.clone(),
            output_sha256: same_out.clone(),
            boundary_hashes: vec![Digest::hash(b"real-layer-1")],
            executor: PublicKey::from_signing_key(&k2),
            completed_at_ms: 110,
        },
        &k2,
    )?;
    let r3 = SignedWorkExecutionReceipt::sign(
        WorkExecutionClaims {
            version: VERSION,
            room: "kairos-compute-room-01".into(),
            genesis_id: genesis.clone(),
            job_id: "job-bound-0001".into(),
            input_sha256: in_d,
            output_sha256: same_out,
            boundary_hashes: vec![Digest::hash(b"third-different-layer")],
            executor: PublicKey::from_signing_key(&k3),
            completed_at_ms: 120,
        },
        &k3,
    )?;
    let ent = find_entropy(&coord, "job-bound-0001", &pk1, true)?;

    // Tampered receipt signature refused.
    r1.claims.completed_at_ms = 999;
    assert!(coord
        .resolve_audited_job(&r1, &r2, Some(&r3), 1, &ent, 1_200)
        .is_err());
    r1.claims.completed_at_ms = 100;

    // 3-way boundary hash disagreement -> ThreeWayInconclusive (no accepted output).
    let res = coord.resolve_audited_job(&r1, &r2, Some(&r3), 1, &ent, 200)?;
    assert_eq!(res.verdict, AuditVerdict::ThreeWayInconclusive);
    assert!(res.accepted_output_sha256.is_none());

    // Cold-reopen snapshot enforces digest, room, genesis, seq floor, and state invariants.
    let env = coord.export_snapshot()?;
    let parsed: SignedAuditSnapshotEnvelope = parse_bounded_snapshot(&serde_json::to_vec(&env)?)?;
    let seq = coord.audit_seq();
    let reopened = AuditCoordinator::restore_snapshot(
        &parsed,
        &env.snapshot_sha256,
        "kairos-compute-room-01",
        &genesis,
        seq,
    )?;
    assert_eq!(reopened.audit_seq(), seq);
    assert!(AuditCoordinator::restore_snapshot(
        &parsed,
        &env.snapshot_sha256,
        "kairos-compute-room-01",
        &genesis,
        seq + 1,
    )
    .is_err());
    assert!(AuditCoordinator::restore_snapshot(
        &parsed,
        &env.snapshot_sha256,
        "kairos-wrong-room-99",
        &genesis,
        seq,
    )
    .is_err());

    // D6: Forged snapshot with bad slash_log_head_sha256 or boost > 10_000 MUST fail validate_state!
    let mut bad_head = parsed.clone();
    bad_head.snapshot.slash_log_head_sha256 = Digest::hash(b"forged-slash-head");
    rehash_snapshot(&mut bad_head)?;
    assert!(AuditCoordinator::restore_snapshot(
        &bad_head,
        &bad_head.snapshot_sha256,
        "kairos-compute-room-01",
        &genesis,
        seq,
    )
    .is_err());

    let mut bad_boost = parsed;
    bad_boost
        .snapshot
        .peers
        .get_mut(&pk1)
        .unwrap()
        .audit_boost_bps = 10_001;
    rehash_snapshot(&mut bad_boost)?;
    assert!(AuditCoordinator::restore_snapshot(
        &bad_boost,
        &bad_boost.snapshot_sha256,
        "kairos-compute-room-01",
        &genesis,
        seq,
    )
    .is_err());
    Ok(())
}
