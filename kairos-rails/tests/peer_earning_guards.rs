//! Integration and adversarial tests for nonmonetary E1-E6 Timē earning guards,
//! dual-signed anti-self-dealing relay receipts, Proof-of-Retrievability, <=20%
//! standby cap, escrow, upper-tail demurrage, and cold-reopen snapshots
//! (`src/peer_earning_guards.rs`).
use anyhow::Result;
use kairos_rails::{
    peer_earning_guards::{
        parse_bounded, parse_bounded_json, parse_bounded_snapshot, EarningGuardLedger,
        EarningGuardPolicy, ReferralBonusClaims, RelayTransferClaims,
        SignedEarningSnapshotEnvelope, SignedReferralBonus, SignedRelayTransferReceipt,
        SignedStoragePorProof, StoragePorChallengeSpec, StoragePorClaims,
        DEFAULT_REFERRAL_BONUS_TURNS, VERSION,
    },
    peer_governance::{Digest, PublicKey},
};
use p256::ecdsa::SigningKey;

fn test_key(seed: u8) -> SigningKey {
    let mut scalar = [0u8; 32];
    scalar[31] = seed;
    SigningKey::from_slice(&scalar).expect("valid non-zero P-256 test scalar")
}

fn valid_policy(genesis: &Digest) -> EarningGuardPolicy {
    EarningGuardPolicy {
        version: VERSION,
        room: "kairos-earning-room-01".into(),
        genesis_id: genesis.clone(),
        e1_compute_rate: 100,
        e2_relay_rate: 50,
        e2_burn_per_side: 30, // 8000*(60-50)=80_000 > 2000*(50-30)=40_000 (E2+E4 strictly negative)
        e3_storage_por_rate: 40,
        e4_standby_rate: 10,
        e5_corpus_rate: 60,
        e6_duty_rate: 30,
        e4_max_share_bps: 2_000,       // 20.00% hard cap
        upper_tail_demurrage_bps: 100, // 1.00%/month strictly above 90th percentile
        por_max_response_ms: 2_000,
        default_charis_allowance: 50,
    }
}

#[test]
fn policy_enforces_rate_hierarchy_positive_e5_e6_and_combined_e2_e4_burn_bound() -> Result<()> {
    let genesis = Digest::hash(b"genesis-earning-policy-01");

    // E1 must strictly exceed E2/E3/E5/E6.
    let mut bad_e1 = valid_policy(&genesis);
    bad_e1.e1_compute_rate = bad_e1.e5_corpus_rate;
    assert!(EarningGuardLedger::new(bad_e1).is_err());

    // M1: E5 corpus and E6 duty rates MUST be strictly positive.
    let mut zero_e5 = valid_policy(&genesis);
    zero_e5.e5_corpus_rate = 0;
    assert!(EarningGuardLedger::new(zero_e5).is_err());

    let mut zero_e6 = valid_policy(&genesis);
    zero_e6.e6_duty_rate = 0;
    assert!(EarningGuardLedger::new(zero_e6).is_err());

    // E2 and E3 must strictly exceed E4.
    let mut bad_e4 = valid_policy(&genesis);
    bad_e4.e4_standby_rate = bad_e4.e3_storage_por_rate;
    assert!(EarningGuardLedger::new(bad_e4).is_err());

    // Anti-self-dealing invariant: 2 * burn MUST strictly exceed e2_relay_rate.
    let mut sybil_profitable = valid_policy(&genesis);
    sybil_profitable.e2_burn_per_side = 25; // 2 * 25 == 50 (not > 50)
    assert!(EarningGuardLedger::new(sybil_profitable).is_err());

    // D1: Even when 2 * burn > e2 (2 * 26 = 52 > 50), E2 + E4 combined would print Timē!
    // (10_000 - 2_000) * (52 - 50) = 16_000 <= 2_000 * (50 - 26) = 48_000 -> MUST be rejected.
    let mut e2_e4_printer = valid_policy(&genesis);
    e2_e4_printer.e2_burn_per_side = 26;
    assert!(EarningGuardLedger::new(e2_e4_printer).is_err());

    // Honest relay must still net positive: burn < e2_relay_rate.
    let mut relay_unprofitable = valid_policy(&genesis);
    relay_unprofitable.e2_burn_per_side = 50;
    assert!(EarningGuardLedger::new(relay_unprofitable).is_err());

    // Standby cap cannot exceed 20% (2000 bps).
    let mut high_standby = valid_policy(&genesis);
    high_standby.e4_max_share_bps = 2_001;
    assert!(EarningGuardLedger::new(high_standby).is_err());

    // Unknown JSON field rejected by deny_unknown_fields.
    let bad_json = serde_json::json!({
        "version": 1,
        "room": "kairos-earning-room-01",
        "genesis_id": genesis.as_str(),
        "e1_compute_rate": 100,
        "e2_relay_rate": 50,
        "e2_burn_per_side": 30,
        "e3_storage_por_rate": 40,
        "e4_standby_rate": 10,
        "e5_corpus_rate": 60,
        "e6_duty_rate": 30,
        "e4_max_share_bps": 2000,
        "upper_tail_demurrage_bps": 100,
        "por_max_response_ms": 2000,
        "default_charis_allowance": 50,
        "transfer_enabled": true
    });
    assert!(serde_json::from_value::<EarningGuardPolicy>(bad_json).is_err());

    // D6: parse_bounded rejects duplicate JSON keys and oversized payloads.
    let dup_key_json = format!(
        r#"{{"version":1,"version":1,"room":"kairos-earning-room-01","genesis_id":"{}","e1_compute_rate":100,"e2_relay_rate":50,"e2_burn_per_side":30,"e3_storage_por_rate":40,"e4_standby_rate":10,"e5_corpus_rate":60,"e6_duty_rate":30,"e4_max_share_bps":2000,"upper_tail_demurrage_bps":100,"por_max_response_ms":2000,"default_charis_allowance":50}}"#,
        genesis.as_str()
    );
    assert!(parse_bounded::<EarningGuardPolicy>(dup_key_json.as_bytes()).is_err());
    let valid_bytes = serde_json::to_vec(&valid_policy(&genesis))?;
    assert!(parse_bounded_json::<EarningGuardPolicy>(&valid_bytes, valid_bytes.len() - 1).is_err());
    assert!(parse_bounded::<EarningGuardPolicy>(&valid_bytes).is_ok());
    Ok(())
}

#[test]
fn dual_signed_e2_relay_blocks_e2_plus_e4_printer_self_dealing_and_replay() -> Result<()> {
    let genesis = Digest::hash(b"genesis-earning-relay-02");
    let mut ledger = EarningGuardLedger::new(valid_policy(&genesis))?;

    let k_relay = test_key(1);
    let k_recv = test_key(2);
    let pk_relay = PublicKey::from_signing_key(&k_relay);
    let pk_recv = PublicKey::from_signing_key(&k_recv);

    ledger.ensure_account(pk_relay.clone())?;
    ledger.ensure_account(pk_recv.clone())?;
    // Seed both peers with real E1 compute earnings (200 each) and exhaust initial E4 cap first.
    ledger.credit_verified_compute(&pk_relay, 2)?; // balance=200, total=200
    ledger.credit_verified_compute(&pk_recv, 2)?; // balance=200, total=200
    assert_eq!(
        ledger.settle_standby_microchallenge(&pk_relay, true, 100)?,
        50
    );
    assert_eq!(
        ledger.settle_standby_microchallenge(&pk_recv, true, 100)?,
        50
    );
    // Combined Sybil balance before self-relay = 250 + 250 = 500.

    let payload = Digest::hash(b"relay-chunk-payload-alpha");
    let claims = RelayTransferClaims {
        version: VERSION,
        room: "kairos-earning-room-01".into(),
        genesis_id: genesis.clone(),
        receipt_id: "relay-rcpt-001".into(),
        relay: pk_relay.clone(),
        receiver: pk_recv.clone(),
        payload_sha256: payload.clone(),
        units: 2,
        completed_at_ms: 1_700_000_000_000,
    };

    // Self-relay (same public key for relay and receiver) MUST fail.
    let mut self_claims = claims.clone();
    self_claims.receiver = pk_relay.clone();
    assert!(SignedRelayTransferReceipt::sign_both(self_claims, &k_relay, &k_relay).is_err());

    // Valid dual-signed receipt: burn=60 each, raw=100, net=40 -> relay +40, recv -60, combined -20.
    // D1 check: relay total_earned increases by ONLY net +40 (250 -> 290), NOT gross +100!
    let receipt = SignedRelayTransferReceipt::sign_both(claims.clone(), &k_relay, &k_recv)?;
    let out = ledger.settle_relay_receipt(&receipt, 1)?;
    assert_eq!(out.relay_net_delta, 40);
    assert_eq!(out.receiver_net_delta, -60);
    assert_eq!(out.combined_sybil_net, -20);
    assert!(out.combined_sybil_net < 0);
    assert_eq!(ledger.account(&pk_relay).unwrap().time_balance, 290);
    assert_eq!(ledger.account(&pk_relay).unwrap().total_earned, 290);
    assert_eq!(ledger.account(&pk_recv).unwrap().time_balance, 190);

    // Harvest maximum E4 unlocked by relay's net +40 total_earned -> at most +10 (20% of 50).
    let extra_e4 = ledger.settle_standby_microchallenge(&pk_relay, true, 100)?;
    assert_eq!(extra_e4, 10);
    let combined_after = ledger.account(&pk_relay).unwrap().time_balance
        + ledger.account(&pk_recv).unwrap().time_balance;
    assert_eq!(combined_after, 490); // Started at 500 -> strictly lost 10 Timē even with E4!

    // Replay of identical receipt_id MUST fail closed.
    assert!(ledger.settle_relay_receipt(&receipt, 1).is_err());

    // Tampered units with original dual signatures MUST fail closed.
    let mut tampered = SignedRelayTransferReceipt::sign_both(
        RelayTransferClaims {
            receipt_id: "relay-rcpt-002".into(),
            ..claims.clone()
        },
        &k_relay,
        &k_recv,
    )?;
    tampered.claims.units = 10;
    assert!(ledger.settle_relay_receipt(&tampered, 1).is_err());

    // Insufficient receiver balance for symmetric burn MUST fail atomically without mutating seq or relay.
    let seq_before = ledger.ledger_seq();
    let big_claims = RelayTransferClaims {
        receipt_id: "relay-rcpt-003".into(),
        units: 10, // burn = 300 > receiver's 190
        ..claims
    };
    let big_rcpt = SignedRelayTransferReceipt::sign_both(big_claims, &k_relay, &k_recv)?;
    assert!(ledger.settle_relay_receipt(&big_rcpt, 1).is_err());
    assert_eq!(ledger.ledger_seq(), seq_before);
    assert_eq!(ledger.account(&pk_relay).unwrap().time_balance, 300);
    assert_eq!(ledger.account(&pk_recv).unwrap().time_balance, 190);
    Ok(())
}

#[test]
fn e3_storage_por_enforces_verifier_spec_observed_latency_dedup_and_epoch_pruning() -> Result<()> {
    let genesis = Digest::hash(b"genesis-earning-por-03");
    let mut ledger = EarningGuardLedger::new(valid_policy(&genesis))?;

    let k_holder = test_key(5);
    let k_recv = test_key(6);
    let pk_holder = PublicKey::from_signing_key(&k_holder);
    let pk_recv = PublicKey::from_signing_key(&k_recv);
    ledger.ensure_account(pk_holder.clone())?;
    ledger.ensure_account(pk_recv.clone())?;

    let epoch_nonce = Digest::hash(b"epoch-42-random-beacon");
    let chunk_digest = Digest::hash(b"stored-corpus-chunk-17");

    let valid_claims = StoragePorClaims {
        version: VERSION,
        room: "kairos-earning-room-01".into(),
        genesis_id: genesis.clone(),
        challenge_id: "shared-id-0001".into(),
        holder: pk_holder.clone(),
        epoch_nonce: epoch_nonce.clone(),
        chunk_index: 17,
        observed_chunk_sha256: chunk_digest.clone(),
        challenged_at_ms: 10_000,
        responded_at_ms: 10_100, // Holder self-attests fast 100ms
    };
    let proof = SignedStoragePorProof::sign(valid_claims.clone(), &k_holder)?;

    #[allow(clippy::too_many_arguments)]
    fn make_spec<'a>(
        challenge_id: &'a str,
        epoch_id: u64,
        epoch_nonce: &'a Digest,
        chunk_index: u32,
        expected_chunk_sha256: &'a Digest,
        challenged_at_ms: u64,
        observed_responded_at_ms: u64,
    ) -> StoragePorChallengeSpec<'a> {
        StoragePorChallengeSpec {
            challenge_id,
            epoch_id,
            epoch_nonce,
            chunk_index,
            expected_chunk_sha256,
            challenged_at_ms,
            observed_responded_at_ms,
        }
    }

    // D5: Holder lies about fast responded_at_ms=10_100, but verifier observed 12_001 (> 2000ms)!
    let slow_observed = make_spec(
        "shared-id-0001",
        5,
        &epoch_nonce,
        17,
        &chunk_digest,
        10_000,
        12_001,
    );
    assert!(ledger
        .settle_storage_por(&proof, &slow_observed, 3)
        .is_err());

    // D5: Mismatched challenge_id / chunk_index / challenged_at_ms / units > 10_000 fail closed.
    let bad_chal_id = make_spec(
        "other-chal-001",
        5,
        &epoch_nonce,
        17,
        &chunk_digest,
        10_000,
        11_500,
    );
    assert!(ledger.settle_storage_por(&proof, &bad_chal_id, 3).is_err());

    let bad_chunk_idx = make_spec(
        "shared-id-0001",
        5,
        &epoch_nonce,
        18,
        &chunk_digest,
        10_000,
        11_500,
    );
    assert!(ledger
        .settle_storage_por(&proof, &bad_chunk_idx, 3)
        .is_err());

    let bad_ts = make_spec(
        "shared-id-0001",
        5,
        &epoch_nonce,
        17,
        &chunk_digest,
        9_999,
        11_500,
    );
    assert!(ledger.settle_storage_por(&proof, &bad_ts, 3).is_err());

    let good_spec = make_spec(
        "shared-id-0001",
        5,
        &epoch_nonce,
        17,
        &chunk_digest,
        10_000,
        11_500,
    );
    assert!(ledger.settle_storage_por(&proof, &good_spec, 0).is_err());
    assert!(ledger
        .settle_storage_por(&proof, &good_spec, 10_001)
        .is_err());

    // Valid proof succeeds (3 * 40 = 120).
    let credited = ledger.settle_storage_por(&proof, &good_spec, 3)?;
    assert_eq!(credited, 120);
    assert_eq!(ledger.account(&pk_holder).unwrap().time_balance, 120);

    // Replay of same challenge_id fails closed.
    assert!(ledger.settle_storage_por(&proof, &good_spec, 3).is_err());

    // D5: New challenge_id for the SAME (holder, epoch_nonce, chunk_index) MUST fail closed!
    let dup_chunk_proof = SignedStoragePorProof::sign(
        StoragePorClaims {
            challenge_id: "por-chal-dup-02".into(),
            ..valid_claims.clone()
        },
        &k_holder,
    )?;
    let dup_chunk_spec = make_spec(
        "por-chal-dup-02",
        5,
        &epoch_nonce,
        17,
        &chunk_digest,
        10_000,
        11_200,
    );
    assert!(ledger
        .settle_storage_por(&dup_chunk_proof, &dup_chunk_spec, 1)
        .is_err());

    // D5: Namespace separation ("e2:" vs "e3:") allows an E2 relay receipt with the same ID.
    ledger.credit_verified_compute(&pk_recv, 2)?;
    let relay_same_id = SignedRelayTransferReceipt::sign_both(
        RelayTransferClaims {
            version: VERSION,
            room: "kairos-earning-room-01".into(),
            genesis_id: genesis,
            receipt_id: "shared-id-0001".into(),
            relay: pk_holder.clone(),
            receiver: pk_recv,
            payload_sha256: Digest::hash(b"payload-ns-test"),
            units: 1,
            completed_at_ms: 12_000,
        },
        &k_holder,
        &k_recv,
    )?;
    assert!(ledger.settle_relay_receipt(&relay_same_id, 5).is_ok());

    // B4: Prune replay state below epoch 6 clears epoch 5 entries and raises floor monotonically.
    let pruned = ledger.prune_replay_state_below_epoch(6)?;
    assert_eq!(pruned, 3); // 2 replay IDs + 1 PoR claim
    assert_eq!(ledger.seen_replay_count(), 0);
    assert_eq!(ledger.seen_por_claim_count(), 0);
    assert_eq!(ledger.min_accepted_epoch(), 6);
    // Floor cannot roll backward and pruned epoch 5 proofs cannot be replayed!
    assert!(ledger.prune_replay_state_below_epoch(5).is_err());
    assert!(ledger.settle_storage_por(&proof, &good_spec, 1).is_err());
    assert!(ledger.settle_relay_receipt(&relay_same_id, 5).is_err());
    Ok(())
}

#[test]
fn e4_standby_l3_sybil_resistant_demurrage_escrow_retirement_and_snapshot_guards() -> Result<()> {
    let genesis = Digest::hash(b"genesis-earning-standby-04");
    let mut ledger = EarningGuardLedger::new(valid_policy(&genesis))?;

    let k_idle = test_key(10);
    let pk_idle = PublicKey::from_signing_key(&k_idle);
    let pk_unknown = PublicKey::from_signing_key(&test_key(99));

    // L3: Unknown peer or units == 0 MUST fail even when solved_within_deadline == false!
    assert!(ledger
        .settle_standby_microchallenge(&pk_unknown, false, 1)
        .is_err());
    ledger.ensure_account(pk_idle.clone())?;
    assert!(ledger
        .settle_standby_microchallenge(&pk_idle, false, 0)
        .is_err());

    // Pure idle farm with 0 real work earns strictly 0 standby Timē.
    assert_eq!(ledger.settle_standby_microchallenge(&pk_idle, true, 10)?, 0);
    assert_eq!(ledger.account(&pk_idle).unwrap().time_balance, 0);
    assert_eq!(ledger.account(&pk_idle).unwrap().charis_balance, 50);

    // Worker completes 1 unit of E1 compute (100 Timē); max standby = 25 (20.00% exact).
    let k_worker = test_key(11);
    let pk_worker = PublicKey::from_signing_key(&k_worker);
    ledger.ensure_account(pk_worker.clone())?;
    assert_eq!(ledger.credit_verified_compute(&pk_worker, 1)?, 100);
    assert_eq!(
        ledger.settle_standby_microchallenge(&pk_worker, false, 10)?,
        0
    );
    assert_eq!(
        ledger.settle_standby_microchallenge(&pk_worker, true, 100)?,
        25
    );
    let acc = ledger.account(&pk_worker).unwrap();
    assert_eq!(acc.e4_standby_earned, 25);
    assert_eq!(acc.total_earned, 125);
    assert_eq!(acc.e4_standby_earned * 5, acc.total_earned);

    // D4 & B4: Escrow stake blocks retirement until settled; escrow return NEVER inflates total_earned.
    ledger.escrow_stake(&pk_worker, 60)?;
    assert_eq!(ledger.account(&pk_worker).unwrap().time_balance, 65);
    assert_eq!(ledger.account(&pk_worker).unwrap().escrowed_time, 60);
    assert!(ledger.retire_inactive_account(&pk_worker).is_err());
    assert!(ledger.settle_escrow_return(&pk_worker, 60, 61).is_err());
    ledger.settle_escrow_return(&pk_worker, 60, 45)?;
    assert_eq!(ledger.account(&pk_worker).unwrap().escrowed_time, 0);
    assert_eq!(ledger.account(&pk_worker).unwrap().time_balance, 110);
    assert_eq!(ledger.account(&pk_worker).unwrap().total_earned, 125); // Unchanged!
    ledger.retire_inactive_account(&pk_idle)?;
    assert!(ledger.account(&pk_idle).is_none());

    // H5: Small room (< 10 positive-balance peers) never fires demurrage.
    let mut small_ledger = EarningGuardLedger::new(valid_policy(&genesis))?;
    let pk_s1 = PublicKey::from_signing_key(&test_key(20));
    let pk_s2 = PublicKey::from_signing_key(&test_key(21));
    small_ledger.ensure_account(pk_s1.clone())?;
    small_ledger.ensure_account(pk_s2.clone())?;
    small_ledger.credit_verified_compute(&pk_s1, 1)?;
    small_ledger.credit_verified_compute(&pk_s2, 100)?;
    assert!(small_ledger.apply_upper_tail_demurrage()?.is_empty());

    // H5: 9 ordinary peers (100) + 1 whale (10_100) + 100 ZERO-balance Sybils!
    // Zero-balance Sybils MUST NOT depress the 90th-percentile cap below 100.
    let mut dem_ledger = EarningGuardLedger::new(valid_policy(&genesis))?;
    let mut ordinary_pks = Vec::new();
    for seed in 30..39u8 {
        let pk = PublicKey::from_signing_key(&test_key(seed));
        dem_ledger.ensure_account(pk.clone())?;
        dem_ledger.credit_verified_compute(&pk, 1)?; // 100
        ordinary_pks.push(pk);
    }
    let pk_whale = PublicKey::from_signing_key(&test_key(40));
    dem_ledger.ensure_account(pk_whale.clone())?;
    dem_ledger.credit_verified_compute(&pk_whale, 101)?; // 10_100
    for seed in 100..200u8 {
        let sybil = PublicKey::from_signing_key(&test_key(seed));
        dem_ledger.ensure_account(sybil)?; // balance = 0
    }

    let decayed = dem_ledger.apply_upper_tail_demurrage()?;
    assert_eq!(decayed.len(), 1);
    assert_eq!(decayed.get(&pk_whale), Some(&100));
    assert_eq!(dem_ledger.account(&pk_whale).unwrap().time_balance, 10_000);
    assert_eq!(dem_ledger.account(&pk_whale).unwrap().charis_balance, 50);
    for pk in &ordinary_pks {
        let a = dem_ledger.account(pk).unwrap();
        assert_eq!(a.time_balance, 100);
        assert_eq!(a.charis_balance, 50);
    }

    // D6: Cold-reopen snapshot enforces digest, room, genesis, seq floor, and state invariants.
    let env = ledger.export_snapshot()?;
    let raw = serde_json::to_vec(&env)?;
    let parsed: SignedEarningSnapshotEnvelope = parse_bounded_snapshot(&raw)?;
    let seq = ledger.ledger_seq();
    let restored = EarningGuardLedger::restore_snapshot(
        &parsed,
        &env.snapshot_sha256,
        "kairos-earning-room-01",
        &genesis,
        seq,
    )?;
    assert_eq!(restored.ledger_seq(), seq);
    assert_eq!(restored.account(&pk_worker).unwrap().time_balance, 110);

    // Wrong room, wrong genesis, rollback floor, or forged account invariant MUST fail closed.
    assert!(EarningGuardLedger::restore_snapshot(
        &parsed,
        &env.snapshot_sha256,
        "kairos-other-room-02",
        &genesis,
        seq,
    )
    .is_err());
    assert!(EarningGuardLedger::restore_snapshot(
        &parsed,
        &env.snapshot_sha256,
        "kairos-earning-room-01",
        &Digest::hash(b"wrong-genesis"),
        seq,
    )
    .is_err());
    assert!(EarningGuardLedger::restore_snapshot(
        &parsed,
        &env.snapshot_sha256,
        "kairos-earning-room-01",
        &genesis,
        seq + 1,
    )
    .is_err());

    // Forge an internally invalid snapshot (balance > total_earned) with freshly matching hash -> MUST fail!
    let mut forged = parsed;
    forged
        .snapshot
        .accounts
        .get_mut(&pk_worker)
        .unwrap()
        .time_balance = 999_999;
    let forged_bytes = serde_json::to_vec(&forged.snapshot)?;
    let mut domain_buf = Vec::new();
    domain_buf
        .extend_from_slice(kairos_rails::peer_earning_guards::EARNING_SNAPSHOT_DOMAIN.as_bytes());
    domain_buf.push(0);
    domain_buf.extend_from_slice(&forged_bytes);
    forged.snapshot_sha256 = Digest::hash(domain_buf);
    assert!(EarningGuardLedger::restore_snapshot(
        &forged,
        &forged.snapshot_sha256,
        "kairos-earning-room-01",
        &genesis,
        seq,
    )
    .is_err());
    Ok(())
}

#[test]
fn adr18_default_room_earning_policy_enforces_demurrage_charis_and_standby_bounds() -> Result<()> {
    let genesis = Digest::hash(b"genesis-adr18-default-earning");
    let policy = EarningGuardPolicy::default_for_room("kairos-default-room-01", genesis);
    policy.validate()?;
    assert_eq!(policy.upper_tail_demurrage_bps, 100);
    assert_eq!(policy.e4_max_share_bps, 2_000);
    assert_eq!(policy.default_charis_allowance, 2);
    assert!(policy.e1_compute_rate > policy.e2_relay_rate);
    assert!(policy.e2_relay_rate > policy.e4_standby_rate);
    assert!(policy.e3_storage_por_rate > policy.e4_standby_rate);
    let mut ledger = EarningGuardLedger::new(policy)?;
    let pk = PublicKey::from_signing_key(&test_key(88));
    ledger.ensure_account(pk.clone())?;
    assert_eq!(ledger.account(&pk).unwrap().charis_balance, 2);
    Ok(())
}

#[test]
fn sybil_proof_friend_referral_bonus_requires_graduation_and_blocks_replays() -> Result<()> {
    let genesis = Digest::hash(b"genesis-adr18-referral-bonus");
    let policy = EarningGuardPolicy::default_for_room("kairos-ref-room-01", genesis.clone());
    let mut ledger = EarningGuardLedger::new(policy)?;

    let k_ref = test_key(61);
    let k_friend = test_key(62);
    let pk_ref = PublicKey::from_signing_key(&k_ref);
    let pk_friend = PublicKey::from_signing_key(&k_friend);
    ledger.ensure_account(pk_ref.clone())?;
    ledger.ensure_account(pk_friend.clone())?;

    // Self-referral MUST fail closed at signing time.
    assert!(SignedReferralBonus::sign_both(
        ReferralBonusClaims {
            version: VERSION,
            room: "kairos-ref-room-01".into(),
            genesis_id: genesis.clone(),
            referrer: pk_ref.clone(),
            invitee: pk_ref.clone(),
            graduated_day: 35,
        },
        &k_ref,
        &k_ref,
    )
    .is_err());

    let claim = SignedReferralBonus::sign_both(
        ReferralBonusClaims {
            version: VERSION,
            room: "kairos-ref-room-01".into(),
            genesis_id: genesis.clone(),
            referrer: pk_ref.clone(),
            invitee: pk_friend.clone(),
            graduated_day: 35,
        },
        &k_ref,
        &k_friend,
    )?;

    // Un-graduated friend (Sybil key) unlocks 0 turns and fails closed!
    assert!(ledger
        .claim_graduated_referral_bonus(&claim, false)
        .is_err());
    assert_eq!(ledger.account(&pk_ref).unwrap().charis_balance, 2);

    // Once friend graduates 3-part probation, referrer earns +10 non-decayed free Charis turns
    // without inflating total_earned (so E4 standby cap cannot be gamed).
    let bonus = ledger.claim_graduated_referral_bonus(&claim, true)?;
    assert_eq!(bonus, DEFAULT_REFERRAL_BONUS_TURNS);
    assert_eq!(
        ledger.account(&pk_ref).unwrap().charis_balance,
        2 + DEFAULT_REFERRAL_BONUS_TURNS
    );
    assert_eq!(ledger.account(&pk_ref).unwrap().total_earned, 0);
    assert_eq!(ledger.referral_rewards_claimed(&pk_ref), 1);

    // Duplicate claim for the same friend MUST fail closed — including after cold reopen!
    assert!(ledger.claim_graduated_referral_bonus(&claim, true).is_err());
    let env = ledger.export_snapshot()?;
    let mut restored = EarningGuardLedger::restore_snapshot(
        &env,
        &env.snapshot_sha256,
        "kairos-ref-room-01",
        &genesis,
        ledger.ledger_seq(),
    )?;
    assert_eq!(restored.referral_rewards_claimed(&pk_ref), 1);
    assert!(restored
        .claim_graduated_referral_bonus(&claim, true)
        .is_err());
    Ok(())
}
