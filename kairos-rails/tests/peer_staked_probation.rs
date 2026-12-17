//! Integration and adversarial tests for staked invitations, tail-taper bonding,
//! depth-decaying invite-tree audit elevation, 3-part probation, retirement, and
//! cold-reopen snapshot invariant validation (`src/peer_staked_probation.rs`).
use anyhow::Result;
use kairos_rails::{
    peer_governance::{Digest, PublicKey},
    peer_staked_probation::{
        parse_bounded, parse_bounded_snapshot, InviteVouchClaims, OpenProbationEnrollmentClaims,
        ProbationPolicy, SignedInviteVouch, SignedOpenProbationEnrollment,
        SignedProbationSnapshotEnvelope, StakedProbationJournal, PROBATION_SNAPSHOT_DOMAIN,
        VERSION,
    },
};
use p256::ecdsa::SigningKey;

fn test_key(seed: u8) -> SigningKey {
    let mut scalar = [0u8; 32];
    scalar[31] = seed;
    SigningKey::from_slice(&scalar).expect("valid non-zero P-256 test scalar")
}

fn valid_policy(genesis: &Digest) -> ProbationPolicy {
    ProbationPolicy {
        version: VERSION,
        room: "kairos-probation-room-01".into(),
        genesis_id: genesis.clone(),
        min_verified_units: 50,
        min_tenure_days: 30,
        min_distinct_active_days: 10,
        graduation_base_reputation: 1_000,
        min_invite_stake: 100,
        full_bond_days: 180,
        taper_end_days: 365,
        max_tree_flag_depth: 3,
        depth1_audit_boost_bps: 3_000,
        inviter_audit_boost_bps: 2_000,
    }
}

fn sign_invite(
    genesis: &Digest,
    inviter_key: &SigningKey,
    invitee: &PublicKey,
    staked_reputation: u64,
    created_day: u64,
) -> Result<SignedInviteVouch> {
    SignedInviteVouch::sign(
        InviteVouchClaims {
            version: VERSION,
            room: "kairos-probation-room-01".into(),
            genesis_id: genesis.clone(),
            inviter: PublicKey::from_signing_key(inviter_key),
            invitee: invitee.clone(),
            staked_reputation,
            created_day,
        },
        inviter_key,
    )
}

fn graduate_member(
    journal: &mut StakedProbationJournal,
    peer: &PublicKey,
    start_day: u64,
) -> Result<()> {
    // Spread 10 distinct active days across a 30-day window with >= 50 units total.
    for i in 0..9u64 {
        let grad = journal.record_verified_work(peer, 5, start_day + i)?;
        assert!(!grad, "must not graduate before tenure and active days met");
    }
    let grad = journal.record_verified_work(peer, 10, start_day + 30)?;
    assert!(grad, "must graduate once all 3 probation gates hold");
    Ok(())
}

fn rehash_snapshot(env: &mut SignedProbationSnapshotEnvelope) -> Result<()> {
    let raw = serde_json::to_vec(&env.snapshot)?;
    let mut buf = Vec::with_capacity(PROBATION_SNAPSHOT_DOMAIN.len() + 1 + raw.len());
    buf.extend_from_slice(PROBATION_SNAPSHOT_DOMAIN.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&raw);
    env.snapshot_sha256 = Digest::hash(buf);
    Ok(())
}

#[test]
fn probation_enforces_three_gates_min_stake_day_monotonicity_and_active_days_pruning() -> Result<()>
{
    let genesis = Digest::hash(b"genesis-probation-policy-01");

    // Policy fail-closed checks: F4 (depth <= 3), D3 (min_invite_stake > 0), H3 (u64::MAX tenure).
    let mut bad_days = valid_policy(&genesis);
    bad_days.min_distinct_active_days = 32; // exceeds min_tenure_days + 1 (31)
    assert!(StakedProbationJournal::new(bad_days).is_err());

    let mut max_tenure = valid_policy(&genesis);
    max_tenure.min_tenure_days = u64::MAX; // H3: saturating_add(1) must not overflow/panic
    assert!(StakedProbationJournal::new(max_tenure).is_ok());

    let mut bad_taper = valid_policy(&genesis);
    bad_taper.taper_end_days = bad_taper.full_bond_days;
    assert!(StakedProbationJournal::new(bad_taper).is_err());

    let mut bad_depth = valid_policy(&genesis);
    bad_depth.max_tree_flag_depth = 4; // F4: hard cap is 3
    assert!(StakedProbationJournal::new(bad_depth).is_err());

    let mut zero_min_stake = valid_policy(&genesis);
    zero_min_stake.min_invite_stake = 0; // D3: must be > 0
    assert!(StakedProbationJournal::new(zero_min_stake).is_err());

    // Unknown JSON field & duplicate JSON keys rejected.
    let bad_json = serde_json::json!({
        "version": 1,
        "room": "kairos-probation-room-01",
        "genesis_id": genesis.as_str(),
        "min_verified_units": 50,
        "min_tenure_days": 30,
        "min_distinct_active_days": 10,
        "graduation_base_reputation": 1000,
        "min_invite_stake": 100,
        "full_bond_days": 180,
        "taper_end_days": 365,
        "max_tree_flag_depth": 3,
        "depth1_audit_boost_bps": 3000,
        "inviter_audit_boost_bps": 2000,
        "rogue_field": true
    });
    assert!(serde_json::from_value::<ProbationPolicy>(bad_json).is_err());

    let dup_json = format!(
        r#"{{"version":1,"version":1,"room":"kairos-probation-room-01","genesis_id":"{}","min_verified_units":50,"min_tenure_days":30,"min_distinct_active_days":10,"graduation_base_reputation":1000,"min_invite_stake":100,"full_bond_days":180,"taper_end_days":365,"max_tree_flag_depth":3,"depth1_audit_boost_bps":3000,"inviter_audit_boost_bps":2000}}"#,
        genesis.as_str()
    );
    assert!(parse_bounded::<ProbationPolicy>(dup_json.as_bytes()).is_err());

    let mut journal = StakedProbationJournal::new(valid_policy(&genesis))?;
    let k_founder = test_key(1);
    let k_alice = test_key(2);
    let k_bob = test_key(3);
    let k_charlie = test_key(4);
    let pk_founder = PublicKey::from_signing_key(&k_founder);
    let pk_alice = PublicKey::from_signing_key(&k_alice);
    let pk_bob = PublicKey::from_signing_key(&k_bob);
    let pk_charlie = PublicKey::from_signing_key(&k_charlie);

    // M5: register_founder increments probation_seq.
    assert_eq!(journal.probation_seq(), 0);
    journal.register_founder(pk_founder.clone(), 5_000, 10)?;
    assert_eq!(journal.probation_seq(), 1);
    assert_eq!(journal.last_seen_day(), 10);

    // Self-invite refused.
    assert!(sign_invite(&genesis, &k_founder, &pk_founder, 500, 10).is_err());

    // D3: Stake below min_invite_stake (99 < 100) refused.
    let dust_vouch = sign_invite(&genesis, &k_founder, &pk_alice, 99, 10)?;
    assert!(journal.apply_staked_invite(&dust_vouch, 10).is_err());

    // D3: Backdated created_day (day 0 vs current_day 10) refused!
    let backdated = sign_invite(&genesis, &k_founder, &pk_alice, 500, 0)?;
    assert!(journal.apply_staked_invite(&backdated, 10).is_err());

    // D3: Forward-dated created_day (day 11 vs current_day 10) refused!
    let future_vouch = sign_invite(&genesis, &k_founder, &pk_alice, 500, 11)?;
    assert!(journal.apply_staked_invite(&future_vouch, 10).is_err());

    // Founder invites Alice with 500 staked reputation on day 10.
    let vouch_a = sign_invite(&genesis, &k_founder, &pk_alice, 500, 10)?;
    journal.apply_staked_invite(&vouch_a, 10)?;
    assert_eq!(journal.probation_seq(), 2);
    assert_eq!(journal.member(&pk_founder).unwrap().staked_rep_locked, 500);
    assert!(!journal.member(&pk_alice).unwrap().graduated);

    // Probation peer Alice cannot invite Bob.
    let illegal_vouch = sign_invite(&genesis, &k_alice, &pk_bob, 100, 11)?;
    assert!(journal.apply_staked_invite(&illegal_vouch, 11).is_err());

    // 1-day burst attack: Alice does 500 units on day 10, sits idle until day 45, does 1 unit -> only 2 active days.
    assert!(!journal.record_verified_work(&pk_alice, 500, 10)?);
    assert!(!journal.record_verified_work(&pk_alice, 1, 45)?);
    assert!(!journal.member(&pk_alice).unwrap().graduated);

    // D3: Day rollback (day 44 < last_seen_day 45) refused!
    assert!(journal.record_verified_work(&pk_alice, 1, 44).is_err());

    // Complete remaining 8 distinct active days (days 46..=53 -> 10 total distinct days).
    for d in 46..=52u64 {
        assert!(!journal.record_verified_work(&pk_alice, 1, d)?);
    }
    assert!(journal.record_verified_work(&pk_alice, 1, 53)?);
    let alice_state = journal.member(&pk_alice).unwrap();
    assert!(alice_state.graduated);
    assert_eq!(alice_state.reputation, 1_000);
    // B4: active_days cleared upon graduation and does NOT grow on post-graduation work!
    assert!(alice_state.active_days.is_empty());
    let seq_before_post = journal.probation_seq();
    assert!(journal.record_verified_work(&pk_alice, 5, 54)?);
    assert!(journal.member(&pk_alice).unwrap().active_days.is_empty());
    assert_eq!(journal.probation_seq(), seq_before_post + 1);

    // Now graduated Alice CAN invite Bob (with 1-day skew allowed: created_day=54 at current_day=55).
    let vouch_b = sign_invite(&genesis, &k_alice, &pk_bob, 300, 54)?;
    journal.apply_staked_invite(&vouch_b, 55)?;
    assert_eq!(journal.member(&pk_alice).unwrap().staked_rep_locked, 300);
    assert_eq!(
        journal.member(&pk_alice).unwrap().available_reputation(),
        700
    );
    assert_eq!(
        journal.member(&pk_bob).unwrap().lineage_root,
        pk_founder.id()
    );

    // M4: Slashing an ungraduated probation peer resets verified_units, active_days, and joined_day!
    let vouch_c = sign_invite(&genesis, &k_founder, &pk_charlie, 200, 55)?;
    journal.apply_staked_invite(&vouch_c, 55)?;
    for d in 55..63u64 {
        assert!(!journal.record_verified_work(&pk_charlie, 10, d)?);
    }
    assert_eq!(journal.member(&pk_charlie).unwrap().verified_units, 80);
    assert_eq!(journal.member(&pk_charlie).unwrap().active_days.len(), 8);
    let slash_c = journal.slash_and_propagate(&pk_charlie, 100, 70)?;
    assert_eq!(slash_c.time_confiscated, 0);
    let c_after = journal.member(&pk_charlie).unwrap();
    assert!(!c_after.graduated);
    assert_eq!(c_after.verified_units, 0);
    assert!(c_after.active_days.is_empty());
    assert_eq!(c_after.joined_day, 70);

    // B4: Slashed zero-rep peer with inactive bond can be retired; active-bond Bob cannot!
    assert!(journal.retire_slashed_peer(&pk_bob).is_err());
    journal.retire_slashed_peer(&pk_charlie)?;
    assert!(journal.member(&pk_charlie).is_none());
    Ok(())
}

#[test]
fn tail_taper_bond_m2_zero_effective_boost_guard_and_day_365_release() -> Result<()> {
    let genesis = Digest::hash(b"genesis-probation-taper-02");
    let policy = valid_policy(&genesis);
    let mut journal = StakedProbationJournal::new(policy.clone())?;

    let k_founder = test_key(10);
    let k_sleeper = test_key(11);
    let k_honest = test_key(12);
    let k_late_slash = test_key(13);
    let pk_founder = PublicKey::from_signing_key(&k_founder);
    let pk_sleeper = PublicKey::from_signing_key(&k_sleeper);
    let pk_honest = PublicKey::from_signing_key(&k_honest);
    let pk_late = PublicKey::from_signing_key(&k_late_slash);

    journal.register_founder(pk_founder.clone(), 5_000, 0)?;

    journal.apply_staked_invite(
        &sign_invite(&genesis, &k_founder, &pk_sleeper, 1_000, 0)?,
        0,
    )?;
    journal.apply_staked_invite(&sign_invite(&genesis, &k_founder, &pk_honest, 1_000, 0)?, 0)?;
    journal.apply_staked_invite(&sign_invite(&genesis, &k_founder, &pk_late, 500, 0)?, 0)?;

    // Exact integer tail-taper curve checks on 1_000 staked rep (full=180, end=365, span=185).
    let bond = journal.bond(&pk_sleeper).unwrap();
    assert_eq!(bond.effective_stake(0, &policy), 1_000);
    assert_eq!(bond.effective_stake(180, &policy), 1_000);
    assert_eq!(bond.effective_stake(220, &policy), 783);
    assert_eq!(bond.effective_stake(364, &policy), 5);
    assert_eq!(bond.effective_stake(365, &policy), 0);

    // Sleeper cell graduates early, waits past day 180, then attacks on day 220.
    graduate_member(&mut journal, &pk_sleeper, 0)?;
    let outcome = journal.slash_and_propagate(&pk_sleeper, 800, 220)?;
    assert_eq!(outcome.time_confiscated, 0);
    assert_eq!(outcome.reputation_burned, 800);
    assert_eq!(outcome.inviter_bond_burned, 783);
    assert_eq!(journal.member(&pk_founder).unwrap().reputation, 5_000 - 783);
    assert_eq!(
        journal.member(&pk_founder).unwrap().staked_rep_locked,
        1_500
    );
    assert_eq!(
        journal.member(&pk_founder).unwrap().audit_boost_bps,
        policy.inviter_audit_boost_bps
    );

    // Honest invitee's bond cannot be released at day 364, then releases cleanly at day 365.
    assert!(!journal.release_expired_bond(&pk_honest, 364)?);
    assert!(journal.release_expired_bond(&pk_honest, 365)?);
    assert_eq!(journal.member(&pk_founder).unwrap().staked_rep_locked, 500);
    assert!(!journal.release_expired_bond(&pk_honest, 366)?);

    // M2: Slashing `pk_late` at day 370 (past taper_end_days=365 -> effective == 0) unlocks
    // inviter's 500 stake WITHOUT burning reputation and WITHOUT adding inviter_audit_boost_bps!
    let founder_boost_before = journal.member(&pk_founder).unwrap().audit_boost_bps;
    let founder_rep_before = journal.member(&pk_founder).unwrap().reputation;
    let late_out = journal.slash_and_propagate(&pk_late, 100, 370)?;
    assert_eq!(late_out.inviter_bond_burned, 0);
    assert_eq!(journal.member(&pk_founder).unwrap().staked_rep_locked, 0);
    assert_eq!(
        journal.member(&pk_founder).unwrap().reputation,
        founder_rep_before
    );
    assert_eq!(
        journal.member(&pk_founder).unwrap().audit_boost_bps,
        founder_boost_before
    );
    Ok(())
}

#[test]
fn depth_decaying_tree_flagging_and_cold_reopen_state_validation() -> Result<()> {
    let genesis = Digest::hash(b"genesis-probation-tree-03");
    let mut journal = StakedProbationJournal::new(valid_policy(&genesis))?;

    let k_root = test_key(20);
    let k1 = test_key(21);
    let k2 = test_key(22);
    let k3 = test_key(23);
    let k4 = test_key(24);
    let k5 = test_key(25);

    let pk_root = PublicKey::from_signing_key(&k_root);
    let pk1 = PublicKey::from_signing_key(&k1);
    let pk2 = PublicKey::from_signing_key(&k2);
    let pk3 = PublicKey::from_signing_key(&k3);
    let pk4 = PublicKey::from_signing_key(&k4);
    let pk5 = PublicKey::from_signing_key(&k5);

    journal.register_founder(pk_root.clone(), 5_000, 0)?;

    // Build 5-hop invite chain: root -> n1 -> n2 -> n3 -> n4 -> n5.
    journal.apply_staked_invite(&sign_invite(&genesis, &k_root, &pk1, 400, 0)?, 0)?;
    graduate_member(&mut journal, &pk1, 0)?;

    journal.apply_staked_invite(&sign_invite(&genesis, &k1, &pk2, 200, 31)?, 31)?;
    graduate_member(&mut journal, &pk2, 31)?;

    journal.apply_staked_invite(&sign_invite(&genesis, &k2, &pk3, 200, 62)?, 62)?;
    graduate_member(&mut journal, &pk3, 62)?;

    journal.apply_staked_invite(&sign_invite(&genesis, &k3, &pk4, 200, 93)?, 93)?;
    graduate_member(&mut journal, &pk4, 93)?;

    journal.apply_staked_invite(&sign_invite(&genesis, &k4, &pk5, 200, 124)?, 124)?;

    // Tampered SignedInviteVouch MUST fail signature verification.
    let mut tampered = sign_invite(
        &genesis,
        &k_root,
        &PublicKey::from_signing_key(&test_key(26)),
        100,
        130,
    )?;
    tampered.claims.staked_reputation = 999;
    assert!(journal.apply_staked_invite(&tampered, 130).is_err());

    // Slash n1 on day 140: depth1=3000 -> n2=+3000, n3=+1500, n4=+750, n5=0 (beyond depth 3).
    let outcome = journal.slash_and_propagate(&pk1, 600, 140)?;
    assert_eq!(outcome.time_confiscated, 0);
    assert_eq!(outcome.reputation_burned, 600);
    assert_eq!(outcome.inviter_bond_burned, 400);
    assert_eq!(outcome.flagged_descendants_bps.len(), 3);
    assert_eq!(outcome.flagged_descendants_bps.get(&pk2), Some(&3_000));
    assert_eq!(outcome.flagged_descendants_bps.get(&pk3), Some(&1_500));
    assert_eq!(outcome.flagged_descendants_bps.get(&pk4), Some(&750));
    assert!(!outcome.flagged_descendants_bps.contains_key(&pk5));

    // Cold-reopen snapshot verification with room, genesis, anti-rollback, and state checks.
    let envelope = journal.export_snapshot()?;
    let raw = serde_json::to_vec(&envelope)?;
    let parsed: SignedProbationSnapshotEnvelope = parse_bounded_snapshot(&raw)?;
    let current_seq = journal.probation_seq();
    let restored = StakedProbationJournal::restore_snapshot(
        &parsed,
        &envelope.snapshot_sha256,
        "kairos-probation-room-01",
        &genesis,
        current_seq,
    )?;
    assert_eq!(restored.probation_seq(), current_seq);
    assert_eq!(restored.member(&pk4).unwrap().audit_boost_bps, 750);

    // Rollback, wrong room, wrong genesis, or wrong digest MUST fail closed.
    assert!(StakedProbationJournal::restore_snapshot(
        &parsed,
        &envelope.snapshot_sha256,
        "kairos-probation-room-01",
        &genesis,
        current_seq + 1,
    )
    .is_err());
    assert!(StakedProbationJournal::restore_snapshot(
        &parsed,
        &envelope.snapshot_sha256,
        "kairos-wrong-room-99",
        &genesis,
        current_seq,
    )
    .is_err());
    assert!(StakedProbationJournal::restore_snapshot(
        &parsed,
        &envelope.snapshot_sha256,
        "kairos-probation-room-01",
        &Digest::hash(b"wrong-genesis"),
        current_seq,
    )
    .is_err());

    // D6: Forged cycle in snapshot invite forest (root invited_by n2) MUST fail validate_state!
    let mut cyclic = parsed.clone();
    cyclic
        .snapshot
        .members
        .get_mut(&pk_root)
        .unwrap()
        .invited_by = Some(pk2.clone());
    cyclic
        .snapshot
        .children
        .entry(pk2)
        .or_default()
        .push(pk_root);
    rehash_snapshot(&mut cyclic)?;
    assert!(StakedProbationJournal::restore_snapshot(
        &cyclic,
        &cyclic.snapshot_sha256,
        "kairos-probation-room-01",
        &genesis,
        current_seq,
    )
    .is_err());

    // D6: Forged staked_rep_locked mismatch MUST fail validate_state!
    let mut bad_lock = parsed;
    bad_lock
        .snapshot
        .members
        .get_mut(&pk1)
        .unwrap()
        .staked_rep_locked = 0;
    rehash_snapshot(&mut bad_lock)?;
    assert!(StakedProbationJournal::restore_snapshot(
        &bad_lock,
        &bad_lock.snapshot_sha256,
        "kairos-probation-room-01",
        &genesis,
        current_seq,
    )
    .is_err());
    Ok(())
}

#[test]
fn layered_open_entry_self_enrollment_graduates_via_three_part_probation() -> Result<()> {
    let genesis = Digest::hash(b"genesis-open-entry-adr18");
    let policy = ProbationPolicy::default_for_room("kairos-open-room-01", genesis.clone());
    assert_eq!(policy.min_tenure_days, 30);
    assert_eq!(policy.min_distinct_active_days, 10);
    assert_eq!(policy.full_bond_days, 180);
    assert_eq!(policy.taper_end_days, 365);

    let mut journal = StakedProbationJournal::new(policy)?;
    let newcomer_key = test_key(77);
    let newcomer_pk = PublicKey::from_signing_key(&newcomer_key);

    let enroll = SignedOpenProbationEnrollment::sign(
        OpenProbationEnrollmentClaims {
            version: VERSION,
            room: "kairos-open-room-01".into(),
            genesis_id: genesis.clone(),
            peer: newcomer_pk.clone(),
            created_day: 100,
        },
        &newcomer_key,
    )?;
    // Backdating beyond 1 day fails closed.
    assert!(journal.enroll_open_probation(&enroll, 102).is_err());
    journal.enroll_open_probation(&enroll, 100)?;
    // Duplicate enrollment fails closed.
    assert!(journal.enroll_open_probation(&enroll, 100).is_err());

    let member = journal.member(&newcomer_pk).unwrap();
    assert!(member.invited_by.is_none());
    assert!(!member.graduated);
    assert_eq!(member.reputation, 0);

    // Graduate via 10 distinct active days, >= 10 units, >= 30 calendar days.
    for offset in 0..9u64 {
        assert!(!journal.record_verified_work(&newcomer_pk, 1, 100 + offset)?);
    }
    assert!(!journal.record_verified_work(&newcomer_pk, 2, 129)?); // Day 29 < 30 tenure
    assert!(journal.record_verified_work(&newcomer_pk, 1, 130)?); // Day 30 graduates!
    assert!(journal.member(&newcomer_pk).unwrap().graduated);

    let env = journal.export_snapshot()?;
    let restored = StakedProbationJournal::restore_snapshot(
        &env,
        &env.snapshot_sha256,
        "kairos-open-room-01",
        &genesis,
        journal.probation_seq(),
    )?;
    assert!(restored.member(&newcomer_pk).unwrap().graduated);
    Ok(())
}
