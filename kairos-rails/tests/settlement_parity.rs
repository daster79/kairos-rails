//! Cross-implementation settlement behavior, including cold reopen and atomic failures.

use anyhow::Result;
use kairos_rails::{
    peer_earning_guards::{
        EarningGuardLedger, EarningGuardPolicy, RelayTransferClaims, SignedEarningSnapshotEnvelope,
        SignedRelayTransferReceipt, EARNING_SNAPSHOT_DOMAIN, VERSION,
    },
    peer_governance::{Digest, PublicKey},
};
use p256::ecdsa::SigningKey;

const ROOM: &str = "settlement-parity";

fn genesis() -> Digest {
    Digest::hash(b"settlement-parity-genesis")
}

fn ledger() -> Result<EarningGuardLedger> {
    EarningGuardLedger::new(EarningGuardPolicy::default_for_room(ROOM, genesis()))
}

fn key(seed: u8) -> SigningKey {
    let mut scalar = [0u8; 32];
    scalar[31] = seed;
    SigningKey::from_slice(&scalar).expect("valid test key")
}

fn peer(seed: u8) -> PublicKey {
    PublicKey::from_signing_key(&key(seed))
}

fn receipt(id: &str, relay: u8, receiver: u8, units: u64) -> Result<SignedRelayTransferReceipt> {
    SignedRelayTransferReceipt::sign_both(
        RelayTransferClaims {
            version: VERSION,
            room: ROOM.into(),
            genesis_id: genesis(),
            receipt_id: id.into(),
            relay: peer(relay),
            receiver: peer(receiver),
            payload_sha256: Digest::hash(b"settlement-parity-payload"),
            units,
            completed_at_ms: 1_000,
        },
        &key(relay),
        &key(receiver),
    )
}

fn reopen(snapshot: &SignedEarningSnapshotEnvelope) -> Result<EarningGuardLedger> {
    EarningGuardLedger::restore_snapshot(
        snapshot,
        &snapshot.snapshot_sha256,
        ROOM,
        &genesis(),
        snapshot.snapshot.ledger_seq,
    )
}

// Fixtures representing a previously persisted state must carry the matching domain hash.
fn rehash(snapshot: &mut SignedEarningSnapshotEnvelope) -> Result<()> {
    let mut bytes = EARNING_SNAPSHOT_DOMAIN.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend(serde_json::to_vec(&snapshot.snapshot)?);
    snapshot.snapshot_sha256 = Digest::hash(bytes);
    Ok(())
}

#[test]
fn completed_work_units_vest_all_escrow_at_threshold() -> Result<()> {
    let mut ledger = ledger()?;
    let worker = peer(21);
    ledger.ensure_account(worker.clone())?;

    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 1, 2)?,
        (100, 0)
    );
    assert_eq!(ledger.account(&worker).unwrap().time_balance, 0);
    assert_eq!(ledger.account(&worker).unwrap().total_earned, 0);
    assert_eq!(ledger.settle_standby_microchallenge(&worker, true, 10)?, 0);

    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 1, 2)?,
        (0, 200)
    );
    assert_eq!(ledger.account(&worker).unwrap().time_balance, 200);
    assert_eq!(ledger.account(&worker).unwrap().total_earned, 200);
    assert_eq!(ledger.unvested_e1_balance(&worker), 0);

    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 1, 2)?,
        (100, 0)
    );
    assert_eq!(ledger.account(&worker).unwrap().time_balance, 200);
    assert_eq!(ledger.unvested_e1_balance(&worker), 100);

    let other = peer(22);
    ledger.ensure_account(other.clone())?;
    assert_eq!(
        ledger.credit_verified_compute_escrowed(&other, 2, 2)?,
        (0, 200)
    );
    assert_eq!(ledger.unvested_e1_balance(&other), 0);
    assert_eq!(ledger.unvested_e1_balance(&worker), 100);
    assert_eq!(ledger.account(&other).unwrap().time_balance, 200);
    Ok(())
}

#[test]
fn overshoot_forfeiture_and_zero_window_match_settlement_rules() -> Result<()> {
    let mut ledger = ledger()?;
    let worker = peer(21);
    ledger.ensure_account(worker.clone())?;

    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 2, 3)?,
        (200, 0)
    );
    // The entire batch vests at or beyond the threshold, including any excess units.
    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 2, 3)?,
        (0, 400)
    );
    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 2, 3)?,
        (200, 0)
    );
    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 1, 0)?,
        (200, 100)
    );
    assert_eq!(ledger.account(&worker).unwrap().time_balance, 500);
    assert_eq!(ledger.account(&worker).unwrap().total_earned, 500);
    assert_eq!(ledger.forfeit_unvested_e1_escrow(&worker)?, 200);
    assert_eq!(ledger.forfeit_unvested_e1_escrow(&worker)?, 0);
    assert_eq!(ledger.account(&worker).unwrap().time_balance, 500);
    assert_eq!(ledger.account(&worker).unwrap().total_earned, 500);
    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 1, 3)?,
        (100, 0)
    );
    assert_eq!(ledger.account(&worker).unwrap().time_balance, 500);
    assert_eq!(ledger.account(&worker).unwrap().charis_balance, 2);
    Ok(())
}

#[test]
fn persisted_escrow_credit_vectors_recover_completed_units_on_reopen() -> Result<()> {
    let mut original = ledger()?;
    let worker = peer(21);
    original.ensure_account(worker.clone())?;
    original.credit_verified_compute_escrowed(&worker, 2, 5)?;
    original.credit_verified_compute_escrowed(&worker, 1, 5)?;
    let snapshot = original.export_snapshot()?;
    assert_eq!(
        snapshot.snapshot.unvested_e1_escrow.get(&worker),
        Some(&vec![200, 100])
    );

    let mut ledger = reopen(&snapshot)?;
    assert_eq!(ledger.export_snapshot()?, snapshot);
    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 2, 5)?,
        (0, 500)
    );
    assert_eq!(ledger.account(&worker).unwrap().time_balance, 500);
    assert!(ledger
        .export_snapshot()?
        .snapshot
        .unvested_e1_escrow
        .is_empty());
    Ok(())
}

#[test]
fn escrow_arithmetic_and_sequence_failures_leave_the_snapshot_unchanged() -> Result<()> {
    let worker = peer(21);
    let mut policy = EarningGuardPolicy::default_for_room(ROOM, genesis());
    policy.e1_compute_rate = u64::MAX;
    let mut ledger = EarningGuardLedger::new(policy)?;
    ledger.ensure_account(worker.clone())?;
    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 1, 2)?,
        (u64::MAX, 0)
    );
    let snapshot = ledger.export_snapshot()?;
    // Reward multiplication and accumulated escrow overflow must both be atomic.
    assert!(ledger
        .credit_verified_compute_escrowed(&worker, 2, 2)
        .is_err());
    assert_eq!(ledger.export_snapshot()?, snapshot);
    assert!(ledger
        .credit_verified_compute_escrowed(&worker, 1, 2)
        .is_err());
    assert_eq!(ledger.export_snapshot()?, snapshot);

    let mut ordinary = self::ledger()?;
    ordinary.ensure_account(worker.clone())?;
    ordinary.credit_verified_compute_escrowed(&worker, 1, 2)?;
    let mut fixture = ordinary.export_snapshot()?;
    let account = fixture.snapshot.accounts.get_mut(&worker).unwrap();
    account.total_earned = u64::MAX;
    account.time_balance = 1;
    rehash(&mut fixture)?;
    let mut restored = reopen(&fixture)?;
    // The balance addition fits, but total earned does not. Neither can change.
    assert!(restored
        .credit_verified_compute_escrowed(&worker, 1, 2)
        .is_err());
    assert_eq!(restored.export_snapshot()?, fixture);

    fixture
        .snapshot
        .accounts
        .get_mut(&worker)
        .unwrap()
        .time_balance = u64::MAX;
    rehash(&mut fixture)?;
    let mut restored = reopen(&fixture)?;
    assert!(restored
        .credit_verified_compute_escrowed(&worker, 1, 2)
        .is_err());
    assert_eq!(restored.export_snapshot()?, fixture);

    fixture
        .snapshot
        .accounts
        .get_mut(&worker)
        .unwrap()
        .time_balance = 0;
    fixture
        .snapshot
        .accounts
        .get_mut(&worker)
        .unwrap()
        .total_earned = 0;
    fixture.snapshot.ledger_seq = u64::MAX;
    rehash(&mut fixture)?;
    let mut restored = reopen(&fixture)?;
    assert!(restored
        .credit_verified_compute_escrowed(&worker, 1, 2)
        .is_err());
    assert_eq!(restored.export_snapshot()?, fixture);
    assert!(restored.forfeit_unvested_e1_escrow(&worker).is_err());
    assert_eq!(restored.export_snapshot()?, fixture);
    Ok(())
}

#[test]
fn bidirectional_relay_uses_one_cap_per_pair_per_epoch() -> Result<()> {
    let mut ledger = ledger()?;
    for seed in [21, 22, 23] {
        let peer = peer(seed);
        ledger.ensure_account(peer.clone())?;
        ledger.credit_verified_compute(&peer, 100)?;
    }
    let forward = receipt("relay-forward", 21, 22, 5)?;
    let reverse = receipt("relay-reverse", 22, 21, 1)?;
    let outcome = ledger.settle_relay_receipt_capped(&forward, 1, 5)?;
    assert_eq!(outcome.relay_net_delta, 75);
    assert_eq!(outcome.receiver_net_delta, -125);
    assert_eq!(outcome.combined_sybil_net, -50);
    let snapshot = ledger.export_snapshot()?;
    assert!(ledger.settle_relay_receipt_capped(&reverse, 1, 5).is_err());
    assert_eq!(ledger.export_snapshot()?, snapshot);

    let mut ledger = reopen(&snapshot)?;
    assert!(ledger.settle_relay_receipt_capped(&reverse, 1, 5).is_err());
    assert_eq!(ledger.export_snapshot()?, snapshot);
    ledger.settle_relay_receipt_capped(&receipt("other-pair", 21, 23, 5)?, 1, 5)?;
    ledger.settle_relay_receipt_capped(&reverse, 2, 5)?;
    assert_eq!(ledger.seen_replay_count(), 3);
    assert_eq!(ledger.account(&peer(21)).unwrap().time_balance, 10_125);
    assert_eq!(ledger.account(&peer(22)).unwrap().time_balance, 9_890);
    assert_eq!(ledger.account(&peer(23)).unwrap().time_balance, 9_875);
    Ok(())
}

#[test]
fn legacy_directional_relay_counters_share_the_cap_after_reopen() -> Result<()> {
    let mut original = ledger()?;
    let left = peer(21);
    let right = peer(22);
    for peer in [&left, &right] {
        original.ensure_account(peer.clone())?;
        original.credit_verified_compute(peer, 100)?;
    }
    original.settle_relay_receipt(&receipt("legacy-forward", 21, 22, 2)?, 1)?;
    original.settle_relay_receipt(&receipt("legacy-reverse", 22, 21, 2)?, 1)?;
    let mut fixture = original.export_snapshot()?;
    fixture
        .snapshot
        .pair_epoch_e2_units
        .insert(format!("{}:{}:1", left.as_str(), right.as_str()), 2);
    fixture
        .snapshot
        .pair_epoch_e2_units
        .insert(format!("{}:{}:1", right.as_str(), left.as_str()), 2);
    rehash(&mut fixture)?;

    let mut ledger = reopen(&fixture)?;
    assert_eq!(ledger.export_snapshot()?, fixture);
    assert!(ledger
        .settle_relay_receipt_capped(&receipt("too-many", 21, 22, 2)?, 1, 5)
        .is_err());
    assert_eq!(ledger.export_snapshot()?, fixture);
    ledger.settle_relay_receipt_capped(&receipt("last-unit", 22, 21, 1)?, 1, 5)?;
    let snapshot = ledger.export_snapshot()?;
    assert_eq!(snapshot.snapshot.pair_epoch_e2_units.len(), 1);
    let (first, second) = if left < right {
        (left, right)
    } else {
        (right, left)
    };
    let canonical_pair = format!("{}:{}:1", first.as_str(), second.as_str());
    assert_eq!(
        snapshot.snapshot.pair_epoch_e2_units.get(&canonical_pair),
        Some(&5)
    );
    assert!(ledger
        .settle_relay_receipt_capped(&receipt("after-limit", 21, 22, 1)?, 1, 5)
        .is_err());
    assert_eq!(ledger.export_snapshot()?, snapshot);
    Ok(())
}

#[test]
fn failed_relay_settlements_do_not_consume_cap_or_replay_budget() -> Result<()> {
    let mut ledger = ledger()?;
    let left = peer(21);
    let right = peer(22);
    ledger.ensure_account(left.clone())?;
    ledger.ensure_account(right.clone())?;
    ledger.credit_verified_compute(&left, 100)?;
    let relay = receipt("relay-retry", 21, 22, 5)?;
    let insufficient = ledger.export_snapshot()?;
    assert!(ledger.settle_relay_receipt_capped(&relay, 1, 5).is_err());
    assert_eq!(ledger.export_snapshot()?, insufficient);
    ledger.credit_verified_compute(&right, 100)?;

    let funded = ledger.export_snapshot()?;
    let mut tampered = relay.clone();
    tampered.claims.units = 4;
    assert!(ledger.settle_relay_receipt_capped(&tampered, 1, 5).is_err());
    assert_eq!(ledger.export_snapshot()?, funded);
    ledger.settle_relay_receipt_capped(&relay, 1, 5)?;
    let settled = ledger.export_snapshot()?;
    // Raising the cap for this test ensures a replay failure occurs independently of the cap.
    assert!(ledger.settle_relay_receipt_capped(&relay, 1, 10).is_err());
    assert_eq!(ledger.export_snapshot()?, settled);

    let mut fixture = settled;
    fixture.snapshot.ledger_seq = u64::MAX;
    rehash(&mut fixture)?;
    let mut restored = reopen(&fixture)?;
    assert!(restored
        .settle_relay_receipt_capped(&receipt("seq-overflow", 22, 21, 1)?, 2, 5)
        .is_err());
    assert_eq!(restored.export_snapshot()?, fixture);
    Ok(())
}

#[test]
fn flat_demurrage_preserves_liquid_debit_limit_and_per_account_rounding() -> Result<()> {
    let mut fully_staked = ledger()?;
    let left = peer(21);
    let right = peer(22);
    fully_staked.ensure_account(left.clone())?;
    fully_staked.credit_verified_compute(&left, 100)?;
    fully_staked.escrow_stake(&left, 10_000)?;
    assert!(fully_staked
        .apply_flat_sybil_invariant_demurrage()?
        .is_empty());
    assert_eq!(fully_staked.account(&left).unwrap().escrowed_time, 10_000);

    let mut split = ledger()?;
    for peer in [&left, &right] {
        split.ensure_account(peer.clone())?;
        split.credit_verified_compute(peer, 1)?;
    }
    split.settle_relay_receipt_capped(&receipt("rounding", 21, 22, 1)?, 1, 5)?;
    assert_eq!(split.account(&left).unwrap().time_balance, 115);
    assert_eq!(split.account(&right).unwrap().time_balance, 75);
    let loss = split.apply_flat_sybil_invariant_demurrage()?;
    assert_eq!(loss.get(&left), Some(&1));
    assert_eq!(loss.get(&right), None);
    assert_eq!(loss.values().sum::<u64>(), 1);
    Ok(())
}

#[test]
fn account_retirement_cannot_orphan_pending_compute_credits() -> Result<()> {
    let mut ledger = ledger()?;
    let worker = peer(21);
    ledger.ensure_account(worker.clone())?;
    ledger.credit_verified_compute_escrowed(&worker, 1, 2)?;
    let pending = ledger.export_snapshot()?;

    assert!(ledger.retire_inactive_account(&worker).is_err());
    assert_eq!(ledger.export_snapshot()?, pending);
    assert_eq!(ledger.forfeit_unvested_e1_escrow(&worker)?, 100);
    ledger.retire_inactive_account(&worker)?;
    assert!(ledger.account(&worker).is_none());
    assert!(ledger
        .export_snapshot()?
        .snapshot
        .unvested_e1_escrow
        .is_empty());
    ledger.ensure_account(worker.clone())?;
    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 1, 2)?,
        (100, 0)
    );
    assert_eq!(
        ledger.credit_verified_compute_escrowed(&worker, 1, 2)?,
        (0, 200)
    );
    ledger.retire_inactive_account(&worker)?;
    assert!(ledger.account(&worker).is_none());
    Ok(())
}

#[test]
fn legacy_orphaned_escrow_fails_closed_but_empty_queues_remain_compatible() -> Result<()> {
    let mut ledger = ledger()?;
    let worker = peer(21);
    ledger.ensure_account(worker.clone())?;
    ledger.credit_verified_compute_escrowed(&worker, 1, 2)?;
    let mut fixture = ledger.export_snapshot()?;
    // Older ledgers could remove the account while leaving its pending queue behind.
    fixture.snapshot.accounts.remove(&worker);
    rehash(&mut fixture)?;
    let before = serde_json::to_vec(&fixture)?;
    assert!(reopen(&fixture).is_err());
    assert_eq!(serde_json::to_vec(&fixture)?, before);

    // A historical empty queue carries no earnings and can be retained byte-for-byte.
    fixture
        .snapshot
        .unvested_e1_escrow
        .get_mut(&worker)
        .unwrap()
        .clear();
    rehash(&mut fixture)?;
    let mut ledger = reopen(&fixture)?;
    assert_eq!(ledger.export_snapshot()?, fixture);
    assert_eq!(ledger.unvested_e1_balance(&worker), 0);
    ledger.ensure_account(worker.clone())?;
    ledger.retire_inactive_account(&worker)?;
    assert!(ledger
        .export_snapshot()?
        .snapshot
        .unvested_e1_escrow
        .is_empty());
    Ok(())
}

#[test]
fn epoch_pruning_clears_current_and_legacy_pair_caps_below_floor() -> Result<()> {
    let mut ledger = ledger()?;
    let left = peer(21);
    let right = peer(22);
    for peer in [&left, &right] {
        ledger.ensure_account(peer.clone())?;
        ledger.credit_verified_compute(peer, 100)?;
    }
    let legacy_forward = receipt("legacy-epoch-forward", 21, 22, 2)?;
    let legacy_reverse = receipt("legacy-epoch-reverse", 22, 21, 2)?;
    ledger.settle_relay_receipt(&legacy_forward, 1)?;
    ledger.settle_relay_receipt(&legacy_reverse, 1)?;
    ledger.settle_relay_receipt_capped(&receipt("current-cap", 21, 22, 5)?, 2, 5)?;
    let mut fixture = ledger.export_snapshot()?;
    let forward_key = format!("{}:{}:1", left.as_str(), right.as_str());
    let reverse_key = format!("{}:{}:1", right.as_str(), left.as_str());
    fixture
        .snapshot
        .pair_epoch_e2_units
        .insert(forward_key.clone(), 2);
    fixture
        .snapshot
        .pair_epoch_e2_units
        .insert(reverse_key.clone(), 2);
    rehash(&mut fixture)?;
    let mut ledger = reopen(&fixture)?;
    assert_eq!(ledger.export_snapshot()?, fixture);

    // The removal count covers replay records, independent of the two legacy pair keys.
    assert_eq!(ledger.prune_replay_state_below_epoch(2)?, 2);
    assert_eq!(ledger.min_accepted_epoch(), 2);
    assert_eq!(ledger.seen_replay_count(), 1);
    let pruned = ledger.export_snapshot()?;
    assert_eq!(pruned.snapshot.pair_epoch_e2_units.len(), 1);
    assert!(!pruned
        .snapshot
        .pair_epoch_e2_units
        .contains_key(&forward_key));
    assert!(!pruned
        .snapshot
        .pair_epoch_e2_units
        .contains_key(&reverse_key));
    assert!(ledger
        .settle_relay_receipt_capped(&legacy_forward, 1, 5)
        .is_err());
    assert!(ledger
        .settle_relay_receipt_capped(&receipt("current-reverse", 22, 21, 1)?, 2, 5)
        .is_err());
    assert!(ledger.prune_replay_state_below_epoch(1).is_err());
    assert_eq!(ledger.export_snapshot()?, pruned);

    // A previous version could prune replay IDs without removing the cap keys. A second
    // prune at the already accepted floor must clear those old keys without counting them.
    let mut stale = pruned.clone();
    stale.snapshot.pair_epoch_e2_units.insert(forward_key, 2);
    stale.snapshot.pair_epoch_e2_units.insert(reverse_key, 2);
    rehash(&mut stale)?;
    let mut ledger = reopen(&stale)?;
    assert_eq!(ledger.export_snapshot()?, stale);
    assert_eq!(ledger.prune_replay_state_below_epoch(2)?, 0);
    assert_eq!(
        ledger.export_snapshot()?.snapshot.pair_epoch_e2_units,
        pruned.snapshot.pair_epoch_e2_units
    );
    assert_eq!(ledger.prune_replay_state_below_epoch(3)?, 1);
    assert!(ledger
        .export_snapshot()?
        .snapshot
        .pair_epoch_e2_units
        .is_empty());
    Ok(())
}

#[test]
fn epoch_pruning_sequence_overflow_changes_neither_replays_nor_pair_caps() -> Result<()> {
    let mut ledger = ledger()?;
    for seed in [21, 22] {
        let peer = peer(seed);
        ledger.ensure_account(peer.clone())?;
        ledger.credit_verified_compute(&peer, 100)?;
    }
    ledger.settle_relay_receipt_capped(&receipt("prune-seq-overflow", 21, 22, 1)?, 1, 5)?;
    let mut fixture = ledger.export_snapshot()?;
    fixture.snapshot.ledger_seq = u64::MAX;
    rehash(&mut fixture)?;
    let mut ledger = reopen(&fixture)?;
    assert!(ledger.prune_replay_state_below_epoch(2).is_err());
    assert_eq!(ledger.export_snapshot()?, fixture);
    Ok(())
}

#[test]
fn malformed_pair_counters_refuse_restore_even_with_a_matching_digest() -> Result<()> {
    let mut original = ledger()?;
    let a = peer(21);
    let b = peer(22);
    original.ensure_account(a.clone())?;
    original.ensure_account(b.clone())?;
    let valid = original.export_snapshot()?;
    let (left, right) = (a.as_str(), b.as_str());
    for key in [
        format!("{left}:{right}"),
        format!("{left}:{right}:abc"),
        format!("{left}:{right}:01"),
        format!("{left}:{right}:1:2"),
        format!("{left}:{left}:1"),
        format!("bad:{right}:1"),
        format!("{left}:{right}:18446744073709551616"),
    ] {
        let mut invalid = valid.clone();
        invalid.snapshot.pair_epoch_e2_units.insert(key, 1);
        rehash(&mut invalid)?;
        assert!(reopen(&invalid).is_err());
    }
    assert_eq!(original.export_snapshot()?, valid);
    Ok(())
}
