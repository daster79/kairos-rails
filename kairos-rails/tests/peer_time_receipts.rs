#![cfg(unix)]
use anyhow::Result;
use kairos_rails::{
    peer_chronos::{Contribution, Interval, Rates, ResourceTime},
    peer_governance::{Digest, PublicKey},
    peer_turns::{Policy, Receipt, Scope, TimeReceiptClaims},
};
use p256::ecdsa::SigningKey;
const DAY: u64 = 86_400_000;
const AT: u64 = 30 * DAY + 1000;
const PRIVATE: [u8; 32] = [0x75; 32];

#[test]
fn advisory_quote_is_read_only_account_bound_and_rejects_stale_sequence() -> Result<()> {
    let (issuer, scope) = scope()?;
    let dir = tempfile::tempdir()?;
    let mut ledger = kairos_rails::peer_turns::Ledger::create(&dir.path().join("ledger"), &PRIVATE, &scope)?;
    let input = claims(&scope, 1, AT - 75, AT, 0)?;
    let before = std::fs::read(dir.path().join("ledger/ledger.bin"))?;
    let q = ledger.quote(&input, AT)?;
    assert_eq!(
        ledger.view(AT)?.earning_rates_id,
        Some(scope.policy.earning.as_ref().unwrap().id()?)
    );
    assert_eq!((q.amount, q.carry_out), (0, 75));
    assert_eq!(std::fs::read(dir.path().join("ledger/ledger.bin"))?, before);
    let mut bad = input.clone();
    bad.room = "another-time-room".into();
    assert!(ledger.quote(&bad, AT).is_err());
    bad = input.clone();
    bad.member = PublicKey::from_signing_key(&SigningKey::from_slice(&[4; 32])?);
    assert!(ledger.quote(&bad, AT).is_err());
    assert!(ledger.quote(&input, AT - 1).is_err());
    let r = Receipt::issue_time(input.clone(), &scope.policy, &issuer)?;
    ledger.accept(&r, AT)?;
    assert!(ledger.quote(&input, AT).is_err());
    let next = claims(&scope, 2, AT, AT + 25, 75)?;
    assert_eq!(ledger.quote(&next, AT + 25)?.amount, 1);
    assert!(ledger.quote(&next, scope.policy.window_end(AT)?).is_err());
    Ok(())
}

fn scope() -> Result<(SigningKey, Scope)> {
    let issuer = SigningKey::from_slice(&[2; 32])?;
    let member = SigningKey::from_slice(&[3; 32])?;
    let mut policy = Policy::new(3, 3)?;
    policy.earning = Some(Rates {
        version: 1,
        weights: ResourceTime {
            sharing_ms: 1,
            ..Default::default()
        },
        max_resources: ResourceTime {
            sharing_ms: 10_000,
            cpu_ms: 10_000,
            ram_mib_ms: 100_000,
            storage_mib_ms: 100_000,
            served_bytes: 100_000,
        },
        resource_time_per_turn: 100,
        max_credit_per_receipt: 10,
        max_credit_per_window: 15,
    });
    Ok((
        issuer.clone(),
        Scope {
            room: "chronos-time-room".into(),
            member: PublicKey::from_signing_key(&member),
            issuer: PublicKey::from_signing_key(&issuer),
            policy,
        },
    ))
}
fn claims(
    scope: &Scope,
    sequence: u64,
    start: u64,
    end: u64,
    carry: u64,
) -> Result<TimeReceiptClaims> {
    Ok(TimeReceiptClaims {
        room: scope.room.clone(),
        member: scope.member.clone(),
        issued_at_ms: end,
        job: Digest::hash(format!("interval-{sequence}")),
        approved_release: Digest::hash("approved-release"),
        contribution: Contribution {
            rates: scope.policy.earning.as_ref().unwrap().id()?,
            interval: Interval {
                sequence,
                start_ms: start,
                end_ms: end,
            },
            resources: ResourceTime {
                sharing_ms: end - start,
                ..Default::default()
            },
            carry_in: carry,
        },
    })
}
#[test]
fn issuer_signs_exact_time_amount_and_all_claims_including_fractional_carry() -> Result<()> {
    let (issuer, scope) = scope()?;
    let input = claims(&scope, 1, AT - 75, AT, 0)?;
    let receipt = Receipt::issue_time(input.clone(), &scope.policy, &issuer)?;
    assert_eq!((receipt.version, receipt.amount), (2, 0));
    receipt.verify(&scope, AT)?;
    assert_eq!(Receipt::parse(&serde_json::to_vec(&receipt)?)?, receipt);
    let second = Receipt::issue_time(claims(&scope, 2, AT, AT + 25, 75)?, &scope.policy, &issuer)?;
    assert_eq!(second.amount, 1);
    second.verify(&scope, AT + 25)?;
    for field in 0..10 {
        let mut bad = receipt.clone();
        let c = bad.contribution.as_mut().unwrap();
        match field {
            0 => c.interval.sequence += 1,
            1 => c.interval.start_ms += 1,
            2 => c.interval.end_ms += 1,
            3 => c.resources.cpu_ms += 1,
            4 => c.resources.ram_mib_ms += 1,
            5 => c.resources.storage_mib_ms += 1,
            6 => c.resources.served_bytes += 1,
            7 => c.carry_in += 1,
            8 => c.rates = Digest::hash("other-rates"),
            _ => bad.amount += 1,
        }
        assert!(bad.verify(&scope, AT + 1).is_err(), "tamper {field}");
    }
    let wrong = SigningKey::from_slice(&[4; 32])?;
    assert!(Receipt::issue_time(input, &scope.policy, &wrong)?
        .verify(&scope, AT)
        .is_err());
    Ok(())
}
#[test]
fn time_receipts_reject_missing_policy_future_time_cross_window_and_resource_mismatch() -> Result<()>
{
    let (issuer, scope) = scope()?;
    assert!(Receipt::issue_time(
        claims(&scope, 1, AT - 100, AT, 0)?,
        &Policy::new(3, 3)?,
        &issuer
    )
    .is_err());
    let receipt = Receipt::issue_time(claims(&scope, 1, AT - 100, AT, 0)?, &scope.policy, &issuer)?;
    assert!(receipt.verify(&scope, AT - 1).is_err());
    assert!(receipt
        .verify(&scope, scope.policy.window_end(AT)?)
        .is_err());
    let mut wrong = receipt.clone();
    wrong.resources.stored_bytes = 1;
    assert!(wrong.verify(&scope, AT).is_err());
    wrong = receipt;
    wrong.contribution = None;
    assert!(wrong.verify(&scope, AT).is_err());
    assert!(Receipt::issue_time(
        claims(&scope, 1, 30 * DAY - 1, AT, 0)?,
        &scope.policy,
        &issuer
    )
    .is_err());
    Ok(())
}
#[test]
fn time_claim_input_is_strict_and_has_no_amount_override_or_object_array_alias() -> Result<()> {
    let (_, scope) = scope()?;
    let input = claims(&scope, 1, AT - 75, AT, 0)?;
    assert_eq!(
        TimeReceiptClaims::parse(&serde_json::to_vec(&input)?)?,
        input
    );
    for value in [
        serde_json::json!({"amount":999}),
        serde_json::json!(null),
        serde_json::json!([]),
    ] {
        let mut bad = serde_json::to_value(&input)?;
        if value.is_object() {
            bad["amount"] = serde_json::json!(999)
        } else {
            bad["contribution"] = value
        }
        assert!(TimeReceiptClaims::parse(&serde_json::to_vec(&bad)?).is_err());
    }
    for field in ["resources", "interval"] {
        let mut bad = serde_json::to_value(&input)?;
        bad["contribution"][field] = serde_json::json!([]);
        assert!(TimeReceiptClaims::parse(&serde_json::to_vec(&bad)?).is_err());
    }
    let raw =
        serde_json::to_string(&input)?.replace("\"sequence\":1", "\"sequence\":1,\"sequence\":1");
    assert!(TimeReceiptClaims::parse(raw.as_bytes()).is_err());
    assert!(TimeReceiptClaims::parse(&vec![b' '; 4097]).is_err());
    Ok(())
}
#[test]
fn signed_time_receipts_retain_sequence_carry_and_exact_credit_across_restart() -> Result<()> {
    let (issuer, scope) = scope()?;
    let dir = tempfile::tempdir()?;
    let mut ledger = kairos_rails::peer_turns::Ledger::create(&dir.path().join("ledger"), &PRIVATE, &scope)?;
    let r = Receipt::issue_time(claims(&scope, 1, AT - 75, AT, 0)?, &scope.policy, &issuer)?;
    ledger.accept(&r, AT)?;
    let view = ledger.view(AT)?;
    assert_eq!(view.balance, 0);
    assert_eq!(view.chronos.as_ref().unwrap().carry_resource_time, 75);
    let before = std::fs::read(dir.path().join("ledger/ledger.bin"))?;
    assert!(matches!(
        ledger.accept(&r, AT + 1)?,
        kairos_rails::peer_turns::AcceptOutcome::Duplicate { .. }
    ));
    assert_eq!(std::fs::read(dir.path().join("ledger/ledger.bin"))?, before);
    drop(ledger);
    let mut ledger = kairos_rails::peer_turns::Ledger::open(&dir.path().join("ledger"), &PRIVATE, &scope)?;
    assert_eq!(
        serde_json::to_value(ledger.view(AT)?)?,
        serde_json::to_value(view)?
    );
    let next = Receipt::issue_time(claims(&scope, 2, AT, AT + 25, 75)?, &scope.policy, &issuer)?;
    ledger.accept(&next, AT + 25)?;
    let view = ledger.view(AT + 25)?;
    assert_eq!(view.balance, 1);
    let c = view.chronos.unwrap();
    assert_eq!(
        (
            c.last_sequence,
            c.window_sharing_ms,
            c.window_earned,
            c.carry_resource_time
        ),
        (2, 100, 1, 0)
    );
    Ok(())
}

#[test]
fn signed_overlap_skips_wrong_carry_and_conflicts_do_not_change_retained_state() -> Result<()> {
    let (issuer, scope) = scope()?;
    let dir = tempfile::tempdir()?;
    let mut ledger = kairos_rails::peer_turns::Ledger::create(&dir.path().join("ledger"), &PRIVATE, &scope)?;
    let first = Receipt::issue_time(claims(&scope, 1, AT - 75, AT, 0)?, &scope.policy, &issuer)?;
    ledger.accept(&first, AT)?;
    let before = std::fs::read(dir.path().join("ledger/ledger.bin"))?;
    for input in [
        claims(&scope, 2, AT - 1, AT + 24, 75)?,
        claims(&scope, 3, AT, AT + 25, 75)?,
        claims(&scope, 2, AT, AT + 25, 74)?,
        claims(&scope, 1, AT, AT + 25, 75)?,
    ] {
        let bad = Receipt::issue_time(input, &scope.policy, &issuer)?;
        assert!(ledger.accept(&bad, AT + 25).is_err());
        assert_eq!(std::fs::read(dir.path().join("ledger/ledger.bin"))?, before);
    }
    assert_eq!(ledger.view(AT + 25)?.chronos.unwrap().last_sequence, 1);
    Ok(())
}

#[test]
fn earning_window_cap_survives_spending_and_keeps_charis_separate() -> Result<()> {
    let (issuer, scope) = scope()?;
    let dir = tempfile::tempdir()?;
    let mut ledger = kairos_rails::peer_turns::Ledger::create(&dir.path().join("ledger"), &PRIVATE, &scope)?;
    ledger.claim_charis(AT)?;
    let first = Receipt::issue_time(claims(&scope, 1, AT - 1000, AT, 0)?, &scope.policy, &issuer)?;
    ledger.accept(&first, AT)?;
    let operation = Digest::hash("daily-use");
    ledger.spend(&operation, 10, AT)?;
    let over = Receipt::issue_time(claims(&scope, 2, AT, AT + 600, 0)?, &scope.policy, &issuer)?;
    assert!(ledger.accept(&over, AT + 600).is_err());
    let exact = Receipt::issue_time(claims(&scope, 2, AT, AT + 500, 0)?, &scope.policy, &issuer)?;
    ledger.accept(&exact, AT + 600)?;
    let view = ledger.view(AT + 600)?;
    assert_eq!(view.balance, 8);
    assert_eq!(view.chronos.unwrap().window_earned, 15);
    ledger.refund(&operation, AT + 600)?;
    assert_eq!(ledger.view(AT + 600)?.balance, 18);
    assert_eq!(ledger.view(AT + 600)?.chronos.unwrap().window_earned, 15);
    Ok(())
}

#[test]
fn expiry_clears_fractional_credit_but_never_reopens_sequence_or_charis() -> Result<()> {
    let (issuer, scope) = scope()?;
    let dir = tempfile::tempdir()?;
    let mut ledger = kairos_rails::peer_turns::Ledger::create(&dir.path().join("ledger"), &PRIVATE, &scope)?;
    ledger.claim_charis(AT)?;
    let first = Receipt::issue_time(claims(&scope, 1, AT - 75, AT, 0)?, &scope.policy, &issuer)?;
    ledger.accept(&first, AT)?;
    let next = scope.policy.window_end(AT)?;
    let before = std::fs::read(dir.path().join("ledger/ledger.bin"))?;
    let view = ledger.view(next)?;
    let c = view.chronos.unwrap();
    assert_eq!(
        (
            view.balance,
            c.last_sequence,
            c.window_sharing_ms,
            c.carry_resource_time
        ),
        (0, 1, 0, 0)
    );
    assert_eq!(std::fs::read(dir.path().join("ledger/ledger.bin"))?, before);
    let bad = Receipt::issue_time(
        claims(&scope, 2, next, next + 25, 75)?,
        &scope.policy,
        &issuer,
    )?;
    assert!(ledger.accept(&bad, next + 25).is_err());
    let good = Receipt::issue_time(
        claims(&scope, 2, next, next + 25, 0)?,
        &scope.policy,
        &issuer,
    )?;
    ledger.accept(&good, next + 25)?;
    assert!(matches!(
        ledger.claim_charis(next + 25)?,
        kairos_rails::peer_turns::CharisOutcome::Duplicate
    ));
    assert_eq!(
        ledger.view(next + 25)?.chronos.unwrap().carry_resource_time,
        25
    );
    assert_eq!(ledger.view(next + 25)?.balance, 0);
    Ok(())
}
