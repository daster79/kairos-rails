#![cfg(unix)]
//! Synthetic creator-selected prices and quantities; no jobs are executed.
use anyhow::Result;
use kairos_rails::{
    peer_governance::{Digest, PublicKey},
    peer_remote_work::WorkScope,
    peer_service_job::{
        JobBinding, ServiceConsent, ServiceContext, ServiceInterval, ServiceOutcome,
        ServiceProposal, ServiceQuote, SettlementClaims, SignedSettlement, SignedUncertainClose,
        TerminalContext, UncertainCloseClaims,
    },
    peer_service_time::{
        ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
        ServiceResourceTime, ServiceTariff, SignedServicePolicy, VerifiedServicePolicy,
    },
    peer_turns::{
        Ledger, Limits, Policy, Receipt, ReceiptClaims, ReserveOutcome, Resources, Scope,
        ServicePin, SettleOutcome, UncertainCloseOutcome, MAX_LEDGER_BYTES, MAX_VALUE,
    },
};
use p256::ecdsa::{signature::Signer, Signature as EcdsaSignature, SigningKey};
use std::{fs, path::PathBuf};

const AT: u64 = 30 * 86_400_000 + 1000;
const PRIVATE: [u8; 32] = [0x94; 32];
fn key(byte: u8) -> SigningKey {
    SigningKey::from_slice(&[byte; 32]).unwrap()
}
fn digest(label: &str) -> Digest {
    Digest::hash(label.as_bytes())
}
fn resources(elapsed: u64) -> ServiceResourceTime {
    ServiceResourceTime {
        elapsed_micros: elapsed,
        cpu_micros: 0,
        ram_mib_micros: 0,
        transferred_bytes: 0,
    }
}
fn claims(nocharge: bool) -> ServicePolicyClaims {
    let charged = if nocharge {
        ChargeBasis::NoCharge
    } else {
        ChargeBasis::AttestedResourceTime
    };
    ServicePolicyClaims {
        version: 1,
        room: "synthetic_real_writer_quote".into(),
        issuer: PublicKey::from_signing_key(&key(94)),
        tariffs: vec![ServiceTariff {
            kind: ServiceKind::CitedSearch,
            weights: resources(1),
            weighted_resource_time_per_turn: 1000,
            max_resources: resources(1_000_000),
            max_turns_per_job: 1000,
            ram_basis: RamBasis::ReservedAddressSpaceDuration,
            outcomes: OutcomeRules {
                completed: charged,
                not_started: ChargeBasis::NoCharge,
                canceled_reaped: charged,
                failed_reaped: charged,
                uncertain_closed: if nocharge {
                    ChargeBasis::NoCharge
                } else {
                    ChargeBasis::ReservationCeiling
                },
            },
        }],
        fairness: FairUse {
            max_concurrent_jobs: 1,
            max_jobs_per_window: 100,
            max_turns_per_window: 10_000,
            max_consumed_resources: resources(10_000_000),
            max_reservation_lifetime_ms: 1000,
            max_settlement_delay_ms: 60_000,
        },
    }
}
struct Fixture {
    _temp: tempfile::TempDir,
    directory: PathBuf,
    scope: Scope,
    policy: VerifiedServicePolicy,
}
impl Fixture {
    fn new(nocharge: bool) -> Result<Self> {
        Self::with_claims(claims(nocharge))
    }
    fn with_claims(claims: ServicePolicyClaims) -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let signed = SignedServicePolicy::issue(claims, &key(94))?;
        let verified = signed.verify(
            &signed.claims.room,
            &signed.claims.issuer,
            &signed.claims.id()?,
        )?;
        let mut policy = Policy::new(3, 4)?;
        policy.service = Some(ServicePin {
            policy_id: verified.id().clone(),
        });
        Ok(Self {
            directory: temp.path().join("account"),
            _temp: temp,
            scope: Scope {
                room: signed.claims.room,
                member: PublicKey::from_signing_key(&key(95)),
                issuer: PublicKey::from_signing_key(&key(94)),
                policy,
            },
            policy: verified,
        })
    }
    fn create(&self) -> Result<Ledger> {
        self.create_limits(Limits::default())
    }
    fn create_limits(&self, limits: Limits) -> Result<Ledger> {
        Ledger::create_with_service_policy_and_limits(
            &self.directory,
            &PRIVATE,
            &self.scope,
            &self.policy,
            limits,
        )
    }
    fn open(&self) -> Result<Ledger> {
        Ledger::open(&self.directory, &PRIVATE, &self.scope)
    }
    fn bytes(&self) -> Result<Vec<u8>> {
        Ok(fs::read(self.directory.join("ledger.bin"))?)
    }
    fn proposal(&self, at: u64) -> Result<ServiceProposal> {
        Ok(ServiceProposal {
            job: JobBinding {
                job: digest("synthetic_quote_job"),
                input: digest("exact input"),
                kind: ServiceKind::CitedSearch,
                genesis: digest("genesis"),
                checkpoint: digest("checkpoint"),
                epoch: 7,
                approved_release: digest("release"),
                requester_work: WorkScope::new(digest("requester work"), 2)?,
                executor: PublicKey::from_signing_key(&key(96)),
                executor_work: WorkScope::new(digest("executor work"), 3)?,
                request: Some(digest("remote request id only")),
            },
            maximum_resources: resources(1500),
            expires_at_ms: at + 1000,
        })
    }
}

fn consent(quote: &ServiceQuote) -> ServiceConsent {
    ServiceConsent {
        quote_id: quote.quote_id.clone(),
        maximum_turns: quote.claims.maximum_turns,
    }
}
fn credit(fixture: &Fixture, name: &str, amount: u64, at: u64) -> Result<Receipt> {
    Receipt::issue(
        ReceiptClaims {
            room: fixture.scope.room.clone(),
            member: fixture.scope.member.clone(),
            window_start_ms: fixture.scope.policy.window_start(at)?,
            issued_at_ms: at,
            job: digest(name),
            approved_release: digest("synthetic credit release"),
            resources: Resources::default(),
            amount,
        },
        &key(94),
    )
}
fn reservation(quote: &ServiceQuote) -> Result<Digest> {
    #[derive(serde::Serialize)]
    struct Claims<'a> {
        version: u8,
        account_scope: &'a Digest,
        service_policy: &'a Digest,
        quote_id: &'a Digest,
        job_binding: &'a Digest,
        original_window_start_ms: u64,
    }
    let mut raw = b"kairos-time-service-reservation-v1\0".to_vec();
    raw.extend(serde_json::to_vec(&Claims {
        version: 1,
        account_scope: &quote.claims.account_scope,
        service_policy: &quote.claims.service_policy,
        quote_id: &quote.quote_id,
        job_binding: &quote.claims.job_binding,
        original_window_start_ms: quote.claims.window_start_ms,
    })?);
    Ok(Digest::hash(raw))
}
fn terminal_extra() -> Result<u64> {
    #[derive(serde::Serialize)]
    struct Frame {
        kind: &'static str,
        at_ms: u64,
        statement: (),
    }
    Ok(1 + serde_json::to_vec(&Frame {
        kind: "service_uncertain_close",
        at_ms: MAX_VALUE,
        statement: (),
    })?
    .len() as u64
        - 4
        + kairos_rails::peer_service_job::MAX_ENVELOPE_BYTES as u64)
}

fn proposal(
    fixture: &Fixture,
    name: &str,
    at: u64,
    elapsed: u64,
    kind: ServiceKind,
) -> Result<ServiceProposal> {
    let mut proposal = fixture.proposal(at)?;
    proposal.job.job = digest(name);
    proposal.job.kind = kind;
    proposal.maximum_resources = resources(elapsed);
    Ok(proposal)
}
fn reserve(ledger: &mut Ledger, proposal: &ServiceProposal, at: u64) -> Result<ServiceQuote> {
    let quote = ledger.quote_service_reservation(proposal, at)?;
    ledger.reserve_service(&quote, &consent(&quote), at)?;
    Ok(quote)
}
fn statement(
    fixture: &Fixture,
    quote: &ServiceQuote,
    admitted: u64,
    started: u64,
    issued: u64,
    elapsed: u64,
    outcome: ServiceOutcome,
) -> Result<SignedSettlement> {
    let context = ServiceContext::new(&fixture.scope, &fixture.policy)?;
    let checked = quote.check(&context, &quote.quote_id, admitted)?;
    let terminal = TerminalContext::new(&context, &checked, &reservation(quote)?)?;
    SignedSettlement::issue(
        SettlementClaims {
            version: 1,
            account_scope: quote.claims.account_scope.clone(),
            service_policy: quote.claims.service_policy.clone(),
            reservation: reservation(quote)?,
            job_binding: quote.claims.job_binding.clone(),
            original_window_start_ms: quote.claims.window_start_ms,
            outcome,
            resources: resources(elapsed),
            interval: (outcome != ServiceOutcome::NotStarted).then_some(ServiceInterval {
                started_at_ms: started,
                elapsed_micros: elapsed,
            }),
            output: (outcome == ServiceOutcome::Completed).then(|| digest("declared output only")),
            issued_at_ms: issued,
            issuer: fixture.scope.issuer.clone(),
        },
        &terminal,
        &key(94),
    )
}
fn settled(outcome: SettleOutcome) -> kairos_rails::peer_turns::NormalSettlementAudit {
    match outcome {
        SettleOutcome::Settled { audit } => audit,
        other => panic!("expected new settlement: {other:?}"),
    }
}

fn close(
    fixture: &Fixture,
    quote: &ServiceQuote,
    admitted: u64,
    issued: u64,
    until: u64,
) -> Result<SignedUncertainClose> {
    let context = ServiceContext::new(&fixture.scope, &fixture.policy)?;
    let checked = quote.check(&context, &quote.quote_id, admitted)?;
    let terminal = TerminalContext::new(&context, &checked, &reservation(quote)?)?;
    SignedUncertainClose::issue(
        UncertainCloseClaims {
            version: 1,
            account_scope: quote.claims.account_scope.clone(),
            service_policy: quote.claims.service_policy.clone(),
            reservation: reservation(quote)?,
            job_binding: quote.claims.job_binding.clone(),
            original_window_start_ms: quote.claims.window_start_ms,
            issued_at_ms: issued,
            valid_until_ms: until,
            issuer: fixture.scope.issuer.clone(),
        },
        &terminal,
        &key(94),
    )
}
fn late(fixture: &Fixture, quote: &ServiceQuote) -> u64 {
    quote.claims.proposal.expires_at_ms
        + fixture.policy.claims().fairness.max_settlement_delay_ms
        + 1
}
fn closed(outcome: UncertainCloseOutcome) -> kairos_rails::peer_turns::UncertainCloseAudit {
    match outcome {
        UncertainCloseOutcome::Closed { audit } => audit,
        other => panic!("expected new uncertainty accounting: {other:?}"),
    }
}
fn resign_close(
    mut statement: SignedUncertainClose,
    signer: &SigningKey,
) -> Result<SignedUncertainClose> {
    let mut raw = b"kairos-time-service-job-uncertain-close-v1\0".to_vec();
    raw.extend(serde_json::to_vec(&statement.claims)?);
    let signature: EcdsaSignature = signer.sign(&raw);
    let signature = signature.normalize_s();
    statement.signature = kairos_rails::peer_governance::Signature::parse(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        signature.to_bytes(),
    ))?;
    Ok(statement)
}
fn blocked(ledger: &mut Ledger, fixture: &Fixture, at: u64) -> Result<()> {
    let next = proposal(
        fixture,
        "new accounting cannot bypass cleanup",
        at,
        1500,
        ServiceKind::CitedSearch,
    )?;
    let before = fixture.bytes()?;
    let error = ledger.quote_service_reservation(&next, at).unwrap_err();
    assert!(error
        .to_string()
        .contains("Unresolved service execution blocks"));
    let context = ServiceContext::new(&fixture.scope, &fixture.policy)?;
    let purported = ServiceQuote::prepare(
        kairos_rails::peer_service_job::ServiceQuoteClaims {
            version: 1,
            account_scope: fixture.scope.id()?,
            service_policy: fixture.policy.id().clone(),
            job_binding: next.job.id()?,
            proposal: next,
            maximum_turns: 2,
            window_start_ms: fixture.scope.policy.window_start(at)?,
            quoted_at_ms: at,
            ledger_fingerprint: Digest::hash(fixture.bytes()?),
            retained_revision: digest("caller cannot supply retained prefix"),
        },
        &context,
    )?;
    let error = ledger
        .reserve_service(&purported, &consent(&purported), at)
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("Unresolved service execution blocks"));
    assert_eq!(fixture.bytes()?, before);
    Ok(())
}

#[test]
fn late_ceiling_close_consumes_original_hold_and_retains_unmeasured_resources() -> Result<()> {
    let f = Fixture::new(false)?;
    let mut ledger = f.create()?;
    ledger.claim_charis(AT)?;
    let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
    let at = late(&f, &q);
    let signed = close(&f, &q, AT, at, at + 1000)?;
    let audit = closed(ledger.reconcile_service(&signed, at)?);
    assert_eq!(
        (
            audit.maximum_held_turns,
            audit.charged_turns,
            audit.refunded_turns,
            audit.expired_unused_turns
        ),
        (2, 2, 0, 0)
    );
    assert_eq!(audit.configured_basis, ChargeBasis::ReservationCeiling);
    assert_eq!(
        audit.conservative_resource_ceiling,
        q.claims.proposal.maximum_resources
    );
    assert!(!audit.resources_are_measured && !audit.cleanup_proven);
    assert!(audit.execution_unresolved && audit.admission_blocked_until_cleanup);
    assert_eq!(ledger.view(at)?.balance, 1);
    let view = ledger.service_status(&q.claims.proposal.job.job, at)?;
    assert_eq!(view.status, "durable_uncertain_close_execution_unresolved");
    assert_eq!(view.current_window_hold, 0);
    assert_eq!(view.pending_maximum_resources, resources(0));
    assert!(view.terminal.is_none());
    assert_eq!(view.uncertain_terminal, Some(audit.clone()));
    assert!(!view.execution_permission && !view.release_supported);
    blocked(&mut ledger, &f, at)?;
    drop(ledger);
    assert_eq!(
        f.open()?
            .service_status(&q.claims.proposal.job.job, at)?
            .uncertain_terminal,
        Some(audit)
    );
    Ok(())
}
#[test]
fn no_charge_close_returns_same_window_hold_without_claiming_zero_usage() -> Result<()> {
    let mut policy = claims(false);
    policy.tariffs[0].outcomes.uncertain_closed = ChargeBasis::NoCharge;
    let f = Fixture::with_claims(policy)?;
    let mut ledger = f.create()?;
    ledger.claim_charis(AT)?;
    let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
    assert_eq!(q.claims.maximum_turns, 2);
    let at = late(&f, &q);
    let signed = close(&f, &q, AT, at, at + 1000)?;
    let audit = closed(ledger.reconcile_service(&signed, at)?);
    assert_eq!(
        (
            audit.charged_turns,
            audit.refunded_turns,
            audit.expired_unused_turns
        ),
        (0, 2, 0)
    );
    assert_eq!(audit.configured_basis, ChargeBasis::NoCharge);
    assert_eq!(audit.conservative_resource_ceiling, resources(1500));
    assert_eq!(ledger.view(at)?.balance, 3);
    let bytes = f.bytes()?;
    assert_eq!(
        ledger.reconcile_service(&signed, at + 1)?,
        UncertainCloseOutcome::Duplicate {
            audit: audit.clone()
        }
    );
    assert_eq!(f.bytes()?, bytes);
    blocked(&mut ledger, &f, at + 1)?;
    Ok(())
}
#[test]
fn expired_exact_close_duplicate_verifies_original_acceptance_without_second_effect() -> Result<()>
{
    let f = Fixture::new(false)?;
    let mut ledger = f.create()?;
    ledger.claim_charis(AT)?;
    let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
    let at = late(&f, &q);
    let signed = close(&f, &q, AT, at, at + 1)?;
    let audit = closed(ledger.reconcile_service(&signed, at)?);
    let bytes = f.bytes()?;
    drop(ledger);
    let mut ledger = f.open()?;
    let future = f.scope.policy.window_end(at)? + 1;
    assert_eq!(
        ledger.reconcile_service(&signed, future)?,
        UncertainCloseOutcome::Duplicate {
            audit: audit.clone()
        }
    );
    assert_eq!(
        ledger.reserve_service(&q, &consent(&q), future)?,
        ReserveOutcome::Duplicate {
            reservation: reservation(&q)?
        }
    );
    assert_eq!(audit.accepted_at_ms, at);
    assert_eq!(f.bytes()?, bytes);
    assert!(ledger.reconcile_service(&signed, at - 1).is_err());
    assert_eq!(f.bytes()?, bytes);
    Ok(())
}
#[test]
fn zero_turn_ceiling_remains_a_real_closed_reservation_and_cleanup_block() -> Result<()> {
    let f = Fixture::new(false)?;
    let mut ledger = f.create()?;
    ledger.claim_charis(AT)?;
    let q1 = reserve(
        &mut ledger,
        &proposal(&f, "first750", AT, 750, ServiceKind::CitedSearch)?,
        AT,
    )?;
    let normal = statement(&f, &q1, AT, AT, AT + 1, 750, ServiceOutcome::Completed)?;
    assert_eq!(
        settled(ledger.settle_service(&normal, AT + 1)?).charged_turns,
        1
    );
    let q = reserve(
        &mut ledger,
        &proposal(&f, "ceiling250", AT + 2, 250, ServiceKind::CitedSearch)?,
        AT + 2,
    )?;
    assert_eq!(q.claims.maximum_turns, 0);
    let at = late(&f, &q);
    let signed = close(&f, &q, AT + 2, at, at + 1000)?;
    let audit = closed(ledger.reconcile_service(&signed, at)?);
    assert_eq!(
        (
            audit.maximum_held_turns,
            audit.charged_turns,
            audit.refunded_turns
        ),
        (0, 0, 0)
    );
    assert_eq!(audit.conservative_resource_ceiling, resources(250));
    assert_eq!(ledger.view(at)?.balance, 2);
    drop(ledger);
    let mut ledger = f.open()?;
    blocked(&mut ledger, &f, at)?;
    Ok(())
}
#[test]
fn normal_and_uncertain_terminals_conflict_in_both_orders_after_restart() -> Result<()> {
    for uncertain_first in [false, true] {
        let f = Fixture::new(false)?;
        let mut ledger = f.create()?;
        ledger.claim_charis(AT)?;
        let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
        let normal = statement(&f, &q, AT, AT, AT + 2, 1500, ServiceOutcome::Completed)?;
        let at = late(&f, &q);
        let uncertain = close(&f, &q, AT, at, at + 1000)?;
        if uncertain_first {
            ledger.reconcile_service(&uncertain, at)?;
        } else {
            ledger.settle_service(&normal, AT + 2)?;
        }
        let bytes = f.bytes()?;
        drop(ledger);
        let mut ledger = f.open()?;
        if uncertain_first {
            assert!(ledger.settle_service(&normal, at).is_err());
            assert!(ledger
                .service_status(&q.claims.proposal.job.job, at)?
                .terminal
                .is_none());
        } else {
            assert!(ledger.reconcile_service(&uncertain, at).is_err());
            assert!(matches!(
                ledger.settle_service(&normal, at)?,
                SettleOutcome::Duplicate { .. }
            ));
        }
        assert_eq!(f.bytes()?, bytes);
    }
    Ok(())
}
#[test]
fn strict_late_acceptance_and_safe_clock_boundaries_never_close_implicitly() -> Result<()> {
    let f = Fixture::new(false)?;
    let mut ledger = f.create()?;
    ledger.claim_charis(AT)?;
    let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
    let at = late(&f, &q);
    let signed = close(&f, &q, AT, at, at + 1000)?;
    let before = f.bytes()?;
    let mut early = signed.clone();
    early.claims.issued_at_ms = at - 1;
    early.claims.valid_until_ms = at + 999;
    early = resign_close(early, &key(94))?;
    assert!(ledger.reconcile_service(&early, at - 1).is_err());
    for time in [AT - 1, at - 1, at + 1001, u64::MAX] {
        assert!(ledger.reconcile_service(&signed, time).is_err());
        assert_eq!(f.bytes()?, before);
    }
    let view = ledger.service_status(&q.claims.proposal.job.job, at)?;
    assert_eq!(view.status, "durable_unresolved_hold");
    assert!(view.uncertain_terminal.is_none());
    assert_eq!(view.current_window_hold, 2);
    assert_eq!(
        closed(ledger.reconcile_service(&signed, at + 1000)?).accepted_at_ms,
        at + 1000
    );
    Ok(())
}
#[test]
fn every_independent_context_pin_and_forged_signature_is_refused() -> Result<()> {
    let f = Fixture::new(false)?;
    let mut ledger = f.create()?;
    ledger.claim_charis(AT)?;
    let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
    let at = late(&f, &q);
    let signed = close(&f, &q, AT, at, at + 1000)?;
    let before = f.bytes()?;
    for case in 0..10 {
        let mut bad = signed.clone();
        match case {
            0 => bad.claims.account_scope = digest("independently signed foreign account"),
            1 => bad.claims.service_policy = digest("independently signed foreign policy"),
            2 => bad.claims.reservation = digest("independently signed foreign reservation"),
            3 => bad.claims.job_binding = digest("independently signed foreign binding"),
            4 => bad.claims.original_window_start_ms += 1,
            5 => bad.claims.issuer = PublicKey::from_signing_key(&key(97)),
            6 => bad.claims.valid_until_ms = at,
            7 => bad.claims.issued_at_ms = AT - 1,
            8 => bad.claims.version = 2,
            9 => bad.claims.valid_until_ms = at + 60_001,
            _ => unreachable!(),
        }
        let signer = if case == 5 { key(97) } else { key(94) };
        bad = resign_close(bad, &signer)?;
        assert!(ledger.reconcile_service(&bad, at).is_err(), "case{case}");
        assert_eq!(f.bytes()?, before);
    }
    let mut bad = signed.clone();
    bad.signature = resign_close(signed.clone(), &key(97))?.signature;
    assert!(ledger.reconcile_service(&bad, at).is_err());
    let audit = closed(ledger.reconcile_service(&signed, at)?);
    let mut conflicting = signed;
    conflicting.claims.valid_until_ms += 1;
    conflicting = resign_close(conflicting, &key(94))?;
    let bytes = f.bytes()?;
    assert!(ledger.reconcile_service(&conflicting, at + 1).is_err());
    assert_eq!(f.bytes()?, bytes);
    assert_eq!(
        audit.statement_id,
        ledger
            .service_status(&q.claims.proposal.job.job, at)?
            .uncertain_terminal
            .unwrap()
            .statement_id
    );
    Ok(())
}
#[test]
fn near_maximum_balance_refund_preserves_available_plus_hold_capacity() -> Result<()> {
    let mut policy = claims(false);
    policy.tariffs[0].outcomes.uncertain_closed = ChargeBasis::NoCharge;
    let f = Fixture::with_claims(policy)?;
    let mut ledger = f.create()?;
    ledger.accept(&credit(&f, "MAX credit", MAX_VALUE, AT)?, AT)?;
    let manual = digest("manual protected refund");
    ledger.spend(&manual, 1, AT)?;
    let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
    ledger.refund(&manual, AT)?;
    let before = f.bytes()?;
    assert!(ledger.accept(&credit(&f, "excess", 1, AT)?, AT).is_err());
    assert_eq!(f.bytes()?, before);
    let at = late(&f, &q);
    let signed = close(&f, &q, AT, at, at + 1000)?;
    assert_eq!(
        closed(ledger.reconcile_service(&signed, at)?).refunded_turns,
        2
    );
    assert_eq!(ledger.view(at)?.balance, MAX_VALUE);
    drop(ledger);
    assert_eq!(f.open()?.view(at)?.balance, MAX_VALUE);
    Ok(())
}
#[test]
fn old_window_ceiling_and_no_charge_close_preserve_new_window_credits_and_statistics() -> Result<()>
{
    for basis in [ChargeBasis::ReservationCeiling, ChargeBasis::NoCharge] {
        let mut policy = claims(false);
        policy.tariffs[0].outcomes.uncertain_closed = basis;
        let f = Fixture::with_claims(policy)?;
        let mut ledger = f.create()?;
        let end = f.scope.policy.window_end(AT)?;
        let admitted = end - 2;
        ledger.accept(&credit(&f, "old credit", 3, admitted)?, admitted)?;
        let mut proposed = f.proposal(admitted)?;
        proposed.expires_at_ms = end;
        let q = reserve(&mut ledger, &proposed, admitted)?;
        let at = late(&f, &q);
        ledger.accept(&credit(&f, "new independent credit", 7, end)?, end)?;
        ledger.spend(&digest("new independent spend"), 2, end)?;
        let signed = close(&f, &q, admitted, at, at + 1000)?;
        let audit = closed(ledger.reconcile_service(&signed, at)?);
        assert_eq!(ledger.view(at)?.balance, 5);
        assert_eq!(audit.refunded_turns, 0);
        assert_eq!(audit.charged_turns + audit.expired_unused_turns, 2);
        assert_eq!(
            audit.expired_unused_turns,
            if basis == ChargeBasis::NoCharge { 2 } else { 0 }
        );
        drop(ledger);
        let mut ledger = f.open()?;
        assert_eq!(ledger.view(at)?.balance, 5);
        blocked(&mut ledger, &f, at)?;
    }
    Ok(())
}
#[test]
fn uncertain_execution_block_survives_restart_reset_duplicates_and_manual_operations() -> Result<()>
{
    let f = Fixture::new(false)?;
    let mut ledger = f.create()?;
    ledger.claim_charis(AT)?;
    let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
    let at = late(&f, &q);
    let before = f.bytes()?;
    assert_eq!(
        ledger
            .service_status(&q.claims.proposal.job.job, at)?
            .status,
        "durable_unresolved_hold"
    );
    assert_eq!(f.bytes()?, before);
    let signed = close(&f, &q, AT, at, at + 1000)?;
    let audit = closed(ledger.reconcile_service(&signed, at)?);
    let end = f.scope.policy.window_end(at)?;
    ledger.accept(
        &credit(&f, "new window credits cannot clean worker", 10, end)?,
        end,
    )?;
    let operation = digest("allowed ordinary spend");
    ledger.spend(&operation, 1, end)?;
    ledger.refund(&operation, end)?;
    assert_eq!(ledger.view(end)?.balance, 10);
    drop(ledger);
    let mut ledger = f.open()?;
    assert_eq!(
        ledger.reconcile_service(&signed, end)?,
        UncertainCloseOutcome::Duplicate { audit }
    );
    blocked(&mut ledger, &f, end)?;
    assert_eq!(
        ledger.claim_charis(end)?,
        kairos_rails::peer_turns::CharisOutcome::Duplicate
    );
    assert_eq!(ledger.view(end)?.balance, 10);
    blocked(&mut ledger, &f, end)?;
    // Charis remains a once-per-ledger credit, independently of accounting close.
    let fresh = Fixture::new(false)?;
    let mut ledger = fresh.create()?;
    ledger.accept(&credit(&fresh, "credit before first Charis", 3, AT)?, AT)?;
    let q = reserve(&mut ledger, &fresh.proposal(AT)?, AT)?;
    let at = late(&fresh, &q);
    ledger.reconcile_service(&close(&fresh, &q, AT, at, at + 1000)?, at)?;
    assert_eq!(
        ledger.claim_charis(at)?,
        kairos_rails::peer_turns::CharisOutcome::Granted { amount: 3 }
    );
    assert_eq!(ledger.view(at)?.balance, 4);
    blocked(&mut ledger, &fresh, at)?;
    drop(ledger);
    let mut ledger = fresh.open()?;
    assert_eq!(
        ledger.claim_charis(at)?,
        kairos_rails::peer_turns::CharisOutcome::Duplicate
    );
    blocked(&mut ledger, &fresh, at)?;
    Ok(())
}
#[test]
fn lifetime_job_and_manual_reservation_aliases_remain_historical_and_non_dispatching() -> Result<()>
{
    let f = Fixture::new(false)?;
    let mut ledger = f.create()?;
    ledger.claim_charis(AT)?;
    let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
    let at = late(&f, &q);
    let signed = close(&f, &q, AT, at, at + 1000)?;
    ledger.reconcile_service(&signed, at)?;
    let id = reservation(&q)?;
    let before = f.bytes()?;
    assert!(ledger.spend(&id, 1, at).is_err());
    assert!(ledger.refund(&id, at).is_err());
    let mut changed = q.clone();
    changed.claims.proposal.job.input = digest("changed binding");
    changed.claims.job_binding = changed.claims.proposal.job.id()?;
    changed.quote_id = changed.claims.id()?;
    assert!(ledger
        .reserve_service(&changed, &consent(&changed), at)
        .is_err());
    assert_eq!(
        ledger.reserve_service(&q, &consent(&q), at)?,
        ReserveOutcome::Duplicate { reservation: id }
    );
    assert_eq!(f.bytes()?, before);
    let receipt = credit(&f, "purpose separation", 1, at)?;
    let mut c = ReceiptClaims {
        room: receipt.room,
        member: receipt.member,
        window_start_ms: receipt.window_start_ms,
        issued_at_ms: receipt.issued_at_ms,
        job: q.claims.proposal.job.job.clone(),
        approved_release: receipt.approved_release,
        resources: receipt.resources,
        amount: receipt.amount,
    };
    ledger.accept(&Receipt::issue(c.clone(), &key(94))?, at)?;
    c.job = digest("different receipt");
    ledger.accept(&Receipt::issue(c, &key(94))?, at)?;
    blocked(&mut ledger, &f, at)?;
    Ok(())
}
#[test]
fn last_entry_and_byte_allowance_accept_close_but_never_discard_cleanup_block() -> Result<()> {
    let f = Fixture::new(false)?;
    let mut ledger = f.create_limits(Limits::new(MAX_LEDGER_BYTES, 3)?)?;
    ledger.claim_charis(AT)?;
    let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
    let required = f.bytes()?.len() as u64 + terminal_extra()?;
    let before = f.bytes()?;
    assert!(ledger.set_write_byte_limit(required - 1).is_err());
    ledger.set_write_byte_limit(required)?;
    assert!(ledger.spend(&digest("consume last slot"), 1, AT).is_err());
    assert_eq!(f.bytes()?, before);
    drop(ledger);
    assert!(Ledger::open_with_limits(
        &f.directory,
        &PRIVATE,
        &f.scope,
        Limits::new(required - 1, 3)?
    )
    .is_err());
    let mut ledger =
        Ledger::open_with_limits(&f.directory, &PRIVATE, &f.scope, Limits::new(required, 3)?)?;
    let at = late(&f, &q);
    let signed = close(&f, &q, AT, at, at + 1000)?;
    ledger.reconcile_service(&signed, at)?;
    assert!((f.bytes()?.len() as u64) <= required);
    ledger.set_write_byte_limit(f.bytes()?.len() as u64)?;
    drop(ledger);
    let mut ledger =
        Ledger::open_with_limits(&f.directory, &PRIVATE, &f.scope, Limits::new(required, 3)?)?;
    blocked(&mut ledger, &f, at)?;
    Ok(())
}
#[test]
fn whole_valid_old_or_closed_backup_demonstrates_only_local_witness_limits() -> Result<()> {
    let f = Fixture::new(false)?;
    let mut ledger = f.create()?;
    ledger.claim_charis(AT)?;
    let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
    let old = f.bytes()?;
    let at = late(&f, &q);
    let signed = close(&f, &q, AT, at, at + 1000)?;
    ledger.reconcile_service(&signed, at)?;
    let new = f.bytes()?;
    drop(ledger);
    fs::write(f.directory.join("ledger.bin"), &old)?;
    let ledger = f.open()?;
    assert_eq!(
        ledger
            .service_status(&q.claims.proposal.job.job, at)?
            .status,
        "durable_unresolved_hold"
    );
    drop(ledger);
    fs::write(f.directory.join("ledger.bin"), &new)?;
    let mut ledger = f.open()?;
    assert_eq!(
        ledger
            .service_status(&q.claims.proposal.job.job, at)?
            .status,
        "durable_uncertain_close_execution_unresolved"
    );
    blocked(&mut ledger, &f, at)?;
    Ok(())
}
#[test]
fn legacy_and_normal_outputs_retain_exact_domains_formats_and_typed_audits() -> Result<()> {
    let f = Fixture::new(false)?;
    let mut ledger = f.create()?;
    ledger.claim_charis(AT)?;
    let q = reserve(&mut ledger, &f.proposal(AT)?, AT)?;
    let signed = statement(&f, &q, AT, AT, AT + 2, 750, ServiceOutcome::Completed)?;
    let audit = settled(ledger.settle_service(&signed, AT + 2)?);
    let view = ledger.service_status(&q.claims.proposal.job.job, AT + 2)?;
    let encoded = serde_json::to_value(&view)?;
    assert!(!encoded
        .as_object()
        .unwrap()
        .contains_key("uncertain_terminal"));
    assert_eq!(encoded["terminal"], serde_json::to_value(&audit)?);
    assert_eq!(view.status, "durable_normal_settlement");
    assert_eq!(view.terminal, Some(audit.clone()));
    let bytes = f.bytes()?;
    assert!(bytes.starts_with(b"KRS-TIME-LEDGER\x01"));
    drop(ledger);
    let mut ledger = f.open()?;
    assert_eq!(
        ledger.settle_service(&signed, AT + 70_000)?,
        SettleOutcome::Duplicate { audit }
    );
    assert_eq!(f.bytes()?, bytes);
    ledger.accept(
        &credit(&f, "ordinary receipt unaffected", 1, AT + 70_000)?,
        AT + 70_000,
    )?;
    let operation = digest("ordinary spend unaffected");
    ledger.spend(&operation, 1, AT + 70_000)?;
    ledger.refund(&operation, AT + 70_000)?;
    assert_eq!(ledger.view(AT + 70_000)?.balance, 3);
    Ok(())
}
