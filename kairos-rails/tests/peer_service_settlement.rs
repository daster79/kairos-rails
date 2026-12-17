#![cfg(unix)]
//! Synthetic creator-selected prices and quantities; no jobs are executed.
use anyhow::Result;
use kairos_rails::{
    peer_governance::{Digest, PublicKey},
    peer_remote_work::WorkScope,
    peer_service_job::{
        JobBinding, ServiceConsent, ServiceContext, ServiceInterval, ServiceOutcome,
        ServiceProposal, ServiceQuote, SettlementClaims, SignedSettlement, TerminalContext,
    },
    peer_service_time::{
        ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
        ServiceResourceTime, ServiceTariff, SignedServicePolicy, VerifiedServicePolicy,
    },
    peer_turns::{
        Ledger, Limits, Policy, Receipt, ReceiptClaims, ReserveOutcome, Resources, Scope,
        ServicePin, SettleOutcome, MAX_LEDGER_BYTES, MAX_VALUE,
    },
};
use p256::ecdsa::SigningKey;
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

#[test]
fn completed_refunds_once_and_reopens_exact_historical_audit_after_expiry() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = reserve(&mut ledger, &fixture.proposal(AT)?, AT)?;
    let signed = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 2,
        750,
        ServiceOutcome::Completed,
    )?;
    let audit = settled(ledger.settle_service(&signed, AT + 1001)?);
    assert_eq!(
        (
            audit.maximum_held_turns,
            audit.charged_turns,
            audit.refunded_turns,
            audit.expired_unused_turns
        ),
        (2, 1, 1, 0)
    );
    assert_eq!(audit.statement_id, signed.id()?);
    assert_eq!(ledger.view(AT + 1001)?.balance, 2);
    let status = ledger.service_status(&quote.claims.proposal.job.job, AT + 1001)?;
    assert_eq!(status.status, "durable_normal_settlement");
    assert_eq!(status.terminal, Some(audit.clone()));
    assert_eq!(status.current_window_hold, 0);
    assert_eq!(status.pending_maximum_resources, resources(0));
    assert!(!status.execution_permission && !status.release_supported);
    let exact = fixture.bytes()?;
    drop(ledger);
    let mut ledger = fixture.open()?;
    assert_eq!(
        ledger.settle_service(&signed, AT + 100_000)?,
        SettleOutcome::Duplicate {
            audit: audit.clone()
        }
    );
    assert_eq!(
        ledger.reserve_service(&quote, &consent(&quote), AT + 100_000)?,
        ReserveOutcome::Duplicate {
            reservation: reservation(&quote)?
        }
    );
    assert_eq!(fixture.bytes()?, exact);
    assert_eq!(
        ledger
            .service_status(&quote.claims.proposal.job.job, AT + 100_000)?
            .terminal,
        Some(audit)
    );
    Ok(())
}
#[test]
fn charged_fraction_750_then_250_costs_one_and_zero_hold_survives_restart() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let first = reserve(
        &mut ledger,
        &proposal(
            &fixture,
            "fraction first",
            AT,
            750,
            ServiceKind::CitedSearch,
        )?,
        AT,
    )?;
    assert_eq!(first.claims.maximum_turns, 1);
    let first_terminal = statement(
        &fixture,
        &first,
        AT,
        AT,
        AT + 1,
        750,
        ServiceOutcome::Completed,
    )?;
    assert_eq!(
        settled(ledger.settle_service(&first_terminal, AT + 1)?).charged_turns,
        1
    );
    ledger.spend(&digest("use remaining two"), 2, AT + 1)?;
    drop(ledger);
    let mut ledger = fixture.open()?;
    let second = reserve(
        &mut ledger,
        &proposal(
            &fixture,
            "fraction second",
            AT + 2,
            250,
            ServiceKind::CitedSearch,
        )?,
        AT + 2,
    )?;
    assert_eq!(second.claims.maximum_turns, 0);
    assert_eq!(ledger.view(AT + 2)?.balance, 0);
    assert!(ledger
        .quote_service_reservation(
            &proposal(
                &fixture,
                "blocked by zero hold",
                AT + 2,
                1,
                ServiceKind::CitedSearch
            )?,
            AT + 2
        )
        .is_err());
    let terminal = statement(
        &fixture,
        &second,
        AT + 2,
        AT + 2,
        AT + 3,
        250,
        ServiceOutcome::Completed,
    )?;
    let audit = settled(ledger.settle_service(&terminal, AT + 3)?);
    assert_eq!(
        (
            audit.charged_turns,
            audit.refunded_turns,
            audit.maximum_held_turns
        ),
        (0, 0, 0)
    );
    assert!(ledger
        .quote_service_reservation(
            &proposal(
                &fixture,
                "after exact W1000",
                AT + 4,
                1,
                ServiceKind::CitedSearch
            )?,
            AT + 4
        )
        .is_err());
    drop(ledger);
    let mut ledger = fixture.open()?;
    ledger.accept(&credit(&fixture, "one more whole turn", 1, AT + 4)?, AT + 4)?;
    assert_eq!(
        ledger
            .quote_service_reservation(
                &proposal(
                    &fixture,
                    "after fraction next",
                    AT + 4,
                    1,
                    ServiceKind::CitedSearch
                )?,
                AT + 4
            )?
            .claims
            .maximum_turns,
        1
    );
    Ok(())
}
#[test]
fn no_charge_consumes_resources_without_fraction_and_all_four_outcomes_resolve() -> Result<()> {
    let mut policy = claims(false);
    policy.tariffs[0].outcomes.completed = ChargeBasis::NoCharge;
    let fixture = Fixture::with_claims(policy)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    for (index, outcome, elapsed, charge) in [
        (0, ServiceOutcome::Completed, 750, 0),
        (1, ServiceOutcome::CanceledReaped, 250, 1),
        (2, ServiceOutcome::NotStarted, 0, 0),
        (3, ServiceOutcome::FailedReaped, 750, 0),
    ] {
        let at = AT + index * 3;
        let quote = reserve(
            &mut ledger,
            &proposal(
                &fixture,
                &format!("outcome {index}"),
                at,
                750,
                ServiceKind::CitedSearch,
            )?,
            at,
        )?;
        let signed = statement(&fixture, &quote, at, at, at + 1, elapsed, outcome)?;
        let audit = settled(ledger.settle_service(&signed, at + 1)?);
        assert_eq!(audit.charged_turns, charge, "{outcome:?}");
        assert_eq!(audit.declared_resources, resources(elapsed));
    }
    assert_eq!(ledger.view(AT + 10)?.balance, 2);
    Ok(())
}
#[test]
fn separate_kind_fractions_share_combined_turn_and_job_caps() -> Result<()> {
    let mut policy = claims(false);
    policy.tariffs[0].max_resources = resources(1000);
    policy.tariffs[0].max_turns_per_job = 1;
    let mut second = policy.tariffs[0].clone();
    second.kind = ServiceKind::VocabularyTrain;
    policy.tariffs.push(second);
    policy.fairness.max_turns_per_window = 2;
    policy.fairness.max_jobs_per_window = 3;
    let fixture = Fixture::with_claims(policy)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    for (index, kind, elapsed, expected) in [
        (0, ServiceKind::CitedSearch, 750, 1),
        (1, ServiceKind::VocabularyTrain, 250, 1),
        (2, ServiceKind::CitedSearch, 250, 0),
    ] {
        let at = AT + index * 3;
        let quote = reserve(
            &mut ledger,
            &proposal(&fixture, &format!("kind {index}"), at, elapsed, kind)?,
            at,
        )?;
        assert_eq!(quote.claims.maximum_turns, expected);
        let signed = statement(
            &fixture,
            &quote,
            at,
            at,
            at + 1,
            elapsed,
            ServiceOutcome::Completed,
        )?;
        assert_eq!(
            settled(ledger.settle_service(&signed, at + 1)?).charged_turns,
            expected
        );
    }
    let before = fixture.bytes()?;
    assert!(ledger
        .quote_service_reservation(
            &proposal(
                &fixture,
                "fourth combined job",
                AT + 8,
                1,
                ServiceKind::VocabularyTrain
            )?,
            AT + 8
        )
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    Ok(())
}
#[test]
fn finalized_combined_resources_deny_each_component_even_for_no_charge() -> Result<()> {
    for component in 0..4 {
        let mut policy = claims(true);
        let maximum = ServiceResourceTime {
            elapsed_micros: 1500,
            cpu_micros: 1,
            ram_mib_micros: 1,
            transferred_bytes: 1,
        };
        policy.tariffs[0].max_resources = maximum.clone();
        policy.fairness.max_consumed_resources = maximum.clone();
        let fixture = Fixture::with_claims(policy)?;
        let mut ledger = fixture.create()?;
        let mut proposed = proposal(
            &fixture,
            "resource first",
            AT,
            1500,
            ServiceKind::CitedSearch,
        )?;
        proposed.maximum_resources = maximum.clone();
        let quote = reserve(&mut ledger, &proposed, AT)?;
        let mut signed = statement(
            &fixture,
            &quote,
            AT,
            AT,
            AT + 2,
            750,
            ServiceOutcome::Completed,
        )?;
        // Reissue a genuine signed statement with actual component consumption.
        signed.claims.resources.cpu_micros = 1;
        signed.claims.resources.ram_mib_micros = 1;
        signed.claims.resources.transferred_bytes = 1;
        let context = ServiceContext::new(&fixture.scope, &fixture.policy)?;
        let terminal = TerminalContext::new(
            &context,
            &quote.check(&context, &quote.quote_id, AT)?,
            &reservation(&quote)?,
        )?;
        signed = SignedSettlement::issue(signed.claims, &terminal, &key(94))?;
        ledger.settle_service(&signed, AT + 2)?;
        let mut next = proposal(
            &fixture,
            "resource next",
            AT + 3,
            1,
            ServiceKind::CitedSearch,
        )?;
        match component {
            0 => next.maximum_resources.elapsed_micros = 751,
            1 => next.maximum_resources.cpu_micros = 1,
            2 => next.maximum_resources.ram_mib_micros = 1,
            3 => next.maximum_resources.transferred_bytes = 1,
            _ => unreachable!(),
        }
        let before = fixture.bytes()?;
        assert!(
            ledger.quote_service_reservation(&next, AT + 3).is_err(),
            "component {component}"
        );
        assert_eq!(fixture.bytes()?, before);
    }
    Ok(())
}
#[test]
fn pure_valid_pre_admission_issuance_or_interval_is_denied_without_append() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    ledger.reserve_service(&quote, &consent(&quote), AT + 10)?;
    let before = fixture.bytes()?;
    for (start, issued) in [(AT, AT + 1), (AT, AT + 11)] {
        let signed = statement(
            &fixture,
            &quote,
            AT + 10,
            start,
            issued,
            750,
            ServiceOutcome::Completed,
        )?;
        assert!(ledger.settle_service(&signed, AT + 11).is_err());
        assert_eq!(fixture.bytes()?, before);
    }
    let valid = statement(
        &fixture,
        &quote,
        AT + 10,
        AT + 10,
        AT + 11,
        750,
        ServiceOutcome::Completed,
    )?;
    assert_eq!(
        settled(ledger.settle_service(&valid, AT + 11)?).charged_turns,
        1
    );
    Ok(())
}
#[test]
fn exact_deadline_succeeds_late_regressing_and_unsafe_clocks_refuse() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = reserve(&mut ledger, &fixture.proposal(AT)?, AT)?;
    let deadline = quote.claims.proposal.expires_at_ms
        + fixture.policy.claims().fairness.max_settlement_delay_ms;
    let signed = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 2,
        750,
        ServiceOutcome::Completed,
    )?;
    let before = fixture.bytes()?;
    for at in [AT - 1, deadline + 1, u64::MAX] {
        assert!(ledger.settle_service(&signed, at).is_err());
        assert_eq!(fixture.bytes()?, before);
    }
    assert_eq!(
        settled(ledger.settle_service(&signed, deadline)?).accepted_at_ms,
        deadline
    );
    Ok(())
}
#[test]
fn altered_pins_signature_and_lifetime_terminal_content_are_refused() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = reserve(&mut ledger, &fixture.proposal(AT)?, AT)?;
    let signed = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 2,
        750,
        ServiceOutcome::Completed,
    )?;
    let before = fixture.bytes()?;
    for case in 0..8 {
        let mut bad = signed.clone();
        match case {
            0 => bad.claims.account_scope = digest("wrong account"),
            1 => bad.claims.service_policy = digest("wrong policy"),
            2 => bad.claims.reservation = digest("unknown reservation"),
            3 => bad.claims.job_binding = digest("wrong job binding"),
            4 => bad.claims.original_window_start_ms += 1,
            5 => bad.claims.issuer = PublicKey::from_signing_key(&key(97)),
            6 => {
                bad.signature = kairos_rails::peer_governance::Signature::parse(base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    [1u8; 64],
                ))?
            }
            7 => bad.claims.resources.elapsed_micros = MAX_VALUE,
            _ => unreachable!(),
        }
        assert!(ledger.settle_service(&bad, AT + 2).is_err(), "case {case}");
        assert_eq!(fixture.bytes()?, before);
    }
    ledger.settle_service(&signed, AT + 2)?;
    let conflict = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 3,
        750,
        ServiceOutcome::FailedReaped,
    )?;
    let after = fixture.bytes()?;
    assert!(ledger.settle_service(&conflict, AT + 3).is_err());
    let mut bad_signature = signed;
    bad_signature.signature = conflict.signature;
    assert!(ledger.settle_service(&bad_signature, AT + 3).is_err());
    assert_eq!(fixture.bytes()?, after);
    Ok(())
}
#[test]
fn available_plus_hold_near_max_and_valid_unused_refund_conserve_without_clamp() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.accept(&credit(&fixture, "max balance", MAX_VALUE, AT)?, AT)?;
    let quote = reserve(&mut ledger, &fixture.proposal(AT)?, AT)?;
    let before = fixture.bytes()?;
    assert!(ledger
        .accept(&credit(&fixture, "extra credit", 1, AT)?, AT)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    let signed = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 2,
        750,
        ServiceOutcome::Completed,
    )?;
    assert_eq!(
        settled(ledger.settle_service(&signed, AT + 2)?).refunded_turns,
        1
    );
    assert_eq!(ledger.view(AT + 2)?.balance, MAX_VALUE - 1);
    ledger.accept(&credit(&fixture, "one legal credit", 1, AT + 2)?, AT + 2)?;
    assert_eq!(ledger.view(AT + 2)?.balance, MAX_VALUE);
    drop(ledger);
    assert_eq!(fixture.open()?.view(AT + 2)?.balance, MAX_VALUE);
    Ok(())
}
#[test]
fn old_window_terminal_expires_unused_without_minting_into_new_window() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    let end = fixture.scope.policy.window_end(AT)?;
    let at = end - 2;
    ledger.accept(&credit(&fixture, "old credit", 3, at)?, at)?;
    let mut proposed = fixture.proposal(at)?;
    proposed.expires_at_ms = end;
    let quote = reserve(&mut ledger, &proposed, at)?;
    drop(ledger);
    let mut ledger = fixture.open()?;
    assert!(ledger
        .quote_service_reservation(
            &proposal(&fixture, "new blocked", end, 1, ServiceKind::CitedSearch)?,
            end
        )
        .is_err());
    ledger.accept(&credit(&fixture, "new credit", 7, end)?, end)?;
    let signed = statement(
        &fixture,
        &quote,
        at,
        at,
        at + 1,
        750,
        ServiceOutcome::Completed,
    )?;
    let audit = settled(ledger.settle_service(&signed, end + 1)?);
    assert_eq!(
        (
            audit.charged_turns,
            audit.refunded_turns,
            audit.expired_unused_turns
        ),
        (1, 0, 1)
    );
    assert_eq!(ledger.view(end + 1)?.balance, 7);
    assert_eq!(
        ledger
            .quote_service_reservation(
                &proposal(
                    &fixture,
                    "new genuine W zero",
                    end + 2,
                    250,
                    ServiceKind::CitedSearch
                )?,
                end + 2
            )?
            .claims
            .maximum_turns,
        1
    );
    let exact = fixture.bytes()?;
    assert!(matches!(
        ledger.settle_service(&signed, end + 100_000)?,
        SettleOutcome::Duplicate { .. }
    ));
    assert_eq!(fixture.bytes()?, exact);
    Ok(())
}
#[test]
fn unresolved_after_normal_deadline_stays_active_without_automatic_close() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = reserve(&mut ledger, &fixture.proposal(AT)?, AT)?;
    let signed = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 2,
        750,
        ServiceOutcome::Completed,
    )?;
    let next = fixture.scope.policy.window_end(AT)? + 1;
    let before = fixture.bytes()?;
    assert!(ledger.settle_service(&signed, next).is_err());
    assert!(ledger
        .quote_service_reservation(
            &proposal(
                &fixture,
                "blocked expired slot",
                next,
                250,
                ServiceKind::CitedSearch
            )?,
            next
        )
        .is_err());
    assert_eq!(
        ledger
            .service_status(&quote.claims.proposal.job.job, next)?
            .status,
        "durable_unresolved_hold"
    );
    assert_eq!(fixture.bytes()?, before);
    drop(ledger);
    assert_eq!(
        fixture
            .open()?
            .service_status(&quote.claims.proposal.job.job, next)?
            .current_window_hold,
        0
    );
    Ok(())
}
#[test]
fn manual_ids_remain_excluded_after_terminal_and_receipt_jobs_are_distinct() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = reserve(&mut ledger, &fixture.proposal(AT)?, AT)?;
    let signed = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 2,
        750,
        ServiceOutcome::Completed,
    )?;
    ledger.settle_service(&signed, AT + 2)?;
    let id = reservation(&quote)?;
    let before = fixture.bytes()?;
    assert!(ledger.spend(&id, 1, AT + 2).is_err());
    assert!(ledger.refund(&id, AT + 2).is_err());
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT + 2)?, AT + 2)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    let mut receipt = credit(&fixture, "receipt same purpose separate", 1, AT + 2)?;
    receipt.job = quote.claims.proposal.job.job.clone();
    receipt = Receipt::issue(
        ReceiptClaims {
            room: receipt.room,
            member: receipt.member,
            window_start_ms: receipt.window_start_ms,
            issued_at_ms: receipt.issued_at_ms,
            job: receipt.job,
            approved_release: receipt.approved_release,
            resources: receipt.resources,
            amount: receipt.amount,
        },
        &key(94),
    )?;
    ledger.accept(&receipt, AT + 2)?;
    drop(ledger);
    let mut ledger = fixture.open()?;
    assert!(ledger.spend(&id, 1, AT + 3).is_err());
    assert!(ledger.refund(&id, AT + 3).is_err());
    Ok(())
}
#[test]
fn protected_exact_terminal_capacity_is_consumed_without_a_second_allowance() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create_limits(Limits::new(MAX_LEDGER_BYTES, 3)?)?;
    ledger.claim_charis(AT)?;
    let quote = reserve(&mut ledger, &fixture.proposal(AT)?, AT)?;
    let required = fixture.bytes()?.len() as u64 + terminal_extra()?;
    let before = fixture.bytes()?;
    assert!(ledger.set_write_byte_limit(required - 1).is_err());
    ledger.set_write_byte_limit(required)?;
    assert!(ledger
        .spend(&digest("consume terminal slot"), 1, AT)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    let signed = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 2,
        1500,
        ServiceOutcome::Completed,
    )?;
    let actual = settled(ledger.settle_service(&signed, AT + 2)?);
    assert_eq!((actual.charged_turns, actual.refunded_turns), (2, 0));
    assert!((fixture.bytes()?.len() as u64) <= required);
    ledger.set_write_byte_limit(fixture.bytes()?.len() as u64)?;
    drop(ledger);
    let ledger = Ledger::open_with_limits(
        &fixture.directory,
        &PRIVATE,
        &fixture.scope,
        Limits::new(required, 3)?,
    )?;
    assert!(ledger
        .service_status(&quote.claims.proposal.job.job, AT + 2)?
        .terminal
        .is_some());
    Ok(())
}
#[test]
fn complete_valid_backup_restore_is_documented_local_freshness_limit() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = reserve(&mut ledger, &fixture.proposal(AT)?, AT)?;
    let old = fixture.bytes()?;
    let signed = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 2,
        750,
        ServiceOutcome::Completed,
    )?;
    ledger.settle_service(&signed, AT + 2)?;
    let new = fixture.bytes()?;
    drop(ledger);
    fs::write(fixture.directory.join("ledger.bin"), &old)?;
    let old_ledger = fixture.open()?;
    assert_eq!(
        old_ledger
            .service_status(&quote.claims.proposal.job.job, AT + 2)?
            .status,
        "durable_unresolved_hold"
    );
    drop(old_ledger);
    fs::write(fixture.directory.join("ledger.bin"), &new)?;
    assert_eq!(
        fixture
            .open()?
            .service_status(&quote.claims.proposal.job.job, AT + 2)?
            .status,
        "durable_normal_settlement"
    );
    Ok(())
}

#[test]
fn combined_turn_cap_refuses_second_kind_even_with_separate_tariff_room() -> Result<()> {
    let mut policy = claims(false);
    policy.tariffs[0].max_resources = resources(1000);
    policy.tariffs[0].max_turns_per_job = 1;
    let mut second = policy.tariffs[0].clone();
    second.kind = ServiceKind::VocabularyTrain;
    policy.tariffs.push(second);
    policy.fairness.max_turns_per_window = 1;
    let fixture = Fixture::with_claims(policy)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = reserve(
        &mut ledger,
        &proposal(
            &fixture,
            "one charged kind",
            AT,
            750,
            ServiceKind::CitedSearch,
        )?,
        AT,
    )?;
    let signed = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 1,
        750,
        ServiceOutcome::Completed,
    )?;
    ledger.settle_service(&signed, AT + 1)?;
    drop(ledger);
    let ledger = fixture.open()?;
    let next = proposal(
        &fixture,
        "other kind whole turn",
        AT + 2,
        250,
        ServiceKind::VocabularyTrain,
    )?;
    assert_eq!(
        fixture
            .policy
            .quote(ServiceKind::VocabularyTrain, &next.maximum_resources, 0)?
            .amount,
        1
    );
    let before = fixture.bytes()?;
    assert!(ledger.quote_service_reservation(&next, AT + 2).is_err());
    assert_eq!(fixture.bytes()?, before);
    Ok(())
}
#[test]
fn zero_weighted_actual_and_genuine_u128_totals_remain_reconstructed() -> Result<()> {
    let mut policy = claims(false);
    policy.tariffs[0].weights = ServiceResourceTime {
        elapsed_micros: 0,
        cpu_micros: 1,
        ram_mib_micros: 0,
        transferred_bytes: 0,
    };
    policy.tariffs[0].max_resources.cpu_micros = 1_000_000;
    policy.fairness.max_consumed_resources.cpu_micros = 10_000_000;
    let fixture = Fixture::with_claims(policy)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let mut proposed = fixture.proposal(AT)?;
    proposed.maximum_resources.cpu_micros = 750;
    let quote = reserve(&mut ledger, &proposed, AT)?;
    let signed = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 1,
        750,
        ServiceOutcome::Completed,
    )?;
    let audit = settled(ledger.settle_service(&signed, AT + 1)?);
    assert_eq!((audit.charged_turns, audit.refunded_turns), (0, 1));
    let mut next = proposal(
        &fixture,
        "CPU W remains zero",
        AT + 2,
        250,
        ServiceKind::CitedSearch,
    )?;
    next.maximum_resources.cpu_micros = 250;
    assert_eq!(
        ledger
            .quote_service_reservation(&next, AT + 2)?
            .claims
            .maximum_turns,
        1
    );

    let mut policy = claims(false);
    policy.tariffs[0].weights = resources(MAX_VALUE);
    policy.tariffs[0].weighted_resource_time_per_turn = MAX_VALUE;
    policy.tariffs[0].max_turns_per_job = 1_000_000;
    policy.fairness.max_turns_per_window = 10_000_000;
    let fixture = Fixture::with_claims(policy)?;
    let mut ledger = fixture.create()?;
    ledger.accept(&credit(&fixture, "wide arithmetic credit", 10_000, AT)?, AT)?;
    let wide = u128::from(MAX_VALUE) * 3000;
    assert!(wide > u128::from(u64::MAX));
    let quote = reserve(
        &mut ledger,
        &proposal(
            &fixture,
            "wide weighted first",
            AT,
            3000,
            ServiceKind::CitedSearch,
        )?,
        AT,
    )?;
    let signed = statement(
        &fixture,
        &quote,
        AT,
        AT,
        AT + 3,
        3000,
        ServiceOutcome::Completed,
    )?;
    assert_eq!(
        settled(ledger.settle_service(&signed, AT + 3)?).charged_turns,
        3000
    );
    drop(ledger);
    let ledger = fixture.open()?;
    let next = proposal(
        &fixture,
        "wide weighted second",
        AT + 4,
        250,
        ServiceKind::CitedSearch,
    )?;
    assert_eq!(
        ledger
            .quote_service_reservation(&next, AT + 4)?
            .claims
            .maximum_turns,
        250
    );
    assert!(ledger
        .quote_service_declared(ServiceKind::CitedSearch, &resources(1), u128::MAX)
        .is_err());
    Ok(())
}
