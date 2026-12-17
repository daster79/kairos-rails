#![cfg(unix)]
//! Synthetic creator-selected prices and quantities; no jobs are executed.
use anyhow::Result;
use kairos_rails::{
    peer_governance::{Digest, PublicKey},
    peer_remote_work::WorkScope,
    peer_service_job::{JobBinding, ServiceConsent, ServiceContext, ServiceProposal, ServiceQuote},
    peer_service_time::{
        ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
        ServiceResourceTime, ServiceTariff, SignedServicePolicy, VerifiedServicePolicy,
    },
    peer_turns::{
        Ledger, Limits, Policy, Receipt, ReceiptClaims, ReserveOutcome, Resources, Scope,
        ServicePin, MAX_LEDGER_BYTES, MAX_VALUE,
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

#[test]
fn later_admission_reprices_original_quote_time_and_persists_one_unresolved_hold() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    let expected = reservation(&quote)?;
    assert_eq!(
        ledger.reserve_service(&quote, &consent(&quote), AT + 1)?,
        ReserveOutcome::Reserved {
            reservation: expected.clone()
        }
    );
    assert_eq!(ledger.view(AT + 1)?.balance, 1);
    let status = ledger.service_status(&quote.claims.proposal.job.job, AT + 1)?;
    assert_eq!(
        (
            status.maximum_turns,
            status.current_window_hold,
            status.reserved_at_ms
        ),
        (2, 2, AT + 1)
    );
    assert_eq!(status.reservation, expected);
    assert!(!status.execution_permission && !status.release_supported);
    drop(ledger);
    assert_eq!(
        fixture
            .open()?
            .service_status(&quote.claims.proposal.job.job, AT + 1)?,
        status
    );
    Ok(())
}
#[test]
fn remaining_duration_and_exact_consent_denials_leave_healthy_authoritative_bytes() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    let before = fixture.bytes()?;
    let mut wrong = consent(&quote);
    wrong.maximum_turns += 1;
    assert!(ledger.reserve_service(&quote, &wrong, AT + 1).is_err());
    assert!(ledger
        .reserve_service(&quote, &consent(&quote), AT + 999)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    assert_eq!(ledger.view(AT + 999)?.balance, 3);
    assert!(matches!(
        ledger.reserve_service(&quote, &consent(&quote), AT + 998)?,
        ReserveOutcome::Reserved { .. }
    ));
    Ok(())
}
#[test]
fn forged_declaration_price_and_changed_cipher_prefix_refuse_actual_admission() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    let mut claims = quote.claims.clone();
    claims.maximum_turns = 0;
    let fake = ServiceQuote::prepare(
        claims,
        &ServiceContext::new(&fixture.scope, &fixture.policy)?,
    )?;
    let before = fixture.bytes()?;
    assert!(ledger.reserve_service(&fake, &consent(&fake), AT).is_err());
    assert_eq!(fixture.bytes()?, before);
    ledger.spend(&digest("unrelated actual spend"), 1, AT)?;
    let current = fixture.bytes()?;
    assert!(ledger
        .reserve_service(&quote, &consent(&quote), AT)
        .is_err());
    assert_eq!(fixture.bytes()?, current);
    assert_eq!(ledger.view(AT)?.balance, 2);
    Ok(())
}
#[test]
fn exact_duplicate_after_expiry_rollover_and_reload_never_debits_or_dispatches() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    let id = reservation(&quote)?;
    ledger.reserve_service(&quote, &consent(&quote), AT)?;
    let before = fixture.bytes()?;
    assert_eq!(
        ledger.reserve_service(&quote, &consent(&quote), AT + 5000)?,
        ReserveOutcome::Duplicate {
            reservation: id.clone()
        }
    );
    assert_eq!(fixture.bytes()?, before);
    drop(ledger);
    let mut ledger = fixture.open()?;
    let later = fixture.scope.policy.window_end(AT)? + 1;
    assert_eq!(
        ledger.reserve_service(&quote, &consent(&quote), later)?,
        ReserveOutcome::Duplicate { reservation: id }
    );
    assert_eq!(
        ledger
            .service_status(&quote.claims.proposal.job.job, later)?
            .current_window_hold,
        0
    );
    assert_eq!(ledger.view(later)?.balance, 0);
    let mut other = fixture.proposal(later)?;
    other.job.job = digest("new job blocked by old slot");
    assert!(ledger.quote_service_reservation(&other, later).is_err());
    let mut changed = consent(&quote);
    changed.maximum_turns += 1;
    assert!(ledger.reserve_service(&quote, &changed, later).is_err());
    assert_eq!(fixture.bytes()?, before);
    ledger.accept(
        &credit(&fixture, "new window actual credit", 5, later)?,
        later,
    )?;
    assert_eq!(ledger.view(later)?.balance, 5);
    assert_eq!(
        ledger
            .service_status(&quote.claims.proposal.job.job, later)?
            .maximum_turns,
        2
    );
    Ok(())
}
#[test]
fn zero_hold_still_occupies_slot_and_protects_last_terminal_count_slot() -> Result<()> {
    let fixture = Fixture::new(true)?;
    let mut ledger = fixture.create_limits(Limits::new(MAX_LEDGER_BYTES, 2)?)?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    assert_eq!(quote.claims.maximum_turns, 0);
    ledger.reserve_service(&quote, &consent(&quote), AT)?;
    let before = fixture.bytes()?;
    assert!(ledger.claim_charis(AT).is_err());
    assert!(ledger
        .accept(&credit(&fixture, "bounded zero hold credit", 1, AT)?, AT)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    assert_eq!(
        ledger
            .service_status(&quote.claims.proposal.job.job, AT)?
            .maximum_turns,
        0
    );
    let mut other = fixture.proposal(AT)?;
    other.job.job = digest("another zero hold");
    assert!(ledger.quote_service_reservation(&other, AT).is_err());
    drop(ledger);
    assert!(Ledger::open_with_limits(
        &fixture.directory,
        &PRIVATE,
        &fixture.scope,
        Limits::new(MAX_LEDGER_BYTES, 1)?
    )
    .is_err());
    assert_eq!(fixture.bytes()?, before);
    assert_eq!(
        fixture
            .open()?
            .service_status(&quote.claims.proposal.job.job, AT)?
            .current_window_hold,
        0
    );
    Ok(())
}
#[test]
fn terminal_actual_cipher_byte_headroom_is_protected_by_writer_and_reopen_limits() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    ledger.reserve_service(&quote, &consent(&quote), AT)?;
    let before = fixture.bytes()?;
    let required = before.len() as u64 + terminal_extra()?;
    assert!(ledger.set_write_byte_limit(required - 1).is_err());
    ledger.set_write_byte_limit(required)?;
    assert_eq!(
        ledger
            .service_status(&quote.claims.proposal.job.job, AT)?
            .current_window_hold,
        2
    );
    assert!(ledger
        .accept(
            &credit(&fixture, "would consume terminal bytes", 1, AT)?,
            AT
        )
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    drop(ledger);
    assert!(Ledger::open_with_limits(
        &fixture.directory,
        &PRIVATE,
        &fixture.scope,
        Limits::new(required - 1, 10_000)?
    )
    .is_err());
    assert_eq!(fixture.bytes()?, before);
    assert_eq!(
        fixture
            .open()?
            .service_status(&quote.claims.proposal.job.job, AT)?
            .maximum_turns,
        2
    );
    Ok(())
}
#[test]
fn credit_and_manual_refund_cap_include_current_hold_without_clamping_legitimate_credit(
) -> Result<()> {
    let mut fixture = Fixture::new(false)?;
    fixture.scope.policy.charis_allowance = MAX_VALUE;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let op = digest("synthetic maximum balance manual hold");
    ledger.spend(&op, 4, AT)?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    ledger.reserve_service(&quote, &consent(&quote), AT)?;
    ledger.accept(
        &credit(&fixture, "valid credit fills only unheld space", 4, AT)?,
        AT,
    )?;
    assert_eq!(ledger.view(AT)?.balance, MAX_VALUE - 2);
    let before = fixture.bytes()?;
    assert!(ledger
        .accept(
            &credit(&fixture, "overflow credit under active hold", 1, AT)?,
            AT
        )
        .is_err());
    assert!(ledger.refund(&op, AT).is_err());
    assert_eq!(fixture.bytes()?, before);
    ledger.spend(&digest("make space for authentic refund"), 4, AT)?;
    assert_eq!(
        ledger.refund(&op, AT)?,
        kairos_rails::peer_turns::RefundOutcome::Refunded { amount: 4 }
    );
    assert_eq!(ledger.view(AT)?.balance, MAX_VALUE - 2);
    drop(ledger);
    assert_eq!(fixture.open()?.view(AT)?.balance, MAX_VALUE - 2);
    Ok(())
}
#[test]
fn copied_manual_identity_blocks_reserve_even_after_refund_and_authenticated_reload() -> Result<()>
{
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    let id = reservation(&quote)?;
    ledger.spend(&id, 1, AT)?;
    ledger.refund(&id, AT)?;
    drop(ledger);
    let mut ledger = fixture.open()?;
    let before = fixture.bytes()?;
    let error = ledger
        .reserve_service(&quote, &consent(&quote), AT)
        .unwrap_err()
        .to_string();
    assert!(error.contains("lifetime manual spend"));
    assert_eq!(fixture.bytes()?, before);
    assert_eq!(ledger.view(AT)?.balance, 3);
    Ok(())
}
#[test]
fn retained_service_identity_never_aliases_manual_spend_or_refund_after_reload() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    let id = reservation(&quote)?;
    ledger.reserve_service(&quote, &consent(&quote), AT)?;
    drop(ledger);
    let mut ledger = fixture.open()?;
    let before = fixture.bytes()?;
    assert!(ledger
        .spend(&id, 1, AT)
        .unwrap_err()
        .to_string()
        .contains("not a manual spend"));
    assert!(ledger
        .refund(&id, AT)
        .unwrap_err()
        .to_string()
        .contains("not a manual refund"));
    assert_eq!(fixture.bytes()?, before);
    assert_eq!(
        ledger
            .service_status(&quote.claims.proposal.job.job, AT)?
            .maximum_turns,
        2
    );
    Ok(())
}

#[test]
fn every_resource_component_uses_valid_pinned_tariff_and_fairness_bounds() -> Result<()> {
    for component in 0..4 {
        let mut policy = claims(true);
        policy.tariffs[0].max_resources = ServiceResourceTime {
            elapsed_micros: 10_000,
            cpu_micros: 10,
            ram_mib_micros: 10,
            transferred_bytes: 10,
        };
        policy.fairness.max_consumed_resources = ServiceResourceTime {
            elapsed_micros: 1500,
            cpu_micros: 1,
            ram_mib_micros: 1,
            transferred_bytes: 1,
        };
        assert!(SignedServicePolicy::issue(policy.clone(), &key(94)).is_err());
        policy.tariffs[0].max_resources = policy.fairness.max_consumed_resources.clone();
        let fixture = Fixture::with_claims(policy)?;
        let ledger = fixture.create()?;
        let mut proposal = fixture.proposal(AT)?;
        match component {
            0 => proposal.maximum_resources.elapsed_micros = 1501,
            1 => proposal.maximum_resources.cpu_micros = 2,
            2 => proposal.maximum_resources.ram_mib_micros = 2,
            3 => proposal.maximum_resources.transferred_bytes = 2,
            _ => unreachable!(),
        }
        let before = fixture.bytes()?;
        assert!(
            ledger.quote_service_reservation(&proposal, AT).is_err(),
            "component {component}"
        );
        assert_eq!(fixture.bytes()?, before);
        proposal.maximum_resources = ServiceResourceTime {
            elapsed_micros: 1500,
            cpu_micros: 1,
            ram_mib_micros: 1,
            transferred_bytes: 1,
        };
        assert_eq!(
            ledger
                .quote_service_reservation(&proposal, AT)?
                .claims
                .maximum_turns,
            0
        );
    }
    Ok(())
}
#[test]
fn configured_turn_caps_and_remaining_original_window_duration_are_enforced() -> Result<()> {
    let mut policy = claims(false);
    policy.fairness.max_turns_per_window = 1;
    assert!(SignedServicePolicy::issue(policy.clone(), &key(94)).is_err());
    policy.tariffs[0].max_turns_per_job = 1;
    policy.tariffs[0].max_resources.elapsed_micros = 1000;
    let fixture = Fixture::with_claims(policy)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let before = fixture.bytes()?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    let end = fixture.scope.policy.window_end(AT)?;
    let at = end - 2;
    ledger.accept(&credit(&fixture, "window end credit", 3, at)?, at)?;
    let mut proposal = fixture.proposal(at)?;
    proposal.expires_at_ms = end;
    let quote = ledger.quote_service_reservation(&proposal, at)?;
    let before = fixture.bytes()?;
    assert!(ledger
        .reserve_service(&quote, &consent(&quote), at + 1)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    ledger.reserve_service(&quote, &consent(&quote), at)?;
    assert_eq!(
        ledger
            .service_status(&proposal.job.job, end)?
            .current_window_hold,
        0
    );
    drop(ledger);
    assert_eq!(
        fixture
            .open()?
            .service_status(&proposal.job.job, end)?
            .maximum_turns,
        2
    );
    Ok(())
}
#[test]
fn authentic_changed_content_under_lifetime_job_identity_is_denied_before_any_append() -> Result<()>
{
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    ledger.reserve_service(&quote, &consent(&quote), AT)?;
    let context = ServiceContext::new(&fixture.scope, &fixture.policy)?;
    let mut changed = quote.claims.clone();
    changed.proposal.job.input = digest("different input same lifetime job");
    changed.job_binding = changed.proposal.job.id()?;
    let changed = ServiceQuote::prepare(changed, &context)?;
    let before = fixture.bytes()?;
    assert!(ledger
        .reserve_service(&changed, &consent(&changed), AT + 1)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    drop(ledger);
    let mut ledger = fixture.open()?;
    assert!(ledger
        .reserve_service(&changed, &consent(&changed), AT + 5000)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    assert_eq!(
        ledger
            .service_status(&quote.claims.proposal.job.job, AT + 5000)?
            .job_binding,
        quote.claims.job_binding
    );
    Ok(())
}
