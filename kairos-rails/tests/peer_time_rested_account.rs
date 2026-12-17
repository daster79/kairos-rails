#![cfg(unix)]
//! Actual encrypted account + independent witness; synthetic selected rates.
use anyhow::Result;
use kairos_rails::{
    peer_governance::{Digest, PublicKey},
    peer_remote_work::WorkScope,
    peer_service_job::{
        JobBinding, ServiceConsent, ServiceContext, ServiceInterval, ServiceOutcome,
        ServiceProposal, SettlementClaims, SignedSettlement, TerminalContext,
    },
    peer_service_time::{
        ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
        ServiceResourceTime, ServiceTariff, SignedServicePolicy, VerifiedServicePolicy,
    },
    peer_time_policy::{PolicyClaims, SignedPolicy, VerifiedPolicy, DAY_MS},
    peer_turns::{
        AccountServiceConsentClaims, CharisApproval, CharisGrantClaims, Policy, Receipt,
        ReceiptClaims, ReserveOutcome, Resources, RestedOutcome, RestedPin, Scope, ServicePin,
        SettleOutcome, SharedAccountOwner, SignedAccountServiceConsent, SignedCharisGrant,
    },
};
use p256::ecdsa::SigningKey;
use std::{fs, path::PathBuf};

const PRIVATE: [u8; 32] = [0xA7; 32];
const PASSWORD: &str = "synthetic independent rested witness passphrase";
const HOUR: u64 = 3_600_000;
fn key(value: u8) -> SigningKey {
    SigningKey::from_slice(&[value; 32]).unwrap()
}
fn digest(value: &str) -> Digest {
    Digest::hash(value)
}
fn resources(elapsed_micros: u64) -> ServiceResourceTime {
    ServiceResourceTime {
        elapsed_micros,
        cpu_micros: 0,
        ram_mib_micros: 0,
        transferred_bytes: 0,
    }
}

struct Fixture {
    _temp: tempfile::TempDir,
    account: PathBuf,
    witness: PathBuf,
    scope: Scope,
    service: VerifiedServicePolicy,
    rested: VerifiedPolicy,
    issuer: SigningKey,
    member: SigningKey,
}
impl Fixture {
    fn new(denominator: u64) -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let base = fs::canonicalize(temp.path())?;
        let issuer = key(101);
        let member = key(102);
        let room = "synthetic_actual_rested_account".to_string();
        let signed = SignedServicePolicy::issue(
            ServicePolicyClaims {
                version: 1,
                room: room.clone(),
                issuer: PublicKey::from_signing_key(&issuer),
                tariffs: vec![ServiceTariff {
                    kind: ServiceKind::CitedSearch,
                    weights: resources(1),
                    weighted_resource_time_per_turn: 125_000,
                    max_resources: resources(1_000_000),
                    max_turns_per_job: 8,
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
                    max_jobs_per_window: 100,
                    max_turns_per_window: 1000,
                    max_consumed_resources: resources(1_000_000_000),
                    max_reservation_lifetime_ms: 1000,
                    max_settlement_delay_ms: 60_000,
                },
            },
            &issuer,
        )?;
        let service = signed.verify(&room, &signed.claims.issuer, &signed.claims.id()?)?;
        let mut trial =
            PolicyClaims::balanced_candidate(room.clone(), PublicKey::from_signing_key(&issuer))?;
        trial.rested_ms_per_turn = denominator;
        let rested = SignedPolicy::issue(trial.clone(), &issuer)?.verify(
            &room,
            &trial.issuer,
            &trial.id()?,
        )?;
        let mut policy = Policy::new(0, 4)?;
        policy.charis_approval = Some(CharisApproval {
            eligibility_policy: digest("synthetic rested-only eligibility policy"),
        });
        policy.service = Some(ServicePin {
            policy_id: service.id().clone(),
        });
        policy.rested = Some(RestedPin {
            policy_id: rested.id().clone(),
        });
        let scope = Scope {
            room,
            member: PublicKey::from_signing_key(&member),
            issuer: PublicKey::from_signing_key(&issuer),
            policy,
        };
        scope.validate()?;
        Ok(Self {
            account: base.join("account"),
            witness: base.join("witness"),
            _temp: temp,
            scope,
            service,
            rested,
            issuer,
            member,
        })
    }
    fn create(&self) -> Result<SharedAccountOwner> {
        SharedAccountOwner::create(
            &self.account,
            &PRIVATE,
            &self.scope,
            &self.service,
            &self.witness,
            PASSWORD,
        )
    }
    fn enroll(&self, owner: &mut SharedAccountOwner) -> Result<()> {
        let grant = owner.issue_rested_enrollment(&self.rested, &self.issuer, 0)?;
        assert_eq!(
            owner.accept_rested_enrollment(&grant, 0)?,
            RestedOutcome::Enrolled
        );
        Ok(())
    }
    fn recharge(&self, owner: &mut SharedAccountOwner, at: u64) -> Result<u64> {
        let grant = owner.issue_rested_recharge(&self.issuer, at, at)?;
        Ok(match owner.accept_rested_recharge(&grant, at)? {
            RestedOutcome::Credited { amount, .. } => amount,
            _ => anyhow::bail!("First actual recharge required"),
        })
    }
    fn charis(&self) -> Result<SignedCharisGrant> {
        SignedCharisGrant::issue(
            CharisGrantClaims {
                version: 1,
                account_scope: self.scope.id()?,
                eligibility_policy: self
                    .scope
                    .policy
                    .charis_approval
                    .as_ref()
                    .unwrap()
                    .eligibility_policy
                    .clone(),
                eligibility_decision: digest("synthetic eligibility decision"),
                window_start_ms: 0,
                issued_at_ms: 0,
                expires_at_ms: 1000,
            },
            &self.scope,
            &self.issuer,
        )
    }
    fn proposal(&self, at: u64) -> Result<ServiceProposal> {
        Ok(ServiceProposal {
            job: JobBinding {
                job: digest("synthetic bounded service"),
                input: digest("input"),
                kind: ServiceKind::CitedSearch,
                genesis: digest("genesis"),
                checkpoint: digest("checkpoint"),
                epoch: 1,
                approved_release: digest("approved release"),
                requester_work: WorkScope::new(digest("requester work"), 1)?,
                executor: PublicKey::from_signing_key(&key(103)),
                executor_work: WorkScope::new(digest("executor work"), 1)?,
                request: Some(digest("request")),
            },
            maximum_resources: resources(750_000),
            expires_at_ms: at + 1000,
        })
    }
}

#[test]
fn actual_witnessed_clock_recharge_yields_four_at_twelve_hours_six_at_eighteen() -> Result<()> {
    let fixture = Fixture::new(3 * HOUR)?;
    let mut owner = fixture.create()?;
    fixture.enroll(&mut owner)?;
    assert_eq!(owner.view(12 * HOUR)?.balance, 0); // local clock alone mints nothing
    assert_eq!(fixture.recharge(&mut owner, 12 * HOUR)?, 4);
    assert_eq!(owner.view(12 * HOUR)?.balance, 4);
    let grant = owner.issue_rested_recharge(&fixture.issuer, 18 * HOUR, 18 * HOUR)?;
    assert!(matches!(
        owner.accept_rested_recharge(&grant, 18 * HOUR)?,
        RestedOutcome::Credited { amount: 2, .. }
    ));
    let selected = owner.selection()?;
    let bytes = fs::read(fixture.account.join("ledger.bin"))?;
    assert_eq!(
        owner.accept_rested_recharge(&grant, 18 * HOUR)?,
        RestedOutcome::Duplicate
    );
    assert_eq!(owner.selection()?, selected);
    assert_eq!(fs::read(fixture.account.join("ledger.bin"))?, bytes);
    assert_eq!(owner.view(18 * HOUR)?.balance, 6);
    assert!(!owner.view(18 * HOUR)?.charis_claimed);
    Ok(())
}

#[test]
fn actual_reopen_retains_exact_fraction_next_sequence_and_selected_witness() -> Result<()> {
    let fixture = Fixture::new(3 * HOUR)?;
    let mut owner = fixture.create()?;
    fixture.enroll(&mut owner)?;
    assert_eq!(fixture.recharge(&mut owner, 5 * HOUR / 2)?, 0);
    assert_eq!(
        owner.rested_status(5 * HOUR / 2)?.fractional_ms,
        5 * HOUR / 2
    );
    let selected = owner.selection()?;
    drop(owner);
    let mut owner = SharedAccountOwner::open(
        &fixture.account,
        &PRIVATE,
        &fixture.scope,
        &fixture.witness,
        PASSWORD,
        &selected,
    )?;
    assert_eq!(fixture.recharge(&mut owner, 3 * HOUR)?, 1);
    let status = owner.rested_status(3 * HOUR)?;
    assert_eq!(
        (
            status.sequence,
            status.fractional_ms,
            status.available_turns
        ),
        (2, 0, 1)
    );
    assert!(!status.global_consensus);
    Ok(())
}

#[test]
fn actual_expiry_discards_old_credit_fraction_and_preserves_once_only_charis_flag() -> Result<()> {
    let fixture = Fixture::new(3 * HOUR)?;
    let mut owner = fixture.create()?;
    owner.claim_charis_approved(&fixture.charis()?, 0)?;
    fixture.enroll(&mut owner)?;
    assert_eq!(fixture.recharge(&mut owner, 12 * HOUR)?, 4);
    assert!(owner.view(12 * HOUR)?.charis_claimed);
    assert_eq!(fixture.recharge(&mut owner, 4 * DAY_MS + 6 * HOUR)?, 2);
    let status = owner.rested_status(4 * DAY_MS + 6 * HOUR)?;
    assert_eq!(
        (
            status.sequence,
            status.available_turns,
            status.fractional_ms
        ),
        (2, 2, 0)
    );
    assert!(owner.view(4 * DAY_MS + 6 * HOUR)?.charis_claimed);
    Ok(())
}

#[test]
fn actual_account_prefix_change_refuses_old_signed_claim_without_credit_or_repair() -> Result<()> {
    let fixture = Fixture::new(3 * HOUR)?;
    let mut owner = fixture.create()?;
    fixture.enroll(&mut owner)?;
    let stale = owner.issue_rested_recharge(&fixture.issuer, 12 * HOUR, 12 * HOUR)?;
    owner.claim_charis_approved(&fixture.charis()?, 0)?;
    let selected = owner.selection()?;
    let bytes = fs::read(fixture.account.join("ledger.bin"))?;
    assert!(owner.accept_rested_recharge(&stale, 12 * HOUR).is_err());
    assert_eq!(owner.selection()?, selected);
    assert_eq!(fs::read(fixture.account.join("ledger.bin"))?, bytes);
    assert_eq!(fixture.recharge(&mut owner, 12 * HOUR)?, 4);
    Ok(())
}

#[test]
fn restored_old_account_cannot_adopt_the_current_independent_witness() -> Result<()> {
    let fixture = Fixture::new(3 * HOUR)?;
    let mut owner = fixture.create()?;
    fixture.enroll(&mut owner)?;
    let old = fs::read(fixture.account.join("ledger.bin"))?;
    fixture.recharge(&mut owner, 12 * HOUR)?;
    let current = owner.selection()?;
    drop(owner);
    fs::write(fixture.account.join("ledger.bin"), &old)?;
    assert!(SharedAccountOwner::open(
        &fixture.account,
        &PRIVATE,
        &fixture.scope,
        &fixture.witness,
        PASSWORD,
        &current
    )
    .is_err());
    assert_eq!(fs::read(fixture.account.join("ledger.bin"))?, old);
    Ok(())
}

#[test]
fn new_rested_scope_cannot_bypass_bank_through_receipts_manual_spend_or_wrong_signer() -> Result<()>
{
    let fixture = Fixture::new(3 * HOUR)?;
    let mut owner = fixture.create()?;
    fixture.enroll(&mut owner)?;
    assert!(owner
        .issue_rested_recharge(&fixture.member, 12 * HOUR, 12 * HOUR)
        .is_err());
    let receipt = Receipt::issue(
        ReceiptClaims {
            room: fixture.scope.room.clone(),
            member: fixture.scope.member.clone(),
            window_start_ms: 0,
            issued_at_ms: 0,
            job: digest("explicit amount bypass"),
            approved_release: digest("release"),
            resources: Resources::default(),
            amount: 100,
        },
        &fixture.issuer,
    )?;
    let selected = owner.selection()?;
    assert!(owner.accept(&receipt, 0).is_err());
    assert_eq!(owner.selection()?, selected);
    // Even the plain local facade follows the new policy; member code cannot
    // choose a manual debit/refund path that lacks held-pool attribution.
    drop(owner);
    let mut ledger = kairos_rails::peer_turns::Ledger::open(&fixture.account, &PRIVATE, &fixture.scope)?;
    assert!(ledger.spend(&digest("manual spend bypass"), 1, 0).is_err());
    assert_eq!(ledger.view(0)?.balance, 0);
    Ok(())
}

#[test]
fn actual_bank_counts_held_turns_and_full_refund_cannot_create_refill() -> Result<()> {
    let fixture = Fixture::new(100)?;
    let mut owner = fixture.create()?;
    fixture.enroll(&mut owner)?;
    assert_eq!(fixture.recharge(&mut owner, 800)?, 8);
    let proposal = fixture.proposal(800)?;
    let quote = owner.quote_service_reservation(&proposal, 800)?;
    assert_eq!(quote.claims.maximum_turns, 6);
    let selected = owner.selection()?;
    let consent = SignedAccountServiceConsent::issue(
        AccountServiceConsentClaims {
            version: 1,
            account_scope: fixture.scope.id()?,
            member: fixture.scope.member.clone(),
            selected: selected.clone(),
            job: proposal.job.job.clone(),
            consent: ServiceConsent {
                quote_id: quote.quote_id.clone(),
                maximum_turns: quote.claims.maximum_turns,
            },
            issued_at_ms: 800,
            expires_at_ms: 1800,
        },
        &fixture.scope,
        &selected,
        &quote,
        &fixture.member,
    )?;
    let reservation = match owner.reserve_member_service(&quote, &consent, 800)? {
        ReserveOutcome::Reserved { reservation } => reservation,
        _ => anyhow::bail!("Actual original service reserve required"),
    };
    assert_eq!(
        (
            owner.rested_status(800)?.available_turns,
            owner.rested_status(800)?.current_held_turns
        ),
        (2, 6)
    );
    assert_eq!(fixture.recharge(&mut owner, 900)?, 0);
    let context = ServiceContext::new(&fixture.scope, &fixture.service)?;
    let checked = quote.check(&context, &quote.quote_id, 800)?;
    let terminal = TerminalContext::new(&context, &checked, &reservation)?;
    let statement = SignedSettlement::issue(
        SettlementClaims {
            version: 1,
            account_scope: fixture.scope.id()?,
            service_policy: fixture.service.id().clone(),
            reservation,
            job_binding: proposal.job.id()?,
            original_window_start_ms: 0,
            outcome: ServiceOutcome::NotStarted,
            resources: resources(0),
            interval: None,
            output: None,
            issued_at_ms: 901,
            issuer: fixture.scope.issuer.clone(),
        },
        &terminal,
        &fixture.issuer,
    )?;
    assert!(matches!(
        owner.settle_service(&statement, 901)?,
        SettleOutcome::Settled { .. }
    ));
    let status = owner.rested_status(901)?;
    assert_eq!(
        (
            status.available_turns,
            status.current_held_turns,
            status.fractional_ms
        ),
        (8, 0, 0)
    );
    assert_eq!(fixture.recharge(&mut owner, 1001)?, 0);
    Ok(())
}

#[test]
fn actual_service_consumption_frees_space_then_attested_elapsed_time_refills_once() -> Result<()> {
    let fixture = Fixture::new(100)?;
    let mut owner = fixture.create()?;
    fixture.enroll(&mut owner)?;
    fixture.recharge(&mut owner, 800)?;
    let proposal = fixture.proposal(800)?;
    let quote = owner.quote_service_reservation(&proposal, 800)?;
    let selected = owner.selection()?;
    let consent = SignedAccountServiceConsent::issue(
        AccountServiceConsentClaims {
            version: 1,
            account_scope: fixture.scope.id()?,
            member: fixture.scope.member.clone(),
            selected: selected.clone(),
            job: proposal.job.job.clone(),
            consent: ServiceConsent {
                quote_id: quote.quote_id.clone(),
                maximum_turns: quote.claims.maximum_turns,
            },
            issued_at_ms: 800,
            expires_at_ms: 1800,
        },
        &fixture.scope,
        &selected,
        &quote,
        &fixture.member,
    )?;
    let reservation = match owner.reserve_member_service(&quote, &consent, 800)? {
        ReserveOutcome::Reserved { reservation } => reservation,
        _ => anyhow::bail!("Actual reserve required"),
    };
    let context = ServiceContext::new(&fixture.scope, &fixture.service)?;
    let checked = quote.check(&context, &quote.quote_id, 800)?;
    let terminal = TerminalContext::new(&context, &checked, &reservation)?;
    let statement = SignedSettlement::issue(
        SettlementClaims {
            version: 1,
            account_scope: fixture.scope.id()?,
            service_policy: fixture.service.id().clone(),
            reservation,
            job_binding: proposal.job.id()?,
            original_window_start_ms: 0,
            outcome: ServiceOutcome::Completed,
            resources: resources(1000),
            interval: Some(ServiceInterval {
                started_at_ms: 800,
                elapsed_micros: 1000,
            }),
            output: Some(digest("actual caller-accepted synthetic output")),
            issued_at_ms: 801,
            issuer: fixture.scope.issuer.clone(),
        },
        &terminal,
        &fixture.issuer,
    )?;
    owner.settle_service(&statement, 801)?;
    assert_eq!(owner.view(801)?.balance, 7);
    assert_eq!(fixture.recharge(&mut owner, 901)?, 1);
    assert_eq!(owner.view(901)?.balance, 8);
    Ok(())
}

#[test]
fn actual_guard_corruption_denies_signing_and_never_revives_after_exact_restoration() -> Result<()>
{
    let fixture = Fixture::new(3 * HOUR)?;
    let mut owner = fixture.create()?;
    fixture.enroll(&mut owner)?;
    let path = fixture.account.join("ledger.bin");
    let original = fs::read(&path)?;
    let mut damaged = original.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    fs::write(&path, &damaged)?;
    assert!(owner
        .issue_rested_recharge(&fixture.issuer, 12 * HOUR, 12 * HOUR)
        .is_err());
    fs::write(&path, &original)?;
    assert!(owner
        .issue_rested_recharge(&fixture.issuer, 12 * HOUR, 12 * HOUR)
        .is_err());
    assert_eq!(fs::read(path)?, original);
    Ok(())
}

#[test]
fn validly_signed_wrong_account_or_sequence_cannot_replace_actual_history() -> Result<()> {
    let fixture = Fixture::new(3 * HOUR)?;
    let mut owner = fixture.create()?;
    fixture.enroll(&mut owner)?;
    let base = owner
        .issue_rested_recharge(&fixture.issuer, 12 * HOUR, 12 * HOUR)?
        .claims;
    let selected = owner.selection()?;
    let bytes = fs::read(fixture.account.join("ledger.bin"))?;
    for choice in 0..3 {
        let mut claims = base.clone();
        match choice {
            0 => claims.account = digest("different actual account"),
            1 => claims.sequence += 1,
            _ => claims.start_ms += 1,
        }
        let signed = kairos_rails::peer_time_policy::rested_claim::SignedRecharge::issue(
            claims,
            &fixture.rested,
            &fixture.issuer,
        )?;
        assert!(owner.accept_rested_recharge(&signed, 12 * HOUR).is_err());
        assert_eq!(owner.selection()?, selected);
        assert_eq!(fs::read(fixture.account.join("ledger.bin"))?, bytes);
    }
    assert_eq!(fixture.recharge(&mut owner, 12 * HOUR)?, 4);
    Ok(())
}
