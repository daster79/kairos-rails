#![cfg(unix)]
//! Explicit version two welcome on the actual original account and witness.
use anyhow::Result;
use kairos_rails::{
    peer_governance::{Digest, PublicKey},
    peer_remote_work::WorkScope,
    peer_service_job::{
        JobBinding, ServiceConsent, ServiceContext, ServiceOutcome, ServiceProposal,
        SettlementClaims, SignedSettlement, TerminalContext,
    },
    peer_service_time::{
        ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
        ServiceResourceTime, ServiceTariff, SignedServicePolicy, VerifiedServicePolicy,
    },
    peer_time_policy::{PolicyClaims, SignedPolicy, VerifiedPolicy, DAY_MS},
    peer_turns::{
        AccountServiceConsentClaims, CharisApproval, CharisGrantClaims, Policy, ReserveOutcome,
        RestedOutcome, RestedPin, Scope, ServicePin, SettleOutcome, SharedAccountOwner,
        SignedAccountServiceConsent, SignedCharisGrant,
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
    fn new(denominator: u64, welcome: u64) -> Result<Self> {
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
        let trial = trial.with_beginner_welcome(welcome)?;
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
    fn enroll(
        &self,
        owner: &mut SharedAccountOwner,
    ) -> Result<kairos_rails::peer_time_policy::rested_claim::SignedEnrollment> {
        let grant = owner.issue_rested_enrollment(&self.rested, &self.issuer, 0)?;
        assert_eq!(grant.claims.version, 2);
        assert_eq!(
            owner.accept_rested_enrollment(&grant, 0)?,
            RestedOutcome::EnrolledWithWelcome {
                amount: self.rested.claims().beginner_welcome_turns.unwrap()
            }
        );
        Ok(grant)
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
fn welcome_fills_the_same_actual_bank_once_and_time_recharge_uses_version_two() -> Result<()> {
    let fixture = Fixture::new(3 * HOUR, 5)?;
    let mut owner = fixture.create()?;
    assert_eq!(owner.view(12 * HOUR)?.balance, 0); // no unsigned-clock welcome
    let grant = fixture.enroll(&mut owner)?;
    let status = owner.rested_status(0)?;
    assert_eq!(
        (
            status.available_turns,
            status.current_held_turns,
            status.beginner_welcome_turns
        ),
        (5, 0, Some(5))
    );
    assert_eq!(
        status.accounting_contract,
        "rested_only_service_accounts_v2"
    );
    let selected = owner.selection()?;
    let bytes = fs::read(fixture.account.join("ledger.bin"))?;
    assert_eq!(
        owner.accept_rested_enrollment(&grant, 0)?,
        RestedOutcome::Duplicate
    );
    assert_eq!(owner.selection()?, selected);
    assert_eq!(fs::read(fixture.account.join("ledger.bin"))?, bytes);
    assert!(owner
        .issue_rested_enrollment(&fixture.rested, &fixture.issuer, 0)
        .is_err());
    let recharge = owner.issue_rested_recharge(&fixture.issuer, 3 * HOUR, 3 * HOUR)?;
    assert_eq!(recharge.claims.version, 2);
    assert!(matches!(
        owner.accept_rested_recharge(&recharge, 3 * HOUR)?,
        RestedOutcome::Credited { amount: 1, .. }
    ));
    assert_eq!(owner.view(3 * HOUR)?.balance, 6);
    Ok(())
}

#[test]
fn welcome_once_marker_survives_reopen_expiry_fraction_and_existing_charis_flag() -> Result<()> {
    let fixture = Fixture::new(3 * HOUR, 5)?;
    let mut owner = fixture.create()?;
    owner.claim_charis_approved(&fixture.charis()?, 0)?;
    let grant = fixture.enroll(&mut owner)?;
    assert_eq!(fixture.recharge(&mut owner, 3 * HOUR / 2)?, 0);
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
    assert_eq!(
        (
            owner.rested_status(3 * HOUR / 2)?.beginner_welcome_turns,
            owner.rested_status(3 * HOUR / 2)?.fractional_ms
        ),
        (Some(5), 3 * HOUR / 2)
    );
    assert_eq!(fixture.recharge(&mut owner, 3 * HOUR)?, 1);
    assert_eq!(owner.view(3 * HOUR)?.balance, 6);
    assert_eq!(fixture.recharge(&mut owner, 4 * DAY_MS + 6 * HOUR)?, 2);
    let status = owner.rested_status(4 * DAY_MS + 6 * HOUR)?;
    assert_eq!(
        (
            status.available_turns,
            status.fractional_ms,
            status.sequence,
            status.beginner_welcome_turns
        ),
        (2, 0, 3, Some(5))
    );
    assert!(owner.view(4 * DAY_MS + 6 * HOUR)?.charis_claimed);
    let selected = owner.selection()?;
    let bytes = fs::read(fixture.account.join("ledger.bin"))?;
    assert_eq!(
        owner.accept_rested_enrollment(&grant, 4 * DAY_MS + 6 * HOUR)?,
        RestedOutcome::Duplicate
    );
    assert_eq!(owner.selection()?, selected);
    assert_eq!(fs::read(fixture.account.join("ledger.bin"))?, bytes);
    assert_eq!(owner.view(4 * DAY_MS + 6 * HOUR)?.balance, 2);
    Ok(())
}

#[test]
fn welcome_occupied_bank_includes_service_hold_and_zero_charge_refund() -> Result<()> {
    let fixture = Fixture::new(100, 8)?;
    let mut owner = fixture.create()?;
    fixture.enroll(&mut owner)?;
    let proposal = fixture.proposal(0)?;
    let quote = owner.quote_service_reservation(&proposal, 0)?;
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
            issued_at_ms: 0,
            expires_at_ms: 1000,
        },
        &fixture.scope,
        &selected,
        &quote,
        &fixture.member,
    )?;
    let reservation = match owner.reserve_member_service(&quote, &consent, 0)? {
        ReserveOutcome::Reserved { reservation } => reservation,
        _ => anyhow::bail!("Actual original welcome service reserve required"),
    };
    assert_eq!(
        (
            owner.rested_status(0)?.available_turns,
            owner.rested_status(0)?.current_held_turns
        ),
        (2, 6)
    );
    assert_eq!(fixture.recharge(&mut owner, 100)?, 0);
    let context = ServiceContext::new(&fixture.scope, &fixture.service)?;
    let checked = quote.check(&context, &quote.quote_id, 0)?;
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
            issued_at_ms: 101,
            issuer: fixture.scope.issuer.clone(),
        },
        &terminal,
        &fixture.issuer,
    )?;
    assert!(matches!(
        owner.settle_service(&statement, 101)?,
        SettleOutcome::Settled { .. }
    ));
    assert_eq!(
        (
            owner.rested_status(101)?.available_turns,
            owner.rested_status(101)?.current_held_turns
        ),
        (8, 0)
    );
    assert_eq!(fixture.recharge(&mut owner, 201)?, 0);
    assert_eq!(owner.rested_status(201)?.beginner_welcome_turns, Some(8));
    Ok(())
}

#[test]
fn welcome_enrollment_requires_actual_account_member_and_original_current_prefix() -> Result<()> {
    let fixture = Fixture::new(3 * HOUR, 5)?;
    let mut owner = fixture.create()?;
    let original = owner.issue_rested_enrollment(&fixture.rested, &fixture.issuer, 0)?;
    let selected = owner.selection()?;
    let bytes = fs::read(fixture.account.join("ledger.bin"))?;
    for choice in 0..2 {
        let mut claims = original.claims.clone();
        if choice == 0 {
            claims.account = digest("different welcome account");
        } else {
            claims.member = PublicKey::from_signing_key(&key(104));
        }
        let signed = kairos_rails::peer_time_policy::rested_claim::SignedEnrollment::issue(
            claims,
            &fixture.rested,
            &fixture.issuer,
        )?;
        assert!(owner.accept_rested_enrollment(&signed, 0).is_err());
        assert_eq!(owner.selection()?, selected);
        assert_eq!(fs::read(fixture.account.join("ledger.bin"))?, bytes);
    }
    owner.claim_charis_approved(&fixture.charis()?, 0)?;
    let selected = owner.selection()?;
    assert!(owner.accept_rested_enrollment(&original, 0).is_err());
    assert_eq!(owner.selection()?, selected);
    assert_eq!(owner.view(0)?.balance, 0);
    fixture.enroll(&mut owner)?;
    assert_eq!(owner.view(0)?.balance, 5);
    Ok(())
}

#[test]
fn welcome_cannot_be_reissued_by_restoring_the_pre_enrollment_account_only() -> Result<()> {
    let fixture = Fixture::new(3 * HOUR, 5)?;
    let mut owner = fixture.create()?;
    let unenrolled = fs::read(fixture.account.join("ledger.bin"))?;
    fixture.enroll(&mut owner)?;
    assert_eq!(owner.view(0)?.balance, 5);
    let current = owner.selection()?;
    drop(owner);
    fs::write(fixture.account.join("ledger.bin"), &unenrolled)?;
    assert!(SharedAccountOwner::open(
        &fixture.account,
        &PRIVATE,
        &fixture.scope,
        &fixture.witness,
        PASSWORD,
        &current
    )
    .is_err());
    assert_eq!(fs::read(fixture.account.join("ledger.bin"))?, unenrolled);
    Ok(())
}
