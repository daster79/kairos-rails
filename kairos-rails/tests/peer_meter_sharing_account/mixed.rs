//! Actual private witnessed mixed accounts; all quantities are synthetic explicit selections.
use super::*;
use kairos_rails::{
    peer_contribution_meter::VerifiedDeliveryEarningImport,
    peer_remote_work::WorkScope,
    peer_service_job::{
        JobBinding, ServiceConsent, ServiceContext, ServiceOutcome, ServiceProposal,
        SettlementClaims, SignedSettlement, SignedUncertainClose, TerminalContext,
        UncertainCloseClaims,
    },
    peer_time_policy::{ClassLimit, PolicyClaims, RequestClass, SignedPolicy},
    peer_turns::{
        AccountServiceConsentClaims, CharisGrantClaims, MixedEarningEvidence, MixedOutcome,
        MixedPin, MixedPolicyClaims, Pool, PoolAmounts, ReserveOutcome, SharedAccountUnavailable,
        SignedAccountServiceConsent, SignedCharisGrant, SignedMixedPolicy, UncertainCloseOutcome,
        VerifiedMixedPolicy,
    },
};

#[path = "mixed/spend_order.rs"]
mod spend_order;
#[path = "mixed/useful_lifecycle.rs"]
mod useful_lifecycle;

// The owning public facade deliberately withholds internal denial details.
// Assert that typed contract rather than requiring an error it must not expose.
fn assert_shared_account_denial(error: &anyhow::Error) {
    assert!(
        error.downcast_ref::<SharedAccountUnavailable>().is_some(),
        "Expected the opaque owning-account refusal, got {error:#}"
    );
    assert_eq!(error.chain().count(), 1, "Internal denial details leaked");
}

struct MixedFixture {
    f: Fixture,
    policy: VerifiedMixedPolicy,
    signed: SignedMixedPolicy,
    service: VerifiedServicePolicy,
}
impl MixedFixture {
    fn new() -> Result<Self> {
        Self::with_uncertain_basis(ChargeBasis::ReservationCeiling)
    }
    fn with_uncertain_basis(basis: ChargeBasis) -> Result<Self> {
        Self::with_spend_order(basis, [Pool::Rested, Pool::Charis, Pool::Earned])
    }
    fn with_spend_order(basis: ChargeBasis, spend_order: [Pool; 3]) -> Result<Self> {
        let mut f = useful_delivery::configured()?;
        f.scope.policy.charis_allowance = 3;
        let service = service(&f.scope, &f.issuer)?;
        let mut service_claims = service.claims().clone();
        service_claims.tariffs[0].outcomes.uncertain_closed = basis;
        let service_envelope = SignedServicePolicy::issue(service_claims, &f.issuer)?;
        let service = service_envelope.verify(
            &f.scope.room,
            &f.scope.issuer,
            &service_envelope.claims.id()?,
        )?;
        f.scope.policy.service = Some(ServicePin {
            policy_id: service.id().clone(),
        });
        let rested = SignedPolicy::issue(
            PolicyClaims {
                version: 1,
                room: f.scope.room.clone(),
                issuer: f.scope.issuer.clone(),
                rested_ms_per_turn: 100,
                rested_bank_cap: 4,
                sharing_ms_per_turn: 100,
                sharing_turns_per_day: 20,
                wallet_cap: 12,
                expiry_days: 3,
                beginner_welcome_turns: None,
                classes: vec![ClassLimit {
                    class: RequestClass::Lookup,
                    turns: 1,
                    max_input_bytes: 1024,
                    max_output_bytes: 1024,
                    max_wall_ms: 1000,
                }],
            },
            &f.issuer,
        )?;
        let signed = SignedMixedPolicy::issue(
            MixedPolicyClaims {
                version: 1,
                room: f.scope.room.clone(),
                issuer: f.scope.issuer.clone(),
                rested_policy: rested,
                earning_rates: f.scope.policy.earning.as_ref().unwrap().id()?,
                service_policy: service.id().clone(),
                earning_evidence: MixedEarningEvidence::VerifiedRequestedDelivery,
                charis_eligibility_policy: f
                    .scope
                    .policy
                    .charis_approval
                    .as_ref()
                    .unwrap()
                    .eligibility_policy
                    .clone(),
                charis_allowance: 3,
                spend_order,
            },
            &f.issuer,
        )?;
        f.scope.policy.mixed = Some(MixedPin {
            policy_id: signed.claims.id()?,
        });
        let policy = signed.verify(&f.scope)?;
        Ok(Self {
            f,
            policy,
            signed,
            service,
        })
    }
    fn create(&self) -> Result<SharedAccountOwner> {
        SharedAccountOwner::create(
            &self.f.root.join("account"),
            &PRIVATE,
            &self.f.scope,
            &self.service,
            &self.f.root.join("witness"),
            PASSWORD,
        )
    }
    fn enroll(&self, owner: &mut SharedAccountOwner) -> Result<()> {
        let enrollment = owner.issue_mixed_enrollment(&self.policy, &self.f.issuer, AT - 3000)?;
        assert_eq!(
            owner.accept_mixed_enrollment(&enrollment, AT - 3000)?,
            MixedOutcome::Enrolled { welcome: 0 }
        );
        Ok(())
    }
    fn recharge(&self, owner: &mut SharedAccountOwner, at: u64) -> Result<u64> {
        let grant = owner.issue_mixed_recharge(&self.f.issuer, at, at)?;
        match owner.accept_mixed_recharge(&grant, at)? {
            MixedOutcome::Recharged { amount, .. } => Ok(amount),
            _ => anyhow::bail!("Fresh mixed recharge required"),
        }
    }
    fn charis(&self, owner: &mut SharedAccountOwner, at: u64) -> Result<()> {
        let grant = SignedCharisGrant::issue(
            CharisGrantClaims {
                version: 1,
                account_scope: self.f.scope.id()?,
                eligibility_policy: self.signed.claims.charis_eligibility_policy.clone(),
                eligibility_decision: digest("explicit synthetic mixed Charis decision"),
                window_start_ms: self.f.scope.policy.window_start(at)?,
                issued_at_ms: at,
                expires_at_ms: at + 1000,
            },
            &self.f.scope,
            &self.f.issuer,
        )?;
        owner.claim_charis_approved(&grant, at)?;
        Ok(())
    }
    fn delivery(
        &self,
        owner: &SharedAccountOwner,
        first: LocalSample,
        last: LocalSample,
        sequence: u64,
        at: u64,
        count: usize,
    ) -> Result<VerifiedDeliveryEarningImport> {
        let accepted = useful_delivery::approved(
            &self.f,
            &format!("mixed delivery {sequence}"),
            &vec![7; count],
            &first,
            &last,
            sequence,
            at,
        )?;
        useful_delivery::import(&self.f, owner, first, last, accepted, at)
    }
    fn fund(&self, owner: &mut SharedAccountOwner) -> Result<()> {
        self.enroll(owner)?;
        assert_eq!(self.recharge(owner, AT - 2500)?, 4);
        self.charis(owner, AT - 2500)?;
        let earned = self.delivery(owner, sample(1, 0)?, sample(2, 2000)?, 1, AT, 2048)?;
        owner.accept_verified_delivery_earning(&earned, AT)?;
        assert_eq!(
            owner.mixed_status(AT)?.available,
            PoolAmounts {
                rested: 4,
                charis: 3,
                earned: 2
            }
        );
        Ok(())
    }
    fn reserve(
        &self,
        owner: &mut SharedAccountOwner,
        at: u64,
        amount: u64,
    ) -> Result<(ServiceProposal, kairos_rails::peer_service_job::ServiceQuote, Digest)> {
        let proposal = ServiceProposal {
            job: JobBinding {
                job: digest("one actual mixed service"),
                input: digest("input"),
                kind: ServiceKind::CitedSearch,
                genesis: digest("genesis"),
                checkpoint: digest("checkpoint"),
                epoch: 1,
                approved_release: digest("release metadata"),
                requester_work: WorkScope::new(digest("requester"), 1)?,
                executor: PublicKey::from_signing_key(&key(74)),
                executor_work: WorkScope::new(digest("executor"), 1)?,
                request: Some(digest("request")),
            },
            maximum_resources: service_resources(amount * 1000),
            expires_at_ms: at + 1000,
        };
        let quote = owner.quote_service_reservation(&proposal, at)?;
        assert_eq!(quote.claims.maximum_turns, amount);
        let selected = owner.selection()?;
        let consent = SignedAccountServiceConsent::issue(
            AccountServiceConsentClaims {
                version: 1,
                account_scope: self.f.scope.id()?,
                member: self.f.scope.member.clone(),
                selected: selected.clone(),
                job: proposal.job.job.clone(),
                consent: ServiceConsent {
                    quote_id: quote.quote_id.clone(),
                    maximum_turns: amount,
                },
                issued_at_ms: at,
                expires_at_ms: at + 1000,
            },
            &self.f.scope,
            &selected,
            &quote,
            &key(72),
        )?;
        let reservation = match owner.reserve_member_service(&quote, &consent, at)? {
            ReserveOutcome::Reserved { reservation } => reservation,
            _ => anyhow::bail!("Original reservation required"),
        };
        Ok((proposal, quote, reservation))
    }
    fn terminal(
        &self,
        proposal: &ServiceProposal,
        quote: &kairos_rails::peer_service_job::ServiceQuote,
        reservation: &Digest,
        outcome: ServiceOutcome,
        at: u64,
    ) -> Result<SignedSettlement> {
        let context = ServiceContext::new(&self.f.scope, &self.service)?;
        let checked = quote.check(&context, &quote.quote_id, quote.claims.quoted_at_ms)?;
        let terminal = TerminalContext::new(&context, &checked, reservation)?;
        // NotStarted exercises authentic source refunds without inventing worker cleanup.
        SignedSettlement::issue(
            SettlementClaims {
                version: 1,
                account_scope: self.f.scope.id()?,
                service_policy: self.service.id().clone(),
                reservation: reservation.clone(),
                job_binding: proposal.job.id()?,
                original_window_start_ms: quote.claims.window_start_ms,
                outcome,
                resources: service_resources(0),
                interval: None,
                output: None,
                issued_at_ms: at,
                issuer: self.f.scope.issuer.clone(),
            },
            &terminal,
            &self.f.issuer,
        )
    }
    fn reopen(&self, owner: SharedAccountOwner) -> Result<SharedAccountOwner> {
        let selected = owner.selection()?;
        drop(owner);
        SharedAccountOwner::open(
            &self.f.root.join("account"),
            &PRIVATE,
            &self.f.scope,
            &self.f.root.join("witness"),
            PASSWORD,
            &selected,
        )
    }
}

#[test]
fn old_policy_and_scope_canonical_bytes_stay_exact_with_mixed_absent() -> Result<()> {
    let f = Fixture::new()?;
    let bytes = serde_json::to_vec(&f.scope)?;
    assert!(!String::from_utf8(bytes.clone())?.contains("mixed"));
    let parsed: Scope = serde_json::from_slice(&bytes)?;
    assert!(parsed.policy.mixed.is_none());
    assert_eq!(serde_json::to_vec(&parsed)?, bytes);
    let mut null: serde_json::Value = serde_json::from_slice(&bytes)?;
    null["policy"]["mixed"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<Scope>(null).is_err());
    Ok(())
}
#[test]
fn exact_policy_pin_signer_resource_kind_and_complete_spend_order_are_required() -> Result<()> {
    let m = MixedFixture::new()?;
    let bytes = m.signed.canonical_bytes()?;
    assert_eq!(SignedMixedPolicy::parse_canonical(&bytes)?, m.signed);
    let mut wrong = m.f.scope.clone();
    wrong.policy.mixed.as_mut().unwrap().policy_id = digest("other policy");
    assert!(m.signed.verify(&wrong).is_err());
    let mut forged = m.signed.clone();
    forged.claims.spend_order = [Pool::Earned, Pool::Charis, Pool::Rested];
    // Select the changed claims' exact ID so refusal reaches the unchanged
    // original signature rather than an earlier policy-pin mismatch.
    let mut forged_scope = m.f.scope.clone();
    forged_scope.policy.mixed.as_mut().unwrap().policy_id = forged.claims.id()?;
    assert!(forged.verify(&forged_scope).is_err());
    let mut bad = m.signed.claims.clone();
    bad.spend_order = [Pool::Rested, Pool::Rested, Pool::Earned];
    assert!(SignedMixedPolicy::issue(bad, &m.f.issuer).is_err());
    let mut incompatible = m.f.scope.clone();
    incompatible.policy.earning.as_mut().unwrap().weights.cpu_ms = 1;
    let mut claims = m.signed.claims.clone();
    claims.earning_rates = incompatible.policy.earning.as_ref().unwrap().id()?;
    let signed = SignedMixedPolicy::issue(claims, &m.f.issuer)?;
    incompatible.policy.mixed.as_mut().unwrap().policy_id = signed.claims.id()?;
    assert!(signed.verify(&incompatible).is_err());
    Ok(())
}
#[test]
fn all_three_actual_credit_sources_reopen_and_refund_to_original_pools() -> Result<()> {
    let m = MixedFixture::new()?;
    let mut owner = m.create()?;
    m.fund(&mut owner)?;
    let (proposal, quote, reservation) = m.reserve(&mut owner, AT + 1, 8)?;
    let status = owner.mixed_status(AT + 1)?;
    assert_eq!(
        status.available,
        PoolAmounts {
            rested: 0,
            charis: 0,
            earned: 1
        }
    );
    assert_eq!(
        status.held,
        PoolAmounts {
            rested: 4,
            charis: 3,
            earned: 1
        }
    );
    assert!(!status.execution_permission && !status.global_consensus);
    let mut owner = m.reopen(owner)?;
    let terminal = m.terminal(
        &proposal,
        &quote,
        &reservation,
        ServiceOutcome::NotStarted,
        AT + 2,
    )?;
    owner.settle_service(&terminal, AT + 2)?;
    let audit = owner.mixed_reservation_audit(&proposal.job.job)?.unwrap();
    assert!(audit.settled);
    assert_eq!(audit.refunded, audit.held);
    assert_eq!(audit.charged, PoolAmounts::default());
    assert_eq!(audit.terminal_status, "durable_normal_settlement");
    assert!(!audit.execution_unresolved);
    assert!(!audit.admission_blocked_until_cleanup && !audit.execution_permission);
    assert_eq!(
        owner.mixed_status(AT + 2)?.available,
        PoolAmounts {
            rested: 4,
            charis: 3,
            earned: 2
        }
    );
    let selected = owner.selection()?;
    let before = (
        image(&m.f.root.join("account"))?,
        image(&m.f.root.join("witness"))?,
    );
    owner.settle_service(&terminal, AT + 2)?;
    assert_eq!(owner.selection()?, selected);
    assert_eq!(
        before,
        (
            image(&m.f.root.join("account"))?,
            image(&m.f.root.join("witness"))?
        )
    );
    assert_eq!(
        m.reopen(owner)?
            .mixed_reservation_audit(&proposal.job.job)?
            .unwrap(),
        audit
    );
    Ok(())
}
#[test]
fn earned_and_rested_fractional_carries_remain_distinct_across_reopen() -> Result<()> {
    let m = MixedFixture::new()?;
    let rates = m.f.scope.policy.earning.as_ref().unwrap();
    // This fixture explicitly prices one turn at 1000 weighted byte units,
    // not one KiB. Select two actual deliveries of 1.5 and 0.5 turns so the
    // original exact arithmetic must retain and then consume half a turn.
    assert_eq!(rates.weights.served_bytes, 1);
    assert_eq!(rates.resource_time_per_turn, 1000);
    let half_turn = rates.resource_time_per_turn / 2;
    let mut owner = m.create()?;
    m.enroll(&mut owner)?;
    assert_eq!(m.recharge(&mut owner, AT - 2850)?, 1);
    let first = m.delivery(
        &owner,
        sample(1, 0)?,
        sample(2, 2000)?,
        1,
        AT,
        usize::try_from(rates.resource_time_per_turn + half_turn)?,
    )?;
    owner.accept_verified_delivery_earning(&first, AT)?;
    let status = owner.mixed_status(AT)?;
    assert_eq!(
        (
            status.rested_fractional_ms,
            status.earned_fractional_resource_time
        ),
        (50, half_turn)
    );
    let mut owner = m.reopen(owner)?;
    let reopened = owner.mixed_status(AT)?;
    assert_eq!(
        (
            reopened.rested_fractional_ms,
            reopened.earned_fractional_resource_time
        ),
        (50, half_turn)
    );
    let next = m.delivery(
        &owner,
        sample(2, 2000)?,
        sample(3, 3000)?,
        2,
        AT + 1000,
        usize::try_from(half_turn)?,
    )?;
    owner.accept_verified_delivery_earning(&next, AT + 1000)?;
    assert_eq!(owner.mixed_status(AT + 1000)?.available.earned, 2);
    assert_eq!(
        owner
            .mixed_status(AT + 1000)?
            .earned_fractional_resource_time,
        0
    );
    assert_eq!(owner.mixed_status(AT + 1000)?.rested_fractional_ms, 50);
    Ok(())
}
#[test]
fn full_rested_bank_counts_held_turns_and_refund_does_not_create_refill() -> Result<()> {
    let m = MixedFixture::new()?;
    let mut owner = m.create()?;
    m.fund(&mut owner)?;
    let (proposal, quote, reservation) = m.reserve(&mut owner, AT + 1, 8)?;
    assert_eq!(m.recharge(&mut owner, AT + 101)?, 0);
    let terminal = m.terminal(
        &proposal,
        &quote,
        &reservation,
        ServiceOutcome::NotStarted,
        AT + 102,
    )?;
    owner.settle_service(&terminal, AT + 102)?;
    assert_eq!(m.recharge(&mut owner, AT + 202)?, 0);
    assert_eq!(owner.mixed_status(AT + 202)?.available.rested, 4);
    Ok(())
}
#[test]
fn declared_receipts_manual_debit_and_raw_ledger_cannot_bypass_mixed_contract() -> Result<()> {
    let m = MixedFixture::new()?;
    let mut owner = m.create()?;
    m.enroll(&mut owner)?;
    let full = m.delivery(&owner, sample(1, 0)?, sample(2, 2000)?, 1, AT, 1024)?;
    let before = (
        image(&m.f.root.join("account"))?,
        image(&m.f.root.join("witness"))?,
    );
    assert!(owner.accept(&full.meter.receipt, AT).is_err());
    assert!(owner.accept_meter_earning(&full.meter, AT).is_err());
    assert_eq!(
        before,
        (
            image(&m.f.root.join("account"))?,
            image(&m.f.root.join("witness"))?
        )
    );
    owner.accept_verified_delivery_earning(&full, AT)?;
    drop(owner);
    let mut raw = Ledger::open(&m.f.root.join("account"), &PRIVATE, &m.f.scope)?;
    assert!(raw.spend(&digest("manual debit"), 1, AT).is_err());
    assert!(raw.accept(&full.meter.receipt, AT).is_err());
    Ok(())
}
#[test]
fn stale_recharge_and_issuer_signature_change_preserve_exact_durable_files() -> Result<()> {
    let m = MixedFixture::new()?;
    let mut owner = m.create()?;
    m.enroll(&mut owner)?;
    let stale = owner.issue_mixed_recharge(&m.f.issuer, AT - 2500, AT - 2500)?;
    m.charis(&mut owner, AT - 2600)?;
    let before = (
        image(&m.f.root.join("account"))?,
        image(&m.f.root.join("witness"))?,
    );
    assert!(owner.accept_mixed_recharge(&stale, AT - 2500).is_err());
    assert_eq!(
        before,
        (
            image(&m.f.root.join("account"))?,
            image(&m.f.root.join("witness"))?
        )
    );
    let current = owner.issue_mixed_recharge(&m.f.issuer, AT - 2500, AT - 2500)?;
    let mut bad_signature = current.clone();
    bad_signature.signature = stale.signature.clone();
    // All current policy/account/prefix/time selections are exact; only this
    // signature belongs to the earlier prefix and must not authorize the entry.
    assert!(owner
        .accept_mixed_recharge(&bad_signature, AT - 2500)
        .is_err());
    assert_eq!(
        before,
        (
            image(&m.f.root.join("account"))?,
            image(&m.f.root.join("witness"))?
        )
    );
    assert!(matches!(
        owner.accept_mixed_recharge(&current, AT - 2500)?,
        MixedOutcome::Recharged { .. }
    ));
    Ok(())
}
#[test]
fn independent_selected_floor_refuses_both_store_rollback_without_rewriting() -> Result<()> {
    let m = MixedFixture::new()?;
    let mut owner = m.create()?;
    m.enroll(&mut owner)?;
    let account = m.f.root.join("account");
    let witness = m.f.root.join("witness");
    let old_account = files(&account)?;
    let old_witness = files(&witness)?;
    m.recharge(&mut owner, AT - 2500)?;
    let external = owner.selection()?;
    drop(owner);
    restore_private(&account, &old_account)?;
    restore_private(&witness, &old_witness)?;
    let before = (image(&account)?, image(&witness)?);
    assert!(SharedAccountOwner::open(
        &account, &PRIVATE, &m.f.scope, &witness, PASSWORD, &external
    )
    .is_err());
    assert_eq!(before, (image(&account)?, image(&witness)?));
    Ok(())
}

#[test]
fn partial_signed_charge_consumes_selected_sources_and_returns_only_original_unused_sources(
) -> Result<()> {
    let m = MixedFixture::new()?;
    let mut owner = m.create()?;
    m.fund(&mut owner)?;
    let (proposal, quote, reservation) = m.reserve(&mut owner, AT + 1, 8)?;
    let context = ServiceContext::new(&m.f.scope, &m.service)?;
    let checked = quote.check(&context, &quote.quote_id, AT + 1)?;
    let terminal = TerminalContext::new(&context, &checked, &reservation)?;
    let statement = SignedSettlement::issue(
        SettlementClaims {
            version: 1,
            account_scope: m.f.scope.id()?,
            service_policy: m.service.id().clone(),
            reservation,
            job_binding: proposal.job.id()?,
            original_window_start_ms: quote.claims.window_start_ms,
            outcome: ServiceOutcome::Completed,
            resources: service_resources(5000),
            interval: Some(kairos_rails::peer_service_job::ServiceInterval {
                started_at_ms: AT + 1,
                elapsed_micros: 5000,
            }),
            output: Some(digest(
                "explicitly issuer-accepted synthetic service output",
            )),
            issued_at_ms: AT + 6,
            issuer: m.f.scope.issuer.clone(),
        },
        &terminal,
        &m.f.issuer,
    )?;
    // These are selected issuer declarations, not a claim of observed CPU time.
    owner.settle_service(&statement, AT + 6)?;
    let audit = owner.mixed_reservation_audit(&proposal.job.job)?.unwrap();
    assert_eq!(
        audit.charged,
        PoolAmounts {
            rested: 4,
            charis: 1,
            earned: 0
        }
    );
    assert_eq!(
        audit.refunded,
        PoolAmounts {
            rested: 0,
            charis: 2,
            earned: 1
        }
    );
    assert_eq!(
        owner.mixed_status(AT + 6)?.available,
        PoolAmounts {
            rested: 0,
            charis: 2,
            earned: 2
        }
    );
    assert_eq!(m.recharge(&mut owner, AT + 106)?, 1);
    assert_eq!(owner.mixed_status(AT + 106)?.available.rested, 1);
    Ok(())
}
#[test]
fn original_window_expiry_discards_each_unused_pool_without_refunding_into_new_sources(
) -> Result<()> {
    let m = MixedFixture::new()?;
    let mut owner = m.create()?;
    m.fund(&mut owner)?;
    let end = m.f.scope.policy.window_end(AT)?;
    let (proposal, quote, reservation) = m.reserve(&mut owner, end - 1500, 8)?;
    let statement = m.terminal(
        &proposal,
        &quote,
        &reservation,
        ServiceOutcome::NotStarted,
        end + 1,
    )?;
    owner.settle_service(&statement, end + 1)?;
    let audit = owner.mixed_reservation_audit(&proposal.job.job)?.unwrap();
    assert_eq!(audit.expired, audit.held);
    assert_eq!(audit.refunded, PoolAmounts::default());
    assert_eq!(
        owner.mixed_status(end + 1)?.available,
        PoolAmounts::default()
    );
    assert_eq!(owner.mixed_status(end + 1)?.held, PoolAmounts::default());
    assert_eq!(
        owner.mixed_status(end + 1)?.earned_fractional_resource_time,
        0
    );
    assert!(owner.view(end + 1)?.charis_claimed);
    assert_eq!(m.recharge(&mut owner, end + 100)?, 1);
    assert_eq!(
        owner.mixed_status(end + 100)?.available,
        PoolAmounts {
            rested: 1,
            charis: 0,
            earned: 0
        }
    );
    Ok(())
}
#[test]
fn total_wallet_ceiling_counts_available_and_held_and_failed_credit_preserves_files() -> Result<()>
{
    let m = MixedFixture::new()?;
    let mut owner = m.create()?;
    m.fund(&mut owner)?;
    let next = m.delivery(
        &owner,
        sample(2, 2000)?,
        sample(3, 4000)?,
        2,
        AT + 2000,
        3072,
    )?;
    owner.accept_verified_delivery_earning(&next, AT + 2000)?;
    assert_eq!(owner.view(AT + 2000)?.balance, 12);
    let (_proposal, _quote, _reservation) = m.reserve(&mut owner, AT + 2001, 8)?;
    assert_eq!(m.recharge(&mut owner, AT + 2101)?, 0);
    let overflow = m.delivery(
        &owner,
        sample(3, 4000)?,
        sample(4, 5000)?,
        3,
        AT + 3000,
        1024,
    )?;
    let before = (
        image(&m.f.root.join("account"))?,
        image(&m.f.root.join("witness"))?,
    );
    assert!(owner
        .accept_verified_delivery_earning(&overflow, AT + 3000)
        .is_err());
    assert_eq!(
        before,
        (
            image(&m.f.root.join("account"))?,
            image(&m.f.root.join("witness"))?
        )
    );
    let status = owner.mixed_status(AT + 3000)?;
    assert_eq!(status.available.earned, 4);
    assert_eq!(
        status.held,
        PoolAmounts {
            rested: 4,
            charis: 3,
            earned: 1
        }
    );
    Ok(())
}

fn uncertain_mixed_lifecycle(basis: ChargeBasis, expired_window: bool) -> Result<()> {
    let m = MixedFixture::with_uncertain_basis(basis)?;
    let mut owner = m.create()?;
    m.fund(&mut owner)?;
    let end = m.f.scope.policy.window_end(AT)?;
    let admitted = if expired_window { end - 1500 } else { AT + 1 };
    let (proposal, quote, reservation) = m.reserve(&mut owner, admitted, 8)?;
    let held = PoolAmounts {
        rested: 4,
        charis: 3,
        earned: 1,
    };
    let initial = owner.mixed_reservation_audit(&proposal.job.job)?.unwrap();
    assert_eq!(initial.held, held);
    assert_eq!(initial.terminal_status, "durable_unresolved_hold");
    assert!(!initial.settled && !initial.execution_permission);
    let normal = m.terminal(
        &proposal,
        &quote,
        &reservation,
        ServiceOutcome::NotStarted,
        admitted + 1,
    )?;
    let at = proposal.expires_at_ms + m.service.claims().fairness.max_settlement_delay_ms + 1;
    assert_eq!(
        m.f.scope.policy.window_start(at)? != quote.claims.window_start_ms,
        expired_window
    );
    let context = ServiceContext::new(&m.f.scope, &m.service)?;
    let checked = quote.check(&context, &quote.quote_id, admitted)?;
    let terminal = TerminalContext::new(&context, &checked, &reservation)?;
    let statement = SignedUncertainClose::issue(
        UncertainCloseClaims {
            version: 1,
            account_scope: m.f.scope.id()?,
            service_policy: m.service.id().clone(),
            reservation,
            job_binding: proposal.job.id()?,
            original_window_start_ms: quote.claims.window_start_ms,
            issued_at_ms: at,
            valid_until_ms: at + 1,
            issuer: m.f.scope.issuer.clone(),
        },
        &terminal,
        &m.f.issuer,
    )?;
    let original = match owner.reconcile_service(&statement, at)? {
        UncertainCloseOutcome::Closed { audit } => audit,
        _ => anyhow::bail!("Fresh uncertainty accounting required"),
    };
    let audit = owner.mixed_reservation_audit(&proposal.job.job)?.unwrap();
    assert!(audit.settled);
    assert_eq!(
        audit.terminal_status,
        "durable_uncertain_close_execution_unresolved"
    );
    assert!(audit.execution_unresolved && audit.admission_blocked_until_cleanup);
    assert!(!audit.execution_permission);
    assert!(!original.cleanup_proven && !original.resources_are_measured);
    assert_eq!(audit.held, held);
    let charge_ceiling = basis == ChargeBasis::ReservationCeiling;
    assert_eq!(
        audit.charged,
        if charge_ceiling {
            held
        } else {
            PoolAmounts::default()
        }
    );
    assert_eq!(
        audit.refunded,
        if !charge_ceiling && !expired_window {
            held
        } else {
            PoolAmounts::default()
        }
    );
    assert_eq!(
        audit.expired,
        if !charge_ceiling && expired_window {
            held
        } else {
            PoolAmounts::default()
        }
    );
    let expected = if expired_window {
        PoolAmounts::default()
    } else if charge_ceiling {
        PoolAmounts {
            rested: 0,
            charis: 0,
            earned: 1,
        }
    } else {
        PoolAmounts {
            rested: 4,
            charis: 3,
            earned: 2,
        }
    };
    assert_eq!(owner.mixed_status(at)?.available, expected);
    assert_eq!(owner.mixed_status(at)?.held, PoolAmounts::default());
    let mut owner = m.reopen(owner)?;
    assert_eq!(
        owner.mixed_reservation_audit(&proposal.job.job)?.unwrap(),
        audit
    );
    let before = (
        image(&m.f.root.join("account"))?,
        image(&m.f.root.join("witness"))?,
    );
    let selected = owner.selection()?;
    let retained_status = owner.service_status(&proposal.job.job, at + 2)?;
    assert_eq!(retained_status.status, audit.terminal_status);
    assert_eq!(retained_status.uncertain_terminal.as_ref(), Some(&original));
    assert!(retained_status.terminal.is_none());
    assert_eq!(retained_status.current_window_hold, 0);
    assert!(!retained_status.execution_permission);
    // The statement has expired; an exact duplicate is checked at its original
    // acceptance and must not refund or charge any pool a second time.
    assert_eq!(
        owner.reconcile_service(&statement, at + 2)?,
        UncertainCloseOutcome::Duplicate { audit: original }
    );
    assert!(owner.settle_service(&normal, at + 2).is_err());
    let mut next = proposal.clone();
    next.job.job = digest("fresh admission after mixed uncertain accounting");
    next.expires_at_ms = at + 1000;
    let denied = owner.quote_service_reservation(&next, at + 2).unwrap_err();
    assert_shared_account_denial(&denied);
    assert_eq!(
        owner.service_status(&proposal.job.job, at + 2)?,
        retained_status
    );
    assert_eq!(owner.selection()?, selected);
    assert_eq!(
        before,
        (
            image(&m.f.root.join("account"))?,
            image(&m.f.root.join("witness"))?
        )
    );
    assert_eq!(
        owner.mixed_reservation_audit(&proposal.job.job)?.unwrap(),
        audit
    );
    // A genuine newly signed rested credit in the next window does not clear
    // the retained execution block or relabel the original pool attribution.
    let future = m.f.scope.policy.window_end(at)? + 100;
    assert_eq!(m.recharge(&mut owner, future)?, 1);
    let owner = m.reopen(owner)?;
    next.expires_at_ms = future + 1000;
    let denied = owner.quote_service_reservation(&next, future).unwrap_err();
    assert_shared_account_denial(&denied);
    assert_eq!(
        owner.service_status(&proposal.job.job, future)?,
        retained_status
    );
    assert_eq!(
        owner.mixed_reservation_audit(&proposal.job.job)?.unwrap(),
        audit
    );
    Ok(())
}

#[test]
fn uncertain_ceiling_preserves_source_charges_and_execution_block_across_reopen() -> Result<()> {
    uncertain_mixed_lifecycle(ChargeBasis::ReservationCeiling, false)
}

#[test]
fn uncertain_no_charge_returns_original_pools_without_releasing_execution() -> Result<()> {
    uncertain_mixed_lifecycle(ChargeBasis::NoCharge, false)
}

#[test]
fn expired_uncertain_close_never_refunds_old_pools_into_new_window() -> Result<()> {
    for basis in [ChargeBasis::NoCharge, ChargeBasis::ReservationCeiling] {
        uncertain_mixed_lifecycle(basis, true)?;
    }
    Ok(())
}
