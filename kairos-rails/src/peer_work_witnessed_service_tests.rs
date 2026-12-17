use crate::peer_governance::PublicKey;
use crate::peer_turns::{
    AccountServiceConsentClaims, AccountWitnessSelection, CharisApproval, CharisGrantClaims,
    SharedAccountOwner, SignedAccountServiceConsent, SignedCharisGrant, SignedWorkerAuthorization,
    SignedWorkerReceipt, WorkerAuthorizationClaims, WorkerAuthorizationOutcome,
};
use p256::ecdsa::SigningKey;

struct WitnessedFixture {
    temp: tempfile::TempDir,
    owner: SharedAccountOwner,
    scope: crate::peer_turns::Scope,
    policy: crate::peer_service_time::VerifiedServicePolicy,
    quote: crate::peer_service_job::ServiceQuote,
    selected: WitnessedWorkerSelection,
    input: TaskInput,
    receipt: SignedWorkerReceipt,
}
impl WitnessedFixture {
    fn new(manager: &WorkManager) -> Result<Self> {
        Self::with_pricing(manager, false, 15_000_000)
    }
    fn priced(manager: &WorkManager) -> Result<Self> {
        Self::with_pricing(manager, true, 15_000_000)
    }
    fn with_pricing(manager: &WorkManager, priced: bool, elapsed: u64) -> Result<Self> {
        use crate::peer_service_job::{ServiceConsent, ServiceProposal};
        let ServiceFixture {
            temp,
            mut scope,
            mut policy,
            input,
            binding,
            ledger,
            ..
        } = ServiceFixture::new(manager)?;
        drop(ledger);
        let issuer = SigningKey::from_slice(&[77; 32])?;
        let member = SigningKey::from_slice(&[78; 32])?;
        if priced {
            let mut claims = policy.claims().clone();
            let outcomes = &mut claims.tariffs[0].outcomes;
            outcomes.completed = crate::peer_service_time::ChargeBasis::AttestedResourceTime;
            outcomes.canceled_reaped = crate::peer_service_time::ChargeBasis::AttestedResourceTime;
            outcomes.failed_reaped = crate::peer_service_time::ChargeBasis::AttestedResourceTime;
            // Explicit synthetic policy: uncertainty has a no-charge refund
            // rule, which the claimed-execution path must refuse without cleanup.
            outcomes.uncertain_closed = crate::peer_service_time::ChargeBasis::NoCharge;
            let signed = crate::peer_service_time::SignedServicePolicy::issue(claims, &issuer)?;
            policy = signed.verify(&scope.room, &scope.issuer, &signed.claims.id()?)?;
            scope.policy.service = Some(crate::peer_turns::ServicePin {
                policy_id: policy.id().clone(),
            });
        }
        scope.policy.charis_approval = Some(CharisApproval {
            eligibility_policy: Digest::hash(b"synthetic witnessed worker eligibility"),
        });
        let mut owner = SharedAccountOwner::create(
            &temp.path().join("witnessed-account"),
            &SERVICE_PRIVATE,
            &scope,
            &policy,
            &temp.path().join("worker-witness"),
            "synthetic independently selected worker witness passphrase",
        )?;
        let grant = SignedCharisGrant::issue(
            CharisGrantClaims {
                version: 1,
                account_scope: scope.id()?,
                eligibility_policy: scope
                    .policy
                    .charis_approval
                    .as_ref()
                    .unwrap()
                    .eligibility_policy
                    .clone(),
                eligibility_decision: Digest::hash(b"synthetic worker grant approved"),
                window_start_ms: scope.policy.window_start(SERVICE_AT)?,
                issued_at_ms: SERVICE_AT,
                expires_at_ms: SERVICE_AT + 30_000,
            },
            &scope,
            &issuer,
        )?;
        owner.claim_charis_approved(&grant, SERVICE_AT)?;
        let quote = owner.quote_service_reservation(
            &ServiceProposal {
                job: binding.clone(),
                maximum_resources: service_resources(elapsed),
                expires_at_ms: SERVICE_AT + 30_000,
            },
            SERVICE_AT,
        )?;
        let before = owner.selection()?;
        let request = SignedAccountServiceConsent::issue(
            AccountServiceConsentClaims {
                version: 1,
                account_scope: scope.id()?,
                selected: before.clone(),
                member: scope.member.clone(),
                job: input.job_id.clone(),
                consent: ServiceConsent {
                    quote_id: quote.quote_id.clone(),
                    maximum_turns: quote.claims.maximum_turns,
                },
                issued_at_ms: SERVICE_AT,
                expires_at_ms: SERVICE_AT + 30_000,
            },
            &scope,
            &before,
            &quote,
            &member,
        )?;
        let reservation = match owner.reserve_member_service(&quote, &request, SERVICE_AT)? {
            crate::peer_turns::ReserveOutcome::Reserved { reservation } => reservation,
            _ => anyhow::bail!("Expected first actual witnessed reservation"),
        };
        let authorization = SignedWorkerAuthorization::sign_declaration(
            WorkerAuthorizationClaims {
                version: 1,
                account_scope: scope.id()?,
                service_policy: policy.id().clone(),
                reservation,
                quote_id: quote.quote_id.clone(),
                job_binding: binding.id()?,
                selected: owner.selection()?,
                member_consent: request,
                issued_at_ms: SERVICE_AT,
                expires_at_ms: SERVICE_AT + 30_000,
            },
            &scope,
            &quote,
            &issuer,
        )?;
        let receipt = match owner.authorize_worker(&authorization, &issuer, SERVICE_AT)? {
            WorkerAuthorizationOutcome::Issued { receipt } => *receipt,
            _ => anyhow::bail!("Expected first actual witnessed worker receipt"),
        };
        let selected = WitnessedWorkerSelection {
            witness: owner.selection()?,
            quote: quote.quote_id.clone(),
            binding,
            worker_identity: PublicKey::from_signing_key(&member),
        };
        Ok(Self {
            temp,
            owner,
            scope,
            policy,
            quote,
            selected,
            input,
            receipt,
        })
    }
    fn start(&mut self, manager: &WorkManager) -> Result<WitnessedServiceExecution> {
        manager.start_witnessed_service(
            &mut self.owner,
            &self.receipt,
            &self.selected,
            self.input.clone(),
            &SigningKey::from_slice(&[78; 32])?,
            SERVICE_AT,
        )
    }
    fn statement(
        &self,
        outcome: crate::peer_service_job::ServiceOutcome,
        elapsed: u64,
        output: Option<Digest>,
    ) -> Result<crate::peer_service_job::SignedSettlement> {
        use crate::peer_service_job::{
            ServiceContext, ServiceInterval, ServiceOutcome, SettlementClaims, SignedSettlement,
            TerminalContext,
        };
        let context = ServiceContext::new(&self.scope, &self.policy)?;
        let checked = self
            .quote
            .check(&context, &self.quote.quote_id, SERVICE_AT)?;
        let reservation = self
            .owner
            .service_status(&self.input.job_id, SERVICE_AT)?
            .reservation;
        let terminal = TerminalContext::new(&context, &checked, &reservation)?;
        let at = SERVICE_AT + elapsed.div_ceil(1000) + 1;
        let statement = SignedSettlement::issue(
            SettlementClaims {
                version: 1,
                account_scope: self.quote.claims.account_scope.clone(),
                service_policy: self.policy.id().clone(),
                reservation,
                job_binding: self.selected.binding.id()?,
                original_window_start_ms: self.quote.claims.window_start_ms,
                outcome,
                resources: service_resources(elapsed),
                interval: (outcome != ServiceOutcome::NotStarted).then_some(ServiceInterval {
                    started_at_ms: SERVICE_AT,
                    elapsed_micros: elapsed,
                }),
                output,
                issued_at_ms: at,
                issuer: self.scope.issuer.clone(),
            },
            &terminal,
            &SigningKey::from_slice(&[77; 32])?,
        )?;
        Ok(statement)
    }
    fn settle(
        &mut self,
        manager: &WorkManager,
        execution: &WitnessedServiceExecution,
        outcome: crate::peer_service_job::ServiceOutcome,
        elapsed: u64,
        output: Option<Digest>,
    ) -> Result<u64> {
        let statement = self.statement(outcome, elapsed, output)?;
        let at = statement.claims.issued_at_ms;
        manager.settle_witnessed_service(execution, &mut self.owner, &statement, at)?;
        Ok(at)
    }
}

#[tokio::test]
async fn witnessed_worker_exact_current_claim_runs_once_and_cancel_requires_real_reaping_and_terminal(
) -> Result<()> {
    let mut manager = WorkManager::new()?;
    Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
    let mut fixture = WitnessedFixture::new(&manager)?;
    let before = fixture.owner.selection()?;
    for bad in 0..2 {
        let mut selected = fixture.selected.clone();
        let key = SigningKey::from_slice(&[if bad == 0 { 80 } else { 78 }; 32])?;
        if bad == 1 {
            selected.binding.executor_work.generation += 1;
        }
        assert!(manager
            .start_witnessed_service(
                &mut fixture.owner,
                &fixture.receipt,
                &selected,
                fixture.input.clone(),
                &key,
                SERVICE_AT
            )
            .is_err());
        assert_eq!(fixture.owner.selection()?, before);
        assert!(!manager.child_active()?);
    }
    let execution = fixture.start(&manager)?;
    execution.admission()?;
    assert_eq!(
        fixture.owner.selection()?.head.entries,
        before.head.entries + 1
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(manager
        .release_witnessed_service(&execution, &fixture.owner, SERVICE_AT)
        .is_err());
    manager.control(Control::Cancel, Some(&fixture.input.job_id))?;
    assert_eq!(
        terminal(&manager).await?.job.unwrap().status,
        JobStatus::Canceled
    );
    assert!(manager.child_reaped(&fixture.input.job_id)?);
    let cleanup = manager
        .witnessed_service_cleanup(&execution)?
        .context("Actual cancellation cleanup absent")?;
    assert!(cleanup.spawned());
    assert!(!manager.witnessed_service_no_child(&execution)?);
    let elapsed = cleanup
        .receipt()
        .context("Actual parent supervision receipt absent")?
        .parent_wall_micros;
    let at = fixture.settle(
        &manager,
        &execution,
        crate::peer_service_job::ServiceOutcome::CanceledReaped,
        elapsed,
        None,
    )?;
    manager.release_witnessed_service(&execution, &fixture.owner, at)?;
    assert!(!manager.service_execution_retained()?);
    assert!(fixture.start(&manager).is_err());
    Ok(())
}

#[tokio::test]
async fn witnessed_worker_completed_fixed_result_needs_actual_account_terminal_before_release(
) -> Result<()> {
    let mut manager = WorkManager::new()?;
    Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(settlement_complete);
    let mut fixture = WitnessedFixture::new(&manager)?;
    let execution = fixture.start(&manager)?;
    execution.admission()?;
    assert_eq!(
        terminal(&manager).await?.job.unwrap().status,
        JobStatus::Completed
    );
    let cleanup = manager
        .witnessed_service_cleanup(&execution)?
        .context("Actual fixed task cleanup absent")?;
    assert_eq!(cleanup.job(), &fixture.input.job_id);
    assert_eq!(cleanup.generation(), fixture.input.generation);
    assert_eq!(cleanup.release(), &fixture.input.release_id);
    assert!(cleanup.spawned() && cleanup.verified_result().is_some());
    assert_eq!(cleanup.status(), JobStatus::Completed);
    assert!(manager
        .release_witnessed_service(&execution, &fixture.owner, SERVICE_AT)
        .is_err());
    let elapsed = cleanup
        .receipt()
        .context("Actual completed receipt absent")?
        .parent_wall_micros;
    let output = cleanup.verified_result().cloned();
    let at = fixture.settle(
        &manager,
        &execution,
        crate::peer_service_job::ServiceOutcome::Completed,
        elapsed,
        output,
    )?;
    manager.release_witnessed_service(&execution, &fixture.owner, at)?;
    assert!(!manager.child_active()?);
    assert!(fixture.start(&manager).is_err());
    Ok(())
}

#[tokio::test]
async fn witnessed_worker_late_projection_error_retains_actual_spawn_and_never_claims_no_child(
) -> Result<()> {
    let mut manager = WorkManager::new()?;
    Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(settlement_complete);
    let mut fixture = WitnessedFixture::new(&manager)?;
    manager.fail_next_service_projection_for_test()?;
    let execution = fixture.start(&manager)?;
    assert!(execution.admission().is_err());
    assert!(!manager.witnessed_service_no_child(&execution)?);
    assert!(manager
        .release_witnessed_service(&execution, &fixture.owner, SERVICE_AT)
        .is_err());
    assert_eq!(
        terminal(&manager).await?.job.unwrap().status,
        JobStatus::Completed
    );
    let cleanup = manager
        .witnessed_service_cleanup(&execution)?
        .context("Actual cleanup must survive projection error")?;
    let elapsed = cleanup
        .receipt()
        .context("Actual receipt absent")?
        .parent_wall_micros;
    let at = fixture.settle(
        &manager,
        &execution,
        crate::peer_service_job::ServiceOutcome::Completed,
        elapsed,
        cleanup.verified_result().cloned(),
    )?;
    manager.release_witnessed_service(&execution, &fixture.owner, at)?;
    assert!(fixture.start(&manager).is_err());
    Ok(())
}

#[tokio::test]
async fn witnessed_worker_damaged_account_and_reopened_claim_never_dispatch_again() -> Result<()> {
    let mut manager = WorkManager::new()?;
    Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
    let mut fixture = WitnessedFixture::new(&manager)?;
    let account = fixture
        .temp
        .path()
        .join("witnessed-account")
        .join("ledger.bin");
    let bytes = std::fs::read(&account)?;
    let mut damaged = bytes.clone();
    *damaged.last_mut().unwrap() ^= 1;
    std::fs::write(&account, &damaged)?;
    assert!(fixture.start(&manager).is_err());
    assert!(!manager.child_active()?);
    std::fs::write(&account, &bytes)?;
    assert!(fixture.start(&manager).is_err());
    let selected: AccountWitnessSelection = fixture.selected.witness.clone();
    let owner = fixture.owner;
    drop(owner);
    fixture.owner = SharedAccountOwner::open(
        &fixture.temp.path().join("witnessed-account"),
        &SERVICE_PRIVATE,
        &fixture.scope,
        &fixture.temp.path().join("worker-witness"),
        "synthetic independently selected worker witness passphrase",
        &selected,
    )?;
    let execution = fixture.start(&manager)?;
    execution.admission()?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    manager.control(Control::Cancel, Some(&fixture.input.job_id))?;
    terminal(&manager).await?;
    assert!(manager.child_reaped(&fixture.input.job_id)?);
    let claimed = fixture.owner.selection()?;
    let owner = fixture.owner;
    drop(owner);
    fixture.owner = SharedAccountOwner::open(
        &fixture.temp.path().join("witnessed-account"),
        &SERVICE_PRIVATE,
        &fixture.scope,
        &fixture.temp.path().join("worker-witness"),
        "synthetic independently selected worker witness passphrase",
        &claimed,
    )?;
    let another = WorkManager::new()?;
    ready(&another)?;
    // Both independently current account and independently current worker must
    // agree. A new worker generation/nonce cannot renew an old durable claim.
    fixture.selected.witness = claimed.clone();
    assert!(fixture.start(&another).is_err());
    assert_eq!(fixture.owner.selection()?, claimed);
    assert!(!another.child_active()?);
    assert!(manager
        .release_witnessed_service(&execution, &fixture.owner, SERVICE_AT)
        .is_err());
    Ok(())
}

#[tokio::test]
async fn witnessed_worker_observed_account_damage_requests_real_stop_without_refund_or_repair(
) -> Result<()> {
    let mut manager = WorkManager::new()?;
    Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
    let mut fixture = WitnessedFixture::new(&manager)?;
    let execution = fixture.start(&manager)?;
    execution.admission()?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    manager.refresh_witnessed_service(&execution, &fixture.owner, SERVICE_AT + 1)?;
    let account = fixture
        .temp
        .path()
        .join("witnessed-account")
        .join("ledger.bin");
    let original = std::fs::read(&account)?;
    let mut damaged = original.clone();
    *damaged.last_mut().unwrap() ^= 1;
    std::fs::write(&account, &damaged)?;
    assert!(manager
        .refresh_witnessed_service(&execution, &fixture.owner, SERVICE_AT + 2)
        .is_err());
    assert_eq!(
        terminal(&manager).await?.job.unwrap().status,
        JobStatus::Canceled
    );
    assert!(manager.child_reaped(&fixture.input.job_id)?);
    assert_eq!(std::fs::read(&account)?, damaged);
    std::fs::write(&account, &original)?;
    assert!(fixture.owner.selection().is_err());
    assert!(manager
        .release_witnessed_service(&execution, &fixture.owner, SERVICE_AT + 3)
        .is_err());
    assert!(manager.service_execution_retained()?);
    assert!(fixture.start(&manager).is_err());
    Ok(())
}
#[tokio::test]
async fn witnessed_worker_observed_independent_witness_damage_requests_owned_stop_and_stays_refused(
) -> Result<()> {
    let mut manager = WorkManager::new()?;
    Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
    let mut fixture = WitnessedFixture::new(&manager)?;
    let execution = fixture.start(&manager)?;
    execution.admission()?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let selected = fixture.owner.selection()?;
    let witness = fixture
        .temp
        .path()
        .join("worker-witness")
        .join(format!("{:016x}.witness", selected.head.entries));
    let original = std::fs::read(&witness)?;
    let mut damaged = original.clone();
    *damaged.last_mut().unwrap() ^= 1;
    std::fs::write(&witness, &damaged)?;
    assert!(manager
        .refresh_witnessed_service(&execution, &fixture.owner, SERVICE_AT + 1)
        .is_err());
    assert_eq!(
        terminal(&manager).await?.job.unwrap().status,
        JobStatus::Canceled
    );
    assert!(manager.child_reaped(&fixture.input.job_id)?);
    assert_eq!(std::fs::read(&witness)?, damaged);
    std::fs::write(&witness, &original)?;
    assert!(fixture.owner.selection().is_err());
    assert!(manager
        .release_witnessed_service(&execution, &fixture.owner, SERVICE_AT + 2)
        .is_err());
    assert!(manager.service_execution_retained()?);
    assert!(fixture.start(&manager).is_err());
    Ok(())
}

#[tokio::test]
async fn witnessed_claimed_active_child_cannot_refund_by_issuer_signature_or_uncertainty_but_reaped_child_can_once(
) -> Result<()> {
    use crate::peer_service_job::{
        ServiceContext, ServiceOutcome, SignedUncertainClose, TerminalContext, UncertainCloseClaims,
    };
    let mut manager = WorkManager::new()?;
    Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
    let mut fixture = WitnessedFixture::priced(&manager)?;
    assert_eq!(fixture.owner.view(SERVICE_AT)?.balance, 85);
    let execution = fixture.start(&manager)?;
    execution.admission()?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let selected = fixture.owner.selection()?;
    let account = fixture
        .temp
        .path()
        .join("witnessed-account")
        .join("ledger.bin");
    let original = std::fs::read(&account)?;
    for outcome in [ServiceOutcome::NotStarted, ServiceOutcome::CanceledReaped] {
        let statement = fixture.statement(
            outcome,
            if outcome == ServiceOutcome::NotStarted {
                0
            } else {
                1
            },
            None,
        )?;
        let at = statement.claims.issued_at_ms;
        assert!(fixture.owner.settle_service(&statement, at).is_err());
        assert!(manager
            .settle_witnessed_service(&execution, &mut fixture.owner, &statement, at)
            .is_err());
        assert_eq!(fixture.owner.selection()?, selected);
        assert_eq!(fixture.owner.view(at)?.balance, 85);
        assert_eq!(std::fs::read(&account)?, original);
    }
    let context = ServiceContext::new(&fixture.scope, &fixture.policy)?;
    let quote = fixture
        .quote
        .check(&context, &fixture.quote.quote_id, SERVICE_AT)?;
    let status = fixture
        .owner
        .service_status(&fixture.input.job_id, SERVICE_AT)?;
    let terminal_context = TerminalContext::new(&context, &quote, &status.reservation)?;
    let uncertainty_at = SERVICE_AT + 90_001;
    let uncertainty = SignedUncertainClose::issue(
        UncertainCloseClaims {
            version: 1,
            account_scope: fixture.scope.id()?,
            service_policy: fixture.policy.id().clone(),
            reservation: status.reservation,
            job_binding: fixture.selected.binding.id()?,
            original_window_start_ms: fixture.quote.claims.window_start_ms,
            issued_at_ms: uncertainty_at,
            valid_until_ms: uncertainty_at + 1000,
            issuer: fixture.scope.issuer.clone(),
        },
        &terminal_context,
        &SigningKey::from_slice(&[77; 32])?,
    )?;
    assert!(fixture
        .owner
        .reconcile_service(&uncertainty, uncertainty_at)
        .is_err());
    assert_eq!(fixture.owner.selection()?, selected);
    assert_eq!(std::fs::read(&account)?, original);
    manager.control(Control::Cancel, Some(&fixture.input.job_id))?;
    assert_eq!(
        terminal(&manager).await?.job.unwrap().status,
        JobStatus::Canceled
    );
    assert!(manager.child_reaped(&fixture.input.job_id)?);
    let cleanup = manager
        .witnessed_service_cleanup(&execution)?
        .context("Actual reaped cleanup absent")?;
    let elapsed = cleanup
        .receipt()
        .context("Actual supervision receipt absent")?
        .parent_wall_micros;
    let statement = fixture.statement(ServiceOutcome::CanceledReaped, elapsed, None)?;
    let at = statement.claims.issued_at_ms;
    let outcome =
        manager.settle_witnessed_service(&execution, &mut fixture.owner, &statement, at)?;
    let audit = match outcome {
        crate::peer_turns::SettleOutcome::Settled { audit } => audit,
        _ => anyhow::bail!("Expected first cleanup-backed settlement"),
    };
    assert_eq!(audit.maximum_held_turns, 15);
    assert_eq!(audit.charged_turns, elapsed.div_ceil(1_000_000));
    assert_eq!(audit.refunded_turns, 15 - audit.charged_turns);
    let balance = fixture.owner.view(at)?.balance;
    assert_eq!(balance, 100 - audit.charged_turns);
    assert!(matches!(
        manager.settle_witnessed_service(&execution, &mut fixture.owner, &statement, at)?,
        crate::peer_turns::SettleOutcome::Duplicate { .. }
    ));
    assert_eq!(fixture.owner.view(at)?.balance, balance);
    manager.release_witnessed_service(&execution, &fixture.owner, at)?;
    Ok(())
}

#[tokio::test]
async fn witnessed_cleanup_credit_requires_actual_owner_and_exact_reaped_resources() -> Result<()> {
    use crate::peer_service_job::ServiceOutcome;
    let mut manager = WorkManager::new()?;
    Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
    let mut fixture = WitnessedFixture::priced(&manager)?;
    let execution = fixture.start(&manager)?;
    execution.admission()?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    manager.control(Control::Cancel, Some(&fixture.input.job_id))?;
    terminal(&manager).await?;
    let cleanup = manager
        .witnessed_service_cleanup(&execution)?
        .context("Actual cleanup absent")?;
    let elapsed = cleanup
        .receipt()
        .context("Actual receipt absent")?
        .parent_wall_micros;
    let selected = fixture.owner.selection()?;
    let never_started = fixture.statement(ServiceOutcome::NotStarted, 0, None)?;
    assert!(manager
        .settle_witnessed_service(
            &execution,
            &mut fixture.owner,
            &never_started,
            never_started.claims.issued_at_ms
        )
        .is_err());
    let wrong_time = fixture.statement(ServiceOutcome::CanceledReaped, elapsed + 1, None)?;
    assert!(manager
        .settle_witnessed_service(
            &execution,
            &mut fixture.owner,
            &wrong_time,
            wrong_time.claims.issued_at_ms
        )
        .is_err());
    let correct = fixture.statement(ServiceOutcome::CanceledReaped, elapsed, None)?;
    let other = WorkManager::new()?;
    assert!(other
        .settle_witnessed_service(
            &execution,
            &mut fixture.owner,
            &correct,
            correct.claims.issued_at_ms
        )
        .is_err());
    assert_eq!(fixture.owner.selection()?, selected);
    assert_eq!(fixture.owner.view(SERVICE_AT)?.balance, 85);
    let at = fixture.settle(
        &manager,
        &execution,
        ServiceOutcome::CanceledReaped,
        elapsed,
        None,
    )?;
    manager.release_witnessed_service(&execution, &fixture.owner, at)?;
    Ok(())
}

#[tokio::test]
async fn witnessed_actual_never_started_late_admission_refund_needs_retained_supervisor_proof(
) -> Result<()> {
    use crate::peer_service_job::ServiceOutcome;
    let manager = WorkManager::new()?;
    let mut fixture = WitnessedFixture::with_pricing(&manager, true, 14_000_000)?;
    assert_eq!(fixture.owner.view(SERVICE_AT)?.balance, 86);
    let execution = fixture.start(&manager)?;
    assert!(execution.admission().is_err());
    assert!(manager.witnessed_service_no_child(&execution)?);
    assert!(!manager.child_active()?);
    let statement = fixture.statement(ServiceOutcome::NotStarted, 0, None)?;
    let at = statement.claims.issued_at_ms;
    assert!(fixture.owner.settle_service(&statement, at).is_err());
    assert!(manager
        .release_witnessed_service(&execution, &fixture.owner, at)
        .is_err());
    manager.settle_witnessed_service(&execution, &mut fixture.owner, &statement, at)?;
    assert_eq!(fixture.owner.view(at)?.balance, 100);
    manager.release_witnessed_service(&execution, &fixture.owner, at)?;
    assert!(fixture.start(&manager).is_err());
    Ok(())
}

#[tokio::test]
async fn witnessed_reopened_claim_without_actual_cleanup_owner_cannot_credit_issuer_declared_refund(
) -> Result<()> {
    use crate::peer_service_job::ServiceOutcome;
    let mut manager = WorkManager::new()?;
    Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
    let mut fixture = WitnessedFixture::priced(&manager)?;
    let execution = fixture.start(&manager)?;
    execution.admission()?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    manager.control(Control::Cancel, Some(&fixture.input.job_id))?;
    terminal(&manager).await?;
    assert!(manager.child_reaped(&fixture.input.job_id)?);
    let cleanup = manager
        .witnessed_service_cleanup(&execution)?
        .context("Actual reaped cleanup absent")?;
    let elapsed = cleanup
        .receipt()
        .context("Actual receipt absent")?
        .parent_wall_micros;
    let statement = fixture.statement(ServiceOutcome::CanceledReaped, elapsed, None)?;
    let selected = fixture.owner.selection()?;
    drop(execution);
    let owner = fixture.owner;
    drop(owner);
    fixture.owner = SharedAccountOwner::open(
        &fixture.temp.path().join("witnessed-account"),
        &SERVICE_PRIVATE,
        &fixture.scope,
        &fixture.temp.path().join("worker-witness"),
        "synthetic independently selected worker witness passphrase",
        &selected,
    )?;
    assert!(fixture
        .owner
        .settle_service(&statement, statement.claims.issued_at_ms)
        .is_err());
    assert_eq!(fixture.owner.selection()?, selected);
    assert_eq!(
        fixture.owner.view(statement.claims.issued_at_ms)?.balance,
        85
    );
    let fresh = WorkManager::new()?;
    ready(&fresh)?;
    assert!(fixture.start(&fresh).is_err());
    assert!(!fresh.child_active()?);
    Ok(())
}

#[tokio::test]
async fn witnessed_successful_cleanup_settlement_reopens_exact_history_without_second_credit_or_fresh_dispatch(
) -> Result<()> {
    use crate::peer_service_job::{
        ServiceContext, ServiceOutcome, SignedSettlement, TerminalContext,
    };
    let mut manager = WorkManager::new()?;
    Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(stalled);
    let mut fixture = WitnessedFixture::priced(&manager)?;
    let mut execution = fixture.start(&manager)?;
    execution.admission()?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    manager.control(Control::Cancel, Some(&fixture.input.job_id))?;
    assert_eq!(
        terminal(&manager).await?.job.unwrap().status,
        JobStatus::Canceled
    );
    assert!(manager.child_reaped(&fixture.input.job_id)?);
    let cleanup = manager
        .witnessed_service_cleanup(&execution)?
        .context("Actual cleanup absent")?;
    let elapsed = cleanup
        .receipt()
        .context("Actual parent supervision receipt absent")?
        .parent_wall_micros;
    let statement = fixture.statement(ServiceOutcome::CanceledReaped, elapsed, None)?;
    let at = statement.claims.issued_at_ms;
    // Capture actual supervisor-produced attribution, not a caller cleanup
    // assertion. The later actual encrypted-history reopen replays this schema.
    let attribution = {
        let state = manager.inner.lock()?;
        let proof = WorkerSettlementProof {
            owner: &manager.inner,
            pin: &execution.pin,
            state,
        };
        proof.retain(&fixture.scope, &fixture.quote, &fixture.receipt, &statement)?
    };
    assert_eq!(attribution.account_scope, fixture.scope.id()?);
    assert_eq!(attribution.quote, fixture.quote.quote_id);
    assert_eq!(attribution.job_binding, fixture.selected.binding.id()?);
    assert_eq!(
        attribution.receipt,
        Digest::hash(fixture.receipt.canonical_bytes()?)
    );
    assert_eq!(attribution.supervisor, manager.inner.nonce);
    assert_eq!(attribution.execution_token, execution.pin.nonce);
    assert_eq!(
        attribution.worker_scope,
        fixture.selected.binding.executor_work
    );
    let encoded = serde_json::to_vec(&attribution)?;
    let decoded: WorkerCleanupRecord = serde_json::from_slice(&encoded)?;
    assert_eq!(serde_json::to_vec(&decoded)?, encoded);
    decoded.verify_retained(&fixture.scope, &fixture.quote, &fixture.receipt, &statement)?;
    for field in 0..3 {
        let mut changed = decoded.clone();
        match field {
            0 => changed.receipt = Digest::hash(b"other retained receipt"),
            1 => changed.worker_scope.generation += 1,
            _ => changed.statement = Digest::hash(b"other signed terminal"),
        }
        assert!(changed
            .verify_retained(&fixture.scope, &fixture.quote, &fixture.receipt, &statement)
            .is_err());
    }
    let before_terminal = fixture.owner.selection()?;
    let audit =
        match manager
            .settle_witnessed_service(&execution, &mut fixture.owner, &statement, at)
            .context("09h: first actual cleanup-backed account credit")?
        {
            crate::peer_turns::SettleOutcome::Settled { audit } => audit,
            _ => anyhow::bail!("Expected first actual cleanup-backed terminal"),
        };
    assert_eq!(audit.maximum_held_turns, 15);
    assert!(audit.refunded_turns > 0);
    let balance = fixture.owner.view(at)?.balance;
    assert_eq!(balance, 100 - audit.charged_turns);
    let latest = fixture.owner.selection()?;
    assert_eq!(latest.head.entries, before_terminal.head.entries + 1);
    let account = fixture
        .temp
        .path()
        .join("witnessed-account")
        .join("ledger.bin");
    let retained_bytes = std::fs::read(&account)?;
    // This independently retained actual latest floor is captured before
    // closing the owner; no incoming receipt or old floor selects the reopen.
    let owner = fixture.owner;
    drop(owner);
    fixture.owner = SharedAccountOwner::open(
        &fixture.temp.path().join("witnessed-account"),
        &SERVICE_PRIVATE,
        &fixture.scope,
        &fixture.temp.path().join("worker-witness"),
        "synthetic independently selected worker witness passphrase",
        &latest,
    )
    .context("09h: reopen actual settled account from independently retained latest floor")?;
    let status = fixture
        .owner
        .service_status(&fixture.input.job_id, at)
        .context("09h: reconstruct current settled service status after reopen")?;
    assert_eq!(status.status, "durable_normal_settlement");
    assert_eq!(status.quote_id, fixture.quote.quote_id);
    assert_eq!(status.job_binding, fixture.selected.binding.id()?);
    assert_eq!(status.terminal, Some(audit.clone()));
    assert_eq!(status.current_window_hold, 0);
    assert_eq!(
        fixture
            .owner
            .with_worker_ledger(|ledger| ledger.service_normal_terminal(&fixture.input.job_id))?,
        Some(statement.clone())
    );
    assert_eq!(fixture.owner.view(at)?.balance, balance);
    assert_eq!(fixture.owner.selection()?, latest);
    assert_eq!(
        fixture
            .owner
            .settle_service(&statement, at)
            .context("09h: audit-only exact terminal duplicate after reopen")?,
        crate::peer_turns::SettleOutcome::Duplicate {
            audit: audit.clone()
        }
    );
    assert_eq!(
        manager
            .settle_witnessed_service(&execution, &mut fixture.owner, &statement, at)
            .context("09h: exact owning-supervisor duplicate after reopen")?,
        crate::peer_turns::SettleOutcome::Duplicate { audit }
    );
    // The ledger has accepted `at`; the original fixture helper reads
    // status at SERVICE_AT and would now violate the unchanged monotonic clock.
    // Confirm that refusal, then use the actual reconstructed reservation at
    // the current accepted time to construct a genuinely conflicting terminal.
    assert!(at > SERVICE_AT);
    assert!(fixture
        .owner
        .service_status(&fixture.input.job_id, SERVICE_AT)
        .is_err());
    assert_eq!(
        fixture
            .owner
            .service_status(&fixture.input.job_id, at)
            .context("09h: current status remains healthy after regressing-time refusal")?
            .terminal,
        status.terminal
    );
    let context = ServiceContext::new(&fixture.scope, &fixture.policy)?;
    let checked_quote = fixture.quote.check(&context, &fixture.quote.quote_id, SERVICE_AT)?;
    let terminal_context = TerminalContext::new(&context, &checked_quote, &status.reservation)?;
    let mut conflicting_claims = statement.claims.clone();
    conflicting_claims.resources.elapsed_micros = elapsed + 1;
    conflicting_claims.interval.as_mut().context("09h: actual interval absent")?.elapsed_micros = elapsed + 1;
    conflicting_claims.issued_at_ms = at + 1;
    let conflicting = SignedSettlement::issue(
        conflicting_claims,
        &terminal_context,
        &SigningKey::from_slice(&[77; 32])?,
    ).context("09h: sign conflicting terminal without regressing actual account reads")?;
    assert!(fixture
        .owner
        .settle_service(&conflicting, conflicting.claims.issued_at_ms)
        .is_err());
    assert_eq!(fixture.owner.view(at)?.balance, balance);
    assert_eq!(fixture.owner.selection()?, latest);
    assert_eq!(std::fs::read(&account)?, retained_bytes);
    manager.release_witnessed_service(&execution, &fixture.owner, at)?;
    // The old returned opaque execution owner cannot renew dispatch, even
    // through the internal original pin route after historical release.
    assert!(fixture
        .owner
        .with_worker_ledger(|ledger| manager.start_reserved_service(
            &mut execution.pin,
            ledger,
            &fixture.selected.binding.executor_work.id,
            fixture.input.clone(),
            at
        ))
        .is_err());
    assert!(fixture
        .owner
        .claim_worker_execution(
            &fixture.receipt,
            &latest,
            &fixture.quote.quote_id,
            &fixture.selected.binding,
            &fixture.selected.worker_identity,
            at
        )
        .is_err());
    assert_eq!(fixture.owner.selection()?, latest);
    // The direct fresh-account claim retry above uses the current accepted
    // clock and exact retained receipt/binding. The public worker wrapper also
    // refuses the old worker generation after cancellation; give it the same
    // current clock so that retry is not merely an old-time fixture failure.
    fixture.selected.witness = latest.clone();
    assert!(manager
        .start_witnessed_service(
            &mut fixture.owner,
            &fixture.receipt,
            &fixture.selected,
            fixture.input.clone(),
            &SigningKey::from_slice(&[78; 32])?,
            at,
        )
        .is_err());
    assert!(!manager.child_active()?);
    assert_eq!(fixture.owner.view(at)?.balance, balance);
    assert_eq!(fixture.owner.selection()?, latest);
    assert_eq!(std::fs::read(&account)?, retained_bytes);
    Ok(())
}


// Actual supervisor/issuer-witness tests using fixed compiled generic children.
// Delegated cgroup enforcement has separate resource tests.
fn owned_cancel_manager() -> Result<(tempfile::TempDir, WorkManager, std::path::PathBuf)> {
    use std::os::unix::fs::OpenOptionsExt;
    let temp = tempfile::tempdir()?;
    let marker_path = temp.path().join("original-child-created");
    let marker = Arc::new(std::fs::OpenOptions::new().read(true).write(true)
        .create_new(true).mode(0o600).open(&marker_path)?);
    let mut manager = WorkManager::new()?;
    let inner = Arc::get_mut(&mut manager.inner).unwrap();
    inner.test_command = Some(stalled);
    inner.test_spawn_marker = Some(marker);
    Ok((temp, manager, marker_path))
}
async fn actual_cancel_child_created(marker: &std::path::Path) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if std::fs::metadata(marker)?.len() == 1 {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }).await.context("Original supervised child did not reach its pre-exec marker")?
}
#[tokio::test]
async fn witnessed_owned_cancel_reaps_actual_child_once_even_after_lost_admission_projection() -> Result<()> {
    for late_projection in [false, true] {
        let (_marker_owner, manager, marker) = owned_cancel_manager()?;
        let mut fixture = WitnessedFixture::new(&manager)?;
        if late_projection {
            manager.fail_next_service_projection_for_test()?;
        }
        let execution = fixture.start(&manager)?;
        assert_eq!(execution.admission().is_err(), late_projection);
        actual_cancel_child_created(&marker).await?;
        let selected = fixture.owner.selection()?;
        let balance = fixture.owner.view(SERVICE_AT)?.balance;
        let original_epoch = manager.view()?.generation;
        manager.cancel_witnessed_service(&execution)?;
        let canceled_epoch = manager.view()?.generation;
        assert_eq!(canceled_epoch, original_epoch + 1);
        manager.cancel_witnessed_service(&execution)?;
        assert_eq!(manager.view()?.generation, canceled_epoch);
        assert_eq!(terminal(&manager).await?.job.unwrap().status, JobStatus::Canceled);
        assert!(manager.child_reaped(&fixture.input.job_id)?);
        let cleanup = manager.witnessed_service_cleanup(&execution)?
            .context("Actual original cancellation cleanup missing")?;
        assert!(cleanup.spawned());
        assert_eq!(cleanup.status(), JobStatus::Canceled);
        assert!(cleanup.verified_result().is_none());
        assert!(manager.completed_output(&fixture.input.job_id)?.is_none());
        assert!(manager.service_execution_retained()?);
        assert_eq!(fixture.owner.selection()?, selected);
        assert_eq!(fixture.owner.view(SERVICE_AT)?.balance, balance);
        assert!(manager.release_witnessed_service(&execution, &fixture.owner, SERVICE_AT).is_err());
        let elapsed = cleanup.receipt().context("Actual supervision receipt missing")?.parent_wall_micros;
        let at = fixture.settle(&manager, &execution,
            crate::peer_service_job::ServiceOutcome::CanceledReaped, elapsed, None)?;
        manager.release_witnessed_service(&execution, &fixture.owner, at)?;
        let after_release = manager.view()?.generation;
        assert!(manager.cancel_witnessed_service(&execution).is_err());
        assert_eq!(manager.view()?.generation, after_release);
        assert!(!manager.service_execution_retained()?);
    }
    Ok(())
}
#[tokio::test]
async fn witnessed_owned_cancel_refuses_foreign_owner_even_with_the_same_job_digest() -> Result<()> {
    let (_first_marker_owner, first, first_marker) = owned_cancel_manager()?;
    let (_second_marker_owner, second, second_marker) = owned_cancel_manager()?;
    let mut first_fixture = WitnessedFixture::new(&first)?;
    let mut second_fixture = WitnessedFixture::new(&second)?;
    assert_eq!(first_fixture.input.job_id, second_fixture.input.job_id);
    let first_execution = first_fixture.start(&first)?;
    let second_execution = second_fixture.start(&second)?;
    actual_cancel_child_created(&first_marker).await?;
    actual_cancel_child_created(&second_marker).await?;
    let first_epoch = first.view()?.generation;
    let second_epoch = second.view()?.generation;
    assert!(second.cancel_witnessed_service(&first_execution).is_err());
    assert!(first.cancel_witnessed_service(&second_execution).is_err());
    assert_eq!(first.view()?.generation, first_epoch);
    assert_eq!(second.view()?.generation, second_epoch);
    assert!(first.child_active()? && second.child_active()?);
    first.cancel_witnessed_service(&first_execution)?;
    second.cancel_witnessed_service(&second_execution)?;
    assert_eq!(terminal(&first).await?.job.unwrap().status, JobStatus::Canceled);
    assert_eq!(terminal(&second).await?.job.unwrap().status, JobStatus::Canceled);
    assert!(first.child_reaped(&first_fixture.input.job_id)?);
    assert!(second.child_reaped(&second_fixture.input.job_id)?);
    assert!(first.service_execution_retained()? && second.service_execution_retained()?);
    Ok(())
}
#[tokio::test]
async fn witnessed_owned_cancel_revokes_completed_usefulness_but_preserves_actual_completed_cleanup() -> Result<()> {
    let mut manager = WorkManager::new()?;
    Arc::get_mut(&mut manager.inner).unwrap().test_command = Some(settlement_complete);
    let mut fixture = WitnessedFixture::new(&manager)?;
    let execution = fixture.start(&manager)?;
    execution.admission()?;
    assert_eq!(terminal(&manager).await?.job.unwrap().status, JobStatus::Completed);
    let cleanup = manager.witnessed_service_cleanup(&execution)?
        .context("Actual completed fixed-child cleanup missing")?;
    let accepted = cleanup.verified_result().context("Actual completed result missing")?.clone();
    assert!(manager.observe_accepted_result(&fixture.input.job_id, &accepted)?.is_some());
    let original_epoch = manager.view()?.generation;
    manager.cancel_witnessed_service(&execution)?;
    let canceled_epoch = manager.view()?.generation;
    assert_eq!(canceled_epoch, original_epoch + 1);
    manager.cancel_witnessed_service(&execution)?;
    assert_eq!(manager.view()?.generation, canceled_epoch);
    assert!(manager.completed_output(&fixture.input.job_id)?.is_none());
    assert!(manager.observe_accepted_result(&fixture.input.job_id, &accepted)?.is_none());
    let historical = manager.witnessed_service_cleanup(&execution)?
        .context("Original completed cleanup must remain retained")?;
    assert_eq!(historical.status(), JobStatus::Completed);
    assert!(historical.spawned());
    assert_eq!(historical.verified_result(), Some(&accepted));
    assert_eq!(historical.receipt(), cleanup.receipt());
    assert!(manager.service_execution_retained()?);
    let elapsed = historical.receipt().context("Actual completed supervision missing")?.parent_wall_micros;
    let at = fixture.settle(&manager, &execution,
        crate::peer_service_job::ServiceOutcome::Completed, elapsed, Some(accepted))?;
    manager.release_witnessed_service(&execution, &fixture.owner, at)?;
    assert!(!manager.service_execution_retained()?);
    Ok(())
}
