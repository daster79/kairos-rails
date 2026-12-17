fn reserved() -> Result<(
    tempfile::TempDir,
    SharedAccountOwner,
    Scope,
    SigningKey,
    ServiceQuote,
    SignedWorkerAuthorization,
)> {
    super::worker_declaration::declarations()
}
fn issued(
    owned: &mut SharedAccountOwner,
    authorization: &SignedWorkerAuthorization,
    issuer: &SigningKey,
) -> Result<SignedWorkerReceipt> {
    match owned.authorize_worker(authorization, issuer, 1000)? {
        WorkerAuthorizationOutcome::Issued { receipt } => Ok(*receipt),
        _ => anyhow::bail!("Expected first worker receipt"),
    }
}
#[test]
fn worker_authorization_and_claim_are_durable_once_and_reopen_cannot_renew_receipt() -> Result<()> {
    let (temporary, mut owned, scope, issuer, quote, authorization) = reserved()?;
    let reserve_floor = owned.selection()?;
    let receipt = issued(&mut owned, &authorization, &issuer)?;
    let current = owned.selection()?;
    assert_eq!(current.head.entries, reserve_floor.head.entries + 2);
    assert_eq!(
        receipt.claims.selected.head.entries,
        reserve_floor.head.entries + 1
    );
    assert_ne!(receipt.claims.selected, current);
    let before = fs::read(temporary.path().join("account").join(RECORD))?;
    assert!(matches!(
        owned.authorize_worker(&authorization, &issuer, 1001)?,
        WorkerAuthorizationOutcome::Duplicate { .. }
    ));
    assert_eq!(
        fs::read(temporary.path().join("account").join(RECORD))?,
        before
    );
    drop(owned);
    let mut reopened = SharedAccountOwner::open(
        &temporary.path().join("account"),
        &[0x98; 32],
        &scope,
        &temporary.path().join("independent-witness"),
        "explicit synthetic independent witness passphrase",
        &current,
    )?;
    assert!(matches!(
        reopened.authorize_worker(&authorization, &issuer, 1001)?,
        WorkerAuthorizationOutcome::Duplicate { .. }
    ));
    let permit = reopened.claim_worker_execution(
        &receipt,
        &current,
        &quote.quote_id,
        &quote.claims.proposal.job,
        &quote.claims.proposal.job.executor,
        1001,
    )?;
    assert_eq!(permit.account_scope, scope.id()?);
    assert_eq!(permit.binding, quote.claims.proposal.job);
    assert_eq!(permit.reservation, reservation_id(&quote)?);
    let claimed = reopened.selection()?;
    assert_eq!(claimed.head.entries, current.head.entries + 1);
    assert!(reopened
        .claim_worker_execution(
            &receipt,
            &claimed,
            &quote.quote_id,
            &quote.claims.proposal.job,
            &quote.claims.proposal.job.executor,
            1001
        )
        .is_err());
    let balance = reopened.with_worker_ledger(|ledger| Ok(ledger.view(1001)?.balance))?;
    assert_eq!(balance, 5);
    drop(reopened);
    let mut again = SharedAccountOwner::open(
        &temporary.path().join("account"),
        &[0x98; 32],
        &scope,
        &temporary.path().join("independent-witness"),
        "explicit synthetic independent witness passphrase",
        &claimed,
    )?;
    assert!(again
        .claim_worker_execution(
            &receipt,
            &current,
            &quote.quote_id,
            &quote.claims.proposal.job,
            &quote.claims.proposal.job.executor,
            1001
        )
        .is_err());
    assert!(matches!(
        again.authorize_worker(&authorization, &issuer, 1001)?,
        WorkerAuthorizationOutcome::Duplicate { .. }
    ));
    Ok(())
}
#[test]
fn worker_signed_wire_without_actual_unresolved_reserve_cannot_create_permission() -> Result<()> {
    let (temporary, scope, installed, issuer, grant) = fixture()?;
    let mut owned = owner(&temporary, &scope, &installed)?;
    owned.claim_charis_approved(&grant, 1000)?;
    let quote =
        owned.quote_service_reservation(&proposal(&scope, b"never reserved worker")?, 1000)?;
    let consent = member_consent(&owned, &scope, &quote)?;
    let real = owned.selection()?;
    let mut fake = real.clone();
    fake.head.entries += 1;
    fake.head.revision = Digest::hash(b"invented reserve prefix");
    fake.record_id = Digest::hash(b"invented witness record");
    let authorization = SignedWorkerAuthorization::sign_declaration(
        WorkerAuthorizationClaims {
            version: 1,
            account_scope: scope.id()?,
            service_policy: quote.claims.service_policy.clone(),
            reservation: reservation_id(&quote)?,
            quote_id: quote.quote_id.clone(),
            job_binding: quote.claims.job_binding.clone(),
            selected: fake.clone(),
            member_consent: consent,
            issued_at_ms: 1000,
            expires_at_ms: 1500,
        },
        &scope,
        &quote,
        &issuer,
    )?;
    let receipt = SignedWorkerReceipt::sign_declaration(
        WorkerReceiptClaims {
            version: 1,
            account_scope: scope.id()?,
            authorization: authorization.id()?,
            selected: fake,
            issued_at_ms: 1000,
        },
        &scope,
        &issuer,
    )?;
    let before = fs::read(temporary.path().join("account").join(RECORD))?;
    assert!(owned
        .authorize_worker(&authorization, &issuer, 1000)
        .is_err());
    assert!(owned
        .claim_worker_execution(
            &receipt,
            &real,
            &quote.quote_id,
            &quote.claims.proposal.job,
            &quote.claims.proposal.job.executor,
            1000
        )
        .is_err());
    assert_eq!(owned.selection()?, real);
    assert_eq!(
        fs::read(temporary.path().join("account").join(RECORD))?,
        before
    );
    assert_eq!(owned.view(1000)?.balance, 7);
    // Actual authorization committed, but its caller observed a readback error:
    // no receipt may be reconstructed and accepted after reopening.
    let (other_temporary, mut pending, other_scope, other_issuer, other_quote, other_authorization) =
        reserved()?;
    assert!(pending
        .authorize_worker_checked(&other_authorization, &other_issuer, 1000, &mut |site| {
            ensure!(
                site != CommitPoint::AfterReadback,
                "Synthetic lost authorization delivery"
            );
            Ok(())
        })
        .is_err());
    let post_authorization = pending.ledger.witness.as_ref().unwrap().latest.clone();
    drop(pending);
    let mut reopened = SharedAccountOwner::open(
        &other_temporary.path().join("account"),
        &[0x98; 32],
        &other_scope,
        &other_temporary.path().join("independent-witness"),
        "explicit synthetic independent witness passphrase",
        &post_authorization,
    )?;
    let replacement = SignedWorkerReceipt::sign_declaration(
        WorkerReceiptClaims {
            version: 1,
            account_scope: other_scope.id()?,
            authorization: other_authorization.id()?,
            selected: post_authorization.clone(),
            issued_at_ms: 1000,
        },
        &other_scope,
        &other_issuer,
    )?;
    replacement.verify_declaration(&other_scope)?;
    assert!(reopened
        .claim_worker_execution(
            &replacement,
            &post_authorization,
            &other_quote.quote_id,
            &other_quote.claims.proposal.job,
            &other_quote.claims.proposal.job.executor,
            1000
        )
        .is_err());
    assert!(matches!(
        reopened.authorize_worker(&other_authorization, &other_issuer, 1001)?,
        WorkerAuthorizationOutcome::Duplicate { .. }
    ));
    assert_eq!(reopened.selection()?, post_authorization);
    Ok(())
}
#[test]
fn worker_claim_refuses_wrong_quote_identity_generation_head_and_expiry_without_mutation(
) -> Result<()> {
    let (temporary, mut owned, _scope, issuer, quote, authorization) = reserved()?;
    let receipt = issued(&mut owned, &authorization, &issuer)?;
    let selected = owned.selection()?;
    let before = fs::read(temporary.path().join("account").join(RECORD))?;
    for field in 0..5 {
        let mut selected = selected.clone();
        let mut binding = quote.claims.proposal.job.clone();
        let mut quote_id = quote.quote_id.clone();
        let mut worker = binding.executor.clone();
        let mut at = 1001;
        match field {
            0 => quote_id = Digest::hash(b"wrong quote"),
            1 => binding.executor_work.generation += 1,
            2 => worker = PublicKey::from_signing_key(&SigningKey::from_slice(&[102; 32])?),
            3 => selected.head.revision = Digest::hash(b"wrong selected current head"),
            _ => at = 1500,
        }
        assert!(owned
            .claim_worker_execution(&receipt, &selected, &quote_id, &binding, &worker, at)
            .is_err());
        assert_eq!(
            fs::read(temporary.path().join("account").join(RECORD))?,
            before
        );
    }
    assert!(!owned.failed.get());
    owned.claim_worker_execution(
        &receipt,
        &selected,
        &quote.quote_id,
        &quote.claims.proposal.job,
        &quote.claims.proposal.job.executor,
        1001,
    )?;
    Ok(())
}
#[test]
fn worker_authorization_commit_failures_return_no_receipt_and_do_not_auto_repair() -> Result<()> {
    for point in [
        CommitPoint::AfterWrite,
        CommitPoint::AfterRename,
        CommitPoint::AfterReadback,
    ] {
        let (temporary, mut owned, _scope, issuer, _quote, authorization) = reserved()?;
        let before = owned.selection()?;
        let result = owned.authorize_worker_checked(&authorization, &issuer, 1000, &mut |site| {
            ensure!(
                site != point,
                "Synthetic actual authorization commit failure"
            );
            Ok(())
        });
        assert!(result.is_err(), "{point:?}");
        assert!(owned.selection().is_err());
        let bytes = fs::read(temporary.path().join("account").join(RECORD))?;
        assert!(owned
            .authorize_worker(&authorization, &issuer, 1001)
            .is_err());
        assert_eq!(
            fs::read(temporary.path().join("account").join(RECORD))?,
            bytes
        );
        assert_eq!(
            owned.ledger.witness.as_ref().unwrap().latest.head.entries,
            before.head.entries + 1
        );
    }
    Ok(())
}
#[test]
fn worker_claim_commit_ambiguity_cannot_return_permit_or_restart_same_execution() -> Result<()> {
    let (temporary, mut owned, scope, issuer, quote, authorization) = reserved()?;
    let receipt = issued(&mut owned, &authorization, &issuer)?;
    let selected = owned.selection()?;
    let result = owned.claim_worker_execution_checked(
        &receipt,
        &selected,
        &quote.quote_id,
        &quote.claims.proposal.job,
        &quote.claims.proposal.job.executor,
        (1001, &mut |site| {
            ensure!(
                site != CommitPoint::AfterReadback,
                "Synthetic durable claim delivery ambiguity"
            );
            Ok(())
        }),
    );
    assert!(result.is_err());
    let new_selected = owned.ledger.witness.as_ref().unwrap().latest.clone();
    assert!(owned.selection().is_err());
    drop(owned);
    let mut reopened = SharedAccountOwner::open(
        &temporary.path().join("account"),
        &[0x98; 32],
        &scope,
        &temporary.path().join("independent-witness"),
        "explicit synthetic independent witness passphrase",
        &new_selected,
    )?;
    assert!(reopened
        .claim_worker_execution(
            &receipt,
            &new_selected,
            &quote.quote_id,
            &quote.claims.proposal.job,
            &quote.claims.proposal.job.executor,
            1001
        )
        .is_err());
    assert!(matches!(
        reopened.authorize_worker(&authorization, &issuer, 1001)?,
        WorkerAuthorizationOutcome::Duplicate { .. }
    ));
    assert_eq!(reopened.view(1001)?.balance, 5);
    Ok(())
}
