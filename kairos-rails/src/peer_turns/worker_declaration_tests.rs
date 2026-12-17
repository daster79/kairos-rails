pub(super) fn declarations() -> Result<(
    tempfile::TempDir,
    SharedAccountOwner,
    Scope,
    SigningKey,
    ServiceQuote,
    SignedWorkerAuthorization,
)> {
    let (temporary, scope, installed, issuer, grant) = fixture()?;
    let mut owned = owner(&temporary, &scope, &installed)?;
    owned.claim_charis_approved(&grant, 1000)?;
    let quote =
        owned.quote_service_reservation(&proposal(&scope, b"worker declaration test")?, 1000)?;
    let consent = member_consent(&owned, &scope, &quote)?;
    owned.reserve_member_service(&quote, &consent, 1000)?;
    let authorization = SignedWorkerAuthorization::sign_declaration(
        WorkerAuthorizationClaims {
            version: 1,
            account_scope: scope.id()?,
            service_policy: quote.claims.service_policy.clone(),
            reservation: reservation_id(&quote)?,
            quote_id: quote.quote_id.clone(),
            job_binding: quote.claims.job_binding.clone(),
            selected: owned.selection()?,
            member_consent: consent,
            issued_at_ms: 1000,
            expires_at_ms: 1500,
        },
        &scope,
        &quote,
        &issuer,
    )?;
    Ok((temporary, owned, scope, issuer, quote, authorization))
}
#[test]
fn worker_declaration_requires_both_selected_signatures_and_exact_quote_lifetime() -> Result<()> {
    let (_temporary, owned, scope, issuer, quote, authorization) = declarations()?;
    authorization.verify_declaration(&scope, &quote, 1001)?;
    assert!(authorization
        .verify_declaration(&scope, &quote, 1500)
        .is_err());
    for field in 0..4 {
        let mut changed = authorization.clone();
        match field {
            0 => changed.claims.job_binding = Digest::hash(b"changed binding"),
            1 => changed.claims.reservation = Digest::hash(b"changed reservation"),
            2 => changed.claims.member_consent.claims.consent.maximum_turns = 0,
            _ => changed.claims.selected.head.revision = Digest::hash(b"signed head changed"),
        }
        assert!(changed.verify_declaration(&scope, &quote, 1001).is_err());
    }
    let other = SigningKey::from_slice(&[99; 32])?;
    assert!(SignedWorkerAuthorization::sign_declaration(
        authorization.claims.clone(),
        &scope,
        &quote,
        &other
    )
    .is_err());
    assert_eq!(PublicKey::from_signing_key(&issuer), scope.issuer);
    assert_eq!(owned.view(1000)?.balance, 5);
    Ok(())
}
#[test]
fn worker_declaration_wire_refuses_duplicate_fields_object_aliases_and_size_overflow() -> Result<()>
{
    let (_temporary, _owned, _scope, _issuer, _quote, authorization) = declarations()?;
    let bytes = authorization.canonical_bytes()?;
    assert_eq!(
        SignedWorkerAuthorization::parse_canonical(&bytes)?,
        authorization
    );
    let duplicate = String::from_utf8(bytes.clone())?.replacen(
        "\"version\":1",
        "\"version\":1,\"version\":1",
        1,
    );
    assert!(SignedWorkerAuthorization::parse_canonical(duplicate.as_bytes()).is_err());
    let mut value: serde_json::Value = serde_json::from_slice(&bytes)?;
    value["claims"]["selected"] = serde_json::json!([]);
    assert!(SignedWorkerAuthorization::parse_canonical(&serde_json::to_vec(&value)?).is_err());
    assert!(
        SignedWorkerAuthorization::parse_canonical(&vec![b' '; MAX_RECEIPT_BYTES + 1]).is_err()
    );
    assert!(SignedWorkerAuthorization::parse_canonical(b"[]").is_err());
    Ok(())
}
#[test]
fn worker_receipt_signatures_and_canonical_wire_are_separate_from_permission() -> Result<()> {
    let (_temporary, owned, scope, issuer, _quote, authorization) = declarations()?;
    let receipt = SignedWorkerReceipt::sign_declaration(
        WorkerReceiptClaims {
            version: 1,
            account_scope: scope.id()?,
            authorization: authorization.id()?,
            selected: owned.selection()?,
            issued_at_ms: 1000,
        },
        &scope,
        &issuer,
    )?;
    receipt.verify_declaration(&scope)?;
    assert_eq!(
        SignedWorkerReceipt::parse_canonical(&receipt.canonical_bytes()?)?,
        receipt
    );
    let mut changed = receipt.clone();
    changed.claims.authorization = Digest::hash(b"other authorization");
    assert!(changed.verify_declaration(&scope).is_err());
    let mut wrong_scope = scope.clone();
    wrong_scope.member = PublicKey::from_signing_key(&SigningKey::from_slice(&[100; 32])?);
    assert!(receipt.verify_declaration(&wrong_scope).is_err());
    // Even a valid declaration for the reserve head does not grant execution.
    assert!(
        !owned
            .service_status(&authorization.claims.member_consent.claims.job, 1000)?
            .execution_permission
    );
    Ok(())
}
