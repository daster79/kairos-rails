//! Full requested-delivery evidence through the original mixed-account owner.
//! Role keys, policy quantities and meter samples are explicit test selections;
//! these cases establish neither external torrent delivery nor resource truth.
use super::*;

#[test]
fn pending_delivery_credits_once_after_selected_reopen_and_retains_its_fraction() -> Result<()> {
    let m = MixedFixture::new()?;
    let mut owner = m.create()?;
    m.enroll(&mut owner)?;
    let full = m.delivery(&owner, sample(1, 0)?, sample(2, 2000)?, 1, AT, 1024)?;
    let selected = owner.selection()?;
    let before = (
        image(&m.f.root.join("account"))?,
        image(&m.f.root.join("witness"))?,
    );
    assert_eq!(owner.mixed_status(AT)?.available, PoolAmounts::default());
    let mut owner = m.reopen(owner)?;
    assert_eq!(owner.selection()?, selected);
    assert_eq!(
        before,
        (
            image(&m.f.root.join("account"))?,
            image(&m.f.root.join("witness"))?
        )
    );
    assert!(matches!(
        owner.accept_verified_delivery_earning(&full, AT)?,
        AcceptOutcome::Credited { amount: 1, .. }
    ));
    let credited = owner.mixed_status(AT)?;
    assert_eq!(
        credited.available,
        PoolAmounts {
            rested: 0,
            charis: 0,
            earned: 1,
        }
    );
    assert_eq!(credited.earned_fractional_resource_time, 24);
    assert_eq!(credited.rested_fractional_ms, 0);
    assert!(!credited.execution_permission && !credited.global_consensus);
    assert_eq!(owner.view(AT)?.receipts, 1);
    let selected = owner.selection()?;
    let before = (
        image(&m.f.root.join("account"))?,
        image(&m.f.root.join("witness"))?,
    );
    let mut owner = m.reopen(owner)?;
    assert_eq!(owner.mixed_status(AT + 1)?, credited);
    assert!(matches!(
        owner.accept_verified_delivery_earning(&full, AT + 1)?,
        AcceptOutcome::Duplicate { .. }
    ));
    assert_eq!(owner.selection()?, selected);
    assert_eq!(owner.mixed_status(AT + 1)?, credited);
    assert_eq!(owner.view(AT + 1)?.receipts, 1);
    assert_eq!(
        before,
        (
            image(&m.f.root.join("account"))?,
            image(&m.f.root.join("witness"))?
        )
    );
    Ok(())
}

#[test]
fn request_expiry_is_not_renewed_by_a_prepared_mixed_import_or_selected_reopen() -> Result<()> {
    let m = MixedFixture::new()?;
    let mut owner = m.create()?;
    m.enroll(&mut owner)?;
    let full = m.delivery(&owner, sample(1, 0)?, sample(2, 2000)?, 1, AT, 1024)?;
    let mut owner = m.reopen(owner)?;
    let selected = owner.selection()?;
    let before = (
        image(&m.f.root.join("account"))?,
        image(&m.f.root.join("witness"))?,
    );
    // The original helper requested a half-open [AT-1000, AT+1000)
    // lifetime. A valid earlier recipient completion and issuer approval do
    // not authorize import at the exact expired endpoint.
    let at = AT + 1000;
    let wire = serde_json::to_value(&full)?;
    assert_eq!(
        wire.pointer("/approved/proof/request/claims/expires_at_ms")
            .and_then(serde_json::Value::as_u64),
        Some(at)
    );
    // The same original evidence is still valid at the final millisecond of
    // its half-open request window. Preparation is read-only and credits none.
    owner.prepare_verified_delivery_quote(
        &full.meter.first,
        &full.meter.last,
        &full.approved,
        at - 1,
    )?;
    assert_eq!(owner.selection()?, selected);
    let error = owner
        .accept_verified_delivery_earning(&full, at)
        .unwrap_err();
    assert_shared_account_denial(&error);
    assert_eq!(owner.selection()?, selected);
    assert_eq!(owner.mixed_status(at)?.available, PoolAmounts::default());
    assert_eq!(owner.mixed_status(at)?.earned_fractional_resource_time, 0);
    assert_eq!(owner.view(at)?.receipts, 0);
    assert_eq!(
        before,
        (
            image(&m.f.root.join("account"))?,
            image(&m.f.root.join("witness"))?
        )
    );
    // Do not backdate a subsequent import after checking the later endpoint.
    Ok(())
}

#[test]
fn other_authentic_event_role_signatures_cannot_credit_a_pending_mixed_import() -> Result<()> {
    let m = MixedFixture::new()?;
    let mut owner = m.create()?;
    m.enroll(&mut owner)?;
    let first = sample(1, 0)?;
    let last = sample(2, 2000)?;
    let full = m.delivery(&owner, first.clone(), last.clone(), 1, AT, 1024)?;
    let other = useful_delivery::approved(
        &m.f,
        "another authentic requested event, never imported",
        &[7; 1024],
        &first,
        &last,
        1,
        AT,
    )?;
    let alternate = useful_delivery::import(&m.f, &owner, first, last, other, AT)?;
    let original_wire = serde_json::to_value(&full)?;
    let alternate_wire = serde_json::to_value(&alternate)?;
    let mut owner = m.reopen(owner)?;
    let selected = owner.selection()?;
    let before = (
        image(&m.f.root.join("account"))?,
        image(&m.f.root.join("witness"))?,
    );
    for pointer in [
        "/approved/proof/response/signature",
        "/approved/proof/recipient_signature",
        "/approved/signature",
    ] {
        let mut changed = original_wire.clone();
        let different_signature = alternate_wire.pointer(pointer).unwrap().clone();
        assert_ne!(*changed.pointer(pointer).unwrap(), different_signature);
        *changed.pointer_mut(pointer).unwrap() = different_signature;
        // The alternate signature is correctly encoded and belongs to the
        // same selected role key, but authenticates another genuine event.
        // All current-event claims and the signed receipt remain untouched.
        let changed: VerifiedDeliveryEarningImport = serde_json::from_value(changed)?;
        let changed = VerifiedDeliveryEarningImport::parse_canonical(&changed.canonical_bytes()?)?;
        let error = owner
            .accept_verified_delivery_earning(&changed, AT)
            .unwrap_err();
        // The public owner masks the internal role-specific reason. Exact
        // single-signature substitution, unchanged durable files and the final
        // untouched positive control define the exercised public boundary.
        assert_shared_account_denial(&error);
        assert_eq!(owner.selection()?, selected);
        assert_eq!(owner.mixed_status(AT)?.available, PoolAmounts::default());
        assert_eq!(owner.view(AT)?.receipts, 0);
        assert_eq!(
            before,
            (
                image(&m.f.root.join("account"))?,
                image(&m.f.root.join("witness"))?
            )
        );
    }
    // Untouched positive control reaches the genuine issuer receipt/import
    // after all three refusals, proving the original owner is still usable.
    assert!(matches!(
        owner.accept_verified_delivery_earning(&full, AT)?,
        AcceptOutcome::Credited { amount: 1, .. }
    ));
    assert_eq!(owner.mixed_status(AT)?.available.earned, 1);
    assert_eq!(owner.mixed_status(AT)?.earned_fractional_resource_time, 24);
    assert_eq!(owner.view(AT)?.receipts, 1);
    Ok(())
}
