// Public witnessed facade preparation. Fixture quantities/rates are synthetic.
fn witnessed_preparation_scope(scope: &mut Scope) {
    use crate::peer_chronos::{Rates, ResourceTime};
    scope.policy.earning = Some(Rates {
        version: 1,
        weights: ResourceTime {sharing_ms: 1, ..Default::default()},
        max_resources: ResourceTime {sharing_ms: 1000, ..Default::default()},
        resource_time_per_turn: 100,
        max_credit_per_receipt: 10,
        max_credit_per_window: 20,
    });
}
fn witnessed_preparation_input() -> SharingQuoteInput {
    SharingQuoteInput {
        issued_at_ms: 1000,
        job: Digest::hash("synthetic witnessed sharing preparation"),
        approved_release: Digest::hash("synthetic witnessed sharing release"),
        start_ms: 925,
        end_ms: 1000,
        resources: crate::peer_chronos::ResourceTime {sharing_ms: 75, ..Default::default()},
    }
}
#[test]
fn witnessed_preparation_actual_account_is_read_only_then_retains_signed_sequence_fraction() -> Result<()> {
    let (temporary, mut scope, installed, issuer, _) = fixture()?;
    witnessed_preparation_scope(&mut scope);
    let mut owned = owner(&temporary, &scope, &installed)?;
    let selected = owned.selection()?;
    let account = temporary.path().join("account").join(RECORD);
    let witness = temporary.path().join("independent-witness").join(witness_name(0));
    let original_account = fs::read(&account)?;
    let original_witness = fs::read(&witness)?;
    let request = witnessed_preparation_input();
    let prepared = owned.prepare_sharing_quote(&request, 1000)?;
    assert!(prepared.unsigned);
    assert_eq!(prepared.evidence_source, "caller_declared");
    assert!(!prepared.rewards_issued && !prepared.execution_permission && !prepared.global_consensus);
    assert_eq!((prepared.claims.contribution.interval.sequence, prepared.claims.contribution.carry_in), (1, 0));
    assert_eq!((prepared.quote.amount, prepared.quote.carry_out), (0, 75));
    assert_eq!(owned.prepare_sharing_quote(&request, 1000)?, prepared);
    assert_eq!(owned.selection()?, selected);
    assert_eq!(fs::read(&account)?, original_account);
    assert_eq!(fs::read(&witness)?, original_witness);
    let receipt = Receipt::issue_time(prepared.claims, &scope.policy, &issuer)?;
    owned.accept(&receipt, 1000)?;
    let current = owned.selection()?;
    assert_eq!(current.head.entries, 1);
    assert!(!owned.view(1000)?.global_consensus);
    assert_eq!(owned.view(1000)?.balance, 0);
    let next = SharingQuoteInput {
        issued_at_ms: 1025,
        job: Digest::hash("synthetic witnessed next sharing preparation"),
        start_ms: 1000,
        end_ms: 1025,
        resources: crate::peer_chronos::ResourceTime {sharing_ms: 25, ..Default::default()},
        ..request
    };
    let prepared = owned.prepare_sharing_quote(&next, 1025)?;
    assert_eq!((prepared.claims.contribution.interval.sequence, prepared.claims.contribution.carry_in), (2, 75));
    assert_eq!((prepared.quote.amount, prepared.quote.carry_out), (1, 0));
    assert_eq!(owned.selection()?, current);
    let receipt = Receipt::issue_time(prepared.claims, &scope.policy, &issuer)?;
    owned.accept(&receipt, 1025)?;
    assert_eq!(owned.view(1025)?.balance, 1);
    assert_eq!(owned.selection()?.head.entries, 2);
    Ok(())
}
#[test]
fn witnessed_preparation_actual_account_or_witness_corruption_stays_denied_after_restoration() -> Result<()> {
    for account_fault in [false, true] {
        let (temporary, mut scope, installed, _, _) = fixture()?;
        witnessed_preparation_scope(&mut scope);
        let owned = owner(&temporary, &scope, &installed)?;
        let path = if account_fault {
            temporary.path().join("account").join(RECORD)
        } else {
            temporary.path().join("independent-witness").join(witness_name(0))
        };
        let original = fs::read(&path)?;
        let mut corrupt = original.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&path, &corrupt)?;
        assert!(owned.prepare_sharing_quote(&witnessed_preparation_input(), 1000).is_err());
        assert!(owned.failed.get());
        assert_eq!(fs::read(&path)?, corrupt);
        fs::write(&path, &original)?;
        assert!(owned.prepare_sharing_quote(&witnessed_preparation_input(), 1000).is_err());
        assert!(owned.selection().is_err());
        assert_eq!(fs::read(&path)?, original);
    }
    Ok(())
}
#[test]
fn witnessed_preparation_business_denials_do_not_poison_or_change_intact_witness() -> Result<()> {
    for earning in [false, true] {
        let (temporary, mut scope, installed, _, _) = fixture()?;
        if earning { witnessed_preparation_scope(&mut scope); }
        let owned = owner(&temporary, &scope, &installed)?;
        let selected = owned.selection()?;
        let account = temporary.path().join("account").join(RECORD);
        let witness = temporary.path().join("independent-witness").join(witness_name(0));
        let original_account = fs::read(&account)?;
        let original_witness = fs::read(&witness)?;
        let mut request = witnessed_preparation_input();
        if earning {request.resources.cpu_ms = 1;}
        assert!(owned.prepare_sharing_quote(&request, 1000).is_err());
        assert!(!owned.failed.get());
        assert_eq!(owned.selection()?, selected);
        assert_eq!(owned.view(1000)?.balance, 0);
        assert_eq!(fs::read(&account)?, original_account);
        assert_eq!(fs::read(&witness)?, original_witness);
        if earning {
            assert_eq!(owned.prepare_sharing_quote(&witnessed_preparation_input(), 1000)?.quote.carry_out, 75);
            assert_eq!(owned.selection()?, selected);
        }
    }
    Ok(())
}
#[test]
fn witnessed_preparation_partial_account_rollback_cannot_adopt_current_witness_or_reset_sequence() -> Result<()> {
    let (temporary, mut scope, installed, issuer, _) = fixture()?;
    witnessed_preparation_scope(&mut scope);
    let mut owned = owner(&temporary, &scope, &installed)?;
    let account = temporary.path().join("account");
    let witness = temporary.path().join("independent-witness");
    let before = fs::read(account.join(RECORD))?;
    let prepared = owned.prepare_sharing_quote(&witnessed_preparation_input(), 1000)?;
    let receipt = Receipt::issue_time(prepared.claims, &scope.policy, &issuer)?;
    owned.accept(&receipt, 1000)?;
    let selected = owned.selection()?;
    let current = fs::read(account.join(RECORD))?;
    let retained_witness = fs::read(witness.join(witness_name(1)))?;
    fs::write(account.join(RECORD), &before)?;
    assert!(owned.prepare_sharing_quote(&witnessed_preparation_input(), 1000).is_err());
    assert!(owned.failed.get());
    drop(owned);
    assert!(SharedAccountOwner::open(&account, &[0x98; 32], &scope, &witness,
        "explicit synthetic independent witness passphrase", &selected).is_err());
    assert_eq!(fs::read(account.join(RECORD))?, before);
    assert_eq!(fs::read(witness.join(witness_name(1)))?, retained_witness);
    fs::write(account.join(RECORD), current)?;
    let owned = SharedAccountOwner::open(&account, &[0x98; 32], &scope, &witness,
        "explicit synthetic independent witness passphrase", &selected)?;
    let request = SharingQuoteInput {
        issued_at_ms: 1025,
        job: Digest::hash("synthetic witnessed restored next sharing"),
        start_ms: 1000,
        end_ms: 1025,
        resources: crate::peer_chronos::ResourceTime {sharing_ms: 25, ..Default::default()},
        ..witnessed_preparation_input()
    };
    let prepared = owned.prepare_sharing_quote(&request, 1025)?;
    assert_eq!((prepared.claims.contribution.interval.sequence, prepared.claims.contribution.carry_in), (2, 75));
    assert_eq!(owned.selection()?, selected);
    Ok(())
}
