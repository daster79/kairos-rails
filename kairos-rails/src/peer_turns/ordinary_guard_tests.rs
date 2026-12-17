//! Fault probes call the actual public Ledger methods. The one-shot hook exists
//! only in Unix library-test builds and mutates only each test's own ciphertext.
use super::*;
use std::{cell::RefCell, rc::Rc};

type BoundaryHook = Box<dyn FnOnce(&Ledger)>;
thread_local! {
    static RESULT_BOUNDARY: RefCell<Option<BoundaryHook>> = const { RefCell::new(None) };
}

pub(super) fn at_result_boundary(ledger: &Ledger) {
    let hook = RESULT_BOUNDARY.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook(ledger);
    }
}
struct BoundaryGuard;
impl Drop for BoundaryGuard {
    fn drop(&mut self) {
        RESULT_BOUNDARY.with(|slot| {
            let _ = slot.borrow_mut().take();
        });
    }
}
type SavedCipher = Rc<RefCell<Option<Vec<u8>>>>;
fn corrupt_at_result() -> (BoundaryGuard, SavedCipher) {
    let saved = Rc::new(RefCell::new(None));
    let copy = Rc::clone(&saved);
    RESULT_BOUNDARY.with(|slot| {
        let mut slot = slot.borrow_mut();
        assert!(slot.is_none());
        *slot = Some(Box::new(move |ledger| {
            let path = ledger.directory.join(RECORD);
            let original = fs::read(&path).unwrap();
            let mut corrupt = original.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            *copy.borrow_mut() = Some(original);
            fs::write(path, corrupt).unwrap();
        }));
    });
    (BoundaryGuard, saved)
}
fn restore(ledger: &Ledger, saved: &SavedCipher) -> Result<()> {
    let saved = saved.borrow();
    let original = saved
        .as_ref()
        .context("Public call must reach result boundary")?;
    fs::write(ledger.directory.join(RECORD), original)?;
    Ok(())
}
const PRIVATE: [u8; 32] = [0x89; 32];
fn fixture(earning: bool) -> Result<(tempfile::TempDir, Ledger, SigningKey)> {
    let temporary = tempfile::tempdir()?;
    let issuer = SigningKey::from_slice(&[86; 32])?;
    let member = SigningKey::from_slice(&[87; 32])?;
    let mut policy = Policy::new(7, 3)?;
    if earning {
        policy.earning = Some(crate::peer_chronos::Rates {
            version: 1,
            weights: crate::peer_chronos::ResourceTime {
                sharing_ms: 1,
                ..Default::default()
            },
            max_resources: crate::peer_chronos::ResourceTime {
                sharing_ms: 1000,
                ..Default::default()
            },
            resource_time_per_turn: 100,
            max_credit_per_receipt: 10,
            max_credit_per_window: 100,
        });
    }
    let scope = Scope {
        room: "synthetic_ordinary_account_guard".into(),
        member: PublicKey::from_signing_key(&member),
        issuer: PublicKey::from_signing_key(&issuer),
        policy,
    };
    let ledger = Ledger::create(&temporary.path().join("account"), &PRIVATE, &scope)?;
    Ok((temporary, ledger, issuer))
}
fn receipt(ledger: &Ledger, issuer: &SigningKey) -> Result<Receipt> {
    Receipt::issue(
        ReceiptClaims {
            room: ledger.room().into(),
            member: ledger.member().clone(),
            window_start_ms: 0,
            issued_at_ms: 1000,
            job: Digest::hash(b"synthetic guarded receipt job"),
            approved_release: Digest::hash(b"synthetic approved receipt release"),
            resources: Resources::default(),
            amount: 2,
        },
        issuer,
    )
}
fn claims(ledger: &Ledger) -> Result<TimeReceiptClaims> {
    Ok(TimeReceiptClaims {
        room: ledger.room().into(),
        member: ledger.member().clone(),
        issued_at_ms: 1000,
        job: Digest::hash(b"synthetic guarded sharing job"),
        approved_release: Digest::hash(b"synthetic guarded sharing release"),
        contribution: Contribution {
            rates: ledger.policy().earning.as_ref().unwrap().id()?,
            interval: crate::peer_chronos::Interval {
                sequence: 1,
                start_ms: 100,
                end_ms: 350,
            },
            resources: crate::peer_chronos::ResourceTime {
                sharing_ms: 250,
                ..Default::default()
            },
            carry_in: 0,
        },
    })
}
fn assert_mutation_poisoned(ledger: &mut Ledger, saved: &SavedCipher) -> Result<()> {
    assert!(ledger.failed);
    restore(ledger, saved)?;
    assert!(ledger.view(1000).is_err());
    assert!(ledger
        .spend(
            &Digest::hash(b"attempt after observed guard failure"),
            1,
            1000
        )
        .is_err());
    Ok(())
}

#[test]
fn ordinary_guard_actual_duplicate_receipt_rechecks_cipher_and_stays_poisoned_after_restore(
) -> Result<()> {
    let (_temporary, mut ledger, issuer) = fixture(false)?;
    let receipt = receipt(&ledger, &issuer)?;
    ledger.accept(&receipt, 1000)?;
    let before = ledger.record.entries.len();
    let (_hook, saved) = corrupt_at_result();
    let error = ledger.accept(&receipt, 1000).unwrap_err();
    assert!(error.to_string().contains("Local ledger bytes changed"));
    assert_eq!(ledger.record.entries.len(), before);
    assert_mutation_poisoned(&mut ledger, &saved)
}

#[test]
fn ordinary_guard_actual_denied_receipt_checks_postguard_and_preserves_original_error_chain(
) -> Result<()> {
    let (_temporary, mut ledger, issuer) = fixture(false)?;
    let mut receipt = receipt(&ledger, &issuer)?;
    receipt.room = "wrong_synthetic_account_room".into();
    let (_hook, saved) = corrupt_at_result();
    let error = ledger.accept(&receipt, 1000).unwrap_err();
    let chain = format!("{error:#}");
    assert!(chain.contains("Local ledger bytes changed"));
    assert!(chain.contains("Receipt issuer/member/room/version does not match pinned scope"));
    assert!(ledger.record.entries.is_empty());
    assert_mutation_poisoned(&mut ledger, &saved)
}

#[test]
fn ordinary_guard_actual_duplicate_and_denied_spend_both_recheck_and_poison() -> Result<()> {
    for amount in [2, 3] {
        let (_temporary, mut ledger, _) = fixture(false)?;
        ledger.claim_charis(1000)?;
        let operation = Digest::hash(b"synthetic guarded spend");
        ledger.spend(&operation, 2, 1000)?;
        let before = ledger.record.entries.len();
        let (_hook, saved) = corrupt_at_result();
        let error = ledger.spend(&operation, amount, 1000).unwrap_err();
        assert!(error.to_string().contains("Local ledger bytes changed"));
        if amount == 3 {
            assert!(format!("{error:#}").contains("Spend operation amount changed"));
        }
        assert_eq!(ledger.record.entries.len(), before);
        assert_mutation_poisoned(&mut ledger, &saved)?;
    }
    Ok(())
}

#[test]
fn ordinary_guard_actual_duplicate_and_unknown_refund_both_recheck_and_poison() -> Result<()> {
    for known in [true, false] {
        let (_temporary, mut ledger, _) = fixture(false)?;
        ledger.claim_charis(1000)?;
        let operation = Digest::hash(b"synthetic guarded refund");
        ledger.spend(&operation, 2, 1000)?;
        ledger.refund(&operation, 1000)?;
        let operation = if known {
            operation
        } else {
            Digest::hash(b"unknown synthetic refund")
        };
        let before = ledger.record.entries.len();
        let (_hook, saved) = corrupt_at_result();
        let error = ledger.refund(&operation, 1000).unwrap_err();
        assert!(error.to_string().contains("Local ledger bytes changed"));
        if !known {
            assert!(format!("{error:#}").contains("Unknown spend operation"));
        }
        assert_eq!(ledger.record.entries.len(), before);
        assert_mutation_poisoned(&mut ledger, &saved)?;
    }
    Ok(())
}

#[test]
fn ordinary_guard_actual_committed_spend_withholds_success_and_reopen_preserves_physical_debit(
) -> Result<()> {
    let (temporary, mut ledger, _) = fixture(false)?;
    ledger.claim_charis(1000)?;
    let scope = ledger.record.scope.clone();
    let operation = Digest::hash(b"synthetic physically committed guarded spend");
    let (_hook, saved) = corrupt_at_result();
    assert!(ledger.spend(&operation, 1, 1000).is_err());
    assert_eq!(ledger.record.entries.len(), 2);
    assert_mutation_poisoned(&mut ledger, &saved)?;
    drop(ledger);
    let mut reopened = Ledger::open(&temporary.path().join("account"), &PRIVATE, &scope)?;
    assert_eq!(reopened.view(1000)?.balance, 6);
    assert_eq!(
        reopened.spend(&operation, 1, 1000)?,
        SpendOutcome::Duplicate { refunded: false }
    );
    assert_eq!(reopened.record.entries.len(), 2);
    Ok(())
}

#[test]
fn ordinary_guard_actual_successful_time_quote_withholds_changed_cipher_without_inventing_read_poison(
) -> Result<()> {
    let (_temporary, ledger, _) = fixture(true)?;
    let claims = claims(&ledger)?;
    let before = fs::read(ledger.directory.join(RECORD))?;
    let (_hook, saved) = corrupt_at_result();
    let error = ledger.quote(&claims, 1000).unwrap_err();
    assert!(error.to_string().contains("Local ledger bytes changed"));
    assert!(!ledger.failed);
    assert!(ledger.record.entries.is_empty());
    restore(&ledger, &saved)?;
    let quote = ledger.quote(&claims, 1000)?;
    assert_eq!(quote.amount, 2);
    assert_eq!(quote.carry_out, 50);
    assert_eq!(fs::read(ledger.directory.join(RECORD))?, before);
    Ok(())
}

#[test]
fn ordinary_guard_actual_denied_time_quote_still_checks_cipher_before_releasing_error() -> Result<()>
{
    let (_temporary, ledger, _) = fixture(true)?;
    let mut claims = claims(&ledger)?;
    claims.contribution.interval.sequence = 2;
    let (_hook, saved) = corrupt_at_result();
    let error = ledger.quote(&claims, 1000).unwrap_err();
    assert!(error.to_string().contains("Local ledger bytes changed"));
    assert!(!ledger.failed);
    restore(&ledger, &saved)?;
    assert_eq!(
        ledger.quote(&claims, 1000).unwrap_err().to_string(),
        "Chronos sequence is not the next retained sequence"
    );
    assert!(ledger.record.entries.is_empty());
    Ok(())
}

#[test]
fn ordinary_guard_unchanged_public_results_keep_idempotency_expiry_rates_and_signed_bytes(
) -> Result<()> {
    let (_temporary, mut ledger, issuer) = fixture(false)?;
    let receipt = receipt(&ledger, &issuer)?;
    let signed = serde_json::to_vec(&receipt)?;
    ledger.accept(&receipt, 1000)?;
    assert!(matches!(
        ledger.accept(&receipt, 1000)?,
        AcceptOutcome::Duplicate { .. }
    ));
    let operation = Digest::hash(b"unchanged guarded manual spend");
    ledger.spend(&operation, 1, 1000)?;
    assert_eq!(
        ledger.spend(&operation, 1, 1000)?,
        SpendOutcome::Duplicate { refunded: false }
    );
    assert_eq!(
        ledger.spend(&operation, 2, 1000).unwrap_err().to_string(),
        "Spend operation amount changed"
    );
    assert_eq!(
        ledger.refund(&operation, 1000)?,
        RefundOutcome::Refunded { amount: 1 }
    );
    assert_eq!(ledger.refund(&operation, 1000)?, RefundOutcome::Duplicate);
    assert_eq!(ledger.view(1000)?.balance, 2);
    let expiry = ledger.policy().window_end(1000)?;
    assert_eq!(ledger.view(expiry)?.balance, 0);
    assert_eq!(serde_json::to_vec(&receipt)?, signed);
    assert!(!ledger.failed);
    let (_temporary, ledger, _) = fixture(true)?;
    let original = fs::read(ledger.directory.join(RECORD))?;
    let policy = ledger.policy().clone();
    let claims = claims(&ledger)?;
    assert_eq!(ledger.quote(&claims, 1000)?, ledger.quote(&claims, 1000)?);
    assert_eq!(ledger.policy(), &policy);
    assert_eq!(fs::read(ledger.directory.join(RECORD))?, original);
    Ok(())
}

#[test]
fn ordinary_guard_prepared_sharing_withholds_success_after_actual_cipher_change() -> Result<()> {
    let (_temporary, ledger, _) = fixture(true)?;
    let request = SharingQuoteInput {
        issued_at_ms: 1000,
        job: Digest::hash(b"synthetic guarded prepared sharing"),
        approved_release: Digest::hash(b"synthetic prepared sharing release"),
        start_ms: 100,
        end_ms: 350,
        resources: crate::peer_chronos::ResourceTime {
            sharing_ms: 250,
            ..Default::default()
        },
    };
    let original = fs::read(ledger.directory.join(RECORD))?;
    let (_hook, saved) = corrupt_at_result();
    let error = ledger.prepare_sharing_quote(&request, 1000).unwrap_err();
    assert!(error.to_string().contains("Local ledger bytes changed"));
    assert!(!ledger.failed);
    restore(&ledger, &saved)?;
    assert_eq!(
        ledger.prepare_sharing_quote(&request, 1000)?.quote.amount,
        2
    );
    assert!(ledger.record.entries.is_empty());
    assert_eq!(fs::read(ledger.directory.join(RECORD))?, original);
    Ok(())
}
#[test]
fn ordinary_guard_denied_prepared_sharing_still_checks_actual_cipher() -> Result<()> {
    let (_temporary, ledger, _) = fixture(false)?;
    let request = SharingQuoteInput {
        issued_at_ms: 1000,
        job: Digest::hash(b"synthetic denied prepared sharing"),
        approved_release: Digest::hash(b"synthetic prepared sharing release"),
        start_ms: 100,
        end_ms: 350,
        resources: crate::peer_chronos::ResourceTime {
            sharing_ms: 250,
            ..Default::default()
        },
    };
    let (_hook, saved) = corrupt_at_result();
    let error = ledger.prepare_sharing_quote(&request, 1000).unwrap_err();
    assert!(error.to_string().contains("Local ledger bytes changed"));
    assert!(!ledger.failed);
    restore(&ledger, &saved)?;
    assert_eq!(
        ledger
            .prepare_sharing_quote(&request, 1000)
            .unwrap_err()
            .to_string(),
        "No configured earning rates"
    );
    assert!(ledger.record.entries.is_empty());
    Ok(())
}
