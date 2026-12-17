#![cfg(unix)]
//! Synthetic creator-selected prices and quantities; no jobs are executed.
use anyhow::Result;
use kairos_rails::{
    peer_governance::{Digest, PublicKey},
    peer_remote_work::WorkScope,
    peer_service_job::{JobBinding, ServiceProposal, ServiceQuote},
    peer_service_time::{
        ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
        ServiceResourceTime, ServiceTariff, SignedServicePolicy, VerifiedServicePolicy,
    },
    peer_turns::{
        Ledger, Limits, Policy, Receipt, ReceiptClaims, Resources, Scope, ServicePin,
        MAX_LEDGER_BYTES,
    },
};
use p256::ecdsa::SigningKey;
use std::{fs, os::unix::fs::OpenOptionsExt, path::PathBuf};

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
        let temp = tempfile::tempdir()?;
        let signed = SignedServicePolicy::issue(claims(nocharge), &key(94))?;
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

#[test]
fn real_writer_quote_binds_actual_account_policy_cipher_and_computed_time_price() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let before = fixture.bytes()?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    assert_eq!(quote.claims.maximum_turns, 2);
    assert_eq!(quote.claims.account_scope, fixture.scope.id()?);
    assert_eq!(&quote.claims.service_policy, fixture.policy.id());
    assert_eq!(quote.claims.ledger_fingerprint, Digest::hash(&before));
    assert_eq!(quote.claims.quoted_at_ms, AT);
    assert_eq!(
        quote.claims.window_start_ms,
        fixture.scope.policy.window_start(AT)?
    );
    assert_eq!(
        ServiceQuote::parse_canonical(&quote.canonical_bytes()?)?,
        quote
    );
    assert_eq!(fixture.bytes()?, before);
    assert_eq!(ledger.view(AT)?.balance, 3);
    Ok(())
}

#[test]
fn repeated_quotes_are_stable_and_polling_never_debits_or_consumes_entries() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let bytes = fixture.bytes()?;
    let first = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    for _ in 0..4 {
        assert_eq!(
            ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?,
            first
        );
    }
    let later = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT + 1)?;
    assert_ne!(later.quote_id, first.quote_id);
    assert_eq!(
        later.claims.retained_revision,
        first.claims.retained_revision
    );
    assert_eq!(
        later.claims.ledger_fingerprint,
        first.claims.ledger_fingerprint
    );
    assert_eq!(fixture.bytes()?, bytes);
    let view = ledger.view(AT + 1)?;
    assert_eq!(
        (view.balance, view.spends, view.receipts, view.refunds),
        (3, 0, 0, 0)
    );
    Ok(())
}

#[test]
fn configured_entirely_nocharge_policy_quotes_zero_without_available_turns() -> Result<()> {
    let fixture = Fixture::new(true)?;
    let ledger = fixture.create()?;
    let before = fixture.bytes()?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    assert_eq!(quote.claims.maximum_turns, 0);
    assert_eq!(ledger.view(AT)?.balance, 0);
    assert_eq!(fixture.bytes()?, before);
    Ok(())
}

#[test]
fn authentic_available_balance_rejects_an_unfunded_hold_without_mutation() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    let before = fixture.bytes()?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    ledger.claim_charis(AT)?;
    ledger.spend(&digest("manual spend"), 2, AT + 1)?;
    let before = fixture.bytes()?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT + 1)?, AT + 1)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    let mut small = fixture.proposal(AT + 1)?;
    small.maximum_resources = resources(1);
    assert_eq!(
        ledger
            .quote_service_reservation(&small, AT + 1)?
            .claims
            .maximum_turns,
        1
    );
    assert_eq!(ledger.view(AT + 1)?.balance, 1);
    Ok(())
}

#[test]
fn logical_prefix_advances_on_real_entries_and_reconstructs_identically_after_reopen() -> Result<()>
{
    let fixture = Fixture::new(true)?;
    let mut ledger = fixture.create()?;
    let initial = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    ledger.claim_charis(AT)?;
    let credited = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    assert_ne!(
        initial.claims.retained_revision,
        credited.claims.retained_revision
    );
    ledger.spend(&digest("manual prefix spend"), 1, AT + 1)?;
    let spent = ledger.quote_service_reservation(&fixture.proposal(AT + 1)?, AT + 1)?;
    assert_ne!(
        credited.claims.retained_revision,
        spent.claims.retained_revision
    );
    ledger.refund(&digest("manual prefix spend"), AT + 2)?;
    let refunded = ledger.quote_service_reservation(&fixture.proposal(AT + 2)?, AT + 2)?;
    assert_ne!(
        spent.claims.retained_revision,
        refunded.claims.retained_revision
    );
    let bytes = fixture.bytes()?;
    drop(ledger);
    let reopened = fixture.open()?;
    assert_eq!(
        reopened.quote_service_reservation(&fixture.proposal(AT + 2)?, AT + 2)?,
        refunded
    );
    assert_eq!(fixture.bytes()?, bytes);
    Ok(())
}

#[test]
fn time_varying_view_revision_and_window_projection_do_not_change_entry_prefix() -> Result<()> {
    let fixture = Fixture::new(true)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let initial = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    let initial_view = ledger.view(AT)?;
    let end = fixture.scope.policy.window_end(AT)?;
    let later = ledger.quote_service_reservation(&fixture.proposal(end)?, end)?;
    let later_view = ledger.view(end)?;
    assert_ne!(initial_view.revision, later_view.revision);
    assert_eq!(
        initial.claims.retained_revision,
        later.claims.retained_revision
    );
    assert_ne!(initial.quote_id, later.quote_id);
    assert_eq!(later_view.balance, 0);
    Ok(())
}

#[test]
fn legacy_receipt_job_is_not_fabricated_as_new_specialized_service_history() -> Result<()> {
    let fixture = Fixture::new(false)?;
    let mut ledger = fixture.create()?;
    let proposal = fixture.proposal(AT)?;
    let receipt = Receipt::issue(
        ReceiptClaims {
            room: fixture.scope.room.clone(),
            member: fixture.scope.member.clone(),
            window_start_ms: fixture.scope.policy.window_start(AT)?,
            issued_at_ms: AT,
            job: proposal.job.job.clone(),
            approved_release: proposal.job.approved_release.clone(),
            resources: Resources::default(),
            amount: 3,
        },
        &key(94),
    )?;
    ledger.accept(&receipt, AT)?;
    let quote = ledger.quote_service_reservation(&proposal, AT)?;
    assert_eq!(quote.claims.maximum_turns, 2);
    assert_eq!(ledger.view(AT)?.receipts, 1);
    assert_eq!(ledger.view(AT)?.balance, 3);
    Ok(())
}

#[test]
fn configured_kind_component_duration_and_original_bucket_caps_fail_closed() -> Result<()> {
    let fixture = Fixture::new(true)?;
    let ledger = fixture.create()?;
    let before = fixture.bytes()?;
    for change in 0..5 {
        let mut proposal = fixture.proposal(AT)?;
        match change {
            0 => proposal.job.kind = ServiceKind::VocabularyTrain,
            1 => proposal.maximum_resources.cpu_micros = 1,
            2 => proposal.maximum_resources.elapsed_micros = 1_000_001,
            3 => proposal.expires_at_ms = AT + 1,
            4 => proposal.expires_at_ms = AT + 1001,
            _ => unreachable!(),
        }
        assert!(ledger.quote_service_reservation(&proposal, AT).is_err());
        assert_eq!(fixture.bytes()?, before);
    }
    let end = fixture.scope.policy.window_end(AT)?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(end - 1)?, end - 1)
        .is_err());
    let mut last = fixture.proposal(end - 1)?;
    last.maximum_resources.elapsed_micros = 1000;
    last.expires_at_ms = end;
    assert!(ledger.quote_service_reservation(&last, end - 1).is_ok());
    Ok(())
}

#[test]
fn changed_missing_and_unexpected_private_files_refuse_quotes_before_exposure() -> Result<()> {
    let fixture = Fixture::new(true)?;
    let ledger = fixture.create()?;
    let record = fixture.directory.join("ledger.bin");
    let original = fixture.bytes()?;
    let mut changed = original.clone();
    *changed.last_mut().unwrap() ^= 1;
    fs::write(&record, changed)?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_err());
    fs::write(&record, &original)?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_ok());
    fs::remove_file(&record)?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_err());
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&record)?;
    std::io::Write::write_all(&mut file, &original)?;
    let extra = fixture.directory.join("unexpected");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&extra)?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_err());
    fs::remove_file(extra)?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_ok());
    Ok(())
}

#[test]
fn same_cipher_record_replacement_retains_documented_local_guard_limit() -> Result<()> {
    let fixture = Fixture::new(true)?;
    let ledger = fixture.create()?;
    let quote = ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?;
    let bytes = fixture.bytes()?;
    let record = fixture.directory.join("ledger.bin");
    fs::remove_file(&record)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(record)?;
    std::io::Write::write_all(&mut file, &bytes)?;
    assert_eq!(
        ledger.quote_service_reservation(&fixture.proposal(AT)?, AT)?,
        quote
    );
    Ok(())
}

#[test]
fn two_future_entry_slots_are_required_without_claiming_a_current_reservation() -> Result<()> {
    let fixture = Fixture::new(true)?;
    let mut ledger = fixture.create_limits(Limits::new(MAX_LEDGER_BYTES, 2)?)?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_ok());
    ledger.claim_charis(AT)?;
    let before = fixture.bytes()?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    // No active hold exists: the ordinary remaining legacy entry still works.
    ledger.spend(&digest("last ordinary slot"), 1, AT)?;
    assert_eq!(ledger.view(AT)?.balance, 2);
    Ok(())
}

#[test]
fn current_writer_byte_cap_refuses_a_quote_and_does_not_poison_healthy_owner() -> Result<()> {
    let fixture = Fixture::new(true)?;
    let mut ledger = fixture.create()?;
    let bytes = fixture.bytes()?;
    ledger.set_write_byte_limit(bytes.len() as u64 - 1)?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_err());
    assert_eq!(fixture.bytes()?, bytes);
    assert_eq!(ledger.view(AT)?.balance, 0);
    ledger.set_write_byte_limit(MAX_LEDGER_BYTES)?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_ok());
    assert_eq!(fixture.bytes()?, bytes);
    Ok(())
}

#[test]
fn absent_service_configuration_cannot_become_a_writer_owned_quote() -> Result<()> {
    let fixture = Fixture::new(true)?;
    let mut scope = fixture.scope.clone();
    scope.policy.service = None;
    let ledger = Ledger::create(&fixture.directory, &PRIVATE, &scope)?;
    let bytes = fixture.bytes()?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_err());
    assert_eq!(fixture.bytes()?, bytes);
    assert_eq!(ledger.view(AT)?.balance, 0);
    Ok(())
}

#[test]
fn retained_entry_time_regression_refuses_quote_without_rewriting() -> Result<()> {
    let fixture = Fixture::new(true)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT + 10)?;
    let before = fixture.bytes()?;
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT)?, AT)
        .is_err());
    assert_eq!(fixture.bytes()?, before);
    assert!(ledger
        .quote_service_reservation(&fixture.proposal(AT + 10)?, AT + 10)
        .is_ok());
    Ok(())
}
