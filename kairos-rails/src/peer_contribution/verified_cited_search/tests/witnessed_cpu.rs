//! Synthetic CPU facts exercise actual retained ordinary-account/witness I/O.
//! Private helper positives do not inject completion into a real WorkManager.
use super::*;
use crate::{
    peer_service_time::{
        ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
        ServiceResourceTime, ServiceTariff, SignedServicePolicy, VerifiedServicePolicy,
    },
    peer_turns::{
        AcceptOutcome, CharisApproval, MixedPin, Receipt, ServicePin, SharedAccountUnavailable,
    },
};
use std::{fs, os::unix::fs::MetadataExt, path::Path};

const PRIVATE: [u8; 32] = [0x9A; 32];
const PASSWORD: &str = "synthetic verified CPU witness passphrase";

struct Fixture {
    root: tempfile::TempDir,
    input: TaskInput,
    criterion: CitedSearchCriterion,
    verified: VerifiedCurrentCitedSearch,
    scope: Scope,
    acceptance: SignedSampledCpuAcceptance,
    issuer: SigningKey,
    service: VerifiedServicePolicy,
}
impl Fixture {
    fn new() -> Result<Self> {
        let (input, criterion, verified, mut scope, mut claims, issuer) = cpu_contract()?;
        scope.policy.charis_approval = Some(CharisApproval {
            eligibility_policy: Digest::hash(b"synthetic verified CPU Charis policy"),
        });
        let resources = |elapsed_micros| ServiceResourceTime {
            elapsed_micros,
            cpu_micros: 0,
            ram_mib_micros: 0,
            transferred_bytes: 0,
        };
        let signed = SignedServicePolicy::issue(
            ServicePolicyClaims {
                version: 1,
                room: scope.room.clone(),
                issuer: scope.issuer.clone(),
                tariffs: vec![ServiceTariff {
                    kind: ServiceKind::CitedSearch,
                    weights: resources(1),
                    weighted_resource_time_per_turn: 1000,
                    max_resources: resources(1_000_000),
                    max_turns_per_job: 1000,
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
        let service = signed.verify(&scope.room, &scope.issuer, &signed.claims.id()?)?;
        scope.policy.service = Some(ServicePin {
            policy_id: service.id().clone(),
        });
        claims.useful.account_scope = scope.id()?;
        let acceptance = sign_verified_cpu(&verified, claims, &scope, &issuer)?;
        Ok(Self {
            root: tempfile::tempdir()?,
            input,
            criterion,
            verified,
            scope,
            acceptance,
            issuer,
            service,
        })
    }
    fn create(&self) -> Result<SharedAccountOwner> {
        SharedAccountOwner::create(
            &self.root.path().join("account"),
            &PRIVATE,
            &self.scope,
            &self.service,
            &self.root.path().join("witness"),
            PASSWORD,
        )
    }
    fn quote(&self, owner: &SharedAccountOwner) -> Result<PreparedVerifiedSearchCpuQuote> {
        // This is the explicitly synthetic positive contract. The public
        // entry point below always observes a real, empty supervisor instead.
        owner.with_worker_ledger(|ledger| {
            prepare_verified_cpu_quote(ledger, &self.scope, &self.verified, &self.acceptance, 1175)
        })
    }
}

type Image = Vec<(std::ffi::OsString, Vec<u8>, u64, u64, u32)>;
fn image(path: &Path) -> Result<Image> {
    let mut rows = fs::read_dir(path)?
        .map(|entry| {
            let entry = entry?;
            let metadata = entry.metadata()?;
            Ok((
                entry.file_name(),
                fs::read(entry.path())?,
                metadata.dev(),
                metadata.ino(),
                metadata.mode(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(rows)
}
fn durable(f: &Fixture) -> Result<(Image, Image)> {
    Ok((
        image(&f.root.path().join("account"))?,
        image(&f.root.path().join("witness"))?,
    ))
}
fn unavailable(error: anyhow::Error) {
    assert!(error.downcast_ref::<SharedAccountUnavailable>().is_some());
    assert_eq!(error.chain().count(), 1);
}

#[test]
fn witnessed_verified_cpu_synthetic_quote_preserves_actual_witness_and_retained_fraction_on_reopen(
) -> Result<()> {
    let f = Fixture::new()?;
    let mut owner = f.create()?;
    let before = durable(&f)?;
    let selected = owner.selection()?;
    let quote = f.quote(&owner)?;
    assert_eq!((quote.quote.amount, quote.quote.carry_out), (1, 93));
    assert!(quote.unsigned && !quote.rewards_issued && !quote.execution_permission);
    assert_eq!(owner.selection()?, selected);
    assert_eq!(durable(&f)?, before);
    let receipt = Receipt::issue_time(quote.claims, &f.scope.policy, &f.issuer)?;
    assert!(matches!(
        owner.accept(&receipt, 1175)?,
        AcceptOutcome::Credited { amount: 1, .. }
    ));
    let selected = owner.selection()?;
    assert_eq!(selected.head.entries, 1);
    let retained = durable(&f)?;
    drop(owner);
    let mut reopened = SharedAccountOwner::open(
        &f.root.path().join("account"),
        &PRIVATE,
        &f.scope,
        &f.root.path().join("witness"),
        PASSWORD,
        &selected,
    )?;
    unavailable(f.quote(&reopened).unwrap_err());
    assert!(matches!(
        reopened.accept(&receipt, 1175)?,
        AcceptOutcome::Duplicate { .. }
    ));
    let (next, mut claims, _) = next_cpu_contract(b"synthetic witnessed second CPU job", 2, 1175)?;
    claims.useful.account_scope = f.scope.id()?;
    let acceptance = sign_verified_cpu(&next, claims, &f.scope, &f.issuer)?;
    let quote = reopened.with_worker_ledger(|ledger| {
        prepare_verified_cpu_quote(ledger, &f.scope, &next, &acceptance, 1350)
    })?;
    assert_eq!(quote.claims.contribution.carry_in, 93);
    assert_eq!((quote.quote.amount, quote.quote.carry_out), (2, 86));
    assert_eq!(reopened.selection()?, selected);
    assert_eq!(durable(&f)?, retained);
    assert_eq!(reopened.view(1350)?.balance, 1);
    Ok(())
}

#[test]
fn witnessed_verified_cpu_public_quote_keeps_real_empty_manager_without_authority() -> Result<()> {
    let f = Fixture::new()?;
    let owner = f.create()?;
    let manager = WorkManager::new()?;
    let before = durable(&f)?;
    let selected = owner.selection()?;
    let view = manager.view()?;
    assert!(owner
        .prepare_verified_cited_search_cpu_quote(
            &manager,
            &f.input,
            &f.criterion,
            &f.acceptance,
            1175,
        )?
        .is_none());
    assert_eq!(manager.view()?, view);
    assert!(!manager.child_active()?);
    assert_eq!(owner.selection()?, selected);
    assert_eq!(owner.view(1175)?.balance, 0);
    assert_eq!(durable(&f)?, before);
    Ok(())
}

#[test]
fn witnessed_verified_cpu_public_quote_refuses_changed_account_or_witness_and_stays_poisoned(
) -> Result<()> {
    for witness in [false, true] {
        let f = Fixture::new()?;
        let owner = f.create()?;
        let selected = owner.selection()?;
        let manager = WorkManager::new()?;
        let path = if witness {
            f.root.path().join("witness/0000000000000000.witness")
        } else {
            f.root.path().join("account/ledger.bin")
        };
        let original = fs::read(&path)?;
        let mut changed = original.clone();
        *changed
            .last_mut()
            .context("Original retained record empty")? ^= 1;
        fs::write(&path, changed)?;
        let damaged = durable(&f)?;
        unavailable(
            owner
                .prepare_verified_cited_search_cpu_quote(
                    &manager,
                    &f.input,
                    &f.criterion,
                    &f.acceptance,
                    1175,
                )
                .unwrap_err(),
        );
        assert_eq!(durable(&f)?, damaged);
        fs::write(&path, original)?;
        let restored = durable(&f)?;
        unavailable(
            owner
                .prepare_verified_cited_search_cpu_quote(
                    &manager,
                    &f.input,
                    &f.criterion,
                    &f.acceptance,
                    1175,
                )
                .unwrap_err(),
        );
        assert_eq!(durable(&f)?, restored);
        drop(owner);
        // Explicitly reopening both intact stores at the previously retained
        // selection creates a new owner; restoring bytes did not revive old one.
        let reopened = SharedAccountOwner::open(
            &f.root.path().join("account"),
            &PRIVATE,
            &f.scope,
            &f.root.path().join("witness"),
            PASSWORD,
            &selected,
        )?;
        assert!(reopened
            .prepare_verified_cited_search_cpu_quote(
                &manager,
                &f.input,
                &f.criterion,
                &f.acceptance,
                1175,
            )?
            .is_none());
        assert_eq!(reopened.selection()?, selected);
        assert_eq!(durable(&f)?, restored);
    }
    Ok(())
}

#[test]
fn witnessed_verified_cpu_refuses_unimportable_mixed_selection_without_rewriting_policy(
) -> Result<()> {
    let mut f = Fixture::new()?;
    // An explicit mixed pin alone cannot broaden the existing delivery-only
    // contract to CPU rates. This intentionally un-enrolled selection is not a
    // verified mixed policy or positive mixed earning/settlement fixture.
    f.scope.policy.mixed = Some(MixedPin {
        policy_id: Digest::hash(b"synthetic selected mixed policy pin"),
    });
    let mut claims = f.acceptance.claims.clone();
    claims.useful.account_scope = f.scope.id()?;
    f.acceptance = sign_verified_cpu(&f.verified, claims, &f.scope, &f.issuer)?;
    let owner = f.create()?;
    let before = durable(&f)?;
    let selected = owner.selection()?;
    unavailable(f.quote(&owner).unwrap_err());
    assert_eq!(owner.selection()?, selected);
    assert_eq!(durable(&f)?, before);
    assert_eq!(owner.view(1175)?.balance, 0);
    Ok(())
}
