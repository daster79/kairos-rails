#![cfg(unix)]
//! Actual guarded accounts with synthetic explicitly selected issuer/rates.
//! Local client telemetry and test release IDs establish no resource truth or
//! release approval. Every credit still uses separate issuer signing/import.
use anyhow::{ensure, Result};
use kairos_rails::{
    peer_admission,
    peer_chronos::{Interval, Rates, ResourceTime},
    peer_contribution_meter::{
        AcceptedMeterInterval, EligibilityClaims, EligibilitySequence, LocalDelta, LocalSample,
        MeterEarningImport, MeterSelection, PreparedMeterSharingQuote, SignedEligibility,
        MAX_METER_EARNING_BYTES,
    },
    peer_device_binding, peer_epoch_secret,
    peer_governance::{self, Digest, PublicKey, TorrentHash},
    peer_governance_state,
    peer_service_time::{
        ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
        ServiceResourceTime, ServiceTariff, SignedServicePolicy, VerifiedServicePolicy,
    },
    peer_turns::{
        AcceptOutcome, CharisApproval, Ledger, Policy, Receipt, RestedPin, Scope, ServicePin,
        SharedAccountOwner, SharingQuoteInput, TimeReceiptClaims,
    },
};
use p256::ecdsa::SigningKey;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const AT: u64 = 30 * 86_400_000 + 10_000;
const PRIVATE: [u8; 32] = [0xD5; 32];
const PASSWORD: &str = "synthetic meter-account witness passphrase";

#[allow(dead_code)]
#[path = "support/device_binding_fixture.rs"]
mod device_binding_fixture;
#[path = "peer_meter_sharing_account/linked_devices.rs"]
mod linked_devices;
#[path = "peer_meter_sharing_account/mixed.rs"]
mod mixed;
#[path = "peer_meter_sharing_account/useful_delivery.rs"]
mod useful_delivery;

fn digest(value: &str) -> Digest {
    Digest::hash(value)
}

fn witnessed(f: &mut Fixture) -> Result<SharedAccountOwner> {
    let policy = service(&f.scope, &f.issuer)?;
    f.scope.policy.service = Some(ServicePin {
        policy_id: policy.id().clone(),
    });
    SharedAccountOwner::create(
        &f.root.join("account"),
        &PRIVATE,
        &f.scope,
        &policy,
        &f.root.join("witness"),
        PASSWORD,
    )
}

fn declared_import(
    f: &Fixture,
    first: LocalSample,
    last: LocalSample,
    interval: Interval,
    evidence: &str,
    carry: u64,
) -> Result<MeterEarningImport> {
    let useful_evidence = digest(evidence);
    let mut job = b"kairos-meter-useful-evidence-receipt-job-v1\0".to_vec();
    job.extend(serde_json::to_vec(&(f.scope.id()?, &useful_evidence))?);
    let eligibility = SignedEligibility::issue_reviewed(
        EligibilityClaims {
            version: 1,
            account_scope: f.scope.id()?,
            local_delta: LocalDelta::between(&first, &last)?.id()?,
            useful_evidence,
            issued_at_ms: interval.end_ms,
            interval: interval.clone(),
            eligible_served_bytes: 0,
        },
        &MeterSelection::from_scope(&f.scope)?,
        &LocalDelta::between(&first, &last)?,
        &f.issuer,
        interval.end_ms,
    )?;
    let receipt = Receipt::issue_time(
        TimeReceiptClaims {
            room: f.scope.room.clone(),
            member: f.scope.member.clone(),
            issued_at_ms: interval.end_ms,
            job: Digest::hash(job),
            approved_release: digest("explicit receipt release metadata only"),
            contribution: kairos_rails::peer_chronos::Contribution {
                rates: f.scope.policy.earning.as_ref().unwrap().id()?,
                interval: interval.clone(),
                resources: ResourceTime {
                    sharing_ms: interval.end_ms - interval.start_ms,
                    ..Default::default()
                },
                carry_in: carry,
            },
        },
        &f.scope.policy,
        &f.issuer,
    )?;
    Ok(MeterEarningImport {
        version: 1,
        first,
        last,
        eligibility,
        receipt,
    })
}

fn first_import(f: &Fixture) -> Result<MeterEarningImport> {
    declared_import(
        f,
        sample(1, 0)?,
        sample(2, 1750)?,
        Interval {
            sequence: 1,
            start_ms: AT - 750,
            end_ms: AT,
        },
        "durable useful event one",
        0,
    )
}

// Includes retained file identities, so denied input cannot silently rewrite
// otherwise identical encrypted account/witness bytes.
type Image = Vec<(std::ffi::OsString, Vec<u8>, u64, u64, u32)>;
fn image(path: &Path) -> Result<Image> {
    let mut result = fs::read_dir(path)?
        .map(|entry| {
            let entry = entry?;
            let m = entry.metadata()?;
            Ok((
                entry.file_name(),
                fs::read(entry.path())?,
                m.dev(),
                m.ino(),
                m.mode(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    result.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(result)
}

#[test]
fn witnessed_meter_import_reopens_with_fraction_and_interleaved_ordinary_sequence() -> Result<()> {
    let mut f = Fixture::new()?;
    let mut owner = witnessed(&mut f)?;
    let first = first_import(&f)?;
    let before = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    let prepared = owner.prepare_meter_earning_quote(
        &first.first,
        &first.last,
        &first.eligibility,
        &first.receipt.approved_release,
        AT,
    )?;
    assert_eq!(
        prepared.claims.contribution,
        first.receipt.contribution.clone().unwrap()
    );
    assert!(prepared.unsigned && !prepared.rewards_issued && !prepared.execution_permission);
    assert_eq!(
        before,
        (
            image(&f.root.join("account"))?,
            image(&f.root.join("witness"))?
        )
    );
    assert!(matches!(
        owner.accept_meter_earning(&first, AT)?,
        AcceptOutcome::Credited { amount: 0, .. }
    ));
    let selected = owner.selection()?;
    assert_eq!(selected.head.entries, 1);
    drop(owner);
    let mut owner = SharedAccountOwner::open(
        &f.root.join("account"),
        &PRIVATE,
        &f.scope,
        &f.root.join("witness"),
        PASSWORD,
        &selected,
    )?;
    let ordinary = owner.prepare_sharing_quote(
        &SharingQuoteInput {
            issued_at_ms: AT + 125,
            job: digest("interleaved ordinary receipt"),
            approved_release: digest("ordinary release metadata"),
            start_ms: AT,
            end_ms: AT + 125,
            resources: ResourceTime {
                sharing_ms: 125,
                ..Default::default()
            },
        },
        AT + 125,
    )?;
    assert_eq!(
        (
            ordinary.claims.contribution.interval.sequence,
            ordinary.claims.contribution.carry_in
        ),
        (2, 750)
    );
    owner.accept(
        &Receipt::issue_time(ordinary.claims, &f.scope.policy, &f.issuer)?,
        AT + 125,
    )?;
    let next = declared_import(
        &f,
        sample(2, 1750)?,
        sample(3, 3000)?,
        Interval {
            sequence: 3,
            start_ms: AT + 125,
            end_ms: AT + 375,
        },
        "durable useful event two",
        875,
    )?;
    let prepared = owner.prepare_meter_earning_quote(
        &next.first,
        &next.last,
        &next.eligibility,
        &next.receipt.approved_release,
        AT + 375,
    )?;
    assert_eq!(
        (
            prepared.claims.contribution.interval.sequence,
            prepared.claims.contribution.carry_in,
            prepared.quote.amount,
            prepared.quote.carry_out
        ),
        (3, 875, 1, 125)
    );
    owner.accept_meter_earning(&next, AT + 375)?;
    let selected = owner.selection()?;
    assert_eq!(selected.head.entries, 3);
    drop(owner);
    let mut owner = SharedAccountOwner::open(
        &f.root.join("account"),
        &PRIVATE,
        &f.scope,
        &f.root.join("witness"),
        PASSWORD,
        &selected,
    )?;
    let view = owner.view(AT + 375)?;
    assert_eq!(view.balance, 1);
    assert_eq!(view.chronos.unwrap().carry_resource_time, 125);
    let before = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    assert!(matches!(
        owner.accept_meter_earning(&first, AT + 375)?,
        AcceptOutcome::Duplicate { .. }
    ));
    assert!(matches!(
        owner.accept_meter_earning(&next, AT + 375)?,
        AcceptOutcome::Duplicate { .. }
    ));
    assert_eq!(
        before,
        (
            image(&f.root.join("account"))?,
            image(&f.root.join("witness"))?
        )
    );
    Ok(())
}

#[test]
fn durable_meter_floors_refuse_sample_relabel_skips_and_useful_event_reuse_after_reopen(
) -> Result<()> {
    let mut f = Fixture::new()?;
    let mut owner = witnessed(&mut f)?;
    owner.accept_meter_earning(&first_import(&f)?, AT)?;
    let selected = owner.selection()?;
    drop(owner);
    let mut owner = SharedAccountOwner::open(
        &f.root.join("account"),
        &PRIVATE,
        &f.scope,
        &f.root.join("witness"),
        PASSWORD,
        &selected,
    )?;
    let cases = [
        declared_import(
            &f,
            sample(1, 0)?,
            sample(2, 1750)?,
            Interval {
                sequence: 2,
                start_ms: AT,
                end_ms: AT + 750,
            },
            "new event reusing old samples",
            750,
        )?,
        declared_import(
            &f,
            sample(2, 1750)?,
            sample(3, 3000)?,
            Interval {
                sequence: 2,
                start_ms: AT,
                end_ms: AT + 250,
            },
            "durable useful event one",
            750,
        )?,
        declared_import(
            &f,
            sample(3, 3000)?,
            sample(4, 4250)?,
            Interval {
                sequence: 2,
                start_ms: AT,
                end_ms: AT + 250,
            },
            "skipped source samples",
            750,
        )?,
    ];
    let before = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    for import in cases {
        assert!(owner
            .prepare_meter_earning_quote(
                &import.first,
                &import.last,
                &import.eligibility,
                &import.receipt.approved_release,
                AT + 750
            )
            .is_err());
        assert!(owner.accept_meter_earning(&import, AT + 750).is_err());
        assert_eq!(
            before,
            (
                image(&f.root.join("account"))?,
                image(&f.root.join("witness"))?
            )
        );
    }
    // Failed imports consumed no current account or source sequence.
    let valid = declared_import(
        &f,
        sample(2, 1750)?,
        sample(3, 3000)?,
        Interval {
            sequence: 2,
            start_ms: AT,
            end_ms: AT + 250,
        },
        "valid unconsumed continuation",
        750,
    )?;
    owner.accept_meter_earning(&valid, AT + 750)?;
    Ok(())
}

#[test]
fn meter_import_requires_exact_signed_binding_current_time_and_actual_retained_carry() -> Result<()>
{
    let mut f = Fixture::new()?;
    let mut owner = witnessed(&mut f)?;
    let original = first_import(&f)?;
    let before = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    for case in 0..7 {
        let mut import = original.clone();
        match case {
            0 => import.first.uploaded_bytes += 1,
            1 => import.eligibility.claims.useful_evidence = digest("unsigned eligibility edit"),
            2 => import.receipt.job = digest("unsigned receipt edit"),
            3 => {
                import.receipt = declared_import(
                    &f,
                    sample(1, 0)?,
                    sample(2, 1750)?,
                    Interval {
                        sequence: 1,
                        start_ms: AT - 750,
                        end_ms: AT,
                    },
                    "another signed useful event",
                    0,
                )?
                .receipt
            }
            4 => {
                import = declared_import(
                    &f,
                    sample(1, 0)?,
                    sample(2, 1750)?,
                    Interval {
                        sequence: 1,
                        start_ms: AT - 750,
                        end_ms: AT,
                    },
                    "durable useful event one",
                    1,
                )?
            }
            5 => import.receipt.member = PublicKey::from_signing_key(&key(79)),
            _ => {
                import.receipt.contribution.as_mut().unwrap().rates = digest("wrong selected rates")
            }
        }
        assert!(owner.accept_meter_earning(&import, AT).is_err());
        assert_eq!(
            before,
            (
                image(&f.root.join("account"))?,
                image(&f.root.join("witness"))?
            )
        );
    }
    assert!(owner.accept_meter_earning(&original, AT - 1).is_err());
    assert!(owner
        .accept_meter_earning(&original, f.scope.policy.window_end(AT)?)
        .is_err());
    owner.accept_meter_earning(&original, AT)?;
    // Same useful event + separately signed changed release is a conflict,
    // despite the time receipt retaining its stable evidence job identifier.
    let mut relabelled = original.clone();
    let mut claims = owner
        .prepare_sharing_quote(
            &SharingQuoteInput {
                issued_at_ms: AT + 250,
                job: digest("distinct staleness candidate"),
                approved_release: digest("release metadata"),
                start_ms: AT,
                end_ms: AT + 250,
                resources: ResourceTime {
                    sharing_ms: 250,
                    ..Default::default()
                },
            },
            AT + 250,
        )?
        .claims;
    claims.job = original.receipt.job.clone();
    claims.issued_at_ms = original.receipt.issued_at_ms;
    claims.contribution = original.receipt.contribution.clone().unwrap();
    claims.approved_release = digest("different separately signed release metadata");
    relabelled.receipt = Receipt::issue_time(claims, &f.scope.policy, &f.issuer)?;
    let before = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    assert!(owner.accept_meter_earning(&relabelled, AT + 250).is_err());
    assert_eq!(
        before,
        (
            image(&f.root.join("account"))?,
            image(&f.root.join("witness"))?
        )
    );
    Ok(())
}

#[test]
fn ordinary_receipt_import_cannot_retroactively_claim_durable_meter_floors() -> Result<()> {
    let mut f = Fixture::new()?;
    let mut owner = witnessed(&mut f)?;
    let import = first_import(&f)?;
    owner.accept(&import.receipt, AT)?;
    let before = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    assert!(owner.accept_meter_earning(&import, AT).is_err());
    assert_eq!(
        before,
        (
            image(&f.root.join("account"))?,
            image(&f.root.join("witness"))?
        )
    );
    assert_eq!(owner.selection()?.head.entries, 1);
    Ok(())
}

#[test]
fn meter_earning_wire_requires_bounded_canonical_objects_and_exact_pair_bytes() -> Result<()> {
    let mut f = Fixture::new()?;
    let _owner = witnessed(&mut f)?;
    let import = first_import(&f)?;
    let bytes = import.canonical_bytes()?;
    assert_eq!(MeterEarningImport::parse_canonical(&bytes)?, import);
    assert!(bytes.len() < MAX_METER_EARNING_BYTES);
    let mut whitespace = bytes.clone();
    whitespace.push(b' ');
    assert!(MeterEarningImport::parse_canonical(&whitespace).is_err());
    assert!(MeterEarningImport::parse_canonical(&vec![b' '; MAX_METER_EARNING_BYTES + 1]).is_err());
    for field in ["first", "last", "eligibility", "receipt"] {
        let mut value = serde_json::to_value(&import)?;
        value[field] = serde_json::json!([]);
        assert!(MeterEarningImport::parse_canonical(&serde_json::to_vec(&value)?).is_err());
    }
    let duplicate = String::from_utf8(bytes.clone())?.replacen(
        "\"version\":1",
        "\"version\":1,\"version\":1",
        1,
    );
    assert!(MeterEarningImport::parse_canonical(duplicate.as_bytes()).is_err());
    let mut oversized = import;
    oversized.receipt.room = "x".repeat(4096);
    assert!(oversized.canonical_bytes().is_err());
    Ok(())
}

#[test]
fn concurrent_ordinary_receipt_makes_prepared_meter_sequence_and_carry_stale() -> Result<()> {
    let mut f = Fixture::new()?;
    let mut owner = witnessed(&mut f)?;
    let pending = first_import(&f)?;
    owner.prepare_meter_earning_quote(
        &pending.first,
        &pending.last,
        &pending.eligibility,
        &pending.receipt.approved_release,
        AT,
    )?;
    let ordinary = owner.prepare_sharing_quote(
        &SharingQuoteInput {
            issued_at_ms: AT - 750,
            job: digest("ordinary operation admitted before meter import"),
            approved_release: digest("ordinary release"),
            start_ms: AT - 1000,
            end_ms: AT - 750,
            resources: ResourceTime {
                sharing_ms: 250,
                ..Default::default()
            },
        },
        AT,
    )?;
    owner.accept(
        &Receipt::issue_time(ordinary.claims, &f.scope.policy, &f.issuer)?,
        AT,
    )?;
    let before = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    assert!(owner.accept_meter_earning(&pending, AT).is_err());
    assert_eq!(
        before,
        (
            image(&f.root.join("account"))?,
            image(&f.root.join("witness"))?
        )
    );
    assert_eq!(owner.selection()?.head.entries, 1);
    // An independently signed next sequence with actual carry can still use
    // this never-consumed original source pair.
    let next = declared_import(
        &f,
        pending.first,
        pending.last,
        Interval {
            sequence: 2,
            start_ms: AT - 750,
            end_ms: AT,
        },
        "durable useful event one",
        250,
    )?;
    owner.accept_meter_earning(&next, AT)?;
    assert_eq!(owner.view(AT)?.balance, 1);
    Ok(())
}

fn restore_private(path: &Path, saved: &[(std::ffi::OsString, Vec<u8>)]) -> Result<()> {
    for entry in fs::read_dir(path)? {
        fs::remove_file(entry?.path())?;
    }
    for (name, bytes) in saved {
        fs::write(path.join(name), bytes)?;
        fs::set_permissions(path.join(name), fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[test]
fn restoring_account_and_witness_cannot_erase_meter_floors_below_selected_external_head(
) -> Result<()> {
    let mut f = Fixture::new()?;
    let mut owner = witnessed(&mut f)?;
    let account = f.root.join("account");
    let witness = f.root.join("witness");
    let old_account = files(&account)?;
    let old_witness = files(&witness)?;
    owner.accept_meter_earning(&first_import(&f)?, AT)?;
    let external = owner.selection()?;
    drop(owner);
    restore_private(&account, &old_account)?;
    restore_private(&witness, &old_witness)?;
    let before = (image(&account)?, image(&witness)?);
    for _ in 0..2 {
        assert!(SharedAccountOwner::open(
            &account, &PRIVATE, &f.scope, &witness, PASSWORD, &external
        )
        .is_err());
        assert_eq!(before, (image(&account)?, image(&witness)?));
    }
    Ok(())
}

#[test]
fn meter_import_physical_denial_stays_sticky_after_restored_bytes() -> Result<()> {
    let mut f = Fixture::new()?;
    let mut owner = witnessed(&mut f)?;
    let import = first_import(&f)?;
    let path = f.root.join("account/ledger.bin");
    let original = fs::read(&path)?;
    fs::write(
        &path,
        b"controlled changed account bytes before meter import",
    )?;
    assert!(owner.accept_meter_earning(&import, AT).is_err());
    fs::write(&path, original)?;
    assert!(owner.accept_meter_earning(&import, AT).is_err());
    assert!(owner.view(AT).is_err());
    Ok(())
}

#[test]
fn meter_import_cannot_adopt_another_scope_or_replace_rested_only_account_policy() -> Result<()> {
    let mut original = Fixture::new()?;
    let original_owner = witnessed(&mut original)?;
    let import = first_import(&original)?;
    drop(original_owner);
    for case in 0..3 {
        let mut f = Fixture::new()?;
        match case {
            0 => f.scope.member = PublicKey::from_signing_key(&key(80)),
            1 => {
                f.scope
                    .policy
                    .earning
                    .as_mut()
                    .unwrap()
                    .resource_time_per_turn = 500
            }
            _ => {
                f.scope.policy.earning = None;
                f.scope.policy.rested = Some(RestedPin {
                    policy_id: digest("explicit rested-only policy"),
                });
                // The creation fixture supplies the mandatory explicit service pin.
                let service = service(&f.scope, &f.issuer)?;
                f.scope.policy.service = Some(ServicePin {
                    policy_id: service.id().clone(),
                });
            }
        }
        let mut owner = witnessed(&mut f)?;
        let before = (
            image(&f.root.join("account"))?,
            image(&f.root.join("witness"))?,
        );
        assert!(owner.accept_meter_earning(&import, AT).is_err());
        assert_eq!(
            before,
            (
                image(&f.root.join("account"))?,
                image(&f.root.join("witness"))?
            )
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires non-root actual account directory write refusal after witness intent"]
fn meter_write_failure_preserves_original_account_and_ahead_witness_without_adoption() -> Result<()>
{
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "Select the original non-root test owner"
    );
    let mut f = Fixture::new()?;
    let mut owner = witnessed(&mut f)?;
    let account = f.root.join("account");
    let witness = f.root.join("witness");
    let import = first_import(&f)?;
    let selected = owner.selection()?;
    let before_account = image(&account)?;
    let before_witness = files(&witness)?;
    fs::set_permissions(&account, fs::Permissions::from_mode(0o500))?;
    let result = owner.accept_meter_earning(&import, AT);
    fs::set_permissions(&account, fs::Permissions::from_mode(0o700))?;
    assert!(result.is_err());
    assert_eq!(image(&account)?, before_account);
    assert!(owner.view(AT).is_err());
    drop(owner);
    let before = (image(&account)?, image(&witness)?);
    if files(&witness)? != before_witness {
        // Post-witness write failure: witness advanced ahead of account, so reopen must refuse
        // without adopting either side.
        assert!(
            SharedAccountOwner::open(&account, &PRIVATE, &f.scope, &witness, PASSWORD, &selected)
                .is_err()
        );
        assert_eq!(before, (image(&account)?, image(&witness)?));
    } else {
        // Pre-witness strict 0700 directory guard caught the tampered 0o500 account directory
        // before committing witness intent: both account and witness stay unchanged, and
        // reopening after restoring 0700 preserves zero unauthorized credit.
        let reopened =
            SharedAccountOwner::open(&account, &PRIVATE, &f.scope, &witness, PASSWORD, &selected)?;
        assert_eq!(reopened.view(AT)?.balance, 0);
        assert_eq!(reopened.selection()?, selected);
        assert_eq!(before, (image(&account)?, image(&witness)?));
    }
    Ok(())
}
fn key(value: u8) -> SigningKey {
    SigningKey::from_slice(&[value; 32]).unwrap()
}
fn sample(sequence: u64, elapsed_ms: u64) -> Result<LocalSample> {
    Ok(LocalSample {
        version: 1,
        stream: digest("synthetic original meter stream"),
        torrent: TorrentHash::parse("a".repeat(40))?,
        sequence,
        elapsed_ms,
        uploaded_bytes: elapsed_ms * 2,
        reported_seed_ms: elapsed_ms,
        reported_completed_bytes: 4096,
        actively_seeding: true,
    })
}
fn service_resources(elapsed_micros: u64) -> ServiceResourceTime {
    ServiceResourceTime {
        elapsed_micros,
        cpu_micros: 0,
        ram_mib_micros: 0,
        transferred_bytes: 0,
    }
}
fn service(scope: &Scope, issuer: &SigningKey) -> Result<VerifiedServicePolicy> {
    let signed = SignedServicePolicy::issue(
        ServicePolicyClaims {
            version: 1,
            room: scope.room.clone(),
            issuer: scope.issuer.clone(),
            tariffs: vec![ServiceTariff {
                kind: ServiceKind::CitedSearch,
                weights: service_resources(1),
                weighted_resource_time_per_turn: 1000,
                max_resources: service_resources(100_000),
                max_turns_per_job: 100,
                ram_basis: RamBasis::ReservedAddressSpaceDuration,
                outcomes: OutcomeRules {
                    completed: ChargeBasis::AttestedResourceTime,
                    not_started: ChargeBasis::NoCharge,
                    canceled_reaped: ChargeBasis::NoCharge,
                    failed_reaped: ChargeBasis::NoCharge,
                    uncertain_closed: ChargeBasis::ReservationCeiling,
                },
            }],
            fairness: FairUse {
                max_concurrent_jobs: 1,
                max_jobs_per_window: 10,
                max_turns_per_window: 1000,
                max_consumed_resources: service_resources(1_000_000),
                max_reservation_lifetime_ms: 1000,
                max_settlement_delay_ms: 60_000,
            },
        },
        issuer,
    )?;
    signed.verify(&scope.room, &scope.issuer, &signed.claims.id()?)
}
struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    scope: Scope,
    issuer: SigningKey,
}
impl Fixture {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let root = fs::canonicalize(temp.path())?;
        let issuer = key(71);
        let mut policy = Policy::new(0, 3)?;
        policy.charis_approval = Some(CharisApproval {
            eligibility_policy: digest("synthetic separate Charis eligibility"),
        });
        policy.earning = Some(Rates {
            version: 1,
            weights: ResourceTime {
                sharing_ms: 1,
                ..Default::default()
            },
            max_resources: ResourceTime {
                sharing_ms: 10_000,
                ..Default::default()
            },
            resource_time_per_turn: 1000,
            max_credit_per_receipt: 10,
            max_credit_per_window: 20,
        });
        Ok(Self {
            _temp: temp,
            root,
            scope: Scope {
                room: "synthetic_meter_sharing_account".into(),
                member: PublicKey::from_signing_key(&key(72)),
                issuer: PublicKey::from_signing_key(&issuer),
                policy,
            },
            issuer,
        })
    }
    fn sequence(&self) -> Result<EligibilitySequence> {
        Ok(EligibilitySequence::start(MeterSelection::from_scope(
            &self.scope,
        )?))
    }
    fn accepted(
        &self,
        state: &mut EligibilitySequence,
        sequence: u64,
        evidence: &str,
    ) -> Result<AcceptedMeterInterval> {
        ensure!([1, 2].contains(&sequence), "Synthetic interval selection");
        let (first, last, start_ms, end_ms) = if sequence == 1 {
            (sample(1, 0)?, sample(2, 1750)?, AT - 750, AT)
        } else {
            (sample(2, 1750)?, sample(3, 3000)?, AT, AT + 250)
        };
        let delta = LocalDelta::between(&first, &last)?;
        let signed = SignedEligibility::issue_reviewed(
            EligibilityClaims {
                version: 1,
                account_scope: self.scope.id()?,
                local_delta: delta.id()?,
                useful_evidence: digest(evidence),
                issued_at_ms: end_ms,
                interval: Interval {
                    sequence,
                    start_ms,
                    end_ms,
                },
                eligible_served_bytes: 0,
            },
            &MeterSelection::from_scope(&self.scope)?,
            &delta,
            &self.issuer,
            end_ms,
        )?;
        state.accept(&signed, &delta, end_ms)
    }
    fn create(&self, name: &str) -> Result<Ledger> {
        Ledger::create(&self.root.join(name), &PRIVATE, &self.scope)
    }
    fn receipt(&self, prepared: PreparedMeterSharingQuote) -> Result<Receipt> {
        Receipt::issue_time(prepared.claims, &self.scope.policy, &self.issuer)
    }
}

fn files(path: &Path) -> Result<Vec<(std::ffi::OsString, Vec<u8>)>> {
    let mut result = fs::read_dir(path)?
        .map(|entry| {
            let entry = entry?;
            Ok((entry.file_name(), fs::read(entry.path())?))
        })
        .collect::<Result<Vec<_>>>()?;
    result.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(result)
}

#[test]
fn accepted_meter_preparation_preserves_bytes_and_uses_actual_fraction_after_import_and_reopen(
) -> Result<()> {
    let f = Fixture::new()?;
    let mut ledger = f.create("account")?;
    let mut sequence = f.sequence()?;
    let first = f.accepted(&mut sequence, 1, "original useful delivery one")?;
    let before = files(&f.root.join("account"))?;
    let prepared =
        ledger.prepare_accepted_meter_sharing_quote(&first, &digest("selected release"), AT)?;
    assert!(prepared.unsigned && prepared.selected_issuer_eligibility_verified);
    assert!(
        !prepared.release_approval_verified
            && !prepared.durable_meter_floors
            && !prepared.rewards_issued
            && !prepared.execution_permission
            && !prepared.global_consensus
    );
    assert_eq!(prepared.claims.issued_at_ms, AT);
    assert_eq!(
        (
            prepared.claims.contribution.interval.sequence,
            prepared.claims.contribution.carry_in,
            prepared.quote.amount,
            prepared.quote.carry_out
        ),
        (1, 0, 0, 750)
    );
    assert_eq!(
        prepared,
        ledger.prepare_accepted_meter_sharing_quote(&first, &digest("selected release"), AT)?
    );
    assert_eq!(files(&f.root.join("account"))?, before);
    assert_eq!(ledger.view(AT)?.balance, 0);
    let receipt = f.receipt(prepared)?;
    assert!(matches!(
        ledger.accept(&receipt, AT)?,
        AcceptOutcome::Credited { amount: 0, .. }
    ));
    drop(ledger);
    let mut ledger = Ledger::open(&f.root.join("account"), &PRIVATE, &f.scope)?;
    let second = f.accepted(&mut sequence, 2, "original useful delivery two")?;
    let next = ledger.prepare_accepted_meter_sharing_quote(
        &second,
        &digest("selected release"),
        AT + 250,
    )?;
    assert_eq!(
        (
            next.claims.contribution.interval.sequence,
            next.claims.contribution.carry_in,
            next.quote.amount,
            next.quote.carry_out
        ),
        (2, 750, 1, 0)
    );
    let receipt = f.receipt(next)?;
    ledger.accept(&receipt, AT + 250)?;
    assert_eq!(ledger.view(AT + 250)?.balance, 1);
    Ok(())
}

#[test]
fn duplicate_useful_evidence_and_release_relabel_cannot_prepare_a_second_receipt_after_reopen(
) -> Result<()> {
    let f = Fixture::new()?;
    let mut ledger = f.create("account")?;
    let original = f.accepted(&mut f.sequence()?, 1, "original useful evidence")?;
    let prepared =
        ledger.prepare_accepted_meter_sharing_quote(&original, &digest("release one"), AT)?;
    let relabelled =
        ledger.prepare_accepted_meter_sharing_quote(&original, &digest("release two"), AT)?;
    assert_eq!(prepared.claims.job, relabelled.claims.job);
    assert_ne!(
        prepared.claims.approved_release,
        relabelled.claims.approved_release
    );
    assert!(!relabelled.release_approval_verified && !relabelled.execution_permission);
    ledger.accept(&f.receipt(prepared)?, AT)?;
    drop(ledger);
    let ledger = Ledger::open(&f.root.join("account"), &PRIVATE, &f.scope)?;
    let before = files(&f.root.join("account"))?;
    assert!(ledger
        .prepare_accepted_meter_sharing_quote(&original, &digest("release two"), AT)
        .is_err());
    // A new in-memory meter owner is not an account restore. Even a separately
    // signed next-interval label cannot rename the same retained useful event.
    let mut restarted = f.sequence()?;
    f.accepted(&mut restarted, 1, "different unimported meter baseline")?;
    let duplicate = f.accepted(&mut restarted, 2, "original useful evidence")?;
    assert!(ledger
        .prepare_accepted_meter_sharing_quote(&duplicate, &digest("release two"), AT + 250)
        .is_err());
    assert_eq!(files(&f.root.join("account"))?, before);
    Ok(())
}

#[test]
fn wrong_account_changed_rates_and_unconfigured_earning_cannot_adopt_accepted_meter_interval(
) -> Result<()> {
    let f = Fixture::new()?;
    let accepted = f.accepted(&mut f.sequence()?, 1, "selected-account-only evidence")?;
    for case in 0..3 {
        let mut scope = f.scope.clone();
        match case {
            0 => scope.member = PublicKey::from_signing_key(&key(73)),
            1 => {
                scope
                    .policy
                    .earning
                    .as_mut()
                    .unwrap()
                    .resource_time_per_turn = 500
            }
            _ => scope.policy.earning = None,
        }
        let path = f.root.join(format!("other-{case}"));
        let ledger = Ledger::create(&path, &PRIVATE, &scope)?;
        let before = files(&path)?;
        assert!(ledger
            .prepare_accepted_meter_sharing_quote(&accepted, &digest("selected release"), AT)
            .is_err());
        assert_eq!(files(&path)?, before);
        assert_eq!(ledger.view(AT)?.balance, 0);
    }
    Ok(())
}

#[test]
fn signed_meter_sequence_and_timestamp_are_never_rewritten_to_current_account() -> Result<()> {
    let f = Fixture::new()?;
    let ledger = f.create("account")?;
    let mut sequence = f.sequence()?;
    let first = f.accepted(&mut sequence, 1, "first signed interval")?;
    let next = f.accepted(&mut sequence, 2, "second signed interval")?;
    let before = files(&f.root.join("account"))?;
    let release = digest("selected release");
    assert!(ledger
        .prepare_accepted_meter_sharing_quote(&next, &release, AT + 250)
        .is_err());
    assert!(ledger
        .prepare_accepted_meter_sharing_quote(&first, &release, AT - 1)
        .is_err());
    assert!(ledger
        .prepare_accepted_meter_sharing_quote(&first, &release, f.scope.policy.window_end(AT)?)
        .is_err());
    let later = ledger.prepare_accepted_meter_sharing_quote(&first, &release, AT + 250)?;
    assert_eq!(later.claims.issued_at_ms, AT);
    assert_eq!(
        later.claims.contribution.interval,
        Interval {
            sequence: 1,
            start_ms: AT - 750,
            end_ms: AT
        }
    );
    assert_eq!(files(&f.root.join("account"))?, before);
    Ok(())
}

#[test]
fn actual_rested_only_account_still_refuses_earning_from_its_own_meter_selection() -> Result<()> {
    let mut f = Fixture::new()?;
    let service = service(&f.scope, &f.issuer)?;
    f.scope.policy.earning = None;
    f.scope.policy.service = Some(ServicePin {
        policy_id: service.id().clone(),
    });
    f.scope.policy.rested = Some(RestedPin {
        policy_id: digest("selected rested policy"),
    });
    let ledger =
        Ledger::create_with_service_policy(&f.root.join("rested"), &PRIVATE, &f.scope, &service)?;
    let accepted = f.accepted(&mut f.sequence()?, 1, "rested-only local eligibility")?;
    let before = files(&f.root.join("rested"))?;
    assert!(ledger
        .prepare_accepted_meter_sharing_quote(&accepted, &digest("selected release"), AT)
        .is_err());
    assert_eq!(files(&f.root.join("rested"))?, before);
    assert_eq!(ledger.view(AT)?.balance, 0);
    Ok(())
}

#[test]
fn witnessed_meter_quote_is_read_only_and_receipt_import_retains_the_original_witness() -> Result<()>
{
    let mut f = Fixture::new()?;
    let service = service(&f.scope, &f.issuer)?;
    f.scope.policy.service = Some(ServicePin {
        policy_id: service.id().clone(),
    });
    let account = f.root.join("account");
    let witness = f.root.join("witness");
    let mut owner =
        SharedAccountOwner::create(&account, &PRIVATE, &f.scope, &service, &witness, PASSWORD)?;
    let accepted = f.accepted(&mut f.sequence()?, 1, "witnessed accepted delivery")?;
    let before_account = files(&account)?;
    let before_witness = files(&witness)?;
    let prepared =
        owner.prepare_accepted_meter_sharing_quote(&accepted, &digest("selected release"), AT)?;
    assert_eq!(files(&account)?, before_account);
    assert_eq!(files(&witness)?, before_witness);
    let receipt = f.receipt(prepared)?;
    owner.accept(&receipt, AT)?;
    let selected = owner.selection()?;
    drop(owner);
    let owner =
        SharedAccountOwner::open(&account, &PRIVATE, &f.scope, &witness, PASSWORD, &selected)?;
    assert!(owner
        .prepare_accepted_meter_sharing_quote(&accepted, &digest("selected release"), AT)
        .is_err());
    assert_eq!(owner.view(AT)?.chronos.unwrap().carry_resource_time, 750);
    Ok(())
}

#[test]
fn witnessed_meter_preparation_keeps_original_sticky_physical_denial_after_restore() -> Result<()> {
    let mut f = Fixture::new()?;
    let service = service(&f.scope, &f.issuer)?;
    f.scope.policy.service = Some(ServicePin {
        policy_id: service.id().clone(),
    });
    let account = f.root.join("account");
    let witness = f.root.join("witness");
    let owner =
        SharedAccountOwner::create(&account, &PRIVATE, &f.scope, &service, &witness, PASSWORD)?;
    let accepted = f.accepted(&mut f.sequence()?, 1, "physically guarded delivery")?;
    let path = account.join("ledger.bin");
    let original = fs::read(&path)?;
    fs::write(&path, b"synthetic changed encrypted account bytes")?;
    assert!(owner
        .prepare_accepted_meter_sharing_quote(&accepted, &digest("selected release"), AT)
        .is_err());
    fs::write(&path, original)?;
    assert!(owner
        .prepare_accepted_meter_sharing_quote(&accepted, &digest("selected release"), AT)
        .is_err());
    assert!(owner.view(AT).is_err());
    Ok(())
}
