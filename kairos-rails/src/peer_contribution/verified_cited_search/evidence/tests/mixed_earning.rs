//! All CPU/source/rate facts are explicit synthetic private-helper contracts.
//! Account, witness, enrollment, import and settlement files are real local I/O.
use super::*;
use crate::{
    peer_chronos::{Contribution, Rates},
    peer_contribution::{
        PreparedCpuEarningQuote, SignedCitedSearchCpuEarningImport, MAX_CPU_EARNING_IMPORT_BYTES,
    },
    peer_service_job::{
        JobBinding, ServiceConsent, ServiceContext, ServiceOutcome, ServiceProposal,
        SettlementClaims, SignedSettlement, TerminalContext,
    },
    peer_service_time::{
        ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
        ServiceResourceTime, ServiceTariff, SignedServicePolicy, VerifiedServicePolicy,
    },
    peer_time_policy::{ClassLimit, PolicyClaims, RequestClass, SignedPolicy},
    peer_turns::{
        AcceptOutcome, AccountServiceConsentClaims, CharisApproval, CharisGrantClaims,
        MixedEarningEvidence, MixedPin, MixedPolicyClaims, Pool, PoolAmounts, Receipt,
        ReserveOutcome, ServicePin, SharedAccountOwner, SharedAccountUnavailable,
        SignedAccountServiceConsent, SignedCharisGrant, SignedMixedPolicy, TimeReceiptClaims,
        VerifiedMixedPolicy,
    },
};
use std::{fs, os::unix::fs::MetadataExt, path::Path};
const PRIVATE: [u8; 32] = [0xAB; 32];
const PASSWORD: &str = "synthetic mixed CPU witness passphrase";
fn resources(elapsed_micros: u64) -> ServiceResourceTime {
    ServiceResourceTime {
        elapsed_micros,
        cpu_micros: 0,
        ram_mib_micros: 0,
        transferred_bytes: 0,
    }
}
struct MixedFixture {
    f: Fixture,
    root: tempfile::TempDir,
    signed: SignedMixedPolicy,
    policy: VerifiedMixedPolicy,
    service: VerifiedServicePolicy,
}
impl MixedFixture {
    fn new() -> Result<Self> {
        let mut f = Fixture::new()?;
        f.scope.policy.charis_allowance = 3;
        f.scope.policy.charis_approval = Some(CharisApproval {
            eligibility_policy: Digest::hash(b"synthetic mixed CPU Charis"),
        });
        let envelope = SignedServicePolicy::issue(
            ServicePolicyClaims {
                version: 1,
                room: f.scope.room.clone(),
                issuer: f.scope.issuer.clone(),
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
            &f.issuer,
        )?;
        let service = envelope.verify(&f.scope.room, &f.scope.issuer, &envelope.claims.id()?)?;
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
                version: 2,
                room: f.scope.room.clone(),
                issuer: f.scope.issuer.clone(),
                rested_policy: rested,
                earning_rates: f.scope.policy.earning.as_ref().unwrap().id()?,
                service_policy: service.id().clone(),
                earning_evidence: MixedEarningEvidence::RecordedCitedSearchCpu,
                charis_eligibility_policy: f
                    .scope
                    .policy
                    .charis_approval
                    .as_ref()
                    .unwrap()
                    .eligibility_policy
                    .clone(),
                charis_allowance: 3,
                spend_order: [Pool::Earned, Pool::Rested, Pool::Charis],
            },
            &f.issuer,
        )?;
        f.scope.policy.mixed = Some(MixedPin {
            policy_id: signed.claims.id()?,
        });
        let policy = signed.verify(&f.scope)?;
        Ok(Self {
            f,
            root: tempfile::tempdir()?,
            signed,
            policy,
            service,
        })
    }
    fn create(&self) -> Result<SharedAccountOwner> {
        let mut owner = SharedAccountOwner::create(
            &self.root.path().join("account"),
            &PRIVATE,
            &self.f.scope,
            &self.service,
            &self.root.path().join("witness"),
            PASSWORD,
        )?;
        let grant = owner.issue_mixed_enrollment(&self.policy, &self.f.issuer, 500)?;
        owner.accept_mixed_enrollment(&grant, 500)?;
        Ok(owner)
    }
    fn reopen(&self, owner: SharedAccountOwner) -> Result<SharedAccountOwner> {
        let selected = owner.selection()?;
        drop(owner);
        SharedAccountOwner::open(
            &self.root.path().join("account"),
            &PRIVATE,
            &self.f.scope,
            &self.root.path().join("witness"),
            PASSWORD,
            &selected,
        )
    }
    fn evidence(
        &self,
        job: &[u8],
        sequence: u64,
        start: u64,
    ) -> Result<(SignedCitedSearchCpuEvidence, Digest)> {
        let mut input = self.f.input.clone();
        input.job_id = Digest::hash(job);
        let output = peer_work::task(&input)?;
        let criterion = CitedSearchCriterion::select(&input, input.documents[0].id.clone(), 1)?;
        let result = criterion.verify(&input, &output)?;
        let mut source = self.f.current.observation.clone();
        source.job = input.job_id.clone();
        source.accepted_result = result.result.clone();
        let current = VerifiedCurrentCitedSearch {
            result,
            observation: source,
        };
        let mut claims = self.f.acceptance.claims.clone();
        claims.useful.account_scope = self.f.scope.id()?;
        claims.useful.observed_work = current.observation.id()?;
        claims.useful.accepted_result = current.observation.accepted_result.clone();
        claims.useful.issued_at_ms = start + 175;
        claims.useful.eligible_interval = Interval {
            sequence,
            start_ms: start,
            end_ms: start + 175,
        };
        let acceptance = super::super::super::sign_verified_cpu(
            &current,
            claims,
            &self.f.scope,
            &self.f.issuer,
        )?;
        let policy_claims = CitedSearchCpuEvidencePolicyClaims {
            version: 1,
            account_scope: self.f.scope.id()?,
            input: input.id()?,
            required_document: input.documents[0].id.clone(),
            minimum_hits: 1,
            maximum_eligible_cpu_ms: 10,
            issued_at_ms: start - 100,
            expires_at_ms: start + 1175,
        };
        let pin = policy_claims.id()?;
        let policy = SignedCitedSearchCpuEvidencePolicy::issue(
            policy_claims,
            &self.f.scope,
            &self.f.issuer,
        )?
        .verify(&self.f.scope, &pin, start + 175)?;
        let evidence = record_current_cpu(
            &current,
            &output,
            &input,
            &policy,
            &acceptance,
            (&self.f.scope, &self.f.issuer, start + 175),
        )?;
        Ok((evidence, pin))
    }
    fn import(
        &self,
        quote: PreparedCpuEarningQuote,
        evidence: SignedCitedSearchCpuEvidence,
        pin: &Digest,
        at: u64,
    ) -> Result<SignedCitedSearchCpuEarningImport> {
        let receipt = Receipt::issue_time(quote.claims, &self.f.scope.policy, &self.f.issuer)?;
        SignedCitedSearchCpuEarningImport::issue(
            evidence,
            receipt,
            &self.f.scope,
            pin,
            &self.f.issuer,
            at,
        )
    }
    fn unquoted_import(
        &self,
        evidence: SignedCitedSearchCpuEvidence,
        pin: &Digest,
        carry: u64,
        at: u64,
    ) -> Result<SignedCitedSearchCpuEarningImport> {
        let checked = evidence.verify(&self.f.scope, pin, at)?;
        let claims = TimeReceiptClaims {
            room: self.f.scope.room.clone(),
            member: self.f.scope.member.clone(),
            issued_at_ms: checked.issued_at_ms(),
            job: checked.original_job().clone(),
            approved_release: checked.approved_release().clone(),
            contribution: Contribution {
                rates: self.f.scope.policy.earning.as_ref().unwrap().id()?,
                interval: checked.declared_interval().clone(),
                resources: checked.declared_resources().clone(),
                carry_in: carry,
            },
        };
        SignedCitedSearchCpuEarningImport::issue(
            evidence,
            Receipt::issue_time(claims, &self.f.scope.policy, &self.f.issuer)?,
            &self.f.scope,
            pin,
            &self.f.issuer,
            at,
        )
    }
}
type Image = Vec<(std::ffi::OsString, Vec<u8>, u64, u64, u32)>;
fn image(path: &Path) -> Result<Image> {
    let mut rows = fs::read_dir(path)?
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
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(rows)
}
fn durable(f: &MixedFixture) -> Result<(Image, Image)> {
    Ok((
        image(&f.root.path().join("account"))?,
        image(&f.root.path().join("witness"))?,
    ))
}
fn denied(error: anyhow::Error) {
    assert!(error.downcast_ref::<SharedAccountUnavailable>().is_some());
    assert_eq!(error.chain().count(), 1);
}

#[test]
fn mixed_cpu_import_reopens_exact_pin_carry_original_job_and_duplicate_without_writes() -> Result<()>
{
    let f = MixedFixture::new()?;
    let mut owner = f.create()?;
    let (evidence, pin) = f.evidence(b"synthetic first mixed CPU job", 1, 1000)?;
    let before = durable(&f)?;
    let selected = owner.selection()?;
    let quote = owner.prepare_recorded_cpu_earning_quote(&evidence, &pin, 1175)?;
    assert_eq!((quote.quote.amount, quote.quote.carry_out), (1, 93));
    assert!(
        !quote.current_worker_completion_verified
            && !quote.rewards_issued
            && !quote.execution_permission
    );
    assert_eq!(durable(&f)?, before);
    assert_eq!(owner.selection()?, selected);
    let import = f.import(quote, evidence, &pin, 1175)?;
    let raw = import.canonical_bytes()?;
    let import = SignedCitedSearchCpuEarningImport::parse_canonical(&raw)?;
    assert!(matches!(
        owner.accept_recorded_cpu_earning(&import, &pin, 1175)?,
        AcceptOutcome::Credited { amount: 1, .. }
    ));
    let retained = durable(&f)?;
    let selected = owner.selection()?;
    let mut owner = f.reopen(owner)?;
    assert!(matches!(
        owner.accept_recorded_cpu_earning(&import, &pin, 1175)?,
        AcceptOutcome::Duplicate { .. }
    ));
    assert_eq!(owner.selection()?, selected);
    assert_eq!(durable(&f)?, retained);
    let status = owner.mixed_status(1175)?;
    assert_eq!(
        status.available,
        PoolAmounts {
            rested: 0,
            charis: 0,
            earned: 1
        }
    );
    assert_eq!(status.earned_fractional_resource_time, 93);
    let (next, next_pin) = f.evidence(b"synthetic second mixed CPU job", 2, 1175)?;
    let quote = owner.prepare_recorded_cpu_earning_quote(&next, &next_pin, 1350)?;
    assert_eq!(quote.claims.contribution.carry_in, 93);
    assert_eq!((quote.quote.amount, quote.quote.carry_out), (2, 86));
    let import = f.import(quote, next, &next_pin, 1350)?;
    owner.accept_recorded_cpu_earning(&import, &next_pin, 1350)?;
    let owner = f.reopen(owner)?;
    assert_eq!(owner.mixed_status(1350)?.available.earned, 3);
    assert_eq!(
        owner.mixed_status(1350)?.earned_fractional_resource_time,
        86
    );
    Ok(())
}

#[test]
fn mixed_cpu_import_refuses_relabel_stale_overlap_and_external_pin_without_rewrites() -> Result<()>
{
    let f = MixedFixture::new()?;
    let mut owner = f.create()?;
    let (first, pin) = f.evidence(b"original mixed CPU job", 1, 1000)?;
    let (other, other_pin) = f.evidence(b"concurrent mixed CPU job", 1, 1000)?;
    let a = f.import(
        owner.prepare_recorded_cpu_earning_quote(&first, &pin, 1175)?,
        first,
        &pin,
        1175,
    )?;
    let stale = f.import(
        owner.prepare_recorded_cpu_earning_quote(&other, &other_pin, 1175)?,
        other,
        &other_pin,
        1175,
    )?;
    owner.accept_recorded_cpu_earning(&a, &pin, 1175)?;
    let before = durable(&f)?;
    let selected = owner.selection()?;
    denied(
        owner
            .accept_recorded_cpu_earning(&a, &other_pin, 1175)
            .unwrap_err(),
    );
    denied(
        owner
            .accept_recorded_cpu_earning(&stale, &other_pin, 1175)
            .unwrap_err(),
    );
    let (overlap, overlap_pin) = f.evidence(b"overlapping mixed CPU job", 2, 1174)?;
    let overlap = f.unquoted_import(overlap, &overlap_pin, 93, 1349)?;
    denied(
        owner
            .accept_recorded_cpu_earning(&overlap, &overlap_pin, 1349)
            .unwrap_err(),
    );
    let (relabeled, relabeled_pin) = f.evidence(b"original mixed CPU job", 2, 1175)?;
    let relabeled = f.unquoted_import(relabeled, &relabeled_pin, 93, 1350)?;
    denied(
        owner
            .accept_recorded_cpu_earning(&relabeled, &relabeled_pin, 1350)
            .unwrap_err(),
    );
    assert_eq!(owner.selection()?, selected);
    assert_eq!(durable(&f)?, before);
    let mut owner = f.reopen(owner)?;
    denied(
        owner
            .accept_recorded_cpu_earning(&relabeled, &relabeled_pin, 1350)
            .unwrap_err(),
    );
    assert_eq!(durable(&f)?, before);
    Ok(())
}

#[test]
fn mixed_cpu_import_keeps_original_expiry_strict_canonical_signature_and_limits() -> Result<()> {
    let f = MixedFixture::new()?;
    let mut owner = f.create()?;
    let (evidence, pin) = f.evidence(b"expiring mixed CPU job", 1, 1000)?;
    let import = f.import(
        owner.prepare_recorded_cpu_earning_quote(&evidence, &pin, 1175)?,
        evidence,
        &pin,
        1175,
    )?;
    let raw = import.canonical_bytes()?;
    assert!(SignedCitedSearchCpuEarningImport::parse_canonical(&vec![
        b' ';
        MAX_CPU_EARNING_IMPORT_BYTES
            + 1
    ])
    .is_err());
    for case in 0..3 {
        let mut value: serde_json::Value = serde_json::from_slice(&raw)?;
        match case {
            0 => value["claims"]["unknown"] = serde_json::json!(1),
            1 => value["claims"]["receipt"] = serde_json::json!([]),
            _ => value["claims"]["version"] = serde_json::json!(2),
        };
        assert!(
            SignedCitedSearchCpuEarningImport::parse_canonical(&serde_json::to_vec(&value)?)
                .is_err()
        );
    }
    let before = durable(&f)?;
    let mut altered: serde_json::Value = serde_json::from_slice(&raw)?;
    altered["signature"] = serde_json::json!(f.f.acceptance.signature.as_str());
    let altered: SignedCitedSearchCpuEarningImport = serde_json::from_value(altered)?;
    let altered = SignedCitedSearchCpuEarningImport::parse_canonical(&altered.canonical_bytes()?)?;
    denied(
        owner
            .accept_recorded_cpu_earning(&altered, &pin, 1175)
            .unwrap_err(),
    );
    denied(
        owner
            .accept_recorded_cpu_earning(&import, &pin, 2175)
            .unwrap_err(),
    );
    assert_eq!(durable(&f)?, before);
    assert_eq!(owner.mixed_status(2175)?.available.earned, 0);
    Ok(())
}

#[test]
fn mixed_cpu_policy_opt_in_preserves_version_one_domains_and_refuses_implicit_migration(
) -> Result<()> {
    let f = MixedFixture::new()?;
    let mut claims = f.signed.claims.clone();
    claims.version = 1;
    assert!(SignedMixedPolicy::issue(claims.clone(), &f.f.issuer).is_err());
    claims.earning_evidence = MixedEarningEvidence::VerifiedRequestedDelivery;
    let signed = SignedMixedPolicy::issue(claims.clone(), &f.f.issuer)?;
    let mut scope = f.f.scope.clone();
    scope.policy.mixed.as_mut().unwrap().policy_id = claims.id()?;
    assert!(signed.verify(&scope).is_err());
    let old_rates = Rates {
        version: 1,
        weights: ResourceTime {
            served_bytes: 1,
            ..Default::default()
        },
        max_resources: ResourceTime {
            sharing_ms: 1000,
            served_bytes: 4096,
            ..Default::default()
        },
        resource_time_per_turn: 1024,
        max_credit_per_receipt: 4,
        max_credit_per_window: 8,
    };
    scope.policy.earning = Some(old_rates);
    claims.earning_rates = scope.policy.earning.as_ref().unwrap().id()?;
    let signed = SignedMixedPolicy::issue(claims.clone(), &f.f.issuer)?;
    scope.policy.mixed.as_mut().unwrap().policy_id = claims.id()?;
    signed.verify(&scope)?;
    let mut legacy = b"kairos-three-pool-policy-id-v1\0".to_vec();
    legacy.extend(serde_json::to_vec(&claims)?);
    assert_eq!(claims.id()?, Digest::hash(legacy));
    assert_eq!(
        serde_json::to_string(&claims.earning_evidence)?,
        "\"verified_requested_delivery\""
    );
    let mut legacy = b"kairos-three-pool-policy-signature-v1\0".to_vec();
    legacy.extend(serde_json::to_vec(&claims)?);
    let signature =
        EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(signed.signature.as_str())?)?;
    VerifyingKey::from_sec1_bytes(&hex::decode(scope.issuer.as_str())?)?
        .verify(&legacy, &signature)?;
    claims.version = 2;
    assert!(SignedMixedPolicy::issue(claims, &f.f.issuer).is_err());
    Ok(())
}

#[test]
fn mixed_cpu_earned_rest_charis_hold_and_authentic_not_started_refund_preserve_sources(
) -> Result<()> {
    let f = MixedFixture::new()?;
    let mut owner = f.create()?;
    let recharge = owner.issue_mixed_recharge(&f.f.issuer, 950, 950)?;
    owner.accept_mixed_recharge(&recharge, 950)?;
    let grant = SignedCharisGrant::issue(
        CharisGrantClaims {
            version: 1,
            account_scope: f.f.scope.id()?,
            eligibility_policy: f.signed.claims.charis_eligibility_policy.clone(),
            eligibility_decision: Digest::hash(b"synthetic mixed CPU Charis decision"),
            window_start_ms: 0,
            issued_at_ms: 950,
            expires_at_ms: 1950,
        },
        &f.f.scope,
        &f.f.issuer,
    )?;
    owner.claim_charis_approved(&grant, 950)?;
    let (evidence, pin) = f.evidence(b"mixed CPU earns for service hold", 1, 1000)?;
    let import = f.import(
        owner.prepare_recorded_cpu_earning_quote(&evidence, &pin, 1175)?,
        evidence,
        &pin,
        1175,
    )?;
    owner.accept_recorded_cpu_earning(&import, &pin, 1175)?;
    let expected = PoolAmounts {
        rested: 4,
        charis: 3,
        earned: 1,
    };
    assert_eq!(owner.mixed_status(1175)?.available, expected);
    let proposal = ServiceProposal {
        job: JobBinding {
            job: Digest::hash(b"mixed CPU original service"),
            input: Digest::hash(b"synthetic service input"),
            kind: ServiceKind::CitedSearch,
            genesis: Digest::hash(b"synthetic mixed CPU service genesis"),
            checkpoint: Digest::hash(b"synthetic mixed CPU service checkpoint"),
            epoch: 1,
            approved_release: f.f.input.release_id.clone(),
            requester_work: crate::peer_remote_work::WorkScope::new(
                Digest::hash(b"synthetic mixed CPU service requester scope"),
                1,
            )?,
            executor: f.f.scope.member.clone(),
            executor_work: crate::peer_remote_work::WorkScope::new(
                Digest::hash(b"synthetic mixed CPU service executor scope"),
                1,
            )?,
            request: None,
        },
        maximum_resources: resources(8000),
        expires_at_ms: 2176,
    };
    let quote = owner.quote_service_reservation(&proposal, 1176)?;
    assert_eq!(quote.claims.maximum_turns, 8);
    let selected = owner.selection()?;
    let consent = SignedAccountServiceConsent::issue(
        AccountServiceConsentClaims {
            version: 1,
            account_scope: f.f.scope.id()?,
            selected: selected.clone(),
            member: f.f.scope.member.clone(),
            job: proposal.job.job.clone(),
            consent: ServiceConsent {
                quote_id: quote.quote_id.clone(),
                maximum_turns: 8,
            },
            issued_at_ms: 1176,
            expires_at_ms: 2176,
        },
        &f.f.scope,
        &selected,
        &quote,
        &SigningKey::from_slice(&[92; 32])?,
    )?;
    let reservation = match owner.reserve_member_service(&quote, &consent, 1176)? {
        ReserveOutcome::Reserved { reservation } => reservation,
        _ => anyhow::bail!("Fresh reserve required"),
    };
    assert_eq!(owner.mixed_status(1176)?.held, expected);
    assert_eq!(owner.mixed_status(1176)?.available, PoolAmounts::default());
    let mut owner = f.reopen(owner)?;
    let context = ServiceContext::new(&f.f.scope, &f.service)?;
    let checked = quote.check(&context, &quote.quote_id, 1176)?;
    let terminal = TerminalContext::new(&context, &checked, &reservation)?;
    let statement = SignedSettlement::issue(
        SettlementClaims {
            version: 1,
            account_scope: f.f.scope.id()?,
            service_policy: f.service.id().clone(),
            reservation: reservation.clone(),
            job_binding: proposal.job.id()?,
            original_window_start_ms: 0,
            outcome: ServiceOutcome::NotStarted,
            resources: resources(0),
            interval: None,
            output: None,
            issued_at_ms: 1177,
            issuer: f.f.scope.issuer.clone(),
        },
        &terminal,
        &f.f.issuer,
    )?;
    owner.settle_service(&statement, 1177)?;
    assert_eq!(owner.mixed_status(1177)?.available, expected);
    assert_eq!(owner.mixed_status(1177)?.held, PoolAmounts::default());
    let before = durable(&f)?;
    owner.settle_service(&statement, 1177)?;
    assert_eq!(durable(&f)?, before);
    let owner = f.reopen(owner)?;
    assert_eq!(owner.mixed_status(1177)?.available, expected);
    assert_eq!(
        owner.mixed_status(1177)?.earned_fractional_resource_time,
        93
    );
    Ok(())
}

#[test]
fn mixed_cpu_wallet_ceiling_refuses_valid_signed_import_without_changing_floors() -> Result<()> {
    let f = MixedFixture::new()?;
    let mut owner = f.create()?;
    let recharge = owner.issue_mixed_recharge(&f.f.issuer, 950, 950)?;
    owner.accept_mixed_recharge(&recharge, 950)?;
    let grant = SignedCharisGrant::issue(
        CharisGrantClaims {
            version: 1,
            account_scope: f.f.scope.id()?,
            eligibility_policy: f.signed.claims.charis_eligibility_policy.clone(),
            eligibility_decision: Digest::hash(b"synthetic CPU wallet Charis decision"),
            window_start_ms: 0,
            issued_at_ms: 950,
            expires_at_ms: 1950,
        },
        &f.f.scope,
        &f.f.issuer,
    )?;
    owner.claim_charis_approved(&grant, 950)?;
    for sequence in 1..=3 {
        let start = 1000 + (sequence - 1) * 175;
        let (evidence, pin) = f.evidence(
            format!("synthetic wallet CPU job {sequence}").as_bytes(),
            sequence,
            start,
        )?;
        let quote = owner.prepare_recorded_cpu_earning_quote(&evidence, &pin, start + 175)?;
        let import = f.import(quote, evidence, &pin, start + 175)?;
        owner.accept_recorded_cpu_earning(&import, &pin, start + 175)?;
    }
    let status = owner.mixed_status(1525)?;
    assert_eq!(
        status.available,
        PoolAmounts {
            rested: 4,
            charis: 3,
            earned: 5
        }
    );
    assert_eq!(status.earned_fractional_resource_time, 79);
    let (evidence, pin) = f.evidence(b"valid signed CPU job beyond wallet", 4, 1525)?;
    let quote = owner.prepare_recorded_cpu_earning_quote(&evidence, &pin, 1700)?;
    let import = f.import(quote, evidence, &pin, 1700)?;
    let before = durable(&f)?;
    let selected = owner.selection()?;
    denied(
        owner
            .accept_recorded_cpu_earning(&import, &pin, 1700)
            .unwrap_err(),
    );
    assert_eq!(owner.selection()?, selected);
    assert_eq!(durable(&f)?, before);
    assert_eq!(owner.mixed_status(1700)?.available, status.available);
    assert_eq!(
        owner.mixed_status(1700)?.earned_fractional_resource_time,
        79
    );
    Ok(())
}

#[test]
fn mixed_cpu_import_rechecks_real_witness_and_does_not_revive_poisoned_owner() -> Result<()> {
    let f = MixedFixture::new()?;
    let mut owner = f.create()?;
    let (evidence, pin) = f.evidence(b"synthetic witnessed CPU import", 1, 1000)?;
    let quote = owner.prepare_recorded_cpu_earning_quote(&evidence, &pin, 1175)?;
    let import = f.import(quote, evidence, &pin, 1175)?;
    let selected = owner.selection()?;
    let path = f
        .root
        .path()
        .join("witness")
        .join(format!("{:016x}.witness", selected.head.entries));
    let original = fs::read(&path)?;
    let mut changed = original.clone();
    *changed
        .last_mut()
        .context("Original witness record empty")? ^= 1;
    fs::write(&path, changed)?;
    let damaged = durable(&f)?;
    denied(
        owner
            .accept_recorded_cpu_earning(&import, &pin, 1175)
            .unwrap_err(),
    );
    assert_eq!(durable(&f)?, damaged);
    fs::write(&path, original)?;
    let restored = durable(&f)?;
    denied(
        owner
            .accept_recorded_cpu_earning(&import, &pin, 1175)
            .unwrap_err(),
    );
    assert_eq!(durable(&f)?, restored);
    drop(owner);
    let mut reopened = SharedAccountOwner::open(
        &f.root.path().join("account"),
        &PRIVATE,
        &f.f.scope,
        &f.root.path().join("witness"),
        PASSWORD,
        &selected,
    )?;
    assert!(matches!(
        reopened.accept_recorded_cpu_earning(&import, &pin, 1175)?,
        AcceptOutcome::Credited { amount: 1, .. }
    ));
    assert_eq!(reopened.mixed_status(1175)?.available.earned, 1);
    Ok(())
}
