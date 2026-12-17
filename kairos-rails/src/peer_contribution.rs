//! Useful-result acceptance bound to actual, cleaned-up local worker evidence.
//!
//! The available complete duration is parent-observed *supervision* time. CPU
//! samples are explicitly lower bounds, not final process accounting; RSS peaks
//! are not RAM occupancy integrals. This adapter therefore prepares only an
//! explicitly configured sharing-duration quote. It issues no Timē and refuses
//! a policy requiring presently unavailable complete CPU/RAM/storage/transfer
//! metering. A pinned issuer must separately accept usefulness and eligibility.
use crate::{
    peer_chronos::{object, Contribution, Interval, ResourceTime},
    peer_governance::{Digest, PublicKey, Signature},
    peer_turns::{Scope, TimeReceiptClaims, MAX_VALUE},
    peer_work::{JobStatus, TaskResult, WorkManager},
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};

mod account;
mod cpu_earning;
mod reviewed;
mod sampled_cpu;
mod storage_challenge;
mod useful_delivery;
mod verified_cited_search;
pub use account::{
    PreparedUsefulSharingQuote, PreparedUsefulSharingReview, UsefulSharingReviewInput,
};
pub use cpu_earning::{
    PreparedCpuEarningQuote, SignedCitedSearchCpuEarningImport, MAX_CPU_EARNING_IMPORT_BYTES,
};
pub use reviewed::ReviewedUsefulSharingDecision;
pub use sampled_cpu::{SampledCpuAcceptanceClaims, SignedSampledCpuAcceptance};
pub use storage_challenge::{StorageReadChallenge, VerifiedStorageRead};
pub use useful_delivery::coalesced;
pub use useful_delivery::{
    DeliveryProof, DeliverySelection, SignedDeliveryRequest, SignedDeliveryResponse,
    VerifiedUsefulDelivery, MAX_DELIVERY_PROOF_BYTES, MAX_USEFUL_DELIVERY_BYTES,
};
pub use verified_cited_search::{
    CitedSearchCpuEvidencePolicyClaims, CitedSearchCriterion, PreparedVerifiedSearchCpuQuote,
    SignedCitedSearchCpuEvidence, SignedCitedSearchCpuEvidencePolicy,
    VerifiedCitedSearchCpuEvidence, VerifiedCitedSearchCpuEvidencePolicy,
    VerifiedCitedSearchResult, VerifiedCurrentCitedSearch, MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES,
};

pub const MAX_ACCEPTANCE_BYTES: usize = 4096;
const ACCEPTANCE_DOMAIN: &[u8] = b"kairos-useful-work-acceptance-v1\0";

/// Created solely from the parent's current completed output and cleanup proof.
/// No Deserialize/public constructor accepts observations supplied by a peer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ObservedWork {
    job: Digest,
    generation: u64,
    approved_release: Digest,
    accepted_result: Digest,
    supervision_elapsed_micros: u64,
    sampled_cpu_lower_bound_micros: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sampled_memory: Option<SampledMemory>,
    cpu_accounting_complete: bool,
    ram_occupancy_integral_available: bool,
    storage_retention_integral_available: bool,
    served_volume_available: bool,
}
impl ObservedWork {
    pub fn id(&self) -> Result<Digest> {
        let mut bytes = b"kairos-parent-observed-useful-work-v1\0".to_vec();
        bytes.extend(serde_json::to_vec(self)?);
        Ok(Digest::hash(bytes))
    }
    pub fn job(&self) -> &Digest {
        &self.job
    }
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
    pub fn accepted_result(&self) -> &Digest {
        &self.accepted_result
    }
    pub fn supervision_elapsed_micros(&self) -> u64 {
        self.supervision_elapsed_micros
    }
    pub fn sampled_memory(&self) -> Option<&SampledMemory> {
        self.sampled_memory.as_ref()
    }
}

/// Exact retained parent samples from the useful job's owned child. The sample
/// window starts when its sampler was created, after spawn; it does not cover
/// the whole supervision interval. RSS and its observed peak are byte counts,
/// never an occupancy integral, physical device reservation or earning amount.
/// Missing resident/peak fields stay unknown even when the child was reaped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SampledMemory {
    samples: u64,
    observed_wall_micros: u64,
    last_resident_bytes: Option<u64>,
    peak_resident_bytes: Option<u64>,
}
impl SampledMemory {
    fn from_usage(usage: &crate::peer_usage::UsageView) -> Result<Self> {
        ensure!(
            usage.measurement_scope == "linux_owned_child_procfs_samples"
                && (1..=MAX_VALUE).contains(&usage.samples)
                && usage.cpu_micros <= MAX_VALUE
                && usage.observed_wall_micros <= MAX_VALUE
                && usage.resident_bytes.is_none_or(|bytes| bytes <= MAX_VALUE)
                && usage
                    .peak_resident_bytes
                    .is_none_or(|bytes| bytes <= MAX_VALUE),
            "Useful job resource samples differ from the bounded parent-owned measurement scope"
        );
        Ok(Self {
            samples: usage.samples,
            observed_wall_micros: usage.observed_wall_micros,
            last_resident_bytes: usage.resident_bytes,
            peak_resident_bytes: usage.peak_resident_bytes,
        })
    }
    pub fn samples(&self) -> u64 {
        self.samples
    }
    pub fn observed_wall_micros(&self) -> u64 {
        self.observed_wall_micros
    }
    pub fn last_resident_bytes(&self) -> Option<u64> {
        self.last_resident_bytes
    }
    pub fn peak_resident_bytes(&self) -> Option<u64> {
        self.peak_resident_bytes
    }
}

/// Hashes only the useful result, never treating child-reported timers as facts.
pub fn result_id(result: &TaskResult) -> Result<Digest> {
    let mut bytes = b"kairos-accepted-work-result-v1\0".to_vec();
    bytes.extend(serde_json::to_vec(result)?);
    Ok(Digest::hash(bytes))
}

impl WorkManager {
    /// Explicit result acceptance is required. Running, canceled, failed,
    /// unreaped, device-cleanup-uncertain or revoked work yields no observation.
    /// This read neither starts work nor signs or imports a contribution receipt.
    pub fn observe_accepted_result(
        &self,
        job: &Digest,
        accepted_result: &Digest,
    ) -> Result<Option<ObservedWork>> {
        let Some(output) = self.completed_output(job)? else {
            return Ok(None);
        };
        ensure!(
            result_id(&output.result)? == *accepted_result,
            "Accepted result differs from the parent's verified completed result"
        );
        let Some(cleanup) = self.cleanup_view(job)? else {
            return Ok(None);
        };
        ensure!(
            cleanup.job == output.job_id
                && cleanup.generation == output.generation
                && cleanup.release_id == output.release_id
                && cleanup.status == JobStatus::Completed
                && cleanup.spawned,
            "Completed result differs from the actual worker cleanup binding"
        );
        let Some(receipt) = cleanup.receipt else {
            return Ok(None);
        };
        ensure!(
            receipt.parent_wall_micros <= MAX_VALUE,
            "Observed supervision duration exceeds representation bound"
        );
        // Recheck current authority/generation after obtaining cleanup. The
        // returned evidence is historical; it supplies no continuing authority.
        if self.completed_output(job)?.as_ref() != Some(&output) {
            return Ok(None);
        }
        let sampled_memory = cleanup
            .last_observed_usage
            .as_ref()
            .map(SampledMemory::from_usage)
            .transpose()?;
        Ok(Some(ObservedWork {
            job: output.job_id,
            generation: output.generation,
            approved_release: output.release_id,
            accepted_result: accepted_result.clone(),
            supervision_elapsed_micros: receipt.parent_wall_micros,
            sampled_cpu_lower_bound_micros: cleanup
                .last_observed_usage
                .map(|usage| usage.cpu_micros),
            sampled_memory,
            cpu_accounting_complete: false,
            ram_occupancy_integral_available: false,
            storage_retention_integral_available: false,
            served_volume_available: false,
        }))
    }
}

/// The issuer explicitly accepts the result and a bounded eligible interval.
/// Mapping monotonic supervision duration into UTC remains an issuer decision,
/// not a clock proof. No interval may exceed the actual measured duration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsefulAcceptanceClaims {
    pub version: u8,
    pub account_scope: Digest,
    pub observed_work: Digest,
    pub accepted_result: Digest,
    pub issued_at_ms: u64,
    #[serde(deserialize_with = "object")]
    pub eligible_interval: Interval,
}
impl UsefulAcceptanceClaims {
    fn validate_shape(&self) -> Result<()> {
        ensure!(
            self.version == 1,
            "Unsupported useful-result acceptance version"
        );
        ensure!(
            self.issued_at_ms <= MAX_VALUE
                && (1..=MAX_VALUE).contains(&self.eligible_interval.sequence)
                && self.eligible_interval.start_ms < self.eligible_interval.end_ms
                && self.eligible_interval.end_ms <= self.issued_at_ms,
            "Useful-result acceptance has an invalid timestamp, sequence or positive interval"
        );
        bounded(self)?;
        Ok(())
    }
    fn check(&self, scope: &Scope, observed: &ObservedWork) -> Result<()> {
        self.check_recorded(
            scope,
            &observed.id()?,
            &observed.accepted_result,
            observed.supervision_elapsed_micros,
        )
    }
    // Pure validation of an explicitly recorded declaration. This cannot
    // construct a live observation or renew WorkManager completion authority.
    fn check_recorded(
        &self,
        scope: &Scope,
        observation_id: &Digest,
        accepted_result: &Digest,
        supervision_elapsed_micros: u64,
    ) -> Result<()> {
        scope.validate()?;
        self.validate_shape()?;
        ensure!(
            self.account_scope == scope.id()?
                && self.observed_work == *observation_id
                && self.accepted_result == *accepted_result,
            "Useful-result acceptance differs from independently selected account or observed work"
        );
        let sharing_ms = self
            .eligible_interval
            .end_ms
            .checked_sub(self.eligible_interval.start_ms)
            .context("Eligible sharing interval regressed")?;
        self.eligible_interval.validate(
            scope.policy.window_start(self.issued_at_ms)?,
            scope.policy.window_end(self.issued_at_ms)?,
            self.issued_at_ms,
            sharing_ms,
        )?;
        ensure!(
            u128::from(sharing_ms) * 1000 <= u128::from(supervision_elapsed_micros),
            "Eligible sharing exceeds actual parent-observed supervision duration"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUsefulAcceptance {
    #[serde(deserialize_with = "object")]
    pub claims: UsefulAcceptanceClaims,
    pub signature: Signature,
}
impl SignedUsefulAcceptance {
    /// Explicit issuer action, separate from local result acceptance and quoting.
    pub fn issue(
        claims: UsefulAcceptanceClaims,
        scope: &Scope,
        observed: &ObservedWork,
        issuer: &SigningKey,
    ) -> Result<Self> {
        claims.check(scope, observed)?;
        ensure!(
            scope.issuer == PublicKey::from_signing_key(issuer),
            "Useful-result signing key differs from independently pinned issuer"
        );
        let signature: EcdsaSignature = issuer.sign(&signing_bytes(&claims)?);
        let signature = signature.normalize_s();
        let acceptance = Self {
            claims,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        acceptance.canonical_bytes()?;
        Ok(acceptance)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate_shape()?;
        bounded(self)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_ACCEPTANCE_BYTES && bytes.first() == Some(&b'{'),
            "Useful-result acceptance must be a bounded canonical object"
        );
        let acceptance: Self = serde_json::from_slice(bytes)?;
        ensure!(
            acceptance.canonical_bytes()? == bytes,
            "Noncanonical useful-result acceptance bytes"
        );
        Ok(acceptance)
    }
    /// Prepare unsigned claims for the existing retained quote/sign/import flow.
    /// Only positive sharing-duration weights are currently supported here;
    /// sampled CPU and peak RSS cannot fill missing exact resource integrals.
    pub fn prepare_time_claims(
        &self,
        scope: &Scope,
        observed: &ObservedWork,
        carry_in: u64,
        at_ms: u64,
    ) -> Result<TimeReceiptClaims> {
        self.canonical_bytes()?;
        self.claims.check(scope, observed)?;
        ensure!(
            self.claims.issued_at_ms <= at_ms
                && scope.policy.window_start(self.claims.issued_at_ms)?
                    == scope.policy.window_start(at_ms)?,
            "Useful-result acceptance is outside the current expiry window"
        );
        let key = VerifyingKey::from_sec1_bytes(&hex::decode(scope.issuer.as_str())?)?;
        let signature =
            EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(self.signature.as_str())?)?;
        key.verify(&signing_bytes(&self.claims)?, &signature)
            .context("Invalid independently pinned useful-result acceptance signature")?;
        let rates = scope
            .policy
            .earning
            .as_ref()
            .context("Creator resource-time earning rates are unconfigured")?;
        ensure!(
            rates.weights.sharing_ms > 0
                && rates.weights.cpu_ms == 0
                && rates.weights.ram_mib_ms == 0
                && rates.weights.storage_mib_ms == 0
                && rates.weights.served_bytes == 0,
            "Configured earning requires complete resource metering unavailable for this observation"
        );
        let interval = self.claims.eligible_interval.clone();
        let contribution = Contribution {
            rates: rates.id()?,
            resources: ResourceTime {
                sharing_ms: interval.end_ms - interval.start_ms,
                // These zeros are excluded by the checked zero policy weights;
                // they are not presented as measurements of unused resources.
                ..ResourceTime::default()
            },
            interval,
            carry_in,
        };
        contribution.quote(
            rates,
            scope.policy.window_start(at_ms)?,
            scope.policy.window_end(at_ms)?,
            self.claims.issued_at_ms,
        )?;
        Ok(TimeReceiptClaims {
            room: scope.room.clone(),
            member: scope.member.clone(),
            issued_at_ms: self.claims.issued_at_ms,
            job: observed.job.clone(),
            approved_release: observed.approved_release.clone(),
            contribution,
        })
    }
}

fn bounded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= MAX_ACCEPTANCE_BYTES,
        "Useful-result acceptance exceeds four KiB"
    );
    Ok(bytes)
}
fn signing_bytes(claims: &UsefulAcceptanceClaims) -> Result<Vec<u8>> {
    let mut bytes = ACCEPTANCE_DOMAIN.to_vec();
    bytes.extend(bounded(claims)?);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{peer_chronos::Rates, peer_turns::Policy};

    // Synthetic explicit test rates, never creator-selected economic defaults.
    fn fixture() -> Result<(Scope, ObservedWork, UsefulAcceptanceClaims, SigningKey)> {
        let issuer = SigningKey::from_slice(&[81; 32])?;
        let mut policy = Policy::new(7, 3)?;
        policy.earning = Some(Rates {
            version: 1,
            weights: ResourceTime {
                sharing_ms: 1,
                ..ResourceTime::default()
            },
            max_resources: ResourceTime {
                sharing_ms: 1000,
                ..ResourceTime::default()
            },
            resource_time_per_turn: 100,
            max_credit_per_receipt: 10,
            max_credit_per_window: 20,
        });
        let scope = Scope {
            room: "synthetic_observed_work_room".into(),
            member: PublicKey::from_signing_key(&SigningKey::from_slice(&[82; 32])?),
            issuer: PublicKey::from_signing_key(&issuer),
            policy,
        };
        let observed = ObservedWork {
            job: Digest::hash(b"actual_test_job"),
            generation: 4,
            approved_release: Digest::hash(b"test_release"),
            accepted_result: Digest::hash(b"explicitly_accepted_result"),
            supervision_elapsed_micros: 175_999,
            sampled_cpu_lower_bound_micros: Some(10_000),
            sampled_memory: None,
            cpu_accounting_complete: false,
            ram_occupancy_integral_available: false,
            storage_retention_integral_available: false,
            served_volume_available: false,
        };
        let claims = UsefulAcceptanceClaims {
            version: 1,
            account_scope: scope.id()?,
            observed_work: observed.id()?,
            accepted_result: observed.accepted_result.clone(),
            issued_at_ms: 1175,
            eligible_interval: Interval {
                sequence: 1,
                start_ms: 1000,
                end_ms: 1175,
            },
        };
        Ok((scope, observed, claims, issuer))
    }

    #[test]
    fn accepted_measurement_prepares_exact_unsigned_claims_without_repricing_or_roundup(
    ) -> Result<()> {
        let (scope, observed, claims, issuer) = fixture()?;
        let accepted = SignedUsefulAcceptance::issue(claims, &scope, &observed, &issuer)?;
        let prepared = accepted.prepare_time_claims(&scope, &observed, 0, 1175)?;
        assert_eq!(prepared.job, *observed.job());
        assert_eq!(prepared.approved_release, observed.approved_release);
        assert_eq!(prepared.contribution.resources.sharing_ms, 175);
        assert_eq!(prepared.contribution.resources.cpu_ms, 0);
        let quote = prepared.contribution.quote(
            scope.policy.earning.as_ref().unwrap(),
            0,
            259_200_000,
            1175,
        )?;
        assert_eq!(quote.amount, 1);
        assert_eq!(quote.carry_out, 75);
        let public = serde_json::to_value(&observed)?;
        assert_eq!(public["cpu_accounting_complete"], false);
        assert_eq!(public["sampled_cpu_lower_bound_micros"], 10_000);
        assert!(public.get("sampled_memory").is_none());
        assert!(public.get("query").is_none());
        assert!(public.get("pid").is_none());
        Ok(())
    }

    #[test]
    fn useful_sampled_memory_is_exact_unknown_preserving_and_bound_to_acceptance() -> Result<()> {
        let (scope, mut observed, mut claims, issuer) = fixture()?;
        let mut usage = crate::peer_usage::UsageView {
            measurement_scope: "linux_owned_child_procfs_samples",
            samples: 3,
            cpu_micros: 10_000,
            resident_bytes: Some(1537),
            peak_resident_bytes: Some(4097),
            observed_wall_micros: 160_003,
        };
        observed.sampled_memory = Some(SampledMemory::from_usage(&usage)?);
        claims.observed_work = observed.id()?;
        let accepted = SignedUsefulAcceptance::issue(claims, &scope, &observed, &issuer)?;
        let prepared = accepted.prepare_time_claims(&scope, &observed, 0, 1175)?;
        assert_eq!(prepared.contribution.resources.ram_mib_ms, 0);
        assert!(!observed.ram_occupancy_integral_available);
        let memory = observed.sampled_memory().unwrap();
        assert_eq!(memory.samples(), 3);
        assert_eq!(memory.observed_wall_micros(), 160_003);
        assert_eq!(memory.last_resident_bytes(), Some(1537));
        assert_eq!(memory.peak_resident_bytes(), Some(4097));
        usage.resident_bytes = None;
        let unknown = SampledMemory::from_usage(&usage)?;
        assert_eq!(unknown.last_resident_bytes(), None);
        assert_eq!(unknown.peak_resident_bytes(), Some(4097));
        observed.sampled_memory = Some(unknown);
        assert!(accepted
            .prepare_time_claims(&scope, &observed, 0, 1175)
            .is_err());
        for case in 0..7 {
            let mut invalid = usage.clone();
            match case {
                0 => invalid.measurement_scope = "child_declared",
                1 => invalid.samples = 0,
                2 => invalid.samples = MAX_VALUE + 1,
                3 => invalid.cpu_micros = MAX_VALUE + 1,
                4 => invalid.resident_bytes = Some(MAX_VALUE + 1),
                5 => invalid.peak_resident_bytes = Some(MAX_VALUE + 1),
                _ => invalid.observed_wall_micros = MAX_VALUE + 1,
            }
            assert!(SampledMemory::from_usage(&invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn pinned_acceptance_rejects_changed_measurement_result_scope_and_signer() -> Result<()> {
        let (scope, observed, claims, issuer) = fixture()?;
        let accepted = SignedUsefulAcceptance::issue(claims.clone(), &scope, &observed, &issuer)?;
        let mut changed = observed.clone();
        changed.supervision_elapsed_micros += 1;
        assert!(accepted
            .prepare_time_claims(&scope, &changed, 0, 1175)
            .is_err());
        changed = observed.clone();
        changed.accepted_result = Digest::hash(b"different_result");
        assert!(accepted
            .prepare_time_claims(&scope, &changed, 0, 1175)
            .is_err());
        let mut changed_scope = scope.clone();
        changed_scope.member = PublicKey::from_signing_key(&SigningKey::from_slice(&[83; 32])?);
        assert!(accepted
            .prepare_time_claims(&changed_scope, &observed, 0, 1175)
            .is_err());
        assert!(SignedUsefulAcceptance::issue(
            claims,
            &scope,
            &observed,
            &SigningKey::from_slice(&[84; 32])?
        )
        .is_err());
        let mut changed_acceptance = accepted;
        changed_acceptance.claims.eligible_interval.start_ms += 1;
        assert!(changed_acceptance
            .prepare_time_claims(&scope, &observed, 0, 1175)
            .is_err());
        Ok(())
    }

    #[test]
    fn incomplete_cpu_ram_storage_and_bandwidth_observations_cannot_fill_weighted_rates(
    ) -> Result<()> {
        let (scope, observed, _, issuer) = fixture()?;
        for resource in 0..4 {
            let mut scoped = scope.clone();
            let rates = scoped.policy.earning.as_mut().unwrap();
            match resource {
                0 => {
                    rates.weights.cpu_ms = 1;
                    rates.max_resources.cpu_ms = 1000;
                }
                1 => {
                    rates.weights.ram_mib_ms = 1;
                    rates.max_resources.ram_mib_ms = 1000;
                }
                2 => {
                    rates.weights.storage_mib_ms = 1;
                    rates.max_resources.storage_mib_ms = 1000;
                }
                _ => {
                    rates.weights.served_bytes = 1;
                    rates.max_resources.served_bytes = 1000;
                }
            }
            let claims = UsefulAcceptanceClaims {
                version: 1,
                account_scope: scoped.id()?,
                observed_work: observed.id()?,
                accepted_result: observed.accepted_result.clone(),
                issued_at_ms: 1175,
                eligible_interval: Interval {
                    sequence: 1,
                    start_ms: 1000,
                    end_ms: 1175,
                },
            };
            let accepted = SignedUsefulAcceptance::issue(claims, &scoped, &observed, &issuer)?;
            assert!(accepted
                .prepare_time_claims(&scoped, &observed, 0, 1175)
                .is_err());
        }
        Ok(())
    }

    #[test]
    fn actual_duration_positive_interval_current_window_and_explicit_rates_are_required(
    ) -> Result<()> {
        let (scope, observed, claims, issuer) = fixture()?;
        let mut excessive = claims.clone();
        excessive.eligible_interval.start_ms = 999;
        assert!(SignedUsefulAcceptance::issue(excessive, &scope, &observed, &issuer).is_err());
        let mut zero = claims.clone();
        zero.eligible_interval.start_ms = zero.eligible_interval.end_ms;
        assert!(SignedUsefulAcceptance::issue(zero, &scope, &observed, &issuer).is_err());
        let accepted = SignedUsefulAcceptance::issue(claims, &scope, &observed, &issuer)?;
        assert!(accepted
            .prepare_time_claims(&scope, &observed, 0, 1174)
            .is_err());
        assert!(accepted
            .prepare_time_claims(&scope, &observed, 0, 259_200_000)
            .is_err());
        let mut unconfigured = scope;
        unconfigured.policy.earning = None;
        let mut unavailable = accepted.claims;
        unavailable.account_scope = unconfigured.id()?;
        let accepted =
            SignedUsefulAcceptance::issue(unavailable, &unconfigured, &observed, &issuer)?;
        assert!(accepted
            .prepare_time_claims(&unconfigured, &observed, 0, 1175)
            .is_err());
        Ok(())
    }

    #[test]
    fn canonical_issuer_action_binds_actual_signature_to_selected_scope_and_observation(
    ) -> Result<()> {
        use p256::ecdsa::{signature::Verifier, VerifyingKey};
        let (scope, observed, claims, issuer) = fixture()?;
        let accepted = SignedUsefulAcceptance::issue(claims.clone(), &scope, &observed, &issuer)?;
        let raw = accepted.canonical_bytes()?;
        assert_eq!(SignedUsefulAcceptance::parse_canonical(&raw)?, accepted);
        let key = VerifyingKey::from_sec1_bytes(&hex::decode(scope.issuer.as_str())?)?;
        let signature =
            EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(accepted.signature.as_str())?)?;
        key.verify(&signing_bytes(&accepted.claims)?, &signature)?;
        assert!(SignedUsefulAcceptance::issue(
            claims.clone(),
            &scope,
            &observed,
            &SigningKey::from_slice(&[84; 32])?
        )
        .is_err());
        let mut changed = observed.clone();
        changed.accepted_result = Digest::hash(b"unaccepted actual result");
        assert!(SignedUsefulAcceptance::issue(claims.clone(), &scope, &changed, &issuer).is_err());
        let mut altered = accepted.claims;
        altered.eligible_interval.start_ms += 1;
        assert!(key.verify(&signing_bytes(&altered)?, &signature).is_err());
        Ok(())
    }

    #[test]
    fn canonical_acceptance_rejects_aliases_duplicates_whitespace_and_oversized_data() -> Result<()>
    {
        let (scope, observed, claims, issuer) = fixture()?;
        let accepted = SignedUsefulAcceptance::issue(claims, &scope, &observed, &issuer)?;
        let raw = accepted.canonical_bytes()?;
        assert_eq!(SignedUsefulAcceptance::parse_canonical(&raw)?, accepted);
        let duplicate = String::from_utf8(raw.clone())?.replacen(
            "\"version\":1",
            "\"version\":1,\"version\":1",
            1,
        );
        assert!(SignedUsefulAcceptance::parse_canonical(duplicate.as_bytes()).is_err());
        let unsupported =
            String::from_utf8(raw.clone())?.replacen("\"version\":1", "\"version\":2", 1);
        assert!(SignedUsefulAcceptance::parse_canonical(unsupported.as_bytes()).is_err());
        let mut spaced = raw;
        spaced.push(b'\n');
        assert!(SignedUsefulAcceptance::parse_canonical(&spaced).is_err());
        assert!(SignedUsefulAcceptance::parse_canonical(b"[]").is_err());
        assert!(
            SignedUsefulAcceptance::parse_canonical(&vec![b' '; MAX_ACCEPTANCE_BYTES + 1]).is_err()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn prepared_original_job_cannot_receive_second_credit_after_retained_reopen() -> Result<()> {
        use crate::peer_turns::{AcceptOutcome, Ledger, Receipt};
        let (scope, observed, claims, issuer) = fixture()?;
        let accepted = SignedUsefulAcceptance::issue(claims.clone(), &scope, &observed, &issuer)?;
        let prepared = accepted.prepare_time_claims(&scope, &observed, 0, 1175)?;
        let receipt = Receipt::issue_time(prepared.clone(), &scope.policy, &issuer)?;
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path().join("private_observed_ledger");
        let private_context = [87; 32];
        let mut ledger = Ledger::create(&directory, &private_context, &scope)?;
        let before = ledger.view(1175)?;
        ledger.quote(&prepared, 1175)?;
        assert_eq!(ledger.view(1175)?, before);
        assert!(matches!(
            ledger.accept(&receipt, 1175)?,
            AcceptOutcome::Credited { amount: 1, .. }
        ));
        assert!(matches!(
            ledger.accept(&receipt, 1175)?,
            AcceptOutcome::Duplicate { .. }
        ));
        assert_eq!(ledger.view(1175)?.balance, 1);
        drop(ledger);
        let mut reopened = Ledger::open(&directory, &private_context, &scope)?;
        assert!(matches!(
            reopened.accept(&receipt, 1175)?,
            AcceptOutcome::Duplicate { .. }
        ));
        let mut repeated = claims;
        repeated.issued_at_ms = 1350;
        repeated.eligible_interval = Interval {
            sequence: 2,
            start_ms: 1175,
            end_ms: 1350,
        };
        let repeated = SignedUsefulAcceptance::issue(repeated, &scope, &observed, &issuer)?;
        let repeated = repeated.prepare_time_claims(&scope, &observed, 75, 1350)?;
        assert!(reopened.quote(&repeated, 1350).is_err());
        let repeated = Receipt::issue_time(repeated, &scope.policy, &issuer)?;
        assert!(reopened.accept(&repeated, 1350).is_err());
        assert_eq!(reopened.view(1350)?.balance, 1);
        assert_eq!(reopened.view(259_200_000)?.balance, 0);
        assert_eq!(
            reopened.view(259_200_000)?.chronos.unwrap().last_sequence,
            1
        );
        Ok(())
    }
}
