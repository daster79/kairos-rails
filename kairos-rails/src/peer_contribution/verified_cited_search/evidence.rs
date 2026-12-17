//! Private durable signed declarations, never restored live worker authority.
//! Search output is independently recomputed; parent CPU samples and UTC mapping
//! remain issuer-attested. Payloads contain the requested private input/output.
use super::*;
use crate::{
    peer_chronos::{object, Interval, ResourceTime},
    peer_governance::{PublicKey, Signature},
    peer_turns::MAX_VALUE,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, VerifyingKey,
};
use serde::Deserialize;

pub const MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES: usize = 256 * 1024;
const MAX_POLICY_BYTES: usize = 4096;
const POLICY_ID: &[u8] = b"kairos-cited-search-cpu-evidence-policy-id-v1\0";
const POLICY_SIGNATURE: &[u8] = b"kairos-cited-search-cpu-evidence-policy-signature-v1\0";
const EVIDENCE_SIGNATURE: &[u8] = b"kairos-recorded-cited-search-cpu-evidence-signature-v1\0";
const EVIDENCE_ID: &[u8] = b"kairos-recorded-cited-search-cpu-evidence-id-v1\0";

fn encoded<T: Serialize>(value: &T, maximum: usize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= maximum,
        "Cited-search CPU evidence exceeds byte bound"
    );
    Ok(bytes)
}
fn domain_bytes<T: Serialize>(domain: &[u8], value: &T, maximum: usize) -> Result<Vec<u8>> {
    let mut bytes = domain.to_vec();
    bytes.extend(encoded(value, maximum)?);
    Ok(bytes)
}
fn signature<T: Serialize>(
    domain: &[u8],
    value: &T,
    maximum: usize,
    key: &SigningKey,
) -> Result<Signature> {
    let signed: EcdsaSignature = key.sign(&domain_bytes(domain, value, maximum)?);
    let signed = signed.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(signed.to_bytes()))
}
fn verify_signature<T: Serialize>(
    domain: &[u8],
    value: &T,
    maximum: usize,
    signed: &Signature,
    scope: &Scope,
) -> Result<()> {
    let key = VerifyingKey::from_sec1_bytes(&hex::decode(scope.issuer.as_str())?)?;
    let signed = EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(signed.as_str())?)?;
    key.verify(&domain_bytes(domain, value, maximum)?, &signed)
        .context("Invalid selected cited-search CPU evidence signature")
}

/// One exact requested job and usefulness criterion, separately selected by
/// policy digest. No amount, earning rate or default mixed-account authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CitedSearchCpuEvidencePolicyClaims {
    pub version: u8,
    pub account_scope: Digest,
    pub input: Digest,
    pub required_document: Digest,
    pub minimum_hits: usize,
    pub maximum_eligible_cpu_ms: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}
impl CitedSearchCpuEvidencePolicyClaims {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 1
                && (1..=MAX_HITS).contains(&self.minimum_hits)
                && (1..=MAX_VALUE).contains(&self.maximum_eligible_cpu_ms)
                && self.issued_at_ms < self.expires_at_ms
                && self.expires_at_ms <= MAX_VALUE,
            "Invalid bounded cited-search CPU evidence policy"
        );
        encoded(self, MAX_POLICY_BYTES)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        Ok(Digest::hash(domain_bytes(
            POLICY_ID,
            self,
            MAX_POLICY_BYTES,
        )?))
    }
    fn check(&self, scope: &Scope, at_ms: u64) -> Result<()> {
        self.validate()?;
        scope.validate()?;
        ensure!(
            scope.member != scope.issuer && self.account_scope == scope.id()?,
            "CPU evidence policy differs from distinct selected account roles"
        );
        ensure!(
            self.issued_at_ms <= at_ms
                && at_ms < self.expires_at_ms
                && scope.policy.window_start(self.issued_at_ms)?
                    == scope.policy.window_start(at_ms)?
                && scope.policy.window_start(self.expires_at_ms - 1)?
                    == scope.policy.window_start(at_ms)?,
            "CPU evidence policy is outside its original half-open account window"
        );
        Ok(())
    }
    fn criterion(&self, input: &TaskInput) -> Result<CitedSearchCriterion> {
        ensure!(
            input.id()? == self.input,
            "CPU evidence input differs from selected policy"
        );
        CitedSearchCriterion::select(input, self.required_document.clone(), self.minimum_hits)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCitedSearchCpuEvidencePolicy {
    #[serde(deserialize_with = "object")]
    pub claims: CitedSearchCpuEvidencePolicyClaims,
    pub signature: Signature,
}
impl SignedCitedSearchCpuEvidencePolicy {
    pub fn issue(
        claims: CitedSearchCpuEvidencePolicyClaims,
        scope: &Scope,
        issuer: &SigningKey,
    ) -> Result<Self> {
        claims.check(scope, claims.issued_at_ms)?;
        ensure!(
            scope.issuer == PublicKey::from_signing_key(issuer),
            "CPU evidence policy signer differs"
        );
        let signature = signature(POLICY_SIGNATURE, &claims, MAX_POLICY_BYTES, issuer)?;
        let policy = Self { claims, signature };
        policy.canonical_bytes()?;
        Ok(policy)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        encoded(self, MAX_POLICY_BYTES)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_POLICY_BYTES && bytes.first() == Some(&b'{'),
            "CPU evidence policy requires a bounded canonical object"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical CPU evidence policy"
        );
        Ok(value)
    }
    pub fn verify(
        &self,
        scope: &Scope,
        selected_policy: &Digest,
        at_ms: u64,
    ) -> Result<VerifiedCitedSearchCpuEvidencePolicy> {
        self.canonical_bytes()?;
        self.claims.check(scope, at_ms)?;
        ensure!(
            self.claims.id()? == *selected_policy,
            "CPU evidence policy differs from independently selected digest"
        );
        verify_signature(
            POLICY_SIGNATURE,
            &self.claims,
            MAX_POLICY_BYTES,
            &self.signature,
            scope,
        )?;
        Ok(VerifiedCitedSearchCpuEvidencePolicy {
            envelope: self.clone(),
            id: selected_policy.clone(),
        })
    }
}

/// A checked selected policy, not credit, execution or current worker evidence.
pub struct VerifiedCitedSearchCpuEvidencePolicy {
    envelope: SignedCitedSearchCpuEvidencePolicy,
    id: Digest,
}
impl VerifiedCitedSearchCpuEvidencePolicy {
    pub fn id(&self) -> &Digest {
        &self.id
    }
}

// Deserializable issuer declarations are intentionally distinct from
// ObservedWork. No deserializer constructs an observation or a WorkManager.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedCpuSource {
    original_observation: Digest,
    job: Digest,
    generation: u64,
    approved_release: Digest,
    accepted_result: Digest,
    supervision_elapsed_micros: u64,
    sampled_cpu_lower_bound_micros: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedSearchCpuClaims {
    version: u8,
    #[serde(deserialize_with = "object")]
    policy: SignedCitedSearchCpuEvidencePolicy,
    #[serde(deserialize_with = "object")]
    input: TaskInput,
    #[serde(deserialize_with = "object")]
    output: TaskOutput,
    #[serde(deserialize_with = "object")]
    acceptance: SignedSampledCpuAcceptance,
    #[serde(deserialize_with = "object")]
    source: RecordedCpuSource,
}

/// Contains private requested input and output; keep the complete payload out of
/// public logs/Git. Parsing alone authenticates nothing and grants no authority.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCitedSearchCpuEvidence {
    #[serde(deserialize_with = "object")]
    claims: RecordedSearchCpuClaims,
    signature: Signature,
}
impl SignedCitedSearchCpuEvidence {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        ensure!(
            self.claims.version == 1,
            "Unsupported recorded CPU evidence version"
        );
        self.claims.policy.canonical_bytes()?;
        bounded_search(&self.claims.input)?;
        self.claims.output.verify(&self.claims.input)?;
        self.claims.acceptance.canonical_bytes()?;
        ensure!(
            (1..=MAX_VALUE).contains(&self.claims.source.supervision_elapsed_micros)
                && (1..=MAX_VALUE).contains(&self.claims.source.sampled_cpu_lower_bound_micros),
            "Recorded CPU quantities exceed positive bound"
        );
        encoded(self, MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        // Bound the complete untrusted payload before deserialization.
        ensure!(
            bytes.len() <= MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES && bytes.first() == Some(&b'{'),
            "Recorded CPU evidence requires a bounded canonical object"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical recorded CPU evidence"
        );
        Ok(value)
    }
    pub fn verify(
        &self,
        scope: &Scope,
        selected_policy: &Digest,
        at_ms: u64,
    ) -> Result<VerifiedCitedSearchCpuEvidence> {
        self.canonical_bytes()?;
        let claims = &self.claims;
        let policy = claims.policy.verify(scope, selected_policy, at_ms)?;
        verify_signature(
            EVIDENCE_SIGNATURE,
            claims,
            MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES,
            &self.signature,
            scope,
        )?;
        claims.acceptance.verify_selected_signature(scope)?;
        let verified = policy
            .envelope
            .claims
            .criterion(&claims.input)?
            .verify(&claims.input, &claims.output)?;
        let source = &claims.source;
        ensure!(
            source.job == claims.input.job_id
                && source.generation == claims.input.generation
                && source.approved_release == claims.input.release_id
                && source.accepted_result == *verified.result_id(),
            "Recorded CPU source differs from exact verified job, generation, release or result"
        );
        claims.acceptance.claims.check_recorded(
            scope,
            &source.original_observation,
            &source.accepted_result,
            source.supervision_elapsed_micros,
            Some(source.sampled_cpu_lower_bound_micros),
        )?;
        let useful = &claims.acceptance.claims.useful;
        ensure!(
            policy.envelope.claims.issued_at_ms <= useful.issued_at_ms
                && useful.issued_at_ms <= at_ms
                && useful.issued_at_ms < policy.envelope.claims.expires_at_ms
                && claims.acceptance.claims.eligible_cpu_ms
                    <= policy.envelope.claims.maximum_eligible_cpu_ms,
            "Recorded CPU approval exceeds selected policy time or CPU cap"
        );
        Ok(VerifiedCitedSearchCpuEvidence {
            id: Digest::hash(domain_bytes(
                EVIDENCE_ID,
                self,
                MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES,
            )?),
            policy: policy.id,
            job: source.job.clone(),
            approved_release: source.approved_release.clone(),
            accepted_result: source.accepted_result.clone(),
            issued_at_ms: useful.issued_at_ms,
            interval: useful.eligible_interval.clone(),
            resources: ResourceTime {
                sharing_ms: useful.eligible_interval.end_ms - useful.eligible_interval.start_ms,
                cpu_ms: claims.acceptance.claims.eligible_cpu_ms,
                ..Default::default()
            },
        })
    }
}

/// Durable verified signatures/result, not a current completion or independent
/// CPU measurement. No conversion to ObservedWork, receipt or account import.
#[derive(Debug)]
pub struct VerifiedCitedSearchCpuEvidence {
    id: Digest,
    policy: Digest,
    job: Digest,
    approved_release: Digest,
    accepted_result: Digest,
    issued_at_ms: u64,
    interval: Interval,
    resources: ResourceTime,
}
impl VerifiedCitedSearchCpuEvidence {
    pub fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }
    pub fn id(&self) -> &Digest {
        &self.id
    }
    pub fn policy(&self) -> &Digest {
        &self.policy
    }
    pub fn original_job(&self) -> &Digest {
        &self.job
    }
    pub fn approved_release(&self) -> &Digest {
        &self.approved_release
    }
    pub fn accepted_result(&self) -> &Digest {
        &self.accepted_result
    }
    pub fn declared_interval(&self) -> &Interval {
        &self.interval
    }
    pub fn declared_resources(&self) -> &ResourceTime {
        &self.resources
    }
}

impl WorkManager {
    /// Signs a private durable declaration only inside original current-output
    /// and cleanup guards. Rechecking an old policy/evidence cannot create work.
    /// Existing mixed/ordinary import rules and unsupported Mac refusal remain.
    pub fn issue_current_cited_search_cpu_evidence(
        &self,
        input: &TaskInput,
        policy: &VerifiedCitedSearchCpuEvidencePolicy,
        acceptance: &SignedSampledCpuAcceptance,
        scope: &Scope,
        issuer: &SigningKey,
        at_ms: u64,
    ) -> Result<Option<SignedCitedSearchCpuEvidence>> {
        // Build the already selected criterion without an early input refusal:
        // its original verifier runs inside both eager current-manager checks.
        let criterion = CitedSearchCriterion {
            input: policy.envelope.claims.input.clone(),
            required_document: policy.envelope.claims.required_document.clone(),
            minimum_hits: policy.envelope.claims.minimum_hits,
        };
        self.with_current_cited_search_result(input, &criterion, |verified| {
            let output = self
                .completed_output(&input.job_id)?
                .context("Current CPU evidence output unavailable")?;
            record_current_cpu(
                &verified,
                &output,
                input,
                policy,
                acceptance,
                (scope, issuer, at_ms),
            )
        })
    }
}

// Production is called only under the original current-manager guard above.
// Pure synthetic tests may use this helper; no fake manager authority is added.
fn record_current_cpu(
    verified: &VerifiedCurrentCitedSearch,
    output: &TaskOutput,
    input: &TaskInput,
    policy: &VerifiedCitedSearchCpuEvidencePolicy,
    acceptance: &SignedSampledCpuAcceptance,
    selected: (&Scope, &SigningKey, u64),
) -> Result<SignedCitedSearchCpuEvidence> {
    let (scope, issuer, at_ms) = selected;
    policy.envelope.verify(scope, &policy.id, at_ms)?;
    ensure!(
        scope.issuer == PublicKey::from_signing_key(issuer),
        "CPU evidence issuer differs"
    );
    let independently_verified = policy
        .envelope
        .claims
        .criterion(input)?
        .verify(input, output)?;
    ensure!(
        verified.result.input == input.id()?
            && verified.result.result == *independently_verified.result_id()
            && verified.observation.job == input.job_id
            && verified.observation.generation == input.generation
            && verified.observation.approved_release == input.release_id
            && verified.observation.accepted_result == *independently_verified.result_id(),
        "Current CPU evidence differs from original verified input/output and observation"
    );
    acceptance.claims.check_recorded(
        scope,
        &verified.observation.id()?,
        &verified.observation.accepted_result,
        verified.observation.supervision_elapsed_micros,
        verified.observation.sampled_cpu_lower_bound_micros,
    )?;
    acceptance.verify_selected_signature(scope)?;
    let source = &verified.observation;
    let claims = RecordedSearchCpuClaims {
        version: 1,
        policy: policy.envelope.clone(),
        input: input.clone(),
        output: output.clone(),
        acceptance: acceptance.clone(),
        source: RecordedCpuSource {
            original_observation: source.id()?,
            job: source.job.clone(),
            generation: source.generation,
            approved_release: source.approved_release.clone(),
            accepted_result: source.accepted_result.clone(),
            supervision_elapsed_micros: source.supervision_elapsed_micros,
            sampled_cpu_lower_bound_micros: source
                .sampled_cpu_lower_bound_micros
                .context("Current CPU sample absent")?,
        },
    };
    // The placeholder is an existing canonical 64-byte signature of exactly the
    // final encoded length. Check the complete envelope before invoking signing.
    let mut evidence = SignedCitedSearchCpuEvidence {
        claims,
        signature: acceptance.signature.clone(),
    };
    evidence.canonical_bytes()?;
    evidence.signature = signature(
        EVIDENCE_SIGNATURE,
        &evidence.claims,
        MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES,
        issuer,
    )?;
    evidence.verify(scope, &policy.id, at_ms)?;
    Ok(evidence)
}

#[cfg(test)]
#[path = "evidence/tests.rs"]
mod tests;
