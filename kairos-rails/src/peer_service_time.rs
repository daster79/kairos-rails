//! Optional, explicitly configured nonmonetary Timē service-time policy.
//!
//! This pure SDK authenticates an independently pinned issuer's declarations
//! and calculates turns from declared resource-time. It neither measures usage,
//! proves useful work, reserves balances, starts jobs nor authorizes charging.
//! All exchange rates, outcomes and account fairness bounds are creator inputs.
use crate::{
    peer_chronos::object,
    peer_governance::{Digest, PublicKey, Signature},
    peer_turns::MAX_VALUE,
    peer_work,
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};

pub const VERSION: u8 = 1;
pub const MAX_POLICY_BYTES: usize = 4096;
const POLICY_DOMAIN: &[u8] = b"kairos-time-service-policy-v1\0";
const POLICY_ID_DOMAIN: &[u8] = b"kairos-time-service-policy-id-v1\0";

/// Policy labels retained for receipt verification. The bundled worker only runs cited search.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    CitedSearch,
    VocabularyTrain,
    ProbabilityEvaluate,
}
impl ServiceKind {
    // Bounds explicit policy declarations; this list supplies no default tariff.
    const SUPPORTED: [Self; 3] = [
        Self::CitedSearch,
        Self::VocabularyTrain,
        Self::ProbabilityEvaluate,
    ];
}

/// Explicit integer declarations. None of these quantities is a device offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceResourceTime {
    pub elapsed_micros: u64,
    pub cpu_micros: u64,
    pub ram_mib_micros: u64,
    /// Declared serialized work input/output bytes, excluding protocol overhead.
    pub transferred_bytes: u64,
}
impl ServiceResourceTime {
    fn values(&self) -> [u64; 4] {
        [
            self.elapsed_micros,
            self.cpu_micros,
            self.ram_mib_micros,
            self.transferred_bytes,
        ]
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.values().iter().all(|value| *value <= MAX_VALUE),
            "Service resource-time exceeds representation bound"
        );
        Ok(())
    }
    fn within(&self, maximum: &Self) -> bool {
        self.values()
            .iter()
            .zip(maximum.values())
            .all(|(value, maximum)| *value <= maximum)
    }
    fn validate_compiled_envelope(&self) -> Result<()> {
        self.validate()?;
        ensure!(
            self.elapsed_micros > 0,
            "Service requires positive elapsed time"
        );
        ensure!(
            self.elapsed_micros <= peer_work::MAX_WALL_MS * 1000
                && self.cpu_micros <= peer_work::MAX_CPU_SECONDS * 1_000_000
                && self.ram_mib_micros <= peer_work::MAX_ADDRESS_SPACE_MIB * self.elapsed_micros
                && self.transferred_bytes
                    <= (peer_work::MAX_INPUT_BYTES + peer_work::MAX_OUTPUT_BYTES) as u64,
            "Service envelope exceeds compiled work limits"
        );
        Ok(())
    }
}

/// The issuer declares the basis; this module does not establish its truth.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RamBasis {
    OccupancyIntegral,
    ReservedAddressSpaceDuration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChargeBasis {
    NoCharge,
    AttestedResourceTime,
    ReservationCeiling,
}

/// No outcome has an economic default. Reaping and execution are separate proof
/// obligations for a later adapter, not facts established by these choices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeRules {
    pub completed: ChargeBasis,
    pub not_started: ChargeBasis,
    pub canceled_reaped: ChargeBasis,
    pub failed_reaped: ChargeBasis,
    pub uncertain_closed: ChargeBasis,
}
impl OutcomeRules {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.not_started == ChargeBasis::NoCharge,
            "Not-started service must have no turn charge"
        );
        ensure!(
            [self.completed, self.canceled_reaped, self.failed_reaped]
                .iter()
                .all(|basis| *basis != ChargeBasis::ReservationCeiling),
            "Resolved execution must use declared consumption or no charge"
        );
        ensure!(
            self.uncertain_closed != ChargeBasis::AttestedResourceTime,
            "Uncertain closure requires an explicit no-charge or ceiling rule"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceTariff {
    pub kind: ServiceKind,
    #[serde(deserialize_with = "object")]
    pub weights: ServiceResourceTime,
    pub weighted_resource_time_per_turn: u64,
    #[serde(deserialize_with = "object")]
    pub max_resources: ServiceResourceTime,
    pub max_turns_per_job: u64,
    pub ram_basis: RamBasis,
    #[serde(deserialize_with = "object")]
    pub outcomes: OutcomeRules,
}
impl ServiceTariff {
    pub fn validate(&self) -> Result<()> {
        self.weights.validate()?;
        self.max_resources.validate_compiled_envelope()?;
        self.outcomes.validate()?;
        ensure!(
            self.weights.values()[..3].iter().any(|weight| *weight > 0),
            "Service tariff requires a positive time-based weight"
        );
        ensure!(
            self.weights
                .values()
                .iter()
                .zip(self.max_resources.values())
                .all(|(weight, maximum)| *weight == 0 || maximum > 0),
            "Weighted resources require explicit positive caps"
        );
        ensure!(
            (1..=MAX_VALUE).contains(&self.weighted_resource_time_per_turn)
                && (1..=MAX_VALUE).contains(&self.max_turns_per_job),
            "Service denominator or turn cap exceeds bounds"
        );
        ensure!(
            ceil_div(self.weighted(&self.max_resources)?, self.denominator())?
                <= u128::from(self.max_turns_per_job),
            "Maximum resource envelope exceeds configured per-job turns"
        );
        Ok(())
    }
    fn denominator(&self) -> u128 {
        u128::from(self.weighted_resource_time_per_turn)
    }
    fn weighted(&self, resources: &ServiceResourceTime) -> Result<u128> {
        resources.validate()?;
        let mut total = 0u128;
        for (value, weight) in resources.values().iter().zip(self.weights.values()) {
            let term = u128::from(*value)
                .checked_mul(u128::from(weight))
                .context("Service weighted resource product overflow")?;
            total = total
                .checked_add(term)
                .context("Service weighted resource sum overflow")?;
        }
        Ok(total)
    }
}

/// These are declared local-account bounds, not a global anti-cloning mechanism.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FairUse {
    pub max_concurrent_jobs: u8,
    pub max_jobs_per_window: u64,
    pub max_turns_per_window: u64,
    #[serde(deserialize_with = "object")]
    pub max_consumed_resources: ServiceResourceTime,
    pub max_reservation_lifetime_ms: u64,
    pub max_settlement_delay_ms: u64,
}
impl FairUse {
    fn validate(&self) -> Result<()> {
        self.max_consumed_resources.validate()?;
        ensure!(
            self.max_concurrent_jobs == 1,
            "Initial service accounting supports one active reservation"
        );
        ensure!(
            (1..=MAX_VALUE).contains(&self.max_jobs_per_window)
                && (1..=MAX_VALUE).contains(&self.max_turns_per_window)
                && self.max_consumed_resources.elapsed_micros > 0
                && (1..=crate::peer_remote_work::MAX_REQUEST_LIFETIME_MS)
                    .contains(&self.max_reservation_lifetime_ms)
                && (1..=MAX_VALUE).contains(&self.max_settlement_delay_ms),
            "Service fairness or time bound is invalid"
        );
        Ok(())
    }
}

fn tariffs<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<ServiceTariff>, D::Error> {
    #[derive(Deserialize)]
    struct ObjectTariff(#[serde(deserialize_with = "object")] ServiceTariff);
    let tariffs = Vec::<ObjectTariff>::deserialize(deserializer)?;
    Ok(tariffs.into_iter().map(|tariff| tariff.0).collect())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePolicyClaims {
    pub version: u8,
    pub room: String,
    pub issuer: PublicKey,
    #[serde(deserialize_with = "tariffs")]
    pub tariffs: Vec<ServiceTariff>,
    #[serde(deserialize_with = "object")]
    pub fairness: FairUse,
}
impl ServicePolicyClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION && crate::valid_id(&self.room),
            "Unsupported service policy version or room"
        );
        self.fairness.validate()?;
        ensure!(
            (1..=ServiceKind::SUPPORTED.len()).contains(&self.tariffs.len())
                && self
                    .tariffs
                    .windows(2)
                    .all(|pair| pair[0].kind < pair[1].kind),
            "Service tariffs must be a sorted unique supported list"
        );
        for tariff in &self.tariffs {
            tariff.validate()?;
            ensure!(
                tariff.max_turns_per_job <= self.fairness.max_turns_per_window
                    && tariff
                        .max_resources
                        .within(&self.fairness.max_consumed_resources)
                    && tariff.max_resources.elapsed_micros
                        <= self.fairness.max_reservation_lifetime_ms * 1000,
                "Per-job bounds exceed explicit account fairness or lifetime limits"
            );
        }
        bounded(self)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        Ok(Digest::hash(domain_bytes(POLICY_ID_DOMAIN, self)?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedServicePolicy {
    #[serde(deserialize_with = "object")]
    pub claims: ServicePolicyClaims,
    pub signature: Signature,
}
impl SignedServicePolicy {
    pub fn issue(claims: ServicePolicyClaims, issuer: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.issuer == PublicKey::from_signing_key(issuer),
            "Service policy issuer differs from signing key"
        );
        let signature: EcdsaSignature = issuer.sign(&domain_bytes(POLICY_DOMAIN, &claims)?);
        let signature = signature.normalize_s();
        let policy = Self {
            claims,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        policy.canonical_bytes()?;
        Ok(policy)
    }
    /// Rejects object aliases, duplicates, nulls, whitespace and alternative field
    /// order. Parsing alone supplies no issuer trust or authorization.
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_POLICY_BYTES,
            "Service policy exceeds four KiB"
        );
        ensure!(
            bytes.first() == Some(&b'{'),
            "Service policy must be an object"
        );
        let policy: Self = serde_json::from_slice(bytes)?;
        policy.claims.validate()?;
        ensure!(
            policy.canonical_bytes()? == bytes,
            "Noncanonical service policy bytes"
        );
        Ok(policy)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        bounded(self)
    }
    /// All three trust inputs must be independently selected by the caller.
    pub fn verify(
        &self,
        room: &str,
        issuer: &PublicKey,
        policy_pin: &Digest,
    ) -> Result<VerifiedServicePolicy> {
        self.canonical_bytes()?;
        ensure!(
            self.claims.room == room && &self.claims.issuer == issuer,
            "Service policy differs from independently pinned room or issuer"
        );
        let id = self.claims.id()?;
        ensure!(
            &id == policy_pin,
            "Service policy differs from independent policy pin"
        );
        let key = VerifyingKey::from_sec1_bytes(&hex::decode(issuer.as_str())?)?;
        let signature =
            EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(self.signature.as_str())?)?;
        key.verify(&domain_bytes(POLICY_DOMAIN, &self.claims)?, &signature)
            .context("Invalid service policy signature")?;
        Ok(VerifiedServicePolicy {
            envelope: self.clone(),
            id,
        })
    }
}

/// Only independently pinned signature verification constructs this wrapper.
/// It has no Deserialize or public constructor and exposes no mutable policy.
#[derive(Clone, Debug)]
pub struct VerifiedServicePolicy {
    envelope: SignedServicePolicy,
    id: Digest,
}

/// Exact public arithmetic. Wide weighted totals use decimal strings so JSON
/// consumers cannot round them. A quote does not reserve or authorize turns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IncrementalQuote {
    pub policy: Digest,
    pub kind: ServiceKind,
    pub amount: u64,
    pub weighted_resource_time: String,
    pub accounted_weighted_before: String,
    pub accounted_weighted_after: String,
    pub turns_before: u64,
    pub turns_after: u64,
}
impl VerifiedServicePolicy {
    pub fn id(&self) -> &Digest {
        &self.id
    }
    pub fn claims(&self) -> &ServicePolicyClaims {
        &self.envelope.claims
    }
    pub fn envelope(&self) -> &SignedServicePolicy {
        &self.envelope
    }
    pub fn tariff(&self, kind: ServiceKind) -> Result<&ServiceTariff> {
        self.envelope
            .claims
            .tariffs
            .iter()
            .find(|tariff| tariff.kind == kind)
            .context("Service kind is not explicitly configured")
    }
    /// `accounted_weighted_before` is retained per-window/per-tariff usage, not
    /// earning carry. The caller must establish its authenticity and lifecycle.
    /// This function checks numeric bounds but cannot prove fairness history.
    pub fn quote(
        &self,
        kind: ServiceKind,
        declared_resources: &ServiceResourceTime,
        accounted_weighted_before: u128,
    ) -> Result<IncrementalQuote> {
        let tariff = self.tariff(kind)?;
        declared_resources.validate_compiled_envelope()?;
        ensure!(
            declared_resources.within(&tariff.max_resources),
            "Service declaration exceeds configured resource envelope"
        );
        let fairness = &self.envelope.claims.fairness;
        ensure!(
            accounted_weighted_before <= tariff.weighted(&fairness.max_consumed_resources)?,
            "Retained service weighted resources exceed account resource bounds"
        );
        let weighted = tariff.weighted(declared_resources)?;
        let after = accounted_weighted_before
            .checked_add(weighted)
            .context("Accounted service weighted resources overflow")?;
        ensure!(
            after <= tariff.weighted(&fairness.max_consumed_resources)?,
            "Service quote exceeds account weighted resource bounds"
        );
        let before_turns = ceil_div(accounted_weighted_before, tariff.denominator())?;
        let after_turns = ceil_div(after, tariff.denominator())?;
        let amount = after_turns
            .checked_sub(before_turns)
            .context("Service ceiling increment underflow")?;
        ensure!(
            amount <= u128::from(tariff.max_turns_per_job)
                && after_turns <= u128::from(fairness.max_turns_per_window),
            "Service quote exceeds configured turn bounds"
        );
        Ok(IncrementalQuote {
            policy: self.id.clone(),
            kind,
            amount: u64::try_from(amount)?,
            weighted_resource_time: weighted.to_string(),
            accounted_weighted_before: accounted_weighted_before.to_string(),
            accounted_weighted_after: after.to_string(),
            turns_before: u64::try_from(before_turns)?,
            turns_after: u64::try_from(after_turns)?,
        })
    }
}

fn ceil_div(value: u128, denominator: u128) -> Result<u128> {
    ensure!(denominator > 0, "Zero service denominator");
    (value / denominator)
        .checked_add(u128::from(!value.is_multiple_of(denominator)))
        .context("Service ceiling overflow")
}
fn bounded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= MAX_POLICY_BYTES,
        "Service policy exceeds four KiB"
    );
    Ok(bytes)
}
fn domain_bytes<T: Serialize>(domain: &[u8], value: &T) -> Result<Vec<u8>> {
    let bytes = bounded(value)?;
    let mut output = Vec::with_capacity(domain.len() + bytes.len());
    output.extend_from_slice(domain);
    output.extend_from_slice(&bytes);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    // Synthetic, explicitly selected test rates, not suggested production rates.
    fn explicit_all_operation_claims() -> ServicePolicyClaims {
        let elapsed = |micros| ServiceResourceTime {
            elapsed_micros: micros,
            cpu_micros: 0,
            ram_mib_micros: 0,
            transferred_bytes: 0,
        };
        let tariffs = [
            (ServiceKind::CitedSearch, 1),
            (ServiceKind::VocabularyTrain, 2),
            (ServiceKind::ProbabilityEvaluate, 3),
        ]
        .into_iter()
        .map(|(kind, time_weight)| ServiceTariff {
            kind,
            weights: elapsed(time_weight),
            weighted_resource_time_per_turn: 1000,
            max_resources: elapsed(1000),
            max_turns_per_job: 10,
            ram_basis: RamBasis::ReservedAddressSpaceDuration,
            outcomes: OutcomeRules {
                completed: ChargeBasis::AttestedResourceTime,
                not_started: ChargeBasis::NoCharge,
                canceled_reaped: ChargeBasis::NoCharge,
                failed_reaped: ChargeBasis::NoCharge,
                uncertain_closed: ChargeBasis::ReservationCeiling,
            },
        })
        .collect();
        ServicePolicyClaims {
            version: VERSION,
            room: "synthetic_all_compiled_operations".into(),
            issuer: PublicKey::from_signing_key(&SigningKey::from_slice(&[71; 32]).unwrap()),
            tariffs,
            fairness: FairUse {
                max_concurrent_jobs: 1,
                max_jobs_per_window: 100,
                max_turns_per_window: 100,
                max_consumed_resources: elapsed(10_000),
                max_reservation_lifetime_ms: 1000,
                max_settlement_delay_ms: 60_000,
            },
        }
    }

    #[test]
    fn signed_policy_can_explicitly_enable_all_three_compiled_operations() {
        let key = SigningKey::from_slice(&[71; 32]).unwrap();
        let claims = explicit_all_operation_claims();
        let pin = claims.id().unwrap();
        let signed = SignedServicePolicy::issue(claims.clone(), &key).unwrap();
        let canonical = signed.canonical_bytes().unwrap();
        assert!(canonical.len() <= MAX_POLICY_BYTES);
        let parsed = SignedServicePolicy::parse_canonical(&canonical).unwrap();
        assert_eq!(parsed, signed);
        let verified = parsed.verify(&claims.room, &claims.issuer, &pin).unwrap();
        assert_eq!(verified.claims(), &claims);
        for (kind, expected_turns) in [
            (ServiceKind::CitedSearch, 1),
            (ServiceKind::VocabularyTrain, 2),
            (ServiceKind::ProbabilityEvaluate, 3),
        ] {
            let configured = verified.tariff(kind).unwrap();
            assert_eq!(
                configured,
                claims.tariffs.iter().find(|t| t.kind == kind).unwrap()
            );
            let quote = verified.quote(kind, &configured.max_resources, 0).unwrap();
            assert_eq!(quote.amount, expected_turns);
            assert_eq!(quote.policy, pin);
            assert_eq!(quote.kind, kind);
        }
    }

    #[test]
    fn signed_two_kind_policy_preserves_legacy_wire_bytes_and_signature() {
        // Build the old two-kind wire schema independently of the expanded enum.
        #[derive(Serialize)]
        #[serde(rename_all = "snake_case")]
        enum LegacyKind {
            CitedSearch,
            VocabularyTrain,
        }
        #[derive(Serialize)]
        struct LegacyTariff<'a> {
            kind: LegacyKind,
            weights: &'a ServiceResourceTime,
            weighted_resource_time_per_turn: u64,
            max_resources: &'a ServiceResourceTime,
            max_turns_per_job: u64,
            ram_basis: RamBasis,
            outcomes: &'a OutcomeRules,
        }
        #[derive(Serialize)]
        struct LegacyClaims<'a> {
            version: u8,
            room: &'a str,
            issuer: &'a PublicKey,
            tariffs: Vec<LegacyTariff<'a>>,
            fairness: &'a FairUse,
        }
        #[derive(Serialize)]
        struct LegacySignedPolicy<'a> {
            claims: LegacyClaims<'a>,
            signature: Signature,
        }
        let key = SigningKey::from_slice(&[71; 32]).unwrap();
        let mut claims = explicit_all_operation_claims();
        claims.tariffs.truncate(2);
        let legacy = LegacyClaims {
            version: claims.version,
            room: &claims.room,
            issuer: &claims.issuer,
            tariffs: claims
                .tariffs
                .iter()
                .map(|tariff| LegacyTariff {
                    kind: match tariff.kind {
                        ServiceKind::CitedSearch => LegacyKind::CitedSearch,
                        ServiceKind::VocabularyTrain => LegacyKind::VocabularyTrain,
                        ServiceKind::ProbabilityEvaluate => panic!("not an old two-kind policy"),
                    },
                    weights: &tariff.weights,
                    weighted_resource_time_per_turn: tariff.weighted_resource_time_per_turn,
                    max_resources: &tariff.max_resources,
                    max_turns_per_job: tariff.max_turns_per_job,
                    ram_basis: tariff.ram_basis,
                    outcomes: &tariff.outcomes,
                })
                .collect(),
            fairness: &claims.fairness,
        };
        let old_claim_bytes = serde_json::to_vec(&legacy).unwrap();
        assert_eq!(old_claim_bytes, serde_json::to_vec(&claims).unwrap());
        let mut old_signed_input = b"kairos-time-service-policy-v1\0".to_vec();
        old_signed_input.extend_from_slice(&old_claim_bytes);
        let old_signature: EcdsaSignature = key.sign(&old_signed_input);
        let old_signature = old_signature.normalize_s();
        let old_wire_bytes = serde_json::to_vec(&LegacySignedPolicy {
            claims: legacy,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(old_signature.to_bytes())).unwrap(),
        })
        .unwrap();
        let parsed = SignedServicePolicy::parse_canonical(&old_wire_bytes).unwrap();
        let pin = claims.id().unwrap();
        let verified = parsed.verify(&claims.room, &claims.issuer, &pin).unwrap();
        assert_eq!(verified.claims(), &claims);
        assert_eq!(parsed.canonical_bytes().unwrap(), old_wire_bytes);
        assert_eq!(
            SignedServicePolicy::issue(claims, &key)
                .unwrap()
                .canonical_bytes()
                .unwrap(),
            old_wire_bytes
        );
    }

    #[test]
    fn expanded_operation_count_keeps_unique_explicit_tariffs_and_existing_bounds() {
        let key = SigningKey::from_slice(&[71; 32]).unwrap();
        let claims = explicit_all_operation_claims();
        let mut duplicate = claims.clone();
        duplicate.tariffs[1].kind = ServiceKind::CitedSearch;
        assert!(duplicate.validate().is_err());
        assert!(SignedServicePolicy::issue(duplicate, &key).is_err());
        let mut excess = claims.clone();
        excess.tariffs.push(excess.tariffs[2].clone());
        assert!(SignedServicePolicy::issue(excess, &key).is_err());
        let mut empty = claims.clone();
        empty.tariffs.clear();
        assert!(SignedServicePolicy::issue(empty, &key).is_err());
        let mut no_time = claims.clone();
        no_time.tariffs[2].weights.elapsed_micros = 0;
        assert!(SignedServicePolicy::issue(no_time, &key).is_err());
        let mut above_job_cap = claims.clone();
        above_job_cap.tariffs[2].max_turns_per_job = 2;
        assert!(SignedServicePolicy::issue(above_job_cap, &key).is_err());

        // Existing subsets remain explicit; no omitted operation is installed.
        for retained_count in [1, 2] {
            let mut subset = claims.clone();
            subset.tariffs.truncate(retained_count);
            let pin = subset.id().unwrap();
            let signed = SignedServicePolicy::issue(subset.clone(), &key).unwrap();
            let verified = signed.verify(&subset.room, &subset.issuer, &pin).unwrap();
            assert_eq!(verified.claims().tariffs.len(), retained_count);
            assert!(verified.tariff(ServiceKind::CitedSearch).is_ok());
            assert!(verified.tariff(ServiceKind::ProbabilityEvaluate).is_err());
            assert!(verified
                .quote(
                    ServiceKind::ProbabilityEvaluate,
                    &claims.tariffs[2].max_resources,
                    0
                )
                .is_err());
        }
    }

    #[test]
    fn exact_ceiling_avoids_add_denominator_overflow() {
        assert_eq!(ceil_div(u128::MAX, 2).unwrap(), u128::MAX / 2 + 1);
        assert_eq!(ceil_div(u128::MAX, u128::MAX).unwrap(), 1);
        assert_eq!(ceil_div(0, 1).unwrap(), 0);
        assert!(ceil_div(1, 0).is_err());
    }
}
