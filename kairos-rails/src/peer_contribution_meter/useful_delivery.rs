//! Opt-in verified requested-content fulfillment through original meter floors.
//! No legacy declaration/receipt is upgraded into verified usefulness here.
use super::*;
use crate::{
    peer_chronos::Interval,
    peer_contribution::{DeliveryProof, VerifiedUsefulDelivery},
};

pub const MAX_VERIFIED_DELIVERY_EARNING_BYTES: usize = 64 * 1024;
const MAX_APPROVED_DELIVERY_BYTES: usize = 40 * 1024;

fn delivery_rates(scope: &Scope) -> Result<()> {
    scope.validate()?;
    let rates = scope
        .policy
        .earning
        .as_ref()
        .context("Verified delivery requires explicit earning rates")?;
    ensure!(
        scope.policy.rested.is_none()
            && rates.weights.served_bytes > 0
            && rates.weights.sharing_ms == 0
            && rates.weights.cpu_ms == 0
            && rates.weights.ram_mib_ms == 0
            && rates.weights.storage_mib_ms == 0,
        "Verified delivery supports only explicitly configured served-byte earnings"
    );
    Ok(())
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalClaims {
    version: u8,
    account_scope: Digest,
    proof: Digest,
    eligibility: Digest,
}
fn approval_bytes(claims: &ApprovalClaims) -> Result<Vec<u8>> {
    let mut bytes = b"kairos-verified-useful-delivery-approval-v1\0".to_vec();
    bytes.extend(serde_json::to_vec(claims)?);
    Ok(bytes)
}

/// The issuer explicitly approves one completed recipient-verified event and
/// the exact eligibility. All original proof bytes remain retained privately.
/// Signatures authenticate selected decisions, not independent human control.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedUsefulDelivery {
    version: u8,
    #[serde(deserialize_with = "object")]
    proof: DeliveryProof,
    #[serde(deserialize_with = "object")]
    eligibility: SignedEligibility,
    #[serde(deserialize_with = "object")]
    approval: ApprovalClaims,
    signature: Signature,
}

/// Internal evidence capability produced only by checking the complete request,
/// response, recipient completion and exact issuer approval against this scope.
/// Neither ordinary eligibility nor a parsed meter import can construct it.
pub(crate) struct VerifiedDeliveryInterval {
    accepted: AcceptedMeterInterval,
    release: Digest,
}
impl VerifiedDeliveryInterval {
    pub(super) fn accepted(&self) -> &AcceptedMeterInterval {
        &self.accepted
    }
    pub(super) fn release(&self) -> &Digest {
        &self.release
    }
    pub(super) fn contribution(&self, rates: &Rates, retained_carry: u64) -> Result<Contribution> {
        ensure!(
            self.accepted.selected_rates == Some(rates.id()?)
                && rates.weights.served_bytes > 0
                && rates.weights.sharing_ms == 0
                && rates.weights.cpu_ms == 0
                && rates.weights.ram_mib_ms == 0
                && rates.weights.storage_mib_ms == 0,
            "Verified delivery differs from selected served-byte-only rates"
        );
        let resources = self.accepted.resources();
        rates.quote(&resources, retained_carry)?;
        Ok(Contribution {
            rates: rates.id()?,
            interval: self.accepted.claims.interval.clone(),
            resources,
            carry_in: retained_carry,
        })
    }
}
impl ApprovedUsefulDelivery {
    /// Explicit issuer action consumes the opaque local completed verification.
    /// It neither signs a time receipt nor credits/reserves an account balance.
    pub fn issue(
        scope: &Scope,
        verified: VerifiedUsefulDelivery,
        first: &LocalSample,
        last: &LocalSample,
        interval: Interval,
        issuer: &SigningKey,
        at_ms: u64,
    ) -> Result<Self> {
        delivery_rates(scope)?;
        let proof = verified.into_proof();
        let fact = proof.check(scope, at_ms)?;
        let delta = LocalDelta::between(first, last)?;
        ensure!(
            *delta.torrent() == fact.torrent && fact.bytes <= delta.uploaded_bytes(),
            "Verified delivery differs from selected torrent or original measured upper bound"
        );
        ensure!(
            interval.start_ms <= fact.accepted_at_ms && fact.accepted_at_ms <= interval.end_ms,
            "Verified recipient completion is outside the selected earning interval"
        );
        let eligibility = SignedEligibility::issue_reviewed(
            EligibilityClaims {
                version: 1,
                account_scope: scope.id()?,
                local_delta: delta.id()?,
                useful_evidence: fact.event,
                issued_at_ms: at_ms,
                interval,
                eligible_served_bytes: fact.bytes,
            },
            &MeterSelection::from_scope(scope)?,
            &delta,
            issuer,
            at_ms,
        )?;
        let approval = ApprovalClaims {
            version: 1,
            account_scope: scope.id()?,
            proof: proof.id()?,
            eligibility: Digest::hash(eligibility.canonical_bytes()?),
        };
        let signature: EcdsaSignature = issuer.sign(&approval_bytes(&approval)?);
        let approved = Self {
            version: 1,
            proof,
            eligibility,
            approval,
            signature: Signature::parse(
                URL_SAFE_NO_PAD.encode(signature.normalize_s().to_bytes()),
            )?,
        };
        approved.check(scope, first, last, at_ms)?;
        Ok(approved)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        ensure!(
            self.version == 1 && self.approval.version == 1,
            "Unsupported verified delivery approval"
        );
        self.proof.canonical_bytes()?;
        self.eligibility.canonical_bytes()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_APPROVED_DELIVERY_BYTES,
            "Approved delivery exceeds bounded envelope"
        );
        Ok(bytes)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_APPROVED_DELIVERY_BYTES && bytes.first() == Some(&b'{'),
            "Approved delivery requires bounded canonical object"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical approved delivery"
        );
        Ok(value)
    }
    pub fn eligibility(&self) -> &SignedEligibility {
        &self.eligibility
    }
    pub(crate) fn check(
        &self,
        scope: &Scope,
        first: &LocalSample,
        last: &LocalSample,
        at_ms: u64,
    ) -> Result<Digest> {
        Ok(self.verified_interval(scope, first, last, at_ms)?.release)
    }
    pub(crate) fn verified_interval(
        &self,
        scope: &Scope,
        first: &LocalSample,
        last: &LocalSample,
        at_ms: u64,
    ) -> Result<VerifiedDeliveryInterval> {
        self.canonical_bytes()?;
        delivery_rates(scope)?;
        let fact = self.proof.check(scope, at_ms)?;
        let (delta, accepted) =
            super::verify_meter_pair(first, last, &self.eligibility, scope, at_ms)?;
        ensure!(
            self.approval.account_scope == scope.id()?
                && self.approval.proof == self.proof.id()?
                && self.approval.eligibility == Digest::hash(self.eligibility.canonical_bytes()?)
                && self.eligibility.claims.useful_evidence == fact.event
                && self.eligibility.claims.eligible_served_bytes == fact.bytes
                && *delta.torrent() == fact.torrent
                && self.eligibility.claims.interval.start_ms <= fact.accepted_at_ms
                && fact.accepted_at_ms <= self.eligibility.claims.interval.end_ms,
            "Issuer approval differs from full verified proof, stable event or exact eligibility"
        );
        let signature =
            EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(self.signature.as_str())?)?;
        VerifyingKey::from_sec1_bytes(&hex::decode(scope.issuer.as_str())?)?
            .verify(&approval_bytes(&self.approval)?, &signature)
            .context("Invalid selected issuer verified-delivery approval")?;
        Ok(VerifiedDeliveryInterval {
            accepted,
            release: fact.release,
        })
    }
}

/// Distinct witnessed entry, preserving the original proof, approval, samples,
/// eligibility and separately signed receipt atomically. No Debug exposes bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedDeliveryEarningImport {
    pub version: u8,
    #[serde(deserialize_with = "object")]
    pub approved: ApprovedUsefulDelivery,
    #[serde(deserialize_with = "object")]
    pub meter: MeterEarningImport,
}
impl VerifiedDeliveryEarningImport {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        ensure!(
            self.version == 1,
            "Unsupported verified delivery earning import"
        );
        self.approved.canonical_bytes()?;
        self.meter.canonical_bytes()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_VERIFIED_DELIVERY_EARNING_BYTES,
            "Verified delivery earning import exceeds bound"
        );
        Ok(bytes)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_VERIFIED_DELIVERY_EARNING_BYTES && bytes.first() == Some(&b'{'),
            "Verified delivery import requires bounded canonical object"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical verified delivery import"
        );
        Ok(value)
    }
    pub fn id(&self) -> Result<Digest> {
        let mut bytes = b"kairos-verified-useful-delivery-earning-import-v1\0".to_vec();
        bytes.extend(self.canonical_bytes()?);
        Ok(Digest::hash(bytes))
    }
    pub(crate) fn verify(&self, scope: &Scope, at_ms: u64) -> Result<(LocalDelta, Digest)> {
        self.canonical_bytes()?;
        let checked =
            self.approved
                .verified_interval(scope, &self.meter.first, &self.meter.last, at_ms)?;
        ensure!(
            self.meter.eligibility == self.approved.eligibility
                && self.meter.receipt.approved_release == checked.release,
            "Verified delivery receipt differs from exact approved eligibility or selected release"
        );
        self.meter.verify_verified_delivery(scope, at_ms, &checked)
    }
}
