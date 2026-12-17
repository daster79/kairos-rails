//! Unsigned current-account preparation and bounded evidence for the separate
//! explicit witnessed import. This module signs no receipt and commits no credit.
use super::useful_delivery::VerifiedDeliveryInterval;
use super::*;
use crate::peer_turns::{Ledger, Receipt, SharingQuoteInput, TimeReceiptClaims};

/// Two four-KiB samples, four-KiB eligibility and receipt, plus framing.
pub const MAX_METER_EARNING_BYTES: usize = 20 * 1024;

/// Untrusted input for one explicit witnessed import. The original sample pair,
/// pinned issuer eligibility and separately signed time receipt are retained
/// together. Parsing alone authenticates nothing and never issues a receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeterEarningImport {
    pub version: u8,
    #[serde(deserialize_with = "object")]
    pub first: LocalSample,
    #[serde(deserialize_with = "object")]
    pub last: LocalSample,
    #[serde(deserialize_with = "object")]
    pub eligibility: SignedEligibility,
    #[serde(deserialize_with = "object")]
    pub receipt: Receipt,
}
impl MeterEarningImport {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        ensure!(
            self.version == 1,
            "Unsupported meter earning import version"
        );
        self.first.canonical_bytes()?;
        self.last.canonical_bytes()?;
        self.eligibility.canonical_bytes()?;
        Receipt::parse(&serde_json::to_vec(&self.receipt)?)?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_METER_EARNING_BYTES,
            "Meter earning import exceeds bounded envelope"
        );
        Ok(bytes)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_METER_EARNING_BYTES && bytes.first() == Some(&b'{'),
            "Meter earning import requires a bounded canonical object"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical meter earning import"
        );
        Ok(value)
    }
    pub fn id(&self) -> Result<Digest> {
        let mut bytes = b"kairos-meter-earning-import-id-v1\0".to_vec();
        bytes.extend(self.canonical_bytes()?);
        Ok(Digest::hash(bytes))
    }
    pub(crate) fn verify(&self, scope: &Scope, at_ms: u64) -> Result<(LocalDelta, Digest)> {
        self.verify_contribution(scope, at_ms, |accepted, rates, carry| {
            accepted.contribution(rates, carry)
        })
    }
    pub(super) fn verify_verified_delivery(
        &self,
        scope: &Scope,
        at_ms: u64,
        checked: &VerifiedDeliveryInterval,
    ) -> Result<(LocalDelta, Digest)> {
        self.verify_contribution(scope, at_ms, |accepted, rates, carry| {
            ensure!(
                accepted == checked.accepted()
                    && self.receipt.approved_release == *checked.release(),
                "Complete delivery verification differs from exact meter import"
            );
            checked.contribution(rates, carry)
        })
    }
    fn verify_contribution(
        &self,
        scope: &Scope,
        at_ms: u64,
        contribution_for: impl FnOnce(&AcceptedMeterInterval, &Rates, u64) -> Result<Contribution>,
    ) -> Result<(LocalDelta, Digest)> {
        self.canonical_bytes()?;
        ensure!(
            scope.policy.rested.is_none(),
            "Rested-only account cannot import meter earnings"
        );
        let (delta, accepted) =
            verify_meter_pair(&self.first, &self.last, &self.eligibility, scope, at_ms)?;
        let receipt_id = self.receipt.verify(scope, at_ms)?;
        let contribution = self
            .receipt
            .contribution
            .as_ref()
            .context("Meter earning requires a signed time receipt")?;
        ensure!(
            self.receipt.version == 2
                && self.receipt.issued_at_ms == accepted.claims.issued_at_ms
                && self.receipt.job
                    == evidence_job(
                        &accepted.claims.account_scope,
                        &accepted.claims.useful_evidence
                    )?
                && *contribution
                    == contribution_for(
                        &accepted,
                        scope
                            .policy
                            .earning
                            .as_ref()
                            .context("Meter earning requires configured rates")?,
                        contribution.carry_in
                    )?,
            "Signed time receipt differs from exact meter eligibility"
        );
        // The ordinary account replay additionally checks the actual current
        // combined sequence, carry, overlap and cap. Release is receipt metadata,
        // not a release approval, resource truth or execution permission.
        Ok((delta, receipt_id))
    }
}

pub(crate) fn verify_meter_pair(
    first: &LocalSample,
    last: &LocalSample,
    signed: &SignedEligibility,
    scope: &Scope,
    at_ms: u64,
) -> Result<(LocalDelta, AcceptedMeterInterval)> {
    let delta = LocalDelta::between(first, last)?;
    let selection = MeterSelection::from_scope(scope)?;
    signed.verify(&selection, &delta, at_ms)?;
    let accepted = AcceptedMeterInterval {
        claims: signed.claims.clone(),
        acceptance: Digest::hash(signed.canonical_bytes()?),
        selected_rates: scope.policy.earning.as_ref().map(Rates::id).transpose()?,
    };
    Ok((delta, accepted))
}

/// Historical pinned-issuer eligibility is distinct from resource truth,
/// release approval and the separate issuer receipt/account import. Preparation
/// retains no stream/evidence floors; only a witnessed MeterEarningImport does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PreparedMeterSharingQuote {
    pub unsigned: bool,
    pub evidence_source: &'static str,
    pub selected_issuer_eligibility_verified: bool,
    pub eligibility_sha256: Digest,
    pub useful_evidence: Digest,
    pub release_approval_verified: bool,
    pub durable_meter_floors: bool,
    pub rewards_issued: bool,
    pub execution_permission: bool,
    pub global_consensus: bool,
    pub claims: TimeReceiptClaims,
    pub quote: crate::peer_chronos::Quote,
}

fn evidence_job(account_scope: &Digest, useful_evidence: &Digest) -> Result<Digest> {
    // Stable across eligibility re-signing, new interval labels or a different
    // selected release: actual receipt import cannot relabel one useful event
    // as a second job in this account's lifetime retained job history.
    let mut bytes = b"kairos-meter-useful-evidence-receipt-job-v1\0".to_vec();
    bytes.extend(serde_json::to_vec(&(account_scope, useful_evidence))?);
    Ok(Digest::hash(bytes))
}

impl Ledger {
    /// Check one already verified opaque interval against this actual retained
    /// account. Caller input supplies no amount, carry, interval, member or
    /// policy. The supplied release identifier is independently selected receipt
    /// metadata only: this function cannot prove approval or permit execution.
    ///
    /// The original signed eligibility timestamp remains the receipt timestamp;
    /// `at_ms` is only the current quote time and cannot renew old eligibility.
    /// Repeated preparation reserves nothing. A separate explicit issuer must
    /// sign the resulting time receipt, and an actual guarded import must commit
    /// it. Rested-only accounts retain their existing refusal of earned receipts.
    pub fn prepare_accepted_meter_sharing_quote(
        &self,
        accepted: &AcceptedMeterInterval,
        approved_release: &Digest,
        at_ms: u64,
    ) -> Result<PreparedMeterSharingQuote> {
        self.prepare_meter_quote_with_contribution(
            accepted,
            approved_release,
            at_ms,
            |rates, carry| accepted.contribution(rates, carry),
        )
    }
    pub(crate) fn prepare_verified_delivery_sharing_quote(
        &self,
        checked: &VerifiedDeliveryInterval,
        at_ms: u64,
    ) -> Result<PreparedMeterSharingQuote> {
        let mut prepared = self.prepare_meter_quote_with_contribution(
            checked.accepted(),
            checked.release(),
            at_ms,
            |rates, carry| checked.contribution(rates, carry),
        )?;
        prepared.evidence_source =
            "recipient_verified_requested_content_and_selected_issuer_approval";
        // The issuer approves requested-content usefulness and an exact release
        // identifier; no governance checkpoint/quorum approval is established.
        prepared.release_approval_verified = false;
        Ok(prepared)
    }
    fn prepare_meter_quote_with_contribution(
        &self,
        accepted: &AcceptedMeterInterval,
        approved_release: &Digest,
        at_ms: u64,
        contribution_for: impl FnOnce(&Rates, u64) -> Result<Contribution>,
    ) -> Result<PreparedMeterSharingQuote> {
        let scope = self.selected_scope()?;
        let prepared = (|| {
            ensure!(
                accepted.claims.account_scope == scope.id()?,
                "Accepted meter interval differs from the actual selected account"
            );
            let rates = scope
                .policy
                .earning
                .as_ref()
                .context("Accepted meter quote requires configured earning rates")?;
            let prepared = self.prepare_sharing_quote(
                &SharingQuoteInput {
                    issued_at_ms: accepted.claims.issued_at_ms,
                    job: evidence_job(
                        &accepted.claims.account_scope,
                        &accepted.claims.useful_evidence,
                    )?,
                    approved_release: approved_release.clone(),
                    start_ms: accepted.claims.interval.start_ms,
                    end_ms: accepted.claims.interval.end_ms,
                    resources: accepted.resources(),
                },
                at_ms,
            )?;
            // prepare_sharing_quote chooses the actual retained next sequence.
            // It must equal the already signed eligibility sequence, never
            // silently rewrite old eligibility to match a newer account head.
            ensure!(
                prepared.claims.contribution
                    == contribution_for(rates, prepared.claims.contribution.carry_in)?,
                "Accepted meter interval differs from the actual current sequence, rates or carry"
            );
            Ok(PreparedMeterSharingQuote {
                unsigned: true,
                evidence_source: "selected_issuer_eligibility_and_untrusted_local_client_telemetry",
                selected_issuer_eligibility_verified: true,
                eligibility_sha256: accepted.acceptance.clone(),
                useful_evidence: accepted.claims.useful_evidence.clone(),
                release_approval_verified: false,
                durable_meter_floors: false,
                rewards_issued: false,
                execution_permission: false,
                global_consensus: false,
                claims: prepared.claims,
                quote: prepared.quote,
            })
        })();
        // Eagerly retain the account's original physical observations even on
        // denied evidence, sequence or quote input. No mutation or callback is
        // inserted between these reads. The shared facade also brackets them
        // with its original independently retained witness.
        let current = self.selected_scope();
        ensure!(
            current? == scope,
            "Selected meter account changed during preparation"
        );
        prepared
    }
}
