//! Explicit witnessed meter earning imports. Replay derives source floors from
//! original signed entries, while Chronos owns the combined earning sequence.
use super::*;
use crate::peer_contribution_meter::{
    verify_meter_pair, ApprovedUsefulDelivery, LocalSample, MeterEarningImport,
    PreparedMeterSharingQuote, SignedEligibility, VerifiedDeliveryEarningImport,
};

pub(super) fn retained_import<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<MeterEarningImport>, D::Error> {
    let value: MeterEarningImport = crate::peer_chronos::object(deserializer)?;
    MeterEarningImport::parse_canonical(&value.canonical_bytes().map_err(de::Error::custom)?)
        .map(Box::new)
        .map_err(de::Error::custom)
}

pub(super) fn retained_verified_delivery<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<VerifiedDeliveryEarningImport>, D::Error> {
    let value: VerifiedDeliveryEarningImport = crate::peer_chronos::object(deserializer)?;
    VerifiedDeliveryEarningImport::parse_canonical(
        &value.canonical_bytes().map_err(de::Error::custom)?,
    )
    .map(Box::new)
    .map_err(de::Error::custom)
}

impl Replay {
    // Shared by legacy ordinary receipts and typed meter imports. No change to
    // receipt verification, combined Chronos conversion or legacy journal bytes.
    pub(super) fn apply_receipt(
        &mut self,
        scope: &Scope,
        receipt: &Receipt,
        at_ms: u64,
        window: u64,
    ) -> Result<()> {
        ensure!(
            scope.policy.rested.is_none(),
            "Rested-only account cannot import earned or explicit-amount receipts"
        );
        let id = receipt.verify(scope, at_ms)?;
        if let Some(contribution) = &receipt.contribution {
            let (chronos, _) = self.chronos.next(
                contribution,
                scope
                    .policy
                    .earning
                    .as_ref()
                    .context("Missing pinned Chronos rates")?,
                window,
                scope.policy.window_end(at_ms)?,
                receipt.issued_at_ms,
            )?;
            self.chronos = chronos;
        }
        ensure!(
            self.jobs.insert(receipt.job.clone(), id).is_none(),
            "Job credit already retained"
        );
        self.mixed_credit(scope, Pool::Earned, receipt.amount)
    }
    pub(super) fn apply_meter_earning(
        &mut self,
        scope: &Scope,
        import: &MeterEarningImport,
        at_ms: u64,
        window: u64,
    ) -> Result<()> {
        let (delta, _) = import.verify(scope, at_ms)?;
        let evidence = &import.eligibility.claims.useful_evidence;
        self.meter_floors.check(&delta, evidence)?;
        self.apply_receipt(scope, &import.receipt, at_ms, window)?;
        self.meter_floors.retain(&delta, evidence, import.id()?)
    }
    pub(super) fn apply_verified_delivery_earning(
        &mut self,
        scope: &Scope,
        import: &VerifiedDeliveryEarningImport,
        at_ms: u64,
        window: u64,
    ) -> Result<()> {
        if let Some(selected) = self.selected_mixed_earning_evidence() {
            ensure!(
                selected == MixedEarningEvidence::VerifiedRequestedDelivery,
                "Selected mixed CPU contract cannot import delivery earnings"
            );
        }
        let (delta, _) = import.verify(scope, at_ms)?;
        let evidence = &import.meter.eligibility.claims.useful_evidence;
        self.meter_floors.check(&delta, evidence)?;
        self.apply_receipt(scope, &import.meter.receipt, at_ms, window)?;
        self.meter_floors.retain(&delta, evidence, import.id()?)
    }
}

impl Ledger {
    pub(super) fn prepare_verified_delivery_quote(
        &self,
        first: &LocalSample,
        last: &LocalSample,
        approved: &ApprovedUsefulDelivery,
        at_ms: u64,
    ) -> Result<PreparedMeterSharingQuote> {
        self.guarded_ordinary_read(|| {
            ensure!(
                self.witness.is_some(),
                "Verified delivery requires original selected witness"
            );
            self.replay.available(&self.record.scope, at_ms)?;
            let checked = approved.verified_interval(&self.record.scope, first, last, at_ms)?;
            let delta = crate::peer_contribution_meter::LocalDelta::between(first, last)?;
            self.replay
                .meter_floors
                .check(&delta, &approved.eligibility().claims.useful_evidence)?;
            self.prepare_verified_delivery_sharing_quote(&checked, at_ms)
        })
    }
    pub(super) fn accept_verified_delivery_earning(
        &mut self,
        import: &VerifiedDeliveryEarningImport,
        at_ms: u64,
    ) -> Result<AcceptOutcome> {
        self.guarded_ordinary_mutation(|ledger| {
            ensure!(
                ledger.witness.is_some(),
                "Verified delivery requires original selected witness"
            );
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            let (_, receipt_id) = import.verify(&ledger.record.scope, at_ms)?;
            let import_id = import.id()?;
            if let Some(previous) = ledger
                .replay
                .meter_floors
                .accepted(&import.meter.eligibility.claims.useful_evidence)
            {
                ensure!(
                    previous == &import_id,
                    "Conflicting or relabelled verified delivery earning import"
                );
                return Ok(AcceptOutcome::Duplicate {
                    receipt: receipt_id,
                });
            }
            ledger.append(Entry::VerifiedDeliveryEarning {
                at_ms,
                import: Box::new(import.clone()),
            })?;
            Ok(AcceptOutcome::Credited {
                receipt: receipt_id,
                amount: import.meter.receipt.amount,
            })
        })
    }
    // Kept private to the original SharedAccountOwner facade. A raw Ledger
    // cannot gain witnessed meter authority or retrofit floors onto an ordinary
    // receipt that was already imported through the separate legacy API.
    pub(super) fn prepare_meter_earning_quote(
        &self,
        first: &LocalSample,
        last: &LocalSample,
        signed: &SignedEligibility,
        approved_release: &Digest,
        at_ms: u64,
    ) -> Result<PreparedMeterSharingQuote> {
        self.guarded_ordinary_read(|| {
            ensure!(
                self.witness.is_some(),
                "Meter earning requires the original selected witness"
            );
            self.replay.available(&self.record.scope, at_ms)?;
            let (delta, accepted) =
                verify_meter_pair(first, last, signed, &self.record.scope, at_ms)?;
            self.replay
                .meter_floors
                .check(&delta, &signed.claims.useful_evidence)?;
            self.prepare_accepted_meter_sharing_quote(&accepted, approved_release, at_ms)
        })
    }
    pub(super) fn accept_meter_earning(
        &mut self,
        import: &MeterEarningImport,
        at_ms: u64,
    ) -> Result<AcceptOutcome> {
        self.guarded_ordinary_mutation(|ledger| {
            ensure!(
                ledger.witness.is_some(),
                "Meter earning requires the original selected witness"
            );
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            let (_, receipt_id) = import.verify(&ledger.record.scope, at_ms)?;
            ensure!(
                ledger.policy().mixed.is_none(),
                "Mixed earned pool requires complete verified delivery evidence"
            );
            let import_id = import.id()?;
            if let Some(previous) = ledger
                .replay
                .meter_floors
                .accepted(&import.eligibility.claims.useful_evidence)
            {
                ensure!(
                    previous == &import_id,
                    "Conflicting or relabelled retained meter earning import"
                );
                return Ok(AcceptOutcome::Duplicate {
                    receipt: receipt_id,
                });
            }
            ledger.append(Entry::MeterEarning {
                at_ms,
                import: Box::new(import.clone()),
            })?;
            Ok(AcceptOutcome::Credited {
                receipt: receipt_id,
                amount: import.receipt.amount,
            })
        })
    }
}
