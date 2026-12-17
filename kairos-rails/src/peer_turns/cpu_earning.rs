//! Explicit witnessed recorded-CPU import; existing Chronos/job/pool replay is
//! authoritative. A historical declaration supplies no live completion authority.
use super::*;
use crate::peer_contribution::{
    PreparedCpuEarningQuote, SignedCitedSearchCpuEarningImport, SignedCitedSearchCpuEvidence,
};

pub(super) fn retained_import<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<SignedCitedSearchCpuEarningImport>, D::Error> {
    let value: SignedCitedSearchCpuEarningImport = crate::peer_chronos::object(deserializer)?;
    SignedCitedSearchCpuEarningImport::parse_canonical(
        &value.canonical_bytes().map_err(de::Error::custom)?,
    )
    .map(Box::new)
    .map_err(de::Error::custom)
}
impl Replay {
    fn selected_recorded_cpu(&self, scope: &Scope) -> Result<()> {
        ensure!(
            scope.policy.mixed.is_some()
                && self.selected_mixed_earning_evidence()
                    == Some(MixedEarningEvidence::RecordedCitedSearchCpu),
            "Recorded CPU earning requires original enrolled version-two mixed policy"
        );
        Ok(())
    }
    pub(super) fn apply_recorded_cpu_earning(
        &mut self,
        scope: &Scope,
        import: &SignedCitedSearchCpuEarningImport,
        selected_policy: &Digest,
        at_ms: u64,
        window: u64,
    ) -> Result<()> {
        self.selected_recorded_cpu(scope)?;
        import.verify(scope, selected_policy, at_ms)?;
        // Reuse original lifetime job replay and combined sequence/carry/overlap,
        // then credit only Earned with all existing mixed wallet/hold invariants.
        self.apply_receipt(scope, import.receipt(), at_ms, window)
    }
}
impl Ledger {
    pub(super) fn prepare_recorded_cpu_earning_quote(
        &self,
        evidence: &SignedCitedSearchCpuEvidence,
        selected_policy: &Digest,
        at_ms: u64,
    ) -> Result<PreparedCpuEarningQuote> {
        self.guarded_ordinary_read(|| {
            ensure!(
                self.witness.is_some(),
                "Recorded CPU earning requires original selected witness"
            );
            self.replay.available(&self.record.scope, at_ms)?;
            self.replay.selected_recorded_cpu(&self.record.scope)?;
            let checked = evidence.verify(&self.record.scope, selected_policy, at_ms)?;
            let interval = checked.declared_interval();
            let prepared = self.prepare_sharing_quote(
                &SharingQuoteInput {
                    issued_at_ms: checked.issued_at_ms(),
                    job: checked.original_job().clone(),
                    approved_release: checked.approved_release().clone(),
                    start_ms: interval.start_ms,
                    end_ms: interval.end_ms,
                    resources: checked.declared_resources().clone(),
                },
                at_ms,
            )?;
            ensure!(
                prepared.claims.contribution.interval == *interval,
                "Recorded CPU evidence differs from actual retained earning sequence"
            );
            Ok(PreparedCpuEarningQuote {
                unsigned: true,
                evidence: checked.id().clone(),
                selected_policy: selected_policy.clone(),
                current_worker_completion_verified: false,
                rewards_issued: false,
                execution_permission: false,
                global_consensus: false,
                claims: prepared.claims,
                quote: prepared.quote,
            })
        })
    }
    pub(super) fn accept_recorded_cpu_earning(
        &mut self,
        import: &SignedCitedSearchCpuEarningImport,
        selected_policy: &Digest,
        at_ms: u64,
    ) -> Result<AcceptOutcome> {
        self.guarded_ordinary_mutation(|ledger| {
            ensure!(
                ledger.witness.is_some(),
                "Recorded CPU earning requires original selected witness"
            );
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            ledger.replay.selected_recorded_cpu(&ledger.record.scope)?;
            let receipt = import.verify(&ledger.record.scope, selected_policy, at_ms)?;
            if let Some(previous) = ledger.replay.jobs.get(&import.receipt().job) {
                let import_id = import.id()?;
                let mut exact = false;
                for entry in &ledger.record.entries {
                    if let Entry::RecordedCpuEarning {
                        import: retained,
                        selected_policy: retained_policy,
                        ..
                    } = entry
                    {
                        if retained_policy == selected_policy && retained.id()? == import_id {
                            exact = true;
                            break;
                        }
                    }
                }
                ensure!(
                    *previous == receipt && exact,
                    "Conflicting or relabeled original CPU earning job"
                );
                return Ok(AcceptOutcome::Duplicate { receipt });
            }
            ledger.append(Entry::RecordedCpuEarning {
                at_ms,
                selected_policy: selected_policy.clone(),
                import: Box::new(import.clone()),
            })?;
            Ok(AcceptOutcome::Credited {
                receipt,
                amount: import.receipt().amount,
            })
        })
    }
}
