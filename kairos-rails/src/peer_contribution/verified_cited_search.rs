//! Independent deterministic cited-search fulfillment, not model quality or CPU
//! accounting. The selected criterion is fixed before inspecting a result.
//! Actual contributed-child completion/cleanup remains the original supervisor's
//! separate fact; the pure verifier works locally without starting a child.
use super::{result_id, ObservedWork, SampledCpuAcceptanceClaims, SignedSampledCpuAcceptance};
use crate::{
    peer_governance::Digest,
    peer_turns::{Ledger, Scope, SharedAccountOwner, TimeReceiptClaims},
    peer_work::{
        Operation, TaskHit, TaskInput, TaskOutput, TaskResult, WorkManager, MAX_HITS, MAX_PASSAGES,
    },
    search,
};
use anyhow::{ensure, Context, Result};
use p256::ecdsa::SigningKey;
use serde::Serialize;

mod evidence;
pub use evidence::{
    CitedSearchCpuEvidencePolicyClaims, SignedCitedSearchCpuEvidence,
    SignedCitedSearchCpuEvidencePolicy, VerifiedCitedSearchCpuEvidence,
    VerifiedCitedSearchCpuEvidencePolicy, MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES,
};

const MAX_VERIFIER_TEXT_BYTES: usize = 16 * 1024;
const MAX_VERIFIER_DOCUMENTS: usize = 8;

fn bounded_search(input: &TaskInput) -> Result<&str> {
    input.validate()?;
    ensure!(
        input.documents.len() <= MAX_VERIFIER_DOCUMENTS
            && input
                .documents
                .iter()
                .try_fold(0usize, |total, doc| total.checked_add(doc.text.len()))
                .is_some_and(|bytes| bytes <= MAX_VERIFIER_TEXT_BYTES),
        "Independent cited-search verification exceeds its selected document/text bound"
    );
    match &input.operation {
        Operation::CitedSearch { query } => Ok(query),
        _ => anyhow::bail!("Independent cited-search verifier cannot approve other task kinds"),
    }
}

/// Pins one exact original input and an explicit nonempty required source-hit
/// criterion. No score, timing, balance or amount comes from the worker result.
pub struct CitedSearchCriterion {
    input: Digest,
    required_document: Digest,
    minimum_hits: usize,
}
impl CitedSearchCriterion {
    pub fn select(
        input: &TaskInput,
        required_document: Digest,
        minimum_hits: usize,
    ) -> Result<Self> {
        bounded_search(input)?;
        ensure!(
            (1..=MAX_HITS).contains(&minimum_hits)
                && input
                    .documents
                    .iter()
                    .any(|doc| doc.id == required_document),
            "Selected cited-search criterion needs a bounded positive hit count and exact source"
        );
        Ok(Self {
            input: input.id()?,
            required_document,
            minimum_hits,
        })
    }
    pub fn verify(
        &self,
        input: &TaskInput,
        output: &TaskOutput,
    ) -> Result<VerifiedCitedSearchResult> {
        let query = bounded_search(input)?;
        ensure!(
            input.id()? == self.input,
            "Cited-search input differs from independently selected criterion"
        );
        output.verify(input)?;
        let documents = input
            .documents
            .iter()
            .map(|doc| search::Document {
                id: doc.id.as_str().into(),
                title: doc.title.clone(),
                source: doc.source.clone(),
                version: doc.version.as_str().into(),
                text: doc.text.clone(),
            })
            .collect();
        // Recompute the fixed original search algorithm, not a result-supplied
        // hash, timer, citation or expected-answer declaration.
        let expected = search::Index::with_limit(documents, MAX_PASSAGES)?
            .search(query)?
            .into_iter()
            .map(TaskHit::try_from)
            .collect::<Result<Vec<_>>>()?;
        let TaskResult::CitedSearch { hits } = &output.result else {
            anyhow::bail!("Independent cited-search result kind differs");
        };
        ensure!(
            *hits == expected,
            "Worker cited-search result differs from independent recomputation"
        );
        let required_hits = hits
            .iter()
            .filter(|hit| hit.id == self.required_document)
            .count();
        ensure!(
            required_hits >= self.minimum_hits,
            "Exact recomputed result does not fulfill selected source-hit criterion"
        );
        Ok(VerifiedCitedSearchResult {
            input: self.input.clone(),
            result: result_id(&output.result)?,
            required_document: self.required_document.clone(),
            required_hits,
        })
    }
}

/// NonClone/nonDeserialize completed computation fact. It proves only this
/// deterministic request criterion, not optimality, human value or resource use.
pub struct VerifiedCitedSearchResult {
    input: Digest,
    result: Digest,
    required_document: Digest,
    required_hits: usize,
}
impl VerifiedCitedSearchResult {
    pub fn input_id(&self) -> &Digest {
        &self.input
    }
    pub fn result_id(&self) -> &Digest {
        &self.result
    }
    pub fn required_document(&self) -> &Digest {
        &self.required_document
    }
    pub fn required_hits(&self) -> usize {
        self.required_hits
    }
}

/// Current supervisor completion/cleanup is additional to recomputation. No
/// deserializer or public constructor can supply this combined local fact.
/// It authorizes no earning; a later approval still needs current source checks.
pub struct VerifiedCurrentCitedSearch {
    result: VerifiedCitedSearchResult,
    observation: ObservedWork,
}
impl VerifiedCurrentCitedSearch {
    pub fn result(&self) -> &VerifiedCitedSearchResult {
        &self.result
    }
    pub fn observation_id(&self) -> Result<Digest> {
        self.observation.id()
    }
}

/// Read-only prospective claims against one retained local account. The search
/// was independently recomputed, while CPU remains a parent sample lower bound
/// and UTC attribution remains the selected issuer's decision. These claims
/// reserve nothing; a later explicit receipt/import can still become stale.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PreparedVerifiedSearchCpuQuote {
    pub unsigned: bool,
    pub evidence_source: &'static str,
    pub selected_issuer_acceptance_verified: bool,
    pub acceptance_sha256: Digest,
    pub verified_input: Digest,
    pub verified_result: Digest,
    pub required_document: Digest,
    pub required_hits: usize,
    pub rewards_issued: bool,
    pub execution_permission: bool,
    pub global_consensus: bool,
    pub claims: TimeReceiptClaims,
    pub quote: crate::peer_chronos::Quote,
}

impl Ledger {
    /// Recompute the selected search against current manager output/cleanup,
    /// verify its sampled-CPU approval, then use this account's retained carry,
    /// chronology, replay protection and earning caps. Both current manager and
    /// retained account checks remain eager after a rejected quote. This does
    /// not sign a receipt, import earnings or authorize unsupported Mac workers.
    pub fn prepare_verified_cited_search_cpu_quote(
        &self,
        work: &WorkManager,
        input: &TaskInput,
        criterion: &CitedSearchCriterion,
        acceptance: &SignedSampledCpuAcceptance,
        at_ms: u64,
    ) -> Result<Option<PreparedVerifiedSearchCpuQuote>> {
        let scope = self.selected_scope()?;
        let attempted = work.with_current_cited_search_result(input, criterion, |verified| {
            prepare_verified_cpu_quote(self, &scope, &verified, acceptance, at_ms)
        });
        ensure!(
            self.selected_scope()? == scope,
            "Selected sampled-CPU account changed during verified search quote"
        );
        attempted
    }
}

impl SharedAccountOwner {
    /// Quote independently recomputed current search under this account's
    /// original retained witness. Existing pre/post guards run even after a
    /// denied calculation and retain the facade's sticky storage refusal. No
    /// Ledger, observation authority or receipt issuer escapes this facade.
    /// The existing delivery-only mixed policy cannot import this CPU quote.
    pub fn prepare_verified_cited_search_cpu_quote(
        &self,
        work: &WorkManager,
        input: &TaskInput,
        criterion: &CitedSearchCriterion,
        acceptance: &SignedSampledCpuAcceptance,
        at_ms: u64,
    ) -> Result<Option<PreparedVerifiedSearchCpuQuote>> {
        self.with_worker_ledger(|ledger| {
            ledger
                .prepare_verified_cited_search_cpu_quote(work, input, criterion, acceptance, at_ms)
        })
    }
}

// Production calls this only inside the current-manager and retained-account
// guards above. Pure contract tests can exercise retained accounting without
// injecting synthetic completion or cleanup into an actual WorkManager.
fn prepare_verified_cpu_quote(
    ledger: &Ledger,
    scope: &Scope,
    verified: &VerifiedCurrentCitedSearch,
    acceptance: &SignedSampledCpuAcceptance,
    at_ms: u64,
) -> Result<PreparedVerifiedSearchCpuQuote> {
    ensure!(
        scope.policy.mixed.is_none(),
        "Delivery-only mixed account cannot import sampled-CPU earning claims"
    );
    ensure!(
        scope.member != scope.issuer,
        "Verified cited-search CPU quote requires distinct selected provider and issuer keys"
    );
    ensure!(
        verified.result.result == verified.observation.accepted_result,
        "Verified search result differs from original current CPU observation"
    );
    let carry = ledger
        .view(at_ms)?
        .chronos
        .context("Creator sampled-CPU earning rates are unconfigured")?
        .carry_resource_time;
    let claims = acceptance.prepare_time_claims(scope, &verified.observation, carry, at_ms)?;
    let quote = ledger.quote(&claims, at_ms)?;
    Ok(PreparedVerifiedSearchCpuQuote {
        unsigned: true,
        evidence_source: "current_parent_sampled_cpu_and_recomputed_cited_search",
        selected_issuer_acceptance_verified: true,
        acceptance_sha256: Digest::hash(acceptance.canonical_bytes()?),
        verified_input: verified.result.input.clone(),
        verified_result: verified.result.result.clone(),
        required_document: verified.result.required_document.clone(),
        required_hits: verified.result.required_hits,
        rewards_issued: false,
        execution_permission: false,
        global_consensus: false,
        claims,
        quote,
    })
}

impl WorkManager {
    /// Uses original current completed-output and actual cleanup observations.
    /// Both independent observations remain eager after a rejected criterion.
    /// Mac unsupported-child refusal remains unchanged; no work starts here.
    pub fn verify_current_cited_search_result(
        &self,
        input: &TaskInput,
        criterion: &CitedSearchCriterion,
    ) -> Result<Option<VerifiedCurrentCitedSearch>> {
        self.with_current_cited_search_result(input, criterion, Ok)
    }

    /// Explicit selected-issuer approval of a sampled CPU lower bound after
    /// independent recomputation of one previously selected search criterion.
    /// Original completed output and cleanup are reobserved after signing even
    /// when signing is denied. A historical verified fact cannot renew work.
    /// This creates no time receipt, credit, reservation or execution authority;
    /// the legacy generic acceptance API and unsupported-platform refusal stay
    /// separate. CPU samples remain lower bounds and UTC mapping is an issuer
    /// decision. Distinct role keys do not prove independent human operators.
    pub fn issue_verified_cited_search_cpu_acceptance(
        &self,
        input: &TaskInput,
        criterion: &CitedSearchCriterion,
        claims: SampledCpuAcceptanceClaims,
        scope: &Scope,
        issuer: &SigningKey,
    ) -> Result<Option<SignedSampledCpuAcceptance>> {
        self.with_current_cited_search_result(input, criterion, |verified| {
            sign_verified_cpu(&verified, claims, scope, issuer)
        })
    }

    fn with_current_cited_search_result<T>(
        &self,
        input: &TaskInput,
        criterion: &CitedSearchCriterion,
        calculation: impl FnOnce(VerifiedCurrentCitedSearch) -> Result<T>,
    ) -> Result<Option<T>> {
        let before_output = self.completed_output(&input.job_id);
        let expected_result = before_output
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map(|output| result_id(&output.result))
            .transpose();
        let before_observation = match expected_result.as_ref().ok().and_then(Option::as_ref) {
            Some(result) => self.observe_accepted_result(&input.job_id, result),
            None => Ok(None),
        };
        let attempted = (|| -> Result<Option<T>> {
            let Some(output) = before_output.as_ref().map_err(|_| {
                anyhow::anyhow!("Current completed cited-search output unavailable")
            })?
            else {
                return Ok(None);
            };
            let observed = before_observation
                .as_ref()
                .map_err(|_| {
                    anyhow::anyhow!("Current cited-search cleanup observation unavailable")
                })?
                .as_ref()
                .context("Cited-search result lacks actual parent completion and cleanup")?;
            let verified = VerifiedCurrentCitedSearch {
                result: criterion.verify(input, output)?,
                observation: observed.clone(),
            };
            calculation(verified).map(Some)
        })();
        let after_output = self.completed_output(&input.job_id);
        let after_observation = match expected_result.as_ref().ok().and_then(Option::as_ref) {
            Some(result) => self.observe_accepted_result(&input.job_id, result),
            None => Ok(None),
        };
        expected_result?;
        ensure!(
            after_output? == before_output?,
            "Current cited-search output changed during independent verification"
        );
        ensure!(
            after_observation? == before_observation?,
            "Current cited-search cleanup changed during independent verification"
        );
        attempted
    }
}

// Only called inside the current-manager guard in production. Keeping the
// signature operation separate permits pure contract tests without injecting
// completed output, cleanup receipts or platform authority into a WorkManager.
fn sign_verified_cpu(
    verified: &VerifiedCurrentCitedSearch,
    claims: SampledCpuAcceptanceClaims,
    scope: &Scope,
    issuer: &SigningKey,
) -> Result<SignedSampledCpuAcceptance> {
    ensure!(
        scope.member != scope.issuer,
        "Verified cited-search CPU approval requires distinct selected provider and issuer keys"
    );
    ensure!(
        verified.result.result == verified.observation.accepted_result,
        "Verified search result differs from original current CPU observation"
    );
    SignedSampledCpuAcceptance::issue(claims, scope, &verified.observation, issuer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_work::{self, TaskDocument};
    #[cfg(unix)]
    mod witnessed_cpu;
    fn selected_input(text: &str, query: &str) -> Result<TaskInput> {
        TaskInput::new(
            Digest::hash(b"explicit requested search job"),
            1,
            Digest::hash(b"selected release metadata"),
            Operation::CitedSearch {
                query: query.into(),
            },
            vec![TaskDocument::new(
                Digest::hash(b"selected required source"),
                "Source".into(),
                "synthetic-source".into(),
                text.into(),
            )?],
        )
    }
    #[test]
    fn actual_recomputed_search_fulfills_selected_source_without_using_task_timers() -> Result<()> {
        let input = selected_input("A requested needle with a verifiable citation.", "needle")?;
        let criterion = CitedSearchCriterion::select(&input, input.documents[0].id.clone(), 1)?;
        let mut output = peer_work::task(&input)?;
        let original = criterion.verify(&input, &output)?;
        assert!(original.required_hits() > 0);
        output.cpu_micros = 0;
        output.wall_micros = 0;
        assert_eq!(
            criterion.verify(&input, &output)?.result_id(),
            original.result_id()
        );
        Ok(())
    }
    #[test]
    fn structurally_valid_empty_results_do_not_fulfill_search() -> Result<()> {
        let input = selected_input("A requested needle with a verifiable citation.", "needle")?;
        let criterion = CitedSearchCriterion::select(&input, input.documents[0].id.clone(), 1)?;
        let mut output = peer_work::task(&input)?;
        let TaskResult::CitedSearch { hits } = &mut output.result else {
            unreachable!()
        };
        hits.clear();
        output.verify(&input)?;
        assert!(criterion.verify(&input, &output).is_err());
        let empty = selected_input("No requested token appears here.", "needle")?;
        let exact_empty = peer_work::task(&empty)?;
        assert!(
            CitedSearchCriterion::select(&empty, empty.documents[0].id.clone(), 1)?
                .verify(&empty, &exact_empty)
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn changed_original_input_or_oversized_criterion_refuses_before_recomputation() -> Result<()> {
        let selected = selected_input("The requested needle is here.", "needle")?;
        let criterion =
            CitedSearchCriterion::select(&selected, selected.documents[0].id.clone(), 1)?;
        let changed = selected_input("The requested needle changed.", "needle")?;
        assert!(criterion
            .verify(&changed, &peer_work::task(&changed)?)
            .is_err());
        let large = selected_input(&"x".repeat(MAX_VERIFIER_TEXT_BYTES + 1), "x")?;
        assert!(CitedSearchCriterion::select(&large, large.documents[0].id.clone(), 1).is_err());
        assert!(
            CitedSearchCriterion::select(&selected, selected.documents[0].id.clone(), 0).is_err()
        );
        Ok(())
    }

    // These are pure signing-contract facts with explicitly synthetic CPU
    // quantities. They inject no output/cleanup into an actual supervisor and
    // establish neither observed CPU use nor actual worker completion.
    pub(super) fn cpu_contract() -> Result<(
        TaskInput,
        CitedSearchCriterion,
        VerifiedCurrentCitedSearch,
        Scope,
        SampledCpuAcceptanceClaims,
        SigningKey,
    )> {
        use crate::{
            peer_chronos::{Interval, Rates, ResourceTime},
            peer_contribution::UsefulAcceptanceClaims,
            peer_governance::PublicKey,
            peer_turns::Policy,
        };
        let input = selected_input("The requested needle is present.", "needle")?;
        let criterion = CitedSearchCriterion::select(&input, input.documents[0].id.clone(), 1)?;
        let result = criterion.verify(&input, &peer_work::task(&input)?)?;
        let observation = ObservedWork {
            job: input.job_id.clone(),
            generation: input.generation,
            approved_release: input.release_id.clone(),
            accepted_result: result.result.clone(),
            supervision_elapsed_micros: 175_999,
            sampled_cpu_lower_bound_micros: Some(10_999),
            sampled_memory: None,
            cpu_accounting_complete: false,
            ram_occupancy_integral_available: false,
            storage_retention_integral_available: false,
            served_volume_available: false,
        };
        let issuer = SigningKey::from_slice(&[91; 32])?;
        let mut policy = Policy::new(7, 3)?;
        policy.earning = Some(Rates {
            version: 1,
            weights: ResourceTime {
                sharing_ms: 1,
                cpu_ms: 2,
                ..Default::default()
            },
            max_resources: ResourceTime {
                sharing_ms: 1000,
                cpu_ms: 1000,
                ..Default::default()
            },
            resource_time_per_turn: 100,
            max_credit_per_receipt: 20,
            max_credit_per_window: 40,
        });
        let scope = Scope {
            room: "synthetic_verified_search_cpu_contract".into(),
            member: PublicKey::from_signing_key(&SigningKey::from_slice(&[92; 32])?),
            issuer: PublicKey::from_signing_key(&issuer),
            policy,
        };
        let claims = SampledCpuAcceptanceClaims {
            version: 1,
            useful: UsefulAcceptanceClaims {
                version: 1,
                account_scope: scope.id()?,
                observed_work: observation.id()?,
                accepted_result: result.result.clone(),
                issued_at_ms: 1175,
                eligible_interval: Interval {
                    sequence: 1,
                    start_ms: 1000,
                    end_ms: 1175,
                },
            },
            eligible_cpu_ms: 9,
        };
        Ok((
            input,
            criterion,
            VerifiedCurrentCitedSearch {
                result,
                observation,
            },
            scope,
            claims,
            issuer,
        ))
    }

    #[test]
    fn verified_search_cpu_signing_contract_binds_result_and_floor_quantities() -> Result<()> {
        let (_, _, verified, scope, claims, issuer) = cpu_contract()?;
        let acceptance = sign_verified_cpu(&verified, claims, &scope, &issuer)?;
        let exact = acceptance.canonical_bytes()?;
        let acceptance = SignedSampledCpuAcceptance::parse_canonical(&exact)?;
        let prepared = acceptance.prepare_time_claims(&scope, &verified.observation, 0, 1175)?;
        assert_eq!(prepared.job, verified.observation.job);
        assert_eq!(
            prepared.approved_release,
            verified.observation.approved_release
        );
        assert_eq!(prepared.contribution.resources.sharing_ms, 175);
        assert_eq!(prepared.contribution.resources.cpu_ms, 9);
        let quote = prepared.quote(&scope, 1175)?;
        assert_eq!((quote.amount, quote.carry_out), (1, 93));
        assert!(!verified.observation.cpu_accounting_complete);
        assert!(!verified.observation.storage_retention_integral_available);
        Ok(())
    }

    #[test]
    fn verified_search_cpu_signing_contract_refuses_self_approval_and_changed_facts() -> Result<()>
    {
        use crate::peer_governance::PublicKey;
        for case in 0..7 {
            let (_, _, mut verified, mut scope, mut claims, mut issuer) = cpu_contract()?;
            match case {
                0 => {
                    scope.member = scope.issuer.clone();
                    claims.useful.account_scope = scope.id()?;
                }
                1 => claims.useful.accepted_result = Digest::hash(b"another claimed result"),
                2 => claims.useful.observed_work = Digest::hash(b"another claimed observation"),
                3 => claims.eligible_cpu_ms = 11,
                4 => {
                    verified.observation.sampled_cpu_lower_bound_micros = None;
                    claims.useful.observed_work = verified.observation.id()?;
                }
                5 => {
                    issuer = SigningKey::from_slice(&[93; 32])?;
                    assert_ne!(PublicKey::from_signing_key(&issuer), scope.issuer);
                }
                _ => {
                    // Even coherently changed claims cannot replace the
                    // independently recomputed result with an observation label.
                    verified.observation.accepted_result = Digest::hash(b"other observed result");
                    claims.useful.accepted_result = verified.observation.accepted_result.clone();
                    claims.useful.observed_work = verified.observation.id()?;
                }
            }
            assert!(sign_verified_cpu(&verified, claims, &scope, &issuer).is_err());
        }
        Ok(())
    }

    #[cfg(unix)]
    fn next_cpu_contract(
        job: &[u8],
        sequence: u64,
        start_ms: u64,
    ) -> Result<(
        VerifiedCurrentCitedSearch,
        SampledCpuAcceptanceClaims,
        SigningKey,
    )> {
        let (mut input, _, mut verified, _, mut claims, issuer) = cpu_contract()?;
        input.job_id = Digest::hash(job);
        let criterion = CitedSearchCriterion::select(&input, input.documents[0].id.clone(), 1)?;
        verified.result = criterion.verify(&input, &peer_work::task(&input)?)?;
        verified.observation.job = input.job_id;
        verified.observation.accepted_result = verified.result.result.clone();
        claims.useful.observed_work = verified.observation.id()?;
        claims.useful.accepted_result = verified.result.result.clone();
        claims.useful.eligible_interval = crate::peer_chronos::Interval {
            sequence,
            start_ms,
            end_ms: start_ms + 175,
        };
        claims.useful.issued_at_ms = start_ms + 175;
        Ok((verified, claims, issuer))
    }

    #[cfg(unix)]
    #[test]
    fn verified_search_cpu_account_quote_uses_retained_fraction_after_explicit_import_and_reopen(
    ) -> Result<()> {
        use crate::peer_turns::{AcceptOutcome, Receipt};
        let (_, _, verified, scope, claims, issuer) = cpu_contract()?;
        let acceptance = sign_verified_cpu(&verified, claims, &scope, &issuer)?;
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("verified-search-cpu-account");
        let private = [0x96; 32];
        let mut ledger = Ledger::create(&directory, &private, &scope)?;
        let initial = std::fs::read(directory.join("ledger.bin"))?;
        let prepared = prepare_verified_cpu_quote(&ledger, &scope, &verified, &acceptance, 1175)?;
        assert!(prepared.unsigned && prepared.selected_issuer_acceptance_verified);
        assert!(
            !prepared.rewards_issued
                && !prepared.execution_permission
                && !prepared.global_consensus
        );
        assert_eq!(prepared.verified_input, verified.result.input);
        assert_eq!(prepared.verified_result, verified.result.result);
        assert_eq!(
            prepared.required_document,
            verified.result.required_document
        );
        assert_eq!(prepared.required_hits, verified.result.required_hits);
        assert_eq!(prepared.claims.job, verified.observation.job);
        assert_eq!(prepared.claims.contribution.carry_in, 0);
        assert_eq!((prepared.quote.amount, prepared.quote.carry_out), (1, 93));
        assert_eq!(std::fs::read(directory.join("ledger.bin"))?, initial);
        assert_eq!(ledger.view(1175)?.balance, 0);
        let receipt = Receipt::issue_time(prepared.claims, &scope.policy, &issuer)?;
        assert!(matches!(
            ledger.accept(&receipt, 1175)?,
            AcceptOutcome::Credited { amount: 1, .. }
        ));
        let retained = std::fs::read(directory.join("ledger.bin"))?;
        assert!(prepare_verified_cpu_quote(&ledger, &scope, &verified, &acceptance, 1175).is_err());
        drop(ledger);
        let reopened = Ledger::open(&directory, &private, &scope)?;
        let (next, claims, issuer) =
            next_cpu_contract(b"distinct second verified CPU job", 2, 1175)?;
        let acceptance = sign_verified_cpu(&next, claims, &scope, &issuer)?;
        let prepared = prepare_verified_cpu_quote(&reopened, &scope, &next, &acceptance, 1350)?;
        assert_eq!(prepared.claims.contribution.interval.sequence, 2);
        assert_eq!(prepared.claims.contribution.carry_in, 93);
        assert_eq!((prepared.quote.amount, prepared.quote.carry_out), (2, 86));
        assert_eq!(std::fs::read(directory.join("ledger.bin"))?, retained);
        assert_eq!(reopened.view(1350)?.balance, 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn verified_search_cpu_account_refuses_stale_sequence_overlap_and_changed_approval_without_writes(
    ) -> Result<()> {
        use crate::peer_turns::Receipt;
        let (_, _, verified, scope, claims, issuer) = cpu_contract()?;
        let acceptance = sign_verified_cpu(&verified, claims, &scope, &issuer)?;
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("verified-search-cpu-refusals");
        let mut ledger = Ledger::create(&directory, &[0x97; 32], &scope)?;
        let first = prepare_verified_cpu_quote(&ledger, &scope, &verified, &acceptance, 1175)?;
        let (concurrent, claims, _) =
            next_cpu_contract(b"another prospective verified CPU job", 1, 1000)?;
        let concurrent_acceptance = sign_verified_cpu(&concurrent, claims, &scope, &issuer)?;
        let stale =
            prepare_verified_cpu_quote(&ledger, &scope, &concurrent, &concurrent_acceptance, 1175)?;
        let receipt = Receipt::issue_time(first.claims, &scope.policy, &issuer)?;
        ledger.accept(&receipt, 1175)?;
        let retained = std::fs::read(directory.join("ledger.bin"))?;
        assert!(prepare_verified_cpu_quote(
            &ledger,
            &scope,
            &concurrent,
            &concurrent_acceptance,
            1175
        )
        .is_err());
        let stale_receipt = Receipt::issue_time(stale.claims, &scope.policy, &issuer)?;
        assert!(ledger.accept(&stale_receipt, 1175).is_err());
        let (overlap, claims, _) = next_cpu_contract(b"overlapping verified CPU job", 2, 1174)?;
        let overlap_acceptance = sign_verified_cpu(&overlap, claims, &scope, &issuer)?;
        assert!(
            prepare_verified_cpu_quote(&ledger, &scope, &overlap, &overlap_acceptance, 1349)
                .is_err()
        );
        let (next, claims, _) = next_cpu_contract(b"valid next verified CPU job", 2, 1175)?;
        let mut next_acceptance = sign_verified_cpu(&next, claims, &scope, &issuer)?;
        next_acceptance.claims.eligible_cpu_ms -= 1;
        assert!(
            prepare_verified_cpu_quote(&ledger, &scope, &next, &next_acceptance, 1350).is_err()
        );
        assert_eq!(std::fs::read(directory.join("ledger.bin"))?, retained);
        assert_eq!(ledger.view(1350)?.chronos.unwrap().carry_resource_time, 93);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn real_empty_manager_cannot_quote_historical_search_cpu_approval_into_retained_account(
    ) -> Result<()> {
        let (input, criterion, verified, scope, claims, issuer) = cpu_contract()?;
        let acceptance = sign_verified_cpu(&verified, claims, &scope, &issuer)?;
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("verified-search-cpu-empty-manager");
        let ledger = Ledger::create(&directory, &[0x98; 32], &scope)?;
        let retained = std::fs::read(directory.join("ledger.bin"))?;
        let manager = WorkManager::new()?;
        let before = manager.view()?;
        assert!(ledger
            .prepare_verified_cited_search_cpu_quote(
                &manager,
                &input,
                &criterion,
                &acceptance,
                1175,
            )?
            .is_none());
        assert_eq!(manager.view()?, before);
        assert!(!manager.child_active()?);
        assert_eq!(std::fs::read(directory.join("ledger.bin"))?, retained);
        assert_eq!(ledger.view(1175)?.balance, 0);
        Ok(())
    }

    #[test]
    fn real_manager_without_completed_work_cannot_turn_verified_search_into_cpu_approval(
    ) -> Result<()> {
        let (input, criterion, _, scope, claims, issuer) = cpu_contract()?;
        let manager = WorkManager::new()?;
        let before = manager.view()?;
        assert!(manager
            .verify_current_cited_search_result(&input, &criterion)?
            .is_none());
        assert!(manager
            .issue_verified_cited_search_cpu_acceptance(
                &input, &criterion, claims, &scope, &issuer,
            )?
            .is_none());
        assert_eq!(manager.view()?, before);
        assert!(!manager.child_active()?);
        Ok(())
    }
}
