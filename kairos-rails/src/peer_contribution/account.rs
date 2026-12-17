//! Current parent-completed work to prospective selected-issuer sharing review.
//! The interval is an explicit usefulness choice bounded by actual supervision,
//! not online presence, a CPU offer, task telemetry or an automatic entitlement.
use super::*;
use crate::peer_turns::{Ledger, SharingQuoteInput};

/// The issuer-facing interval choice supplies no member, rates, amount, carry,
/// sequence or worker timer. Those facts come from the account and supervisor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsefulSharingReviewInput {
    pub issued_at_ms: u64,
    pub start_ms: u64,
    pub end_ms: u64,
}
impl UsefulSharingReviewInput {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        ensure!(
            raw.len() <= MAX_ACCEPTANCE_BYTES
                && raw.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{'),
            "Useful sharing review input requires a bounded object"
        );
        Ok(serde_json::from_slice(raw)?)
    }
}

/// Unsigned usefulness decision for explicit independent issuer review. Its
/// quote reserves nothing and its opaque observation grants no execution right.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PreparedUsefulSharingReview {
    pub unsigned: bool,
    pub evidence_source: &'static str,
    pub measured_duration_scope: &'static str,
    pub issuer_approval_required: bool,
    pub rewards_issued: bool,
    pub execution_permission: bool,
    pub global_consensus: bool,
    pub claims: UsefulAcceptanceClaims,
    pub quote: crate::peer_chronos::Quote,
    pub observation: ObservedWork,
}

fn guarded_current_observation<T>(
    ledger: &Ledger,
    work: &WorkManager,
    job: &Digest,
    accepted_result: &Digest,
    calculation: impl FnOnce(&Scope, &ObservedWork) -> Result<T>,
) -> Result<T> {
    let scope = ledger.selected_scope()?;
    let observed = work.observe_accepted_result(job, accepted_result);
    let result = (|| -> Result<T> {
        ensure!(
            scope.member != scope.issuer,
            "Useful sharing requires an independently selected issuer distinct from member"
        );
        let selected = observed
            .as_ref()
            .map_err(|_| anyhow::anyhow!("Current useful work observation unavailable"))?
            .as_ref()
            .context("No current completed useful result with proved worker cleanup")?;
        calculation(&scope, selected)
    })();
    // Both current observations remain eager even when rate/interval/quote
    // validation was denied. No previously returned opaque clone renews output.
    let current_work = work.observe_accepted_result(job, accepted_result);
    let current_account = ledger.selected_scope();
    ensure!(
        current_account? == scope,
        "Selected contribution account changed during review"
    );
    let original = observed?;
    ensure!(
        current_work? == original,
        "Useful work changed during contribution review"
    );
    result
}

impl Ledger {
    /// Explicit selected-issuer usefulness decision against the current owned
    /// supervisor and retained account. Historical exported observations cannot
    /// provide this authority. Both are rechecked after signing, including a
    /// denied signing attempt. No receipt is issued and no account entry, balance
    /// or interval is reserved; a later quote/import must still be current.
    pub fn issue_useful_sharing_acceptance(
        &self,
        work: &WorkManager,
        job: &Digest,
        accepted_result: &Digest,
        input: &UsefulSharingReviewInput,
        issuer: &SigningKey,
        at_ms: u64,
    ) -> Result<SignedUsefulAcceptance> {
        guarded_current_observation(self, work, job, accepted_result, |scope, observed| {
            let review =
                self.prepare_useful_sharing_review(work, job, accepted_result, input, at_ms)?;
            ensure!(
                review.observation == *observed,
                "Current useful work changed before issuer signing"
            );
            SignedUsefulAcceptance::issue(review.claims, scope, observed, issuer)
        })
    }

    /// Derive prospective acceptance sequence from the actual retained account,
    /// with an explicit interval no longer than the parent's measured duration.
    /// The real supervisor must still own its current completed useful output;
    /// exported JSON, terminal labels or device offers cannot supply this fact.
    /// This synchronous read neither signs acceptance nor credits the account.
    pub fn prepare_useful_sharing_review(
        &self,
        work: &WorkManager,
        job: &Digest,
        accepted_result: &Digest,
        input: &UsefulSharingReviewInput,
        at_ms: u64,
    ) -> Result<PreparedUsefulSharingReview> {
        guarded_current_observation(self, work, job, accepted_result, |scope, observed| {
            let rates = scope
                .policy
                .earning
                .as_ref()
                .context("Creator earning rates are unconfigured")?;
            ensure!(
                rates.weights.sharing_ms > 0
                    && rates.weights.cpu_ms == 0
                    && rates.weights.ram_mib_ms == 0
                    && rates.weights.storage_mib_ms == 0
                    && rates.weights.served_bytes == 0,
                "Sharing review requires an explicitly selected duration-only earning policy"
            );
            let sharing_ms = input
                .end_ms
                .checked_sub(input.start_ms)
                .context("Useful sharing interval regressed")?;
            let prepared = self.prepare_sharing_quote(
                &SharingQuoteInput {
                    issued_at_ms: input.issued_at_ms,
                    job: observed.job.clone(),
                    approved_release: observed.approved_release.clone(),
                    start_ms: input.start_ms,
                    end_ms: input.end_ms,
                    resources: ResourceTime {
                        sharing_ms,
                        ..Default::default()
                    },
                },
                at_ms,
            )?;
            let claims = UsefulAcceptanceClaims {
                version: 1,
                account_scope: scope.id()?,
                observed_work: observed.id()?,
                accepted_result: observed.accepted_result.clone(),
                issued_at_ms: input.issued_at_ms,
                eligible_interval: prepared.claims.contribution.interval,
            };
            claims.check(scope, observed)?;
            Ok(PreparedUsefulSharingReview {
                unsigned: true,
                evidence_source: "current_parent_observed_completed_work",
                measured_duration_scope: "parent_supervision_elapsed_micros",
                issuer_approval_required: true,
                rewards_issued: false,
                execution_permission: false,
                global_consensus: false,
                claims,
                quote: prepared.quote,
                observation: observed.clone(),
            })
        })
    }
}

/// Verified selected-issuer usefulness decision, prepared against current work
/// and exact retained sequence/carry. The existing receipt issuer must still
/// explicitly sign these time claims, and the account must separately import.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PreparedUsefulSharingQuote {
    pub unsigned: bool,
    pub evidence_source: &'static str,
    pub selected_issuer_acceptance_verified: bool,
    pub acceptance_sha256: Digest,
    pub rewards_issued: bool,
    pub execution_permission: bool,
    pub global_consensus: bool,
    pub claims: TimeReceiptClaims,
    pub quote: crate::peer_chronos::Quote,
    pub observation: ObservedWork,
}
impl Ledger {
    /// Verify the original selected issuer's signed usefulness decision against
    /// the supervisor's current completed output, then derive retained carry.
    /// Caller input cannot supply measured time, a balance, rates or carry. The
    /// acceptance sequence must match current ledger order; stale preparations,
    /// overlapping intervals, duplicate jobs and expired decisions are refused.
    pub fn prepare_accepted_sharing_quote(
        &self,
        work: &WorkManager,
        job: &Digest,
        acceptance: &SignedUsefulAcceptance,
        at_ms: u64,
    ) -> Result<PreparedUsefulSharingQuote> {
        guarded_current_observation(
            self,
            work,
            job,
            &acceptance.claims.accepted_result,
            |scope, observed| {
                let carry = self
                    .view(at_ms)?
                    .chronos
                    .context("Creator sharing-time earning rates are unconfigured")?
                    .carry_resource_time;
                let claims = acceptance.prepare_time_claims(scope, observed, carry, at_ms)?;
                let quote = self.quote(&claims, at_ms)?;
                Ok(PreparedUsefulSharingQuote {
                    unsigned: true,
                    evidence_source: "current_parent_observed_completed_work",
                    selected_issuer_acceptance_verified: true,
                    acceptance_sha256: Digest::hash(acceptance.canonical_bytes()?),
                    rewards_issued: false,
                    execution_permission: false,
                    global_consensus: false,
                    claims,
                    quote,
                    observation: observed.clone(),
                })
            },
        )
    }
}
