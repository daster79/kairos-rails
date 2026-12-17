//! Pure typed, explicitly selected Timē job declarations and terminal attestations.
//!
//! Checked quotes remain unsigned caller declarations, not retained account quotes,
//! balances, consent evidence, reservations or dispatch authority. Terminal signature
//! verification authenticates the selected issuer's statement, not resource use,
//! output quality, worker reaping, current governance or a shared debit log. This
//! module performs no ledger/filesystem mutation, pricing, execution or charging.
use crate::{
    peer_chronos::object,
    peer_governance::{Digest, PublicKey, Signature},
    peer_remote_work::WorkScope,
    peer_service_time::{
        ChargeBasis, ServiceKind, ServiceResourceTime, SignedServicePolicy, VerifiedServicePolicy,
    },
    peer_turns::{Scope, MAX_VALUE},
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey, VerifyingKey,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const VERSION: u8 = 1;
pub const MAX_ENVELOPE_BYTES: usize = 4096;
const MAX_TIMESTAMP: u64 = MAX_VALUE - 4 * 86_400_000;
const BINDING_DOMAIN: &[u8] = b"kairos-time-service-job-binding-v1\0";
const QUOTE_DOMAIN: &[u8] = b"kairos-time-service-job-quote-id-v1\0";
const SETTLEMENT_DOMAIN: &[u8] = b"kairos-time-service-job-settlement-v1\0";
const SETTLEMENT_ID_DOMAIN: &[u8] = b"kairos-time-service-job-settlement-id-v1\0";
const CLOSE_DOMAIN: &[u8] = b"kairos-time-service-job-uncertain-close-v1\0";
const CLOSE_ID_DOMAIN: &[u8] = b"kairos-time-service-job-uncertain-close-id-v1\0";

/// Selected configuration only. The caller must independently select the scope;
/// constructing this object does not load a ledger or establish its freshness.
#[derive(Clone, Debug)]
pub struct ServiceContext {
    scope: Scope,
    policy: VerifiedServicePolicy,
    account_scope: Digest,
}
impl ServiceContext {
    pub fn new(scope: &Scope, policy: &VerifiedServicePolicy) -> Result<Self> {
        scope.validate()?;
        let pin = scope
            .policy
            .service
            .as_ref()
            .context("Service job requires an explicitly configured service pin")?;
        let envelope = SignedServicePolicy::parse_canonical(&policy.envelope().canonical_bytes()?)?;
        let policy = envelope.verify(&scope.room, &scope.issuer, &pin.policy_id)?;
        Ok(Self {
            scope: scope.clone(),
            policy,
            account_scope: scope.id()?,
        })
    }
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
    pub fn policy(&self) -> &VerifiedServicePolicy {
        &self.policy
    }
    pub fn account_scope(&self) -> &Digest {
        &self.account_scope
    }
}

/// Exact declared job and participant context. These digests/generations do not
/// prove current Axios authority, actual work scopes or approved-release content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobBinding {
    pub job: Digest,
    pub input: Digest,
    pub kind: ServiceKind,
    pub genesis: Digest,
    pub checkpoint: Digest,
    pub epoch: u64,
    pub approved_release: Digest,
    #[serde(deserialize_with = "object")]
    pub requester_work: WorkScope,
    pub executor: PublicKey,
    #[serde(deserialize_with = "object")]
    pub executor_work: WorkScope,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_digest"
    )]
    pub request: Option<Digest>,
}
impl JobBinding {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.epoch <= MAX_VALUE,
            "Service job epoch exceeds safe integer bound"
        );
        WorkScope::new(
            self.requester_work.id.clone(),
            self.requester_work.generation,
        )?;
        WorkScope::new(self.executor_work.id.clone(), self.executor_work.generation)?;
        bounded(self)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        Ok(Digest::hash(domain_bytes(BINDING_DOMAIN, self)?))
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        bounded(self)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        let value: Self = parse(bytes)?;
        value.validate()?;
        Ok(value)
    }
}
fn optional_digest<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Digest>, D::Error> {
    Digest::deserialize(deserializer).map(Some)
}
fn optional_interval<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<ServiceInterval>, D::Error> {
    object(deserializer).map(Some)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceProposal {
    #[serde(deserialize_with = "object")]
    pub job: JobBinding,
    #[serde(deserialize_with = "object")]
    pub maximum_resources: ServiceResourceTime,
    pub expires_at_ms: u64,
}
impl ServiceProposal {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate_shape()?;
        bounded(self)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        let proposal: Self = parse(bytes)?;
        proposal.validate_shape()?;
        Ok(proposal)
    }
    fn validate_shape(&self) -> Result<()> {
        self.job.validate()?;
        self.maximum_resources.validate()?;
        timestamp(self.expires_at_ms)?;
        bounded(self)?;
        Ok(())
    }
    fn check(&self, context: &ServiceContext, quoted_at_ms: u64) -> Result<()> {
        self.validate_shape()?;
        timestamp(quoted_at_ms)?;
        ensure!(
            self.expires_at_ms > quoted_at_ms
                && self.expires_at_ms - quoted_at_ms
                    <= context.policy.claims().fairness.max_reservation_lifetime_ms,
            "Service proposal exceeds selected reservation lifetime"
        );
        let duration = micros_to_millis(self.maximum_resources.elapsed_micros)?;
        ensure!(
            checked_time_add(quoted_at_ms, duration)? <= self.expires_at_ms
                && self.expires_at_ms <= context.scope.policy.window_end(quoted_at_ms)?,
            "Service duration must fit the original window and proposal deadline"
        );
        // Resource bounds and weighted time are checked without imposing a
        // zero-history price. Retained usage, the actual hold and balance are unknown.
        let weighted =
            check_resource_envelope(&context.policy, self.job.kind, &self.maximum_resources)?;
        ensure!(
            weighted > 0,
            "Service proposal requires a positive weighted maximum"
        );
        checked_time_add(
            self.expires_at_ms,
            context.policy.claims().fairness.max_settlement_delay_ms,
        )?;
        Ok(())
    }
}

/// Caller-declared quote claims, excluding their own digest to avoid a hash cycle.
/// Fingerprint/revision are opaque declarations until a future ledger owns them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceQuoteClaims {
    pub version: u8,
    pub account_scope: Digest,
    pub service_policy: Digest,
    pub job_binding: Digest,
    #[serde(deserialize_with = "object")]
    pub proposal: ServiceProposal,
    pub maximum_turns: u64,
    pub window_start_ms: u64,
    pub quoted_at_ms: u64,
    pub ledger_fingerprint: Digest,
    pub retained_revision: Digest,
}
impl ServiceQuoteClaims {
    fn validate_shape(&self) -> Result<()> {
        ensure!(self.version == VERSION, "Unsupported service quote version");
        self.proposal.validate_shape()?;
        ensure!(
            self.maximum_turns <= MAX_VALUE,
            "Service maximum turns exceeds safe integer bound"
        );
        timestamp(self.window_start_ms)?;
        timestamp(self.quoted_at_ms)?;
        ensure!(
            self.job_binding == self.proposal.job.id()?,
            "Service quote job binding mismatch"
        );
        bounded(self)?;
        Ok(())
    }
    fn check(&self, context: &ServiceContext) -> Result<()> {
        self.validate_shape()?;
        ensure!(
            self.account_scope == context.account_scope
                && &self.service_policy == context.policy.id(),
            "Service quote differs from independently selected account or policy"
        );
        self.proposal.check(context, self.quoted_at_ms)?;
        ensure!(
            self.window_start_ms == context.scope.policy.window_start(self.quoted_at_ms)?,
            "Service quote differs from original selected window"
        );
        let tariff = context.policy.tariff(self.proposal.job.kind)?;
        ensure!(
            self.maximum_turns <= tariff.max_turns_per_job
                && self.maximum_turns <= context.policy.claims().fairness.max_turns_per_window,
            "Declared maximum turns exceeds configured caps"
        );
        let rules = &tariff.outcomes;
        if [
            rules.completed,
            rules.not_started,
            rules.canceled_reaped,
            rules.failed_reaped,
            rules.uncertain_closed,
        ]
        .iter()
        .all(|basis| *basis == ChargeBasis::NoCharge)
        {
            ensure!(
                self.maximum_turns == 0,
                "An entirely no-charge tariff requires a zero declared hold"
            );
        }
        // Zero remains legal: an explicitly no-charge policy or retained fractions
        // can produce a zero hold. This pure module cannot verify either history.
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate_shape()?;
        Ok(Digest::hash(domain_bytes(QUOTE_DOMAIN, self)?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceQuote {
    #[serde(deserialize_with = "object")]
    pub claims: ServiceQuoteClaims,
    pub quote_id: Digest,
}
impl ServiceQuote {
    /// Checks selected configuration and binds declarations, without consulting
    /// an account, computing a turn hold or authorizing future execution.
    pub fn prepare(claims: ServiceQuoteClaims, context: &ServiceContext) -> Result<Self> {
        claims.check(context)?;
        let quote = Self {
            quote_id: claims.id()?,
            claims,
        };
        quote.canonical_bytes()?;
        Ok(quote)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate_shape()?;
        ensure!(
            self.quote_id == self.claims.id()?,
            "Service quote identifier mismatch"
        );
        bounded(self)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        let quote: Self = parse(bytes)?;
        quote.canonical_bytes()?;
        Ok(quote)
    }
    /// Expected quote ID and local clock are independent caller inputs. Passing
    /// this check proves declaration consistency, not clock/ledger authenticity.
    pub fn check(
        &self,
        context: &ServiceContext,
        expected_quote_id: &Digest,
        at_ms: u64,
    ) -> Result<CheckedServiceQuote> {
        self.canonical_bytes()?;
        self.claims.check(context)?;
        timestamp(at_ms)?;
        ensure!(
            &self.quote_id == expected_quote_id,
            "Service quote differs from selected quote pin"
        );
        ensure!(
            at_ms >= self.claims.quoted_at_ms && at_ms < self.claims.proposal.expires_at_ms,
            "Service quote local acceptance time is outside its declared lifetime"
        );
        Ok(CheckedServiceQuote {
            quote: self.clone(),
        })
    }
}
/// Private constructor, but deliberately not named a verified account quote.
#[derive(Clone, Debug)]
pub struct CheckedServiceQuote {
    quote: ServiceQuote,
}
impl CheckedServiceQuote {
    pub fn declaration(&self) -> &ServiceQuote {
        &self.quote
    }
}

/// Explicit exact turn-cap acknowledgement. Matching this caller-supplied value
/// cannot prove a human saw or approved it; a future UI/ledger must obtain consent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConsent {
    pub quote_id: Digest,
    pub maximum_turns: u64,
}
impl ServiceConsent {
    pub fn check(&self, quote: &CheckedServiceQuote) -> Result<()> {
        ensure!(
            self.maximum_turns <= MAX_VALUE
                && self.quote_id == quote.quote.quote_id
                && self.maximum_turns == quote.quote.claims.maximum_turns,
            "Service consent differs from exact quote and declared maximum turns"
        );
        Ok(())
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        ensure!(
            self.maximum_turns <= MAX_VALUE,
            "Service consent exceeds safe integer bound"
        );
        bounded(self)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        let consent: Self = parse(bytes)?;
        consent.canonical_bytes()?;
        Ok(consent)
    }
}

/// Independent selection of a reservation pin plus a previously checked quote.
/// This does not prove a durable reservation exists, or that a quote was consented.
#[derive(Clone, Debug)]
pub struct TerminalContext {
    context: ServiceContext,
    quote: CheckedServiceQuote,
    reservation: Digest,
}
impl TerminalContext {
    pub fn new(
        context: &ServiceContext,
        quote: &CheckedServiceQuote,
        expected_reservation: &Digest,
    ) -> Result<Self> {
        quote.quote.canonical_bytes()?;
        quote.quote.claims.check(context)?;
        Ok(Self {
            context: context.clone(),
            quote: quote.clone(),
            reservation: expected_reservation.clone(),
        })
    }
    pub fn service(&self) -> &ServiceContext {
        &self.context
    }
    pub fn quote(&self) -> &CheckedServiceQuote {
        &self.quote
    }
    pub fn reservation(&self) -> &Digest {
        &self.reservation
    }
    fn normal_deadline(&self) -> Result<u64> {
        checked_time_add(
            self.quote.quote.claims.proposal.expires_at_ms,
            self.context
                .policy
                .claims()
                .fairness
                .max_settlement_delay_ms,
        )
    }
    fn check_pins(
        &self,
        account: &Digest,
        policy: &Digest,
        reservation: &Digest,
        binding: &Digest,
        window: u64,
        issuer: &PublicKey,
    ) -> Result<()> {
        ensure!(
            account == self.context.account_scope()
                && policy == self.context.policy.id()
                && reservation == &self.reservation
                && binding == &self.quote.quote.claims.job_binding
                && window == self.quote.quote.claims.window_start_ms
                && issuer == &self.context.scope.issuer,
            "Terminal statement differs from independently selected account/policy/reservation/job/window/issuer"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceOutcome {
    Completed,
    NotStarted,
    CanceledReaped,
    FailedReaped,
}
/// Millisecond anchor plus declared microsecond duration, not a clock proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceInterval {
    pub started_at_ms: u64,
    pub elapsed_micros: u64,
}
impl ServiceInterval {
    fn end_ms(&self) -> Result<u64> {
        timestamp(self.started_at_ms)?;
        ensure!(
            (1..=MAX_VALUE).contains(&self.elapsed_micros),
            "Execution interval requires positive safe microseconds"
        );
        checked_time_add(self.started_at_ms, micros_to_millis(self.elapsed_micros)?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementClaims {
    pub version: u8,
    pub account_scope: Digest,
    pub service_policy: Digest,
    pub reservation: Digest,
    pub job_binding: Digest,
    pub original_window_start_ms: u64,
    pub outcome: ServiceOutcome,
    #[serde(deserialize_with = "object")]
    pub resources: ServiceResourceTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_interval"
    )]
    pub interval: Option<ServiceInterval>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_digest"
    )]
    pub output: Option<Digest>,
    pub issued_at_ms: u64,
    pub issuer: PublicKey,
}
impl SettlementClaims {
    fn validate_shape(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported service settlement version"
        );
        timestamp(self.original_window_start_ms)?;
        timestamp(self.issued_at_ms)?;
        self.resources.validate()?;
        match self.outcome {
            ServiceOutcome::NotStarted => ensure!(
                values(&self.resources).iter().all(|value| *value == 0)
                    && self.interval.is_none()
                    && self.output.is_none(),
                "Not-started declaration requires zero resources and absent interval/output"
            ),
            outcome => {
                let interval = self
                    .interval
                    .as_ref()
                    .context("Execution outcome requires a declared interval")?;
                ensure!(
                    interval.elapsed_micros == self.resources.elapsed_micros
                        && interval.end_ms()? <= self.issued_at_ms,
                    "Declared execution interval must match elapsed resource time and end before issuance"
                );
                ensure!(
                    (outcome == ServiceOutcome::Completed) == self.output.is_some(),
                    "Only completed declaration requires an output digest"
                );
            }
        }
        bounded(self)?;
        Ok(())
    }
    fn check(&self, context: &TerminalContext) -> Result<ChargeBasis> {
        self.validate_shape()?;
        context.check_pins(
            &self.account_scope,
            &self.service_policy,
            &self.reservation,
            &self.job_binding,
            self.original_window_start_ms,
            &self.issuer,
        )?;
        let quote = &context.quote.quote.claims;
        ensure!(
            self.issued_at_ms >= quote.quoted_at_ms
                && self.issued_at_ms <= context.normal_deadline()?,
            "Settlement issuance is outside the declared normal delay bound"
        );
        ensure!(
            values(&self.resources)
                .iter()
                .zip(values(&quote.proposal.maximum_resources))
                .all(|(actual, maximum)| *actual <= maximum),
            "Settlement declaration exceeds reserved component envelope"
        );
        if let Some(interval) = &self.interval {
            ensure!(
                interval.started_at_ms >= quote.quoted_at_ms
                    && interval.end_ms()? <= quote.proposal.expires_at_ms,
                "Declared interval falls outside the quoted execution lifetime"
            );
            check_resource_envelope(
                &context.context.policy,
                quote.proposal.job.kind,
                &self.resources,
            )?;
        }
        let rules = &context
            .context
            .policy
            .tariff(quote.proposal.job.kind)?
            .outcomes;
        Ok(match self.outcome {
            ServiceOutcome::Completed => rules.completed,
            ServiceOutcome::NotStarted => rules.not_started,
            ServiceOutcome::CanceledReaped => rules.canceled_reaped,
            ServiceOutcome::FailedReaped => rules.failed_reaped,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSettlement {
    #[serde(deserialize_with = "object")]
    pub claims: SettlementClaims,
    pub signature: Signature,
}
impl SignedSettlement {
    pub fn issue(
        claims: SettlementClaims,
        context: &TerminalContext,
        issuer: &SigningKey,
    ) -> Result<Self> {
        claims.check(context)?;
        ensure!(
            claims.issuer == PublicKey::from_signing_key(issuer),
            "Settlement signing key differs from pinned issuer"
        );
        let statement = Self {
            signature: sign(SETTLEMENT_DOMAIN, &claims, issuer)?,
            claims,
        };
        statement.canonical_bytes()?;
        Ok(statement)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        let statement: Self = parse(bytes)?;
        statement.canonical_bytes()?;
        Ok(statement)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate_shape()?;
        bounded(self)
    }
    pub fn id(&self) -> Result<Digest> {
        self.canonical_bytes()?;
        Ok(Digest::hash(domain_bytes(SETTLEMENT_ID_DOMAIN, self)?))
    }
    /// Authenticates issuer declarations under independently selected pins and
    /// a caller-supplied local acceptance clock. No measurement/cleanup is proved.
    pub fn verify(&self, context: &TerminalContext, at_ms: u64) -> Result<VerifiedSettlement> {
        self.canonical_bytes()?;
        let basis = self.claims.check(context)?;
        timestamp(at_ms)?;
        ensure!(
            at_ms >= self.claims.issued_at_ms && at_ms <= context.normal_deadline()?,
            "Settlement acceptance is outside the declared normal delay bound"
        );
        verify(
            SETTLEMENT_DOMAIN,
            &self.claims,
            &self.signature,
            &context.context.scope.issuer,
        )?;
        Ok(VerifiedSettlement {
            statement: self.clone(),
            basis,
        })
    }
}
/// Authenticated issuer statement, not measured consumption or a ledger result.
#[derive(Clone, Debug)]
pub struct VerifiedSettlement {
    statement: SignedSettlement,
    basis: ChargeBasis,
}
impl VerifiedSettlement {
    pub fn statement(&self) -> &SignedSettlement {
        &self.statement
    }
    pub fn configured_basis(&self) -> ChargeBasis {
        self.basis
    }
}

/// Deliberate late accounting decision. No resource quantity or output field is
/// accepted; the retained policy alone selects no-charge or reservation ceiling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UncertainCloseClaims {
    pub version: u8,
    pub account_scope: Digest,
    pub service_policy: Digest,
    pub reservation: Digest,
    pub job_binding: Digest,
    pub original_window_start_ms: u64,
    pub issued_at_ms: u64,
    /// Explicit acceptance-time pin, bounded by the selected settlement delay.
    pub valid_until_ms: u64,
    pub issuer: PublicKey,
}
impl UncertainCloseClaims {
    fn validate_shape(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported uncertainty-close version"
        );
        timestamp(self.original_window_start_ms)?;
        timestamp(self.issued_at_ms)?;
        timestamp(self.valid_until_ms)?;
        ensure!(
            self.valid_until_ms > self.issued_at_ms,
            "Uncertainty-close acceptance expiry must follow issuance"
        );
        bounded(self)?;
        Ok(())
    }
    fn check(&self, context: &TerminalContext) -> Result<ChargeBasis> {
        self.validate_shape()?;
        context.check_pins(
            &self.account_scope,
            &self.service_policy,
            &self.reservation,
            &self.job_binding,
            self.original_window_start_ms,
            &self.issuer,
        )?;
        ensure!(
            self.issued_at_ms > context.normal_deadline()?
                && self.valid_until_ms - self.issued_at_ms
                    <= context
                        .context
                        .policy
                        .claims()
                        .fairness
                        .max_settlement_delay_ms,
            "Deliberate uncertainty close must follow normal delay with bounded acceptance expiry"
        );
        Ok(context
            .context
            .policy
            .tariff(context.quote.quote.claims.proposal.job.kind)?
            .outcomes
            .uncertain_closed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUncertainClose {
    #[serde(deserialize_with = "object")]
    pub claims: UncertainCloseClaims,
    pub signature: Signature,
}
impl SignedUncertainClose {
    pub fn issue(
        claims: UncertainCloseClaims,
        context: &TerminalContext,
        issuer: &SigningKey,
    ) -> Result<Self> {
        claims.check(context)?;
        ensure!(
            claims.issuer == PublicKey::from_signing_key(issuer),
            "Uncertainty-close signing key differs from pinned issuer"
        );
        let statement = Self {
            signature: sign(CLOSE_DOMAIN, &claims, issuer)?,
            claims,
        };
        statement.canonical_bytes()?;
        Ok(statement)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        let statement: Self = parse(bytes)?;
        statement.canonical_bytes()?;
        Ok(statement)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate_shape()?;
        bounded(self)
    }
    pub fn id(&self) -> Result<Digest> {
        self.canonical_bytes()?;
        Ok(Digest::hash(domain_bytes(CLOSE_ID_DOMAIN, self)?))
    }
    pub fn verify(&self, context: &TerminalContext, at_ms: u64) -> Result<VerifiedUncertainClose> {
        self.canonical_bytes()?;
        let basis = self.claims.check(context)?;
        timestamp(at_ms)?;
        ensure!(
            at_ms >= self.claims.issued_at_ms && at_ms <= self.claims.valid_until_ms,
            "Uncertainty-close acceptance is outside its explicitly selected interval"
        );
        verify(
            CLOSE_DOMAIN,
            &self.claims,
            &self.signature,
            &context.context.scope.issuer,
        )?;
        Ok(VerifiedUncertainClose {
            statement: self.clone(),
            basis,
        })
    }
}
/// Authenticated deliberate accounting decision. Execution remains unresolved;
/// there is no slot release, refund, worker-stop or redispatch operation here.
#[derive(Clone, Debug)]
pub struct VerifiedUncertainClose {
    statement: SignedUncertainClose,
    basis: ChargeBasis,
}
impl VerifiedUncertainClose {
    pub fn statement(&self) -> &SignedUncertainClose {
        &self.statement
    }
    pub fn configured_basis(&self) -> ChargeBasis {
        self.basis
    }
    pub fn execution_unresolved(&self) -> bool {
        true
    }
}

fn values(resources: &ServiceResourceTime) -> [u64; 4] {
    [
        resources.elapsed_micros,
        resources.cpu_micros,
        resources.ram_mib_micros,
        resources.transferred_bytes,
    ]
}
/// Check only declaration shape and selected resource caps. This deliberately
/// computes no incremental turns and receives no purported retained history.
fn check_resource_envelope(
    policy: &VerifiedServicePolicy,
    kind: ServiceKind,
    resources: &ServiceResourceTime,
) -> Result<u128> {
    resources.validate()?;
    ensure!(
        resources.elapsed_micros > 0
            && resources.elapsed_micros <= crate::peer_work::MAX_WALL_MS * 1000
            && resources.cpu_micros <= crate::peer_work::MAX_CPU_SECONDS * 1_000_000
            && resources.ram_mib_micros
                <= crate::peer_work::MAX_ADDRESS_SPACE_MIB * resources.elapsed_micros
            && resources.transferred_bytes
                <= (crate::peer_work::MAX_INPUT_BYTES + crate::peer_work::MAX_OUTPUT_BYTES) as u64,
        "Service declaration exceeds compiled work envelope"
    );
    let tariff = policy.tariff(kind)?;
    ensure!(
        values(resources)
            .iter()
            .zip(values(&tariff.max_resources))
            .all(|(actual, maximum)| *actual <= maximum),
        "Service declaration exceeds explicitly configured resource envelope"
    );
    values(resources)
        .iter()
        .zip(values(&tariff.weights))
        .try_fold(0u128, |total, (value, weight)| {
            let term = u128::from(*value)
                .checked_mul(u128::from(weight))
                .context("Service declared weighted product overflow")?;
            total
                .checked_add(term)
                .context("Service declared weighted sum overflow")
        })
}
fn timestamp(value: u64) -> Result<()> {
    ensure!(
        value <= MAX_TIMESTAMP,
        "Service timestamp exceeds safe representation bound"
    );
    Ok(())
}
fn micros_to_millis(value: u64) -> Result<u64> {
    ensure!(
        value <= MAX_VALUE,
        "Service duration exceeds safe integer bound"
    );
    Ok(value / 1000 + u64::from(!value.is_multiple_of(1000)))
}
fn checked_time_add(start: u64, elapsed: u64) -> Result<u64> {
    timestamp(start)?;
    let result = start
        .checked_add(elapsed)
        .context("Service timestamp addition overflow")?;
    timestamp(result)?;
    Ok(result)
}
fn bounded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= MAX_ENVELOPE_BYTES,
        "Service job envelope exceeds four KiB"
    );
    Ok(bytes)
}
fn parse<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    ensure!(
        bytes.len() <= MAX_ENVELOPE_BYTES,
        "Service job envelope exceeds four KiB"
    );
    ensure!(
        bytes.first() == Some(&b'{'),
        "Service job envelope must be an object"
    );
    let value: T = serde_json::from_slice(bytes)?;
    ensure!(
        bounded(&value)? == bytes,
        "Noncanonical service job envelope bytes"
    );
    Ok(value)
}
fn domain_bytes<T: Serialize>(domain: &[u8], value: &T) -> Result<Vec<u8>> {
    let bytes = bounded(value)?;
    let mut result = Vec::with_capacity(domain.len() + bytes.len());
    result.extend_from_slice(domain);
    result.extend_from_slice(&bytes);
    Ok(result)
}
fn sign<T: Serialize>(domain: &[u8], claims: &T, issuer: &SigningKey) -> Result<Signature> {
    let signature: EcdsaSignature = issuer.sign(&domain_bytes(domain, claims)?);
    let signature = signature.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}
fn verify<T: Serialize>(
    domain: &[u8],
    claims: &T,
    signature: &Signature,
    issuer: &PublicKey,
) -> Result<()> {
    let key = VerifyingKey::from_sec1_bytes(&hex::decode(issuer.as_str())?)?;
    let signature = EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(signature.as_str())?)?;
    key.verify(&domain_bytes(domain, claims)?, &signature)
        .context("Invalid issuer service terminal signature")
}
