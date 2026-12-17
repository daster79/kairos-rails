//! SQL-free, encrypted local Timē authorization and accounting.
//!
//! A separately pinned issuer authorizes explicit credit amounts. Signed resource
//! claims are neither useful-work proof nor a time/resource conversion formula.
//! Policy supplies Charis and three/four-day UTC windows; offers mint nothing.
//! Replay prevention and spending apply to one intact local ledger. Copying keys,
//! creating another ledger or restoring a complete valid backup can bypass them.
//! This is not global consensus, personhood or cloned-state double-spend prevention.
//! The Unix adapter follows the private journal conventions: retained-only open,
//! no-follow regular files, process/identity guards and synced atomic replacement.
//! It does not exclude every privileged ancestor-directory replacement race.
use crate::{
    crypto,
    peer_chronos::{Contribution, Quote, Sequence},
    peer_governance::{Digest, PublicKey, Signature},
    peer_service_job::{
        ServiceConsent, ServiceContext, ServiceOutcome, ServiceProposal, ServiceQuote,
        ServiceQuoteClaims, SignedSettlement, SignedUncertainClose, TerminalContext,
    },
    peer_service_time::{
        ChargeBasis, IncrementalQuote, ServiceKind, ServiceResourceTime, SignedServicePolicy,
        VerifiedServicePolicy,
    },
};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey, VerifyingKey,
};
use serde::{
    de::{self, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

mod cpu_earning;
mod meter;
mod mixed;
pub use mixed::{
    MixedEarningEvidence, MixedEnrollment, MixedOutcome, MixedPin, MixedPolicyClaims,
    MixedReservationAudit, MixedStatus, Pool, PoolAmounts, SignedMixedPolicy, VerifiedMixedPolicy,
};
mod preparation;
mod rested;
mod shared;
pub use rested::{RestedOutcome, RestedPin, RestedStatus};
mod worker;
pub use preparation::{PreparedSharingQuote, SharingQuoteInput};
pub use shared::{
    AccountHead, AccountServiceConsentClaims, AccountWitnessPins, AccountWitnessSelection,
    SharedAccountOwner, SharedAccountUnavailable, SignedAccountServiceConsent,
};
pub use worker::{
    SignedWorkerAuthorization, SignedWorkerReceipt, WorkerAuthorizationClaims,
    WorkerAuthorizationOutcome, WorkerReceiptClaims,
};

pub const MAX_LEDGER_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_RECEIPT_BYTES: usize = 4096;
/// A representation bound, not an exchange rate or earned-credit entitlement.
pub const MAX_VALUE: u64 = 9_007_199_254_740_991;
const DAY_MS: u64 = 86_400_000;
const VERSION: u8 = 1;
const PROCESS: &str = "process.lock";
const RECORD: &str = "ledger.bin";
const MAGIC: &[u8] = b"KRS-TIME-LEDGER\x01";
const KEY_DOMAIN: &[u8] = b"KRS-local-time-ledger-v1";

/// Independently selected room eligibility rules. The digest identifies the
/// rules; a grant authenticates the issuer's decision under them, not personhood.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CharisApproval {
    pub eligibility_policy: Digest,
}

/// An independently chosen public configuration pin, not debit authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePin {
    pub policy_id: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u8,
    pub charis_allowance: u64,
    pub window_days: u8,
    /// Installing approval creates a distinct account scope. Legacy policies
    /// keep their canonical bytes and original explicitly claimed allowance.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "charis_approval"
    )]
    pub charis_approval: Option<CharisApproval>,
    /// Absent preserves the original explicit-amount issuer policy and bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "earning_rates"
    )]
    pub earning: Option<crate::peer_chronos::Rates>,
    /// Absent preserves legacy scope/KDF bytes. Installing a pin is a distinct
    /// account scope, never an implicit migration or globally unique account.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "service_pin"
    )]
    pub service: Option<ServicePin>,
    /// Explicit new rested-only account contract; absent preserves legacy bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "rested_pin"
    )]
    pub rested: Option<RestedPin>,
    /// Explicit versioned mixed pools; absent preserves all legacy scope bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "mixed_pin"
    )]
    pub mixed: Option<MixedPin>,
}
fn mixed_pin<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<MixedPin>, D::Error> {
    crate::peer_chronos::object(deserializer).map(Some)
}
fn rested_pin<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<RestedPin>, D::Error> {
    crate::peer_chronos::object(deserializer).map(Some)
}
fn charis_approval<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<CharisApproval>, D::Error> {
    crate::peer_chronos::object(deserializer).map(Some)
}
fn service_pin<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<ServicePin>, D::Error> {
    crate::peer_chronos::object(deserializer).map(Some)
}
fn earning_rates<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<crate::peer_chronos::Rates>, D::Error> {
    struct Rates;
    impl<'de> Visitor<'de> for Rates {
        type Value = Option<crate::peer_chronos::Rates>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a resource-time rate object")
        }
        fn visit_map<A: de::MapAccess<'de>>(
            self,
            map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            crate::peer_chronos::Rates::deserialize(de::value::MapAccessDeserializer::new(map))
                .map(Some)
        }
    }
    deserializer.deserialize_map(Rates)
}
impl Policy {
    pub fn new(charis_allowance: u64, window_days: u8) -> Result<Self> {
        let policy = Self {
            version: VERSION,
            charis_allowance,
            window_days,
            charis_approval: None,
            earning: None,
            service: None,
            rested: None,
            mixed: None,
        };
        policy.validate()?;
        Ok(policy)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported local Timē policy version"
        );
        ensure!(
            [3, 4].contains(&self.window_days),
            "Timē windows must be three or four days"
        );
        ensure!(
            self.charis_allowance <= MAX_VALUE,
            "Charis allowance exceeds representation bound"
        );
        if self.rested.is_some() {
            ensure!(self.charis_allowance == 0 && self.earning.is_none() && self.service.is_some(), "Rested-only accounts require zero welcome, no earning receipts and an explicit service policy");
        }
        if self.mixed.is_some() {
            ensure!(self.rested.is_none() && self.earning.is_some() && self.service.is_some() && self.charis_approval.is_some(), "Mixed pools require explicit earning, service and approved Charis pins, with no rested-only selection");
        }
        if let Some(rates) = &self.earning {
            rates.validate()?;
            ensure!(
                rates.max_resources.sharing_ms <= u64::from(self.window_days) * DAY_MS,
                "Sharing interval cap exceeds Timē expiry window"
            );
        }
        Ok(())
    }
    pub fn window_start(&self, at_ms: u64) -> Result<u64> {
        self.validate()?;
        time(at_ms)?;
        let duration = u64::from(self.window_days) * DAY_MS;
        Ok(at_ms / duration * duration)
    }
    pub fn window_end(&self, at_ms: u64) -> Result<u64> {
        Ok(self.window_start(at_ms)? + u64::from(self.window_days) * DAY_MS)
    }
}
fn time(at_ms: u64) -> Result<()> {
    ensure!(
        at_ms <= MAX_VALUE - 4 * DAY_MS,
        "Timestamp exceeds representation bound"
    );
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub room: String,
    pub member: PublicKey,
    /// Trust this key independently; a receipt cannot appoint its own issuer.
    pub issuer: PublicKey,
    pub policy: Policy,
}
impl Scope {
    pub fn validate(&self) -> Result<()> {
        ensure!(crate::valid_id(&self.room), "Invalid Timē room scope");
        self.policy.validate()
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        Ok(Digest::hash(canonical("kairos-local-time-scope-v1", self)?))
    }
}

/// Public issuer eligibility declaration for exactly one immutable account.
/// No account balance or private eligibility evidence is carried in the grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CharisGrantClaims {
    pub version: u8,
    pub account_scope: Digest,
    pub eligibility_policy: Digest,
    pub eligibility_decision: Digest,
    pub window_start_ms: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}
impl CharisGrantClaims {
    fn validate_shape(&self) -> Result<()> {
        ensure!(self.version == 1, "Unsupported Charis grant version");
        time(self.issued_at_ms)?;
        time(self.expires_at_ms)?;
        ensure!(
            self.window_start_ms <= self.issued_at_ms && self.issued_at_ms < self.expires_at_ms,
            "Charis grant has invalid positive validity interval"
        );
        Ok(())
    }
    fn check_scope(&self, scope: &Scope) -> Result<()> {
        scope.validate()?;
        self.validate_shape()?;
        let approval = scope
            .policy
            .charis_approval
            .as_ref()
            .context("Selected account does not require issuer-approved Charis")?;
        ensure!(
            self.account_scope == scope.id()?
                && self.eligibility_policy == approval.eligibility_policy,
            "Charis grant differs from selected account or eligibility policy"
        );
        ensure!(
            self.window_start_ms == scope.policy.window_start(self.issued_at_ms)?
                && self.expires_at_ms <= scope.policy.window_end(self.issued_at_ms)?,
            "Charis grant crosses its selected expiry window"
        );
        Ok(())
    }
}

/// Authentication of an explicit pinned-issuer eligibility decision. This
/// envelope supplies neither unique-human proof nor cross-peer spend ordering.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCharisGrant {
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub claims: CharisGrantClaims,
    pub signature: Signature,
}
impl SignedCharisGrant {
    pub fn issue(claims: CharisGrantClaims, scope: &Scope, issuer: &SigningKey) -> Result<Self> {
        claims.check_scope(scope)?;
        ensure!(
            scope.issuer == PublicKey::from_signing_key(issuer),
            "Charis signer differs from independently selected account issuer"
        );
        let signature: EcdsaSignature =
            issuer.sign(&canonical("kairos-charis-eligibility-grant-v1", &claims)?);
        let signature = signature.normalize_s();
        let grant = Self {
            claims,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        grant.canonical_bytes()?;
        Ok(grant)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate_shape()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_RECEIPT_BYTES,
            "Charis grant exceeds four KiB"
        );
        Ok(bytes)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_RECEIPT_BYTES && bytes.first() == Some(&b'{'),
            "Charis grant requires a bounded canonical object"
        );
        let grant: Self = serde_json::from_slice(bytes)?;
        ensure!(
            grant.canonical_bytes()? == bytes,
            "Noncanonical Charis grant bytes"
        );
        Ok(grant)
    }
    pub fn verify(&self, scope: &Scope, at_ms: u64) -> Result<Digest> {
        let bytes = self.canonical_bytes()?;
        self.claims.check_scope(scope)?;
        time(at_ms)?;
        ensure!(
            self.claims.issued_at_ms <= at_ms
                && at_ms < self.claims.expires_at_ms
                && self.claims.window_start_ms == scope.policy.window_start(at_ms)?,
            "Charis grant is not current in the selected account window"
        );
        let key = VerifyingKey::from_sec1_bytes(&hex::decode(scope.issuer.as_str())?)?;
        let signature =
            EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(self.signature.as_str())?)?;
        key.verify(
            &canonical("kairos-charis-eligibility-grant-v1", &self.claims)?,
            &signature,
        )
        .context("Invalid independently selected Charis grant signature")?;
        Ok(Digest::hash(canonical(
            "kairos-charis-eligibility-grant-id-v1",
            &bytes,
        )?))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub cpu_ms: u64,
    pub wall_ms: u64,
    pub served_bytes: u64,
    pub stored_bytes: u64,
    pub availability_ms: u64,
}
impl Resources {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            [
                self.cpu_ms,
                self.wall_ms,
                self.served_bytes,
                self.stored_bytes,
                self.availability_ms
            ]
            .iter()
            .all(|value| *value <= MAX_VALUE),
            "Resource claim exceeds representation bound"
        );
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptClaims {
    pub room: String,
    pub member: PublicKey,
    pub window_start_ms: u64,
    pub issued_at_ms: u64,
    pub job: Digest,
    pub approved_release: Digest,
    pub resources: Resources,
    pub amount: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeReceiptClaims {
    pub room: String,
    pub member: PublicKey,
    pub issued_at_ms: u64,
    pub job: Digest,
    pub approved_release: Digest,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub contribution: Contribution,
}
impl TimeReceiptClaims {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        ensure!(
            raw.len() <= MAX_RECEIPT_BYTES,
            "Time claims exceed four KiB"
        );
        ensure!(
            raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{'),
            "Time claims must be a JSON object"
        );
        Ok(serde_json::from_slice(raw)?)
    }
    pub fn quote(&self, scope: &Scope, at_ms: u64) -> Result<Quote> {
        scope.validate()?;
        time(at_ms)?;
        time(self.issued_at_ms)?;
        ensure!(
            self.room == scope.room && self.member == scope.member,
            "Time claims do not belong to this member/room"
        );
        ensure!(
            self.issued_at_ms <= at_ms,
            "Time claims were issued after the local quote time"
        );
        let window = scope.policy.window_start(at_ms)?;
        ensure!(
            scope.policy.window_start(self.issued_at_ms)? == window,
            "Time claims are not in the current expiry window"
        );
        self.contribution.quote(
            scope
                .policy
                .earning
                .as_ref()
                .context("No configured earning rates")?,
            window,
            scope.policy.window_end(at_ms)?,
            self.issued_at_ms,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub version: u8,
    pub room: String,
    pub member: PublicKey,
    pub window_start_ms: u64,
    pub issued_at_ms: u64,
    pub job: Digest,
    pub approved_release: Digest,
    pub resources: Resources,
    pub amount: u64,
    pub issuer: PublicKey,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "receipt_contribution"
    )]
    pub contribution: Option<Contribution>,
    pub signature: Signature,
}
#[derive(Serialize)]
struct UnsignedReceipt<'a> {
    version: u8,
    room: &'a str,
    member: &'a PublicKey,
    window_start_ms: u64,
    issued_at_ms: u64,
    job: &'a Digest,
    approved_release: &'a Digest,
    resources: &'a Resources,
    amount: u64,
    issuer: &'a PublicKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    contribution: Option<&'a Contribution>,
}
fn receipt_contribution<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Contribution>, D::Error> {
    crate::peer_chronos::object(deserializer).map(Some)
}
impl Receipt {
    pub fn issue(claims: ReceiptClaims, key: &SigningKey) -> Result<Self> {
        let issuer = PublicKey::from_signing_key(key);
        let unsigned = UnsignedReceipt {
            version: VERSION,
            room: &claims.room,
            member: &claims.member,
            window_start_ms: claims.window_start_ms,
            issued_at_ms: claims.issued_at_ms,
            job: &claims.job,
            approved_release: &claims.approved_release,
            resources: &claims.resources,
            amount: claims.amount,
            issuer: &issuer,
            contribution: None,
        };
        ensure!(crate::valid_id(&claims.room), "Invalid receipt room");
        claims.resources.validate()?;
        time(claims.issued_at_ms)?;
        time(claims.window_start_ms)?;
        ensure!(
            (1..=MAX_VALUE).contains(&claims.amount),
            "Receipt credit amount out of bounds"
        );
        let signature: EcdsaSignature = key.sign(&canonical("kairos-time-receipt-v1", &unsigned)?);
        let signature = signature.normalize_s();
        Ok(Self {
            version: VERSION,
            room: claims.room,
            member: claims.member,
            window_start_ms: claims.window_start_ms,
            issued_at_ms: claims.issued_at_ms,
            job: claims.job,
            approved_release: claims.approved_release,
            resources: claims.resources,
            amount: claims.amount,
            issuer,
            contribution: None,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        })
    }
    /// Exact configured conversion; no caller-supplied amount can override it.
    pub fn issue_time(
        claims: TimeReceiptClaims,
        policy: &Policy,
        key: &SigningKey,
    ) -> Result<Self> {
        policy.validate()?;
        ensure!(crate::valid_id(&claims.room), "Invalid time receipt room");
        time(claims.issued_at_ms)?;
        let rates = policy
            .earning
            .as_ref()
            .context("Time receipts require explicit earning rates")?;
        let window = policy.window_start(claims.issued_at_ms)?;
        let quote = claims.contribution.quote(
            rates,
            window,
            policy.window_end(claims.issued_at_ms)?,
            claims.issued_at_ms,
        )?;
        let issuer = PublicKey::from_signing_key(key);
        let resources = Self::time_resources(&claims.contribution);
        let unsigned = UnsignedReceipt {
            version: 2,
            room: &claims.room,
            member: &claims.member,
            window_start_ms: window,
            issued_at_ms: claims.issued_at_ms,
            job: &claims.job,
            approved_release: &claims.approved_release,
            resources: &resources,
            amount: quote.amount,
            issuer: &issuer,
            contribution: Some(&claims.contribution),
        };
        let signature: EcdsaSignature = key.sign(&canonical("kairos-time-receipt-v2", &unsigned)?);
        let signature = signature.normalize_s();
        Ok(Self {
            version: 2,
            room: claims.room,
            member: claims.member,
            window_start_ms: window,
            issued_at_ms: claims.issued_at_ms,
            job: claims.job,
            approved_release: claims.approved_release,
            resources,
            amount: quote.amount,
            issuer,
            contribution: Some(claims.contribution),
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        })
    }
    fn time_resources(contribution: &Contribution) -> Resources {
        Resources {
            cpu_ms: contribution.resources.cpu_ms,
            wall_ms: contribution.resources.sharing_ms,
            served_bytes: contribution.resources.served_bytes,
            stored_bytes: 0,
            availability_ms: contribution.resources.sharing_ms,
        }
    }
    fn domain(&self, id: bool) -> &'static str {
        match (self.version, id) {
            (2, false) => "kairos-time-receipt-v2",
            (2, true) => "kairos-time-receipt-id-v2",
            (_, false) => "kairos-time-receipt-v1",
            (_, true) => "kairos-time-receipt-id-v1",
        }
    }
    fn unsigned(&self) -> UnsignedReceipt<'_> {
        UnsignedReceipt {
            version: self.version,
            room: &self.room,
            member: &self.member,
            window_start_ms: self.window_start_ms,
            issued_at_ms: self.issued_at_ms,
            job: &self.job,
            approved_release: &self.approved_release,
            resources: &self.resources,
            amount: self.amount,
            issuer: &self.issuer,
            contribution: self.contribution.as_ref(),
        }
    }
    pub fn id(&self) -> Result<Digest> {
        Ok(Digest::hash(canonical(
            self.domain(true),
            &self.unsigned(),
        )?))
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        ensure!(raw.len() <= MAX_RECEIPT_BYTES, "Receipt exceeds four KiB");
        ensure!(
            raw.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{'),
            "Receipt must be a JSON object"
        );
        Ok(serde_json::from_slice(raw)?)
    }
    pub fn verify(&self, scope: &Scope, at_ms: u64) -> Result<Digest> {
        scope.validate()?;
        time(at_ms)?;
        let is_time = match (self.version, &self.contribution, &scope.policy.earning) {
            (1, None, None) => false,
            (2, Some(_), Some(_)) => true,
            _ => anyhow::bail!("Receipt version/contribution does not match pinned earning policy"),
        };
        ensure!(
            self.room == scope.room && self.member == scope.member && self.issuer == scope.issuer,
            "Receipt issuer/member/room/version does not match pinned scope"
        );
        ensure!(
            self.amount <= MAX_VALUE && (is_time || self.amount > 0),
            "Receipt credit amount out of bounds"
        );
        self.resources.validate()?;
        time(self.issued_at_ms)?;
        ensure!(
            self.issued_at_ms <= at_ms,
            "Receipt was issued after local acceptance time"
        );
        let window = scope.policy.window_start(at_ms)?;
        ensure!(
            self.window_start_ms == window
                && scope.policy.window_start(self.issued_at_ms)? == window,
            "Receipt does not belong to the current Timē window"
        );
        if is_time {
            let contribution = self.contribution.as_ref().unwrap();
            let quote = self.time_quote(scope)?;
            ensure!(
                quote.amount == self.amount && self.resources == Self::time_resources(contribution),
                "Time receipt amount/resources differ from exact pinned conversion"
            );
        }
        let signature =
            EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(self.signature.as_str())?)?;
        let issuer = VerifyingKey::from_sec1_bytes(&hex::decode(scope.issuer.as_str())?)?;
        issuer
            .verify(
                &canonical(self.domain(false), &self.unsigned())?,
                &signature,
            )
            .context("Invalid pinned issuer receipt signature")?;
        self.id()
    }
    fn time_quote(&self, scope: &Scope) -> Result<Quote> {
        self.contribution
            .as_ref()
            .context("Missing Chronos contribution")?
            .quote(
                scope
                    .policy
                    .earning
                    .as_ref()
                    .context("Missing pinned Chronos rates")?,
                self.window_start_ms,
                scope.policy.window_end(self.issued_at_ms)?,
                self.issued_at_ms,
            )
    }
}
fn canonical<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(
        raw.len() <= MAX_RECEIPT_BYTES,
        "Authorization object exceeds four KiB"
    );
    let mut bytes = domain.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend(raw);
    Ok(bytes)
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    max_bytes: u64,
    max_entries: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_LEDGER_BYTES,
            max_entries: MAX_ENTRIES,
        }
    }
}
impl Limits {
    pub fn new(max_bytes: u64, max_entries: usize) -> Result<Self> {
        ensure!(
            (128..=MAX_LEDGER_BYTES).contains(&max_bytes)
                && (1..=MAX_ENTRIES).contains(&max_entries),
            "Ledger limits must only reduce production caps"
        );
        Ok(Self {
            max_bytes,
            max_entries,
        })
    }
    pub fn max_bytes(self) -> u64 {
        self.max_bytes
    }
    pub fn max_entries(self) -> usize {
        self.max_entries
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum AcceptOutcome {
    Credited { receipt: Digest, amount: u64 },
    Duplicate { receipt: Digest },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum CharisOutcome {
    Granted { amount: u64 },
    Duplicate,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum SpendOutcome {
    Spent,
    Duplicate { refunded: bool },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum RefundOutcome {
    Refunded { amount: u64 },
    Expired,
    Duplicate,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct View {
    pub status: &'static str,
    pub room: String,
    pub member: PublicKey,
    pub issuer: PublicKey,
    pub policy: Policy,
    pub window_start_ms: u64,
    pub window_end_ms: u64,
    pub balance: u64,
    pub charis_claimed: bool,
    pub receipts: usize,
    pub spends: usize,
    pub refunds: usize,
    pub revision: Digest,
    pub global_consensus: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub earning_rates_id: Option<Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chronos: Option<Sequence>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Entry {
    MixedEnrollment {
        at_ms: u64,
        #[serde(deserialize_with = "mixed::retained_enrollment")]
        enrollment: Box<MixedEnrollment>,
    },
    MixedRecharge {
        at_ms: u64,
        #[serde(deserialize_with = "rested::retained_recharge")]
        grant: Box<crate::peer_time_policy::rested_claim::SignedRecharge>,
    },
    RestedEnrollment {
        at_ms: u64,
        #[serde(deserialize_with = "rested::retained_enrollment")]
        grant: Box<crate::peer_time_policy::rested_claim::SignedEnrollment>,
    },
    RestedRecharge {
        at_ms: u64,
        #[serde(deserialize_with = "rested::retained_recharge")]
        grant: Box<crate::peer_time_policy::rested_claim::SignedRecharge>,
    },
    Charis {
        at_ms: u64,
    },
    ApprovedCharis {
        at_ms: u64,
        #[serde(deserialize_with = "retained_charis_grant")]
        grant: Box<SignedCharisGrant>,
    },
    Receipt {
        at_ms: u64,
        receipt: Box<Receipt>,
    },
    MeterEarning {
        at_ms: u64,
        #[serde(deserialize_with = "meter::retained_import")]
        import: Box<crate::peer_contribution_meter::MeterEarningImport>,
    },
    VerifiedDeliveryEarning {
        at_ms: u64,
        #[serde(deserialize_with = "meter::retained_verified_delivery")]
        import: Box<crate::peer_contribution_meter::VerifiedDeliveryEarningImport>,
    },
    RecordedCpuEarning {
        at_ms: u64,
        selected_policy: Digest,
        #[serde(deserialize_with = "cpu_earning::retained_import")]
        import: Box<crate::peer_contribution::SignedCitedSearchCpuEarningImport>,
    },
    Spend {
        at_ms: u64,
        operation: Digest,
        amount: u64,
    },
    Refund {
        at_ms: u64,
        operation: Digest,
    },
    ServiceReserve {
        at_ms: u64,
        reservation: Digest,
        #[serde(deserialize_with = "retained_service_quote")]
        quote: Box<ServiceQuote>,
        #[serde(deserialize_with = "retained_service_consent")]
        consent: ServiceConsent,
    },
    ServiceWorkerAuthorize {
        at_ms: u64,
        #[serde(deserialize_with = "retained_worker_authorization")]
        statement: Box<SignedWorkerAuthorization>,
    },
    ServiceWorkerReceipt {
        at_ms: u64,
        #[serde(deserialize_with = "retained_worker_receipt")]
        receipt: Box<SignedWorkerReceipt>,
    },
    ServiceWorkerClaim {
        at_ms: u64,
        #[serde(deserialize_with = "retained_worker_receipt")]
        receipt: Box<SignedWorkerReceipt>,
    },
    ServiceSettle {
        at_ms: u64,
        #[serde(deserialize_with = "retained_service_settlement")]
        statement: Box<SignedSettlement>,
    },
    ServiceWorkerSettle {
        at_ms: u64,
        #[serde(deserialize_with = "retained_service_settlement")]
        statement: Box<SignedSettlement>,
        #[serde(deserialize_with = "crate::peer_chronos::object")]
        cleanup: Box<crate::peer_work::WorkerCleanupRecord>,
    },
    ServiceUncertainClose {
        at_ms: u64,
        #[serde(deserialize_with = "retained_service_uncertain_close")]
        statement: Box<SignedUncertainClose>,
    },
}
impl Entry {
    fn at_ms(&self) -> u64 {
        match self {
            Self::MixedEnrollment { at_ms, .. }
            | Self::MixedRecharge { at_ms, .. }
            | Self::RestedEnrollment { at_ms, .. }
            | Self::RestedRecharge { at_ms, .. }
            | Self::Charis { at_ms }
            | Self::ApprovedCharis { at_ms, .. }
            | Self::Receipt { at_ms, .. }
            | Self::MeterEarning { at_ms, .. }
            | Self::VerifiedDeliveryEarning { at_ms, .. }
            | Self::RecordedCpuEarning { at_ms, .. }
            | Self::Spend { at_ms, .. }
            | Self::Refund { at_ms, .. }
            | Self::ServiceReserve { at_ms, .. }
            | Self::ServiceWorkerAuthorize { at_ms, .. }
            | Self::ServiceWorkerReceipt { at_ms, .. }
            | Self::ServiceWorkerClaim { at_ms, .. }
            | Self::ServiceSettle { at_ms, .. }
            | Self::ServiceWorkerSettle { at_ms, .. }
            | Self::ServiceUncertainClose { at_ms, .. } => *at_ms,
        }
    }
}
fn retained_charis_grant<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<SignedCharisGrant>, D::Error> {
    let grant: SignedCharisGrant = crate::peer_chronos::object(deserializer)?;
    SignedCharisGrant::parse_canonical(&grant.canonical_bytes().map_err(de::Error::custom)?)
        .map(Box::new)
        .map_err(de::Error::custom)
}
fn retained_service_quote<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<ServiceQuote>, D::Error> {
    let quote: ServiceQuote = crate::peer_chronos::object(deserializer)?;
    ServiceQuote::parse_canonical(&quote.canonical_bytes().map_err(de::Error::custom)?)
        .map(Box::new)
        .map_err(de::Error::custom)
}
fn retained_service_consent<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<ServiceConsent, D::Error> {
    let consent: ServiceConsent = crate::peer_chronos::object(deserializer)?;
    ServiceConsent::parse_canonical(&consent.canonical_bytes().map_err(de::Error::custom)?)
        .map_err(de::Error::custom)
}
fn retained_worker_authorization<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<SignedWorkerAuthorization>, D::Error> {
    let value: SignedWorkerAuthorization = crate::peer_chronos::object(deserializer)?;
    SignedWorkerAuthorization::parse_canonical(&value.canonical_bytes().map_err(de::Error::custom)?)
        .map(Box::new)
        .map_err(de::Error::custom)
}
fn retained_worker_receipt<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<SignedWorkerReceipt>, D::Error> {
    let value: SignedWorkerReceipt = crate::peer_chronos::object(deserializer)?;
    SignedWorkerReceipt::parse_canonical(&value.canonical_bytes().map_err(de::Error::custom)?)
        .map(Box::new)
        .map_err(de::Error::custom)
}

fn retained_service_settlement<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<SignedSettlement>, D::Error> {
    let statement: SignedSettlement = crate::peer_chronos::object(deserializer)?;
    SignedSettlement::parse_canonical(&statement.canonical_bytes().map_err(de::Error::custom)?)
        .map(Box::new)
        .map_err(de::Error::custom)
}

fn retained_service_uncertain_close<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<SignedUncertainClose>, D::Error> {
    let statement: SignedUncertainClose = crate::peer_chronos::object(deserializer)?;
    SignedUncertainClose::parse_canonical(&statement.canonical_bytes().map_err(de::Error::custom)?)
        .map(Box::new)
        .map_err(de::Error::custom)
}

/// Deliberate accounting closure; consumption and cleanup remain unproven.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UncertainCloseAudit {
    pub statement_id: Digest,
    pub reservation: Digest,
    pub configured_basis: ChargeBasis,
    pub accepted_at_ms: u64,
    pub original_window_start_ms: u64,
    pub maximum_held_turns: u64,
    pub charged_turns: u64,
    pub refunded_turns: u64,
    pub expired_unused_turns: u64,
    pub conservative_resource_ceiling: ServiceResourceTime,
    pub resources_are_measured: bool,
    pub execution_unresolved: bool,
    pub cleanup_proven: bool,
    pub admission_blocked_until_cleanup: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UncertainCloseOutcome {
    Closed {
        audit: UncertainCloseAudit,
    },
    /// Guarded historical accounting; no repeated effect or admission.
    Duplicate {
        audit: UncertainCloseAudit,
    },
}

/// Reconstructed local accounting for an authenticated issuer declaration.
/// Resource declarations do not establish measured consumption or cleanup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NormalSettlementAudit {
    pub statement_id: Digest,
    pub reservation: Digest,
    pub outcome: ServiceOutcome,
    pub accepted_at_ms: u64,
    pub original_window_start_ms: u64,
    pub maximum_held_turns: u64,
    pub charged_turns: u64,
    pub refunded_turns: u64,
    pub expired_unused_turns: u64,
    pub declared_resources: ServiceResourceTime,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettleOutcome {
    Settled {
        audit: NormalSettlementAudit,
    },
    /// Freshly verified historical accounting; no new release or permission.
    Duplicate {
        audit: NormalSettlementAudit,
    },
}

/// Audit metadata for a retained service job, never execution permission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceJobView {
    pub status: &'static str,
    pub job: Digest,
    pub reservation: Digest,
    pub quote_id: Digest,
    pub job_binding: Digest,
    pub reserved_at_ms: u64,
    pub original_window_start_ms: u64,
    pub maximum_turns: u64,
    pub current_window_hold: u64,
    pub pending_maximum_resources: ServiceResourceTime,
    pub terminal: Option<NormalSettlementAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uncertain_terminal: Option<UncertainCloseAudit>,
    pub execution_permission: bool,
    pub release_supported: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReserveOutcome {
    Reserved {
        reservation: Digest,
    },
    /// Exact historical status; this is never permission to execute again.
    Duplicate {
        reservation: Digest,
    },
}
#[derive(Clone)]
struct ServiceReservation {
    reservation: Digest,
    quote: ServiceQuote,
    consent: ServiceConsent,
    at_ms: u64,
    accounting: ServiceAccounting,
    terminal: Option<ServiceTerminal>,
    worker_authorization: Option<SignedWorkerAuthorization>,
    worker_receipt: Option<SignedWorkerReceipt>,
    worker_claim: Option<SignedWorkerReceipt>,
    /// Recomputed from the exact selected policy and original retained hold.
    mixed_hold: Option<PoolAmounts>,
}
#[derive(Clone)]
enum ServiceTerminal {
    Normal(NormalTerminal),
    Uncertain(UncertainTerminal),
}
impl ServiceTerminal {
    fn normal(&self) -> Option<&NormalTerminal> {
        match self {
            Self::Normal(terminal) => Some(terminal),
            Self::Uncertain(_) => None,
        }
    }
    fn uncertain(&self) -> Option<&UncertainTerminal> {
        match self {
            Self::Normal(_) => None,
            Self::Uncertain(terminal) => Some(terminal),
        }
    }
}
#[derive(Clone)]
struct UncertainTerminal {
    statement: SignedUncertainClose,
    audit: UncertainCloseAudit,
}
#[derive(Clone)]
struct NormalTerminal {
    statement: SignedSettlement,
    audit: NormalSettlementAudit,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct ServiceAccounting {
    charged_turns: u64,
    resources: ServiceResourceTime,
    weighted: BTreeMap<ServiceKind, u128>,
}
fn zero_service_resources() -> ServiceResourceTime {
    ServiceResourceTime {
        elapsed_micros: 0,
        cpu_micros: 0,
        ram_mib_micros: 0,
        transferred_bytes: 0,
    }
}
impl Default for ServiceAccounting {
    fn default() -> Self {
        Self {
            charged_turns: 0,
            resources: zero_service_resources(),
            weighted: BTreeMap::new(),
        }
    }
}
impl ServiceAccounting {
    fn weighted(&self, kind: ServiceKind) -> u128 {
        self.weighted.get(&kind).copied().unwrap_or(0)
    }
    fn admit(
        &self,
        policy: &VerifiedServicePolicy,
        resources: &ServiceResourceTime,
        hold: u64,
    ) -> Result<()> {
        ensure!(
            self.charged_turns
                .checked_add(hold)
                .context("Combined service turns overflow")?
                <= policy.claims().fairness.max_turns_per_window
                && resources_within(
                    &add_service_resources(&self.resources, resources)?,
                    &policy.claims().fairness.max_consumed_resources
                ),
            "Service exceeds combined current-window resource/turn fairness"
        );
        Ok(())
    }
}
fn add_service_resources(
    left: &ServiceResourceTime,
    right: &ServiceResourceTime,
) -> Result<ServiceResourceTime> {
    let resources = ServiceResourceTime {
        elapsed_micros: left
            .elapsed_micros
            .checked_add(right.elapsed_micros)
            .context("Service elapsed sum overflow")?,
        cpu_micros: left
            .cpu_micros
            .checked_add(right.cpu_micros)
            .context("Service CPU sum overflow")?,
        ram_mib_micros: left
            .ram_mib_micros
            .checked_add(right.ram_mib_micros)
            .context("Service RAM sum overflow")?,
        transferred_bytes: left
            .transferred_bytes
            .checked_add(right.transferred_bytes)
            .context("Service byte sum overflow")?,
    };
    resources.validate()?;
    Ok(resources)
}
fn reservation_id(quote: &ServiceQuote) -> Result<Digest> {
    #[derive(Serialize)]
    struct Claims<'a> {
        version: u8,
        account_scope: &'a Digest,
        service_policy: &'a Digest,
        quote_id: &'a Digest,
        job_binding: &'a Digest,
        original_window_start_ms: u64,
    }
    quote.canonical_bytes()?;
    service_prefix_hash(
        b"kairos-time-service-reservation-v1\0",
        &Claims {
            version: 1,
            account_scope: &quote.claims.account_scope,
            service_policy: &quote.claims.service_policy,
            quote_id: &quote.quote_id,
            job_binding: &quote.claims.job_binding,
            original_window_start_ms: quote.claims.window_start_ms,
        },
    )
}
fn resources_within(resources: &ServiceResourceTime, maximum: &ServiceResourceTime) -> bool {
    resources.elapsed_micros <= maximum.elapsed_micros
        && resources.cpu_micros <= maximum.cpu_micros
        && resources.ram_mib_micros <= maximum.ram_mib_micros
        && resources.transferred_bytes <= maximum.transferred_bytes
}

fn computed_service_hold(
    policy: &VerifiedServicePolicy,
    proposal: &ServiceProposal,
    weighted: u128,
) -> Result<u64> {
    let (increment, _) = checked_service_increment(
        policy,
        proposal.job.kind,
        &proposal.maximum_resources,
        weighted,
    )?;
    let rules = &policy.tariff(proposal.job.kind)?.outcomes;
    let charged = [
        rules.completed,
        rules.not_started,
        rules.canceled_reaped,
        rules.failed_reaped,
        rules.uncertain_closed,
    ]
    .iter()
    .any(|basis| *basis != ChargeBasis::NoCharge);
    Ok(if charged { increment.amount } else { 0 })
}
/// Only freshly computed policy arithmetic can advance internal wide totals.
fn checked_service_increment(
    policy: &VerifiedServicePolicy,
    kind: ServiceKind,
    resources: &ServiceResourceTime,
    weighted: u128,
) -> Result<(IncrementalQuote, u128)> {
    let increment = policy.quote(kind, resources, weighted)?;
    let parse = |raw: &str| -> Result<u128> {
        let value: u128 = raw.parse()?;
        ensure!(
            value.to_string() == raw,
            "Noncanonical fresh weighted arithmetic"
        );
        Ok(value)
    };
    let before = parse(&increment.accounted_weighted_before)?;
    let actual = parse(&increment.weighted_resource_time)?;
    let after = parse(&increment.accounted_weighted_after)?;
    ensure!(
        before == weighted && before.checked_add(actual) == Some(after),
        "Fresh service arithmetic differs from retained weighted total"
    );
    Ok((increment, after))
}
fn verify_normal_settlement(
    scope: &Scope,
    policy: &VerifiedServicePolicy,
    reserve: &ServiceReservation,
    statement: &SignedSettlement,
    at_ms: u64,
) -> Result<(Digest, ChargeBasis)> {
    ensure!(
        reservation_id(&reserve.quote)? == reserve.reservation,
        "Retained reservation identity differs"
    );
    let context = ServiceContext::new(scope, policy)?;
    let checked = reserve
        .quote
        .check(&context, &reserve.quote.quote_id, reserve.at_ms)?;
    reserve.consent.check(&checked)?;
    let terminal = TerminalContext::new(&context, &checked, &reserve.reservation)?;
    let verified = statement.verify(&terminal, at_ms)?;
    ensure!(
        statement.claims.issued_at_ms >= reserve.at_ms
            && statement
                .claims
                .interval
                .as_ref()
                .is_none_or(|interval| interval.started_at_ms >= reserve.at_ms),
        "Normal settlement predates actual service admission"
    );
    Ok((statement.id()?, verified.configured_basis()))
}
fn verify_uncertain_close(
    scope: &Scope,
    policy: &VerifiedServicePolicy,
    reserve: &ServiceReservation,
    statement: &SignedUncertainClose,
    at_ms: u64,
) -> Result<(Digest, ChargeBasis)> {
    ensure!(
        reservation_id(&reserve.quote)? == reserve.reservation,
        "Retained reservation identity differs"
    );
    let context = ServiceContext::new(scope, policy)?;
    let checked = reserve
        .quote
        .check(&context, &reserve.quote.quote_id, reserve.at_ms)?;
    reserve.consent.check(&checked)?;
    let terminal = TerminalContext::new(&context, &checked, &reserve.reservation)?;
    let verified = statement.verify(&terminal, at_ms)?;
    ensure!(
        statement.claims.issued_at_ms >= reserve.at_ms,
        "Uncertain close predates actual service admission"
    );
    Ok((statement.id()?, verified.configured_basis()))
}
fn reserve_duration(quote: &ServiceQuote, at_ms: u64, scope: &Scope) -> Result<()> {
    time(at_ms)?;
    let micros = quote.claims.proposal.maximum_resources.elapsed_micros;
    let duration = micros.div_ceil(1000);
    let end = at_ms
        .checked_add(duration)
        .context("Service admission duration overflow")?;
    ensure!(
        scope.policy.window_start(at_ms)? == quote.claims.window_start_ms
            && end <= quote.claims.proposal.expires_at_ms
            && end <= scope.policy.window_end(at_ms)?,
        "Service admission no longer leaves the full original execution duration"
    );
    Ok(())
}
/// A conservative bound protects either one normal or uncertain signed terminal.
/// Logical headroom provides no physical disk or cleanup guarantee.
fn terminal_entry_allowance() -> Result<u64> {
    #[derive(Serialize)]
    struct Framing {
        kind: &'static str,
        at_ms: u64,
        statement: (),
    }
    let frame = serde_json::to_vec(&Framing {
        kind: "service_uncertain_close",
        at_ms: MAX_VALUE,
        statement: (),
    })?;
    Ok((frame.len() - b"null".len()) as u64 + crate::peer_service_job::MAX_ENVELOPE_BYTES as u64)
}
fn protected_terminal_capacity(
    record: &Record,
    active: bool,
    limits: Limits,
    writer: u64,
) -> Result<()> {
    if !active {
        return Ok(());
    }
    ensure!(
        record
            .entries
            .len()
            .checked_add(1)
            .context("Terminal count overflow")?
            <= limits.max_entries,
        "Active service must retain one terminal entry slot"
    );
    let cipher = (serde_json::to_vec(record)?.len() as u64)
        .checked_add(MAGIC.len() as u64 + 12 + 16)
        .context("Ledger cipher length overflow")?;
    let worker_claimed = record
        .entries
        .iter()
        .rev()
        .take_while(|entry| {
            !matches!(
                entry,
                Entry::ServiceReserve { .. }
                    | Entry::ServiceSettle { .. }
                    | Entry::ServiceWorkerSettle { .. }
                    | Entry::ServiceUncertainClose { .. }
            )
        })
        .any(|entry| matches!(entry, Entry::ServiceWorkerClaim { .. }));
    let allowance = terminal_entry_allowance()?
        .checked_add(if worker_claimed {
            crate::peer_work::MAX_WORKER_CLEANUP_BYTES as u64 + 512
        } else {
            0
        })
        .context("Claimed terminal allowance overflow")?;
    let required = cipher
        .checked_add(1)
        .and_then(|n| n.checked_add(allowance))
        .context("Terminal byte allowance overflow")?;
    ensure!(
        required <= limits.max_bytes && required <= writer,
        "Active service must retain canonical terminal and encryption byte headroom"
    );
    Ok(())
}
/// Authenticated compaction checkpoint anchored inside the encrypted local
/// ledger file. Summarizes strictly settled prior expired windows while
/// preserving monotonic clock, Chronos, starter-allowance, logical-prefix,
/// and prior-window anti-replay floors across infinite windows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerCheckpoint {
    pub version: u8,
    pub archived_entry_count: u64,
    pub archived_chain_digest: Digest,
    pub logical_revision: Digest,
    pub last_at_ms: u64,
    pub min_compacted_window_start_ms: u64,
    pub starter_granted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charis_grant: Option<Digest>,
    pub last_chronos_sequence: u64,
    pub last_chronos_end_ms: u64,
    pub archived_receipt_count: u64,
    pub archived_spend_count: u64,
    pub archived_refund_count: u64,
    pub archived_service_job_count: u64,
    pub lifetime_credited_turns: u64,
    pub lifetime_spent_turns: u64,
    pub lifetime_refunded_turns: u64,
}

impl LedgerCheckpoint {
    fn validate(&self, scope: &Scope) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported local ledger checkpoint version"
        );
        ensure!(
            self.archived_entry_count > 0,
            "Local ledger checkpoint must archive at least one entry"
        );
        time(self.last_at_ms)?;
        time(self.min_compacted_window_start_ms)?;
        ensure!(
            scope
                .policy
                .window_start(self.min_compacted_window_start_ms)?
                == self.min_compacted_window_start_ms,
            "Ledger checkpoint window floor must align to a policy window boundary"
        );
        ensure!(
            self.min_compacted_window_start_ms > 0
                && self.last_at_ms < self.min_compacted_window_start_ms,
            "Ledger checkpoint timestamp must strictly precede the compacted window floor"
        );
        ensure!(
            self.charis_grant.is_none() || self.starter_granted,
            "Ledger checkpoint Charis grant requires starter_granted"
        );
        if scope.policy.charis_approval.is_some() {
            ensure!(
                !self.starter_granted || self.charis_grant.is_some(),
                "Approved Charis ledger checkpoint requires grant digest"
            );
        } else {
            ensure!(
                self.charis_grant.is_none(),
                "Unapproved Charis ledger checkpoint cannot carry a grant digest"
            );
        }
        ensure!(
            scope.policy.rested.is_none() && scope.policy.mixed.is_none(),
            "Rested or mixed account cannot replay a standalone ledger checkpoint"
        );
        if scope.policy.earning.is_none() {
            ensure!(
                self.last_chronos_sequence == 0 && self.last_chronos_end_ms == 0,
                "Non-earning ledger checkpoint cannot carry Chronos floors"
            );
        } else if self.last_chronos_sequence > 0 {
            time(self.last_chronos_end_ms)?;
            ensure!(
                self.last_chronos_end_ms <= self.min_compacted_window_start_ms,
                "Ledger checkpoint Chronos end exceeds compacted window floor"
            );
        } else {
            ensure!(
                self.last_chronos_end_ms == 0,
                "Zero Chronos sequence cannot carry a nonzero end timestamp"
            );
        }
        ensure!(
            self.archived_refund_count <= self.archived_spend_count,
            "Ledger checkpoint refund count exceeds spend count"
        );
        let accounted = self
            .archived_receipt_count
            .checked_add(self.archived_spend_count)
            .and_then(|n| n.checked_add(self.archived_refund_count))
            .and_then(|n| n.checked_add(self.archived_service_job_count))
            .context("Ledger checkpoint counter sum overflow")?;
        ensure!(
            accounted <= self.archived_entry_count,
            "Ledger checkpoint counters exceed archived entry count"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerCompactionReceipt {
    pub newly_archived_entries: usize,
    pub archived_entry_count: u64,
    pub retained_entry_count: usize,
    pub min_compacted_window_start_ms: u64,
    pub archived_chain_digest: Digest,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    scope: Scope,
    #[serde(deserialize_with = "bounded_entries")]
    entries: Vec<Entry>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "retained_service_policy"
    )]
    service_policy: Option<SignedServicePolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "retained_checkpoint"
    )]
    checkpoint: Option<LedgerCheckpoint>,
}
fn retained_checkpoint<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<LedgerCheckpoint>, D::Error> {
    crate::peer_chronos::object(deserializer).map(Some)
}
fn retained_service_policy<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<SignedServicePolicy>, D::Error> {
    let envelope: SignedServicePolicy = crate::peer_chronos::object(deserializer)?;
    let raw = envelope.canonical_bytes().map_err(de::Error::custom)?;
    SignedServicePolicy::parse_canonical(&raw)
        .map(Some)
        .map_err(de::Error::custom)
}
/// Reparse the complete bounded signed envelope and verify against actual
/// independently configured scope inputs; neither retained JSON nor a claims
/// hash can instantiate the private verified wrapper by itself.
fn verify_service_attachment(
    scope: &Scope,
    envelope: Option<&SignedServicePolicy>,
) -> Result<Option<VerifiedServicePolicy>> {
    match (&scope.policy.service, envelope) {
        (None, None) => Ok(None),
        (Some(pin), Some(envelope)) => {
            let raw = envelope.canonical_bytes()?;
            let reparsed = SignedServicePolicy::parse_canonical(&raw)?;
            Ok(Some(reparsed.verify(
                &scope.room,
                &scope.issuer,
                &pin.policy_id,
            )?))
        }
        _ => anyhow::bail!(
            "Service policy pin and retained full envelope must both be absent or present"
        ),
    }
}
fn bounded_entries<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<Entry>, D::Error> {
    struct Entries;
    impl<'de> Visitor<'de> for Entries {
        type Value = Vec<Entry>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("at most 10000 local ledger entries")
        }
        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut entries = Vec::new();
            while entries.len() < MAX_ENTRIES {
                match sequence.next_element()? {
                    Some(entry) => entries.push(entry),
                    None => return Ok(entries),
                }
            }
            ensure_deserialize_end(&mut sequence)?;
            Ok(entries)
        }
    }
    deserializer.deserialize_seq(Entries)
}
fn ensure_deserialize_end<'de, A: SeqAccess<'de>>(
    sequence: &mut A,
) -> std::result::Result<(), A::Error> {
    if sequence.next_element::<de::IgnoredAny>()?.is_some() {
        return Err(de::Error::custom("Ledger entry cap exceeded"));
    }
    Ok(())
}
#[derive(Clone)]
struct Spend {
    amount: u64,
    window: u64,
    refunded: bool,
}
#[derive(Clone, Default)]
struct Replay {
    at_ms: u64,
    window: u64,
    min_compacted_window_start_ms: u64,
    balance: u64,
    charis: bool,
    charis_grant: Option<Digest>,
    jobs: BTreeMap<Digest, Digest>,
    spends: BTreeMap<Digest, Spend>,
    refunds: usize,
    archived_receipt_count: u64,
    archived_spend_count: u64,
    archived_refund_count: u64,
    chronos: Sequence,
    /// Reconstructed solely from typed meter entries; never restored from an
    /// exported local observer or an opaque EligibilitySequence snapshot.
    meter_floors: crate::peer_contribution_meter::MeterFloors,
    rested: Option<rested::RestedReplay>,
    mixed: Option<mixed::MixedReplay>,
    /// Reconstructed canonical entry prefix, never the time-varying view hash.
    logical_revision: Option<Digest>,
    service_jobs: BTreeMap<Digest, ServiceReservation>,
    active_service: Option<Digest>,
    /// Reconstructed only from signed uncertain history; this unit cannot clear it.
    unresolved_service_execution: Option<Digest>,
    service_window_jobs: u64,
    service_accounting: ServiceAccounting,
}
impl Replay {
    fn new(scope: &Scope) -> Result<Self> {
        #[derive(Serialize)]
        struct Root<'a> {
            version: u8,
            account_scope: Digest,
            service_policy: Option<&'a Digest>,
        }
        let revision = service_prefix_hash(
            b"kairos-time-service-prefix-root-v1\0",
            &Root {
                version: 1,
                account_scope: scope.id()?,
                service_policy: scope.policy.service.as_ref().map(|pin| &pin.policy_id),
            },
        )?;
        Ok(Self {
            logical_revision: Some(revision),
            ..Self::default()
        })
    }
    fn from_checkpoint(scope: &Scope, checkpoint: &LedgerCheckpoint) -> Result<Self> {
        checkpoint.validate(scope)?;
        Ok(Self {
            at_ms: checkpoint.min_compacted_window_start_ms,
            window: checkpoint.min_compacted_window_start_ms,
            min_compacted_window_start_ms: checkpoint.min_compacted_window_start_ms,
            balance: 0,
            charis: checkpoint.starter_granted,
            charis_grant: checkpoint.charis_grant.clone(),
            archived_receipt_count: checkpoint.archived_receipt_count,
            archived_spend_count: checkpoint.archived_spend_count,
            archived_refund_count: checkpoint.archived_refund_count,
            chronos: Sequence {
                last_sequence: checkpoint.last_chronos_sequence,
                last_end_ms: checkpoint.last_chronos_end_ms,
                window_sharing_ms: 0,
                window_earned: 0,
                carry_resource_time: 0,
            },
            logical_revision: Some(checkpoint.logical_revision.clone()),
            ..Self::default()
        })
    }
    fn apply(
        &mut self,
        scope: &Scope,
        service_policy: Option<&VerifiedServicePolicy>,
        entry: &Entry,
    ) -> Result<()> {
        let previous = self
            .logical_revision
            .as_ref()
            .context("Missing retained logical prefix")?
            .clone();
        let at_ms = entry.at_ms();
        ensure!(at_ms >= self.at_ms, "Local ledger time cannot regress");
        let window = scope.policy.window_start(at_ms)?;
        ensure!(
            window >= self.min_compacted_window_start_ms,
            "Entry predates compacted window floor"
        );
        if window != self.window {
            self.balance = 0;
            self.window = window;
            self.chronos.new_window();
            if let Some(rested) = self.rested.as_mut() {
                rested.expire();
            }
            if let Some(mixed) = self.mixed.as_mut() {
                mixed.expire();
            }
            self.service_window_jobs = 0;
            self.service_accounting = ServiceAccounting::default();
        }
        if !matches!(
            entry,
            Entry::RestedEnrollment { .. } | Entry::RestedRecharge { .. }
        ) {
            self.rested_before_other_entry(at_ms)?;
        }
        if !matches!(
            entry,
            Entry::MixedEnrollment { .. } | Entry::MixedRecharge { .. }
        ) {
            self.mixed_before_other_entry(scope, at_ms)?;
        }
        match entry {
            Entry::MixedEnrollment { enrollment, .. } => {
                self.apply_mixed_enrollment(scope, enrollment, &previous, at_ms)?;
            }
            Entry::MixedRecharge { grant, .. } => {
                self.apply_mixed_recharge(scope, grant, &previous, at_ms)?;
            }
            Entry::RestedEnrollment { grant, .. } => {
                self.apply_rested_enrollment(scope, grant, &previous, at_ms)?;
            }
            Entry::RestedRecharge { grant, .. } => {
                self.apply_rested_recharge(scope, grant, &previous, at_ms)?;
            }
            Entry::Charis { .. } => {
                ensure!(
                    scope.policy.charis_approval.is_none(),
                    "Issuer-approved Charis cannot use an unsigned retained claim"
                );
                ensure!(
                    !self.charis,
                    "Charis has already been claimed in this ledger"
                );
                self.mixed_credit(scope, Pool::Charis, scope.policy.charis_allowance)?;
                self.charis = true;
            }
            Entry::ApprovedCharis { grant, .. } => {
                let id = grant.verify(scope, at_ms)?;
                ensure!(
                    !self.charis,
                    "Charis has already been claimed in this ledger"
                );
                self.mixed_credit(scope, Pool::Charis, scope.policy.charis_allowance)?;
                self.charis = true;
                self.charis_grant = Some(id);
            }
            Entry::Receipt { receipt, .. } => {
                ensure!(
                    scope.policy.mixed.is_none(),
                    "Mixed earned pool requires complete verified delivery evidence"
                );
                self.apply_receipt(scope, receipt, at_ms, window)?;
            }
            Entry::MeterEarning { import, .. } => {
                ensure!(
                    scope.policy.mixed.is_none(),
                    "Mixed earned pool requires complete verified delivery evidence"
                );
                self.apply_meter_earning(scope, import, at_ms, window)?;
            }
            Entry::VerifiedDeliveryEarning { import, .. } => {
                self.apply_verified_delivery_earning(scope, import, at_ms, window)?;
            }
            Entry::RecordedCpuEarning {
                import,
                selected_policy,
                ..
            } => {
                self.apply_recorded_cpu_earning(scope, import, selected_policy, at_ms, window)?;
            }
            Entry::Spend {
                operation, amount, ..
            } => {
                ensure!(
                    scope.policy.mixed.is_none(),
                    "Mixed account uses attributed service reservations, not manual spends"
                );
                ensure!(
                    scope.policy.rested.is_none(),
                    "Rested-only account uses service reservations, not manual spends"
                );
                ensure!(
                    !self
                        .service_jobs
                        .values()
                        .any(|job| &job.reservation == operation),
                    "Service reservation is not a manual spend operation"
                );
                ensure!(
                    (1..=MAX_VALUE).contains(amount) && *amount <= self.balance,
                    "Insufficient Timē or spend amount out of bounds"
                );
                ensure!(
                    !self.spends.contains_key(operation),
                    "Spend operation already retained"
                );
                self.balance -= *amount;
                self.spends.insert(
                    operation.clone(),
                    Spend {
                        amount: *amount,
                        window,
                        refunded: false,
                    },
                );
            }
            Entry::Refund { operation, .. } => {
                ensure!(
                    scope.policy.mixed.is_none(),
                    "Mixed account uses attributed service settlement, not manual refunds"
                );
                ensure!(
                    scope.policy.rested.is_none(),
                    "Rested-only account uses signed service settlement, not manual refunds"
                );
                ensure!(
                    !self
                        .service_jobs
                        .values()
                        .any(|job| &job.reservation == operation),
                    "Service reservation is not a manual refund operation"
                );
                let spend = self
                    .spends
                    .get(operation)
                    .context("Unknown spend operation")?;
                let (amount, spent_window, refunded) = (spend.amount, spend.window, spend.refunded);
                ensure!(!refunded, "Spend has already been refunded");
                if spent_window == window {
                    self.credit(amount)?;
                }
                self.spends.get_mut(operation).unwrap().refunded = true;
                self.refunds += 1;
            }
            Entry::ServiceReserve {
                reservation,
                quote,
                consent,
                ..
            } => {
                let policy =
                    service_policy.context("Service reserve requires full retained policy")?;
                let context = ServiceContext::new(scope, policy)?;
                let quote = ServiceQuote::parse_canonical(&quote.canonical_bytes()?)?;
                let consent = ServiceConsent::parse_canonical(&consent.canonical_bytes()?)?;
                ensure!(
                    quote.claims.quoted_at_ms >= self.at_ms,
                    "Retained quote predates its actual prefix"
                );
                let checked = quote.check(&context, &quote.quote_id, at_ms)?;
                consent.check(&checked)?;
                reserve_duration(&quote, at_ms, scope)?;
                ensure!(
                    quote.claims.retained_revision == previous
                        && quote.claims.maximum_turns
                            == computed_service_hold(
                                policy,
                                &quote.claims.proposal,
                                self.service_accounting
                                    .weighted(quote.claims.proposal.job.kind)
                            )?
                        && reservation_id(&quote)? == *reservation,
                    "Retained service reserve price, prefix or identity differs"
                );
                ensure!(
                    self.active_service.is_none()
                        && self.unresolved_service_execution.is_none()
                        && !self
                            .service_jobs
                            .contains_key(&quote.claims.proposal.job.job),
                    "Service slot or lifetime job already retained"
                );
                ensure!(
                    !self.spends.contains_key(reservation),
                    "Service reservation collides with lifetime manual spend"
                );
                let fairness = &policy.claims().fairness;
                let jobs = self
                    .service_window_jobs
                    .checked_add(1)
                    .context("Service job count overflow")?;
                ensure!(
                    jobs <= fairness.max_jobs_per_window,
                    "Service reserve exceeds combined current-window fairness"
                );
                self.service_accounting.admit(
                    policy,
                    &quote.claims.proposal.maximum_resources,
                    quote.claims.maximum_turns,
                )?;
                ensure!(
                    quote.claims.maximum_turns <= self.balance,
                    "Insufficient actual retained Timē for hold"
                );
                let mixed_hold = self.mixed_reserve(scope, quote.claims.maximum_turns)?;
                self.balance -= quote.claims.maximum_turns;
                let job = quote.claims.proposal.job.job.clone();
                self.service_jobs.insert(
                    job.clone(),
                    ServiceReservation {
                        reservation: reservation.clone(),
                        quote,
                        consent,
                        at_ms,
                        accounting: self.service_accounting.clone(),
                        terminal: None,
                        worker_authorization: None,
                        worker_receipt: None,
                        worker_claim: None,
                        mixed_hold,
                    },
                );
                self.active_service = Some(job);
                self.service_window_jobs = jobs;
            }
            Entry::ServiceWorkerAuthorize { statement, .. } => {
                let job = statement.claims.member_consent.claims.job.clone();
                let reserve = self
                    .service_jobs
                    .get_mut(&job)
                    .context("Unknown worker reservation")?;
                ensure!(
                    self.active_service.as_ref() == Some(&job)
                        && reserve.terminal.is_none()
                        && reserve.worker_authorization.is_none()
                        && reserve.worker_claim.is_none(),
                    "Worker authorization requires a fresh unresolved reservation"
                );
                statement.verify_declaration(scope, &reserve.quote, at_ms)?;
                ensure!(
                    statement.claims.selected.head.revision == previous
                        && statement.claims.member_consent.claims.consent == reserve.consent
                        && statement.claims.reservation == reserve.reservation
                        && statement.claims.issued_at_ms >= reserve.at_ms,
                    "Worker authorization differs from retained reserve or actual prefix"
                );
                reserve_duration(&reserve.quote, at_ms, scope)?;
                reserve.worker_authorization = Some((**statement).clone());
            }
            Entry::ServiceWorkerReceipt { receipt, .. } => {
                receipt.verify_declaration(scope)?;
                let (job, reserve) = self
                    .service_jobs
                    .iter_mut()
                    .find(|(_, reserve)| {
                        reserve
                            .worker_authorization
                            .as_ref()
                            .and_then(|value| value.id().ok())
                            .as_ref()
                            == Some(&receipt.claims.authorization)
                    })
                    .context("Unknown retained worker authorization")?;
                let authorization = reserve
                    .worker_authorization
                    .as_ref()
                    .context("Worker authorization absent")?;
                ensure!(
                    self.active_service.as_ref() == Some(job)
                        && reserve.terminal.is_none()
                        && reserve.worker_receipt.is_none()
                        && reserve.worker_claim.is_none(),
                    "Worker receipt was retained or resolved"
                );
                authorization.verify_declaration(scope, &reserve.quote, at_ms)?;
                ensure!(
                    receipt.claims.selected.pins == authorization.claims.selected.pins
                        && receipt.claims.selected.head.entries
                            == authorization
                                .claims
                                .selected
                                .head
                                .entries
                                .checked_add(1)
                                .context("Authorization head overflow")?
                        && receipt.claims.selected.head.revision == previous
                        && receipt.claims.issued_at_ms >= authorization.claims.issued_at_ms
                        && receipt.claims.issued_at_ms <= at_ms,
                    "Worker receipt differs from exact durable authorization successor"
                );
                reserve.worker_receipt = Some((**receipt).clone());
            }
            Entry::ServiceWorkerClaim { receipt, .. } => {
                receipt.verify_declaration(scope)?;
                let (job, reserve) = self
                    .service_jobs
                    .iter_mut()
                    .find(|(_, reserve)| {
                        reserve
                            .worker_authorization
                            .as_ref()
                            .and_then(|value| value.id().ok())
                            .as_ref()
                            == Some(&receipt.claims.authorization)
                    })
                    .context("Unknown retained worker authorization")?;
                let authorization = reserve
                    .worker_authorization
                    .as_ref()
                    .context("Worker authorization absent")?;
                ensure!(
                    self.active_service.as_ref() == Some(job)
                        && reserve.terminal.is_none()
                        && reserve.worker_claim.is_none(),
                    "Worker authorization was consumed or resolved"
                );
                authorization.verify_declaration(scope, &reserve.quote, at_ms)?;
                ensure!(
                    reserve.worker_receipt.as_ref() == Some(receipt.as_ref())
                        && receipt.claims.issued_at_ms <= at_ms,
                    "Worker claim requires the exact already retained signed receipt"
                );
                reserve_duration(&reserve.quote, at_ms, scope)?;
                reserve.worker_claim = Some((**receipt).clone());
            }
            Entry::ServiceSettle { statement, .. }
            | Entry::ServiceWorkerSettle { statement, .. } => {
                let policy =
                    service_policy.context("Service settlement requires full retained policy")?;
                let (job, reserve) = self
                    .service_jobs
                    .iter()
                    .find(|(_, reserve)| reserve.reservation == statement.claims.reservation)
                    .map(|(job, reserve)| (job.clone(), reserve.clone()))
                    .context("Unknown retained service reservation")?;
                ensure!(self.active_service.as_ref() == Some(&job) && reserve.terminal.is_none(),
                    "Normal terminal requires unresolved active reservation; redundant terminal denied");
                match entry {
                    Entry::ServiceWorkerSettle { cleanup, .. } => {
                        let receipt = reserve.worker_claim.as_ref().context(
                            "Worker terminal requires an actual retained execution claim",
                        )?;
                        ensure!(
                            reserve.worker_receipt.as_ref() == Some(receipt),
                            "Claimed worker receipt differs"
                        );
                        cleanup.verify_retained(scope, &reserve.quote, receipt, statement)?;
                    }
                    Entry::ServiceSettle { .. } => ensure!(
                        reserve.worker_claim.is_none(),
                        "Claimed worker settlement requires actual owning-supervisor cleanup"
                    ),
                    _ => unreachable!("Normal settlement match"),
                }
                let (statement_id, basis) =
                    verify_normal_settlement(scope, policy, &reserve, statement, at_ms)?;
                let kind = reserve.quote.claims.proposal.job.kind;
                let before = reserve.accounting.weighted(kind);
                let (charged, after) = match basis {
                    ChargeBasis::NoCharge => (0, before),
                    ChargeBasis::AttestedResourceTime => {
                        let (increment, after) = checked_service_increment(
                            policy,
                            kind,
                            &statement.claims.resources,
                            before,
                        )?;
                        (increment.amount, after)
                    }
                    ChargeBasis::ReservationCeiling => {
                        anyhow::bail!("Normal terminal cannot select reservation ceiling")
                    }
                };
                let held = reserve.quote.claims.maximum_turns;
                let unused = held
                    .checked_sub(charged)
                    .context("Normal service charge exceeds maximum hold")?;
                let original_window = reserve.quote.claims.window_start_ms;
                let current = original_window == window;
                let refunded = if current { unused } else { 0 };
                let expired = if current { 0 } else { unused };
                ensure!(
                    charged
                        .checked_add(refunded)
                        .and_then(|n| n.checked_add(expired))
                        == Some(held),
                    "Normal terminal hold conservation differs"
                );
                let mut accounting = reserve.accounting.clone();
                accounting.admit(policy, &statement.claims.resources, charged)?;
                accounting.charged_turns = accounting
                    .charged_turns
                    .checked_add(charged)
                    .context("Final service charge sum overflow")?;
                accounting.resources =
                    add_service_resources(&accounting.resources, &statement.claims.resources)?;
                if basis == ChargeBasis::AttestedResourceTime {
                    accounting.weighted.insert(kind, after);
                }
                let audit = NormalSettlementAudit {
                    statement_id,
                    reservation: reserve.reservation.clone(),
                    outcome: statement.claims.outcome,
                    accepted_at_ms: at_ms,
                    original_window_start_ms: original_window,
                    maximum_held_turns: held,
                    charged_turns: charged,
                    refunded_turns: refunded,
                    expired_unused_turns: expired,
                    declared_resources: statement.claims.resources.clone(),
                };
                if current {
                    ensure!(
                        self.service_accounting == reserve.accounting,
                        "Active service original accounting differs from current window"
                    );
                    self.service_accounting = accounting;
                }
                // Release the active hold before checked refund; the combined
                // available+hold invariant then counts the returned credit once.
                self.active_service = None;
                self.mixed_settle(scope, &reserve, charged, refunded, expired, current)?;
                self.credit(refunded)?;
                self.service_jobs.get_mut(&job).unwrap().terminal =
                    Some(ServiceTerminal::Normal(NormalTerminal {
                        statement: (**statement).clone(),
                        audit,
                    }));
            }
            Entry::ServiceUncertainClose { statement, .. } => {
                let policy =
                    service_policy.context("Uncertain close requires full retained policy")?;
                let (job, reserve) = self
                    .service_jobs
                    .iter()
                    .find(|(_, reserve)| reserve.reservation == statement.claims.reservation)
                    .map(|(job, reserve)| (job.clone(), reserve.clone()))
                    .context("Unknown retained service reservation")?;
                ensure!(self.active_service.as_ref() == Some(&job) && reserve.terminal.is_none()
                    && self.unresolved_service_execution.is_none(),
                    "Uncertain close requires unresolved active accounting; redundant terminal denied");
                let (statement_id, basis) =
                    verify_uncertain_close(scope, policy, &reserve, statement, at_ms)?;
                ensure!(
                    reserve.worker_claim.is_none() || basis == ChargeBasis::ReservationCeiling,
                    "Claimed worker uncertainty cannot refund without actual cleanup"
                );
                let kind = reserve.quote.claims.proposal.job.kind;
                let maximum = &reserve.quote.claims.proposal.maximum_resources;
                let before = reserve.accounting.weighted(kind);
                let held = reserve.quote.claims.maximum_turns;
                let (charged, after) = match basis {
                    ChargeBasis::NoCharge => (0, before),
                    ChargeBasis::ReservationCeiling => {
                        let (increment, after) =
                            checked_service_increment(policy, kind, maximum, before)?;
                        ensure!(
                            increment.amount == held,
                            "Uncertain ceiling differs from authentic retained hold"
                        );
                        (increment.amount, after)
                    }
                    ChargeBasis::AttestedResourceTime => {
                        anyhow::bail!("Uncertain close cannot select attested resources")
                    }
                };
                let unused = held
                    .checked_sub(charged)
                    .context("Uncertain service charge exceeds maximum hold")?;
                let original_window = reserve.quote.claims.window_start_ms;
                let current = original_window == window;
                let refunded = if current { unused } else { 0 };
                let expired = if current { 0 } else { unused };
                ensure!(
                    charged
                        .checked_add(refunded)
                        .and_then(|n| n.checked_add(expired))
                        == Some(held),
                    "Uncertain terminal hold conservation differs"
                );
                let mut accounting = reserve.accounting.clone();
                accounting.admit(policy, maximum, charged)?;
                accounting.charged_turns = accounting
                    .charged_turns
                    .checked_add(charged)
                    .context("Final service charge sum overflow")?;
                accounting.resources = add_service_resources(&accounting.resources, maximum)?;
                if basis == ChargeBasis::ReservationCeiling {
                    accounting.weighted.insert(kind, after);
                }
                let audit = UncertainCloseAudit {
                    statement_id,
                    reservation: reserve.reservation.clone(),
                    configured_basis: basis,
                    accepted_at_ms: at_ms,
                    original_window_start_ms: original_window,
                    maximum_held_turns: held,
                    charged_turns: charged,
                    refunded_turns: refunded,
                    expired_unused_turns: expired,
                    conservative_resource_ceiling: maximum.clone(),
                    resources_are_measured: false,
                    execution_unresolved: true,
                    cleanup_proven: false,
                    admission_blocked_until_cleanup: true,
                };
                if current {
                    ensure!(
                        self.service_accounting == reserve.accounting,
                        "Active service original accounting differs from current window"
                    );
                    self.service_accounting = accounting;
                }
                // Only monetary accounting is closed. Execution cannot be released.
                self.active_service = None;
                self.unresolved_service_execution = Some(job.clone());
                self.mixed_settle(scope, &reserve, charged, refunded, expired, current)?;
                self.credit(refunded)?;
                self.service_jobs.get_mut(&job).unwrap().terminal =
                    Some(ServiceTerminal::Uncertain(UncertainTerminal {
                        statement: (**statement).clone(),
                        audit,
                    }));
            }
        }
        #[derive(Serialize)]
        struct Step<'a> {
            version: u8,
            previous: &'a Digest,
            entry: &'a Entry,
        }
        self.rested_invariant()?;
        self.mixed_invariant(scope)?;
        self.logical_revision = Some(service_prefix_hash(
            b"kairos-time-service-prefix-entry-v1\0",
            &Step {
                version: 1,
                previous: &previous,
                entry,
            },
        )?);
        self.at_ms = at_ms;
        Ok(())
    }
    fn credit(&mut self, amount: u64) -> Result<()> {
        let balance = self
            .balance
            .checked_add(amount)
            .context("Timē balance overflow")?;
        ensure!(
            balance
                .checked_add(self.service_hold(self.window)?)
                .context("Timē held-credit overflow")?
                <= MAX_VALUE,
            "Timē balance exceeds representation bound"
        );
        self.balance = balance;
        Ok(())
    }
    fn available(&self, scope: &Scope, at_ms: u64) -> Result<u64> {
        ensure!(at_ms >= self.at_ms, "Local ledger time cannot regress");
        let window = scope.policy.window_start(at_ms)?;
        ensure!(
            window >= self.min_compacted_window_start_ms,
            "Local ledger time cannot regress into a compacted window"
        );
        Ok(if window == self.window {
            self.balance
        } else {
            0
        })
    }
    fn service_hold(&self, window: u64) -> Result<u64> {
        let Some(job) = &self.active_service else {
            return Ok(0);
        };
        let reserve = self
            .service_jobs
            .get(job)
            .context("Missing active service reservation")?;
        Ok(if reserve.quote.claims.window_start_ms == window {
            reserve.quote.claims.maximum_turns
        } else {
            0
        })
    }
}
fn replay(record: &Record, scope: &Scope, limits: Limits) -> Result<Replay> {
    ensure!(
        record.version == VERSION && &record.scope == scope,
        "Ledger retained scope/policy/version mismatch"
    );
    ensure!(
        record.entries.len() <= limits.max_entries,
        "Ledger entry cap exceeded"
    );
    let mut replay = match &record.checkpoint {
        Some(checkpoint) => Replay::from_checkpoint(scope, checkpoint)?,
        None => Replay::new(scope)?,
    };
    let service_policy = verify_service_attachment(scope, record.service_policy.as_ref())?;
    for entry in &record.entries {
        replay.apply(scope, service_policy.as_ref(), entry)?;
    }
    protected_terminal_capacity(
        record,
        replay.active_service.is_some(),
        limits,
        limits.max_bytes,
    )?;
    Ok(replay)
}
/// Private entries have the existing record bound, not the smaller public receipt
/// bound. This calculation changes no persisted entry/record or receipt bytes.
fn service_prefix_hash<T: Serialize>(domain: &[u8], value: &T) -> Result<Digest> {
    let raw = serde_json::to_vec(value)?;
    ensure!(
        raw.len() as u64 <= MAX_LEDGER_BYTES,
        "Logical prefix entry exceeds ledger byte cap"
    );
    let mut bytes = domain.to_vec();
    bytes.extend(raw);
    Ok(Digest::hash(bytes))
}

/// Read-only arithmetic declarations bound to an intact selected local account.
/// This does not authenticate usage history, reserve balance or authorize a job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeclaredServiceQuote {
    pub unsigned: bool,
    pub history_source: &'static str,
    pub accounting_scope: &'static str,
    pub account_scope: Digest,
    pub quote: IncrementalQuote,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommitPoint {
    BeforeCommitGuard,
    BeforeCreate,
    AfterCreate,
    AfterWrite,
    AfterFileSync,
    BeforeRename,
    AfterRename,
    AfterDirectorySync,
    BeforeReadback,
    AfterReadback,
}

/// One private local member account, holding no receipt issuer signing key.
pub struct Ledger {
    witness: Option<shared::AccountWitness>,
    directory: PathBuf,
    held_directory: File,
    process: crate::peer_process_lock::ProcessLock,
    key: Zeroizing<[u8; 32]>,
    record: Record,
    replay: Replay,
    service_policy: Option<VerifiedServicePolicy>,
    fingerprint: Digest,
    limits: Limits,
    write_max_bytes: Option<u64>,
    failed: bool,
}
impl Ledger {
    pub fn create(directory: &Path, private_key: &[u8], scope: &Scope) -> Result<Self> {
        Self::create_with_limits(directory, private_key, scope, Limits::default())
    }
    /// Explicit new account only. A new service pin never migrates a retained
    /// account, rebinds earning receipts or establishes shared debit ordering.
    pub fn create_with_service_policy(
        directory: &Path,
        private_key: &[u8],
        scope: &Scope,
        service_policy: &VerifiedServicePolicy,
    ) -> Result<Self> {
        Self::create_with_service_policy_and_limits(
            directory,
            private_key,
            scope,
            service_policy,
            Limits::default(),
        )
    }
    pub fn open(directory: &Path, private_key: &[u8], scope: &Scope) -> Result<Self> {
        Self::open_with_limits(directory, private_key, scope, Limits::default())
    }
    /// Limit future encrypted records without reducing retained-history reads.
    /// This bounds the logical record, not disk allocation: an atomic commit
    /// temporarily retains both the old record and a separately bounded new one.
    pub fn set_write_byte_limit(&mut self, bytes: u64) -> Result<()> {
        self.guarded_service_mutation(|ledger| {
            ensure!(
                (1..=ledger.limits.max_bytes).contains(&bytes),
                "Ledger write byte limit must only reduce its existing byte cap"
            );
            protected_terminal_capacity(
                &ledger.record,
                ledger.replay.active_service.is_some(),
                ledger.limits,
                bytes,
            )?;
            ledger.write_max_bytes = Some(bytes);
            Ok(())
        })
    }
    pub fn room(&self) -> &str {
        &self.record.scope.room
    }
    pub fn member(&self) -> &PublicKey {
        &self.record.scope.member
    }
    pub fn issuer(&self) -> &PublicKey {
        &self.record.scope.issuer
    }
    /// Shared protected scope selection; retained bytes are checked twice.
    pub fn selected_scope(&self) -> Result<Scope> {
        self.guarded_service_read(|| Ok(self.record.scope.clone()))
    }
    pub fn policy(&self) -> &Policy {
        &self.record.scope.policy
    }
    /// Fresh retained creator configuration; readiness never grants execution.
    pub fn creator_readiness(&self) -> Result<crate::peer_time_readiness::Readiness> {
        self.guarded_service_read(|| {
            crate::peer_time_readiness::Readiness::inspect(
                Some(&self.record.scope),
                self.service_policy.as_ref(),
            )
        })
    }
    /// Caller-provided resources and prior totals remain unsigned declarations.
    /// Checks occur before and after pure calculation, including its errors;
    /// these local checks do not provide atomic external filesystem isolation.
    pub fn quote_service_declared(
        &self,
        kind: ServiceKind,
        declared_resources: &ServiceResourceTime,
        caller_prior_weighted: u128,
    ) -> Result<DeclaredServiceQuote> {
        self.guard()?;
        let result = (|| {
            let policy = self
                .service_policy
                .as_ref()
                .context("No retained configured service policy")?;
            let quote = policy.quote(kind, declared_resources, caller_prior_weighted)?;
            Ok(DeclaredServiceQuote {
                unsigned: true,
                history_source: "caller_declared",
                accounting_scope: "local_retained_account",
                account_scope: self.record.scope.id()?,
                quote,
            })
        })();
        self.guard()?;
        result
    }
    /// Read-only authentic local quote under reconstructed finalized accounting.
    /// No quote or accounting result permits execution.
    pub fn quote_service_reservation(
        &self,
        proposal: &ServiceProposal,
        at_ms: u64,
    ) -> Result<ServiceQuote> {
        self.guarded_service_read(|| {
            let available = self.replay.available(&self.record.scope, at_ms)?;
            ensure!(
                self.replay.active_service.is_none(),
                "Unresolved service still occupies the active slot"
            );
            ensure!(
                self.replay.unresolved_service_execution.is_none(),
                "Unresolved service execution blocks new accounting admission"
            );
            ensure!(
                !self.replay.service_jobs.contains_key(&proposal.job.job),
                "Service lifetime job already retained"
            );
            let policy = self
                .service_policy
                .as_ref()
                .context("No retained configured service policy")?;
            let context = ServiceContext::new(&self.record.scope, policy)?;
            let accounting = if self.policy().window_start(at_ms)? == self.replay.window {
                self.replay.service_accounting.clone()
            } else {
                ServiceAccounting::default()
            };
            let hold =
                computed_service_hold(policy, proposal, accounting.weighted(proposal.job.kind))?;
            accounting.admit(policy, &proposal.maximum_resources, hold)?;
            ensure!(
                hold <= available,
                "Insufficient available Timē for computed maximum hold"
            );
            let jobs = if self.policy().window_start(at_ms)? == self.replay.window {
                self.replay.service_window_jobs
            } else {
                0
            };
            ensure!(
                jobs.checked_add(1).context("Service job count overflow")?
                    <= policy.claims().fairness.max_jobs_per_window,
                "Service proposal exceeds combined current-window resource/job fairness"
            );
            ensure!(
                self.record
                    .entries
                    .len()
                    .checked_add(2)
                    .context("Service quote entry count overflow")?
                    <= self.limits.max_entries,
                "No entry capacity for a future reserve and terminal record"
            );
            let quote = ServiceQuote::prepare(
                ServiceQuoteClaims {
                    version: crate::peer_service_job::VERSION,
                    account_scope: self.record.scope.id()?,
                    service_policy: policy.id().clone(),
                    job_binding: proposal.job.id()?,
                    proposal: proposal.clone(),
                    maximum_turns: hold,
                    window_start_ms: self.policy().window_start(at_ms)?,
                    quoted_at_ms: at_ms,
                    ledger_fingerprint: self.fingerprint.clone(),
                    retained_revision: self
                        .replay
                        .logical_revision
                        .as_ref()
                        .context("Missing retained logical prefix")?
                        .clone(),
                },
                &context,
            )?;
            let reservation = reservation_id(&quote)?;
            ensure!(
                !self.replay.spends.contains_key(&reservation),
                "Service reservation collides with lifetime manual spend"
            );
            // Size the actual proposed entry with the widest permitted acceptance
            // timestamp, and protect one separately bounded future terminal.
            let mut candidate = self.record.clone();
            candidate.entries.push(Entry::ServiceReserve {
                at_ms: MAX_VALUE,
                reservation,
                quote: Box::new(quote.clone()),
                consent: ServiceConsent {
                    quote_id: quote.quote_id.clone(),
                    maximum_turns: hold,
                },
            });
            protected_terminal_capacity(
                &candidate,
                true,
                self.limits,
                self.write_max_bytes.unwrap_or(self.limits.max_bytes),
            )?;
            Ok(quote)
        })
    }
    /// Persist exactly one unresolved local hold. Success and duplicate metadata
    /// confer no execution permission. Only a signed terminal can resolve it.
    pub fn reserve_service(
        &mut self,
        quote: &ServiceQuote,
        consent: &ServiceConsent,
        at_ms: u64,
    ) -> Result<ReserveOutcome> {
        self.guarded_service_mutation(|ledger| {
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            let quote = ServiceQuote::parse_canonical(&quote.canonical_bytes()?)?;
            let consent = ServiceConsent::parse_canonical(&consent.canonical_bytes()?)?;
            let job = &quote.claims.proposal.job.job;
            if let Some(previous) = ledger.replay.service_jobs.get(job) {
                ensure!(
                    previous.quote == quote
                        && previous.consent == consent
                        && previous.reservation == reservation_id(&quote)?,
                    "Changed content under retained service lifetime identity"
                );
                return Ok(ReserveOutcome::Duplicate {
                    reservation: previous.reservation.clone(),
                });
            }
            ensure!(
                ledger.replay.unresolved_service_execution.is_none(),
                "Unresolved service execution blocks new accounting admission"
            );
            ensure!(
                !ledger.replay.spends.contains_key(&reservation_id(&quote)?),
                "Service reservation collides with lifetime manual spend"
            );
            ensure!(
                quote.claims.ledger_fingerprint == ledger.fingerprint
                    && ledger.replay.logical_revision.as_ref()
                        == Some(&quote.claims.retained_revision),
                "Service quote cipher fingerprint or retained prefix is stale"
            );
            let authentic = ledger
                .quote_service_reservation(&quote.claims.proposal, quote.claims.quoted_at_ms)?;
            ensure!(
                authentic == quote,
                "Service quote differs from actual original-time retained repricing"
            );
            let policy = ledger
                .service_policy
                .as_ref()
                .context("No retained configured service policy")?;
            let context = ServiceContext::new(&ledger.record.scope, policy)?;
            consent.check(&quote.check(&context, &quote.quote_id, at_ms)?)?;
            reserve_duration(&quote, at_ms, &ledger.record.scope)?;
            let reservation = reservation_id(&quote)?;
            ledger.append(Entry::ServiceReserve {
                at_ms,
                reservation: reservation.clone(),
                quote: Box::new(quote),
                consent,
            })?;
            Ok(ReserveOutcome::Reserved { reservation })
        })
    }
    /// Accept one normal signed declaration against internally retained context.
    /// Returned accounting never grants execution or proves measured resources.
    pub fn settle_service(
        &mut self,
        statement: &SignedSettlement,
        at_ms: u64,
    ) -> Result<SettleOutcome> {
        self.settle_service_with_cleanup(statement, at_ms, None)
    }
    fn settle_service_with_cleanup(
        &mut self,
        statement: &SignedSettlement,
        at_ms: u64,
        proof: Option<&crate::peer_work::WorkerSettlementProof<'_>>,
    ) -> Result<SettleOutcome> {
        self.guarded_service_mutation(|ledger| {
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            let statement = SignedSettlement::parse_canonical(&statement.canonical_bytes()?)?;
            let reserve = ledger
                .replay
                .service_jobs
                .values()
                .find(|reserve| reserve.reservation == statement.claims.reservation)
                .context("Unknown retained service reservation")?;
            let policy = ledger
                .service_policy
                .as_ref()
                .context("No retained configured service policy")?;
            if let Some(terminal) = &reserve.terminal {
                let terminal = terminal.normal().context(
                    "Conflicting uncertain terminal under retained lifetime reservation",
                )?;
                ensure!(
                    terminal.statement == statement
                        && terminal.audit.statement_id == statement.id()?,
                    "Conflicting normal statement under retained lifetime reservation"
                );
                verify_normal_settlement(
                    &ledger.record.scope,
                    policy,
                    reserve,
                    &statement,
                    terminal.audit.accepted_at_ms,
                )?;
                return Ok(SettleOutcome::Duplicate {
                    audit: terminal.audit.clone(),
                });
            }
            let entry = if let Some(receipt) = &reserve.worker_claim {
                ensure!(
                    reserve.worker_receipt.as_ref() == Some(receipt),
                    "Claimed worker receipt differs"
                );
                let proof = proof.context(
                    "Claimed worker settlement requires actual owning-supervisor cleanup",
                )?;
                let cleanup =
                    proof.retain(&ledger.record.scope, &reserve.quote, receipt, &statement)?;
                Entry::ServiceWorkerSettle {
                    at_ms,
                    statement: Box::new(statement.clone()),
                    cleanup: Box::new(cleanup),
                }
            } else {
                ensure!(
                    proof.is_none(),
                    "Cleanup proof cannot select an unclaimed account job"
                );
                Entry::ServiceSettle {
                    at_ms,
                    statement: Box::new(statement.clone()),
                }
            };
            ledger.append(entry)?;
            let terminal = ledger
                .replay
                .service_jobs
                .values()
                .find(|reserve| reserve.reservation == statement.claims.reservation)
                .and_then(|reserve| reserve.terminal.as_ref())
                .and_then(ServiceTerminal::normal)
                .context("Missing accepted normal terminal")?;
            Ok(SettleOutcome::Settled {
                audit: terminal.audit.clone(),
            })
        })
    }
    /// Deliberately close accounting against retained context, never execution.
    pub fn reconcile_service(
        &mut self,
        statement: &SignedUncertainClose,
        at_ms: u64,
    ) -> Result<UncertainCloseOutcome> {
        self.guarded_service_mutation(|ledger| {
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            let statement = SignedUncertainClose::parse_canonical(&statement.canonical_bytes()?)?;
            let reserve = ledger
                .replay
                .service_jobs
                .values()
                .find(|reserve| reserve.reservation == statement.claims.reservation)
                .context("Unknown retained service reservation")?;
            let policy = ledger
                .service_policy
                .as_ref()
                .context("No retained configured service policy")?;
            if let Some(terminal) = &reserve.terminal {
                let terminal = terminal
                    .uncertain()
                    .context("Conflicting normal terminal under retained lifetime reservation")?;
                ensure!(
                    terminal.statement == statement
                        && terminal.audit.statement_id == statement.id()?,
                    "Conflicting uncertainty statement under retained lifetime reservation"
                );
                verify_uncertain_close(
                    &ledger.record.scope,
                    policy,
                    reserve,
                    &statement,
                    terminal.audit.accepted_at_ms,
                )?;
                return Ok(UncertainCloseOutcome::Duplicate {
                    audit: terminal.audit.clone(),
                });
            }
            ledger.append(Entry::ServiceUncertainClose {
                at_ms,
                statement: Box::new(statement.clone()),
            })?;
            let terminal = ledger
                .replay
                .service_jobs
                .values()
                .find(|reserve| reserve.reservation == statement.claims.reservation)
                .and_then(|reserve| reserve.terminal.as_ref())
                .and_then(ServiceTerminal::uncertain)
                .context("Missing accepted uncertain terminal")?;
            Ok(UncertainCloseOutcome::Closed {
                audit: terminal.audit.clone(),
            })
        })
    }
    /// Fresh guarded full selected service policy, never inferred defaults.
    pub(crate) fn selected_service_policy(&self) -> Result<VerifiedServicePolicy> {
        self.guarded_service_read(|| {
            self.service_policy
                .clone()
                .context("No full selected service policy retained")
        })
    }
    /// Authenticated startup projection of the one retained execution block.
    /// Accounting close is not worker cleanup; uncertain execution stays here.
    pub(crate) fn service_execution_blocker(&self, at_ms: u64) -> Result<Option<ServiceJobView>> {
        self.guarded_service_read(|| {
            self.replay.available(&self.record.scope, at_ms)?;
            let job = self
                .replay
                .active_service
                .as_ref()
                .or(self.replay.unresolved_service_execution.as_ref());
            job.map(|job| self.service_status(job, at_ms)).transpose()
        })
    }
    /// Deadline from the actual protected reservation, never a caller's quote
    /// or public status. The supervisor checks remaining time at dispatch.
    pub(crate) fn service_reservation_deadline(&self, job: &Digest) -> Result<u64> {
        self.guarded_service_read(|| {
            let reserve = self
                .replay
                .service_jobs
                .get(job)
                .context("Unknown retained service job")?;
            Ok(reserve.quote.claims.proposal.expires_at_ms)
        })
    }
    /// Exact authenticated retained terminal, for the local supervisor owner.
    /// Returning its issuer statement is not itself execution or cleanup proof.
    pub(crate) fn service_normal_terminal(&self, job: &Digest) -> Result<Option<SignedSettlement>> {
        self.guarded_service_read(|| {
            let reserve = self
                .replay
                .service_jobs
                .get(job)
                .context("Unknown retained service job")?;
            Ok(reserve
                .terminal
                .as_ref()
                .and_then(ServiceTerminal::normal)
                .map(|terminal| terminal.statement.clone()))
        })
    }
    /// Freshly guarded retained audit status; unresolved or historical jobs never dispatch.
    pub fn service_status(&self, job: &Digest, at_ms: u64) -> Result<ServiceJobView> {
        self.guarded_service_read(|| {
            self.replay.available(&self.record.scope, at_ms)?;
            let reserve = self
                .replay
                .service_jobs
                .get(job)
                .context("Unknown retained service job")?;
            Ok(ServiceJobView {
                status: match &reserve.terminal {
                    Some(ServiceTerminal::Normal(_)) => "durable_normal_settlement",
                    Some(ServiceTerminal::Uncertain(_)) => {
                        "durable_uncertain_close_execution_unresolved"
                    }
                    None => "durable_unresolved_hold",
                },
                job: job.clone(),
                reservation: reserve.reservation.clone(),
                quote_id: reserve.quote.quote_id.clone(),
                job_binding: reserve.quote.claims.job_binding.clone(),
                reserved_at_ms: reserve.at_ms,
                original_window_start_ms: reserve.quote.claims.window_start_ms,
                maximum_turns: reserve.quote.claims.maximum_turns,
                current_window_hold: if reserve.terminal.is_some() {
                    0
                } else {
                    self.replay
                        .service_hold(self.policy().window_start(at_ms)?)?
                },
                pending_maximum_resources: if reserve.terminal.is_some() {
                    zero_service_resources()
                } else {
                    reserve.quote.claims.proposal.maximum_resources.clone()
                },
                terminal: reserve
                    .terminal
                    .as_ref()
                    .and_then(ServiceTerminal::normal)
                    .map(|terminal| terminal.audit.clone()),
                uncertain_terminal: reserve
                    .terminal
                    .as_ref()
                    .and_then(ServiceTerminal::uncertain)
                    .map(|terminal| terminal.audit.clone()),
                execution_permission: false,
                release_supported: false,
            })
        })
    }
    fn guarded_service_mutation<T>(
        &mut self,
        calculate: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        if let Err(error) = self.guard() {
            self.failed = true;
            return Err(error);
        }
        let result = calculate(self);
        if let Err(error) = self.guard() {
            self.failed = true;
            return match result {
                Err(original) => Err(original.context(error)),
                Ok(_) => Err(error),
            };
        }
        result
    }
    /// Every result, including a denied calculation, gets the same post-guard.
    fn guarded_service_read<T>(&self, calculate: impl FnOnce() -> Result<T>) -> Result<T> {
        self.guard()?;
        let result = calculate();
        self.guard()?;
        result
    }
    pub fn view(&self, at_ms: u64) -> Result<View> {
        self.guard()?;
        let mut view = View {
            status: "local_authority",
            room: self.room().into(),
            member: self.member().clone(),
            issuer: self.issuer().clone(),
            policy: self.policy().clone(),
            window_start_ms: self.policy().window_start(at_ms)?,
            window_end_ms: self.policy().window_end(at_ms)?,
            balance: self.replay.available(&self.record.scope, at_ms)?,
            charis_claimed: self.replay.charis,
            receipts: usize::try_from(
                self.replay
                    .archived_receipt_count
                    .saturating_add(self.replay.jobs.len() as u64),
            )
            .unwrap_or(usize::MAX),
            spends: usize::try_from(
                self.replay
                    .archived_spend_count
                    .saturating_add(self.replay.spends.len() as u64),
            )
            .unwrap_or(usize::MAX),
            refunds: usize::try_from(
                self.replay
                    .archived_refund_count
                    .saturating_add(self.replay.refunds as u64),
            )
            .unwrap_or(usize::MAX),
            revision: self.record.scope.id()?,
            global_consensus: false,
            earning_rates_id: self
                .policy()
                .earning
                .as_ref()
                .map(crate::peer_chronos::Rates::id)
                .transpose()?,
            chronos: self.policy().earning.as_ref().map(|_| {
                let mut sequence = self.replay.chronos.clone();
                if self.policy().window_start(at_ms).ok() != Some(self.replay.window) {
                    sequence.new_window();
                }
                sequence
            }),
        };
        // Expiry changes the public projection even without a per-poll write.
        let mut projection = serde_json::to_value(&view)?;
        projection
            .as_object_mut()
            .context("Local Timē view must be an object")?
            .remove("revision");
        let mut bytes = b"kairos-local-time-view-v1\0".to_vec();
        bytes.extend(serde_json::to_vec(&projection)?);
        view.revision = Digest::hash(bytes);
        Ok(view)
    }
    pub fn claim_charis(&mut self, at_ms: u64) -> Result<CharisOutcome> {
        self.guarded_service_mutation(|ledger| {
            ledger.ready(at_ms)?;
            ensure!(
                ledger.policy().charis_approval.is_none(),
                "Selected account requires an explicit issuer-approved Charis grant"
            );
            if ledger.replay.charis {
                return Ok(CharisOutcome::Duplicate);
            }
            ledger.append_checked(Entry::Charis { at_ms }, &mut |_| Ok(()))?;
            Ok(CharisOutcome::Granted {
                amount: ledger.policy().charis_allowance,
            })
        })
    }
    /// Explicitly import a current signed eligibility decision. The grant cannot
    /// set the allowance, appoint its issuer or refill an expired allowance.
    /// Fresh guards also apply to denied and duplicate calls. Cloned ledger
    /// state still requires a separate shared anti-cloning authority.
    pub fn claim_charis_approved(
        &mut self,
        grant: &SignedCharisGrant,
        at_ms: u64,
    ) -> Result<CharisOutcome> {
        self.guarded_service_mutation(|ledger| {
            ledger.ready(at_ms)?;
            let id = grant.verify(&ledger.record.scope, at_ms)?;
            if ledger.replay.charis {
                ensure!(
                    ledger.replay.charis_grant.as_ref() == Some(&id),
                    "Charis was already claimed under a different eligibility grant"
                );
                return Ok(CharisOutcome::Duplicate);
            }
            ledger.append_checked(
                Entry::ApprovedCharis {
                    at_ms,
                    grant: Box::new(grant.clone()),
                },
                &mut |_| Ok(()),
            )?;
            Ok(CharisOutcome::Granted {
                amount: ledger.policy().charis_allowance,
            })
        })
    }
    pub fn accept(&mut self, receipt: &Receipt, at_ms: u64) -> Result<AcceptOutcome> {
        self.guarded_ordinary_mutation(|ledger| {
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            let id = receipt.verify(&ledger.record.scope, at_ms)?;
            ensure!(
                ledger.policy().mixed.is_none(),
                "Mixed earned pool requires complete verified delivery evidence"
            );
            if let Some(previous) = ledger.replay.jobs.get(&receipt.job) {
                ensure!(
                    previous == &id,
                    "Conflicting or repeated job credit receipt"
                );
                return Ok(AcceptOutcome::Duplicate { receipt: id });
            }
            ledger.append(Entry::Receipt {
                at_ms,
                receipt: Box::new(receipt.clone()),
            })?;
            Ok(AcceptOutcome::Credited {
                receipt: id,
                amount: receipt.amount,
            })
        })
    }
    /// Advisory unsigned quote against retained sequence/carry/caps. No write,
    /// reservation, issuer authorization or automatic credit occurs here.
    pub fn quote(&self, claims: &TimeReceiptClaims, at_ms: u64) -> Result<Quote> {
        self.guarded_ordinary_read(|| {
            self.replay.available(&self.record.scope, at_ms)?;
            let quote = claims.quote(&self.record.scope, at_ms)?;
            ensure!(
                !self.replay.jobs.contains_key(&claims.job),
                "Job credit is already retained"
            );
            let window = self.policy().window_start(at_ms)?;
            let mut sequence = self.replay.chronos.clone();
            if window != self.replay.window {
                sequence.new_window()
            }
            let (_, checked) = sequence.next(
                &claims.contribution,
                self.policy().earning.as_ref().unwrap(),
                window,
                self.policy().window_end(at_ms)?,
                claims.issued_at_ms,
            )?;
            ensure!(
                quote == checked,
                "Time quote diverged from retained validation"
            );
            Ok(quote)
        })
    }
    pub fn spend(&mut self, operation: &Digest, amount: u64, at_ms: u64) -> Result<SpendOutcome> {
        self.guarded_ordinary_mutation(|ledger| {
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            ensure!(
                !ledger
                    .replay
                    .service_jobs
                    .values()
                    .any(|job| &job.reservation == operation),
                "Service reservation is not a manual spend operation"
            );
            if let Some(spend) = ledger.replay.spends.get(operation) {
                ensure!(spend.amount == amount, "Spend operation amount changed");
                return Ok(SpendOutcome::Duplicate {
                    refunded: spend.refunded,
                });
            }
            ledger.append(Entry::Spend {
                at_ms,
                operation: operation.clone(),
                amount,
            })?;
            Ok(SpendOutcome::Spent)
        })
    }
    pub fn refund(&mut self, operation: &Digest, at_ms: u64) -> Result<RefundOutcome> {
        self.guarded_ordinary_mutation(|ledger| {
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            ensure!(
                !ledger
                    .replay
                    .service_jobs
                    .values()
                    .any(|job| &job.reservation == operation),
                "Service reservation is not a manual refund operation"
            );
            let spend = ledger
                .replay
                .spends
                .get(operation)
                .context("Unknown spend operation")?;
            if spend.refunded {
                return Ok(RefundOutcome::Duplicate);
            }
            let outcome = if spend.window == ledger.policy().window_start(at_ms)? {
                RefundOutcome::Refunded {
                    amount: spend.amount,
                }
            } else {
                RefundOutcome::Expired
            };
            ledger.append(Entry::Refund {
                at_ms,
                operation: operation.clone(),
            })?;
            Ok(outcome)
        })
    }
    /// Read-only view of the active compaction checkpoint, if settled prior windows
    /// have been compacted.
    pub fn checkpoint(&self) -> Result<Option<LedgerCheckpoint>> {
        self.guarded_service_read(|| Ok(self.record.checkpoint.clone()))
    }
    /// Number of retained non-compacted entries currently held in `ledger.bin`.
    pub fn retained_entry_count(&self) -> Result<usize> {
        self.guarded_service_read(|| Ok(self.record.entries.len()))
    }
    /// Compact settled entries strictly from prior expired windows
    /// (`window_start < current_window`) into an authenticated `LedgerCheckpoint`
    /// anchored inside the encrypted ledger file. Strictly retains every entry
    /// belonging to the current window as well as any open service reservation/hold
    /// or uncertain-close cleanup block.
    pub fn compact_settled_windows(&mut self, at_ms: u64) -> Result<LedgerCompactionReceipt> {
        self.guarded_service_mutation(|ledger| {
            ensure!(
                ledger.witness.is_none(),
                "Witnessed shared account cannot compact independently of its witness"
            );
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            let current_window = ledger.policy().window_start(at_ms)?;
            let bytes_before = fs::metadata(ledger.directory.join(RECORD))?.len();

            let prior_cp = ledger.record.checkpoint.clone();
            let retained_count = ledger.record.entries.len();
            let root_digest = Replay::new(&ledger.record.scope)?
                .logical_revision
                .context("Missing ledger root digest")?;
            let noop = |bytes: u64| LedgerCompactionReceipt {
                newly_archived_entries: 0,
                archived_entry_count: prior_cp.as_ref().map_or(0, |cp| cp.archived_entry_count),
                retained_entry_count: retained_count,
                min_compacted_window_start_ms: prior_cp
                    .as_ref()
                    .map_or(0, |cp| cp.min_compacted_window_start_ms),
                archived_chain_digest: prior_cp.as_ref().map_or_else(
                    || root_digest.clone(),
                    |cp| cp.archived_chain_digest.clone(),
                ),
                bytes_before: bytes,
                bytes_after: bytes,
            };

            if ledger.record.entries.is_empty()
                || ledger.policy().rested.is_some()
                || ledger.policy().mixed.is_some()
            {
                return Ok(noop(bytes_before));
            }

            let entry_windows: Vec<u64> = ledger
                .record
                .entries
                .iter()
                .map(|entry| ledger.policy().window_start(entry.at_ms()))
                .collect::<Result<Vec<_>>>()?;

            let mut spend_index: BTreeMap<Digest, usize> = BTreeMap::new();
            for (idx, entry) in ledger.record.entries.iter().enumerate() {
                if let Entry::Spend { operation, .. } = entry {
                    spend_index.insert(operation.clone(), idx);
                }
            }

            let mut scan = match prior_cp.as_ref() {
                Some(cp) => Replay::from_checkpoint(&ledger.record.scope, cp)?,
                None => Replay::new(&ledger.record.scope)?,
            };
            let mut chain_digest = prior_cp.as_ref().map_or_else(
                || root_digest.clone(),
                |cp| cp.archived_chain_digest.clone(),
            );
            let mut archived_entry_count =
                prior_cp.as_ref().map_or(0, |cp| cp.archived_entry_count);
            let mut archived_receipt_count =
                prior_cp.as_ref().map_or(0, |cp| cp.archived_receipt_count);
            let mut archived_spend_count =
                prior_cp.as_ref().map_or(0, |cp| cp.archived_spend_count);
            let mut archived_refund_count =
                prior_cp.as_ref().map_or(0, |cp| cp.archived_refund_count);
            let mut archived_service_job_count = prior_cp
                .as_ref()
                .map_or(0, |cp| cp.archived_service_job_count);
            let mut lifetime_credited_turns =
                prior_cp.as_ref().map_or(0, |cp| cp.lifetime_credited_turns);
            let mut lifetime_spent_turns =
                prior_cp.as_ref().map_or(0, |cp| cp.lifetime_spent_turns);
            let mut lifetime_refunded_turns =
                prior_cp.as_ref().map_or(0, |cp| cp.lifetime_refunded_turns);

            #[derive(Serialize)]
            struct CheckpointStep<'a> {
                version: u8,
                previous: &'a Digest,
                entry: &'a Entry,
            }

            struct CutCandidate {
                cut_index: usize,
                archived_entry_count: u64,
                archived_chain_digest: Digest,
                logical_revision: Digest,
                last_at_ms: u64,
                starter_granted: bool,
                charis_grant: Option<Digest>,
                last_chronos_sequence: u64,
                last_chronos_end_ms: u64,
                archived_receipt_count: u64,
                archived_spend_count: u64,
                archived_refund_count: u64,
                archived_service_job_count: u64,
                lifetime_credited_turns: u64,
                lifetime_spent_turns: u64,
                lifetime_refunded_turns: u64,
            }

            let mut best_cut: Option<CutCandidate> = None;
            let entry_count = ledger.record.entries.len();

            for (idx, entry) in ledger.record.entries.iter().enumerate() {
                let window = entry_windows[idx];
                if window >= current_window {
                    break;
                }
                if matches!(
                    entry,
                    Entry::RestedEnrollment { .. }
                        | Entry::RestedRecharge { .. }
                        | Entry::MixedEnrollment { .. }
                        | Entry::MixedRecharge { .. }
                        | Entry::MeterEarning { .. }
                        | Entry::VerifiedDeliveryEarning { .. }
                        | Entry::RecordedCpuEarning { .. }
                ) {
                    break;
                }

                let refund_credit = if let Entry::Refund { operation, .. } = entry {
                    scan.spends
                        .get(operation)
                        .filter(|spend| spend.window == window)
                        .map_or(0, |spend| spend.amount)
                } else {
                    0
                };

                scan.apply(&ledger.record.scope, ledger.service_policy.as_ref(), entry)?;

                match entry {
                    Entry::Charis { .. } | Entry::ApprovedCharis { .. } => {
                        lifetime_credited_turns = lifetime_credited_turns
                            .saturating_add(ledger.record.scope.policy.charis_allowance);
                    }
                    Entry::Receipt { receipt, .. } => {
                        archived_receipt_count = archived_receipt_count
                            .checked_add(1)
                            .context("Archived receipt counter overflow")?;
                        lifetime_credited_turns =
                            lifetime_credited_turns.saturating_add(receipt.amount);
                    }
                    Entry::Spend { amount, .. } => {
                        archived_spend_count = archived_spend_count
                            .checked_add(1)
                            .context("Archived spend counter overflow")?;
                        lifetime_spent_turns = lifetime_spent_turns.saturating_add(*amount);
                    }
                    Entry::Refund { .. } => {
                        archived_refund_count = archived_refund_count
                            .checked_add(1)
                            .context("Archived refund counter overflow")?;
                        lifetime_refunded_turns =
                            lifetime_refunded_turns.saturating_add(refund_credit);
                    }
                    Entry::ServiceSettle { statement, .. }
                    | Entry::ServiceWorkerSettle { statement, .. } => {
                        archived_service_job_count = archived_service_job_count
                            .checked_add(1)
                            .context("Archived service job counter overflow")?;
                        if let Some(audit) = scan
                            .service_jobs
                            .values()
                            .find(|reserve| reserve.reservation == statement.claims.reservation)
                            .and_then(|reserve| reserve.terminal.as_ref())
                            .and_then(ServiceTerminal::normal)
                            .map(|terminal| &terminal.audit)
                        {
                            lifetime_spent_turns =
                                lifetime_spent_turns.saturating_add(audit.charged_turns);
                            lifetime_refunded_turns =
                                lifetime_refunded_turns.saturating_add(audit.refunded_turns);
                        }
                    }
                    Entry::ServiceReserve { .. }
                    | Entry::ServiceWorkerAuthorize { .. }
                    | Entry::ServiceWorkerReceipt { .. }
                    | Entry::ServiceWorkerClaim { .. }
                    | Entry::ServiceUncertainClose { .. } => {}
                    Entry::RestedEnrollment { .. }
                    | Entry::RestedRecharge { .. }
                    | Entry::MixedEnrollment { .. }
                    | Entry::MixedRecharge { .. }
                    | Entry::MeterEarning { .. }
                    | Entry::VerifiedDeliveryEarning { .. }
                    | Entry::RecordedCpuEarning { .. } => unreachable!(),
                }

                archived_entry_count = archived_entry_count
                    .checked_add(1)
                    .context("Archived entry counter overflow")?;
                chain_digest = service_prefix_hash(
                    b"kairos-time-ledger-checkpoint-chain-v1\0",
                    &CheckpointStep {
                        version: VERSION,
                        previous: &chain_digest,
                        entry,
                    },
                )?;

                let next_idx = idx + 1;
                let is_window_end = next_idx == entry_count || entry_windows[next_idx] > window;
                if !is_window_end {
                    continue;
                }
                if scan.unresolved_service_execution.is_some() {
                    break;
                }
                if scan.active_service.is_some() {
                    continue;
                }
                let tail_references_archived_spend =
                    ledger.record.entries[next_idx..].iter().any(|tail_entry| {
                        matches!(
                            tail_entry,
                            Entry::Refund { operation, .. }
                                if spend_index.get(operation).is_some_and(|&s_idx| s_idx < next_idx)
                        )
                    });
                if tail_references_archived_spend {
                    continue;
                }

                best_cut = Some(CutCandidate {
                    cut_index: next_idx,
                    archived_entry_count,
                    archived_chain_digest: chain_digest.clone(),
                    logical_revision: scan
                        .logical_revision
                        .clone()
                        .context("Missing compacted logical prefix")?,
                    last_at_ms: scan.at_ms,
                    starter_granted: scan.charis,
                    charis_grant: scan.charis_grant.clone(),
                    last_chronos_sequence: scan.chronos.last_sequence,
                    last_chronos_end_ms: scan.chronos.last_end_ms,
                    archived_receipt_count,
                    archived_spend_count,
                    archived_refund_count,
                    archived_service_job_count,
                    lifetime_credited_turns,
                    lifetime_spent_turns,
                    lifetime_refunded_turns,
                });
            }

            let Some(cut) = best_cut else {
                return Ok(noop(bytes_before));
            };

            let remaining = ledger.record.entries[cut.cut_index..].to_vec();
            let min_compacted_window_start_ms = match remaining.first() {
                Some(first) => current_window.min(ledger.policy().window_start(first.at_ms())?),
                None => current_window,
            };
            let checkpoint = LedgerCheckpoint {
                version: VERSION,
                archived_entry_count: cut.archived_entry_count,
                archived_chain_digest: cut.archived_chain_digest.clone(),
                logical_revision: cut.logical_revision,
                last_at_ms: cut.last_at_ms,
                min_compacted_window_start_ms,
                starter_granted: cut.starter_granted,
                charis_grant: cut.charis_grant,
                last_chronos_sequence: cut.last_chronos_sequence,
                last_chronos_end_ms: cut.last_chronos_end_ms,
                archived_receipt_count: cut.archived_receipt_count,
                archived_spend_count: cut.archived_spend_count,
                archived_refund_count: cut.archived_refund_count,
                archived_service_job_count: cut.archived_service_job_count,
                lifetime_credited_turns: cut.lifetime_credited_turns,
                lifetime_spent_turns: cut.lifetime_spent_turns,
                lifetime_refunded_turns: cut.lifetime_refunded_turns,
            };
            checkpoint.validate(&ledger.record.scope)?;

            let candidate_record = Record {
                version: ledger.record.version,
                scope: ledger.record.scope.clone(),
                entries: remaining,
                service_policy: ledger.record.service_policy.clone(),
                checkpoint: Some(checkpoint),
            };

            let next_replay = replay(&candidate_record, &ledger.record.scope, ledger.limits)?;
            ensure!(
                next_replay.available(&ledger.record.scope, at_ms)?
                    == ledger.replay.available(&ledger.record.scope, at_ms)?
                    && next_replay.charis == ledger.replay.charis
                    && next_replay.charis_grant == ledger.replay.charis_grant
                    && next_replay.chronos.last_sequence == ledger.replay.chronos.last_sequence
                    && next_replay.chronos.last_end_ms == ledger.replay.chronos.last_end_ms
                    && (current_window != ledger.replay.window
                        || (next_replay.chronos == ledger.replay.chronos
                            && next_replay.service_window_jobs
                                == ledger.replay.service_window_jobs
                            && next_replay.service_accounting == ledger.replay.service_accounting))
                    && next_replay.active_service == ledger.replay.active_service
                    && next_replay.unresolved_service_execution
                        == ledger.replay.unresolved_service_execution
                    && next_replay.logical_revision == ledger.replay.logical_revision,
                "Compacted ledger replay diverged from retained state"
            );

            let writer_limit = ledger.write_max_bytes.unwrap_or(ledger.limits.max_bytes);
            protected_terminal_capacity(
                &candidate_record,
                next_replay.active_service.is_some(),
                ledger.limits,
                writer_limit,
            )?;
            let bytes = encrypt(&candidate_record, &ledger.key[..], ledger.limits)?;
            let bytes_after = bytes.len() as u64;
            let expected_old = ledger.fingerprint.clone();
            ledger.write_atomic(&bytes, Some(&expected_old))?;

            ledger.record = candidate_record;
            ledger.replay = next_replay;
            ledger.fingerprint = Digest::hash(bytes);

            Ok(LedgerCompactionReceipt {
                newly_archived_entries: cut.cut_index,
                archived_entry_count: cut.archived_entry_count,
                retained_entry_count: ledger.record.entries.len(),
                min_compacted_window_start_ms,
                archived_chain_digest: cut.archived_chain_digest,
                bytes_before,
                bytes_after,
            })
        })
    }
    // Ordinary credit/spend/quote result release uses the same before/after
    // retained authority guards as service accounting, including denials and
    // duplicates. No conversion policy, receipt bytes or expiry rules change.
    fn guarded_ordinary_mutation<T>(
        &mut self,
        calculate: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        #[cfg(all(test, unix))]
        {
            self.guarded_service_mutation(|ledger| {
                let result = calculate(ledger);
                ordinary_guard_tests::at_result_boundary(ledger);
                result
            })
        }
        #[cfg(not(all(test, unix)))]
        {
            self.guarded_service_mutation(calculate)
        }
    }
    fn guarded_ordinary_read<T>(&self, calculate: impl FnOnce() -> Result<T>) -> Result<T> {
        #[cfg(all(test, unix))]
        {
            self.guarded_service_read(|| {
                let result = calculate();
                ordinary_guard_tests::at_result_boundary(self);
                result
            })
        }
        #[cfg(not(all(test, unix)))]
        {
            self.guarded_service_read(calculate)
        }
    }
    fn ready(&mut self, at_ms: u64) -> Result<()> {
        if let Err(error) = self.guard() {
            self.failed = true;
            return Err(error);
        }
        self.replay.available(&self.record.scope, at_ms)?;
        Ok(())
    }
    fn append(&mut self, entry: Entry) -> Result<()> {
        self.guarded_service_mutation(|ledger| ledger.append_checked(entry, &mut |_| Ok(())))
    }
    fn append_checked(
        &mut self,
        entry: Entry,
        at: &mut impl FnMut(CommitPoint) -> Result<()>,
    ) -> Result<()> {
        ensure!(
            self.policy().mixed.is_none() || self.witness.is_some(),
            "Mixed account requires original selected witness"
        );
        ensure!(
            self.record.entries.len() < self.limits.max_entries,
            "Ledger entry cap reached"
        );
        let mut next = self.replay.clone();
        next.apply(&self.record.scope, self.service_policy.as_ref(), &entry)?;
        let mut record = self.record.clone();
        record.entries.push(entry);
        protected_terminal_capacity(
            &record,
            next.active_service.is_some(),
            self.limits,
            self.write_max_bytes.unwrap_or(self.limits.max_bytes),
        )?;
        let bytes = encrypt(&record, &self.key[..], self.limits)?;
        let expected_old = self.fingerprint.clone();
        let before = shared::AccountHead::of(self)?;
        let after = shared::AccountHead::from_replay(&record, &next)?;
        if let Some(witness) = &mut self.witness {
            witness.commit_intent(&self.record.scope, &before, &after)?;
        }
        self.write_atomic_checked(&bytes, Some(&expected_old), at)?;
        self.record = record;
        self.replay = next;
        self.fingerprint = Digest::hash(bytes);
        Ok(())
    }
    fn guard(&self) -> Result<()> {
        ensure!(
            !self.failed,
            "Ledger writer failed; explicit verified reopen required"
        );
        self.identity()?;
        entries(&self.directory)?;
        ensure!(
            Digest::hash(read_record(&self.directory, self.limits.max_bytes)?) == self.fingerprint,
            "Local ledger bytes changed; explicit verified reopen required"
        );
        if let Some(witness) = &self.witness {
            witness.check_current(&self.record.scope, &shared::AccountHead::of(self)?)?;
        }
        Ok(())
    }
    fn identity(&self) -> Result<()> {
        let _held_parent = controlled_parent_directory(&self.directory)?;
        directory_path(&self.directory, true)?;
        same_file(
            &self.held_directory,
            &fs::symlink_metadata(&self.directory)?,
        )?;
        let metadata = fs::symlink_metadata(self.directory.join(PROCESS))?;
        private_metadata(&metadata)?;
        ensure!(metadata.len() == 0, "Corrupt local ledger process lock");
        same_file(&self.process, &metadata)
    }
    fn write_atomic(&mut self, bytes: &[u8], expected_old: Option<&Digest>) -> Result<()> {
        self.write_atomic_checked(bytes, expected_old, &mut |_| Ok(()))
    }
    fn write_atomic_checked(
        &mut self,
        bytes: &[u8],
        expected_old: Option<&Digest>,
        at: &mut impl FnMut(CommitPoint) -> Result<()>,
    ) -> Result<()> {
        // Capacity rejection precedes write intent and must not poison a writer.
        ensure!(
            bytes.len() as u64 <= self.write_max_bytes.unwrap_or(self.limits.max_bytes),
            "Encrypted ledger exceeds configured write byte limit"
        );
        let result = (|| {
            at(CommitPoint::BeforeCommitGuard)?;
            self.identity()?;
            if let Some(expected) = expected_old {
                ensure!(
                    Digest::hash(read_record(&self.directory, self.limits.max_bytes)?) == *expected,
                    "Expected old ledger fingerprint changed at commit boundary"
                );
                entries(&self.directory)?;
            }
            let path = self.directory.join(format!(".commit-{}.tmp", crate::id()));
            at(CommitPoint::BeforeCreate)?;
            self.identity()?;
            if let Some(expected) = expected_old {
                ensure!(
                    Digest::hash(read_record(&self.directory, self.limits.max_bytes)?) == *expected,
                    "Expected old ledger changed immediately before output"
                );
            }
            let mut file = private_file(&path, true)?;
            at(CommitPoint::AfterCreate)?;
            file.write_all(bytes)?;
            at(CommitPoint::AfterWrite)?;
            file.sync_all()?;
            at(CommitPoint::AfterFileSync)?;
            at(CommitPoint::BeforeRename)?;
            // The selected old bytes and held temporary output must still be
            // intact immediately before replacing the record after file fsync.
            self.identity()?;
            commit_entries(&self.directory, &path, expected_old.is_some())?;
            if let Some(expected) = expected_old {
                ensure!(
                    Digest::hash(read_record(&self.directory, self.limits.max_bytes)?) == *expected,
                    "Expected old ledger changed before commit rename"
                );
            }
            let metadata = fs::symlink_metadata(&path)?;
            private_metadata(&metadata)?;
            same_file(&file, &metadata)?;
            ensure!(
                metadata.len() == bytes.len() as u64,
                "Temporary ledger size changed"
            );
            let temporary = read_private_bytes(&path, self.limits.max_bytes)?;
            ensure!(
                Digest::hash(&temporary) == Digest::hash(bytes),
                "Temporary ledger bytes changed"
            );
            same_file(&file, &fs::symlink_metadata(&path)?)?;
            fs::rename(&path, self.directory.join(RECORD))?;
            at(CommitPoint::AfterRename)?;
            self.held_directory.sync_all()?;
            at(CommitPoint::AfterDirectorySync)?;
            self.identity()?;
            entries(&self.directory)?;
            at(CommitPoint::BeforeReadback)?;
            ensure!(
                Digest::hash(read_record(&self.directory, self.limits.max_bytes)?)
                    == Digest::hash(bytes),
                "Committed local ledger changed before exposure"
            );
            at(CommitPoint::AfterReadback)?;
            self.identity()?;
            entries(&self.directory)?;
            ensure!(
                Digest::hash(read_record(&self.directory, self.limits.max_bytes)?)
                    == Digest::hash(bytes),
                "Committed local ledger changed during final exposure guard"
            );
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    pub fn create_with_limits(
        directory: &Path,
        private_key: &[u8],
        scope: &Scope,
        limits: Limits,
    ) -> Result<Self> {
        Self::create_with_attachment(directory, private_key, scope, None, limits)
    }
    pub fn create_with_service_policy_and_limits(
        directory: &Path,
        private_key: &[u8],
        scope: &Scope,
        service_policy: &VerifiedServicePolicy,
        limits: Limits,
    ) -> Result<Self> {
        Self::create_with_attachment(
            directory,
            private_key,
            scope,
            Some(service_policy.envelope()),
            limits,
        )
    }
    fn create_with_attachment(
        directory: &Path,
        private_key: &[u8],
        scope: &Scope,
        envelope: Option<&SignedServicePolicy>,
        limits: Limits,
    ) -> Result<Self> {
        scope.validate()?;
        // All signed policy/scope consistency and byte limits precede any
        // directory creation or saved-record mutation.
        let service_policy = verify_service_attachment(scope, envelope)?;
        let key = crypto::derive(private_key, scope.id()?.as_str().as_bytes(), KEY_DOMAIN)?;
        let record = Record {
            version: VERSION,
            scope: scope.clone(),
            entries: Vec::new(),
            service_policy: service_policy
                .as_ref()
                .map(|policy| policy.envelope().clone()),
            checkpoint: None,
        };
        let bytes = encrypt(&record, &key[..], limits)?;
        let directory = absolute(directory)?;
        let held_parent = controlled_parent_directory(&directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&directory)?;
        }
        #[cfg(not(unix))]
        {
            // controlled_parent_directory already rejects this platform before mutation.
            fs::DirBuilder::new().create(&directory)?;
        }
        held_parent.sync_all()?;
        directory_path(&directory, true)?;
        let held_directory = directory_file(&directory)?;
        let process = private_file(&directory.join(PROCESS), true)?;
        let process = crate::peer_process_lock::ProcessLock::acquire(process)
            .map_err(|_| anyhow::anyhow!("Another process owns this local Timē ledger"))?;
        process.sync_all()?;
        held_directory.sync_all()?;
        let mut ledger = Self {
            witness: None,
            directory,
            held_directory,
            process,
            key,
            record,
            replay: Replay::new(scope)?,
            service_policy,
            fingerprint: Digest::hash(&bytes),
            limits,
            write_max_bytes: None,
            failed: false,
        };
        ledger.write_atomic(&bytes, None)?;
        ledger.guard()?;
        Ok(ledger)
    }
    pub fn open_with_limits(
        directory: &Path,
        private_key: &[u8],
        scope: &Scope,
        limits: Limits,
    ) -> Result<Self> {
        scope.validate()?;
        let key = crypto::derive(private_key, scope.id()?.as_str().as_bytes(), KEY_DOMAIN)?;
        let directory = absolute(directory)?;
        let _held_parent = controlled_parent_directory(&directory)?;
        directory_path(&directory, true)?;
        let held_directory = directory_file(&directory)?;
        same_file(&held_directory, &fs::symlink_metadata(&directory)?)?;
        let process = private_file(&directory.join(PROCESS), false)?;
        ensure!(
            process.metadata()?.len() == 0,
            "Corrupt local ledger process lock"
        );
        let process = crate::peer_process_lock::ProcessLock::acquire(process)
            .map_err(|_| anyhow::anyhow!("Another process owns this local Timē ledger"))?;
        entries(&directory)?;
        let bytes = read_record(&directory, limits.max_bytes)?;
        let record = decrypt(&bytes, &key[..], scope, limits)?;
        let service_policy = verify_service_attachment(scope, record.service_policy.as_ref())?;
        let replay = replay(&record, scope, limits)?;
        let ledger = Self {
            witness: None,
            directory,
            held_directory,
            process,
            key,
            record,
            replay,
            service_policy,
            fingerprint: Digest::hash(bytes),
            limits,
            write_max_bytes: None,
            failed: false,
        };
        ledger.guard()?;
        Ok(ledger)
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    crate::peer_private_file::reject_raw_dot_segments(path)?;
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    crate::peer_private_file::reject_raw_dot_segments(&path)?;
    ensure!(
        path.components().all(|part| matches!(
            part,
            Component::RootDir | Component::Prefix(_) | Component::Normal(_)
        )),
        "Ledger paths must not use dot or parent aliases"
    );
    Ok(path)
}
fn controlled_parent_directory(directory: &Path) -> Result<File> {
    let parent = directory
        .parent()
        .context("Ledger directory parent required")?;
    directory_path(parent, false)?;
    let held_parent = directory_file(parent)?;
    let path_metadata = fs::symlink_metadata(parent)?;
    same_file(&held_parent, &path_metadata)?;
    let metadata = held_parent.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.is_dir()
                && !path_metadata.file_type().is_symlink()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o022 == 0,
            "Ledger parent must be owned and not writable by other users"
        );
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
    }
    Ok(held_parent)
}
fn directory_path(path: &Path, private: bool) -> Result<()> {
    crate::peer_private_file::reject_raw_dot_segments(path)?;
    let components: Vec<_> = path.components().collect();
    ensure!(!components.is_empty(), "Ledger directory path required");
    let count = components.len();
    let mut traversed = PathBuf::new();
    for (index, part) in components.into_iter().enumerate() {
        traversed.push(part);
        let metadata = fs::symlink_metadata(&traversed)?;
        ensure!(
            metadata.is_dir() && !metadata.file_type().is_symlink(),
            "Ledger directories must not contain symlinks"
        );
        if index + 1 < count {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                ensure!(
                    (metadata.uid() == 0 || metadata.uid() == unsafe { libc::geteuid() })
                        && (metadata.mode() & 0o022 == 0
                            || (metadata.uid() == 0 && metadata.mode() & 0o1000 != 0)),
                    "Ledger ancestors must be controlled or root-owned sticky directories"
                );
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if private {
            let metadata = fs::symlink_metadata(path)?;
            ensure!(
                metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.mode() & 0o7777 == 0o700,
                "Ledger directory must be mode 0700 and owned by this user"
            );
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = private;
        anyhow::bail!("Local Timē ledger requires Unix private-file support");
    }
}
fn private_metadata(metadata: &fs::Metadata) -> Result<()> {
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "Ledger entries must be regular files"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o600
                && metadata.nlink() == 1,
            "Ledger entries must be owned mode 0600 files without hardlink aliases"
        );
    }
    Ok(())
}
fn private_file(path: &Path, create: bool) -> Result<File> {
    if !create {
        private_metadata(&fs::symlink_metadata(path)?)?;
    }
    let mut options = OpenOptions::new();
    options.read(true).write(create).create_new(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    private_metadata(&file.metadata()?)?;
    Ok(file)
}
fn directory_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(
            libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        );
    }
    let file = options.open(path)?;
    ensure!(file.metadata()?.is_dir(), "Ledger directory required");
    Ok(file)
}
fn same_file(held: &File, metadata: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let held = held.metadata()?;
        ensure!(
            held.dev() == metadata.dev() && held.ino() == metadata.ino(),
            "Ledger directory/process lock was replaced"
        );
    }
    #[cfg(not(unix))]
    {
        let _ = (held, metadata);
    }
    Ok(())
}
fn entries(directory: &Path) -> Result<()> {
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        private_metadata(&fs::symlink_metadata(entry.path())?)?;
        names.insert(entry.file_name());
        ensure!(
            names.len() <= 2,
            "Unexpected or interrupted local ledger entries"
        );
    }
    ensure!(
        names == BTreeSet::from([PROCESS.into(), RECORD.into()]),
        "Incomplete local ledger; restore explicitly"
    );
    Ok(())
}
fn commit_entries(directory: &Path, temporary: &Path, previous: bool) -> Result<()> {
    let mut expected = BTreeSet::from([
        PROCESS.into(),
        temporary
            .file_name()
            .context("Missing temporary name")?
            .to_owned(),
    ]);
    if previous {
        expected.insert(RECORD.into());
    }
    let mut actual = BTreeSet::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        private_metadata(&fs::symlink_metadata(entry.path())?)?;
        actual.insert(entry.file_name());
        ensure!(
            actual.len() <= expected.len(),
            "Unexpected local commit entries"
        );
    }
    ensure!(
        actual == expected,
        "Selected local commit entry set changed"
    );
    Ok(())
}
fn read_record(directory: &Path, limit: u64) -> Result<Vec<u8>> {
    read_private_bytes(&directory.join(RECORD), limit)
}
fn read_private_bytes(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = private_file(path, false)?;
    ensure!(
        file.metadata()?.len() <= limit,
        "Local ledger exceeds byte cap"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "Local ledger grew beyond byte cap"
    );
    Ok(bytes)
}
fn encrypt(record: &Record, key: &[u8], limits: Limits) -> Result<Vec<u8>> {
    let plain = Zeroizing::new(serde_json::to_vec(record)?);
    ensure!(
        plain.len() as u64 + MAGIC.len() as u64 + 28 <= limits.max_bytes,
        "Local ledger exceeds byte cap"
    );
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("Invalid local ledger key"))?;
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).expect("OS randomness unavailable");
    let aad = record.scope.id()?;
    let encrypted = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &plain,
                aad: aad.as_str().as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("Local ledger encryption failed"))?;
    let mut bytes = MAGIC.to_vec();
    bytes.extend(nonce);
    bytes.extend(encrypted);
    Ok(bytes)
}
fn decrypt(bytes: &[u8], key: &[u8], scope: &Scope, limits: Limits) -> Result<Record> {
    ensure!(
        bytes.len() as u64 <= limits.max_bytes
            && bytes.len() >= MAGIC.len() + 28
            && bytes.starts_with(MAGIC),
        "Invalid bounded local ledger ciphertext"
    );
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("Invalid local ledger key"))?;
    let nonce: [u8; 12] = bytes[MAGIC.len()..MAGIC.len() + 12].try_into()?;
    let aad = scope.id()?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &bytes[MAGIC.len() + 12..],
                    aad: aad.as_str().as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("Local ledger authentication failed"))?,
    );
    ensure!(
        plain.first() == Some(&b'{'),
        "Ledger record must be a JSON object"
    );
    Ok(serde_json::from_slice(&plain)?)
}

#[cfg(all(test, unix))]
mod reservation_quote_guard_tests {
    use super::*;

    fn fixture() -> Result<(tempfile::TempDir, Ledger)> {
        let temp = tempfile::tempdir()?;
        let issuer = SigningKey::from_slice(&[91; 32])?;
        let member = SigningKey::from_slice(&[92; 32])?;
        let scope = Scope {
            room: "synthetic_reservation_read_guard".into(),
            member: PublicKey::from_signing_key(&member),
            issuer: PublicKey::from_signing_key(&issuer),
            policy: Policy::new(3, 4)?,
        };
        let ledger = Ledger::create(&temp.path().join("account"), &[93; 32], &scope)?;
        Ok((temp, ledger))
    }
    fn corrupt_owned_cipher(ledger: &Ledger) -> Result<()> {
        let path = ledger.directory.join(RECORD);
        let mut bytes = fs::read(&path)?;
        *bytes
            .last_mut()
            .context("Fixture cipher must not be empty")? ^= 1;
        fs::write(path, bytes)?;
        Ok(())
    }
    #[test]
    fn successful_calculation_is_withheld_after_cipher_change() -> Result<()> {
        let (_temp, ledger) = fixture()?;
        let result = ledger.guarded_service_read(|| {
            corrupt_owned_cipher(&ledger)?;
            Ok(17u8)
        });
        let error = result.expect_err("Post-guard must withhold a successful result");
        assert!(error.to_string().contains("Local ledger bytes changed"));
        Ok(())
    }
    #[test]
    fn denied_calculation_still_checks_cipher_before_returning_error() -> Result<()> {
        let (_temp, ledger) = fixture()?;
        let result: Result<()> = ledger.guarded_service_read(|| {
            corrupt_owned_cipher(&ledger)?;
            anyhow::bail!("Synthetic calculation denial")
        });
        let error = result.expect_err("Post-guard must also run on a calculation error");
        assert!(error.to_string().contains("Local ledger bytes changed"));
        assert!(!error.to_string().contains("Synthetic calculation denial"));
        Ok(())
    }
    #[test]
    fn unchanged_cipher_preserves_original_calculation_error() -> Result<()> {
        let (_temp, ledger) = fixture()?;
        let result: Result<()> =
            ledger.guarded_service_read(|| anyhow::bail!("Synthetic denied proposal"));
        assert_eq!(
            result.expect_err("Denial must be preserved").to_string(),
            "Synthetic denied proposal"
        );
        ledger.guard()?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod reservation_commit_tests {
    use super::*;
    use crate::{
        peer_remote_work::WorkScope,
        peer_service_job::JobBinding,
        peer_service_time::{FairUse, OutcomeRules, RamBasis, ServicePolicyClaims, ServiceTariff},
    };

    const AT: u64 = 30 * 86_400_000 + 1000;
    const PRIVATE: [u8; 32] = [63; 32];
    fn digest(label: &str) -> Digest {
        Digest::hash(label.as_bytes())
    }
    fn resources(elapsed_micros: u64) -> ServiceResourceTime {
        ServiceResourceTime {
            elapsed_micros,
            cpu_micros: 0,
            ram_mib_micros: 0,
            transferred_bytes: 0,
        }
    }
    fn fixture() -> Result<(tempfile::TempDir, Ledger, ServiceQuote)> {
        let temp = tempfile::tempdir()?;
        let issuer = SigningKey::from_slice(&[61; 32])?;
        let member = SigningKey::from_slice(&[62; 32])?;
        let claims = ServicePolicyClaims {
            version: 1,
            room: "synthetic_durable_reserve_faults".into(),
            issuer: PublicKey::from_signing_key(&issuer),
            tariffs: vec![ServiceTariff {
                kind: ServiceKind::CitedSearch,
                weights: resources(1),
                weighted_resource_time_per_turn: 1000,
                max_resources: resources(1_000_000),
                max_turns_per_job: 1000,
                ram_basis: RamBasis::ReservedAddressSpaceDuration,
                outcomes: OutcomeRules {
                    completed: ChargeBasis::AttestedResourceTime,
                    not_started: ChargeBasis::NoCharge,
                    canceled_reaped: ChargeBasis::AttestedResourceTime,
                    failed_reaped: ChargeBasis::AttestedResourceTime,
                    uncertain_closed: ChargeBasis::ReservationCeiling,
                },
            }],
            fairness: FairUse {
                max_concurrent_jobs: 1,
                max_jobs_per_window: 100,
                max_turns_per_window: 10_000,
                max_consumed_resources: resources(10_000_000),
                max_reservation_lifetime_ms: 1000,
                max_settlement_delay_ms: 60_000,
            },
        };
        let signed = SignedServicePolicy::issue(claims, &issuer)?;
        let policy = signed.verify(
            &signed.claims.room,
            &signed.claims.issuer,
            &signed.claims.id()?,
        )?;
        let mut account = Policy::new(3, 4)?;
        account.service = Some(ServicePin {
            policy_id: policy.id().clone(),
        });
        let scope = Scope {
            room: signed.claims.room,
            member: PublicKey::from_signing_key(&member),
            issuer: PublicKey::from_signing_key(&issuer),
            policy: account,
        };
        let mut ledger = Ledger::create_with_service_policy(
            &temp.path().join("account"),
            &PRIVATE,
            &scope,
            &policy,
        )?;
        ledger.claim_charis(AT)?;
        let proposal = ServiceProposal {
            job: JobBinding {
                job: digest("durable fault job"),
                input: digest("input"),
                kind: ServiceKind::CitedSearch,
                genesis: digest("genesis"),
                checkpoint: digest("checkpoint"),
                epoch: 7,
                approved_release: digest("release"),
                requester_work: WorkScope::new(digest("requester"), 2)?,
                executor: PublicKey::from_signing_key(&member),
                executor_work: WorkScope::new(digest("executor"), 3)?,
                request: None,
            },
            maximum_resources: resources(1500),
            expires_at_ms: AT + 1000,
        };
        let quote = ledger.quote_service_reservation(&proposal, AT)?;
        Ok((temp, ledger, quote))
    }
    fn consent(quote: &ServiceQuote) -> ServiceConsent {
        ServiceConsent {
            quote_id: quote.quote_id.clone(),
            maximum_turns: quote.claims.maximum_turns,
        }
    }
    fn entry(quote: &ServiceQuote) -> Result<Entry> {
        Ok(Entry::ServiceReserve {
            at_ms: AT,
            reservation: reservation_id(quote)?,
            quote: Box::new(quote.clone()),
            consent: consent(quote),
        })
    }
    fn corrupt(path: &Path) -> Result<()> {
        let mut bytes = fs::read(path)?;
        *bytes.last_mut().context("Expected nonempty fixture")? ^= 1;
        fs::write(path, bytes)?;
        Ok(())
    }
    fn temporary(ledger: &Ledger) -> Result<PathBuf> {
        let paths: Vec<_> = fs::read_dir(&ledger.directory)?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".commit-"))
            .collect();
        ensure!(paths.len() == 1, "Expected one held temporary output");
        Ok(paths[0].path())
    }

    #[test]
    fn every_commit_boundary_failure_withholds_cached_state_and_preserves_actual_disk_outcome(
    ) -> Result<()> {
        for point in [
            CommitPoint::BeforeCommitGuard,
            CommitPoint::BeforeCreate,
            CommitPoint::AfterCreate,
            CommitPoint::AfterWrite,
            CommitPoint::AfterFileSync,
            CommitPoint::BeforeRename,
            CommitPoint::AfterRename,
            CommitPoint::AfterDirectorySync,
            CommitPoint::BeforeReadback,
            CommitPoint::AfterReadback,
        ] {
            let (_temp, mut ledger, quote) = fixture()?;
            let directory = ledger.directory.clone();
            let scope = ledger.record.scope.clone();
            let before = fs::read(directory.join(RECORD))?;
            let cached = serde_json::to_vec(&ledger.record)?;
            let key = ledger.key.clone();
            let result = ledger.guarded_service_mutation(|ledger| {
                ledger.append_checked(entry(&quote)?, &mut |site| {
                    ensure!(site != point, "Synthetic commit boundary failure");
                    Ok(())
                })
            });
            assert!(result.is_err(), "{point:?}");
            assert!(ledger.failed, "{point:?}");
            assert_eq!(serde_json::to_vec(&ledger.record)?, cached, "{point:?}");
            assert_eq!(ledger.replay.balance, 3, "{point:?}");
            assert!(ledger.replay.active_service.is_none(), "{point:?}");
            assert!(ledger
                .reserve_service(&quote, &consent(&quote), AT)
                .is_err());
            let committed = matches!(
                point,
                CommitPoint::AfterRename
                    | CommitPoint::AfterDirectorySync
                    | CommitPoint::BeforeReadback
                    | CommitPoint::AfterReadback
            );
            let actual = fs::read(directory.join(RECORD))?;
            if committed {
                assert_ne!(actual, before);
                let record = decrypt(&actual, &key[..], &scope, Limits::default())?;
                assert_eq!(replay(&record, &scope, Limits::default())?.balance, 1);
            } else {
                assert_eq!(actual, before, "{point:?}");
            }
            drop(ledger);
            let reopened = Ledger::open(&directory, &PRIVATE, &scope);
            if committed
                || matches!(
                    point,
                    CommitPoint::BeforeCommitGuard | CommitPoint::BeforeCreate
                )
            {
                let reopened = reopened?;
                assert_eq!(reopened.view(AT)?.balance, if committed { 1 } else { 3 });
                if committed {
                    assert!(
                        !reopened
                            .service_status(&quote.claims.proposal.job.job, AT)?
                            .execution_permission
                    );
                }
            } else {
                assert!(
                    reopened.is_err(),
                    "Interrupted temp must remain preserved at {point:?}"
                );
                assert!(fs::read_dir(&directory)?.any(|entry| entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".commit-")));
            }
        }
        Ok(())
    }
    #[test]
    fn old_fingerprint_changes_at_all_precommit_boundaries_are_never_overwritten_or_restored_healthy(
    ) -> Result<()> {
        for point in [
            CommitPoint::BeforeCommitGuard,
            CommitPoint::BeforeCreate,
            CommitPoint::BeforeRename,
        ] {
            let (_temp, mut ledger, quote) = fixture()?;
            let path = ledger.directory.join(RECORD);
            let before = fs::read(&path)?;
            let result = ledger.guarded_service_mutation(|ledger| {
                ledger.append_checked(entry(&quote)?, &mut |site| {
                    if site == point {
                        corrupt(&path)?;
                    }
                    Ok(())
                })
            });
            assert!(result.is_err(), "{point:?}");
            assert!(ledger.failed);
            let mut changed = before.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert_eq!(
                fs::read(&path)?,
                changed,
                "New output erased external change at {point:?}"
            );
            fs::write(&path, &before)?;
            assert!(ledger
                .reserve_service(&quote, &consent(&quote), AT)
                .is_err());
            assert_eq!(ledger.replay.balance, 3);
        }
        Ok(())
    }
    #[test]
    fn temporary_inode_and_byte_substitution_after_file_fsync_are_denied_before_rename(
    ) -> Result<()> {
        for replace_inode in [false, true] {
            let (temp, mut ledger, quote) = fixture()?;
            let directory = ledger.directory.clone();
            let before = fs::read(directory.join(RECORD))?;
            let result = ledger.guarded_service_mutation(|ledger| {
                ledger.append_checked(entry(&quote)?, &mut |site| {
                    if site == CommitPoint::BeforeRename {
                        let paths: Vec<_> =
                            fs::read_dir(&directory)?.collect::<std::io::Result<Vec<_>>>()?;
                        let path = paths
                            .into_iter()
                            .find(|entry| {
                                entry.file_name().to_string_lossy().starts_with(".commit-")
                            })
                            .unwrap()
                            .path();
                        if replace_inode {
                            let bytes = fs::read(&path)?;
                            fs::rename(&path, temp.path().join("held-old-temp"))?;
                            let mut replacement = private_file(&path, true)?;
                            replacement.write_all(&bytes)?;
                            replacement.sync_all()?;
                        } else {
                            corrupt(&path)?;
                        }
                    }
                    Ok(())
                })
            });
            assert!(result.is_err());
            assert!(ledger.failed);
            assert_eq!(fs::read(directory.join(RECORD))?, before);
            assert_eq!(ledger.replay.balance, 3);
            let interrupted = temporary(&ledger)?;
            assert!(interrupted.exists());
            let scope = ledger.record.scope.clone();
            drop(ledger);
            assert!(Ledger::open(&directory, &PRIVATE, &scope).is_err());
            assert!(interrupted.exists());
        }
        Ok(())
    }
    #[test]
    fn post_readback_corruption_withholds_success_and_restoring_bytes_never_revives_writer(
    ) -> Result<()> {
        let (_temp, mut ledger, quote) = fixture()?;
        let path = ledger.directory.join(RECORD);
        let before = fs::read(&path)?;
        let result = ledger.guarded_service_mutation(|ledger| {
            ledger.append_checked(entry(&quote)?, &mut |site| {
                if site == CommitPoint::AfterReadback {
                    corrupt(&path)?;
                }
                Ok(())
            })
        });
        assert!(result.is_err());
        assert!(ledger.failed);
        assert_eq!(ledger.replay.balance, 3);
        assert!(ledger.replay.active_service.is_none());
        fs::write(&path, &before)?;
        assert!(ledger
            .reserve_service(&quote, &consent(&quote), AT)
            .is_err());
        assert!(ledger.guard().is_err());
        let directory = ledger.directory.clone();
        let scope = ledger.record.scope.clone();
        drop(ledger);
        assert_eq!(
            Ledger::open(&directory, &PRIVATE, &scope)?
                .view(AT)?
                .balance,
            3
        );
        Ok(())
    }
    #[test]
    fn authenticated_invalid_reserve_histories_are_rejected_by_independent_reopen_without_writes(
    ) -> Result<()> {
        let (_temp, mut ledger, quote) = fixture()?;
        ledger.reserve_service(&quote, &consent(&quote), AT)?;
        let directory = ledger.directory.clone();
        let scope = ledger.record.scope.clone();
        let valid = ledger.record.clone();
        let key = ledger.key.clone();
        let context = ServiceContext::new(&scope, ledger.service_policy.as_ref().unwrap())?;
        let mut candidates = Vec::new();
        for case in 0..8 {
            let mut record = valid.clone();
            if let Entry::ServiceReserve {
                at_ms,
                reservation,
                quote,
                consent,
            } = record.entries.last_mut().unwrap()
            {
                match case {
                    0 => *reservation = digest("wrong reservation pin"),
                    1 => consent.quote_id = digest("wrong consent"),
                    2 => *at_ms = AT + 999,
                    3..=7 => {
                        let mut claims = quote.claims.clone();
                        match case {
                            3 => claims.maximum_turns = 0,
                            4 => claims.retained_revision = digest("unrelated logical prefix"),
                            5 => {
                                claims.account_scope =
                                    digest("unrelated independently selected account")
                            }
                            6 => {
                                claims.service_policy =
                                    digest("unrelated independently selected policy")
                            }
                            7 => {
                                claims.quoted_at_ms = AT - 1;
                                claims.proposal.expires_at_ms = AT + 999;
                            }
                            _ => unreachable!(),
                        }
                        **quote = if matches!(case, 5 | 6) {
                            ServiceQuote {
                                quote_id: claims.id()?,
                                claims,
                            }
                        } else {
                            ServiceQuote::prepare(claims, &context)?
                        };
                        *reservation = reservation_id(quote)?;
                        *consent = self::consent(quote);
                    }
                    _ => unreachable!(),
                }
            }
            candidates.push(record);
        }
        let mut duplicate = valid.clone();
        duplicate
            .entries
            .push(duplicate.entries.last().unwrap().clone());
        candidates.push(duplicate);
        let mut spend = valid.clone();
        spend.entries.push(Entry::Spend {
            at_ms: AT,
            operation: reservation_id(&quote)?,
            amount: 1,
        });
        candidates.push(spend);
        let mut refund = valid.clone();
        refund.entries.push(Entry::Refund {
            at_ms: AT,
            operation: reservation_id(&quote)?,
        });
        candidates.push(refund);
        // Context borrows the retained policy until candidate construction ends.
        drop(ledger);
        for (index, candidate) in candidates.iter().enumerate() {
            let bytes = encrypt(candidate, &key[..], Limits::default())?;
            fs::write(directory.join(RECORD), &bytes)?;
            assert!(
                Ledger::open(&directory, &PRIVATE, &scope).is_err(),
                "Forged retained candidate {index}"
            );
            assert_eq!(
                fs::read(directory.join(RECORD))?,
                bytes,
                "Open must never repair candidate {index}"
            );
        }
        Ok(())
    }
    #[test]
    fn malformed_unknown_terminal_and_array_envelopes_fail_retained_only_open_without_repair(
    ) -> Result<()> {
        let (_temp, mut ledger, quote) = fixture()?;
        ledger.reserve_service(&quote, &consent(&quote), AT)?;
        let directory = ledger.directory.clone();
        let scope = ledger.record.scope.clone();
        let value = serde_json::to_value(&ledger.record)?;
        let key = ledger.key.clone();
        drop(ledger);
        for case in 0..8 {
            let mut value = value.clone();
            let last = value["entries"].as_array_mut().unwrap().last_mut().unwrap();
            match case {
                0 => last["kind"] = serde_json::json!("service_settle"),
                1 => last["kind"] = serde_json::json!("service_uncertain_close"),
                2 => last["quote"] = serde_json::json!([]),
                3 => last["consent"]["unexpected"] = serde_json::json!(1),
                4 => last["quote"] = serde_json::Value::Null,
                5 => last["consent"] = serde_json::Value::Null,
                6 => last["at_ms"] = serde_json::json!(MAX_VALUE + 1),
                7 => last["unexpected"] = serde_json::json!(1),
                _ => unreachable!(),
            }
            let plain = serde_json::to_vec(&value)?;
            let nonce = [case as u8 + 1; 12];
            let aad = scope.id()?;
            let encrypted = Aes256Gcm::new_from_slice(&key[..])
                .unwrap()
                .encrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &plain,
                        aad: aad.as_str().as_bytes(),
                    },
                )
                .unwrap();
            let mut bytes = MAGIC.to_vec();
            bytes.extend(nonce);
            bytes.extend(encrypted);
            fs::write(directory.join(RECORD), &bytes)?;
            assert!(Ledger::open(&directory, &PRIVATE, &scope).is_err());
            assert_eq!(fs::read(directory.join(RECORD))?, bytes);
        }
        Ok(())
    }
    #[test]
    fn denied_mutation_rechecks_cipher_process_and_parent_identity_and_never_revives_after_restore(
    ) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        for changed in 0..3 {
            let (temp, mut ledger, quote) = fixture()?;
            let directory = ledger.directory.clone();
            let path = directory.join(RECORD);
            let before = fs::read(&path)?;
            let backup = temp.path().join("held-original");
            let result: Result<()> = ledger.guarded_service_mutation(|_| {
                match changed {
                    0 => corrupt(&path)?,
                    1 => {
                        fs::rename(directory.join(PROCESS), &backup)?;
                        private_file(&directory.join(PROCESS), true)?;
                    }
                    2 => {
                        fs::rename(&directory, &backup)?;
                        fs::create_dir(&directory)?;
                        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
                        private_file(&directory.join(PROCESS), true)?;
                        private_file(&path, true)?.write_all(&before)?;
                    }
                    _ => unreachable!(),
                }
                anyhow::bail!("Synthetic business denial")
            });
            assert!(!result
                .unwrap_err()
                .to_string()
                .contains("Synthetic business denial"));
            assert!(ledger.failed);
            assert_eq!(ledger.replay.balance, 3);
            match changed {
                0 => fs::write(&path, &before)?,
                1 => {
                    fs::remove_file(directory.join(PROCESS))?;
                    fs::rename(&backup, directory.join(PROCESS))?;
                }
                2 => {
                    fs::remove_dir_all(&directory)?;
                    fs::rename(&backup, &directory)?;
                }
                _ => unreachable!(),
            }
            assert!(ledger
                .reserve_service(&quote, &consent(&quote), AT)
                .is_err());
            let scope = ledger.record.scope.clone();
            drop(ledger);
            assert_eq!(
                Ledger::open(&directory, &PRIVATE, &scope)?
                    .view(AT)?
                    .balance,
                3
            );
        }
        Ok(())
    }
    #[test]
    fn preguard_failure_poison_is_retained_after_exact_cipher_bytes_are_restored() -> Result<()> {
        let (_temp, mut ledger, quote) = fixture()?;
        let path = ledger.directory.join(RECORD);
        let before = fs::read(&path)?;
        corrupt(&path)?;
        assert!(ledger
            .reserve_service(&quote, &consent(&quote), AT)
            .is_err());
        assert!(ledger.failed);
        assert_eq!(ledger.replay.balance, 3);
        fs::write(&path, &before)?;
        assert!(ledger
            .reserve_service(&quote, &consent(&quote), AT)
            .is_err());
        assert_eq!(fs::read(&path)?, before);
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod normal_settlement_commit_tests {

    use super::*;
    use crate::{
        peer_remote_work::WorkScope,
        peer_service_job::{JobBinding, ServiceInterval, SettlementClaims},
        peer_service_time::{FairUse, OutcomeRules, RamBasis, ServicePolicyClaims, ServiceTariff},
    };

    const AT: u64 = 30 * 86_400_000 + 1000;
    const PRIVATE: [u8; 32] = [63; 32];
    fn digest(label: &str) -> Digest {
        Digest::hash(label.as_bytes())
    }
    fn resources(elapsed_micros: u64) -> ServiceResourceTime {
        ServiceResourceTime {
            elapsed_micros,
            cpu_micros: 0,
            ram_mib_micros: 0,
            transferred_bytes: 0,
        }
    }
    fn fixture() -> Result<(tempfile::TempDir, Ledger, ServiceQuote)> {
        let temp = tempfile::tempdir()?;
        let issuer = SigningKey::from_slice(&[61; 32])?;
        let member = SigningKey::from_slice(&[62; 32])?;
        let claims = ServicePolicyClaims {
            version: 1,
            room: "synthetic_durable_reserve_faults".into(),
            issuer: PublicKey::from_signing_key(&issuer),
            tariffs: vec![ServiceTariff {
                kind: ServiceKind::CitedSearch,
                weights: resources(1),
                weighted_resource_time_per_turn: 1000,
                max_resources: resources(1_000_000),
                max_turns_per_job: 1000,
                ram_basis: RamBasis::ReservedAddressSpaceDuration,
                outcomes: OutcomeRules {
                    completed: ChargeBasis::AttestedResourceTime,
                    not_started: ChargeBasis::NoCharge,
                    canceled_reaped: ChargeBasis::AttestedResourceTime,
                    failed_reaped: ChargeBasis::AttestedResourceTime,
                    uncertain_closed: ChargeBasis::ReservationCeiling,
                },
            }],
            fairness: FairUse {
                max_concurrent_jobs: 1,
                max_jobs_per_window: 100,
                max_turns_per_window: 10_000,
                max_consumed_resources: resources(10_000_000),
                max_reservation_lifetime_ms: 1000,
                max_settlement_delay_ms: 60_000,
            },
        };
        let signed = SignedServicePolicy::issue(claims, &issuer)?;
        let policy = signed.verify(
            &signed.claims.room,
            &signed.claims.issuer,
            &signed.claims.id()?,
        )?;
        let mut account = Policy::new(3, 4)?;
        account.service = Some(ServicePin {
            policy_id: policy.id().clone(),
        });
        let scope = Scope {
            room: signed.claims.room,
            member: PublicKey::from_signing_key(&member),
            issuer: PublicKey::from_signing_key(&issuer),
            policy: account,
        };
        let mut ledger = Ledger::create_with_service_policy(
            &temp.path().join("account"),
            &PRIVATE,
            &scope,
            &policy,
        )?;
        ledger.claim_charis(AT)?;
        let proposal = ServiceProposal {
            job: JobBinding {
                job: digest("durable fault job"),
                input: digest("input"),
                kind: ServiceKind::CitedSearch,
                genesis: digest("genesis"),
                checkpoint: digest("checkpoint"),
                epoch: 7,
                approved_release: digest("release"),
                requester_work: WorkScope::new(digest("requester"), 2)?,
                executor: PublicKey::from_signing_key(&member),
                executor_work: WorkScope::new(digest("executor"), 3)?,
                request: None,
            },
            maximum_resources: resources(1500),
            expires_at_ms: AT + 1000,
        };
        let quote = ledger.quote_service_reservation(&proposal, AT)?;
        Ok((temp, ledger, quote))
    }
    fn consent(quote: &ServiceQuote) -> ServiceConsent {
        ServiceConsent {
            quote_id: quote.quote_id.clone(),
            maximum_turns: quote.claims.maximum_turns,
        }
    }
    fn corrupt(path: &Path) -> Result<()> {
        let mut bytes = fs::read(path)?;
        *bytes.last_mut().context("Expected nonempty fixture")? ^= 1;
        fs::write(path, bytes)?;
        Ok(())
    }
    fn temporary(ledger: &Ledger) -> Result<PathBuf> {
        let paths: Vec<_> = fs::read_dir(&ledger.directory)?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".commit-"))
            .collect();
        ensure!(paths.len() == 1, "Expected one held temporary output");
        Ok(paths[0].path())
    }

    fn prepared() -> Result<(tempfile::TempDir, Ledger, ServiceQuote, SignedSettlement)> {
        let (temp, mut ledger, quote) = fixture()?;
        ledger.reserve_service(&quote, &consent(&quote), AT)?;
        let context = ServiceContext::new(
            &ledger.record.scope,
            ledger.service_policy.as_ref().unwrap(),
        )?;
        let checked = quote.check(&context, &quote.quote_id, AT)?;
        let terminal = TerminalContext::new(&context, &checked, &reservation_id(&quote)?)?;
        let statement = SignedSettlement::issue(
            SettlementClaims {
                version: 1,
                account_scope: quote.claims.account_scope.clone(),
                service_policy: quote.claims.service_policy.clone(),
                reservation: reservation_id(&quote)?,
                job_binding: quote.claims.job_binding.clone(),
                original_window_start_ms: quote.claims.window_start_ms,
                outcome: ServiceOutcome::Completed,
                resources: resources(750),
                interval: Some(ServiceInterval {
                    started_at_ms: AT,
                    elapsed_micros: 750,
                }),
                output: Some(digest("declared output")),
                issued_at_ms: AT + 1,
                issuer: ledger.record.scope.issuer.clone(),
            },
            &terminal,
            &SigningKey::from_slice(&[61; 32])?,
        )?;
        Ok((temp, ledger, quote, statement))
    }
    fn entry(statement: &SignedSettlement) -> Entry {
        Entry::ServiceSettle {
            at_ms: AT + 1,
            statement: Box::new(statement.clone()),
        }
    }
    #[test]
    fn every_normal_commit_boundary_failure_withholds_cached_state_and_preserves_actual_disk_outcome(
    ) -> Result<()> {
        for point in [
            CommitPoint::BeforeCommitGuard,
            CommitPoint::BeforeCreate,
            CommitPoint::AfterCreate,
            CommitPoint::AfterWrite,
            CommitPoint::AfterFileSync,
            CommitPoint::BeforeRename,
            CommitPoint::AfterRename,
            CommitPoint::AfterDirectorySync,
            CommitPoint::BeforeReadback,
            CommitPoint::AfterReadback,
        ] {
            let (_temp, mut ledger, quote, statement) = prepared()?;
            let directory = ledger.directory.clone();
            let scope = ledger.record.scope.clone();
            let before = fs::read(directory.join(RECORD))?;
            let cached = serde_json::to_vec(&ledger.record)?;
            let key = ledger.key.clone();
            let result = ledger.guarded_service_mutation(|ledger| {
                ledger.append_checked(entry(&statement), &mut |site| {
                    ensure!(site != point, "Synthetic commit boundary failure");
                    Ok(())
                })
            });
            assert!(result.is_err(), "{point:?}");
            assert!(ledger.failed, "{point:?}");
            assert_eq!(serde_json::to_vec(&ledger.record)?, cached, "{point:?}");
            assert_eq!(ledger.replay.balance, 1, "{point:?}");
            assert!(ledger.replay.active_service.is_some(), "{point:?}");
            assert!(ledger.settle_service(&statement, AT + 1).is_err());
            let committed = matches!(
                point,
                CommitPoint::AfterRename
                    | CommitPoint::AfterDirectorySync
                    | CommitPoint::BeforeReadback
                    | CommitPoint::AfterReadback
            );
            let actual = fs::read(directory.join(RECORD))?;
            if committed {
                assert_ne!(actual, before);
                let record = decrypt(&actual, &key[..], &scope, Limits::default())?;
                assert_eq!(replay(&record, &scope, Limits::default())?.balance, 2);
            } else {
                assert_eq!(actual, before, "{point:?}");
            }
            drop(ledger);
            let reopened = Ledger::open(&directory, &PRIVATE, &scope);
            if committed
                || matches!(
                    point,
                    CommitPoint::BeforeCommitGuard | CommitPoint::BeforeCreate
                )
            {
                let reopened = reopened?;
                assert_eq!(
                    reopened.view(AT + 1)?.balance,
                    if committed { 2 } else { 1 }
                );
                if committed {
                    assert!(
                        !reopened
                            .service_status(&quote.claims.proposal.job.job, AT + 1)?
                            .execution_permission
                    );
                }
            } else {
                assert!(
                    reopened.is_err(),
                    "Interrupted temp must remain preserved at {point:?}"
                );
                assert!(fs::read_dir(&directory)?.any(|entry| entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".commit-")));
            }
        }
        Ok(())
    }
    #[test]
    fn normal_old_fingerprint_changes_at_all_precommit_boundaries_are_never_overwritten_or_restored_healthy(
    ) -> Result<()> {
        for point in [
            CommitPoint::BeforeCommitGuard,
            CommitPoint::BeforeCreate,
            CommitPoint::BeforeRename,
        ] {
            let (_temp, mut ledger, _quote, statement) = prepared()?;
            let path = ledger.directory.join(RECORD);
            let before = fs::read(&path)?;
            let result = ledger.guarded_service_mutation(|ledger| {
                ledger.append_checked(entry(&statement), &mut |site| {
                    if site == point {
                        corrupt(&path)?;
                    }
                    Ok(())
                })
            });
            assert!(result.is_err(), "{point:?}");
            assert!(ledger.failed);
            let mut changed = before.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert_eq!(
                fs::read(&path)?,
                changed,
                "New output erased external change at {point:?}"
            );
            fs::write(&path, &before)?;
            assert!(ledger.settle_service(&statement, AT + 1).is_err());
            assert_eq!(ledger.replay.balance, 1);
        }
        Ok(())
    }
    #[test]
    fn normal_temporary_inode_and_byte_substitution_after_file_fsync_are_denied_before_rename(
    ) -> Result<()> {
        for replace_inode in [false, true] {
            let (temp, mut ledger, _quote, statement) = prepared()?;
            let directory = ledger.directory.clone();
            let before = fs::read(directory.join(RECORD))?;
            let result = ledger.guarded_service_mutation(|ledger| {
                ledger.append_checked(entry(&statement), &mut |site| {
                    if site == CommitPoint::BeforeRename {
                        let paths: Vec<_> =
                            fs::read_dir(&directory)?.collect::<std::io::Result<Vec<_>>>()?;
                        let path = paths
                            .into_iter()
                            .find(|entry| {
                                entry.file_name().to_string_lossy().starts_with(".commit-")
                            })
                            .unwrap()
                            .path();
                        if replace_inode {
                            let bytes = fs::read(&path)?;
                            fs::rename(&path, temp.path().join("held-old-temp"))?;
                            let mut replacement = private_file(&path, true)?;
                            replacement.write_all(&bytes)?;
                            replacement.sync_all()?;
                        } else {
                            corrupt(&path)?;
                        }
                    }
                    Ok(())
                })
            });
            assert!(result.is_err());
            assert!(ledger.failed);
            assert_eq!(fs::read(directory.join(RECORD))?, before);
            assert_eq!(ledger.replay.balance, 1);
            let interrupted = temporary(&ledger)?;
            assert!(interrupted.exists());
            let scope = ledger.record.scope.clone();
            drop(ledger);
            assert!(Ledger::open(&directory, &PRIVATE, &scope).is_err());
            assert!(interrupted.exists());
        }
        Ok(())
    }
    #[test]
    fn normal_post_readback_corruption_withholds_success_and_restoring_bytes_never_revives_writer(
    ) -> Result<()> {
        let (_temp, mut ledger, _quote, statement) = prepared()?;
        let path = ledger.directory.join(RECORD);
        let before = fs::read(&path)?;
        let result = ledger.guarded_service_mutation(|ledger| {
            ledger.append_checked(entry(&statement), &mut |site| {
                if site == CommitPoint::AfterReadback {
                    corrupt(&path)?;
                }
                Ok(())
            })
        });
        assert!(result.is_err());
        assert!(ledger.failed);
        assert_eq!(ledger.replay.balance, 1);
        assert!(ledger.replay.active_service.is_some());
        fs::write(&path, &before)?;
        assert!(ledger.settle_service(&statement, AT + 1).is_err());
        assert!(ledger.guard().is_err());
        let directory = ledger.directory.clone();
        let scope = ledger.record.scope.clone();
        drop(ledger);
        assert_eq!(
            Ledger::open(&directory, &PRIVATE, &scope)?
                .view(AT + 1)?
                .balance,
            1
        );
        Ok(())
    }
    #[test]
    fn authenticated_invalid_normal_histories_refuse_independent_open_without_repair() -> Result<()>
    {
        let (_temp, mut ledger, quote, statement) = prepared()?;
        ledger.settle_service(&statement, AT + 1)?;
        let directory = ledger.directory.clone();
        let scope = ledger.record.scope.clone();
        let key = ledger.key.clone();
        let valid = ledger.record.clone();
        let context = ServiceContext::new(&scope, ledger.service_policy.as_ref().unwrap())?;
        let terminal = TerminalContext::new(
            &context,
            &quote.check(&context, &quote.quote_id, AT)?,
            &reservation_id(&quote)?,
        )?;
        let mut cases = Vec::new();
        for index in 0..8 {
            let mut record = valid.clone();
            match index {
                0 => record.entries.push(record.entries.last().unwrap().clone()),
                1 => record.entries.swap(1, 2),
                2 => {
                    if let Entry::ServiceSettle { at_ms, .. } = record.entries.last_mut().unwrap() {
                        *at_ms = AT - 1;
                    }
                }
                3..=5 => {
                    if let Entry::ServiceSettle { statement, .. } =
                        record.entries.last_mut().unwrap()
                    {
                        match index {
                            3 => statement.claims.reservation = digest("unretained reservation"),
                            4 => {
                                statement.claims.account_scope =
                                    digest("foreign independently selected scope")
                            }
                            5 => {
                                statement.signature =
                                    Signature::parse(URL_SAFE_NO_PAD.encode([1u8; 64]))?
                            }
                            _ => unreachable!(),
                        }
                    }
                }
                6 => {
                    if let Entry::ServiceReserve { at_ms, .. } = &mut record.entries[1] {
                        *at_ms = AT + 1;
                    }
                }
                7 => {
                    if let Entry::ServiceSettle { statement, .. } =
                        record.entries.last_mut().unwrap()
                    {
                        let mut claims = statement.claims.clone();
                        claims.issued_at_ms = AT + 1001;
                        **statement = SignedSettlement::issue(
                            claims,
                            &terminal,
                            &SigningKey::from_slice(&[61; 32])?,
                        )?;
                    }
                }
                _ => unreachable!(),
            }
            cases.push(record);
        }
        // A second validly signed terminal is still redundant under lifetime ID.
        let mut another = valid.clone();
        let mut claims = statement.claims.clone();
        claims.outcome = ServiceOutcome::FailedReaped;
        claims.output = None;
        let changed =
            SignedSettlement::issue(claims, &terminal, &SigningKey::from_slice(&[61; 32])?)?;
        another.entries.push(entry(&changed));
        cases.push(another);
        drop(ledger);
        for (index, record) in cases.iter().enumerate() {
            let bytes = encrypt(record, &key[..], Limits::default())?;
            fs::write(directory.join(RECORD), &bytes)?;
            assert!(
                Ledger::open(&directory, &PRIVATE, &scope).is_err(),
                "history {index}"
            );
            assert_eq!(fs::read(directory.join(RECORD))?, bytes);
        }
        Ok(())
    }
    #[test]
    fn malformed_nested_terminal_objects_and_unknown_uncertainty_variant_are_rejected() -> Result<()>
    {
        let (_temp, ledger, _quote, statement) = prepared()?;
        let valid = serde_json::to_value(entry(&statement))?;
        for index in 0..7 {
            let mut value = valid.clone();
            match index {
                0 => value["statement"] = serde_json::Value::Null,
                1 => value["statement"] = serde_json::json!([]),
                2 => value["statement"]["claims"] = serde_json::json!([]),
                3 => value["statement"]["extra"] = serde_json::json!(true),
                4 => value["kind"] = serde_json::json!("service_uncertain_close"),
                5 => {
                    value["statement"]["claims"]["resources"]["elapsed_micros"] =
                        serde_json::json!(MAX_VALUE + 1)
                }
                6 => value["statement"]["claims"]["interval"] = serde_json::json!([AT, 750]),
                _ => unreachable!(),
            }
            assert!(
                serde_json::from_slice::<Entry>(&serde_json::to_vec(&value)?).is_err(),
                "wire {index}"
            );
        }
        let mut extra = serde_json::to_vec(&valid)?;
        extra.extend(vec![b' '; crate::peer_service_job::MAX_ENVELOPE_BYTES]);
        assert!(SignedSettlement::parse_canonical(&extra).is_err());
        ledger.guard()?;
        Ok(())
    }
    #[test]
    fn reconstructed_fraction_reprices_retained_second_quote_and_rejects_forged_zero_history(
    ) -> Result<()> {
        let (_temp, mut ledger, quote, statement) = prepared()?;
        ledger.settle_service(&statement, AT + 1)?;
        assert_eq!(
            ledger
                .replay
                .service_accounting
                .weighted(ServiceKind::CitedSearch),
            750
        );
        assert_eq!(ledger.replay.service_accounting.resources, resources(750));
        let mut proposal = quote.claims.proposal.clone();
        proposal.job.job = digest("second reconstructed fraction");
        proposal.maximum_resources = resources(250);
        proposal.expires_at_ms = AT + 1002;
        let second = ledger.quote_service_reservation(&proposal, AT + 2)?;
        assert_eq!(second.claims.maximum_turns, 0);
        ledger.reserve_service(&second, &consent(&second), AT + 2)?;
        let directory = ledger.directory.clone();
        let scope = ledger.record.scope.clone();
        let key = ledger.key.clone();
        let mut forged = ledger.record.clone();
        let context = ServiceContext::new(&scope, ledger.service_policy.as_ref().unwrap())?;
        if let Entry::ServiceReserve {
            quote,
            consent,
            reservation,
            ..
        } = forged.entries.last_mut().unwrap()
        {
            let mut claims = quote.claims.clone();
            claims.maximum_turns = 1; // Fake W0 charges ceil250, actual W750 increment is zero.
            **quote = ServiceQuote::prepare(claims, &context)?;
            *consent = self::consent(quote);
            *reservation = reservation_id(quote)?;
        }
        let valid = fs::read(directory.join(RECORD))?;
        drop(ledger);
        let bytes = encrypt(&forged, &key[..], Limits::default())?;
        fs::write(directory.join(RECORD), &bytes)?;
        assert!(Ledger::open(&directory, &PRIVATE, &scope).is_err());
        assert_eq!(fs::read(directory.join(RECORD))?, bytes);
        fs::write(directory.join(RECORD), valid)?;
        let reopened = Ledger::open(&directory, &PRIVATE, &scope)?;
        assert_eq!(
            reopened
                .replay
                .service_accounting
                .weighted(ServiceKind::CitedSearch),
            750
        );
        assert_eq!(reopened.replay.service_hold(reopened.replay.window)?, 0);
        Ok(())
    }
    #[test]
    fn normal_ambiguous_output_failure_preserves_original_os_cause_and_poison() -> Result<()> {
        let (_temp, mut ledger, _quote, statement) = prepared()?;
        let before = fs::read(ledger.directory.join(RECORD))?;
        let error = ledger
            .guarded_service_mutation(|ledger| {
                ledger.append_checked(entry(&statement), &mut |site| {
                    if site == CommitPoint::AfterWrite {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "Synthetic actual output boundary denial",
                        )
                        .into());
                    }
                    Ok(())
                })
            })
            .unwrap_err();
        assert!(error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)));
        assert!(ledger.failed);
        assert_eq!(ledger.replay.balance, 1);
        assert!(ledger.replay.active_service.is_some());
        assert_eq!(fs::read(ledger.directory.join(RECORD))?, before);
        assert!(temporary(&ledger)?.exists());
        assert!(ledger.settle_service(&statement, AT + 1).is_err());
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod uncertainty_close_tests {

    use super::*;
    use crate::{
        peer_remote_work::WorkScope,
        peer_service_job::{JobBinding, ServiceInterval, SettlementClaims, UncertainCloseClaims},
        peer_service_time::{FairUse, OutcomeRules, RamBasis, ServicePolicyClaims, ServiceTariff},
    };

    const AT: u64 = 30 * 86_400_000 + 1000;
    const PRIVATE: [u8; 32] = [63; 32];
    fn digest(label: &str) -> Digest {
        Digest::hash(label.as_bytes())
    }
    fn resources(elapsed_micros: u64) -> ServiceResourceTime {
        ServiceResourceTime {
            elapsed_micros,
            cpu_micros: 0,
            ram_mib_micros: 0,
            transferred_bytes: 0,
        }
    }
    const CLOSE_AT: u64 = AT + 61_001;
    fn fixture_with(
        tweak: impl FnOnce(&mut ServicePolicyClaims, &mut ServiceProposal),
    ) -> Result<(tempfile::TempDir, Ledger, ServiceQuote)> {
        let temp = tempfile::tempdir()?;
        let issuer = SigningKey::from_slice(&[61; 32])?;
        let member = SigningKey::from_slice(&[62; 32])?;
        let mut claims = ServicePolicyClaims {
            version: 1,
            room: "synthetic_durable_reserve_faults".into(),
            issuer: PublicKey::from_signing_key(&issuer),
            tariffs: vec![ServiceTariff {
                kind: ServiceKind::CitedSearch,
                weights: resources(1),
                weighted_resource_time_per_turn: 1000,
                max_resources: resources(1_000_000),
                max_turns_per_job: 1000,
                ram_basis: RamBasis::ReservedAddressSpaceDuration,
                outcomes: OutcomeRules {
                    completed: ChargeBasis::AttestedResourceTime,
                    not_started: ChargeBasis::NoCharge,
                    canceled_reaped: ChargeBasis::AttestedResourceTime,
                    failed_reaped: ChargeBasis::AttestedResourceTime,
                    uncertain_closed: ChargeBasis::ReservationCeiling,
                },
            }],
            fairness: FairUse {
                max_concurrent_jobs: 1,
                max_jobs_per_window: 100,
                max_turns_per_window: 10_000,
                max_consumed_resources: resources(10_000_000),
                max_reservation_lifetime_ms: 1000,
                max_settlement_delay_ms: 60_000,
            },
        };
        let mut proposal = ServiceProposal {
            job: JobBinding {
                job: digest("durable fault job"),
                input: digest("input"),
                kind: ServiceKind::CitedSearch,
                genesis: digest("genesis"),
                checkpoint: digest("checkpoint"),
                epoch: 7,
                approved_release: digest("release"),
                requester_work: WorkScope::new(digest("requester"), 2)?,
                executor: PublicKey::from_signing_key(&member),
                executor_work: WorkScope::new(digest("executor"), 3)?,
                request: None,
            },
            maximum_resources: resources(1500),
            expires_at_ms: AT + 1000,
        };
        tweak(&mut claims, &mut proposal);
        let signed = SignedServicePolicy::issue(claims, &issuer)?;
        let policy = signed.verify(
            &signed.claims.room,
            &signed.claims.issuer,
            &signed.claims.id()?,
        )?;
        let mut account = Policy::new(3, 4)?;
        account.service = Some(ServicePin {
            policy_id: policy.id().clone(),
        });
        let scope = Scope {
            room: signed.claims.room,
            member: PublicKey::from_signing_key(&member),
            issuer: PublicKey::from_signing_key(&issuer),
            policy: account,
        };
        let mut ledger = Ledger::create_with_service_policy(
            &temp.path().join("account"),
            &PRIVATE,
            &scope,
            &policy,
        )?;
        ledger.claim_charis(AT)?;
        let maximum = computed_service_hold(&policy, &proposal, 0)?;
        if maximum > 3 {
            ledger.accept(
                &credit(&ledger, "initial explicit wide fixture credit", maximum, AT)?,
                AT,
            )?;
        }
        let quote = ledger.quote_service_reservation(&proposal, AT)?;
        Ok((temp, ledger, quote))
    }
    fn consent(quote: &ServiceQuote) -> ServiceConsent {
        ServiceConsent {
            quote_id: quote.quote_id.clone(),
            maximum_turns: quote.claims.maximum_turns,
        }
    }
    fn corrupt(path: &Path) -> Result<()> {
        let mut bytes = fs::read(path)?;
        *bytes.last_mut().context("Expected nonempty fixture")? ^= 1;
        fs::write(path, bytes)?;
        Ok(())
    }
    fn temporary(directory: &Path) -> Result<PathBuf> {
        let paths: Vec<_> = fs::read_dir(directory)?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".commit-"))
            .collect();
        ensure!(paths.len() == 1, "Expected one held temporary output");
        Ok(paths[0].path())
    }

    fn fixture() -> Result<(tempfile::TempDir, Ledger, ServiceQuote)> {
        fixture_with(|_, _| {})
    }
    fn credit(ledger: &Ledger, label: &str, amount: u64, at: u64) -> Result<Receipt> {
        Receipt::issue(
            ReceiptClaims {
                room: ledger.record.scope.room.clone(),
                member: ledger.record.scope.member.clone(),
                window_start_ms: ledger.record.scope.policy.window_start(at)?,
                issued_at_ms: at,
                job: digest(label),
                approved_release: digest("synthetic credit only"),
                resources: Resources::default(),
                amount,
            },
            &SigningKey::from_slice(&[61; 32])?,
        )
    }
    fn close_for(
        ledger: &Ledger,
        quote: &ServiceQuote,
        admitted: u64,
        at: u64,
    ) -> Result<SignedUncertainClose> {
        let context = ServiceContext::new(
            &ledger.record.scope,
            ledger.service_policy.as_ref().unwrap(),
        )?;
        let checked = quote.check(&context, &quote.quote_id, admitted)?;
        let terminal = TerminalContext::new(&context, &checked, &reservation_id(quote)?)?;
        SignedUncertainClose::issue(
            UncertainCloseClaims {
                version: 1,
                account_scope: quote.claims.account_scope.clone(),
                service_policy: quote.claims.service_policy.clone(),
                reservation: reservation_id(quote)?,
                job_binding: quote.claims.job_binding.clone(),
                original_window_start_ms: quote.claims.window_start_ms,
                issued_at_ms: at,
                valid_until_ms: at + 1000,
                issuer: ledger.record.scope.issuer.clone(),
            },
            &terminal,
            &SigningKey::from_slice(&[61; 32])?,
        )
    }
    fn normal_for(
        ledger: &Ledger,
        quote: &ServiceQuote,
        admitted: u64,
        at: u64,
        resources: ServiceResourceTime,
    ) -> Result<SignedSettlement> {
        let context = ServiceContext::new(
            &ledger.record.scope,
            ledger.service_policy.as_ref().unwrap(),
        )?;
        let checked = quote.check(&context, &quote.quote_id, admitted)?;
        let terminal = TerminalContext::new(&context, &checked, &reservation_id(quote)?)?;
        SignedSettlement::issue(
            SettlementClaims {
                version: 1,
                account_scope: quote.claims.account_scope.clone(),
                service_policy: quote.claims.service_policy.clone(),
                reservation: reservation_id(quote)?,
                job_binding: quote.claims.job_binding.clone(),
                original_window_start_ms: quote.claims.window_start_ms,
                outcome: ServiceOutcome::Completed,
                interval: Some(ServiceInterval {
                    started_at_ms: admitted,
                    elapsed_micros: resources.elapsed_micros,
                }),
                resources,
                output: Some(digest("signed declared output")),
                issued_at_ms: at,
                issuer: ledger.record.scope.issuer.clone(),
            },
            &terminal,
            &SigningKey::from_slice(&[61; 32])?,
        )
    }
    fn prepared() -> Result<(
        tempfile::TempDir,
        Ledger,
        ServiceQuote,
        SignedUncertainClose,
    )> {
        let (temp, mut ledger, quote) = fixture()?;
        ledger.reserve_service(&quote, &consent(&quote), AT)?;
        let statement = close_for(&ledger, &quote, AT, CLOSE_AT)?;
        Ok((temp, ledger, quote, statement))
    }
    fn entry(statement: &SignedUncertainClose) -> Entry {
        Entry::ServiceUncertainClose {
            at_ms: CLOSE_AT,
            statement: Box::new(statement.clone()),
        }
    }
    fn positions(ledger: &Ledger) -> (u64, ServiceAccounting, u64, Sequence) {
        (
            ledger.replay.balance,
            ledger.replay.service_accounting.clone(),
            ledger.replay.service_window_jobs,
            ledger.replay.chronos.clone(),
        )
    }
    fn authenticate_json(value: &serde_json::Value, key: &[u8], scope: &Scope) -> Result<Vec<u8>> {
        authenticate_bytes(&serde_json::to_vec(value)?, key, scope)
    }
    fn authenticate_bytes(plain: &[u8], key: &[u8], scope: &Scope) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).expect("OS randomness unavailable");
        let aad = scope.id()?;
        let encrypted = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plain,
                    aad: aad.as_str().as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("Synthetic authenticated fault encoding"))?;
        let mut bytes = MAGIC.to_vec();
        bytes.extend(nonce);
        bytes.extend(encrypted);
        Ok(bytes)
    }
    #[test]
    fn every_uncertain_write_boundary_preserves_artifacts_poison_and_guarded_reopen() -> Result<()>
    {
        for point in [
            CommitPoint::BeforeCommitGuard,
            CommitPoint::BeforeCreate,
            CommitPoint::AfterCreate,
            CommitPoint::AfterWrite,
            CommitPoint::AfterFileSync,
            CommitPoint::BeforeRename,
            CommitPoint::AfterRename,
            CommitPoint::AfterDirectorySync,
            CommitPoint::BeforeReadback,
            CommitPoint::AfterReadback,
        ] {
            let (_temp, mut ledger, quote, statement) = prepared()?;
            let directory = ledger.directory.clone();
            let scope = ledger.record.scope.clone();
            let before = fs::read(directory.join(RECORD))?;
            let cached = serde_json::to_vec(&ledger.record)?;
            let key = ledger.key.clone();
            let result = ledger.guarded_service_mutation(|ledger| {
                ledger.append_checked(entry(&statement), &mut |site| {
                    ensure!(
                        site != point,
                        "Synthetic uncertainty commit boundary failure"
                    );
                    Ok(())
                })
            });
            assert!(result.is_err(), "{point:?}");
            assert!(ledger.failed, "{point:?}");
            assert_eq!(serde_json::to_vec(&ledger.record)?, cached);
            assert_eq!(ledger.replay.balance, 1);
            assert!(ledger.replay.active_service.is_some());
            assert!(ledger.replay.unresolved_service_execution.is_none());
            assert!(ledger.reconcile_service(&statement, CLOSE_AT).is_err());
            let committed = matches!(
                point,
                CommitPoint::AfterRename
                    | CommitPoint::AfterDirectorySync
                    | CommitPoint::BeforeReadback
                    | CommitPoint::AfterReadback
            );
            let actual = fs::read(directory.join(RECORD))?;
            if committed {
                assert_ne!(actual, before);
                let record = decrypt(&actual, &key[..], &scope, Limits::default())?;
                let reconstructed = replay(&record, &scope, Limits::default())?;
                assert!(reconstructed.active_service.is_none());
                assert_eq!(
                    reconstructed.unresolved_service_execution,
                    Some(quote.claims.proposal.job.job.clone())
                );
            } else {
                assert_eq!(actual, before);
            }
            drop(ledger);
            let opened = Ledger::open(&directory, &PRIVATE, &scope);
            if committed
                || matches!(
                    point,
                    CommitPoint::BeforeCommitGuard | CommitPoint::BeforeCreate
                )
            {
                let opened = opened?;
                assert_eq!(
                    opened.replay.unresolved_service_execution.is_some(),
                    committed
                );
                assert_eq!(opened.replay.active_service.is_some(), !committed);
            } else {
                assert!(
                    opened.is_err(),
                    "Interrupted temporary must stay preserved at {point:?}"
                );
            }
        }
        let (_temp, mut ledger, _quote, statement) = prepared()?;
        let result = ledger.guarded_service_mutation(|ledger| {
            ledger.append_checked(entry(&statement), &mut |point| {
                if point == CommitPoint::BeforeRename {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Synthetic OS boundary denial",
                    )
                    .into());
                }
                Ok(())
            })
        });
        let error = result.unwrap_err();
        assert!(error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)));
        assert!(ledger.failed);
        Ok(())
    }
    #[test]
    fn stale_expected_old_temp_inode_and_readback_faults_never_return_close() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        for fault in 0..3 {
            let (temp, mut ledger, _quote, statement) = prepared()?;
            let directory = ledger.directory.clone();
            let path = directory.join(RECORD);
            let before = fs::read(&path)?;
            let mut restore = None;
            let mut temporary_path = None;
            let result = ledger.guarded_service_mutation(|ledger| {
                ledger.append_checked(entry(&statement), &mut |point| {
                    match (fault, point) {
                        (0, CommitPoint::BeforeCommitGuard) => {
                            corrupt(&path)?;
                        }
                        (1, CommitPoint::BeforeRename) => {
                            let original = temporary(&directory)?;
                            let bytes = fs::read(&original)?;
                            let saved = temp.path().join("original held temp");
                            fs::rename(&original, &saved)?;
                            fs::write(&original, bytes)?;
                            fs::set_permissions(&original, fs::Permissions::from_mode(0o600))?;
                            temporary_path = Some((original, saved));
                        }
                        (2, CommitPoint::BeforeReadback) => {
                            restore = Some(fs::read(&path)?);
                            corrupt(&path)?;
                        }
                        _ => (),
                    }
                    Ok(())
                })
            });
            assert!(result.is_err(), "fault{fault}");
            assert!(ledger.failed);
            if let Some((original, saved)) = temporary_path {
                fs::remove_file(&original)?;
                fs::rename(saved, original)?;
            }
            let restored = restore.as_ref().unwrap_or(&before);
            fs::write(&path, restored)?;
            assert!(ledger.reconcile_service(&statement, CLOSE_AT).is_err());
            assert_eq!(fs::read(&path)?, *restored);
            let directory = ledger.directory.clone();
            let scope = ledger.record.scope.clone();
            drop(ledger);
            if fault == 2 {
                assert!(Ledger::open(&directory, &PRIVATE, &scope)?
                    .replay
                    .unresolved_service_execution
                    .is_some());
            }
        }
        Ok(())
    }
    #[test]
    fn authenticated_malformed_uncertain_objects_and_unknown_fields_fail_open() -> Result<()> {
        let (_temp, mut ledger, _quote, statement) = prepared()?;
        ledger.reconcile_service(&statement, CLOSE_AT)?;
        let directory = ledger.directory.clone();
        let scope = ledger.record.scope.clone();
        let key = ledger.key.clone();
        let valid = serde_json::to_value(&ledger.record)?;
        drop(ledger);
        for fault in 0..9 {
            let mut bad = valid.clone();
            let last = bad["entries"].as_array_mut().unwrap().last_mut().unwrap();
            match fault {
                0 => last["statement"] = serde_json::Value::Null,
                1 => last["statement"] = serde_json::json!([]),
                2 => last["statement"]["claims"] = serde_json::json!([]),
                3 => last["statement"]["unknown"] = serde_json::json!(true),
                4 => last["statement"]["claims"]["unknown"] = serde_json::json!(true),
                5 => {
                    last["statement"]["claims"]
                        .as_object_mut()
                        .unwrap()
                        .remove("valid_until_ms");
                }
                6 => last["statement"]["claims"]["version"] = serde_json::json!(2),
                7 => last["kind"] = serde_json::json!("service_unsigned_release"),
                8 => last["statement"]["signature"] = serde_json::json!("malformed"),
                _ => unreachable!(),
            }
            let bytes = authenticate_json(&bad, &key[..], &scope)?;
            fs::write(directory.join(RECORD), &bytes)?;
            assert!(
                Ledger::open(&directory, &PRIVATE, &scope).is_err(),
                "authenticatedwire{fault}"
            );
            assert_eq!(fs::read(directory.join(RECORD))?, bytes);
        }
        let raw = serde_json::to_string(&valid)?;
        let needle = format!("\"issued_at_ms\":{CLOSE_AT}");
        assert_eq!(raw.matches(&needle).count(), 1);
        let duplicate = raw.replacen(&needle, &format!("{needle},{needle}"), 1);
        let bytes = authenticate_bytes(duplicate.as_bytes(), &key[..], &scope)?;
        fs::write(directory.join(RECORD), &bytes)?;
        assert!(Ledger::open(&directory, &PRIVATE, &scope).is_err());
        assert_eq!(fs::read(directory.join(RECORD))?, bytes);
        Ok(())
    }
    #[test]
    fn authenticated_redundant_or_cross_kind_terminal_history_is_rejected() -> Result<()> {
        let (_temp, mut ledger, quote, statement) = prepared()?;
        let prior = ledger.record.clone();
        let normal = normal_for(&ledger, &quote, AT, AT + 2, resources(1500))?;
        ledger.reconcile_service(&statement, CLOSE_AT)?;
        let valid = ledger.record.clone();
        let directory = ledger.directory.clone();
        let scope = ledger.record.scope.clone();
        let key = ledger.key.clone();
        let mut cases = Vec::new();
        let mut repeated = valid.clone();
        repeated.entries.push(entry(&statement));
        cases.push(repeated);
        let mut crossed = valid.clone();
        crossed.entries.push(Entry::ServiceSettle {
            at_ms: CLOSE_AT,
            statement: Box::new(normal.clone()),
        });
        cases.push(crossed);
        let mut other_order = prior.clone();
        other_order.entries.push(Entry::ServiceSettle {
            at_ms: AT + 2,
            statement: Box::new(normal),
        });
        other_order.entries.push(entry(&statement));
        cases.push(other_order);
        let mut before_reserve = valid.clone();
        before_reserve.entries.swap(1, 2);
        cases.push(before_reserve);
        let mut wrong_acceptance = valid.clone();
        if let Entry::ServiceUncertainClose { at_ms, .. } =
            wrong_acceptance.entries.last_mut().unwrap()
        {
            *at_ms = CLOSE_AT + 1001;
        }
        cases.push(wrong_acceptance);
        // A new policy-valid reserve is explicitly after the signed execution blocker.
        let mut proposal = quote.claims.proposal.clone();
        proposal.job.job = digest("forbidden later authentic record");
        proposal.expires_at_ms = CLOSE_AT + 1000;
        let context = ServiceContext::new(&scope, ledger.service_policy.as_ref().unwrap())?;
        let maximum_turns = computed_service_hold(
            ledger.service_policy.as_ref().unwrap(),
            &proposal,
            ledger.replay.service_accounting.weighted(proposal.job.kind),
        )?;
        let next_quote = ServiceQuote::prepare(
            ServiceQuoteClaims {
                version: 1,
                account_scope: scope.id()?,
                service_policy: ledger.service_policy.as_ref().unwrap().id().clone(),
                job_binding: proposal.job.id()?,
                proposal,
                maximum_turns,
                window_start_ms: scope.policy.window_start(CLOSE_AT)?,
                quoted_at_ms: CLOSE_AT,
                ledger_fingerprint: ledger.fingerprint.clone(),
                retained_revision: ledger.replay.logical_revision.clone().unwrap(),
            },
            &context,
        )?;
        let mut novel = valid.clone();
        novel.entries.push(Entry::ServiceReserve {
            at_ms: CLOSE_AT,
            reservation: reservation_id(&next_quote)?,
            consent: consent(&next_quote),
            quote: Box::new(next_quote),
        });
        cases.push(novel);
        drop(ledger);
        for (index, record) in cases.iter().enumerate() {
            let bytes = encrypt(record, &key[..], Limits::default())?;
            fs::write(directory.join(RECORD), &bytes)?;
            assert!(
                Ledger::open(&directory, &PRIVATE, &scope).is_err(),
                "history{index}"
            );
            assert_eq!(fs::read(directory.join(RECORD))?, bytes);
        }
        Ok(())
    }
    #[test]
    fn genuine_ceiling_uses_original_per_kind_wide_fraction_and_combined_fairness() -> Result<()> {
        for nocharge in [false, true] {
            let (_temp, mut ledger, first) = fixture_with(|claims, proposal| {
                if nocharge {
                    claims.tariffs[0].outcomes.uncertain_closed = ChargeBasis::NoCharge;
                }
                proposal.maximum_resources = resources(750);
            })?;
            ledger.reserve_service(&first, &consent(&first), AT)?;
            let normal = normal_for(&ledger, &first, AT, AT + 1, resources(750))?;
            ledger.settle_service(&normal, AT + 1)?;
            let mut proposal = first.claims.proposal.clone();
            proposal.job.job = digest("genuine next250");
            proposal.maximum_resources = resources(250);
            proposal.expires_at_ms = AT + 1002;
            let next = ledger.quote_service_reservation(&proposal, AT + 2)?;
            assert_eq!(next.claims.maximum_turns, 0);
            ledger.reserve_service(&next, &consent(&next), AT + 2)?;
            let close_at = CLOSE_AT + 2;
            let signed = close_for(&ledger, &next, AT + 2, close_at)?;
            ledger.reconcile_service(&signed, close_at)?;
            assert_eq!(
                ledger
                    .replay
                    .service_accounting
                    .weighted(ServiceKind::CitedSearch),
                if nocharge { 750 } else { 1000 }
            );
            assert_eq!(ledger.replay.service_accounting.resources, resources(1000));
            assert_eq!(ledger.replay.service_accounting.charged_turns, 1);
            assert_eq!(ledger.replay.service_window_jobs, 2);
            let record = ledger.record.clone();
            let scope = ledger.record.scope.clone();
            let reconstructed = replay(&record, &scope, Limits::default())?;
            assert_eq!(
                reconstructed.service_accounting,
                ledger.replay.service_accounting
            );
        }
        let (_temp, mut ledger, quote) = fixture_with(|claims, proposal| {
            claims.tariffs[0].weights.elapsed_micros = MAX_VALUE;
            claims.tariffs[0].weighted_resource_time_per_turn = MAX_VALUE;
            claims.tariffs[0].max_resources = resources(3000);
            claims.tariffs[0].max_turns_per_job = 4000;
            proposal.maximum_resources = resources(3000);
        })?;
        ledger.reserve_service(&quote, &consent(&quote), AT)?;
        let normal = normal_for(&ledger, &quote, AT, AT + 3, resources(3000))?;
        ledger.settle_service(&normal, AT + 3)?;
        let w = 3000u128 * u128::from(MAX_VALUE);
        assert!(w > u128::from(u64::MAX));
        assert_eq!(
            ledger
                .replay
                .service_accounting
                .weighted(ServiceKind::CitedSearch),
            w
        );
        ledger.accept(
            &credit(&ledger, "next wide explicit credit", 3000, AT + 4)?,
            AT + 4,
        )?;
        let mut proposal = quote.claims.proposal.clone();
        proposal.job.job = digest("second wide retained fraction");
        proposal.expires_at_ms = AT + 1004;
        let next = ledger.quote_service_reservation(&proposal, AT + 4)?;
        assert_eq!(next.claims.maximum_turns, 3000);
        ledger.reserve_service(&next, &consent(&next), AT + 4)?;
        let signed = close_for(&ledger, &next, AT + 4, CLOSE_AT + 4)?;
        ledger.reconcile_service(&signed, CLOSE_AT + 4)?;
        assert_eq!(
            ledger
                .replay
                .service_accounting
                .weighted(ServiceKind::CitedSearch),
            w * 2
        );
        assert_eq!(ledger.replay.service_accounting.charged_turns, 6000);
        assert_eq!(ledger.replay.service_accounting.resources, resources(6000));
        let rebuilt = replay(&ledger.record, &ledger.record.scope, Limits::default())?;
        assert_eq!(rebuilt.service_accounting, ledger.replay.service_accounting);
        // Two tariffs contribute to the same resource/turn totals before uncertain closure.
        let (_temp, mut ledger, first) = fixture_with(|claims, proposal| {
            let mut other = claims.tariffs[0].clone();
            other.kind = ServiceKind::VocabularyTrain;
            claims.tariffs.push(other);
            proposal.maximum_resources = resources(750);
        })?;
        ledger.reserve_service(&first, &consent(&first), AT)?;
        let normal = normal_for(&ledger, &first, AT, AT + 1, resources(750))?;
        ledger.settle_service(&normal, AT + 1)?;
        ledger.accept(
            &credit(&ledger, "combined kinds credit", 3, AT + 2)?,
            AT + 2,
        )?;
        let mut other = first.claims.proposal.clone();
        other.job.job = digest("second kind");
        other.job.kind = ServiceKind::VocabularyTrain;
        other.maximum_resources = resources(2000);
        other.expires_at_ms = AT + 1002;
        let q = ledger.quote_service_reservation(&other, AT + 2)?;
        ledger.reserve_service(&q, &consent(&q), AT + 2)?;
        let normal = normal_for(&ledger, &q, AT + 2, AT + 4, resources(2000))?;
        ledger.settle_service(&normal, AT + 4)?;
        let mut last = first.claims.proposal.clone();
        last.job.job = digest("final first kind ceiling");
        last.maximum_resources = resources(250);
        last.expires_at_ms = AT + 1005;
        let q = ledger.quote_service_reservation(&last, AT + 5)?;
        ledger.reserve_service(&q, &consent(&q), AT + 5)?;
        let signed = close_for(&ledger, &q, AT + 5, CLOSE_AT + 5)?;
        ledger.reconcile_service(&signed, CLOSE_AT + 5)?;
        assert_eq!(
            ledger
                .replay
                .service_accounting
                .weighted(ServiceKind::CitedSearch),
            1000
        );
        assert_eq!(
            ledger
                .replay
                .service_accounting
                .weighted(ServiceKind::VocabularyTrain),
            2000
        );
        assert_eq!(ledger.replay.service_accounting.charged_turns, 3);
        assert_eq!(ledger.replay.service_accounting.resources, resources(3000));
        assert_eq!(ledger.replay.service_window_jobs, 3);
        // Explicit component weights and ceilings exercise all four resource sums.
        for nocharge in [false, true] {
            let (_temp, mut ledger, q) = fixture_with(|claims, proposal| {
                let all = ServiceResourceTime {
                    elapsed_micros: 1500,
                    cpu_micros: 1000,
                    ram_mib_micros: 500,
                    transferred_bytes: 250,
                };
                proposal.maximum_resources = all.clone();
                claims.tariffs[0].weights = ServiceResourceTime {
                    elapsed_micros: 1,
                    cpu_micros: 1,
                    ram_mib_micros: 1,
                    transferred_bytes: 1,
                };
                claims.tariffs[0].max_resources = ServiceResourceTime {
                    elapsed_micros: 100_000,
                    cpu_micros: 100_000,
                    ram_mib_micros: 100_000,
                    transferred_bytes: 100_000,
                };
                claims.fairness.max_consumed_resources = ServiceResourceTime {
                    elapsed_micros: 1_000_000,
                    cpu_micros: 1_000_000,
                    ram_mib_micros: 1_000_000,
                    transferred_bytes: 1_000_000,
                };
                if nocharge {
                    claims.tariffs[0].outcomes.uncertain_closed = ChargeBasis::NoCharge;
                }
            })?;
            ledger.reserve_service(&q, &consent(&q), AT)?;
            let signed = close_for(&ledger, &q, AT, CLOSE_AT)?;
            ledger.reconcile_service(&signed, CLOSE_AT)?;
            assert_eq!(
                ledger.replay.service_accounting.resources,
                q.claims.proposal.maximum_resources
            );
            assert_eq!(
                ledger
                    .replay
                    .service_accounting
                    .weighted(ServiceKind::CitedSearch),
                if nocharge { 0 } else { 3250 }
            );
            assert_eq!(
                ledger.replay.service_accounting.charged_turns,
                if nocharge { 0 } else { 4 }
            );
        }
        Ok(())
    }
    #[test]
    fn old_window_uncertainty_keeps_current_accounting_and_credit_unchanged() -> Result<()> {
        for nocharge in [false, true] {
            let (_temp, mut ledger, initial) = fixture_with(|claims, _| {
                if nocharge {
                    claims.tariffs[0].outcomes.uncertain_closed = ChargeBasis::NoCharge;
                }
            })?;
            let end = ledger.record.scope.policy.window_end(AT)?;
            let admitted = end - 2;
            ledger.accept(
                &credit(&ledger, "late old window credit", 3, admitted)?,
                admitted,
            )?;
            let mut proposal = initial.claims.proposal.clone();
            proposal.expires_at_ms = end;
            let q = ledger.quote_service_reservation(&proposal, admitted)?;
            ledger.reserve_service(&q, &consent(&q), admitted)?;
            ledger.accept(
                &credit(&ledger, "new window independent credit", 7, end)?,
                end,
            )?;
            let manual = digest("new window ordinary spend");
            ledger.spend(&manual, 2, end)?;
            let before = positions(&ledger);
            let at = end + 60_001;
            let statement = close_for(&ledger, &q, admitted, at)?;
            ledger.reconcile_service(&statement, at)?;
            assert_eq!(positions(&ledger), before);
            assert_eq!(
                ledger.replay.unresolved_service_execution,
                Some(q.claims.proposal.job.job.clone())
            );
            let audit = ledger
                .replay
                .service_jobs
                .values()
                .find(|r| r.reservation == reservation_id(&q).unwrap())
                .unwrap()
                .terminal
                .as_ref()
                .and_then(ServiceTerminal::uncertain)
                .unwrap()
                .audit
                .clone();
            assert_eq!(audit.refunded_turns, 0);
            assert_eq!(audit.expired_unused_turns, if nocharge { 2 } else { 0 });
            let directory = ledger.directory.clone();
            let scope = ledger.record.scope.clone();
            drop(ledger);
            let mut opened = Ledger::open(&directory, &PRIVATE, &scope)?;
            assert_eq!(positions(&opened), before);
            assert_eq!(
                opened.reconcile_service(&statement, at + 1001)?,
                UncertainCloseOutcome::Duplicate { audit }
            );
            assert_eq!(positions(&opened), before);
        }
        Ok(())
    }
    #[test]
    fn canonical_close_bound_and_lowered_limits_preserve_prior_terminal_reservation() -> Result<()>
    {
        let (_temp, mut ledger, q, statement) = prepared()?;
        assert!(statement.canonical_bytes()?.len() <= crate::peer_service_job::MAX_ENVELOPE_BYTES);
        let actual = serde_json::to_vec(&entry(&statement))?;
        assert!((actual.len() as u64) <= terminal_entry_allowance()?);
        assert_eq!(terminal_entry_allowance()?, 4168);
        let maximum_entry = Entry::ServiceUncertainClose {
            at_ms: MAX_VALUE,
            statement: Box::new(statement.clone()),
        };
        assert!(serde_json::to_vec(&maximum_entry)?.len() <= 4168);
        let current = fs::read(ledger.directory.join(RECORD))?.len() as u64;
        let required = current + 1 + terminal_entry_allowance()?;
        let before = fs::read(ledger.directory.join(RECORD))?;
        assert!(ledger.set_write_byte_limit(required - 1).is_err());
        assert!(!ledger.failed);
        ledger.set_write_byte_limit(required)?;
        assert_eq!(fs::read(ledger.directory.join(RECORD))?, before);
        let mut lower = ledger.limits;
        lower.max_bytes = required - 1;
        assert!(replay(&ledger.record, &ledger.record.scope, lower).is_err());
        let mut count = ledger.limits;
        count.max_entries = ledger.record.entries.len();
        assert!(replay(&ledger.record, &ledger.record.scope, count).is_err());
        ledger.reconcile_service(&statement, CLOSE_AT)?;
        assert!(ledger.replay.active_service.is_none());
        assert_eq!(
            ledger.replay.unresolved_service_execution,
            Some(q.claims.proposal.job.job.clone())
        );
        let cipher = fs::read(ledger.directory.join(RECORD))?;
        assert_eq!(cipher.len(), serde_json::to_vec(&ledger.record)?.len() + 44);
        ledger.set_write_byte_limit(cipher.len() as u64)?;
        assert!(replay(
            &ledger.record,
            &ledger.record.scope,
            Limits::new(cipher.len() as u64, ledger.record.entries.len())?
        )
        .is_ok());
        // Genuine independently checked context with every numeric wire field16digits.
        let (_temp, mut widest, initial) = fixture()?;
        let admitted = MAX_VALUE - 2 * 4 * DAY_MS;
        widest.accept(
            &credit(&widest, "last complete window credit", 3, admitted)?,
            admitted,
        )?;
        let mut proposal = initial.claims.proposal.clone();
        proposal.job.job = digest("widest valid close");
        proposal.expires_at_ms = admitted + 1000;
        let quote = widest.quote_service_reservation(&proposal, admitted)?;
        widest.reserve_service(&quote, &consent(&quote), admitted)?;
        let context = ServiceContext::new(
            &widest.record.scope,
            widest.service_policy.as_ref().unwrap(),
        )?;
        let checked = quote.check(&context, &quote.quote_id, admitted)?;
        let terminal = TerminalContext::new(&context, &checked, &reservation_id(&quote)?)?;
        let latest_service_timestamp = MAX_VALUE - 4 * DAY_MS;
        let signed = SignedUncertainClose::issue(
            UncertainCloseClaims {
                version: 1,
                account_scope: quote.claims.account_scope.clone(),
                service_policy: quote.claims.service_policy.clone(),
                reservation: reservation_id(&quote)?,
                job_binding: quote.claims.job_binding.clone(),
                original_window_start_ms: quote.claims.window_start_ms,
                issued_at_ms: latest_service_timestamp - 1,
                valid_until_ms: latest_service_timestamp,
                issuer: widest.record.scope.issuer.clone(),
            },
            &terminal,
            &SigningKey::from_slice(&[61; 32])?,
        )?;
        assert_eq!(signed.claims.original_window_start_ms.to_string().len(), 16);
        let wire = Entry::ServiceUncertainClose {
            at_ms: latest_service_timestamp,
            statement: Box::new(signed.clone()),
        };
        assert!(serde_json::to_vec(&wire)?.len() as u64 <= terminal_entry_allowance()?);
        let mut unsafe_time = signed.clone();
        unsafe_time.claims.issued_at_ms = MAX_VALUE - 1;
        unsafe_time.claims.valid_until_ms = MAX_VALUE;
        assert!(unsafe_time.canonical_bytes().is_err());
        widest.reconcile_service(&signed, latest_service_timestamp)?;
        assert!(widest.replay.unresolved_service_execution.is_some());
        Ok(())
    }
    #[test]
    fn semantic_denial_postguards_and_uncertain_execution_block_never_revive() -> Result<()> {
        let (_temp, mut ledger, quote, statement) = prepared()?;
        let path = ledger.directory.join(RECORD);
        let valid = fs::read(&path)?;
        let mut conflicting = statement.clone();
        conflicting.claims.reservation = digest("semantic unknown reservation");
        assert!(ledger.reconcile_service(&conflicting, CLOSE_AT).is_err());
        assert!(!ledger.failed);
        let result: Result<()> = ledger.guarded_service_mutation(|_| {
            corrupt(&path)?;
            anyhow::bail!("semantic denial after external substitution")
        });
        assert!(result.is_err());
        assert!(ledger.failed);
        fs::write(&path, &valid)?;
        assert!(ledger.reconcile_service(&statement, CLOSE_AT).is_err());
        let directory = ledger.directory.clone();
        let scope = ledger.record.scope.clone();
        drop(ledger);
        let mut ledger = Ledger::open(&directory, &PRIVATE, &scope)?;
        ledger.reconcile_service(&statement, CLOSE_AT)?;
        let at = scope.policy.window_end(CLOSE_AT)?;
        ledger.accept(
            &credit(&ledger, "cleanup is not a balance credit", 3, at)?,
            at,
        )?;
        assert!(ledger.replay.active_service.is_none());
        assert_eq!(
            ledger.replay.unresolved_service_execution,
            Some(quote.claims.proposal.job.job.clone())
        );
        assert!(ledger
            .quote_service_reservation(&quote.claims.proposal, at)
            .is_err());
        assert_eq!(
            ledger.reserve_service(&quote, &consent(&quote), at)?,
            ReserveOutcome::Duplicate {
                reservation: reservation_id(&quote)?
            }
        );
        let exact = fs::read(directory.join(RECORD))?;
        assert!(matches!(
            ledger.reconcile_service(&statement, at)?,
            UncertainCloseOutcome::Duplicate { .. }
        ));
        assert_eq!(fs::read(directory.join(RECORD))?, exact);
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod charis_approval_history_tests {
    use super::*;

    fn approved_fixture() -> Result<(tempfile::TempDir, Ledger, SignedCharisGrant)> {
        let temporary = tempfile::tempdir()?;
        let issuer = SigningKey::from_slice(&[88; 32])?;
        let mut policy = Policy::new(7, 3)?;
        policy.charis_approval = Some(CharisApproval {
            eligibility_policy: Digest::hash(b"explicit synthetic history eligibility rules"),
        });
        let scope = Scope {
            room: "synthetic_charis_history_room".into(),
            member: PublicKey::from_signing_key(&SigningKey::from_slice(&[89; 32])?),
            issuer: PublicKey::from_signing_key(&issuer),
            policy,
        };
        let grant = SignedCharisGrant::issue(
            CharisGrantClaims {
                version: 1,
                account_scope: scope.id()?,
                eligibility_policy: scope
                    .policy
                    .charis_approval
                    .as_ref()
                    .unwrap()
                    .eligibility_policy
                    .clone(),
                eligibility_decision: Digest::hash(b"actual synthetic issuer reviewed eligibility"),
                window_start_ms: 0,
                issued_at_ms: 1000,
                expires_at_ms: 2000,
            },
            &scope,
            &issuer,
        )?;
        let ledger = Ledger::create(&temporary.path().join("account"), &[0x89; 32], &scope)?;
        Ok((temporary, ledger, grant))
    }

    #[test]
    fn authenticated_approved_charis_history_rejects_unsigned_repeated_stale_and_forged_grants(
    ) -> Result<()> {
        for case in 0..4 {
            let (_temporary, ledger, grant) = approved_fixture()?;
            let mut record = ledger.record.clone();
            match case {
                0 => record.entries.push(Entry::Charis { at_ms: 1000 }),
                1 => {
                    record.entries.push(Entry::ApprovedCharis {
                        at_ms: 1000,
                        grant: Box::new(grant.clone()),
                    });
                    record.entries.push(Entry::ApprovedCharis {
                        at_ms: 1001,
                        grant: Box::new(grant),
                    });
                }
                2 => record.entries.push(Entry::ApprovedCharis {
                    at_ms: 2000,
                    grant: Box::new(grant),
                }),
                _ => {
                    let mut forged = grant;
                    forged.claims.eligibility_decision =
                        Digest::hash(b"forged after actual issuer signature");
                    record.entries.push(Entry::ApprovedCharis {
                        at_ms: 1000,
                        grant: Box::new(forged),
                    });
                }
            }
            let encrypted = encrypt(&record, &ledger.key[..], ledger.limits)?;
            let directory = ledger.directory.clone();
            let scope = ledger.record.scope.clone();
            drop(ledger);
            fs::write(directory.join(RECORD), &encrypted)?;
            assert!(Ledger::open(&directory, &[0x89; 32], &scope).is_err());
            assert_eq!(fs::read(directory.join(RECORD))?, encrypted);
        }
        Ok(())
    }

    #[test]
    fn authenticated_approved_charis_nested_wire_rejects_unknown_duplicate_and_array_objects(
    ) -> Result<()> {
        for case in 0..3 {
            let (_temporary, ledger, grant) = approved_fixture()?;
            let mut record = ledger.record.clone();
            record.entries.push(Entry::ApprovedCharis {
                at_ms: 1000,
                grant: Box::new(grant),
            });
            let mut plain = serde_json::to_string(&record)?;
            match case {
                0 => plain = plain.replacen("\"claims\":{", "\"claims\":{\"unknown\":1,", 1),
                1 => {
                    plain = plain.replacen(
                        "\"eligibility_decision\":",
                        "\"version\":1,\"eligibility_decision\":",
                        1,
                    )
                }
                _ => {
                    let mut value: serde_json::Value = serde_json::from_str(&plain)?;
                    value["entries"][0]["grant"]["claims"] = serde_json::json!([]);
                    plain = serde_json::to_string(&value)?;
                }
            }
            let cipher = Aes256Gcm::new_from_slice(&ledger.key[..])?;
            let mut nonce = [0_u8; 12];
            getrandom::fill(&mut nonce).expect("OS randomness unavailable");
            let mut encrypted = MAGIC.to_vec();
            encrypted.extend_from_slice(&nonce);
            encrypted.extend(
                cipher
                    .encrypt(
                        &Nonce::from(nonce),
                        Payload {
                            msg: plain.as_bytes(),
                            aad: ledger.record.scope.id()?.as_str().as_bytes(),
                        },
                    )
                    .map_err(|_| anyhow::anyhow!("Synthetic Charis history encryption failed"))?,
            );
            let directory = ledger.directory.clone();
            let scope = ledger.record.scope.clone();
            drop(ledger);
            fs::write(directory.join(RECORD), &encrypted)?;
            assert!(Ledger::open(&directory, &[0x89; 32], &scope).is_err());
            assert_eq!(fs::read(directory.join(RECORD))?, encrypted);
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
#[path = "peer_turns/ordinary_guard_tests.rs"]
mod ordinary_guard_tests;
