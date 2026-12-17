//! Bounded signed declarations for one independently selected account/worker.
//! These wire objects are not dispatch permission. A fresh SharedAccountOwner
//! must durably authorize, read back and consume an exact single-use claim.
use super::*;

const AUTHORIZE_DOMAIN: &str = "kairos-witnessed-service-worker-authorization-v1";
const RECEIPT_DOMAIN: &str = "kairos-witnessed-service-worker-receipt-v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerAuthorizationClaims {
    pub version: u8,
    pub account_scope: Digest,
    pub service_policy: Digest,
    pub reservation: Digest,
    pub quote_id: Digest,
    pub job_binding: Digest,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub selected: AccountWitnessSelection,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub member_consent: SignedAccountServiceConsent,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}
impl WorkerAuthorizationClaims {
    fn shape(&self) -> Result<()> {
        ensure!(
            self.version == 1
                && self.account_scope == self.selected.pins.account_scope
                && self.account_scope == self.member_consent.claims.account_scope
                && self.selected.pins == self.member_consent.claims.selected.pins
                && self.selected.head.entries > self.member_consent.claims.selected.head.entries
                && self.selected.head.entries < MAX_ENTRIES as u64,
            "Worker authorization requires an exact post-reservation witness identity"
        );
        time(self.issued_at_ms)?;
        time(self.expires_at_ms)?;
        ensure!(
            self.member_consent.claims.issued_at_ms <= self.issued_at_ms
                && self.issued_at_ms < self.expires_at_ms
                && self.expires_at_ms <= self.member_consent.claims.expires_at_ms,
            "Worker authorization exceeds member-consented lifetime"
        );
        self.member_consent.canonical_bytes()?;
        Ok(())
    }
    fn check(&self, scope: &Scope, quote: &ServiceQuote, at_ms: u64) -> Result<()> {
        self.shape()?;
        scope.validate()?;
        quote.canonical_bytes()?;
        time(at_ms)?;
        ensure!(self.account_scope == scope.id()? && self.service_policy == quote.claims.service_policy
            && scope.policy.service.as_ref().is_some_and(|pin| pin.policy_id == self.service_policy)
            && self.quote_id == quote.quote_id && self.job_binding == quote.claims.job_binding
            && self.reservation == reservation_id(quote)?,
            "Worker authorization differs from independently selected account, policy, quote or job");
        self.member_consent
            .verify(scope, &self.member_consent.claims.selected, quote, at_ms)?;
        ensure!(
            self.issued_at_ms <= at_ms && at_ms < self.expires_at_ms,
            "Worker authorization is outside its selected lifetime"
        );
        Ok(())
    }
}

/// The selected issuer signs a declaration. Signing alone does not consult an
/// account, reserve resources, establish witness freshness or start a worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedWorkerAuthorization {
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub claims: WorkerAuthorizationClaims,
    pub signature: Signature,
}
impl SignedWorkerAuthorization {
    pub fn sign_declaration(
        claims: WorkerAuthorizationClaims,
        scope: &Scope,
        quote: &ServiceQuote,
        issuer: &SigningKey,
    ) -> Result<Self> {
        claims.check(scope, quote, claims.issued_at_ms)?;
        ensure!(
            PublicKey::from_signing_key(issuer) == scope.issuer,
            "Worker authorization signer differs from selected issuer"
        );
        let signature: EcdsaSignature = issuer.sign(&canonical(AUTHORIZE_DOMAIN, &claims)?);
        let signature = signature.normalize_s();
        let value = Self {
            claims,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        value.canonical_bytes()?;
        Ok(value)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.shape()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_RECEIPT_BYTES,
            "Worker authorization exceeds four KiB"
        );
        Ok(bytes)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_RECEIPT_BYTES && bytes.first() == Some(&b'{'),
            "Worker authorization requires a bounded object"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical worker authorization"
        );
        Ok(value)
    }
    pub fn id(&self) -> Result<Digest> {
        self.canonical_bytes()?;
        Ok(Digest::hash(canonical(
            "kairos-witnessed-service-worker-authorization-id-v1",
            self,
        )?))
    }
    pub fn verify_declaration(
        &self,
        scope: &Scope,
        quote: &ServiceQuote,
        at_ms: u64,
    ) -> Result<()> {
        self.canonical_bytes()?;
        self.claims.check(scope, quote, at_ms)?;
        verify_signature(scope, AUTHORIZE_DOMAIN, &self.claims, &self.signature)
    }
}
fn verify_signature<T: Serialize>(
    scope: &Scope,
    domain: &str,
    claims: &T,
    signature: &Signature,
) -> Result<()> {
    let key = VerifyingKey::from_sec1_bytes(&hex::decode(scope.issuer.as_str())?)?;
    let signature = EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(signature.as_str())?)?;
    ensure!(
        signature.normalize_s() == signature,
        "Noncanonical worker signature"
    );
    key.verify(&canonical(domain, claims)?, &signature)
        .context("Invalid independently selected worker issuer signature")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerReceiptClaims {
    pub version: u8,
    pub account_scope: Digest,
    pub authorization: Digest,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub selected: AccountWitnessSelection,
    pub issued_at_ms: u64,
}
impl WorkerReceiptClaims {
    fn shape(&self) -> Result<()> {
        time(self.issued_at_ms)?;
        ensure!(
            self.version == 1
                && self.selected.pins.account_scope == self.account_scope
                && self.selected.head.entries <= MAX_ENTRIES as u64,
            "Invalid exact worker receipt scope or retained head"
        );
        Ok(())
    }
}
/// Authenticated wire/audit declaration, not a reusable worker capability.
/// A worker must independently select a fresh actual account and consume its
/// durable single-use authorization before fixed-task execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedWorkerReceipt {
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub claims: WorkerReceiptClaims,
    pub signature: Signature,
}
impl SignedWorkerReceipt {
    pub fn sign_declaration(
        claims: WorkerReceiptClaims,
        scope: &Scope,
        issuer: &SigningKey,
    ) -> Result<Self> {
        claims.shape()?;
        ensure!(
            scope.id()? == claims.account_scope
                && PublicKey::from_signing_key(issuer) == scope.issuer,
            "Worker receipt signer or account differs from independently selected issuer"
        );
        let signature: EcdsaSignature = issuer.sign(&canonical(RECEIPT_DOMAIN, &claims)?);
        let signature = signature.normalize_s();
        let value = Self {
            claims,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        value.canonical_bytes()?;
        Ok(value)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.shape()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_RECEIPT_BYTES,
            "Worker receipt exceeds four KiB"
        );
        Ok(bytes)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_RECEIPT_BYTES && bytes.first() == Some(&b'{'),
            "Worker receipt requires a bounded object"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical worker receipt"
        );
        Ok(value)
    }
    pub fn verify_declaration(&self, scope: &Scope) -> Result<()> {
        self.canonical_bytes()?;
        ensure!(
            self.claims.account_scope == scope.id()?,
            "Worker receipt differs from selected account"
        );
        verify_signature(scope, RECEIPT_DOMAIN, &self.claims, &self.signature)
    }
}

/// Duplicate authorization returns only retained audit identity; it cannot renew
/// a receipt or release an execution claim after a crash or signing failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerAuthorizationOutcome {
    Issued { receipt: Box<SignedWorkerReceipt> },
    Duplicate { authorization: Digest },
}
/// Private, single-use SDK permission returned only after real durable claim
/// readback. No serialization, Clone, public fields or public constructor.
pub(crate) struct WorkerExecutionPermit {
    pub(super) binding: crate::peer_service_job::JobBinding,
    pub(super) account_scope: Digest,
    pub(super) reservation: Digest,
}

impl WorkerExecutionPermit {
    pub(crate) fn binding(&self) -> &crate::peer_service_job::JobBinding {
        &self.binding
    }
    pub(crate) fn account_scope(&self) -> &Digest {
        &self.account_scope
    }
    pub(crate) fn reservation(&self) -> &Digest {
        &self.reservation
    }
}
