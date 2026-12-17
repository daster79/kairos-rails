//! Public decision for an independently managed issuer's explicit review.
//! These claims are declarations, not imported measurements or worker authority.
//! The recipient must check the signature against its original current supervisor
//! and actual retained account before preparing time claims or importing credit.
use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewedUsefulSharingDecision {
    #[serde(deserialize_with = "object")]
    pub scope: Scope,
    #[serde(deserialize_with = "object")]
    pub claims: UsefulAcceptanceClaims,
}
impl ReviewedUsefulSharingDecision {
    /// Only public account identity, explicit duration policy and claims. No
    /// observation, resource counter, balance, amount, private key or carry input.
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_ACCEPTANCE_BYTES && bytes.first() == Some(&b'{'),
            "Reviewed sharing decision requires a bounded canonical object"
        );
        let shape: serde_json::Value = serde_json::from_slice(bytes)?;
        ensure!(
            shape["scope"]["policy"].is_object(),
            "Reviewed sharing scope policy requires an object"
        );
        // Decode original bytes; the shape check cannot erase duplicate fields.
        let decision: Self = serde_json::from_slice(bytes)?;
        ensure!(
            decision.canonical_bytes()? == bytes,
            "Noncanonical reviewed sharing decision bytes"
        );
        Ok(decision)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        bounded(self)
    }
    pub fn validate(&self) -> Result<()> {
        self.scope.validate()?;
        self.claims.validate_shape()?;
        ensure!(
            self.scope.member != self.scope.issuer
                && self.claims.account_scope == self.scope.id()?,
            "Reviewed sharing requires the exact independently selected account and distinct issuer"
        );
        let rates = self
            .scope
            .policy
            .earning
            .as_ref()
            .context("Reviewed sharing requires explicit creator earning rates")?;
        ensure!(
            rates.weights.sharing_ms > 0
                && rates.weights.cpu_ms == 0
                && rates.weights.ram_mib_ms == 0
                && rates.weights.storage_mib_ms == 0
                && rates.weights.served_bytes == 0,
            "Reviewed sharing requires a duration-only earning policy"
        );
        let duration =
            self.claims.eligible_interval.end_ms - self.claims.eligible_interval.start_ms;
        self.claims.eligible_interval.validate(
            self.scope.policy.window_start(self.claims.issued_at_ms)?,
            self.scope.policy.window_end(self.claims.issued_at_ms)?,
            self.claims.issued_at_ms,
            duration,
        )?;
        ensure!(
            duration <= rates.max_resources.sharing_ms,
            "Reviewed sharing duration exceeds the selected per-receipt resource cap"
        );
        Ok(())
    }
}

impl SignedUsefulAcceptance {
    /// Explicit issuer attestation of reviewed public claims. Unlike `issue`,
    /// this action does not possess or verify the original parent's observation.
    /// A signed lie cannot bypass the recipient's current observation, duration,
    /// result, account, sequence or carry checks. This is not a credit receipt.
    pub fn issue_reviewed(
        decision: &ReviewedUsefulSharingDecision,
        issuer: &SigningKey,
    ) -> Result<Self> {
        decision.canonical_bytes()?;
        ensure!(
            decision.scope.issuer == PublicKey::from_signing_key(issuer),
            "Reviewed sharing signing key differs from the independently selected issuer"
        );
        let signature: EcdsaSignature = issuer.sign(&signing_bytes(&decision.claims)?);
        let signature = signature.normalize_s();
        let acceptance = Self {
            claims: decision.claims.clone(),
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        acceptance.canonical_bytes()?;
        Ok(acceptance)
    }
}
