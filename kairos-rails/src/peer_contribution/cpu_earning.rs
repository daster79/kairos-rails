//! Exact private recorded CPU evidence + separate time receipt + selected pin.
//! This explicit issuer-signed import is not live worker or resource-truth proof.
use super::*;
use crate::peer_turns::{Receipt, MAX_RECEIPT_BYTES};

pub const MAX_CPU_EARNING_IMPORT_BYTES: usize =
    MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES + MAX_RECEIPT_BYTES + 1024;
const SIGNING_DOMAIN: &[u8] = b"kairos-recorded-cited-search-cpu-earning-import-v1\0";
const ID_DOMAIN: &[u8] = b"kairos-recorded-cited-search-cpu-earning-import-id-v1\0";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CpuEarningClaims {
    version: u8,
    selected_policy: Digest,
    #[serde(deserialize_with = "object")]
    evidence: SignedCitedSearchCpuEvidence,
    #[serde(deserialize_with = "object")]
    receipt: Receipt,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCitedSearchCpuEarningImport {
    #[serde(deserialize_with = "object")]
    claims: CpuEarningClaims,
    signature: Signature,
}
impl CpuEarningClaims {
    fn canonical_bytes(&self) -> Result<Vec<u8>> {
        ensure!(
            self.version == 1,
            "Unsupported recorded CPU earning import version"
        );
        self.evidence.canonical_bytes()?;
        Receipt::parse(&serde_json::to_vec(&self.receipt)?)?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_CPU_EARNING_IMPORT_BYTES,
            "CPU earning import exceeds byte bound"
        );
        Ok(bytes)
    }
    fn verify(&self, scope: &Scope, selected_policy: &Digest, at_ms: u64) -> Result<Digest> {
        self.canonical_bytes()?;
        ensure!(
            self.selected_policy == *selected_policy,
            "CPU earning policy differs from external selection"
        );
        ensure!(
            scope.policy.mixed.is_some() && scope.policy.rested.is_none(),
            "Recorded CPU import requires explicit mixed selection"
        );
        let evidence = self.evidence.verify(scope, selected_policy, at_ms)?;
        let id = self.receipt.verify(scope, at_ms)?;
        let rates = scope
            .policy
            .earning
            .as_ref()
            .context("CPU earning rates absent")?;
        let contribution = self
            .receipt
            .contribution
            .as_ref()
            .context("CPU earning requires a signed time receipt")?;
        ensure!(
            self.receipt.version == 2
                && self.receipt.job == *evidence.original_job()
                && self.receipt.approved_release == *evidence.approved_release()
                && self.receipt.issued_at_ms == evidence.issued_at_ms()
                && contribution.rates == rates.id()?
                && contribution.interval == *evidence.declared_interval()
                && contribution.resources == *evidence.declared_resources(),
            "CPU earning receipt differs from complete selected evidence"
        );
        Ok(id)
    }
}
impl SignedCitedSearchCpuEarningImport {
    /// Separate explicit issuer action; this signs no new receipt and credits
    /// nothing. Payload includes private requested documents/query/output.
    pub fn issue(
        evidence: SignedCitedSearchCpuEvidence,
        receipt: Receipt,
        scope: &Scope,
        selected_policy: &Digest,
        issuer: &SigningKey,
        at_ms: u64,
    ) -> Result<Self> {
        ensure!(
            scope.issuer == PublicKey::from_signing_key(issuer),
            "CPU import signer differs"
        );
        let claims = CpuEarningClaims {
            version: 1,
            selected_policy: selected_policy.clone(),
            evidence,
            receipt,
        };
        claims.verify(scope, selected_policy, at_ms)?;
        let mut value = Self {
            signature: claims.receipt.signature.clone(),
            claims,
        };
        // Existing canonical signature has the exact final encoded length;
        // enforce the complete envelope cap before the new signing operation.
        value.canonical_bytes()?;
        let mut bytes = SIGNING_DOMAIN.to_vec();
        bytes.extend(value.claims.canonical_bytes()?);
        let signed: EcdsaSignature = issuer.sign(&bytes);
        let signed = signed.normalize_s();
        value.signature = Signature::parse(URL_SAFE_NO_PAD.encode(signed.to_bytes()))?;
        value.canonical_bytes()?;
        Ok(value)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.canonical_bytes()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_CPU_EARNING_IMPORT_BYTES,
            "CPU earning import exceeds byte bound"
        );
        Ok(bytes)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_CPU_EARNING_IMPORT_BYTES && bytes.first() == Some(&b'{'),
            "CPU earning import requires bounded canonical object"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical CPU earning import"
        );
        Ok(value)
    }
    pub fn id(&self) -> Result<Digest> {
        let mut bytes = ID_DOMAIN.to_vec();
        bytes.extend(self.canonical_bytes()?);
        Ok(Digest::hash(bytes))
    }
    pub fn receipt(&self) -> &Receipt {
        &self.claims.receipt
    }
    pub(crate) fn verify(
        &self,
        scope: &Scope,
        selected_policy: &Digest,
        at_ms: u64,
    ) -> Result<Digest> {
        self.canonical_bytes()?;
        let mut bytes = SIGNING_DOMAIN.to_vec();
        bytes.extend(self.claims.canonical_bytes()?);
        let signed = EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(self.signature.as_str())?)?;
        VerifyingKey::from_sec1_bytes(&hex::decode(scope.issuer.as_str())?)?
            .verify(&bytes, &signed)?;
        self.claims.verify(scope, selected_policy, at_ms)
    }
}

/// Historical signed declarations quoted against exact current witnessed
/// accounting. No live completion, credit, execution or reservation is created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PreparedCpuEarningQuote {
    pub unsigned: bool,
    pub evidence: Digest,
    pub selected_policy: Digest,
    pub current_worker_completion_verified: bool,
    pub rewards_issued: bool,
    pub execution_permission: bool,
    pub global_consensus: bool,
    pub claims: TimeReceiptClaims,
    pub quote: crate::peer_chronos::Quote,
}
