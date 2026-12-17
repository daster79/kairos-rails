//! Separate signed, account-bound enrollment and recharge declarations.
//! Signature verification supplies no balance or durable acceptance by itself.
use super::*;

const ENROLL_DOMAIN: &[u8] = b"kairos-time-rested-enrollment-v1\0";
const CLAIM_DOMAIN: &[u8] = b"kairos-time-rested-recharge-v1\0";
const ENROLL_DOMAIN_V2: &[u8] = b"kairos-time-rested-enrollment-v2\0";
const CLAIM_DOMAIN_V2: &[u8] = b"kairos-time-rested-recharge-v2\0";
fn enroll_domain(version: u8) -> &'static [u8] {
    if version == 2 {
        ENROLL_DOMAIN_V2
    } else {
        ENROLL_DOMAIN
    }
}
fn claim_domain(version: u8) -> &'static [u8] {
    if version == 2 {
        CLAIM_DOMAIN_V2
    } else {
        CLAIM_DOMAIN
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentClaims {
    pub version: u8,
    pub policy: Digest,
    pub account: Digest,
    pub member: PublicKey,
    /// Actual retained account prefix selected before signing.
    pub previous: Digest,
    pub at_ms: u64,
}
impl EnrollmentClaims {
    fn validate(&self) -> Result<()> {
        ensure!(
            [1, 2].contains(&self.version),
            "Unsupported rested enrollment version"
        );
        timestamp(self.at_ms)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEnrollment {
    #[serde(deserialize_with = "object")]
    pub claims: EnrollmentClaims,
    #[serde(deserialize_with = "object")]
    pub policy: SignedPolicy,
    pub signature: Signature,
}
impl SignedEnrollment {
    pub fn issue(
        claims: EnrollmentClaims,
        policy: &VerifiedPolicy,
        issuer: &SigningKey,
    ) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.policy == *policy.id()
                && claims.version == policy.claims().version
                && policy.claims().issuer == PublicKey::from_signing_key(issuer),
            "Enrollment policy or signing key differs"
        );
        let value = Self {
            signature: sign(enroll_domain(claims.version), &claims, issuer)?,
            claims,
            policy: policy.envelope.clone(),
        };
        value.canonical_bytes()?;
        Ok(value)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        self.policy.canonical_bytes()?;
        ensure!(
            self.policy.claims.id()? == self.claims.policy
                && self.claims.version == self.policy.claims.version,
            "Enrollment envelope or version differs from selected policy contract"
        );
        bounded(self)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_BYTES && bytes.first() == Some(&b'{'),
            "Invalid rested enrollment size or shape"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical rested enrollment"
        );
        Ok(value)
    }
    /// Account/prefix/current-time acceptance is the journal adapter's duty.
    pub fn verify(
        &self,
        room: &str,
        issuer: &PublicKey,
        policy_pin: &Digest,
    ) -> Result<VerifiedPolicy> {
        self.canonical_bytes()?;
        let policy = self.policy.verify(room, issuer, policy_pin)?;
        verify_signature(
            enroll_domain(self.claims.version),
            &self.claims,
            &self.signature,
            &policy,
        )?;
        Ok(policy)
    }
    pub fn id(&self) -> Result<Digest> {
        let mut bytes = if self.claims.version == 2 {
            b"kairos-time-rested-enrollment-id-v2\0".to_vec()
        } else {
            b"kairos-time-rested-enrollment-id-v1\0".to_vec()
        };
        bytes.extend(self.canonical_bytes()?);
        Ok(Digest::hash(bytes))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RechargeClaims {
    pub version: u8,
    pub policy: Digest,
    pub account: Digest,
    pub member: PublicKey,
    pub previous: Digest,
    pub sequence: u64,
    pub start_ms: u64,
    pub end_ms: u64,
    pub issued_at_ms: u64,
}
impl RechargeClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            [1, 2].contains(&self.version) && (1..=MAX_VALUE).contains(&self.sequence),
            "Unsupported rested claim version or sequence"
        );
        timestamp(self.start_ms)?;
        timestamp(self.end_ms)?;
        timestamp(self.issued_at_ms)?;
        ensure!(
            self.start_ms < self.end_ms && self.end_ms <= self.issued_at_ms,
            "Rested claim requires a finished positive interval"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRecharge {
    #[serde(deserialize_with = "object")]
    pub claims: RechargeClaims,
    pub signature: Signature,
}
impl SignedRecharge {
    pub fn issue(
        claims: RechargeClaims,
        policy: &VerifiedPolicy,
        issuer: &SigningKey,
    ) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.policy == *policy.id()
                && claims.version == policy.claims().version
                && policy.claims().issuer == PublicKey::from_signing_key(issuer),
            "Rested claim policy or signing key differs"
        );
        let value = Self {
            signature: sign(claim_domain(claims.version), &claims, issuer)?,
            claims,
        };
        value.canonical_bytes()?;
        Ok(value)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        bounded(self)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_BYTES && bytes.first() == Some(&b'{'),
            "Invalid rested claim size or shape"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical rested claim"
        );
        Ok(value)
    }
    /// This authenticates the issuer, not the claimed account head or balance.
    /// Only the actual retained account adapter accepts/credits this statement.
    pub fn verify(&self, policy: &VerifiedPolicy) -> Result<Digest> {
        self.canonical_bytes()?;
        ensure!(
            self.claims.policy == *policy.id() && self.claims.version == policy.claims().version,
            "Rested claim policy differs"
        );
        verify_signature(
            claim_domain(self.claims.version),
            &self.claims,
            &self.signature,
            policy,
        )?;
        let mut bytes = if self.claims.version == 2 {
            b"kairos-time-rested-recharge-id-v2\0".to_vec()
        } else {
            b"kairos-time-rested-recharge-id-v1\0".to_vec()
        };
        bytes.extend(self.canonical_bytes()?);
        Ok(Digest::hash(bytes))
    }
}

fn timestamp(at_ms: u64) -> Result<()> {
    ensure!(
        at_ms <= MAX_VALUE - 4 * DAY_MS,
        "Rested timestamp exceeds representation bound"
    );
    Ok(())
}
fn sign<T: Serialize>(domain: &[u8], claims: &T, issuer: &SigningKey) -> Result<Signature> {
    let signature: EcdsaSignature = issuer.sign(&domain_bytes(domain, claims)?);
    let signature = signature.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}
fn verify_signature<T: Serialize>(
    domain: &[u8],
    claims: &T,
    signature: &Signature,
    policy: &VerifiedPolicy,
) -> Result<()> {
    policy.claims().issuer.canonical_verifying_key()?.verify(
        &domain_bytes(domain, claims)?,
        &signature.canonical_ecdsa_signature()?,
    )?;
    Ok(())
}
