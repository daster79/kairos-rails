//! Explicit, independently pinned Timē trial policy and bounded class quotes.
//!
//! This SDK performs arithmetic and authenticates declarations. It does not
//! mint, reserve, debit, execute jobs, measure sharing, or establish availability.
//! Installing a policy in an account requires a separate versioned journal
//! integration. In particular, the existing once-only Charis flag is unchanged.
use crate::{
    peer_chronos::object,
    peer_governance::{Digest, PublicKey, Signature},
    peer_turns::MAX_VALUE,
    peer_work,
};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::Signer, signature::Verifier, Signature as EcdsaSignature, SigningKey,
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = 8192;
pub const DAY_MS: u64 = 86_400_000;
const POLICY_DOMAIN: &[u8] = b"kairos-time-trial-policy-v1\0";
const POLICY_ID_DOMAIN: &[u8] = b"kairos-time-trial-policy-id-v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestClass {
    Lookup,
    Short,
    Medium,
}

/// Declared resource limits, not a promise that a model or worker is available.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassLimit {
    pub class: RequestClass,
    pub turns: u64,
    pub max_input_bytes: u64,
    pub max_output_bytes: u64,
    pub max_wall_ms: u64,
}
impl ClassLimit {
    fn validate(&self) -> Result<()> {
        ensure!((1..=MAX_VALUE).contains(&self.turns), "Invalid class price");
        ensure!(
            (1..=peer_work::MAX_INPUT_BYTES as u64).contains(&self.max_input_bytes)
                && (1..=peer_work::MAX_OUTPUT_BYTES as u64).contains(&self.max_output_bytes)
                && (1..=peer_work::MAX_WALL_MS).contains(&self.max_wall_ms),
            "Class limits exceed the bounded worker envelope"
        );
        Ok(())
    }
}

/// All quantities are room choices. There is deliberately no Default impl.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyClaims {
    pub version: u8,
    pub room: String,
    pub issuer: PublicKey,
    pub rested_ms_per_turn: u64,
    pub rested_bank_cap: u64,
    pub sharing_ms_per_turn: u64,
    pub sharing_turns_per_day: u64,
    pub wallet_cap: u64,
    pub expiry_days: u8,
    /// Only explicit version two enrollments can issue this once-only amount.
    /// Absent preserves version one's canonical bytes and empty initial bank.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "welcome_turns"
    )]
    pub beginner_welcome_turns: Option<u64>,
    #[serde(deserialize_with = "class_limits")]
    pub classes: Vec<ClassLimit>,
}
fn welcome_turns<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error> {
    u64::deserialize(deserializer).map(Some)
}
fn class_limits<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<ClassLimit>, D::Error> {
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct ObjectClass(#[serde(deserialize_with = "object")] ClassLimit);
    Vec::<ObjectClass>::deserialize(deserializer)
        .map(|values| values.into_iter().map(|value| value.0).collect())
}
impl PolicyClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            [1, 2].contains(&self.version),
            "Unsupported time trial policy version"
        );
        ensure!(
            matches!((self.version, self.beginner_welcome_turns), (1, None))
                || (self.version == 2 && self.beginner_welcome_turns.is_some_and(|amount|
                    (1..=self.rested_bank_cap.min(self.wallet_cap)).contains(&amount))),
            "Version one has no welcome; version two requires an explicitly chosen positive amount within the same bank"
        );
        ensure!(crate::valid_id(&self.room), "Invalid room identifier");
        ensure!(
            [3, 4].contains(&self.expiry_days),
            "Expiry must be three or four UTC days"
        );
        ensure!(
            (1..=MAX_VALUE).contains(&self.rested_ms_per_turn)
                && (1..=MAX_VALUE).contains(&self.sharing_ms_per_turn)
                && (1..=MAX_VALUE).contains(&self.rested_bank_cap)
                && (1..=MAX_VALUE).contains(&self.sharing_turns_per_day)
                && (self.rested_bank_cap..=MAX_VALUE).contains(&self.wallet_cap),
            "Trial denominators or caps are invalid"
        );
        ensure!(
            (1..=3).contains(&self.classes.len())
                && self
                    .classes
                    .windows(2)
                    .all(|pair| pair[0].class < pair[1].class),
            "Classes must be a sorted unique bounded list"
        );
        for class in &self.classes {
            class.validate()?;
            ensure!(
                class.turns <= self.wallet_cap,
                "Class price exceeds wallet cap"
            );
        }
        bounded(self)?;
        Ok(())
    }

    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        Ok(Digest::hash(domain_bytes(POLICY_ID_DOMAIN, self)?))
    }

    /// Explicit new signed-policy/account selection, never a migration or
    /// default faucet amount. Zero/absence stays the unconfigured version one.
    pub fn with_beginner_welcome(mut self, amount: u64) -> Result<Self> {
        self.version = 2;
        self.beginner_welcome_turns = Some(amount);
        self.validate()?;
        Ok(self)
    }

    /// An opt-in research candidate, never an installed economic default.
    /// Short/medium labels do not add a neural model to the compiled runtime.
    pub fn balanced_candidate(room: String, issuer: PublicKey) -> Result<Self> {
        let policy = Self {
            version: 1,
            room,
            issuer,
            rested_ms_per_turn: 3 * 60 * 60 * 1000,
            rested_bank_cap: 8,
            sharing_ms_per_turn: 40 * 60 * 1000,
            sharing_turns_per_day: 24,
            wallet_cap: 32,
            expiry_days: 4,
            beginner_welcome_turns: None,
            classes: vec![
                ClassLimit {
                    class: RequestClass::Lookup,
                    turns: 1,
                    max_input_bytes: 32 * 1024,
                    max_output_bytes: 8 * 1024,
                    max_wall_ms: 5000,
                },
                ClassLimit {
                    class: RequestClass::Short,
                    turns: 2,
                    max_input_bytes: 64 * 1024,
                    max_output_bytes: 16 * 1024,
                    max_wall_ms: 10_000,
                },
                ClassLimit {
                    class: RequestClass::Medium,
                    turns: 4,
                    max_input_bytes: 256 * 1024,
                    max_output_bytes: 64 * 1024,
                    max_wall_ms: 15_000,
                },
            ],
        };
        policy.validate()?;
        Ok(policy)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicy {
    #[serde(deserialize_with = "object")]
    pub claims: PolicyClaims,
    pub signature: Signature,
}
impl SignedPolicy {
    pub fn issue(claims: PolicyClaims, issuer: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.issuer == PublicKey::from_signing_key(issuer),
            "Wrong policy signing key"
        );
        let signature: EcdsaSignature = issuer.sign(&domain_bytes(POLICY_DOMAIN, &claims)?);
        let signature = signature.normalize_s();
        let result = Self {
            claims,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        result.canonical_bytes()?;
        Ok(result)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        bounded(self)
    }

    /// Bounded canonical object decoding rejects aliases, duplicate/unknown fields,
    /// reordered fields and alternative whitespace. Parsing does not grant trust.
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_BYTES && bytes.first() == Some(&b'{'),
            "Invalid policy object size or shape"
        );
        let signed: Self = serde_json::from_slice(bytes)?;
        ensure!(
            signed.canonical_bytes()? == bytes,
            "Noncanonical time policy"
        );
        Ok(signed)
    }

    /// Room, issuer and policy digest are independently selected trust inputs.
    pub fn verify(&self, room: &str, issuer: &PublicKey, pin: &Digest) -> Result<VerifiedPolicy> {
        self.canonical_bytes()?;
        ensure!(
            self.claims.room == room && &self.claims.issuer == issuer,
            "Time policy differs from room or issuer pin"
        );
        let id = self.claims.id()?;
        ensure!(
            &id == pin,
            "Time policy differs from independent digest pin"
        );
        issuer.canonical_verifying_key()?.verify(
            &domain_bytes(POLICY_DOMAIN, &self.claims)?,
            &self.signature.canonical_ecdsa_signature()?,
        )?;
        Ok(VerifiedPolicy {
            envelope: self.clone(),
            id,
        })
    }
}

/// Constructible only by explicit independent-pin signature verification.
#[derive(Clone, Debug)]
pub struct VerifiedPolicy {
    envelope: SignedPolicy,
    id: Digest,
}
impl VerifiedPolicy {
    pub fn id(&self) -> &Digest {
        &self.id
    }
    pub fn claims(&self) -> &PolicyClaims {
        &self.envelope.claims
    }

    /// An immutable maximum-cost quote. The caller must separately bind a
    /// selected account, reserve funds, obtain consent and authorize execution.
    pub fn quote(
        &self,
        account: Digest,
        request: Digest,
        budget: RequestBudget,
    ) -> Result<ClassQuote> {
        let class = self
            .claims()
            .classes
            .iter()
            .find(|class| class.class == budget.class)
            .ok_or_else(|| anyhow::anyhow!("Request class is not configured"))?;
        ensure!(
            budget.input_bytes > 0
                && budget.input_bytes <= class.max_input_bytes
                && budget.output_bytes > 0
                && budget.output_bytes <= class.max_output_bytes
                && budget.wall_ms > 0
                && budget.wall_ms <= class.max_wall_ms,
            "Request exceeds its explicitly selected class budget"
        );
        Ok(ClassQuote {
            policy: self.id.clone(),
            account,
            request,
            budget,
            maximum_turns: class.turns,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestBudget {
    pub class: RequestClass,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub wall_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClassQuote {
    pub policy: Digest,
    pub account: Digest,
    pub request: Digest,
    pub budget: RequestBudget,
    pub maximum_turns: u64,
}

fn bounded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= MAX_BYTES,
        "Time policy exceeds its size bound"
    );
    Ok(bytes)
}
fn domain_bytes<T: Serialize>(domain: &[u8], value: &T) -> Result<Vec<u8>> {
    let mut bytes = domain.to_vec();
    bytes.extend(bounded(value)?);
    Ok(bytes)
}

pub mod pilot_allowance;

pub mod recharge;

pub mod rested_claim;
