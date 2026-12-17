//! Explicit policy-key grants for bounded, signed ordinary peer events.
//!
//! A gate MUST read the actual healthy `journal.checkpoint()` for each operation,
//! never the console's cached audit display. Integration must hold the authority
//! lock through admission or recheck before committing the verified Store event.
//! `now_ms` must come from the caller's trusted current clock, never an event's
//! timestamp. Clock rollback must not be used to resurrect an expired grant.
//! The Store still verifies its embedded author/key/signature, encrypted content,
//! sequence and replay history. This module installs no room key and provides no
//! key delivery, certified key transition, consensus, recovery or reward system.
use crate::peer_governance::{Checkpoint, Digest, PublicKey, Role, Signature};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{signature::Signer, Signature as EcdsaSignature, SigningKey, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

pub const VERSION: u8 = 1;
pub const MAX_GRANT_BYTES: usize = 4 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024;
pub const MAX_WIRE_BYTES: usize = 16 * 1024;
pub const MAX_GRANT_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
const GRANT_DOMAIN: &str = "kairos-peer-binding-grant-v1";
const EVENT_DOMAIN: &str = "kairos-peer-admitted-event-v1";
const PLAN_DOMAIN: &str = "kairos-peer-recipient-plan-v1";

fn bounded<T: Serialize>(value: &T, max: usize) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(raw.len() <= max, "Admission object exceeds byte limit");
    Ok(raw)
}
fn canonical<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>> {
    let raw = bounded(value, MAX_WIRE_BYTES)?;
    let mut message = Vec::with_capacity(domain.len() + 1 + raw.len());
    message.extend_from_slice(domain.as_bytes());
    message.push(0);
    message.extend_from_slice(&raw);
    Ok(message)
}
// Exact owned public records only: codec hits reuse typed JSON bytes, never
// grant validation, current authority, time or permission results.
impl crate::peer_governance::ParticipantCodecValue for GrantClaims {}
impl crate::peer_governance::CanonicalIdValue for GrantClaims {
    const ID_DOMAIN: crate::peer_governance::CanonicalIdDomain =
        crate::peer_governance::CanonicalIdDomain::BindingGrant;
    const ID_LIMIT: usize = MAX_WIRE_BYTES;
}
impl crate::peer_governance::ParticipantCodecValue for BindingGrant {}
fn cached_bounded<T: crate::peer_governance::ParticipantCodecValue>(
    value: &T,
    max: usize,
) -> Result<Vec<u8>> {
    crate::peer_governance::admission_canonical_bytes(value, max)
}
fn cached_canonical<T: crate::peer_governance::ParticipantCodecValue>(
    domain: &str,
    value: &T,
) -> Result<Vec<u8>> {
    let raw = cached_bounded(value, MAX_WIRE_BYTES)?;
    let mut message = Vec::with_capacity(domain.len() + 1 + raw.len());
    message.extend_from_slice(domain.as_bytes());
    message.push(0);
    message.extend_from_slice(&raw);
    Ok(message)
}
fn parse_canonical<T: DeserializeOwned + Serialize>(raw: &[u8], max: usize) -> Result<T> {
    ensure!(raw.len() <= max, "Admission input exceeds byte limit");
    let value: T = serde_json::from_slice(raw)?;
    ensure!(
        serde_json::to_vec(&value)? == raw,
        "Admission JSON must use its canonical typed encoding"
    );
    Ok(value)
}
fn sign<T: Serialize>(domain: &str, value: &T, key: &SigningKey) -> Result<Signature> {
    let signature: EcdsaSignature = key.sign(&canonical(domain, value)?);
    let signature = signature.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}
fn verify_signature<T: Serialize>(
    domain: &str,
    value: &T,
    key: &PublicKey,
    signature: &Signature,
) -> Result<()> {
    verify_signature_bytes(key, signature, || canonical(domain, value))
}
fn verify_signature_bytes(
    key: &PublicKey,
    signature: &Signature,
    message: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<()> {
    // Reparse even typed inputs; canonical point and low-S checks are mandatory.
    PublicKey::parse(key.as_str())?;
    Signature::parse(signature.as_str())?;
    let key = crate::peer_governance::decode_p256_public_point(&hex::decode(key.as_str())?)?;
    let signature = EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(signature.as_str())?)?;
    crate::peer_governance::verify_fresh_p256(&key, &signature, &message()?)
        .context("Invalid admission signature")
}
fn scope(
    checkpoint: &Checkpoint,
    genesis: &Digest,
    id: &Digest,
    room: &str,
    epoch: u64,
) -> Result<()> {
    ensure!(
        genesis == checkpoint.genesis_id()
            && id == checkpoint.id()
            && room == checkpoint.room()
            && epoch == checkpoint.epoch(),
        "Admission scope differs from the current healthy checkpoint"
    );
    Ok(())
}

/// Convert the existing chat identity to its exact compressed policy-key form.
/// Only a public, canonical P-256 JWK is accepted; private material, aliases and
/// additional JWK fields do not participate in admission.
pub fn public_key_from_jwk(jwk: &serde_json::Value) -> Result<PublicKey> {
    let object = jwk
        .as_object()
        .context("Chat public key must be a JWK object")?;
    ensure!(
        object.len() == 4
            && object.get("kty").and_then(serde_json::Value::as_str) == Some("EC")
            && object.get("crv").and_then(serde_json::Value::as_str) == Some("P-256"),
        "Invalid public chat JWK fields"
    );
    let mut point = [0u8; 65];
    point[0] = 4;
    let (_, coordinates) = point.split_at_mut(1);
    let (x, y) = coordinates.split_at_mut(32);
    for (name, target) in [("x", x), ("y", y)] {
        let encoded = object
            .get(name)
            .and_then(serde_json::Value::as_str)
            .context("Missing public chat coordinate")?;
        ensure!(encoded.len() == 43, "Invalid public chat coordinate length");
        let coordinate = URL_SAFE_NO_PAD.decode(encoded)?;
        ensure!(
            coordinate.len() == 32 && URL_SAFE_NO_PAD.encode(&coordinate) == encoded,
            "Noncanonical public chat coordinate"
        );
        target.copy_from_slice(&coordinate);
    }
    let key = VerifyingKey::from_sec1_bytes(&point)?;
    PublicKey::parse(hex::encode(key.to_sec1_point(true).as_bytes()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Permission {
    Chat,
    Offer,
    Proposal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantClaims {
    pub version: u8,
    pub genesis: Digest,
    pub checkpoint: Digest,
    pub room: String,
    pub epoch: u64,
    pub policy_key: PublicKey,
    pub chat_key: PublicKey,
    pub permissions: Vec<Permission>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}
impl GrantClaims {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION && crate::valid_id(&self.room),
            "Invalid binding grant version or room"
        );
        ensure!(
            self.policy_key != self.chat_key,
            "Dedicated policy and ordinary chat keys must be distinct"
        );
        ensure!(
            !self.permissions.is_empty()
                && self.permissions.len() <= 3
                && self.permissions.windows(2).all(|pair| pair[0] < pair[1]),
            "Grant permissions must be unique and sorted"
        );
        ensure!(
            self.expires_at_ms > self.issued_at_ms
                && self.expires_at_ms - self.issued_at_ms <= MAX_GRANT_LIFETIME_MS,
            "Grant validity must be positive and at most 24 hours"
        );
        cached_bounded(self, MAX_GRANT_BYTES)?;
        Ok(())
    }
    fn verify_scope(&self, checkpoint: &Checkpoint, now_ms: u64) -> Result<()> {
        self.validate()?;
        scope(
            checkpoint,
            &self.genesis,
            &self.checkpoint,
            &self.room,
            self.epoch,
        )?;
        ensure!(
            checkpoint
                .policy()
                .members
                .iter()
                .any(|member| { member.key == self.policy_key && member.has_role(Role::Member) }),
            "Binding issuer is not an admitted policy member"
        );
        ensure!(
            checkpoint
                .policy()
                .members
                .iter()
                .all(|member| member.key != self.chat_key),
            "A dedicated policy key cannot serve as an ordinary chat key"
        );
        ensure!(
            self.issued_at_ms <= now_ms && now_ms < self.expires_at_ms,
            "Binding grant is not currently valid"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingGrant {
    pub claims: GrantClaims,
    pub signature: Signature,
}
pub struct GrantInput {
    pub chat_key: PublicKey,
    pub permissions: Vec<Permission>,
    pub expires_at_ms: u64,
}
impl BindingGrant {
    pub fn issue<F>(gate: F, now_ms: u64, key: &SigningKey, input: GrantInput) -> Result<Self>
    where
        F: FnOnce() -> Result<Checkpoint>,
    {
        let checkpoint = gate()?;
        let claims = GrantClaims {
            version: VERSION,
            genesis: checkpoint.genesis_id().clone(),
            checkpoint: checkpoint.id().clone(),
            room: checkpoint.room().to_owned(),
            epoch: checkpoint.epoch(),
            policy_key: PublicKey::from_signing_key(key),
            chat_key: input.chat_key,
            permissions: input.permissions,
            issued_at_ms: now_ms,
            expires_at_ms: input.expires_at_ms,
        };
        claims.verify_scope(&checkpoint, now_ms)?;
        let signature = sign(GRANT_DOMAIN, &claims, key)?;
        let grant = Self { claims, signature };
        grant.to_bytes()?;
        Ok(grant)
    }
    pub fn id(&self) -> Result<Digest> {
        self.claims.validate()?;
        // Signatures are excluded: re-signing identical claims is the same grant.
        crate::peer_governance::canonical_object_id(&self.claims)
    }
    fn verify_at(&self, checkpoint: &Checkpoint, now_ms: u64, chat_key: &PublicKey) -> Result<()> {
        self.claims.verify_scope(checkpoint, now_ms)?;
        ensure!(
            &self.claims.chat_key == chat_key,
            "Grant chat key differs from the event identity"
        );
        cached_bounded(self, MAX_GRANT_BYTES)?;
        verify_signature_bytes(&self.claims.policy_key, &self.signature, || {
            cached_canonical(GRANT_DOMAIN, &self.claims)
        })
    }
    /// Historical signed data only; this check confers no membership, current
    /// checkpoint, expiry or policy authority and must never admit wire events.
    pub(crate) fn verify_retained(
        &self,
        room: &str,
        chat_key: &PublicKey,
        kind: Permission,
    ) -> Result<()> {
        self.claims.validate()?;
        ensure!(
            self.claims.room == room
                && &self.claims.chat_key == chat_key
                && self.claims.permissions.contains(&kind),
            "Retained binding grant differs from historical event"
        );
        cached_bounded(self, MAX_GRANT_BYTES)?;
        verify_signature_bytes(&self.claims.policy_key, &self.signature, || {
            cached_canonical(GRANT_DOMAIN, &self.claims)
        })
    }
    pub fn verify<F>(&self, gate: F, now_ms: u64, chat_key: &PublicKey) -> Result<()>
    where
        F: FnOnce() -> Result<Checkpoint>,
    {
        self.verify_at(&gate()?, now_ms, chat_key)
    }
    /// Validate the exact ordinary event kind derived by the Store after parsing
    /// its own signed event. Proposal permission grants no governance vote power.
    pub fn verify_kind<F>(
        &self,
        gate: F,
        now_ms: u64,
        chat_key: &PublicKey,
        kind: Permission,
    ) -> Result<()>
    where
        F: FnOnce() -> Result<Checkpoint>,
    {
        self.verify_kind_at(&gate()?, now_ms, chat_key, kind)
    }
    /// The caller must freshly obtain this exact selected checkpoint. This
    /// borrows it only for this calculation; all grant checks still execute.
    pub(crate) fn verify_kind_at(
        &self,
        checkpoint: &Checkpoint,
        now_ms: u64,
        chat_key: &PublicKey,
        kind: Permission,
    ) -> Result<()> {
        self.verify_at(checkpoint, now_ms, chat_key)?;
        ensure!(
            self.claims.permissions.contains(&kind),
            "Event kind is not granted"
        );
        Ok(())
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        cached_bounded(self, MAX_GRANT_BYTES)
    }
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let grant: Self = parse_canonical(raw, MAX_GRANT_BYTES)?;
        grant.claims.validate()?;
        Ok(grant)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventClaims {
    pub version: u8,
    pub genesis: Digest,
    pub checkpoint: Digest,
    pub room: String,
    pub epoch: u64,
    pub grant_id: Digest,
    pub chat_key: PublicKey,
    pub sequence: u64,
    pub previous: Option<Digest>,
    pub kind: Permission,
    pub payload_sha256: Digest,
    pub payload: String,
}
impl EventClaims {
    fn payload_bytes(&self) -> Result<Vec<u8>> {
        ensure!(
            self.version == VERSION && crate::valid_id(&self.room),
            "Invalid admitted event version or room"
        );
        ensure!(
            self.sequence > 0
                && self.sequence.checked_add(1).is_some()
                && (self.sequence == 1) == self.previous.is_none(),
            "Invalid admitted event sequence or previous link"
        );
        ensure!(
            self.payload.len() <= MAX_PAYLOAD_BYTES.div_ceil(3) * 4,
            "Event payload exceeds byte limit"
        );
        let payload = URL_SAFE_NO_PAD.decode(&self.payload)?;
        ensure!(
            payload.len() <= MAX_PAYLOAD_BYTES
                && URL_SAFE_NO_PAD.encode(&payload) == self.payload
                && Digest::hash(&payload) == self.payload_sha256,
            "Event payload encoding or digest is invalid"
        );
        Ok(payload)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernedEnvelope {
    pub grant: BindingGrant,
    pub claims: EventClaims,
    pub signature: Signature,
}
pub struct EventInput<'a> {
    pub sequence: u64,
    pub previous: Option<Digest>,
    pub kind: Permission,
    pub payload: &'a [u8],
}

/// Verification result with private fields, never a reusable authority token.
/// Checkpoint locking/currentness and durable replay checks remain integration duties.
pub struct VerifiedEvent {
    id: Digest,
    policy_key: PublicKey,
    chat_key: PublicKey,
    sequence: u64,
    previous: Option<Digest>,
    kind: Permission,
    payload: Vec<u8>,
}
impl Drop for VerifiedEvent {
    fn drop(&mut self) {
        self.payload.zeroize();
    }
}
impl VerifiedEvent {
    pub fn id(&self) -> &Digest {
        &self.id
    }
    pub fn policy_key(&self) -> &PublicKey {
        &self.policy_key
    }
    pub fn chat_key(&self) -> &PublicKey {
        &self.chat_key
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn previous(&self) -> Option<&Digest> {
        self.previous.as_ref()
    }
    pub fn kind(&self) -> Permission {
        self.kind
    }
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}
impl GovernedEnvelope {
    pub fn sign<F>(
        gate: F,
        now_ms: u64,
        grant: BindingGrant,
        key: &SigningKey,
        input: EventInput<'_>,
    ) -> Result<Self>
    where
        F: FnOnce() -> Result<Checkpoint>,
    {
        let checkpoint = gate()?;
        let chat_key = PublicKey::from_signing_key(key);
        grant.verify_at(&checkpoint, now_ms, &chat_key)?;
        ensure!(
            grant.claims.permissions.contains(&input.kind),
            "Event kind is not granted"
        );
        ensure!(
            input.payload.len() <= MAX_PAYLOAD_BYTES,
            "Event payload exceeds byte limit"
        );
        let claims = EventClaims {
            version: VERSION,
            genesis: checkpoint.genesis_id().clone(),
            checkpoint: checkpoint.id().clone(),
            room: checkpoint.room().to_owned(),
            epoch: checkpoint.epoch(),
            grant_id: grant.id()?,
            chat_key,
            sequence: input.sequence,
            previous: input.previous,
            kind: input.kind,
            payload_sha256: Digest::hash(input.payload),
            payload: URL_SAFE_NO_PAD.encode(input.payload),
        };
        claims.payload_bytes()?;
        let signature = sign(EVENT_DOMAIN, &claims, key)?;
        let envelope = Self {
            grant,
            claims,
            signature,
        };
        envelope.to_bytes()?;
        Ok(envelope)
    }
    pub fn id(&self) -> Result<Digest> {
        self.claims.payload_bytes()?;
        Ok(Digest::hash(canonical(EVENT_DOMAIN, &self.claims)?))
    }
    pub fn verify<F>(
        &self,
        gate: F,
        now_ms: u64,
        chat_key: &PublicKey,
        kind: Permission,
    ) -> Result<VerifiedEvent>
    where
        F: FnOnce() -> Result<Checkpoint>,
    {
        let checkpoint = gate()?;
        bounded(self, MAX_WIRE_BYTES)?;
        let payload = self.claims.payload_bytes()?;
        scope(
            &checkpoint,
            &self.claims.genesis,
            &self.claims.checkpoint,
            &self.claims.room,
            self.claims.epoch,
        )?;
        self.grant.verify_at(&checkpoint, now_ms, chat_key)?;
        ensure!(
            &self.claims.chat_key == chat_key
                && self.claims.kind == kind
                && self.claims.grant_id == self.grant.id()?
                && self.grant.claims.permissions.contains(&kind),
            "Event identity, kind or binding grant differs from admission"
        );
        verify_signature(EVENT_DOMAIN, &self.claims, chat_key, &self.signature)?;
        Ok(VerifiedEvent {
            id: self.id()?,
            policy_key: self.grant.claims.policy_key.clone(),
            chat_key: chat_key.clone(),
            sequence: self.claims.sequence,
            previous: self.claims.previous.clone(),
            kind,
            payload,
        })
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.grant.to_bytes()?;
        self.claims.payload_bytes()?;
        bounded(self, MAX_WIRE_BYTES)
    }
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let envelope: Self = parse_canonical(raw, MAX_WIRE_BYTES)?;
        envelope.grant.to_bytes()?;
        envelope.claims.payload_bytes()?;
        Ok(envelope)
    }
}

/// Public preparation metadata only: this is NOT a certified key transition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientPlan {
    pub version: u8,
    pub genesis: Digest,
    pub checkpoint: Digest,
    pub room: String,
    pub epoch: u64,
    pub recipients: Vec<PublicKey>,
    pub root_commitment: Digest,
}
impl RecipientPlan {
    pub fn verify<F>(&self, gate: F) -> Result<()>
    where
        F: FnOnce() -> Result<Checkpoint>,
    {
        let checkpoint = gate()?;
        self.id()?;
        scope(
            &checkpoint,
            &self.genesis,
            &self.checkpoint,
            &self.room,
            self.epoch,
        )?;
        let expected: Vec<_> = checkpoint
            .policy()
            .members
            .iter()
            .filter(|member| member.has_role(Role::Member))
            .map(|member| member.key.clone())
            .collect();
        ensure!(
            self.recipients == expected,
            "Recipient set differs from admitted policy keys"
        );
        bounded(self, MAX_WIRE_BYTES)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        ensure!(
            self.version == VERSION && crate::valid_id(&self.room),
            "Invalid recipient plan scope"
        );
        ensure!(
            !self.recipients.is_empty()
                && self.recipients.len() <= crate::peer_governance::MAX_MEMBERS
                && self.recipients.windows(2).all(|pair| pair[0] < pair[1]),
            "Recipient keys must be sorted and unique"
        );
        Ok(Digest::hash(canonical(PLAN_DOMAIN, self)?))
    }
    pub fn matches_root(&self, root: &[u8]) -> Result<bool> {
        ensure!(root.len() == 32, "Epoch root must be 32 bytes");
        Ok(self.root_commitment == root_commitment(root))
    }
}
fn root_commitment(root: &[u8]) -> Digest {
    let mut bytes = Zeroizing::new(Vec::with_capacity(64));
    bytes.extend_from_slice(b"kairos-peer-fresh-root-commitment-v1\0");
    bytes.extend_from_slice(root);
    Digest::hash(&*bytes)
}

/// Fresh secret preparation; no Serialize implementation and no old-root input.
/// Nothing wraps, distributes, installs or certifies this root.
pub struct PreparedEpochRoot {
    plan: RecipientPlan,
    root: Zeroizing<[u8; 32]>,
}
impl fmt::Debug for PreparedEpochRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedEpochRoot")
            .field("plan", &self.plan)
            .field("root", &"<redacted>")
            .finish()
    }
}
impl PreparedEpochRoot {
    pub fn prepare<F>(gate: F) -> Result<Self>
    where
        F: FnOnce() -> Result<Checkpoint>,
    {
        let checkpoint = gate()?;
        let mut root = Zeroizing::new([0; 32]);
        getrandom::fill(root.as_mut()).expect("OS randomness unavailable");
        let plan = RecipientPlan {
            version: VERSION,
            genesis: checkpoint.genesis_id().clone(),
            checkpoint: checkpoint.id().clone(),
            room: checkpoint.room().to_owned(),
            epoch: checkpoint.epoch(),
            recipients: checkpoint
                .policy()
                .members
                .iter()
                .filter(|member| member.has_role(Role::Member))
                .map(|member| member.key.clone())
                .collect(),
            root_commitment: root_commitment(root.as_slice()),
        };
        plan.id()?;
        Ok(Self { plan, root })
    }
    pub fn plan(&self) -> &RecipientPlan {
        &self.plan
    }
    pub fn root(&self) -> &[u8; 32] {
        &self.root
    }
}
