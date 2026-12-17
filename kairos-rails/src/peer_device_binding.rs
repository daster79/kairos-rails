//! Root-free participation proof for an ordinary chat signer and device decryptor.
//!
//! The selected current grant issuer encrypts a fresh disposable token to an
//! independently generated device HPKE key. The ordinary chat signer signs the
//! exact challenge and decrypted token; the issuer consumes opaque pending state
//! to verify the exchange. Every operation checks the actual healthy journal,
//! full certified descriptor, independent pins and trusted clock before/after,
//! including calculation failures. These checks are not filesystem transactions,
//! global latest-head witnesses, durable replay admission or clock-rollback floors.
//!
//! Success relies on an honest issuer keeping its challenge token undisclosed
//! until the signed response: a malicious issuer already knows the token and can
//! disclose it without device decryption. This is not publicly verifiable device
//! possession against that issuer, nor proof of one human/device, independent
//! entropy, hardware protection or permanent current authority. It shares no root
//! or purpose key and confers no event/policy/key-delivery permission. A later
//! adapter needs separate certified key-delivery authority, protected device state,
//! bounded pending/work queues, consent/session and replay/commit rules. Existing
//! policy-root/native guards and canonical formats are unchanged.
use crate::crypto::{single_shot_open_in_place_detached, single_shot_seal_in_place_detached};
use crate::{
    peer_admission::BindingGrant,
    peer_epoch_secret::{
        DeliveryPrivateKey, DeliveryPublicKey, EpochSecretDescriptor, EpochSecretSuite,
    },
    peer_governance::{Checkpoint, Digest, PublicKey, Signature},
    peer_governance_state::GovernanceJournal,
    peer_purpose_delivery::OpenSslP256,
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hpke::{
    aead::{AeadTag, AesGcm128},
    kdf::HkdfSha256,
    Deserializable, Kem, OpModeR, OpModeS, Serializable,
};
use p256::{
    ecdsa::{signature::Signer, Signature as EcdsaSignature, SigningKey},
    elliptic_curve::{sec1::ToSec1Point, subtle::ConstantTimeEq},
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{error::Error, fmt};
use zeroize::Zeroizing;

pub const VERSION: u8 = 1;
pub const MAX_SCOPE_BYTES: usize = 8 * 1024;
pub const MAX_CHALLENGE_BYTES: usize = 16 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024;
pub const MAX_CHALLENGE_LIFETIME_MS: u64 = 2 * 60 * 1000;
const SCOPE_DOMAIN: &str = "kairos-ordinary-device-binding-scope-v1";
const CHALLENGE_DOMAIN: &str = "kairos-ordinary-device-challenge-v1";
const CHALLENGE_ID_DOMAIN: &str = "kairos-ordinary-device-challenge-id-v1";
const RESPONSE_DOMAIN: &str = "kairos-ordinary-device-response-v1";
const RESPONSE_ID_DOMAIN: &str = "kairos-ordinary-device-response-id-v1";
const TOKEN_DOMAIN: &str = "kairos-ordinary-device-token-commitment-v1";
const HPKE_INFO_DOMAIN: &str = "kairos-ordinary-device-challenge-info-v1";
const HPKE_AAD_DOMAIN: &str = "kairos-ordinary-device-challenge-aad-v1";

/// A caller integration contract, not trusted time manufactured by a trait.
/// Read from a trusted current clock, never a message timestamp. Persistent
/// rollback/expired-grant floors are separate; a nondecreasing pair only bounds
/// this operation. Calls are synchronous and must themselves be caller-bounded.
pub trait CurrentClock {
    fn now_ms(&mut self) -> Result<u64>;
}
impl<F: FnMut() -> Result<u64>> CurrentClock for F {
    fn now_ms(&mut self) -> Result<u64> {
        self()
    }
}

/// Public context selected independently of the challenge, grant or state being
/// checked. No constructor self-selects these pins from an incoming package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceBindingPins {
    pub genesis: Digest,
    pub room: String,
    pub checkpoint: Digest,
    pub epoch: u64,
    pub epoch_secret: EpochSecretDescriptor,
    pub grant_id: Digest,
    pub issuer: PublicKey,
    pub chat_key: PublicKey,
    pub delivery_key: DeliveryPublicKey,
}

/// Independently sampled device key. No public import, scalar export, Clone or
/// Serialize is provided. Public point comparisons cannot prove entropy or
/// absence of collusion; future persistence requires a separate protected loader.
pub struct DeviceDeliveryPrivateKey {
    inner: DeliveryPrivateKey,
}
impl DeviceDeliveryPrivateKey {
    pub fn generate() -> Result<Self> {
        Ok(Self {
            inner: DeliveryPrivateKey::generate()?,
        })
    }
    pub fn public_key(&self) -> &DeliveryPublicKey {
        self.inner.public_key()
    }

}

impl fmt::Debug for DeviceDeliveryPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceDeliveryPrivateKey")
            .field("public", self.public_key())
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Safe public denial omits tokens, scalars, underlying errors and local paths.
#[derive(Debug)]
pub struct Unavailable;
impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ordinary device participation proof unavailable; verify selected authority, keys and current time separately")
    }
}
impl Error for Unavailable {}
fn unavailable(_: anyhow::Error) -> anyhow::Error {
    Unavailable.into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceBindingScope {
    version: u8,
    genesis: Digest,
    room: String,
    checkpoint: Digest,
    epoch: u64,
    epoch_secret: EpochSecretDescriptor,
    grant_id: Digest,
    issuer: PublicKey,
    chat_key: PublicKey,
    delivery_key: DeliveryPublicKey,
}
impl DeviceBindingScope {
    fn from_pins(p: &DeviceBindingPins) -> Self {
        Self {
            version: VERSION,
            genesis: p.genesis.clone(),
            room: p.room.clone(),
            checkpoint: p.checkpoint.clone(),
            epoch: p.epoch,
            epoch_secret: p.epoch_secret.clone(),
            grant_id: p.grant_id.clone(),
            issuer: p.issuer.clone(),
            chat_key: p.chat_key.clone(),
            delivery_key: p.delivery_key.clone(),
        }
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION && crate::valid_id(&self.room) && self.epoch > 0,
            "Invalid device binding scope"
        );
        self.epoch_secret.scope.validate()?;
        ensure!(
            self.epoch_secret.version == 1
                && self.epoch_secret.scope.genesis == self.genesis
                && self.epoch_secret.scope.room == self.room
                && self.epoch_secret.scope.next_epoch == self.epoch,
            "Invalid descriptor scope"
        );
        PublicKey::parse(self.issuer.as_str())?;
        PublicKey::parse(self.chat_key.as_str())?;
        DeliveryPublicKey::parse(self.delivery_key.as_str())?;
        ensure!(
            self.issuer != self.chat_key,
            "Policy and chat keys must differ"
        );
        bounded(self, MAX_SCOPE_BYTES)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()
            .and_then(|()| object_id(SCOPE_DOMAIN, self, MAX_SCOPE_BYTES))
            .map_err(unavailable)
    }
    pub fn checkpoint(&self) -> &Digest {
        &self.checkpoint
    }
    pub fn grant_id(&self) -> &Digest {
        &self.grant_id
    }
    pub fn issuer(&self) -> &PublicKey {
        &self.issuer
    }
    pub fn chat_key(&self) -> &PublicKey {
        &self.chat_key
    }
    pub fn delivery_key(&self) -> &DeliveryPublicKey {
        &self.delivery_key
    }
    pub fn epoch_secret(&self) -> &EpochSecretDescriptor {
        &self.epoch_secret
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeClaims {
    version: u8,
    scope: DeviceBindingScope,
    suite: EpochSecretSuite,
    issued_at_ms: u64,
    expires_at_ms: u64,
    identifier: Digest,
    token_commitment: Digest,
}

/// Public signed fixed challenge. Parsing is syntax only; answering requires
/// actual journal/current grant/independent pins/issuer signature verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceDeliveryChallenge {
    claims: ChallengeClaims,
    grant: BindingGrant,
    encapped_key: String,
    ciphertext: String,
    signature: Signature,
}
#[derive(Serialize)]
struct UnsignedChallenge<'a> {
    claims: &'a ChallengeClaims,
    grant: &'a BindingGrant,
    encapped_key: &'a str,
    ciphertext: &'a str,
}
impl DeviceDeliveryChallenge {
    fn unsigned(&self) -> UnsignedChallenge<'_> {
        UnsignedChallenge {
            claims: &self.claims,
            grant: &self.grant,
            encapped_key: &self.encapped_key,
            ciphertext: &self.ciphertext,
        }
    }
    fn validate(&self) -> Result<()> {
        self.claims.scope.validate()?;
        ensure!(
            self.claims.version == VERSION,
            "Invalid device challenge version"
        );
        interval(self.claims.issued_at_ms, self.claims.expires_at_ms)?;
        ensure!(
            self.claims.issued_at_ms >= self.grant.claims.issued_at_ms
                && self.claims.expires_at_ms <= self.grant.claims.expires_at_ms
                && self.grant.id()? == self.claims.scope.grant_id
                && self.grant.claims.policy_key == self.claims.scope.issuer
                && self.grant.claims.chat_key == self.claims.scope.chat_key,
            "Challenge differs from selected grant"
        );
        self.grant.to_bytes()?;
        decode_fixed(&self.encapped_key, 65)?;
        <OpenSslP256 as Kem>::EncappedKey::from_bytes(&decode_fixed(&self.encapped_key, 65)?)?;
        decode_fixed(&self.ciphertext, 48)?;
        Signature::parse(self.signature.as_str())?;
        bounded(self, MAX_CHALLENGE_BYTES)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()
            .and_then(|()| object_id(CHALLENGE_ID_DOMAIN, &self.unsigned(), MAX_CHALLENGE_BYTES))
            .map_err(unavailable)
    }
    pub fn scope(&self) -> &DeviceBindingScope {
        &self.claims.scope
    }
    pub fn expires_at_ms(&self) -> u64 {
        self.claims.expires_at_ms
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()
            .and_then(|()| bounded(self, MAX_CHALLENGE_BYTES))
            .map_err(unavailable)
    }
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        (|| {
            let value: Self = parse_canonical(raw, MAX_CHALLENGE_BYTES)?;
            value.validate()?;
            Ok(value)
        })()
        .map_err(unavailable)
    }
}

/// One in-memory issuer exchange. No serialization, reconstruction or Clone.
/// Verification consumes it on every outcome. An adapter must additionally cap
/// outstanding entries and remove a table entry before attempting verification.
pub struct PendingDeviceBinding {
    challenge: DeviceDeliveryChallenge,
    token: Zeroizing<[u8; 32]>,
}
impl PendingDeviceBinding {
    pub fn challenge_id(&self) -> Result<Digest> {
        self.challenge.id()
    }
}
impl fmt::Debug for PendingDeviceBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingDeviceBinding")
            .field("challenge", &self.challenge)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseClaims {
    version: u8,
    scope: Digest,
    challenge: Digest,
    token: String,
}
/// The disposable token is intentionally public in the signed response. It is
/// not a private scalar/root and cannot recreate issuer pending state. Parsing
/// alone grants no possession, current authority or replay acceptance.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceDeliveryResponse {
    claims: ResponseClaims,
    signature: Signature,
}
impl fmt::Debug for DeviceDeliveryResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceDeliveryResponse")
            .field("scope", &self.claims.scope)
            .field("challenge", &self.claims.challenge)
            .field("token", &"<redacted>")
            .field("signature", &self.signature)
            .finish()
    }
}
impl DeviceDeliveryResponse {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.claims.version == VERSION,
            "Invalid device response version"
        );
        decode_fixed(&self.claims.token, 32)?;
        Signature::parse(self.signature.as_str())?;
        bounded(self, MAX_RESPONSE_BYTES)?;
        Ok(())
    }
    pub(crate) fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(RESPONSE_ID_DOMAIN, &self.claims, MAX_RESPONSE_BYTES)
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()
            .and_then(|()| bounded(self, MAX_RESPONSE_BYTES))
            .map_err(unavailable)
    }
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        (|| {
            let value: Self = parse_canonical(raw, MAX_RESPONSE_BYTES)?;
            value.validate()?;
            Ok(value)
        })()
        .map_err(unavailable)
    }
}

/// Scoped chat-signature and honest-issuer possession-check fact only. An issuer
/// that discloses its token can simulate device involvement; public transcript
/// signatures alone do not prove ciphertext/plaintext consistency.
/// No deserialization/Clone or authorizing API.
/// New actions require fresh actual authority/grant/time checks; this is not a
/// root/key package, policy role, verified event or durable replay receipt.
#[derive(Debug)]
pub struct VerifiedDeviceBinding {
    scope: DeviceBindingScope,
    challenge: Digest,
    response: Digest,
    verified_at_ms: u64,
    expires_at_ms: u64,
}
impl VerifiedDeviceBinding {
    pub fn scope(&self) -> &DeviceBindingScope {
        &self.scope
    }
    pub fn challenge_id(&self) -> &Digest {
        &self.challenge
    }
    pub fn response_id(&self) -> &Digest {
        &self.response
    }
    pub fn verified_at_ms(&self) -> u64 {
        self.verified_at_ms
    }
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
}

fn bounded<T: Serialize>(value: &T, max: usize) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(raw.len() <= max, "Device binding object exceeds byte limit");
    Ok(raw)
}
fn canonical<T: Serialize>(domain: &str, value: &T, max: usize) -> Result<Vec<u8>> {
    let raw = bounded(value, max)?;
    let mut bytes = Vec::with_capacity(domain.len() + 1 + raw.len());
    bytes.extend_from_slice(domain.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(&raw);
    Ok(bytes)
}
fn object_id<T: Serialize>(domain: &str, value: &T, max: usize) -> Result<Digest> {
    Ok(Digest::hash(canonical(domain, value, max)?))
}
fn parse_canonical<T: DeserializeOwned + Serialize>(raw: &[u8], max: usize) -> Result<T> {
    ensure!(raw.len() <= max, "Device binding input exceeds byte limit");
    let value: T = serde_json::from_slice(raw)?;
    ensure!(
        serde_json::to_vec(&value)? == raw,
        "Device binding JSON must be canonical typed encoding"
    );
    Ok(value)
}
fn decode_fixed(value: &str, size: usize) -> Result<Vec<u8>> {
    ensure!(
        value.len() == (size * 8).div_ceil(6),
        "Invalid encoded length"
    );
    let raw = URL_SAFE_NO_PAD.decode(value)?;
    ensure!(
        raw.len() == size && URL_SAFE_NO_PAD.encode(&raw) == value,
        "Invalid canonical encoding"
    );
    Ok(raw)
}
fn sign<T: Serialize>(
    domain: &str,
    value: &T,
    max: usize,
    signer: &SigningKey,
) -> Result<Signature> {
    let signature: EcdsaSignature = signer.sign(&canonical(domain, value, max)?);
    Signature::parse(URL_SAFE_NO_PAD.encode(signature.normalize_s().to_bytes()))
}
fn verify_signature<T: Serialize>(
    domain: &str,
    value: &T,
    max: usize,
    key: &PublicKey,
    signature: &Signature,
) -> Result<()> {
    PublicKey::parse(key.as_str())?;
    Signature::parse(signature.as_str())?;
    let verifier = crate::peer_governance::decode_p256_public_point(&hex::decode(key.as_str())?)?;
    let message = canonical(domain, value, max)?;
    let signature = EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(signature.as_str())?)?;
    crate::peer_governance::verify_fresh_p256(&verifier, &signature, &message)?;
    Ok(())
}
fn interval(issued: u64, expires: u64) -> Result<()> {
    ensure!(
        expires > issued && expires - issued <= MAX_CHALLENGE_LIFETIME_MS,
        "Invalid challenge interval"
    );
    Ok(())
}
fn time_in(now: u64, validity: (u64, u64)) -> Result<()> {
    ensure!(
        validity.0 <= now && now < validity.1,
        "Challenge is not currently valid"
    );
    Ok(())
}
fn select<'a>(
    journal: &'a GovernanceJournal,
    pins: &DeviceBindingPins,
    grant: &BindingGrant,
    now: u64,
) -> Result<&'a Checkpoint> {
    let current = journal.checkpoint()?;
    ensure!(
        current.genesis_id() == &pins.genesis
            && current.room() == pins.room
            && current.id() == &pins.checkpoint
            && current.epoch() == pins.epoch,
        "Selected authority differs from healthy journal"
    );
    let descriptor = current
        .epoch_secret()
        .context("No certified confidential epoch")?;
    ensure!(
        descriptor == &pins.epoch_secret,
        "Selected descriptor differs from actual certificate"
    );
    descriptor.validate_policy(current.policy())?;
    let scope = DeviceBindingScope::from_pins(pins);
    scope.validate()?;
    ensure!(
        grant.id()? == pins.grant_id
            && grant.claims.policy_key == pins.issuer
            && grant.claims.chat_key == pins.chat_key,
        "Selected grant/issuer/chat differs"
    );
    grant.verify(|| Ok(current.clone()), now, &pins.chat_key)?;
    let point = p256::PublicKey::from_sec1_bytes(&decode_fixed(pins.delivery_key.as_str(), 65)?)?;
    let point = PublicKey::parse(hex::encode(point.to_sec1_point(true).as_bytes()))?;
    ensure!(
        point != pins.chat_key && current.policy().members.iter().all(|m| m.key != point),
        "Device encryption point must differ from chat and policy signing points"
    );
    Ok(current)
}
struct Timed<T> {
    value: T,
    issued: u64,
    expires: u64,
}
/// Private helper; callers cannot supply an unbounded callback or raw root/key.
fn guarded<T>(
    journal: &GovernanceJournal,
    pins: &DeviceBindingPins,
    grant: &BindingGrant,
    clock: &mut impl CurrentClock,
    validity: Option<(u64, u64)>,
    calculate: impl FnOnce(u64) -> Result<Timed<T>>,
) -> Result<T> {
    let before = clock.now_ms();
    let result = match before.as_ref() {
        Ok(now) => select(journal, pins, grant, *now).and_then(|_| {
            if let Some(validity) = validity {
                time_in(*now, validity)?;
            }
            calculate(*now)
        }),
        Err(_) => {
            // Still inspect actual journal rather than skipping all health work.
            let _ = journal.checkpoint();
            Err(anyhow::anyhow!("Current clock unavailable"))
        }
    };
    // Both clock and journal postchecks run even after calculation/precheck
    // failure. No pending object or result is exposed after a failed postcheck.
    let after = clock.now_ms();
    let authority_check = match after.as_ref() {
        Ok(now) => select(journal, pins, grant, *now).map(|_| ()),
        Err(_) => journal.checkpoint().map(|_| ()),
    };
    let time_check = (|| {
        let before = before?;
        let after = after?;
        ensure!(after >= before, "Current clock decreased during operation");
        if let Some(validity) = validity {
            time_in(after, validity)?;
        }
        if let Ok(timed) = &result {
            time_in(after, (timed.issued, timed.expires))?;
        }
        Ok(())
    })();
    authority_check?;
    time_check?;
    result.map(|timed| timed.value)
}
#[derive(Serialize)]
struct CommitmentContext<'a> {
    scope: &'a Digest,
    identifier: &'a Digest,
    issued: u64,
    expires: u64,
}
fn token_commitment(
    scope: &DeviceBindingScope,
    identifier: &Digest,
    issued: u64,
    expires: u64,
    token: &[u8; 32],
) -> Result<Digest> {
    let scope = scope.id()?;
    let mut bytes = Zeroizing::new(canonical(
        TOKEN_DOMAIN,
        &CommitmentContext {
            scope: &scope,
            identifier,
            issued,
            expires,
        },
        MAX_SCOPE_BYTES,
    )?);
    bytes.extend_from_slice(token);
    Ok(Digest::hash(bytes.as_slice()))
}
fn hpke_context(claims: &ChallengeClaims) -> Result<(Vec<u8>, Vec<u8>)> {
    Ok((
        canonical(
            HPKE_INFO_DOMAIN,
            &(claims.version, claims.suite, claims.scope.id()?),
            MAX_SCOPE_BYTES,
        )?,
        canonical(HPKE_AAD_DOMAIN, claims, MAX_CHALLENGE_BYTES)?,
    ))
}
fn seal_token(claims: &ChallengeClaims, token: &[u8; 32]) -> Result<(String, String)> {
    let public = <OpenSslP256 as Kem>::PublicKey::from_bytes(&decode_fixed(
        claims.scope.delivery_key.as_str(),
        65,
    )?)?;
    let (info, aad) = hpke_context(claims)?;
    let mut sealed = Zeroizing::new(*token);
    let (encapped, tag) =
        single_shot_seal_in_place_detached::<AesGcm128, HkdfSha256, OpenSslP256, _>(
            &OpModeS::Base,
            &public,
            &info,
            sealed.as_mut_slice(),
            &aad,
            &mut rand_core::UnwrapErr(getrandom::SysRng),
        )?;
    let mut ciphertext = sealed.to_vec();
    ciphertext.extend_from_slice(&tag.to_bytes());
    Ok((
        URL_SAFE_NO_PAD.encode(encapped.to_bytes()),
        URL_SAFE_NO_PAD.encode(ciphertext),
    ))
}
fn open_token(
    challenge: &DeviceDeliveryChallenge,
    key: &DeviceDeliveryPrivateKey,
) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(
        key.public_key() == &challenge.claims.scope.delivery_key,
        "Wrong device key"
    );
    let raw = key.inner.secret_bytes();
    let private = <OpenSslP256 as Kem>::PrivateKey::from_bytes(raw.as_slice())?;
    let encapped =
        <OpenSslP256 as Kem>::EncappedKey::from_bytes(&decode_fixed(&challenge.encapped_key, 65)?)?;
    let ciphertext = decode_fixed(&challenge.ciphertext, 48)?;
    let tag = AeadTag::<AesGcm128>::from_bytes(&ciphertext[32..])?;
    let mut token = Zeroizing::new([0; 32]);
    token.copy_from_slice(&ciphertext[..32]);
    let (info, aad) = hpke_context(&challenge.claims)?;
    single_shot_open_in_place_detached::<AesGcm128, HkdfSha256, OpenSslP256>(
        &OpModeR::Base,
        &private,
        &encapped,
        &info,
        token.as_mut_slice(),
        &aad,
        &tag,
    )?;
    ensure!(
        token_commitment(
            &challenge.claims.scope,
            &challenge.claims.identifier,
            challenge.claims.issued_at_ms,
            challenge.claims.expires_at_ms,
            &token
        )? == challenge.claims.token_commitment,
        "Decrypted token commitment differs"
    );
    Ok(token)
}

/// Create one fixed issuer-signed exchange. No root/key package or filesystem
/// write occurs. Enforce application-wide pending/work bounds before calling.
pub fn begin_device_binding(
    journal: &GovernanceJournal,
    pins: &DeviceBindingPins,
    grant: &BindingGrant,
    issuer: &SigningKey,
    clock: &mut impl CurrentClock,
) -> Result<(DeviceDeliveryChallenge, PendingDeviceBinding)> {
    guarded(journal, pins, grant, clock, None, |now| {
        ensure!(
            PublicKey::from_signing_key(issuer) == pins.issuer,
            "Wrong grant issuer signer"
        );
        let expires = now
            .checked_add(MAX_CHALLENGE_LIFETIME_MS)
            .context("Challenge clock overflow")?
            .min(grant.claims.expires_at_ms);
        interval(now, expires)?;
        let scope = DeviceBindingScope::from_pins(pins);
        let mut token = Zeroizing::new([0; 32]);
        getrandom::fill(token.as_mut_slice())
            .map_err(|_| anyhow::anyhow!("Device binding token entropy unavailable"))?;
        let mut random_id = [0; 32];
        getrandom::fill(&mut random_id)
            .map_err(|_| anyhow::anyhow!("Device binding identifier entropy unavailable"))?;
        let identifier = Digest::hash(random_id);
        let claims = ChallengeClaims {
            version: VERSION,
            scope,
            suite: EpochSecretSuite::P256HkdfSha256Aes128Gcm,
            issued_at_ms: now,
            expires_at_ms: expires,
            identifier: identifier.clone(),
            token_commitment: token_commitment(
                &DeviceBindingScope::from_pins(pins),
                &identifier,
                now,
                expires,
                &token,
            )?,
        };
        let (encapped_key, ciphertext) = seal_token(&claims, &token)?;
        let unsigned = UnsignedChallenge {
            claims: &claims,
            grant,
            encapped_key: &encapped_key,
            ciphertext: &ciphertext,
        };
        let signature = sign(CHALLENGE_DOMAIN, &unsigned, MAX_CHALLENGE_BYTES, issuer)?;
        let challenge = DeviceDeliveryChallenge {
            claims,
            grant: grant.clone(),
            encapped_key,
            ciphertext,
            signature,
        };
        challenge.validate()?;
        Ok(Timed {
            value: (challenge.clone(), PendingDeviceBinding { challenge, token }),
            issued: now,
            expires,
        })
    })
    .map_err(unavailable)
}

/// Answer only the exact current independently selected issuer-signed capsule.
/// The public signed response intentionally discloses its disposable token.
pub fn answer_device_binding(
    journal: &GovernanceJournal,
    pins: &DeviceBindingPins,
    challenge: &DeviceDeliveryChallenge,
    device: &DeviceDeliveryPrivateKey,
    chat: &SigningKey,
    clock: &mut impl CurrentClock,
) -> Result<DeviceDeliveryResponse> {
    let validity = (
        challenge.claims.issued_at_ms,
        challenge.claims.expires_at_ms,
    );
    guarded(
        journal,
        pins,
        &challenge.grant,
        clock,
        Some(validity),
        |_| {
            challenge.validate()?;
            ensure!(
                challenge.claims.scope == DeviceBindingScope::from_pins(pins)
                    && device.public_key() == &pins.delivery_key
                    && PublicKey::from_signing_key(chat) == pins.chat_key,
                "Wrong selected exchange or keys"
            );
            verify_signature(
                CHALLENGE_DOMAIN,
                &challenge.unsigned(),
                MAX_CHALLENGE_BYTES,
                &pins.issuer,
                &challenge.signature,
            )?;
            let token = open_token(challenge, device)?;
            let claims = ResponseClaims {
                version: VERSION,
                scope: challenge.claims.scope.id()?,
                challenge: challenge.id()?,
                token: URL_SAFE_NO_PAD.encode(token.as_slice()),
            };
            let signature = sign(RESPONSE_DOMAIN, &claims, MAX_RESPONSE_BYTES, chat)?;
            let response = DeviceDeliveryResponse { claims, signature };
            response.validate()?;
            Ok(Timed {
                value: response,
                issued: validity.0,
                expires: validity.1,
            })
        },
    )
    .map_err(unavailable)
}

/// Consume one issuer-retained exchange on success or failure. Public challenge
/// and response bytes alone cannot recreate pending state. No admission or
/// persistent/global replay state is modified, and the result is only a fact.
pub fn verify_device_binding(
    journal: &GovernanceJournal,
    pins: &DeviceBindingPins,
    pending: PendingDeviceBinding,
    response: &DeviceDeliveryResponse,
    clock: &mut impl CurrentClock,
) -> Result<VerifiedDeviceBinding> {
    let challenge = &pending.challenge;
    let validity = (
        challenge.claims.issued_at_ms,
        challenge.claims.expires_at_ms,
    );
    guarded(
        journal,
        pins,
        &challenge.grant,
        clock,
        Some(validity),
        |now| {
            challenge.validate()?;
            response.validate()?;
            ensure!(
                challenge.claims.scope == DeviceBindingScope::from_pins(pins)
                    && response.claims.scope == challenge.claims.scope.id()?
                    && response.claims.challenge == challenge.id()?,
                "Response differs from retained exchange"
            );
            verify_signature(
                CHALLENGE_DOMAIN,
                &challenge.unsigned(),
                MAX_CHALLENGE_BYTES,
                &pins.issuer,
                &challenge.signature,
            )?;
            verify_signature(
                RESPONSE_DOMAIN,
                &response.claims,
                MAX_RESPONSE_BYTES,
                &pins.chat_key,
                &response.signature,
            )?;
            let token = Zeroizing::new(decode_fixed(&response.claims.token, 32)?);
            ensure!(
                bool::from(token.as_slice().ct_eq(pending.token.as_slice())),
                "Response token differs"
            );
            ensure!(
                token_commitment(
                    &challenge.claims.scope,
                    &challenge.claims.identifier,
                    validity.0,
                    validity.1,
                    &pending.token
                )? == challenge.claims.token_commitment,
                "Retained token commitment differs"
            );
            Ok(Timed {
                value: VerifiedDeviceBinding {
                    scope: challenge.claims.scope.clone(),
                    challenge: challenge.id()?,
                    response: response.id()?,
                    verified_at_ms: now,
                    expires_at_ms: validity.1,
                },
                issued: validity.0,
                expires: validity.1,
            })
        },
    )
    .map_err(unavailable)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{cell::Cell, fs};
    // Shared real-certificate integration fixture; some helpers are exercised
    // only by its integration target rather than these private crypto cases.
    #[allow(dead_code)]
    mod fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/device_binding_fixture.rs"
        ));
    }
    use fixture::{Fixture, NOW};

    fn resign(challenge: &mut DeviceDeliveryChallenge, issuer: &SigningKey) -> Result<()> {
        challenge.signature = sign(
            CHALLENGE_DOMAIN,
            &challenge.unsigned(),
            MAX_CHALLENGE_BYTES,
            issuer,
        )?;
        challenge.validate()
    }
    #[test]
    fn correctly_resigned_ciphertext_tag_and_encapsulation_fail_actual_hpke_open() -> Result<()> {
        let f = Fixture::new()?;
        let temp = tempfile::tempdir()?;
        let journal = f.journal(&temp.path().join("j"))?;
        let device = DeviceDeliveryPrivateKey::generate()?;
        let grant = f.grant()?;
        let pins = f.pins(&grant, &device)?;
        let (original, _) =
            begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
        let (other, _) =
            begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
        for index in [0, 32, 47] {
            let mut challenge = original.clone();
            let mut bytes = decode_fixed(&challenge.ciphertext, 48)?;
            bytes[index] ^= 1;
            challenge.ciphertext = URL_SAFE_NO_PAD.encode(bytes);
            resign(&mut challenge, &f.signing[1])?;
            verify_signature(
                CHALLENGE_DOMAIN,
                &challenge.unsigned(),
                MAX_CHALLENGE_BYTES,
                &pins.issuer,
                &challenge.signature,
            )?;
            assert!(open_token(&challenge, &device).is_err());
            let calls = Cell::new(0);
            assert!(answer_device_binding(
                &journal,
                &pins,
                &challenge,
                &device,
                &f.chat,
                &mut || {
                    calls.set(calls.get() + 1);
                    Ok(NOW)
                }
            )
            .is_err());
            assert_eq!(calls.get(), 2);
        }
        let mut challenge = original;
        challenge.encapped_key = other.encapped_key;
        resign(&mut challenge, &f.signing[1])?;
        assert!(open_token(&challenge, &device).is_err());
        Ok(())
    }

    #[test]
    fn authenticated_decryption_then_wrong_commitment_and_validly_signed_wrong_token_deny(
    ) -> Result<()> {
        let f = Fixture::new()?;
        let temp = tempfile::tempdir()?;
        let journal = f.journal(&temp.path().join("j"))?;
        let device = DeviceDeliveryPrivateKey::generate()?;
        let grant = f.grant()?;
        let pins = f.pins(&grant, &device)?;
        let (mut challenge, pending) =
            begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
        let token = Zeroizing::new(*pending.token);
        challenge.claims.token_commitment = Digest::hash(b"wrong authenticated commitment");
        (challenge.encapped_key, challenge.ciphertext) = seal_token(&challenge.claims, &token)?;
        resign(&mut challenge, &f.signing[1])?;
        let error = open_token(&challenge, &device)
            .expect_err("Wrong commitment must fail after decryption");
        assert_eq!(error.to_string(), "Decrypted token commitment differs");
        assert!(
            answer_device_binding(&journal, &pins, &challenge, &device, &f.chat, &mut || Ok(
                NOW
            ))
            .is_err()
        );

        let (challenge, pending) =
            begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
        let mut response =
            answer_device_binding(&journal, &pins, &challenge, &device, &f.chat, &mut || {
                Ok(NOW)
            })?;
        let mut wrong = decode_fixed(&response.claims.token, 32)?;
        wrong[0] ^= 1;
        response.claims.token = URL_SAFE_NO_PAD.encode(wrong);
        response.signature = sign(
            RESPONSE_DOMAIN,
            &response.claims,
            MAX_RESPONSE_BYTES,
            &f.chat,
        )?;
        verify_signature(
            RESPONSE_DOMAIN,
            &response.claims,
            MAX_RESPONSE_BYTES,
            &pins.chat_key,
            &response.signature,
        )?;
        let calls = Cell::new(0);
        assert!(
            verify_device_binding(&journal, &pins, pending, &response, &mut || {
                calls.set(calls.get() + 1);
                Ok(NOW)
            })
            .is_err()
        );
        assert_eq!(calls.get(), 2);
        Ok(())
    }

    #[test]
    fn failed_calculation_still_checks_clock_and_actual_journal_and_drops_result() -> Result<()> {
        let f = Fixture::new()?;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("j");
        let journal = f.journal(&path)?;
        let device = DeviceDeliveryPrivateKey::generate()?;
        let grant = f.grant()?;
        let pins = f.pins(&grant, &device)?;
        let called = Cell::new(false);
        let clocks = Cell::new(0);
        let mut clock = || {
            clocks.set(clocks.get() + 1);
            Ok(NOW)
        };
        let error = guarded::<()>(&journal, &pins, &grant, &mut clock, None, |_| {
            called.set(true);
            fs::remove_file(path.join("journal.bin"))?;
            Err(anyhow::anyhow!("synthetic calculation failure"))
        })
        .expect_err("Postcheck must fail");
        assert!(called.get());
        assert_eq!(clocks.get(), 2);
        assert_ne!(error.to_string(), "synthetic calculation failure");
        assert!(journal.checkpoint().is_err());
        Ok(())
    }

    #[test]
    fn denied_precheck_never_enters_calculation_and_clock_overflow_fails() -> Result<()> {
        let f = Fixture::new()?;
        let temp = tempfile::tempdir()?;
        let journal = f.journal(&temp.path().join("j"))?;
        let device = DeviceDeliveryPrivateKey::generate()?;
        let grant = f.grant()?;
        let mut pins = f.pins(&grant, &device)?;
        pins.grant_id = Digest::hash(b"wrong grant");
        let called = Cell::new(false);
        let clocks = Cell::new(0);
        assert!(guarded::<()>(
            &journal,
            &pins,
            &grant,
            &mut || {
                clocks.set(clocks.get() + 1);
                Ok(NOW)
            },
            None,
            |_| {
                called.set(true);
                Ok(Timed {
                    value: (),
                    issued: NOW,
                    expires: NOW + 1,
                })
            }
        )
        .is_err());
        assert!(!called.get());
        assert_eq!(clocks.get(), 2);
        let near_end = u64::MAX - 1;
        let near_grant = BindingGrant::issue(
            || Ok(f.checkpoint.clone()),
            near_end,
            &f.signing[1],
            crate::peer_admission::GrantInput {
                chat_key: PublicKey::from_signing_key(&f.chat),
                permissions: vec![crate::peer_admission::Permission::Chat],
                expires_at_ms: u64::MAX,
            },
        )?;
        let pins = f.pins(&near_grant, &device)?;
        assert!(
            begin_device_binding(&journal, &pins, &near_grant, &f.signing[1], &mut || Ok(
                near_end
            ))
            .is_err()
        );
        Ok(())
    }
}

/// Dedicated protected persistence of an ordinary device identity; no room authority.
pub mod key_storage;
