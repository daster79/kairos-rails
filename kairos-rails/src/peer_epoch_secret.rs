//! Offline, bounded preparation of recipient-specific governance epoch secrets.
//!
//! This module generates recipient encryption keys separately from policy
//! signing keys. Public bindings authorize a selected delivery key and reject
//! identical signing points; they cannot prove independent generation of an
//! imported key or possession of its private key. This module installs no live
//! transport/library key, confers no forward secrecy, and establishes no
//! independent journal freshness.
use crate::crypto::{single_shot_open_in_place_detached, single_shot_seal_in_place_detached};
use crate::peer_governance::{
    canonical_object_id, epoch_binding_canonical_bytes, CanonicalIdDomain, CanonicalIdValue,
    Checkpoint, Digest, ParticipantCodecValue, Policy, PublicKey, Role, Signature, MAX_MEMBERS,
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hpke::{
    aead::{AeadTag, AesGcm128},
    kdf::HkdfSha256,
    kem::DhP256HkdfSha256,
    Deserializable, Kem, OpModeR, OpModeS, Serializable,
};
use p256::ecdsa::{
    signature::Signer, signature::Verifier, Signature as EcdsaSignature, SigningKey, VerifyingKey,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{collections::BTreeSet, fmt};
use zeroize::Zeroizing;

pub const VERSION: u8 = 1;
pub const MAX_BINDING_BYTES: usize = 4 * 1024;
pub const MAX_BUNDLE_BYTES: usize = 256 * 1024;
const SCOPE_DOMAIN: &str = "kairos-peer-epoch-secret-scope-v1";
const BINDING_DOMAIN: &str = "kairos-peer-epoch-delivery-binding-v1";
const BINDING_ID_DOMAIN: &str = "kairos-peer-epoch-delivery-binding-id-v1";
const BINDINGS_DOMAIN: &str = "kairos-peer-epoch-bindings-v1";
const BUNDLE_DOMAIN: &str = "kairos-peer-epoch-secret-bundle-v1";
const ROOT_DOMAIN: &[u8] = b"kairos-peer-epoch-root-commitment-v1\0";
const HPKE_INFO_DOMAIN: &str = "kairos-peer-epoch-wrap-info-v1";
const HPKE_AAD_DOMAIN: &str = "kairos-peer-epoch-wrap-aad-v1";

fn bounded<T: Serialize>(value: &T, max: usize) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(raw.len() <= max, "Epoch secret object exceeds byte limit");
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
    ensure!(raw.len() <= max, "Epoch secret input exceeds byte limit");
    let value: T = serde_json::from_slice(raw)?;
    ensure!(
        serde_json::to_vec(&value)? == raw,
        "Epoch secret JSON must use its canonical typed encoding"
    );
    Ok(value)
}

/// A single fixed RFC 9180 Base-mode suite; algorithms are not negotiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EpochSecretSuite {
    #[serde(rename = "hpke-p256-hkdf-sha256-aes128gcm")]
    P256HkdfSha256Aes128Gcm,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochSecretScope {
    pub version: u8,
    pub genesis: Digest,
    pub room: String,
    pub parent: Digest,
    pub parent_policy: Digest,
    pub next_epoch: u64,
    pub resulting_policy: Digest,
}
impl ParticipantCodecValue for EpochSecretScope {}
impl EpochSecretScope {
    pub fn new(parent: &Checkpoint, policy: &Policy) -> Result<Self> {
        let scope = Self {
            version: VERSION,
            genesis: parent.genesis_id().clone(),
            room: parent.room().to_owned(),
            parent: parent.id().clone(),
            parent_policy: parent.policy_id()?,
            next_epoch: parent
                .epoch()
                .checked_add(1)
                .context("Governance epoch exhausted")?,
            resulting_policy: policy.id()?,
        };
        scope.validate_for(parent, policy)?;
        Ok(scope)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION && crate::valid_id(&self.room) && self.next_epoch > 0,
            "Invalid epoch secret scope version, room, or epoch"
        );
        epoch_binding_canonical_bytes(self)?;
        Ok(())
    }
    pub fn validate_for(&self, parent: &Checkpoint, policy: &Policy) -> Result<()> {
        self.validate()?;
        ensure!(
            &self.genesis == parent.genesis_id()
                && self.room == parent.room()
                && &self.parent == parent.id()
                && self.parent_policy == parent.policy_id()?
                && Some(self.next_epoch) == parent.epoch().checked_add(1)
                && self.resulting_policy == policy.id()?,
            "Epoch secret scope must bind the exact parent and resulting policy"
        );
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(SCOPE_DOMAIN, self, MAX_BINDING_BYTES)
    }
}

/// Canonical RFC 9180 P-256 public key: a 65-byte uncompressed SEC1 point.
/// This distinct type cannot be confused with compressed policy signing keys.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DeliveryPublicKey(String);
impl DeliveryPublicKey {
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        ensure!(value.len() == 87, "Invalid delivery public key length");
        let raw = URL_SAFE_NO_PAD.decode(&value)?;
        ensure!(
            raw.len() == 65 && raw[0] == 4 && URL_SAFE_NO_PAD.encode(&raw) == value,
            "Delivery public key must use canonical uncompressed P-256 encoding"
        );
        let key = crate::peer_governance::decode_hpke_p256_delivery_point(&raw)?;
        ensure!(
            &key.to_bytes()[..] == raw.as_slice(),
            "Noncanonical delivery point"
        );
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub(crate) fn policy_point(&self) -> Result<PublicKey> {
        // Reuse only the existing exact public-point parse within an actual
        // owner. Outside that scope (or on any cache fallback), the stock HPKE
        // P-256 parser still checks the curve point afresh. Its canonical SEC1
        // serialization is 0x04 || x || y; compressed SEC1 retains x and y parity.
        // The resulting policy key still passes its original canonical parser.
        let key = crate::peer_governance::decode_hpke_p256_delivery_point(
            &URL_SAFE_NO_PAD.decode(&self.0)?,
        )?;
        let uncompressed = key.to_bytes();
        let mut compressed = [0_u8; 33];
        compressed[0] = 2 | (uncompressed[64] & 1);
        compressed[1..].copy_from_slice(&uncompressed[1..33]);
        PublicKey::parse(hex::encode(compressed))
    }
}
impl TryFrom<String> for DeliveryPublicKey {
    type Error = anyhow::Error;
    fn try_from(value: String) -> Result<Self> {
        Self::parse(value)
    }
}
impl From<DeliveryPublicKey> for String {
    fn from(value: DeliveryPublicKey) -> Self {
        value.0
    }
}

/// An independent delivery key. Secret bytes are zeroized on drop, are never
/// serialized by this type, and are omitted from Debug. Persistence must use
/// protected encrypted storage; this module performs no filesystem writes.
pub struct DeliveryPrivateKey {
    secret: Zeroizing<[u8; 32]>,
    public: DeliveryPublicKey,
}
impl fmt::Debug for DeliveryPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeliveryPrivateKey")
            .field("public", &self.public)
            .field("secret", &"<redacted>")
            .finish()
    }
}
impl DeliveryPrivateKey {
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        for _ in 0..64 {
            getrandom::fill(bytes.as_mut())
                .map_err(|_| anyhow::anyhow!("Cannot generate delivery private key entropy"))?;
            if p256::SecretKey::from_slice(bytes.as_slice()).is_ok() {
                return Self::from_secret_bytes(bytes.as_slice());
            }
        }
        anyhow::bail!("Cannot generate valid delivery private key scalar")
    }
    /// Only load bytes obtained from separately authenticated protected storage.
    pub fn from_secret_bytes(raw: &[u8]) -> Result<Self> {
        ensure!(raw.len() == 32, "Delivery secret key must be 32 bytes");
        let key = <DhP256HkdfSha256 as Kem>::PrivateKey::from_bytes(raw)?;
        let public = DhP256HkdfSha256::sk_to_pk(&key);
        let public = DeliveryPublicKey::parse(URL_SAFE_NO_PAD.encode(public.to_bytes()))?;
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(raw);
        Ok(Self { secret, public })
    }
    pub fn public_key(&self) -> &DeliveryPublicKey {
        &self.public
    }
    /// Explicit secret export for a protected-storage adapter, never JSON/logging.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.secret)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryBindingClaims {
    pub version: u8,
    pub scope: EpochSecretScope,
    pub suite: EpochSecretSuite,
    pub recipient: PublicKey,
    pub delivery_key: DeliveryPublicKey,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryBinding {
    pub claims: DeliveryBindingClaims,
    pub signature: Signature,
}
impl DeliveryBinding {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.claims.version == VERSION,
            "Unsupported delivery binding version"
        );
        self.claims.scope.validate()?;
        PublicKey::parse(self.claims.recipient.as_str())?;
        DeliveryPublicKey::parse(self.claims.delivery_key.as_str())?;
        Signature::parse(self.signature.as_str())?;
        bounded(self, MAX_BINDING_BYTES)?;
        Ok(())
    }
    pub fn issue(
        parent: &Checkpoint,
        policy: &Policy,
        delivery_key: DeliveryPublicKey,
        signer: &SigningKey,
    ) -> Result<Self> {
        let claims = DeliveryBindingClaims {
            version: VERSION,
            scope: EpochSecretScope::new(parent, policy)?,
            suite: EpochSecretSuite::P256HkdfSha256Aes128Gcm,
            recipient: PublicKey::from_signing_key(signer),
            delivery_key,
        };
        let signature: EcdsaSignature =
            signer.sign(&canonical(BINDING_DOMAIN, &claims, MAX_BINDING_BYTES)?);
        let signature = signature.normalize_s();
        let binding = Self {
            claims,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        binding.verify_for(parent, policy)?;
        Ok(binding)
    }
    pub fn verify_policy(&self, scope: &EpochSecretScope, policy: &Policy) -> Result<()> {
        self.validate()?;
        scope.validate()?;
        policy.validate()?;
        ensure!(
            self.claims.version == VERSION
                && &self.claims.scope == scope
                && scope.resulting_policy == policy.id()?,
            "Delivery binding scope differs from the resulting policy"
        );
        ensure!(
            policy
                .members
                .iter()
                .any(|member| member.key == self.claims.recipient && member.has_role(Role::Member)),
            "Delivery recipient is not an admitted resulting-policy member"
        );
        let delivery_point = self.claims.delivery_key.policy_point()?;
        ensure!(
            policy
                .members
                .iter()
                .all(|member| member.key != delivery_point),
            "Delivery encryption key must not reuse any policy signing key"
        );
        // Revalidate typed public inputs as well as parsed JSON.
        PublicKey::parse(self.claims.recipient.as_str())?;
        DeliveryPublicKey::parse(self.claims.delivery_key.as_str())?;
        Signature::parse(self.signature.as_str())?;
        let key = VerifyingKey::from_sec1_bytes(&hex::decode(self.claims.recipient.as_str())?)?;
        let signature =
            EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(self.signature.as_str())?)?;
        key.verify(
            &canonical(BINDING_DOMAIN, &self.claims, MAX_BINDING_BYTES)?,
            &signature,
        )
        .context("Invalid delivery binding signature")?;
        bounded(self, MAX_BINDING_BYTES)?;
        Ok(())
    }
    pub fn verify_for(&self, parent: &Checkpoint, policy: &Policy) -> Result<()> {
        self.claims.scope.validate_for(parent, policy)?;
        self.verify_policy(&self.claims.scope, policy)?;
        let delivery_point = self.claims.delivery_key.policy_point()?;
        ensure!(
            parent
                .policy()
                .members
                .iter()
                .all(|member| member.key != delivery_point),
            "Delivery encryption key must not reuse any parent policy signing key"
        );
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(BINDING_ID_DOMAIN, self, MAX_BINDING_BYTES)
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        bounded(self, MAX_BINDING_BYTES)
    }
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let binding: Self = parse_canonical(raw, MAX_BINDING_BYTES)?;
        binding.validate()?;
        Ok(binding)
    }
}

fn recipient_keys(policy: &Policy) -> Result<Vec<PublicKey>> {
    policy.validate()?;
    let keys: Vec<_> = policy
        .members
        .iter()
        .filter(|member| member.has_role(Role::Member))
        .map(|member| member.key.clone())
        .collect();
    ensure!(
        !keys.is_empty() && keys.len() <= MAX_MEMBERS,
        "Invalid epoch recipient count"
    );
    Ok(keys)
}
// Exact public ordered recipient vectors only. The caller still performs the
// original fresh policy validation and recipient count check before ID lookup.
impl ParticipantCodecValue for Vec<PublicKey> {}
impl CanonicalIdValue for Vec<PublicKey> {
    const ID_DOMAIN: CanonicalIdDomain = CanonicalIdDomain::EpochRecipients;
    const ID_LIMIT: usize = MAX_BUNDLE_BYTES;
}

pub fn recipients_digest(policy: &Policy) -> Result<Digest> {
    let keys = recipient_keys(policy)?;
    canonical_object_id(&keys)
}

/// Public commitment embedded in a versioned governance successor candidate.
/// It contains no plaintext epoch root or recipient private key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochSecretDescriptor {
    pub version: u8,
    pub scope: EpochSecretScope,
    pub suite: EpochSecretSuite,
    pub recipients_digest: Digest,
    pub bindings_digest: Digest,
    pub bundle_digest: Digest,
    pub root_commitment: Digest,
}
impl ParticipantCodecValue for EpochSecretDescriptor {}
impl EpochSecretDescriptor {
    pub fn validate_policy(&self, policy: &Policy) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported epoch secret descriptor version"
        );
        self.scope.validate()?;
        ensure!(
            self.scope.resulting_policy == policy.id()?
                && self.recipients_digest == recipients_digest(policy)?,
            "Epoch secret descriptor differs from the exact resulting-policy recipients"
        );
        epoch_binding_canonical_bytes(self)?;
        Ok(())
    }
    pub fn validate_for(&self, parent: &Checkpoint, policy: &Policy) -> Result<()> {
        self.scope.validate_for(parent, policy)?;
        self.validate_policy(policy)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochSecretEntry {
    pub binding: DeliveryBinding,
    /// Canonical URL-safe base64, no padding, of a 65-byte HPKE KEM point.
    pub encapped_key: String,
    /// Canonical URL-safe base64, no padding, of 32 encrypted bytes + 16 tag bytes.
    pub ciphertext: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochSecretBundle {
    pub version: u8,
    pub scope: EpochSecretScope,
    pub suite: EpochSecretSuite,
    pub root_commitment: Digest,
    pub entries: Vec<EpochSecretEntry>,
}

fn decode_fixed(value: &str, size: usize, name: &str) -> Result<Vec<u8>> {
    ensure!(
        value.len() == (size * 8).div_ceil(6),
        "Invalid {name} encoded length"
    );
    let raw = URL_SAFE_NO_PAD.decode(value)?;
    ensure!(
        raw.len() == size && URL_SAFE_NO_PAD.encode(&raw) == value,
        "Noncanonical {name} encoding"
    );
    Ok(raw)
}
fn bindings_digest(entries: &[EpochSecretEntry]) -> Result<Digest> {
    let bindings: Vec<_> = entries.iter().map(|entry| &entry.binding).collect();
    object_id(BINDINGS_DOMAIN, &bindings, MAX_BUNDLE_BYTES)
}
pub(crate) fn root_commitment(root: &[u8; 32]) -> Digest {
    // Scope-independent: the same root produces the same commitment at every
    // epoch, allowing governance to reject immediate root reuse.
    let mut bytes = Zeroizing::new(Vec::with_capacity(ROOT_DOMAIN.len() + 32));
    bytes.extend_from_slice(ROOT_DOMAIN);
    bytes.extend_from_slice(root);
    Digest::hash(&*bytes)
}
#[derive(Serialize)]
struct WrapContext<'a> {
    version: u8,
    scope: &'a Digest,
    suite: EpochSecretSuite,
    recipient: &'a PublicKey,
    delivery_key: &'a DeliveryPublicKey,
    binding: &'a Digest,
    root_commitment: &'a Digest,
}
fn wrap_context(binding: &DeliveryBinding, commitment: &Digest) -> Result<(Vec<u8>, Vec<u8>)> {
    let scope = binding.claims.scope.id()?;
    let binding_id = binding.id()?;
    let info = canonical(
        HPKE_INFO_DOMAIN,
        &(&scope, binding.claims.suite),
        MAX_BINDING_BYTES,
    )?;
    let aad = canonical(
        HPKE_AAD_DOMAIN,
        &WrapContext {
            version: VERSION,
            scope: &scope,
            suite: binding.claims.suite,
            recipient: &binding.claims.recipient,
            delivery_key: &binding.claims.delivery_key,
            binding: &binding_id,
            root_commitment: commitment,
        },
        MAX_BINDING_BYTES,
    )?;
    Ok((info, aad))
}
fn seal_root(
    binding: DeliveryBinding,
    root: &[u8; 32],
    commitment: &Digest,
) -> Result<EpochSecretEntry> {
    let key = <DhP256HkdfSha256 as Kem>::PublicKey::from_bytes(
        &URL_SAFE_NO_PAD.decode(binding.claims.delivery_key.as_str())?,
    )?;
    let (info, aad) = wrap_context(&binding, commitment)?;
    // In-place buffers are zeroized even if HPKE fails after copying plaintext.
    let mut sealed = Zeroizing::new(*root);
    let (encapped, tag) = single_shot_seal_in_place_detached::<
        AesGcm128,
        HkdfSha256,
        crate::peer_purpose_delivery::OpenSslP256,
        _,
    >(
        &OpModeS::Base,
        &key,
        &info,
        sealed.as_mut_slice(),
        &aad,
        &mut rand_core::UnwrapErr(getrandom::SysRng),
    )?;
    let mut ciphertext = sealed.to_vec(); // Public ciphertext after successful seal.
    ciphertext.extend_from_slice(&tag.to_bytes());
    Ok(EpochSecretEntry {
        binding,
        encapped_key: URL_SAFE_NO_PAD.encode(encapped.to_bytes()),
        ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
    })
}
fn open_root(
    entry: &EpochSecretEntry,
    commitment: &Digest,
    key: &DeliveryPrivateKey,
) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(
        &entry.binding.claims.delivery_key == key.public_key(),
        "Delivery private key differs from recipient binding"
    );
    let private = <DhP256HkdfSha256 as Kem>::PrivateKey::from_bytes(key.secret.as_slice())?;
    let encapped = <DhP256HkdfSha256 as Kem>::EncappedKey::from_bytes(&decode_fixed(
        &entry.encapped_key,
        65,
        "encapsulated key",
    )?)?;
    let ciphertext = decode_fixed(&entry.ciphertext, 48, "ciphertext")?;
    let tag = AeadTag::<AesGcm128>::from_bytes(&ciphertext[32..])?;
    let mut opened = Zeroizing::new([0; 32]);
    opened.copy_from_slice(&ciphertext[..32]);
    let (info, aad) = wrap_context(&entry.binding, commitment)?;
    single_shot_open_in_place_detached::<AesGcm128, HkdfSha256, DhP256HkdfSha256>(
        &OpModeR::Base,
        &private,
        &encapped,
        &info,
        opened.as_mut_slice(),
        &aad,
        &tag,
    )?;
    ensure!(
        root_commitment(&opened) == *commitment,
        "Recovered epoch root differs from its public commitment"
    );
    Ok(opened)
}

impl EpochSecretBundle {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported epoch secret bundle version"
        );
        self.scope.validate()?;
        ensure!(
            !self.entries.is_empty() && self.entries.len() <= MAX_MEMBERS
                && self.entries.windows(2).all(|pair| pair[0].binding.claims.recipient < pair[1].binding.claims.recipient),
            "Epoch secret recipients must be bounded, unique, and sorted"
        );
        let mut keys = BTreeSet::new();
        for entry in &self.entries {
            entry.binding.validate()?;
            ensure!(
                entry.binding.claims.scope == self.scope
                    && entry.binding.claims.suite == self.suite,
                "Recipient binding differs from bundle scope or suite"
            );
            ensure!(
                keys.insert(&entry.binding.claims.delivery_key),
                "Recipients must use distinct delivery encryption keys"
            );
            let encapped = decode_fixed(&entry.encapped_key, 65, "encapsulated key")?;
            let key = <DhP256HkdfSha256 as Kem>::EncappedKey::from_bytes(&encapped)?;
            ensure!(
                &key.to_bytes()[..] == encapped.as_slice(),
                "Noncanonical encapsulated key point"
            );
            decode_fixed(&entry.ciphertext, 48, "ciphertext")?;
        }
        bounded(self, MAX_BUNDLE_BYTES)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(BUNDLE_DOMAIN, self, MAX_BUNDLE_BYTES)
    }
    fn validate_for(&self, parent: &Checkpoint, policy: &Policy) -> Result<()> {
        self.validate()?;
        self.scope.validate_for(parent, policy)?;
        let expected = recipient_keys(policy)?;
        let actual: Vec<_> = self
            .entries
            .iter()
            .map(|entry| entry.binding.claims.recipient.clone())
            .collect();
        ensure!(
            actual == expected,
            "Epoch bundle differs from exact resulting-policy recipients"
        );
        for entry in &self.entries {
            entry.binding.verify_for(parent, policy)?;
        }
        Ok(())
    }
    pub fn verify_draft(
        &self,
        parent: &Checkpoint,
        policy: &Policy,
        descriptor: &EpochSecretDescriptor,
    ) -> Result<()> {
        self.validate_for(parent, policy)?;
        descriptor.validate_for(parent, policy)?;
        ensure!(
            descriptor.scope == self.scope
                && descriptor.suite == self.suite
                && descriptor.root_commitment == self.root_commitment
                && descriptor.bindings_digest == bindings_digest(&self.entries)?
                && descriptor.bundle_digest == self.id()?,
            "Epoch bundle differs from the exact committed descriptor"
        );
        Ok(())
    }
    /// Decrypt an UNCOMMITTED draft for recipient pre-approval checks. This
    /// establishes neither quorum certification nor current runtime authority;
    /// callers MUST NOT install its result as an approved live epoch key.
    pub fn open_draft(
        &self,
        parent: &Checkpoint,
        policy: &Policy,
        descriptor: &EpochSecretDescriptor,
        key: &DeliveryPrivateKey,
    ) -> Result<Zeroizing<[u8; 32]>> {
        self.verify_draft(parent, policy, descriptor)?;
        let entry = self
            .entries
            .iter()
            .find(|entry| &entry.binding.claims.delivery_key == key.public_key())
            .context("Private key is not an exact epoch-bundle recipient")?;
        open_root(entry, &self.root_commitment, key)
    }
    /// Validate the exact bundle committed by an actual verified successor.
    /// Checkpoints are caller-selected verified authority snapshots; no latest
    /// healthy-journal-head or live-key installation claim is implied.
    pub fn verify_certified(&self, parent: &Checkpoint, successor: &Checkpoint) -> Result<()> {
        let descriptor = successor
            .epoch_secret()
            .context("Verified successor does not commit an epoch secret bundle")?;
        ensure!(
            &descriptor.scope.genesis == successor.genesis_id()
                && descriptor.scope.room == successor.room()
                && descriptor.scope.next_epoch == successor.epoch()
                && descriptor.scope.resulting_policy == successor.policy_id()?,
            "Certified epoch descriptor differs from the verified successor"
        );
        self.verify_draft(parent, successor.policy(), descriptor)
    }
    /// Open only the exact bundle committed by an actual verified successor.
    /// Both checkpoints must come from the caller's healthy, pinned authority
    /// chain. This checks certification and scope, but does not provide an
    /// independent latest-head witness or install a live transport/library key.
    pub fn open_certified(
        &self,
        parent: &Checkpoint,
        successor: &Checkpoint,
        key: &DeliveryPrivateKey,
    ) -> Result<Zeroizing<[u8; 32]>> {
        self.verify_certified(parent, successor)?;
        let entry = self
            .entries
            .iter()
            .find(|entry| &entry.binding.claims.delivery_key == key.public_key())
            .context("Private key is not an exact epoch-bundle recipient")?;
        open_root(entry, &self.root_commitment, key)
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        bounded(self, MAX_BUNDLE_BYTES)
    }
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let bundle: Self = parse_canonical(raw, MAX_BUNDLE_BYTES)?;
        bundle.validate()?;
        Ok(bundle)
    }
}

/// Fresh public package preparation. The plaintext root exists only in
/// zeroizing temporary buffers and is dropped after sealing every recipient.
/// The returned bundle/descriptor is still an uncommitted proposal.
#[derive(Debug)]
pub struct PreparedEpochSecret {
    bundle: EpochSecretBundle,
    descriptor: EpochSecretDescriptor,
}
impl PreparedEpochSecret {
    pub fn prepare(
        parent: &Checkpoint,
        policy: &Policy,
        mut bindings: Vec<DeliveryBinding>,
    ) -> Result<Self> {
        let scope = EpochSecretScope::new(parent, policy)?;
        bindings.sort_by(|left, right| left.claims.recipient.cmp(&right.claims.recipient));
        ensure!(
            bindings.len() <= MAX_MEMBERS,
            "Epoch secret has too many recipients"
        );
        let expected = recipient_keys(policy)?;
        let actual: Vec<_> = bindings
            .iter()
            .map(|binding| binding.claims.recipient.clone())
            .collect();
        ensure!(
            actual == expected,
            "Every resulting-policy recipient must supply exactly one binding"
        );
        let mut keys = BTreeSet::new();
        for binding in &bindings {
            binding.verify_for(parent, policy)?;
            ensure!(
                keys.insert(&binding.claims.delivery_key),
                "Recipients must use distinct delivery encryption keys"
            );
        }
        let mut root = Zeroizing::new([0; 32]);
        getrandom::fill(root.as_mut())
            .map_err(|error| anyhow::anyhow!("Cannot generate fresh epoch root: {error}"))?;
        let root_commitment = root_commitment(&root);
        let entries = bindings
            .into_iter()
            .map(|binding| seal_root(binding, &root, &root_commitment))
            .collect::<Result<Vec<_>>>()?;
        let bundle = EpochSecretBundle {
            version: VERSION,
            scope: scope.clone(),
            suite: EpochSecretSuite::P256HkdfSha256Aes128Gcm,
            root_commitment: root_commitment.clone(),
            entries,
        };
        let descriptor = EpochSecretDescriptor {
            version: VERSION,
            scope,
            suite: bundle.suite,
            recipients_digest: recipients_digest(policy)?,
            bindings_digest: bindings_digest(&bundle.entries)?,
            bundle_digest: bundle.id()?,
            root_commitment,
        };
        bundle.verify_draft(parent, policy, &descriptor)?;
        Ok(Self { bundle, descriptor })
    }
    pub fn bundle(&self) -> &EpochSecretBundle {
        &self.bundle
    }
    pub fn descriptor(&self) -> &EpochSecretDescriptor {
        &self.descriptor
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_governance::{Genesis, Member, PinnedGenesis, Quorums};

    fn fixture() -> Result<(Checkpoint, DeliveryPrivateKey, DeliveryBinding)> {
        // Synthetic test signing key; never an operational identity.
        let signer = SigningKey::from_slice(&[11; 32])?;
        let policy = Policy::new(
            vec![Member {
                key: PublicKey::from_signing_key(&signer),
                roles: vec![Role::Member, Role::Governor],
            }],
            0,
            Quorums {
                admission: 1,
                roles: 1,
                owner: 1,
                policy: 1,
                release: 1,
            },
        )?;
        let genesis = Genesis::new("epoch-wrap-negative-fixture", policy, None)?;
        let proof = genesis.sign_possession(&signer)?;
        let pinned = PinnedGenesis::new(genesis, vec![proof])?;
        let parent = pinned.verify(&pinned.genesis.id()?)?;
        let key = DeliveryPrivateKey::generate()?;
        let binding =
            DeliveryBinding::issue(&parent, parent.policy(), key.public_key().clone(), &signer)?;
        Ok((parent, key, binding))
    }
    fn package(
        parent: &Checkpoint,
        entry: EpochSecretEntry,
        commitment: Digest,
    ) -> Result<(EpochSecretBundle, EpochSecretDescriptor)> {
        let bundle = EpochSecretBundle {
            version: VERSION,
            scope: entry.binding.claims.scope.clone(),
            suite: entry.binding.claims.suite,
            root_commitment: commitment.clone(),
            entries: vec![entry],
        };
        let descriptor = EpochSecretDescriptor {
            version: VERSION,
            scope: bundle.scope.clone(),
            suite: bundle.suite,
            recipients_digest: recipients_digest(parent.policy())?,
            bindings_digest: bindings_digest(&bundle.entries)?,
            bundle_digest: bundle.id()?,
            root_commitment: commitment,
        };
        bundle.verify_draft(parent, parent.policy(), &descriptor)?;
        Ok((bundle, descriptor))
    }
    #[test]
    fn recomputed_package_with_wrong_hpke_info_or_aad_never_opens() -> Result<()> {
        let (parent, key, binding) = fixture()?;
        let root = Zeroizing::new([19; 32]);
        let commitment = root_commitment(&root);
        for change_info in [true, false] {
            let public = <DhP256HkdfSha256 as Kem>::PublicKey::from_bytes(
                &URL_SAFE_NO_PAD.decode(key.public_key().as_str())?,
            )?;
            let (mut info, mut aad) = wrap_context(&binding, &commitment)?;
            if change_info {
                info.push(1);
            } else {
                aad.push(1);
            }
            let mut ciphertext = Zeroizing::new(*root);
            let (encapped, tag) =
                single_shot_seal_in_place_detached::<AesGcm128, HkdfSha256, DhP256HkdfSha256, _>(
                    &OpModeS::Base,
                    &public,
                    &info,
                    ciphertext.as_mut_slice(),
                    &aad,
                    &mut rand_core::UnwrapErr(getrandom::SysRng),
                )?;
            let mut bytes = ciphertext.to_vec();
            bytes.extend_from_slice(&tag.to_bytes());
            let entry = EpochSecretEntry {
                binding: binding.clone(),
                encapped_key: URL_SAFE_NO_PAD.encode(encapped.to_bytes()),
                ciphertext: URL_SAFE_NO_PAD.encode(bytes),
            };
            let (bundle, descriptor) = package(&parent, entry, commitment.clone())?;
            assert!(bundle
                .open_draft(&parent, parent.policy(), &descriptor, &key)
                .is_err());
        }
        Ok(())
    }
    #[test]
    fn valid_aead_with_inconsistent_committed_root_is_rejected_after_decryption() -> Result<()> {
        let (parent, key, binding) = fixture()?;
        let commitment = root_commitment(&[21; 32]);
        let entry = seal_root(binding, &[22; 32], &commitment)?;
        let (bundle, descriptor) = package(&parent, entry, commitment)?;
        let error = bundle
            .open_draft(&parent, parent.policy(), &descriptor, &key)
            .unwrap_err();
        assert!(error.to_string().contains("commitment"));
        assert!(!error.to_string().contains(&hex::encode([22; 32])));
        Ok(())
    }
    #[test]
    fn wrong_recipient_private_key_cannot_decrypt_a_retained_recipient_wrap() -> Result<()> {
        let (_, key, binding) = fixture()?;
        let root = Zeroizing::new([23; 32]);
        let commitment = root_commitment(&root);
        let entry = seal_root(binding, &root, &commitment)?;
        let wrong_key = DeliveryPrivateKey::generate()?;
        assert_ne!(wrong_key.public_key(), key.public_key());
        let private =
            <DhP256HkdfSha256 as Kem>::PrivateKey::from_bytes(wrong_key.secret.as_slice())?;
        let encapped = <DhP256HkdfSha256 as Kem>::EncappedKey::from_bytes(&decode_fixed(
            &entry.encapped_key,
            65,
            "encapsulated key",
        )?)?;
        let raw = decode_fixed(&entry.ciphertext, 48, "ciphertext")?;
        let tag = AeadTag::<AesGcm128>::from_bytes(&raw[32..])?;
        let mut payload = Zeroizing::new([0; 32]);
        payload.copy_from_slice(&raw[..32]);
        let (info, aad) = wrap_context(&entry.binding, &commitment)?;
        assert!(
            single_shot_open_in_place_detached::<AesGcm128, HkdfSha256, DhP256HkdfSha256>(
                &OpModeR::Base,
                &private,
                &encapped,
                &info,
                payload.as_mut_slice(),
                &aad,
                &tag,
            )
            .is_err()
        );
        Ok(())
    }
}
