//! Offline Axios policy/certificate verification, separate from peer runtime authority.
//!
//! Signatures authenticate a pinned policy chain under its declared fault assumptions.
//! This module supplies neither durable vote locks, progress/consensus, live admission,
//! key rotation, torrent-piece verification nor Timē accounting. A signing caller MUST
//! durably reserve the global (genesis, next epoch) slot before releasing an approval.
use crate::{
    peer_epoch_secret::EpochSecretDescriptor, peer_purpose_delegation::DelegationExtension,
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{signature::Signer, Signature as EcdsaSignature, SigningKey, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{collections::BTreeSet, str::FromStr};

mod fresh_verification;
pub(crate) use fresh_verification::{
    admission_canonical_bytes, canonical_object_id, decode_hpke_p256_delivery_point,
    decode_p256_public_point, delegation_canonical_bytes, epoch_binding_canonical_bytes,
    participant_canonical_bytes, verify_fresh_p256, CanonicalIdDomain, CanonicalIdValue,
    OwnerSignatureMathCache, ParticipantCodecValue,
};

#[cfg(test)]
use p256::ecdsa::signature::Verifier;

pub mod anti_rollback;
pub mod constitutional;
mod owner_removal_review;
mod purpose_input;
pub use anti_rollback::{
    evaluate_dual_observer_agreement, AgreementFreezeReason, DualObserverVerdict,
    ObserverColdState, SharedRecoveryFloor, SignedObserverObservation,
    SHARED_RECOVERY_FLOOR_VERSION,
};
pub use owner_removal_review::{verify_owner_removal_reviews, OwnerRemovalReview};
pub const VERSION: u8 = 1;
/// Candidates binding offline recipient-specific epoch-secret bundles.
pub const EPOCH_SECRET_VERSION: u8 = 2;
/// Candidates certifying exact public purpose-delegation declarations offline.
pub const PURPOSE_DELEGATION_VERSION: u8 = 3;
pub const MAX_BYTES: usize = 64 * 1024;
pub const MAX_MEMBERS: usize = 128;
pub const MAX_GOVERNORS: usize = 16;
pub const MAX_PROPOSALS: usize = 16;

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn digest_valid(value: &str) -> Result<()> {
    ensure!(
        value.len() == 64 && lower_hex(value),
        "Digest must be 64 lowercase hexadecimal characters"
    );
    Ok(())
}
fn decode_canonical_key(value: &str) -> Result<VerifyingKey> {
    ensure!(
        value.len() == 66
            && lower_hex(value)
            && (value.starts_with("02") || value.starts_with("03")),
        "Use a canonical compressed P-256 public key"
    );
    let bytes = hex::decode(value)?;
    let key = decode_p256_public_point(&bytes)?;
    ensure!(
        key.to_sec1_point(true).as_bytes() == bytes,
        "Noncanonical public key"
    );
    Ok(key)
}
fn key_valid(value: &str) -> Result<()> {
    decode_canonical_key(value).map(|_| ())
}
fn decode_canonical_signature(value: &str) -> Result<EcdsaSignature> {
    ensure!(value.len() == 86, "Invalid signature length");
    let bytes = URL_SAFE_NO_PAD.decode(value)?;
    ensure!(
        bytes.len() == 64 && URL_SAFE_NO_PAD.encode(&bytes) == value,
        "Noncanonical signature encoding"
    );
    let signature = EcdsaSignature::from_slice(&bytes)?;
    ensure!(
        signature.normalize_s() == signature,
        "Use a canonical low-S signature"
    );
    Ok(signature)
}
fn signature_valid(value: &str) -> Result<()> {
    decode_canonical_signature(value).map(|_| ())
}
fn torrent_valid(value: &str) -> Result<()> {
    ensure!(
        [40, 64].contains(&value.len()) && lower_hex(value),
        "Use a canonical hexadecimal torrent infohash"
    );
    Ok(())
}
macro_rules! encoded_type {
    ($name:ident, $validate:ident) => {
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                // Preserve the original Serde string event without cloning the
                // owned text. Deserialization retains the same fresh parser.
                serializer.serialize_str(&self.0)
            }
        }
        impl $name {
            pub fn parse(value: impl Into<String>) -> Result<Self> {
                let value = value.into();
                $validate(&value)?;
                Ok(Self(value))
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl TryFrom<String> for $name {
            type Error = anyhow::Error;
            fn try_from(value: String) -> Result<Self> {
                Self::parse(value)
            }
        }
        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }
        impl FromStr for $name {
            type Err = anyhow::Error;
            fn from_str(value: &str) -> Result<Self> {
                Self::parse(value)
            }
        }
    };
}
encoded_type!(Digest, digest_valid);
encoded_type!(PublicKey, key_valid);
encoded_type!(Signature, signature_valid);
encoded_type!(TorrentHash, torrent_valid);

impl Digest {
    pub fn hash(bytes: impl AsRef<[u8]>) -> Self {
        Self(crate::crypto::hash(bytes))
    }
}
impl PublicKey {
    pub fn from_signing_key(key: &SigningKey) -> Self {
        Self(hex::encode(
            key.verifying_key().to_sec1_point(true).as_bytes(),
        ))
    }
    pub fn id(&self) -> Digest {
        Digest::hash(self.0.as_bytes())
    }
    /// Pure canonical decoding only; this supplies no current authority.
    pub(crate) fn canonical_verifying_key(&self) -> Result<VerifyingKey> {
        decode_canonical_key(&self.0)
    }
    fn verifying_key(&self) -> Result<VerifyingKey> {
        decode_p256_public_point(&hex::decode(&self.0)?)
    }
}

impl Signature {
    /// Pure canonical decoding only; the actual signature must still be verified.
    pub(crate) fn canonical_ecdsa_signature(&self) -> Result<EcdsaSignature> {
        decode_canonical_signature(&self.0)
    }
}

fn bounded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(bytes.len() <= MAX_BYTES, "Governance object exceeds 64 KiB");
    Ok(bytes)
}
fn canonical<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>> {
    let bytes = bounded(value)?;
    let mut result = Vec::with_capacity(domain.len() + 1 + bytes.len());
    result.extend_from_slice(domain.as_bytes());
    result.push(0);
    result.extend_from_slice(&bytes);
    Ok(result)
}
fn object_id<T: Serialize>(domain: &str, value: &T) -> Result<Digest> {
    Ok(Digest::hash(canonical(domain, value)?))
}
fn sign<T: Serialize>(domain: &str, value: &T, key: &SigningKey) -> Result<Signature> {
    let signature: EcdsaSignature = key.sign(&canonical(domain, value)?);
    let signature = signature.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}
fn verify<T: Serialize>(
    domain: &str,
    value: &T,
    key: &PublicKey,
    signature: &Signature,
) -> Result<()> {
    let signature = EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(signature.as_str())?)?;
    let verifier = key.verifying_key()?;
    verify_fresh_p256(&verifier, &signature, &canonical(domain, value)?)
        .context("Invalid governance signature")
}
fn strictly_sorted<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

/// Bounded parsing is mandatory for untrusted files before typed validation.
pub fn parse_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    ensure!(bytes.len() <= MAX_BYTES, "Governance input exceeds 64 KiB");
    Ok(serde_json::from_slice(bytes)?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Member,
    Governor,
    Owner,
    Publisher,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub key: PublicKey,
    pub roles: Vec<Role>,
}
impl Member {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.roles.len() <= 4
                && strictly_sorted(&self.roles)
                && self.roles.contains(&Role::Member),
            "Roles must be unique, ordered, and include member"
        );
        Ok(())
    }
    pub fn has_role(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quorums {
    pub admission: u8,
    pub roles: u8,
    pub owner: u8,
    pub policy: u8,
    pub release: u8,
}
impl Quorums {
    fn values(&self) -> [u8; 5] {
        [
            self.admission,
            self.roles,
            self.owner,
            self.policy,
            self.release,
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub members: Vec<Member>,
    pub fault_bound: u8,
    pub quorums: Quorums,
}
impl ParticipantCodecValue for Policy {}
impl CanonicalIdValue for Policy {
    const ID_DOMAIN: CanonicalIdDomain = CanonicalIdDomain::GovernancePolicy;
    const ID_LIMIT: usize = MAX_BYTES;
}

impl Policy {
    pub fn new(mut members: Vec<Member>, fault_bound: u8, quorums: Quorums) -> Result<Self> {
        for member in &mut members {
            member.roles.sort();
        }
        members.sort_by(|a, b| a.key.cmp(&b.key));
        let policy = Self {
            members,
            fault_bound,
            quorums,
        };
        policy.validate()?;
        Ok(policy)
    }
    pub fn governors(&self) -> Vec<&PublicKey> {
        self.members
            .iter()
            .filter(|member| member.has_role(Role::Governor))
            .map(|member| &member.key)
            .collect()
    }
    pub fn owner(&self) -> Option<&PublicKey> {
        self.members
            .iter()
            .find(|member| member.has_role(Role::Owner))
            .map(|member| &member.key)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.members.is_empty() && self.members.len() <= MAX_MEMBERS,
            "Use 1 to 128 admitted members"
        );
        ensure!(
            self.members
                .windows(2)
                .all(|pair| pair[0].key < pair[1].key),
            "Members must use unique sorted canonical keys"
        );
        for member in &self.members {
            member.validate()?;
        }
        ensure!(
            self.members
                .iter()
                .filter(|member| member.has_role(Role::Owner))
                .count()
                <= 1,
            "Use at most one owner"
        );
        let governors = self.governors();
        let n = governors.len();
        let f = usize::from(self.fault_bound);
        ensure!(
            n > 0 && n <= MAX_GOVERNORS && n > 3 * f,
            "Governor set must satisfy n >= 3f+1 and contain at most 16 keys"
        );
        for q in self.quorums.values() {
            let q = usize::from(q);
            ensure!(
                q > 0 && 2 * q > n + f && q <= n - f,
                "Quorum must satisfy 2q > n+f and q <= n-f"
            );
        }
        if self.owner().is_some_and(|owner| governors.contains(&owner)) {
            let removal_quorums = [
                self.quorums.admission,
                self.quorums.roles,
                self.quorums.owner,
                self.quorums.policy,
            ];
            ensure!(
                removal_quorums.iter().all(|q| usize::from(*q) < n),
                "Owner removal must be possible without the owner's vote"
            );
        }
        fresh_verification::governance_policy_canonical_bytes(self)?;
        Ok(())
    }

    /// Strict production BFT validation: in addition to `validate()`, forbids
    /// `fault_bound == 0` whenever `n >= 4` so multi-governor rooms cannot
    /// accidentally degrade from BFT (`2q > n + f`, `f >= 1`) to strict majority.
    pub fn validate_bft_production(&self) -> Result<()> {
        self.validate()?;
        let n = self.governors().len();
        ensure!(
            n < 4 || self.fault_bound >= 1,
            "Multi-governor rooms with n >= 4 must set fault_bound >= 1 for Byzantine safety"
        );
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        canonical_object_id(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseRef {
    pub manifest_sha256: Digest,
    pub torrent_infohash: TorrentHash,
    pub parent_release: Option<Digest>,
    /// Hash of the exact approved document/version manifest, not a source title.
    pub approved_documents: Digest,
    pub proposal_refs: Vec<Digest>,
}
impl ReleaseRef {
    pub fn new(
        manifest_sha256: Digest,
        torrent_infohash: TorrentHash,
        parent_release: Option<Digest>,
        approved_documents: Digest,
        mut proposal_refs: Vec<Digest>,
    ) -> Result<Self> {
        proposal_refs.sort();
        let release = Self {
            manifest_sha256,
            torrent_infohash,
            parent_release,
            approved_documents,
            proposal_refs,
        };
        release.validate()?;
        Ok(release)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.proposal_refs.len() <= MAX_PROPOSALS && strictly_sorted(&self.proposal_refs),
            "Use at most 16 unique sorted proposal references"
        );
        bounded(self)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id("kairos-axios-release-v1", self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub version: u8,
    pub room: String,
    pub policy: Policy,
    pub release: Option<ReleaseRef>,
}
impl Genesis {
    pub fn new(
        room: impl Into<String>,
        policy: Policy,
        release: Option<ReleaseRef>,
    ) -> Result<Self> {
        let genesis = Self {
            version: VERSION,
            room: room.into(),
            policy,
            release,
        };
        genesis.validate()?;
        Ok(genesis)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION && crate::valid_id(&self.room),
            "Invalid governance genesis version or room"
        );
        self.policy.validate()?;
        if let Some(release) = &self.release {
            release.validate()?;
            ensure!(
                release.parent_release.is_none(),
                "Genesis release cannot have a parent"
            );
        }
        bounded(self)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id("kairos-axios-genesis-v1", self)
    }
    pub fn sign_possession(&self, key: &SigningKey) -> Result<GenesisProof> {
        let governor = PublicKey::from_signing_key(key);
        ensure!(
            self.policy.governors().contains(&&governor),
            "Key is not an initial governor"
        );
        let genesis = self.id()?;
        let signature = sign(
            "kairos-axios-genesis-possession-v1",
            &(&genesis, &self.room, &governor),
            key,
        )?;
        Ok(GenesisProof {
            genesis,
            governor,
            signature,
        })
    }
    /// Only this pinned bootstrap and verified certificates create Checkpoints.
    pub fn checkpoint(&self, pin: &Digest, proofs: &[GenesisProof]) -> Result<Checkpoint> {
        let id = self.id()?;
        ensure!(&id == pin, "Genesis does not match the trusted policy pin");
        ensure!(
            proofs.len() == self.policy.governors().len(),
            "Every initial governor must prove key possession"
        );
        let mut seen = BTreeSet::new();
        for proof in proofs {
            ensure!(
                proof.genesis == id
                    && self.policy.governors().contains(&&proof.governor)
                    && seen.insert(&proof.governor),
                "Invalid or repeated genesis possession proof"
            );
            verify(
                "kairos-axios-genesis-possession-v1",
                &(&id, &self.room, &proof.governor),
                &proof.governor,
                &proof.signature,
            )?;
        }
        Ok(Checkpoint {
            genesis: id.clone(),
            room: self.room.clone(),
            epoch: 0,
            id,
            policy: self.policy.clone(),
            release: self.release.clone(),
            epoch_secret: None,
            purpose_delegation: None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisProof {
    pub genesis: Digest,
    pub governor: PublicKey,
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedGenesis {
    pub genesis: Genesis,
    pub proofs: Vec<GenesisProof>,
}
impl PinnedGenesis {
    pub fn new(genesis: Genesis, mut proofs: Vec<GenesisProof>) -> Result<Self> {
        proofs.sort_by(|a, b| a.governor.cmp(&b.governor));
        let bundle = Self { genesis, proofs };
        bundle.validate()?;
        Ok(bundle)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.proofs.len() <= MAX_GOVERNORS
                && self
                    .proofs
                    .windows(2)
                    .all(|pair| pair[0].governor < pair[1].governor),
            "Genesis proofs must use unique sorted governor keys"
        );
        self.genesis.validate()?;
        bounded(self)?;
        Ok(())
    }
    pub fn verify(&self, pin: &Digest) -> Result<Checkpoint> {
        self.validate()?;
        self.genesis.checkpoint(pin, &self.proofs)
    }
}

/// A trusted in-memory state. Arbitrary deserialization cannot construct one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Checkpoint {
    genesis: Digest,
    room: String,
    epoch: u64,
    id: Digest,
    policy: Policy,
    release: Option<ReleaseRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    epoch_secret: Option<EpochSecretDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    purpose_delegation: Option<DelegationExtension>,
}
impl Checkpoint {
    pub fn genesis_id(&self) -> &Digest {
        &self.genesis
    }
    pub fn room(&self) -> &str {
        &self.room
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn id(&self) -> &Digest {
        &self.id
    }
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
    pub fn release(&self) -> Option<&ReleaseRef> {
        self.release.as_ref()
    }
    /// Certified offline key-bundle commitment; this installs no live key.
    pub fn epoch_secret(&self) -> Option<&EpochSecretDescriptor> {
        self.epoch_secret.as_ref()
    }
    /// Exact declarations approved at this checkpoint, not current issuance or key authority.
    pub fn purpose_delegation(&self) -> Option<&DelegationExtension> {
        self.purpose_delegation.as_ref()
    }
    pub fn policy_id(&self) -> Result<Digest> {
        self.policy.id()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub version: u8,
    pub genesis: Digest,
    pub room: String,
    pub epoch: u64,
    pub parent: Digest,
    pub parent_policy: Digest,
    /// Complete replacement evaluated under the parent's electorate and rules.
    pub policy: Policy,
    /// None preserves the current approved release; it never removes one.
    pub release: Option<ReleaseRef>,
    /// Versions 2 and 3 commit a fresh recipient-specific bundle at every successor.
    /// Omission preserves the exact version-1 canonical representation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_secret: Option<EpochSecretDescriptor>,
    /// Version 3 certifies declarations; omitted in unchanged version-1/2 JSON.
    /// Adding this public field requires downstream struct-literal source adaptation.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "purpose_input::deserialize"
    )]
    pub purpose_delegation: Option<DelegationExtension>,
}

#[derive(Clone, Debug)]
pub struct Evaluation {
    pub candidate_id: Digest,
    pub required_quorum: usize,
    pub policy: Policy,
    pub release: Option<ReleaseRef>,
    pub added_governors: Vec<PublicKey>,
}
impl Candidate {
    pub fn new(parent: &Checkpoint, policy: Policy, release: Option<ReleaseRef>) -> Result<Self> {
        Self::construct(parent, policy, release, None, None)
    }
    /// Bind a separately prepared public epoch-key bundle for offline approval.
    /// This neither opens that bundle nor installs its root in a peer runtime.
    pub fn new_with_epoch_secret(
        parent: &Checkpoint,
        policy: Policy,
        release: Option<ReleaseRef>,
        epoch_secret: EpochSecretDescriptor,
    ) -> Result<Self> {
        Self::construct(parent, policy, release, Some(epoch_secret), None)
    }
    /// Certify exact selected public delegation metadata under the old electorate.
    /// This derives no key and enables no participant delivery or native runtime.
    pub fn new_with_purpose_delegation(
        parent: &Checkpoint,
        policy: Policy,
        release: Option<ReleaseRef>,
        epoch_secret: EpochSecretDescriptor,
        purpose_delegation: DelegationExtension,
    ) -> Result<Self> {
        Self::construct(
            parent,
            policy,
            release,
            Some(epoch_secret),
            Some(purpose_delegation),
        )
    }
    fn construct(
        parent: &Checkpoint,
        policy: Policy,
        release: Option<ReleaseRef>,
        epoch_secret: Option<EpochSecretDescriptor>,
        purpose_delegation: Option<DelegationExtension>,
    ) -> Result<Self> {
        let candidate = Self {
            version: if purpose_delegation.is_some() {
                PURPOSE_DELEGATION_VERSION
            } else if epoch_secret.is_some() {
                EPOCH_SECRET_VERSION
            } else {
                VERSION
            },
            genesis: parent.genesis.clone(),
            room: parent.room.clone(),
            epoch: parent
                .epoch
                .checked_add(1)
                .context("Governance epoch exhausted")?,
            parent: parent.id.clone(),
            parent_policy: parent.policy_id()?,
            policy,
            release,
            epoch_secret,
            purpose_delegation,
        };
        candidate.evaluate(parent)?;
        Ok(candidate)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            crate::valid_id(&self.room) && self.epoch > 0,
            "Invalid candidate room or epoch"
        );
        self.policy.validate()?;
        match (self.version, &self.epoch_secret, &self.purpose_delegation) {
            (VERSION, None, None) => {}
            (EPOCH_SECRET_VERSION, Some(descriptor), None) => {
                descriptor.validate_policy(&self.policy)?
            }
            (PURPOSE_DELEGATION_VERSION, Some(descriptor), Some(extension)) => {
                descriptor.validate_policy(&self.policy)?;
                extension.reconstruct_declared(descriptor)?;
            }
            _ => anyhow::bail!("Candidate version and confidential metadata presence disagree"),
        }
        if let Some(release) = &self.release {
            release.validate()?;
        }
        bounded(self)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        object_id(
            match self.version {
                VERSION => "kairos-axios-candidate-v1",
                EPOCH_SECRET_VERSION => "kairos-axios-candidate-v2",
                PURPOSE_DELEGATION_VERSION => "kairos-axios-candidate-v3",
                _ => anyhow::bail!("Unsupported candidate version"),
            },
            self,
        )
    }
    pub fn evaluate(&self, parent: &Checkpoint) -> Result<Evaluation> {
        self.validate()?;
        ensure!(
            self.genesis == parent.genesis
                && self.room == parent.room
                && self.parent == parent.id
                && self.parent_policy == parent.policy_id()?
                && Some(self.epoch) == parent.epoch.checked_add(1),
            "Candidate must bind the exact parent policy and next epoch"
        );
        ensure!(
            parent.epoch_secret.is_none() || self.epoch_secret.is_some(),
            "A confidential epoch cannot downgrade to a version-1 candidate"
        );
        ensure!(
            parent.purpose_delegation.is_none() || self.purpose_delegation.is_some(),
            "A purpose-delegation epoch cannot downgrade or omit its explicit extension"
        );
        if let Some(descriptor) = &self.epoch_secret {
            descriptor.validate_for(parent, &self.policy)?;
            if let Some(extension) = &self.purpose_delegation {
                extension.reconstruct_declared(descriptor)?.check_declared(
                    parent,
                    &self.policy,
                    descriptor,
                )?;
            }
            if let Some(previous) = parent.epoch_secret() {
                ensure!(
                    descriptor.root_commitment != previous.root_commitment,
                    "A confidential successor must commit a different epoch root"
                );
            }
        }
        let old = &parent.policy;
        let old_keys: Vec<_> = old.members.iter().map(|member| &member.key).collect();
        let new_keys: Vec<_> = self
            .policy
            .members
            .iter()
            .map(|member| &member.key)
            .collect();
        // Any epoch-secret transition, including a key-only transition, uses
        // the old policy-change quorum in addition to other affected actions.
        let mut required = if self.epoch_secret.is_some() {
            old.quorums.policy
        } else {
            0
        };
        if old_keys != new_keys {
            required = required.max(old.quorums.admission);
        }
        if old.members != self.policy.members {
            required = required.max(old.quorums.roles);
        }
        if old.governors() != self.policy.governors()
            || old.fault_bound != self.policy.fault_bound
            || old.quorums != self.policy.quorums
        {
            required = required.max(old.quorums.policy);
        }
        if old.owner() != self.policy.owner() {
            required = required.max(old.quorums.owner);
        }
        let release = if let Some(release) = &self.release {
            ensure!(
                release.parent_release
                    == parent.release.as_ref().map(ReleaseRef::id).transpose()?,
                "Release must bind the exact previous approved release"
            );
            ensure!(
                parent.release.as_ref() != Some(release),
                "Release is unchanged"
            );
            required = required.max(old.quorums.release);
            Some(release.clone())
        } else {
            parent.release.clone()
        };
        ensure!(required > 0, "Governance candidate makes no change");
        let added_governors = self
            .policy
            .governors()
            .into_iter()
            .filter(|key| !old.governors().contains(key))
            .cloned()
            .collect();
        Ok(Evaluation {
            candidate_id: self.id()?,
            required_quorum: usize::from(required),
            policy: self.policy.clone(),
            release,
            added_governors,
        })
    }
    /// Caller must persist a unique global-slot approval lock BEFORE this call.
    pub fn sign_approval(&self, parent: &Checkpoint, key: &SigningKey) -> Result<Approval> {
        let evaluated = self.evaluate(parent)?;
        let governor = PublicKey::from_signing_key(key);
        ensure!(
            parent.policy.governors().contains(&&governor),
            "Only old-policy governors can approve"
        );
        let mut approval = Approval {
            genesis: self.genesis.clone(),
            room: self.room.clone(),
            epoch: self.epoch,
            parent: self.parent.clone(),
            candidate: evaluated.candidate_id,
            governor,
            signature: Signature(String::new()),
        };
        approval.signature = sign("kairos-axios-approval-v1", &approval.body(), key)?;
        Ok(approval)
    }
    pub fn sign_possession(&self, parent: &Checkpoint, key: &SigningKey) -> Result<KeyPossession> {
        let evaluated = self.evaluate(parent)?;
        let subject = PublicKey::from_signing_key(key);
        ensure!(
            evaluated.added_governors.contains(&subject),
            "Key is not a newly eligible governor"
        );
        let mut proof = KeyPossession {
            genesis: self.genesis.clone(),
            room: self.room.clone(),
            epoch: self.epoch,
            parent: self.parent.clone(),
            candidate: evaluated.candidate_id,
            subject,
            signature: Signature(String::new()),
        };
        proof.signature = sign("kairos-axios-enrollment-possession-v1", &proof.body(), key)?;
        Ok(proof)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub genesis: Digest,
    pub room: String,
    pub epoch: u64,
    pub parent: Digest,
    pub candidate: Digest,
    pub governor: PublicKey,
    pub signature: Signature,
}
impl Approval {
    fn body(&self) -> (&Digest, &str, u64, &Digest, &Digest, &PublicKey) {
        (
            &self.genesis,
            &self.room,
            self.epoch,
            &self.parent,
            &self.candidate,
            &self.governor,
        )
    }
    pub fn verify(&self, candidate: &Candidate, parent: &Checkpoint) -> Result<()> {
        candidate.evaluate(parent)?;
        ensure!(
            self.genesis == candidate.genesis
                && self.room == candidate.room
                && self.epoch == candidate.epoch
                && self.parent == candidate.parent
                && self.candidate == candidate.id()?
                && parent.policy.governors().contains(&&self.governor),
            "Approval scope or old-policy governor is invalid"
        );
        verify(
            "kairos-axios-approval-v1",
            &self.body(),
            &self.governor,
            &self.signature,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPossession {
    pub genesis: Digest,
    pub room: String,
    pub epoch: u64,
    pub parent: Digest,
    pub candidate: Digest,
    pub subject: PublicKey,
    pub signature: Signature,
}
impl KeyPossession {
    fn body(&self) -> (&Digest, &str, u64, &Digest, &Digest, &PublicKey) {
        (
            &self.genesis,
            &self.room,
            self.epoch,
            &self.parent,
            &self.candidate,
            &self.subject,
        )
    }
    pub fn verify(&self, candidate: &Candidate, parent: &Checkpoint) -> Result<()> {
        let evaluated = candidate.evaluate(parent)?;
        ensure!(
            self.genesis == candidate.genesis
                && self.room == candidate.room
                && self.epoch == candidate.epoch
                && self.parent == candidate.parent
                && self.candidate == evaluated.candidate_id
                && evaluated.added_governors.contains(&self.subject),
            "Enrollment possession scope is invalid"
        );
        verify(
            "kairos-axios-enrollment-possession-v1",
            &self.body(),
            &self.subject,
            &self.signature,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub candidate: Candidate,
    pub approvals: Vec<Approval>,
    pub enrollment_proofs: Vec<KeyPossession>,
}
impl Certificate {
    pub fn new(
        candidate: Candidate,
        mut approvals: Vec<Approval>,
        mut enrollment_proofs: Vec<KeyPossession>,
    ) -> Result<Self> {
        approvals.sort_by(|a, b| a.governor.cmp(&b.governor));
        enrollment_proofs.sort_by(|a, b| a.subject.cmp(&b.subject));
        let certificate = Self {
            candidate,
            approvals,
            enrollment_proofs,
        };
        certificate.validate()?;
        Ok(certificate)
    }
    pub fn validate(&self) -> Result<()> {
        self.candidate.validate()?;
        ensure!(
            self.approvals.len() <= MAX_GOVERNORS
                && self
                    .approvals
                    .windows(2)
                    .all(|pair| pair[0].governor < pair[1].governor),
            "Approvals must use unique sorted governor keys"
        );
        ensure!(
            self.enrollment_proofs.len() <= MAX_GOVERNORS
                && self
                    .enrollment_proofs
                    .windows(2)
                    .all(|pair| pair[0].subject < pair[1].subject),
            "Enrollment proofs must use unique sorted subject keys"
        );
        bounded(self)?;
        Ok(())
    }
    /// A checkpoint ID binds candidate bytes, never the approval subset/signatures.
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        self.candidate.id()
    }
    pub fn verify(&self, genesis: &Genesis, parent: &Checkpoint) -> Result<Checkpoint> {
        self.validate()?;
        ensure!(
            genesis.id()? == parent.genesis && genesis.room == parent.room,
            "Parent does not belong to this genesis"
        );
        let evaluated = self.candidate.evaluate(parent)?;
        ensure!(
            self.approvals.len() >= evaluated.required_quorum,
            "Old-policy quorum is not met"
        );
        for approval in &self.approvals {
            approval.verify(&self.candidate, parent)?;
        }
        ensure!(
            self.enrollment_proofs.len() == evaluated.added_governors.len(),
            "Every newly eligible governor must prove key possession"
        );
        for proof in &self.enrollment_proofs {
            proof.verify(&self.candidate, parent)?;
        }
        Ok(Checkpoint {
            genesis: parent.genesis.clone(),
            room: parent.room.clone(),
            epoch: self.candidate.epoch,
            id: evaluated.candidate_id,
            policy: evaluated.policy,
            release: evaluated.release,
            epoch_secret: self.candidate.epoch_secret.clone(),
            purpose_delegation: self.candidate.purpose_delegation.clone(),
        })
    }
}

#[cfg(test)]
#[path = "peer_governance_canonical_codec_tests.rs"]
mod canonical_codec_tests;
