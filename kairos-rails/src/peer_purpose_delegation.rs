//! Public future-delegation drafts and declared eligibility, not key authority.
//!
//! These objects cannot certify a checkpoint, deliver a secret, enforce a quota,
//! authorize an event or replace actual current journal/clock/consent checks.
//! Existing governance, root-descriptor and event-wire formats are unchanged.
//! A checked draft is still unapproved metadata; a proof checks one declared
//! leaf only, not the hidden roster's correctness, availability or population.
use crate::{
    peer_epoch_secret::{DeliveryPublicKey, EpochSecretDescriptor},
    peer_governance::{Checkpoint, Digest, Policy, PublicKey, Role},
};
use anyhow::{ensure, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const VERSION: u8 = 1;
pub const MAX_SCOPE_BYTES: usize = 4 * 1024;
pub const MAX_CORE_BYTES: usize = 12 * 1024;
pub const MAX_DRAFT_BYTES: usize = 16 * 1024;
pub const MAX_LEAF_BYTES: usize = 2 * 1024;
pub const MAX_PROOF_BYTES: usize = 2 * 1024;
pub const MAX_ISSUERS: usize = 16;
pub const MAX_ELIGIBILITY_COUNT: u32 = 65_536;
pub const MAX_PROOF_DEPTH: usize = 16;
pub const MAX_PENDING: u32 = 128;
pub const MAX_PACKAGES_PER_DEVICE_EPOCH: u32 = 16;
pub const MAX_PACKAGES_EPOCH: u32 = 1_048_576;
pub const MAX_PACKAGE_BYTES: u32 = 8 * 1024;
pub const MAX_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
pub const MAX_TIMESTAMP_MS: u64 = (1u64 << 53) - 1;
#[cfg(test)]
const BASE_DOMAIN: &str = "kairos-purpose-delegation-base-scope-v1";
#[cfg(test)]
const CORE_DOMAIN: &str = "kairos-purpose-delegation-authority-core-v1";
#[cfg(test)]
const PRECERT_DOMAIN: &str = "kairos-purpose-delegation-precert-scope-v1";
#[cfg(test)]
const DRAFT_DOMAIN: &str = "kairos-purpose-delegation-descriptor-v1";
#[cfg(test)]
const LEAF_DOMAIN: &str = "kairos-purpose-delegation-eligibility-leaf-v1";
const NODE_DOMAIN: &str = "kairos-purpose-delegation-eligibility-node-v1";
const ROOT_DOMAIN: &str = "kairos-purpose-delegation-eligibility-root-v1";

fn bounded<T: Serialize>(value: &T, maximum: usize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= maximum,
        "Delegation object exceeds byte bound"
    );
    Ok(bytes)
}
fn parse<T: DeserializeOwned + Serialize>(bytes: &[u8], maximum: usize) -> Result<T> {
    ensure!(
        bytes.len() <= maximum,
        "Delegation input exceeds byte bound"
    );
    let value: T = serde_json::from_slice(bytes)?;
    ensure!(
        serde_json::to_vec(&value)? == bytes,
        "Delegation input must use canonical typed JSON"
    );
    Ok(value)
}
fn object_id<T: Serialize>(domain: &str, value: &T, maximum: usize) -> Result<Digest> {
    let mut bytes = domain.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend_from_slice(&bounded(value, maximum)?);
    Ok(Digest::hash(bytes))
}

// These six fully owned public records have deterministic derived Eq/Clone/
// Serialize. Reuse only exact typed JSON bytes, never validation or authority.
// Proof encoding, borrowed Merkle-root tuples and parsing stay unchanged.
impl crate::peer_governance::ParticipantCodecValue for DelegationBaseScope {}
impl crate::peer_governance::CanonicalIdValue for DelegationBaseScope {
    const ID_DOMAIN: crate::peer_governance::CanonicalIdDomain =
        crate::peer_governance::CanonicalIdDomain::DelegationBaseScope;
    const ID_LIMIT: usize = MAX_SCOPE_BYTES;
}
impl crate::peer_governance::ParticipantCodecValue for DelegationAuthorityCore {}
impl crate::peer_governance::CanonicalIdValue for DelegationAuthorityCore {
    const ID_DOMAIN: crate::peer_governance::CanonicalIdDomain =
        crate::peer_governance::CanonicalIdDomain::DelegationAuthorityCore;
    const ID_LIMIT: usize = MAX_CORE_BYTES;
}
impl crate::peer_governance::ParticipantCodecValue for PreCertificateDerivationScope {}
impl crate::peer_governance::CanonicalIdValue for PreCertificateDerivationScope {
    const ID_DOMAIN: crate::peer_governance::CanonicalIdDomain =
        crate::peer_governance::CanonicalIdDomain::PreCertificateScope;
    const ID_LIMIT: usize = MAX_SCOPE_BYTES;
}
impl crate::peer_governance::ParticipantCodecValue for DelegationDraft {}
impl crate::peer_governance::CanonicalIdValue for DelegationDraft {
    const ID_DOMAIN: crate::peer_governance::CanonicalIdDomain =
        crate::peer_governance::CanonicalIdDomain::DelegationDraft;
    const ID_LIMIT: usize = MAX_DRAFT_BYTES;
}
impl crate::peer_governance::ParticipantCodecValue for DelegationExtension {}
impl crate::peer_governance::ParticipantCodecValue for EligibilityLeaf {}
impl crate::peer_governance::CanonicalIdValue for EligibilityLeaf {
    const ID_DOMAIN: crate::peer_governance::CanonicalIdDomain =
        crate::peer_governance::CanonicalIdDomain::EligibilityLeaf;
    const ID_LIMIT: usize = MAX_LEAF_BYTES;
}

fn cached_bounded<T: crate::peer_governance::ParticipantCodecValue>(
    value: &T,
    maximum: usize,
) -> Result<Vec<u8>> {
    crate::peer_governance::delegation_canonical_bytes(value, maximum)
}
#[cfg(test)]
fn cached_object_id<T: crate::peer_governance::ParticipantCodecValue>(
    domain: &str,
    value: &T,
    maximum: usize,
) -> Result<Digest> {
    let mut bytes = domain.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend_from_slice(&cached_bounded(value, maximum)?);
    Ok(Digest::hash(bytes))
}
fn sorted<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}
fn purposes(values: &[EventPurpose]) -> Result<()> {
    ensure!(
        !values.is_empty() && values.len() <= 3 && sorted(values),
        "Purpose selection must be nonempty, unique and sorted"
    );
    Ok(())
}
fn window(start: u64, end: u64) -> Result<()> {
    ensure!(
        start < end && end <= MAX_TIMESTAMP_MS && end - start <= MAX_LIFETIME_MS,
        "Declared validity must be positive, bounded and exactly representable"
    );
    Ok(())
}

/// Fixed engineering purposes; these are not a new admission permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EventPurpose {
    #[serde(rename = "event_chat")]
    Chat,
    #[serde(rename = "event_offer")]
    Offer,
    #[serde(rename = "event_proposal")]
    Proposal,
}

// A temporary finite union only; callers retain every original validation.
// Explicit matching refuses a future enum variant at compile time. Array order
// is the current derived Ord order and is checked against sort/dedup in tests.
fn declared_purpose_union(
    values: impl IntoIterator<Item = EventPurpose>,
) -> impl Iterator<Item = EventPurpose> {
    let mut present = [None; 3];
    for purpose in values {
        let index = match purpose {
            EventPurpose::Chat => 0,
            EventPurpose::Offer => 1,
            EventPurpose::Proposal => 2,
        };
        present[index] = Some(purpose);
    }
    present.into_iter().flatten()
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DerivationSuite {
    #[serde(rename = "hkdf_sha256_aes256gcm")]
    HkdfSha256Aes256Gcm,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EligibilityScheme {
    #[serde(rename = "sha256_padded_binary_v1")]
    Sha256PaddedBinaryV1,
}

/// Pre-certificate public selection, excluding final checkpoint and child keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationBaseScope {
    pub version: u8,
    pub genesis: Digest,
    pub room: String,
    pub parent: Digest,
    pub parent_policy: Digest,
    pub next_epoch: u64,
    pub resulting_policy: Digest,
    pub root_commitment: Digest,
    pub derivation_suite: DerivationSuite,
}
impl DelegationBaseScope {
    pub fn selected(
        parent: &Checkpoint,
        policy: &Policy,
        root_descriptor: &EpochSecretDescriptor,
    ) -> Result<Self> {
        policy.validate()?;
        root_descriptor.validate_for(parent, policy)?;
        if let Some(previous) = parent.epoch_secret() {
            ensure!(
                previous.root_commitment != root_descriptor.root_commitment,
                "Declared successor must change the immediately preceding root commitment"
            );
        }
        let scope = Self {
            version: VERSION,
            genesis: parent.genesis_id().clone(),
            room: parent.room().into(),
            parent: parent.id().clone(),
            parent_policy: parent.policy_id()?,
            next_epoch: parent
                .epoch()
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("Selected parent epoch cannot have a successor"))?,
            resulting_policy: policy.id()?,
            root_commitment: root_descriptor.root_commitment.clone(),
            derivation_suite: DerivationSuite::HkdfSha256Aes256Gcm,
        };
        scope.validate()?;
        Ok(scope)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION && crate::valid_id(&self.room) && self.next_epoch > 0,
            "Invalid delegation base version, room or epoch"
        );
        cached_bounded(self, MAX_SCOPE_BYTES)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        crate::peer_governance::canonical_object_id(self)
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        cached_bounded(self, MAX_SCOPE_BYTES)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value: Self = parse(bytes, MAX_SCOPE_BYTES)?;
        value.validate()?;
        Ok(value)
    }
}

/// Selected declarations only; no pending counter or durable enforcement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerLimits {
    pub version: u8,
    pub max_pending: u32,
    pub max_packages_per_device_epoch: u32,
    pub max_packages_epoch: u32,
    pub max_package_bytes: u32,
    pub max_package_lifetime_ms: u64,
}
impl IssuerLimits {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION
                && (1..=MAX_PENDING).contains(&self.max_pending)
                && (1..=MAX_PACKAGES_PER_DEVICE_EPOCH)
                    .contains(&self.max_packages_per_device_epoch)
                && (1..=MAX_PACKAGES_EPOCH).contains(&self.max_packages_epoch)
                && (1..=MAX_PACKAGE_BYTES).contains(&self.max_package_bytes)
                && (1..=MAX_LIFETIME_MS).contains(&self.max_package_lifetime_ms),
            "Issuer limits must select positive values within fixed engineering ceilings"
        );
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerAuthority {
    pub version: u8,
    pub issuer: PublicKey,
    pub purposes: Vec<EventPurpose>,
    pub eligibility_scheme: EligibilityScheme,
    pub eligibility_root: Digest,
    pub eligibility_count: u32,
    pub not_before_ms: u64,
    pub expires_at_ms: u64,
    pub limits: IssuerLimits,
}
impl IssuerAuthority {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION
                && (1..=MAX_ELIGIBILITY_COUNT).contains(&self.eligibility_count),
            "Invalid issuer authority version or declared eligibility count"
        );
        purposes(&self.purposes)?;
        window(self.not_before_ms, self.expires_at_ms)?;
        self.limits.validate()?;
        ensure!(
            self.limits.max_package_lifetime_ms <= self.expires_at_ms - self.not_before_ms,
            "Package lifetime exceeds the selected issuer validity interval"
        );
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationAuthorityCore {
    pub version: u8,
    pub base_scope_id: Digest,
    pub issuers: Vec<IssuerAuthority>,
}
impl DelegationAuthorityCore {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION
                && self.issuers.len() <= MAX_ISSUERS
                && self
                    .issuers
                    .windows(2)
                    .all(|pair| pair[0].issuer < pair[1].issuer),
            "Issuer entries must be versioned, bounded, unique and sorted"
        );
        for issuer in &self.issuers {
            issuer.validate()?;
        }
        cached_bounded(self, MAX_CORE_BYTES)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        crate::peer_governance::canonical_object_id(self)
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        cached_bounded(self, MAX_CORE_BYTES)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value: Self = parse(bytes, MAX_CORE_BYTES)?;
        value.validate()?;
        Ok(value)
    }
}

/// Public derivation context only. This module performs no KDF or commitment proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreCertificateDerivationScope {
    pub version: u8,
    pub base_scope: DelegationBaseScope,
    pub authority_core_id: Digest,
}
impl PreCertificateDerivationScope {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported pre-certificate scope version"
        );
        self.base_scope.validate()?;
        cached_bounded(self, MAX_SCOPE_BYTES)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        crate::peer_governance::canonical_object_id(self)
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        cached_bounded(self, MAX_SCOPE_BYTES)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value: Self = parse(bytes, MAX_SCOPE_BYTES)?;
        value.validate()?;
        Ok(value)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurposeCommitment {
    pub version: u8,
    pub purpose: EventPurpose,
    pub commitment: Digest,
}

/// Proposed metadata, not an existing governance extension or certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationDraft {
    pub version: u8,
    pub root_descriptor: EpochSecretDescriptor,
    pub base_scope: DelegationBaseScope,
    pub authority_core: DelegationAuthorityCore,
    pub purpose_commitments: Vec<PurposeCommitment>,
}
impl DelegationDraft {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported delegation draft version"
        );
        self.base_scope.validate()?;
        self.authority_core.validate()?;
        self.root_descriptor.scope.validate()?;
        let root = &self.root_descriptor;
        let base = &self.base_scope;
        ensure!(
            root.version == crate::peer_epoch_secret::VERSION
                && root.scope.genesis == base.genesis
                && root.scope.room == base.room
                && root.scope.parent == base.parent
                && root.scope.parent_policy == base.parent_policy
                && root.scope.next_epoch == base.next_epoch
                && root.scope.resulting_policy == base.resulting_policy
                && root.root_commitment == base.root_commitment
                && self.authority_core.base_scope_id == base.id()?,
            "Draft root, base and core contexts disagree"
        );
        ensure!(
            self.purpose_commitments.len() <= 3
                && self
                    .purpose_commitments
                    .windows(2)
                    .all(|pair| pair[0].purpose < pair[1].purpose)
                && self
                    .purpose_commitments
                    .iter()
                    .all(|item| item.version == VERSION),
            "Purpose commitments must be versioned, bounded, unique and sorted"
        );
        let union = declared_purpose_union(
            self.authority_core
                .issuers
                .iter()
                .flat_map(|issuer| issuer.purposes.iter().copied()),
        );
        ensure!(
            self.purpose_commitments
                .iter()
                .map(|item| item.purpose)
                .eq(union),
            "Commitments must equal the exact declared purpose union"
        );
        // The complete standalone draft has its own smaller bound. A valid
        // existing root descriptor can still make this draft too large.
        cached_bounded(self, MAX_DRAFT_BYTES)?;
        Ok(())
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        cached_bounded(self, MAX_DRAFT_BYTES)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value: Self = parse(bytes, MAX_DRAFT_BYTES)?;
        value.validate()?;
        Ok(value)
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        crate::peer_governance::canonical_object_id(self)
    }
    pub fn pre_certificate_scope(&self) -> Result<PreCertificateDerivationScope> {
        self.validate()?;
        let scope = PreCertificateDerivationScope {
            version: VERSION,
            base_scope: self.base_scope.clone(),
            authority_core_id: self.authority_core.id()?,
        };
        scope.validate()?;
        Ok(scope)
    }
    /// Compare to independently selected actual parent and public draft inputs.
    /// This validates declarations; it approves no policy or secret issuance.
    pub fn check_declared(
        &self,
        actual_parent: &Checkpoint,
        selected_resulting_policy: &Policy,
        selected_root_descriptor: &EpochSecretDescriptor,
    ) -> Result<CheckedDelegationDraft> {
        self.validate()?;
        let selected = DelegationBaseScope::selected(
            actual_parent,
            selected_resulting_policy,
            selected_root_descriptor,
        )?;
        ensure!(
            self.base_scope == selected && &self.root_descriptor == selected_root_descriptor,
            "Draft differs from independently selected complete context"
        );
        for issuer in &self.authority_core.issuers {
            ensure!(
                selected_resulting_policy
                    .members
                    .iter()
                    .any(|member| { member.key == issuer.issuer && member.has_role(Role::Member) }),
                "An explicit issuer must be a selected resulting-policy Member"
            );
        }
        Ok(CheckedDelegationDraft {
            draft: self.clone(),
            policy: selected_resulting_policy.clone(),
        })
    }
}

/// Root-free public declarations for a future governance format.
///
/// This is not a certificate, key authority or current admission permission.
/// It deliberately retains no root descriptor: reconstruction uses every field
/// of the caller's independently selected outer descriptor exactly as supplied.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationExtension {
    pub version: u8,
    pub base_scope: DelegationBaseScope,
    pub authority_core: DelegationAuthorityCore,
    pub purpose_commitments: Vec<PurposeCommitment>,
}
impl DelegationExtension {
    /// Structural declarations only; no actual parent, policy or Member check.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported delegation extension version"
        );
        self.base_scope.validate()?;
        self.authority_core.validate()?;
        ensure!(
            self.authority_core.base_scope_id == self.base_scope.id()?,
            "Extension base and core contexts disagree"
        );
        ensure!(
            self.purpose_commitments.len() <= 3
                && self
                    .purpose_commitments
                    .windows(2)
                    .all(|pair| pair[0].purpose < pair[1].purpose)
                && self
                    .purpose_commitments
                    .iter()
                    .all(|item| item.version == VERSION),
            "Purpose commitments must be versioned, bounded, unique and sorted"
        );
        let union = declared_purpose_union(
            self.authority_core
                .issuers
                .iter()
                .flat_map(|issuer| issuer.purposes.iter().copied()),
        );
        ensure!(
            self.purpose_commitments
                .iter()
                .map(|item| item.purpose)
                .eq(union),
            "Commitments must equal the exact declared purpose union"
        );
        cached_bounded(self, MAX_DRAFT_BYTES)?;
        Ok(())
    }
    /// Copy an already structurally valid complete draft without its descriptor.
    /// No governance approval or hidden-roster validity is established.
    pub fn from_declared(draft: &DelegationDraft) -> Result<Self> {
        draft.validate()?;
        let extension = Self {
            version: draft.version,
            base_scope: draft.base_scope.clone(),
            authority_core: draft.authority_core.clone(),
            purpose_commitments: draft.purpose_commitments.clone(),
        };
        extension.validate()?;
        Ok(extension)
    }
    /// Reconstruct the existing full draft with the exact selected outer root.
    ///
    /// Full draft validation checks root/base/core agreement and the existing
    /// 16-KiB complete bound. It does not check an actual parent or resulting
    /// policy; those declarations still require `DelegationDraft::check_declared`.
    pub fn reconstruct_declared(
        &self,
        selected_root_descriptor: &EpochSecretDescriptor,
    ) -> Result<DelegationDraft> {
        self.validate()?;
        let draft = DelegationDraft {
            version: self.version,
            root_descriptor: selected_root_descriptor.clone(),
            base_scope: self.base_scope.clone(),
            authority_core: self.authority_core.clone(),
            purpose_commitments: self.purpose_commitments.clone(),
        };
        draft.validate()?;
        Ok(draft)
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        cached_bounded(self, MAX_DRAFT_BYTES)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value: Self = parse(bytes, MAX_DRAFT_BYTES)?;
        value.validate()?;
        Ok(value)
    }
}

/// Non-deserializable checked metadata, deliberately not current authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedDelegationDraft {
    draft: DelegationDraft,
    policy: Policy,
}
impl CheckedDelegationDraft {
    pub fn draft(&self) -> &DelegationDraft {
        &self.draft
    }

    /// Narrow internal bridge from an actual journal-checked certified head.
    /// The caller must obtain `current` freshly from the healthy journal; the
    /// verified v3 chain supplies the original-parent declaration check. This
    /// creates only bounded metadata for this calculation, never a continuing
    /// authority token or a proof that the declared commitments match a root.
    pub(crate) fn from_certified_current(current: &Checkpoint) -> Result<Self> {
        let descriptor = current
            .epoch_secret()
            .ok_or_else(|| anyhow::anyhow!("Current head has no certified root descriptor"))?;
        let extension = current
            .purpose_delegation()
            .ok_or_else(|| anyhow::anyhow!("Current head has no certified purpose declarations"))?;
        descriptor.validate_policy(current.policy())?;
        let draft = extension.reconstruct_declared(descriptor)?;
        let base = &draft.base_scope;
        ensure!(
            base.genesis == *current.genesis_id()
                && base.room == current.room()
                && base.next_epoch == current.epoch()
                && base.resulting_policy == current.policy_id()?,
            "Certified declarations differ from the actual current context"
        );
        for issuer in &draft.authority_core.issuers {
            ensure!(
                current
                    .policy()
                    .members
                    .iter()
                    .any(|member| { member.key == issuer.issuer && member.has_role(Role::Member) }),
                "A certified explicit issuer is not a current policy Member"
            );
        }
        Ok(Self {
            draft,
            policy: current.policy().clone(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibilityLeaf {
    pub version: u8,
    pub base_scope_id: Digest,
    pub issuer: PublicKey,
    pub chat_key: PublicKey,
    pub delivery_key: DeliveryPublicKey,
    pub purposes: Vec<EventPurpose>,
    pub not_before_ms: u64,
    pub expires_at_ms: u64,
}
fn delivery_point(key: &DeliveryPublicKey) -> Result<PublicKey> {
    key.policy_point()
}
impl EligibilityLeaf {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported eligibility leaf version"
        );
        purposes(&self.purposes)?;
        window(self.not_before_ms, self.expires_at_ms)?;
        let delivery = delivery_point(&self.delivery_key)?;
        ensure!(
            self.issuer != self.chat_key && delivery != self.chat_key && delivery != self.issuer,
            "Ordinary signing and delivery points must be distinct from the issuer"
        );
        cached_bounded(self, MAX_LEAF_BYTES)?;
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        crate::peer_governance::canonical_object_id(self)
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        cached_bounded(self, MAX_LEAF_BYTES)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value: Self = parse(bytes, MAX_LEAF_BYTES)?;
        value.validate()?;
        Ok(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibilityProof {
    pub version: u8,
    pub leaf_index: u32,
    pub siblings: Vec<Digest>,
}
impl EligibilityProof {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION
                && self.leaf_index < MAX_ELIGIBILITY_COUNT
                && self.siblings.len() <= MAX_PROOF_DEPTH,
            "Invalid proof version, index or bounded depth"
        );
        bounded(self, MAX_PROOF_BYTES)?;
        Ok(())
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        bounded(self, MAX_PROOF_BYTES)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value: Self = parse(bytes, MAX_PROOF_BYTES)?;
        value.validate()?;
        Ok(value)
    }
    fn reconstructed_root(&self, leaf: &EligibilityLeaf, count: u32) -> Result<Digest> {
        self.validate()?;
        ensure!(
            (1..=MAX_ELIGIBILITY_COUNT).contains(&count) && self.leaf_index < count,
            "Proof index must refer to a real leaf in the exact declared count"
        );
        let depth = count.next_power_of_two().trailing_zeros() as usize;
        ensure!(
            self.siblings.len() == depth,
            "Proof needs the exact count-derived depth"
        );
        let mut node = leaf.id()?;
        let mut index = self.leaf_index;
        for (level, sibling) in self.siblings.iter().enumerate() {
            let (left, right) = if index & 1 == 0 {
                (&node, sibling)
            } else {
                (sibling, &node)
            };
            let mut bytes = NODE_DOMAIN.as_bytes().to_vec();
            bytes.push(0);
            bytes.extend_from_slice(&((level + 1) as u32).to_be_bytes());
            bytes.extend_from_slice(&hex::decode(left.as_str())?);
            bytes.extend_from_slice(&hex::decode(right.as_str())?);
            node = Digest::hash(bytes);
            index >>= 1;
        }
        // Typed tuple = compact JSON array; count/issuer/base are also bound.
        object_id(
            ROOT_DOMAIN,
            &(&leaf.base_scope_id, &leaf.issuer, count, node),
            MAX_LEAF_BYTES,
        )
    }
}

/// Scoped declared inclusion only, never a reusable issuance/admission token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredEligibilityMatch {
    draft_id: Digest,
    leaf_id: Digest,
    issuer: PublicKey,
    chat_key: PublicKey,
    delivery_key: DeliveryPublicKey,
    purposes: Vec<EventPurpose>,
    checked_at_ms: u64,
    expires_at_ms: u64,
}
impl DeclaredEligibilityMatch {
    pub fn draft_id(&self) -> &Digest {
        &self.draft_id
    }
    pub fn leaf_id(&self) -> &Digest {
        &self.leaf_id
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
    pub fn purposes(&self) -> &[EventPurpose] {
        &self.purposes
    }
    pub fn checked_at_ms(&self) -> u64 {
        self.checked_at_ms
    }
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
}
/// Caller-selected inputs, not pins extracted from the incoming proof/leaf.
/// The timestamp is a declaration supplied by the caller, not trusted time
/// manufactured by this struct. It cannot authorize a later operation.
pub struct EligibilitySelection<'a> {
    pub issuer: &'a PublicKey,
    pub chat_key: &'a PublicKey,
    pub delivery_key: &'a DeliveryPublicKey,
    pub purposes: &'a [EventPurpose],
    pub now_ms: u64,
}
impl CheckedDelegationDraft {
    /// Time and every identity/purpose input must be independently selected.
    /// This method checks the declared leaf; it enforces no durable quota or grant.
    pub fn check_declared_eligibility(
        &self,
        selection: &EligibilitySelection<'_>,
        leaf: &EligibilityLeaf,
        proof: &EligibilityProof,
    ) -> Result<DeclaredEligibilityMatch> {
        let selected_issuer = selection.issuer;
        let selected_chat = selection.chat_key;
        let selected_device = selection.delivery_key;
        let selected_purposes = selection.purposes;
        let caller_selected_now_ms = selection.now_ms;
        purposes(selected_purposes)?;
        leaf.validate()?;
        proof.validate()?;
        let issuer = self
            .draft
            .authority_core
            .issuers
            .iter()
            .find(|entry| &entry.issuer == selected_issuer)
            .ok_or_else(|| anyhow::anyhow!("Selected issuer is not explicitly declared"))?;
        ensure!(
            &leaf.issuer == selected_issuer
                && &leaf.chat_key == selected_chat
                && &leaf.delivery_key == selected_device
                && leaf.base_scope_id == self.draft.base_scope.id()?,
            "Eligibility leaf differs from independently selected exact identities and base"
        );
        ensure!(
            leaf.purposes
                .iter()
                .all(|purpose| issuer.purposes.contains(purpose))
                && selected_purposes
                    .iter()
                    .all(|purpose| leaf.purposes.contains(purpose)),
            "Selected purposes exceed the declared issuer or leaf selection"
        );
        ensure!(
            issuer.not_before_ms <= leaf.not_before_ms
                && leaf.expires_at_ms <= issuer.expires_at_ms
                && leaf.not_before_ms <= caller_selected_now_ms
                && caller_selected_now_ms < leaf.expires_at_ms,
            "Leaf interval or independently selected current time is outside declarations"
        );
        let delivery = delivery_point(selected_device)?;
        ensure!(
            self.policy
                .members
                .iter()
                .all(|member| member.key != *selected_chat && member.key != delivery),
            "Ordinary chat/delivery keys must differ from every selected policy key"
        );
        ensure!(
            proof.reconstructed_root(leaf, issuer.eligibility_count)? == issuer.eligibility_root,
            "Declared eligibility proof differs from the selected issuer root"
        );
        Ok(DeclaredEligibilityMatch {
            draft_id: self.draft.id()?,
            leaf_id: leaf.id()?,
            issuer: selected_issuer.clone(),
            chat_key: selected_chat.clone(),
            delivery_key: selected_device.clone(),
            purposes: selected_purposes.to_vec(),
            checked_at_ms: caller_selected_now_ms,
            expires_at_ms: leaf.expires_at_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Independent Python public-point/hash vectors, not a Rust tree builder.
    // Outside preserved vector artifact SHA256:
    // 4cb3f7ea0669b9ceb0d056cddfcfa64286127a38123b9abee306c219e495d4d3.
    const VECTORS: &str = r#"[{"count":1,"leaf":{"version":1,"base_scope_id":"1111111111111111111111111111111111111111111111111111111111111111","issuer":"036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296","chat_key":"025ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c","delivery_key":"BLAaFyp2pGAsktMkLLiX3eMCTHQN67IVtMawquk8IpGp6FwQdDI32tVv7A4t-6cDeRwA93Acfha9_XxIU4_Hf-I","purposes":["event_chat","event_offer"],"not_before_ms":1000,"expires_at_ms":2000},"leaf_id":"45efdaeb6b2dd611bada3d3e32bc95e7d96ada4237e0c3e3df4d2d1527666c2b","proof":{"version":1,"leaf_index":0,"siblings":[]},"root":"ea57eb445add8d0b865fc7acd95602d6ca4e529f5df66cf208acf19384176bd4"},{"count":3,"leaf":{"version":1,"base_scope_id":"1111111111111111111111111111111111111111111111111111111111111111","issuer":"036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296","chat_key":"025ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c","delivery_key":"BLAaFyp2pGAsktMkLLiX3eMCTHQN67IVtMawquk8IpGp6FwQdDI32tVv7A4t-6cDeRwA93Acfha9_XxIU4_Hf-I","purposes":["event_chat","event_offer"],"not_before_ms":1000,"expires_at_ms":2000},"leaf_id":"45efdaeb6b2dd611bada3d3e32bc95e7d96ada4237e0c3e3df4d2d1527666c2b","proof":{"version":1,"leaf_index":0,"siblings":["5bc040ea31a9f2ebe0f5f655dee125e438c7696ac0316a1485a7e1a41466d2f7","aca04922c671ace1e9196fa7f3bbe03d16a1462679c64f6863765d46824855df"]},"root":"f8f1b4f2174fc95ee4bfaeddf7bd8695ca2826bd9e9da2237809b9461d713a05"},{"count":3,"leaf":{"version":1,"base_scope_id":"1111111111111111111111111111111111111111111111111111111111111111","issuer":"036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296","chat_key":"02e2534a3532d08fbba02dde659ee62bd0031fe2db785596ef509302446b030852","delivery_key":"BI5TO2-gv3tGJbswZnwB-2B--fi4qA_vWzAGKHAxh7Kjc-sdveAzGDZtBp-DpvWQAFPHNjPLBBshxV4ahsH0ALQ","purposes":["event_proposal"],"not_before_ms":1000,"expires_at_ms":2000},"leaf_id":"5bc040ea31a9f2ebe0f5f655dee125e438c7696ac0316a1485a7e1a41466d2f7","proof":{"version":1,"leaf_index":1,"siblings":["45efdaeb6b2dd611bada3d3e32bc95e7d96ada4237e0c3e3df4d2d1527666c2b","aca04922c671ace1e9196fa7f3bbe03d16a1462679c64f6863765d46824855df"]},"root":"f8f1b4f2174fc95ee4bfaeddf7bd8695ca2826bd9e9da2237809b9461d713a05"},{"count":3,"leaf":{"version":1,"base_scope_id":"1111111111111111111111111111111111111111111111111111111111111111","issuer":"036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296","chat_key":"037cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978","delivery_key":"BFFZC3pRUUDS14TIVghmj9_vjIL9H1vlJCFVSg3D0DPt4MF9qJBKcn2K4b82v4p5Jg0BLwDU2AiI0dC7RP2hbaQ","purposes":["event_chat"],"not_before_ms":1000,"expires_at_ms":2000},"leaf_id":"5107359ffb33cc7f152a621e9fb62f4cf7144928792deea920241b2a63f4f7e1","proof":{"version":1,"leaf_index":2,"siblings":["0c860a405e46af6db4c88657971eb566999d4f16573aae332ba8d5e1df277743","a095ad7c4761829110a58c203f03447d54025d9bebc8b71662aaef9a0d38ab9a"]},"root":"f8f1b4f2174fc95ee4bfaeddf7bd8695ca2826bd9e9da2237809b9461d713a05"}]"#;
    #[derive(Deserialize)]
    struct Vector {
        count: u32,
        leaf: EligibilityLeaf,
        leaf_id: Digest,
        proof: EligibilityProof,
        root: Digest,
    }
    fn vectors() -> Result<Vec<Vector>> {
        Ok(serde_json::from_str(VECTORS)?)
    }

    #[test]
    fn independent_count_one_and_padded_count_three_vectors_match_exact_public_grammar(
    ) -> Result<()> {
        for vector in vectors()? {
            assert_eq!(vector.leaf.id()?, vector.leaf_id);
            assert_eq!(
                vector
                    .proof
                    .reconstructed_root(&vector.leaf, vector.count)?,
                vector.root
            );
            assert_eq!(
                EligibilityLeaf::from_bytes(&vector.leaf.to_bytes()?)?,
                vector.leaf
            );
        }
        Ok(())
    }

    #[test]
    fn independent_paths_reject_wrong_count_index_namespace_sibling_order_and_padding_index(
    ) -> Result<()> {
        let v = vectors()?.pop().expect("Count-three last leaf exists");
        for change in 0..7 {
            let mut leaf = v.leaf.clone();
            let mut proof = v.proof.clone();
            let mut count = v.count;
            match change {
                0 => count = 4,
                1 => proof.leaf_index = 1,
                2 => leaf.base_scope_id = Digest::hash(b"wrong base"),
                3 => {
                    leaf.issuer = PublicKey::parse(
                        "028e533b6fa0bf7b4625bb30667c01fb607ef9f8b8a80fef5b300628703187b2a3",
                    )?
                }
                4 => proof.siblings.reverse(),
                5 => proof.siblings[0] = Digest::hash(b"wrong padded sibling"),
                _ => proof.leaf_index = 3,
            }
            let actual = proof.reconstructed_root(&leaf, count);
            assert!(actual.is_err() || actual.unwrap() != v.root);
        }
        let mut short = v.proof.clone();
        short.siblings.pop();
        assert!(short.reconstructed_root(&v.leaf, v.count).is_err());
        Ok(())
    }

    #[test]
    fn exact_maximum_declared_depth_is_bounded_arithmetic_not_population_evidence() -> Result<()> {
        let v = vectors()?.remove(0);
        let mut proof = EligibilityProof {
            version: 1,
            leaf_index: MAX_ELIGIBILITY_COUNT - 1,
            siblings: vec![Digest::hash(b"synthetic declared subtree"); MAX_PROOF_DEPTH],
        };
        assert!(proof
            .reconstructed_root(&v.leaf, MAX_ELIGIBILITY_COUNT)
            .is_ok());
        proof.siblings.push(Digest::hash(b"extra level"));
        assert!(proof
            .reconstructed_root(&v.leaf, MAX_ELIGIBILITY_COUNT)
            .is_err());
        assert!(proof
            .reconstructed_root(&v.leaf, MAX_ELIGIBILITY_COUNT + 1)
            .is_err());
        Ok(())
    }

    #[test]
    fn independent_changed_hidden_padding_vector_is_still_membership_under_its_declared_root(
    ) -> Result<()> {
        let leaf = vectors()?.remove(0).leaf;
        let proof = EligibilityProof {
            version: 1,
            leaf_index: 0,
            siblings: vec![
                Digest::parse("5bc040ea31a9f2ebe0f5f655dee125e438c7696ac0316a1485a7e1a41466d2f7")?,
                Digest::parse("68c796d4185c3bd175712c0e4b6b2f22fdc2f290ca8955a473b73c93e3180ae7")?,
            ],
        };
        // The independent vector substitutes a malformed hidden padding digest.
        // Path membership does not prove the unseen whole-manifest semantics.
        assert_eq!(
            proof.reconstructed_root(&leaf, 3)?,
            Digest::parse("8f85878230be72d7d103daf66e32705cb439be5389cdccecf187fad8e3f4effb")?
        );
        Ok(())
    }

    #[test]
    fn fixed_purpose_union_matches_sorted_deduplicated_reference_exhaustively() {
        let all = [
            EventPurpose::Chat,
            EventPurpose::Offer,
            EventPurpose::Proposal,
        ];
        // All eight finite states and all three next inputs prove the same
        // transition for arbitrary issuer counts and repeated purposes.
        for mask in 0u8..8 {
            let subset: Vec<_> = all
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1u8 << *index) != 0)
                .map(|(_, purpose)| *purpose)
                .collect();
            assert_eq!(
                declared_purpose_union(subset.iter().copied()).collect::<Vec<_>>(),
                subset
            );
            for next in all {
                let mut reference = subset.clone();
                reference.push(next);
                reference.sort();
                reference.dedup();
                assert_eq!(
                    declared_purpose_union(subset.iter().copied().chain(std::iter::once(next)))
                        .collect::<Vec<_>>(),
                    reference,
                );
            }
        }
        // Exhaust every word through length six: all permutations, duplicates
        // and empty input, including the concatenation of two full issuer lists.
        for length in 0u32..=6 {
            for mut encoded in 0usize..3usize.pow(length) {
                let mut input = Vec::new();
                for _ in 0..length {
                    input.push(all[encoded % 3]);
                    encoded /= 3;
                }
                let mut reference = input.clone();
                reference.sort();
                reference.dedup();
                assert_eq!(declared_purpose_union(input).collect::<Vec<_>>(), reference);
            }
        }
    }
}

