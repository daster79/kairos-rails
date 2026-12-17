//! Strict, fail-closed partial-object contract & cross-edition (`A -> B -> C`) verifier.
//!
//! Matches and hardens the offline partial-object metadata contract invariants:
//! - Strict `#[serde(deny_unknown_fields)]` decoding with bounded sizes and token validation.
//! - Selected-object-only fetch verification: requesting object `X` requires ONLY the
//!   transitive bootstrap dependency closure + chunks of `X` (never unrelated objects or
//!   whole-archive downloads).
//! - Cross-edition chunk-position and ciphertext conflict detection: rejects conflicting
//!   byte positions, overlapping chunk ranges, conflicting digests within an edition, and
//!   silent mutations of inherited chunks across editions `A -> B -> C` without an explicit
//!   predecessor digest (`replaces_sha256`), new ciphertext digest, and strictly advancing
//!   edition key epoch & key scope.
//! - Key-scope isolation across editions `A -> B -> C`: rejects reusing any ancestor
//!   edition's key scope for a new/rotated edition or object.
//! - Partial-holder churn and unavailable-sole-holder behavior: plans complementary chunk
//!   fetches across surviving active partial holders when a holder drops, and returns
//!   `PartialServiceOutcome::Unavailable { missing_chunks }` (never partial corrupt output)
//!   when the sole holder of any required chunk drops.

use crate::peer_governance::Digest;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    error::Error,
    fmt,
};

pub const PARTIAL_CONTRACT_SCHEMA: &str = "kairos-partial-object-contract-v1";
pub const MAX_CONTRACT_BYTES: usize = 256 * 1024;
pub const MAX_EDITIONS: usize = 32;
pub const MAX_OBJECTS_PER_EDITION: usize = 128;
pub const MAX_CHUNKS_PER_EDITION: usize = 512;
pub const MAX_DEPENDENCIES_PER_OBJECT: usize = 16;
pub const MAX_HOLDERS: usize = 64;
pub const MIN_CHUNK_CIPHERTEXT_BYTES: u64 = super::ENVELOPE_OVERHEAD as u64 + 1;
pub const MAX_CHUNK_CIPHERTEXT_BYTES: u64 =
    (super::MAX_CHUNK_BYTES + super::ENVELOPE_OVERHEAD) as u64;
pub const MAX_OBJECT_BYTE_OFFSET: u64 = super::MAX_ARCHIVE_BYTES;

/// Fail-closed typed errors for partial-object contract verification and planning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PartialContractError {
    SchemaMismatch,
    ByteLimitExceeded,
    InvalidIdentifier {
        field: String,
        value: String,
    },
    EmptyEditionSet,
    TooManyEditions,
    DuplicateEditionId {
        edition_id: String,
    },
    UnknownEdition {
        edition_id: String,
    },
    EditionLineageCycle {
        edition_id: String,
    },
    EditionScopeMismatch {
        edition_id: String,
    },
    InvalidKeyEpoch {
        edition_id: String,
    },
    ParentKeyEpochNotAdvanced {
        edition_id: String,
        parent_edition_id: String,
        edition_key_epoch: u64,
        parent_key_epoch: u64,
    },
    KeyScopeBleed {
        edition_id: String,
        object_id: Option<String>,
        key_scope_id: String,
    },
    TooManyObjects {
        edition_id: String,
    },
    TooManyChunks {
        edition_id: String,
    },
    DuplicateObjectId {
        edition_id: String,
        object_id: String,
    },
    UnknownObject {
        edition_id: String,
        object_id: String,
    },
    TooManyDependencies {
        edition_id: String,
        object_id: String,
    },
    UnknownBootstrapDependency {
        edition_id: String,
        object_id: String,
        dependency_id: String,
    },
    BootstrapDependencyCycle {
        edition_id: String,
    },
    DuplicateChunkEntry {
        edition_id: String,
        chunk_id: String,
    },
    ChunkPositionConflict {
        edition_id: String,
        chunk_id: String,
    },
    ChunkCiphertextConflict {
        edition_id: String,
        chunk_id: String,
    },
    InheritedChunkSilentMutation {
        edition_id: String,
        parent_edition_id: String,
        chunk_id: String,
    },
    ChunkBoundsExceeded {
        edition_id: String,
        chunk_id: String,
    },
    UnknownChunkReference {
        edition_id: String,
        object_id: String,
        chunk_id: String,
    },
    OrphanChunk {
        edition_id: String,
        chunk_id: String,
    },
    ChunkSharedAcrossDistinctObjects {
        edition_id: String,
        chunk_id: String,
    },
    InvalidObjectLineage {
        edition_id: String,
        object_id: String,
    },
    UnrelatedChunkRequested {
        edition_id: String,
        requested_object_id: String,
        chunk_id: String,
    },
    MissingRequiredChunk {
        edition_id: String,
        requested_object_id: String,
        chunk_id: String,
    },
    WholeArchiveFetchForbidden,
    TooManyHolders,
    DuplicateHolderId {
        holder_id: String,
    },
    InvalidByteBudget,
    BudgetExceeded {
        required_bytes: u64,
        byte_limit: u64,
    },
}

impl fmt::Display for PartialContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SchemaMismatch => f.write_str("Partial-object contract schema mismatch"),
            Self::ByteLimitExceeded => f.write_str("Partial-object contract exceeds byte bound"),
            Self::InvalidIdentifier { field, value } => {
                write!(f, "Invalid partial-object contract {field}: {value}")
            }
            Self::EmptyEditionSet => {
                f.write_str("Partial-object contract requires at least one edition")
            }
            Self::TooManyEditions => f.write_str("Partial-object contract exceeds edition limit"),
            Self::DuplicateEditionId { edition_id } => {
                write!(f, "Duplicate edition ID: {edition_id}")
            }
            Self::UnknownEdition { edition_id } => write!(f, "Unknown edition ID: {edition_id}"),
            Self::EditionLineageCycle { edition_id } => {
                write!(f, "Edition lineage contains a cycle involving {edition_id}")
            }
            Self::EditionScopeMismatch { edition_id } => {
                write!(f, "Edition {edition_id} disagrees with room/genesis scope")
            }
            Self::InvalidKeyEpoch { edition_id } => {
                write!(f, "Edition {edition_id} requires a nonzero key epoch")
            }
            Self::ParentKeyEpochNotAdvanced {
                edition_id,
                parent_edition_id,
                edition_key_epoch,
                parent_key_epoch,
            } => write!(
                f,
                "Edition {edition_id} key epoch {edition_key_epoch} did not advance past parent {parent_edition_id} epoch {parent_key_epoch}"
            ),
            Self::KeyScopeBleed {
                edition_id,
                object_id,
                key_scope_id,
            } => match object_id {
                Some(obj) => write!(
                    f,
                    "Edition {edition_id} object {obj} reuses forbidden or mismatched key scope {key_scope_id}"
                ),
                None => write!(
                    f,
                    "Edition {edition_id} reuses ancestor key scope {key_scope_id}"
                ),
            },
            Self::TooManyObjects { edition_id } => {
                write!(f, "Edition {edition_id} has zero or too many objects")
            }
            Self::TooManyChunks { edition_id } => {
                write!(f, "Edition {edition_id} has zero or too many chunks")
            }
            Self::DuplicateObjectId {
                edition_id,
                object_id,
            } => write!(f, "Edition {edition_id} has duplicate object {object_id}"),
            Self::UnknownObject {
                edition_id,
                object_id,
            } => write!(f, "Edition {edition_id} has no object {object_id}"),
            Self::TooManyDependencies {
                edition_id,
                object_id,
            } => write!(
                f,
                "Edition {edition_id} object {object_id} exceeds dependency cap"
            ),
            Self::UnknownBootstrapDependency {
                edition_id,
                object_id,
                dependency_id,
            } => write!(
                f,
                "Edition {edition_id} object {object_id} references unknown or duplicate dependency {dependency_id}"
            ),
            Self::BootstrapDependencyCycle { edition_id } => {
                write!(
                    f,
                    "Edition {edition_id} bootstrap dependencies contain a cycle"
                )
            }
            Self::DuplicateChunkEntry {
                edition_id,
                chunk_id,
            } => write!(f, "Edition {edition_id} repeats chunk entry {chunk_id}"),
            Self::ChunkPositionConflict {
                edition_id,
                chunk_id,
            } => write!(
                f,
                "Edition {edition_id} has conflicting or overlapping chunk position for {chunk_id}"
            ),
            Self::ChunkCiphertextConflict {
                edition_id,
                chunk_id,
            } => write!(
                f,
                "Edition {edition_id} has conflicting ciphertext commitment for {chunk_id}"
            ),
            Self::InheritedChunkSilentMutation {
                edition_id,
                parent_edition_id,
                chunk_id,
            } => write!(
                f,
                "Edition {edition_id} silently mutated or misdeclared chunk {chunk_id} relative to parent {parent_edition_id}"
            ),
            Self::ChunkBoundsExceeded {
                edition_id,
                chunk_id,
            } => write!(
                f,
                "Edition {edition_id} chunk {chunk_id} exceeds byte offset or ciphertext length bounds"
            ),
            Self::UnknownChunkReference {
                edition_id,
                object_id,
                chunk_id,
            } => write!(
                f,
                "Edition {edition_id} object {object_id} references unknown or duplicate chunk {chunk_id}"
            ),
            Self::OrphanChunk {
                edition_id,
                chunk_id,
            } => write!(
                f,
                "Edition {edition_id} chunk {chunk_id} is unreferenced by any object"
            ),
            Self::ChunkSharedAcrossDistinctObjects {
                edition_id,
                chunk_id,
            } => write!(
                f,
                "Edition {edition_id} chunk {chunk_id} is aliased across distinct objects"
            ),
            Self::InvalidObjectLineage {
                edition_id,
                object_id,
            } => write!(
                f,
                "Edition {edition_id} object {object_id} has invalid lineage declaration"
            ),
            Self::UnrelatedChunkRequested {
                edition_id,
                requested_object_id,
                chunk_id,
            } => write!(
                f,
                "Fetch for {edition_id}:{requested_object_id} requested unrelated chunk {chunk_id}"
            ),
            Self::MissingRequiredChunk {
                edition_id,
                requested_object_id,
                chunk_id,
            } => write!(
                f,
                "Fetch for {edition_id}:{requested_object_id} omits required chunk {chunk_id}"
            ),
            Self::WholeArchiveFetchForbidden => {
                f.write_str("Whole-archive bootstrap or fetch is forbidden by the partial-object contract")
            }
            Self::TooManyHolders => f.write_str("Partial-holder inventory exceeds maximum count"),
            Self::DuplicateHolderId { holder_id } => {
                write!(f, "Duplicate partial-holder ID: {holder_id}")
            }
            Self::InvalidByteBudget => f.write_str("Byte budget limit must be nonzero"),
            Self::BudgetExceeded {
                required_bytes,
                byte_limit,
            } => write!(
                f,
                "Selected fetch requires {required_bytes} bytes, exceeding budget {byte_limit}"
            ),
        }
    }
}

impl Error for PartialContractError {}

/// Bootstrap strategy declared by an edition manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapMode {
    SelectedObjects,
    WholeArchive,
}

/// Explicit object lineage relation to ancestor editions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObjectLineage {
    /// Newly introduced in this edition; must use this edition's `key_scope_id`.
    New,
    /// Rotated/updated in this edition; must use this edition's `key_scope_id`
    /// and never reuse an ancestor edition's key scope.
    Rotated,
    /// Unchanged object carried forward verbatim from an ancestor edition.
    Inherited { from_edition: String },
}

/// Chunk commitment entry inside an `EditionManifest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkRecord {
    pub chunk_id: String,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub ciphertext_sha256: Digest,
    pub key_scope_id: String,
    /// Required whenever a rotated chunk reuses an ancestor `chunk_id`: must match
    /// the immediate ancestor chunk's `ciphertext_sha256` and accompany a new digest
    /// under a strictly higher key epoch and fresh key scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces_sha256: Option<Digest>,
}

/// Logical object inside an `EditionManifest`, with explicit bootstrap dependencies and chunks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedObjectSpec {
    pub object_id: String,
    pub key_scope_id: String,
    pub lineage: ObjectLineage,
    pub bootstrap_dependencies: Vec<String>,
    pub chunk_ids: Vec<String>,
}

/// Self-contained manifest for one edition in a versioned archive lineage (`A -> B -> C`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditionManifest {
    pub schema: String,
    pub room: String,
    pub genesis_id: Digest,
    pub archive_id: Digest,
    pub edition_id: String,
    pub parent_edition: Option<String>,
    pub key_epoch: u64,
    pub key_scope_id: String,
    pub root_object_id: String,
    pub bootstrap_mode: BootstrapMode,
    pub objects: Vec<SelectedObjectSpec>,
    pub chunks: Vec<ChunkRecord>,
}

impl EditionManifest {
    /// Decode one `EditionManifest` from bounded JSON bytes with `deny_unknown_fields`.
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_CONTRACT_BYTES {
            return Err(PartialContractError::ByteLimitExceeded.into());
        }
        let manifest: Self = serde_json::from_slice(raw)?;
        Ok(manifest)
    }
}

/// Multi-edition partial-object contract document for strict JSON parsing and verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialObjectContract {
    pub schema: String,
    pub room: String,
    pub genesis_id: Digest,
    pub editions: Vec<EditionManifest>,
}

impl PartialObjectContract {
    /// Decode a bounded partial-object contract document strictly (`deny_unknown_fields`).
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_CONTRACT_BYTES {
            return Err(PartialContractError::ByteLimitExceeded.into());
        }
        let contract: Self = serde_json::from_slice(raw)?;
        if contract.schema != PARTIAL_CONTRACT_SCHEMA {
            return Err(PartialContractError::SchemaMismatch.into());
        }
        if !crate::valid_id(&contract.room) {
            return Err(PartialContractError::InvalidIdentifier {
                field: "room".to_owned(),
                value: contract.room,
            }
            .into());
        }
        Ok(contract)
    }

    /// Verify all editions, cross-edition invariants, and key-scope isolation.
    pub fn verify(&self) -> Result<EditionChainVerifier> {
        if self.schema != PARTIAL_CONTRACT_SCHEMA {
            return Err(PartialContractError::SchemaMismatch.into());
        }
        if !crate::valid_id(&self.room) {
            return Err(PartialContractError::InvalidIdentifier {
                field: "room".to_owned(),
                value: self.room.clone(),
            }
            .into());
        }
        for edition in &self.editions {
            if edition.room != self.room || edition.genesis_id != self.genesis_id {
                return Err(PartialContractError::EditionScopeMismatch {
                    edition_id: edition.edition_id.clone(),
                }
                .into());
            }
        }
        EditionChainVerifier::new(self.editions.clone())
    }
}

/// Inventory of chunks currently held by one partial peer holder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialHolderInventory {
    pub holder_id: String,
    pub edition_id: String,
    pub available_chunks: BTreeSet<String>,
    /// True when the holder is currently online/reachable; false once departed/dropped.
    pub active: bool,
}

/// Computed minimal selected-object closure for one requested object in one edition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedFetchClosure {
    pub edition_id: String,
    pub requested_object_id: String,
    pub bootstrap_object_ids: BTreeSet<String>,
    pub required_object_ids: BTreeSet<String>,
    pub required_chunk_ids: BTreeSet<String>,
    pub excluded_object_ids: BTreeSet<String>,
    pub excluded_chunk_ids: BTreeSet<String>,
    pub required_ciphertext_bytes: u64,
    pub total_archive_ciphertext_bytes: u64,
}

/// One deterministic chunk assignment to an active partial holder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkAssignment {
    pub chunk_id: String,
    pub holder_id: String,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub ciphertext_sha256: Digest,
    pub key_scope_id: String,
}

/// Complete, complementary selected-object fetch plan across surviving partial holders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialFetchPlan {
    pub edition_id: String,
    pub requested_object_id: String,
    pub bootstrap_object_ids: BTreeSet<String>,
    pub required_object_ids: BTreeSet<String>,
    pub assignments: Vec<ChunkAssignment>,
    pub total_fetch_bytes: u64,
    pub excluded_chunk_count: usize,
}

/// Fail-closed service planning outcome under partial-holder inventories and churn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum PartialServiceOutcome {
    /// Every required bootstrap and target chunk is covered by at least one active partial holder.
    Servable { plan: PartialFetchPlan },
    /// At least one required chunk has zero surviving holders; fail closed with no partial output.
    Unavailable { missing_chunks: BTreeSet<String> },
}

#[derive(Debug)]
struct VerifiedEdition {
    manifest: EditionManifest,
    objects_by_id: BTreeMap<String, usize>,
    chunks_by_id: BTreeMap<String, usize>,
    total_ciphertext_bytes: u64,
}

/// Verified, fail-closed partial-object contract verifier across one or more editions (`A -> B -> C`).
#[derive(Debug)]
pub struct EditionChainVerifier {
    room: String,
    genesis_id: Digest,
    editions: BTreeMap<String, VerifiedEdition>,
}

impl EditionChainVerifier {
    /// Validate a set of `EditionManifest`s and enforce all intra- and cross-edition invariants.
    pub fn new(editions: Vec<EditionManifest>) -> Result<Self> {
        if editions.is_empty() {
            return Err(PartialContractError::EmptyEditionSet.into());
        }
        if editions.len() > MAX_EDITIONS {
            return Err(PartialContractError::TooManyEditions.into());
        }

        let expected_room = editions[0].room.clone();
        let expected_genesis = editions[0].genesis_id.clone();
        if !crate::valid_id(&expected_room) {
            return Err(PartialContractError::InvalidIdentifier {
                field: "room".to_owned(),
                value: expected_room,
            }
            .into());
        }

        let mut verified_map = BTreeMap::new();
        for manifest in editions {
            let verified = validate_single_edition(manifest, &expected_room, &expected_genesis)?;
            let ed_id = verified.manifest.edition_id.clone();
            if verified_map.insert(ed_id.clone(), verified).is_some() {
                return Err(PartialContractError::DuplicateEditionId { edition_id: ed_id }.into());
            }
        }

        // Verify all parent references exist and compute a topological order (parents before children).
        let topo_order = topological_edition_order(&verified_map)?;

        // Enforce cross-edition key-epoch monotonicity, key-scope isolation, and chunk/object lineage.
        let mut ancestor_scopes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut ancestor_editions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut ancestor_chunks: BTreeMap<String, BTreeMap<String, (u64, ChunkRecord)>> =
            BTreeMap::new();

        for ed_id in &topo_order {
            let current =
                verified_map
                    .get(ed_id)
                    .ok_or_else(|| PartialContractError::UnknownEdition {
                        edition_id: ed_id.clone(),
                    })?;
            let manifest = &current.manifest;

            match manifest.parent_edition.as_deref() {
                None => {
                    // Root edition: all objects must be `New` and use the root edition's key scope.
                    for obj in &manifest.objects {
                        if obj.lineage != ObjectLineage::New {
                            return Err(PartialContractError::InvalidObjectLineage {
                                edition_id: manifest.edition_id.clone(),
                                object_id: obj.object_id.clone(),
                            }
                            .into());
                        }
                        if obj.key_scope_id != manifest.key_scope_id {
                            return Err(PartialContractError::KeyScopeBleed {
                                edition_id: manifest.edition_id.clone(),
                                object_id: Some(obj.object_id.clone()),
                                key_scope_id: obj.key_scope_id.clone(),
                            }
                            .into());
                        }
                    }
                    for chunk in &manifest.chunks {
                        if chunk.replaces_sha256.is_some() {
                            return Err(PartialContractError::InheritedChunkSilentMutation {
                                edition_id: manifest.edition_id.clone(),
                                parent_edition_id: "<none>".to_owned(),
                                chunk_id: chunk.chunk_id.clone(),
                            }
                            .into());
                        }
                        if chunk.key_scope_id != manifest.key_scope_id {
                            return Err(PartialContractError::KeyScopeBleed {
                                edition_id: manifest.edition_id.clone(),
                                object_id: None,
                                key_scope_id: chunk.key_scope_id.clone(),
                            }
                            .into());
                        }
                    }

                    let mut scopes = BTreeSet::new();
                    scopes.insert(manifest.key_scope_id.clone());
                    ancestor_scopes.insert(ed_id.clone(), scopes);

                    let mut eds = BTreeSet::new();
                    eds.insert(ed_id.clone());
                    ancestor_editions.insert(ed_id.clone(), eds);

                    let mut chunks_map = BTreeMap::new();
                    for chunk in &manifest.chunks {
                        chunks_map
                            .insert(chunk.chunk_id.clone(), (manifest.key_epoch, chunk.clone()));
                    }
                    ancestor_chunks.insert(ed_id.clone(), chunks_map);
                }
                Some(parent_id) => {
                    let parent = verified_map.get(parent_id).ok_or_else(|| {
                        PartialContractError::UnknownEdition {
                            edition_id: parent_id.to_owned(),
                        }
                    })?;
                    if manifest.key_epoch <= parent.manifest.key_epoch {
                        return Err(PartialContractError::ParentKeyEpochNotAdvanced {
                            edition_id: manifest.edition_id.clone(),
                            parent_edition_id: parent_id.to_owned(),
                            edition_key_epoch: manifest.key_epoch,
                            parent_key_epoch: parent.manifest.key_epoch,
                        }
                        .into());
                    }

                    let parent_scopes = ancestor_scopes.get(parent_id).ok_or_else(|| {
                        PartialContractError::UnknownEdition {
                            edition_id: parent_id.to_owned(),
                        }
                    })?;
                    if parent_scopes.contains(&manifest.key_scope_id) {
                        return Err(PartialContractError::KeyScopeBleed {
                            edition_id: manifest.edition_id.clone(),
                            object_id: None,
                            key_scope_id: manifest.key_scope_id.clone(),
                        }
                        .into());
                    }

                    let parent_anc_eds = ancestor_editions.get(parent_id).ok_or_else(|| {
                        PartialContractError::UnknownEdition {
                            edition_id: parent_id.to_owned(),
                        }
                    })?;
                    let parent_anc_chunks = ancestor_chunks.get(parent_id).ok_or_else(|| {
                        PartialContractError::UnknownEdition {
                            edition_id: parent_id.to_owned(),
                        }
                    })?;

                    for obj in &manifest.objects {
                        match &obj.lineage {
                            ObjectLineage::New | ObjectLineage::Rotated => {
                                // Rotated or new objects MUST bind strictly to the child edition's key scope.
                                if obj.key_scope_id != manifest.key_scope_id {
                                    return Err(PartialContractError::KeyScopeBleed {
                                        edition_id: manifest.edition_id.clone(),
                                        object_id: Some(obj.object_id.clone()),
                                        key_scope_id: obj.key_scope_id.clone(),
                                    }
                                    .into());
                                }
                                for chunk_id in &obj.chunk_ids {
                                    let chunk_idx =
                                        *current.chunks_by_id.get(chunk_id).ok_or_else(|| {
                                            PartialContractError::UnknownChunkReference {
                                                edition_id: manifest.edition_id.clone(),
                                                object_id: obj.object_id.clone(),
                                                chunk_id: chunk_id.clone(),
                                            }
                                        })?;
                                    let chunk = &manifest.chunks[chunk_idx];
                                    if let Some((anc_epoch, anc_chunk)) =
                                        parent_anc_chunks.get(chunk_id)
                                    {
                                        // Reusing a chunk ID across editions requires explicit replacement
                                        // of the ancestor digest, a strictly different ciphertext digest,
                                        // and a strictly newer key epoch & key scope.
                                        let explicit_match = chunk.replaces_sha256.as_ref()
                                            == Some(&anc_chunk.ciphertext_sha256);
                                        if !explicit_match
                                            || chunk.ciphertext_sha256
                                                == anc_chunk.ciphertext_sha256
                                            || manifest.key_epoch <= *anc_epoch
                                            || chunk.key_scope_id == anc_chunk.key_scope_id
                                        {
                                            return Err(
                                                PartialContractError::InheritedChunkSilentMutation {
                                                    edition_id: manifest.edition_id.clone(),
                                                    parent_edition_id: parent_id.to_owned(),
                                                    chunk_id: chunk_id.clone(),
                                                }
                                                .into(),
                                            );
                                        }
                                    } else if chunk.replaces_sha256.is_some() {
                                        return Err(
                                            PartialContractError::InheritedChunkSilentMutation {
                                                edition_id: manifest.edition_id.clone(),
                                                parent_edition_id: parent_id.to_owned(),
                                                chunk_id: chunk_id.clone(),
                                            }
                                            .into(),
                                        );
                                    }
                                }
                            }
                            ObjectLineage::Inherited { from_edition } => {
                                if !parent_anc_eds.contains(from_edition) {
                                    return Err(PartialContractError::InvalidObjectLineage {
                                        edition_id: manifest.edition_id.clone(),
                                        object_id: obj.object_id.clone(),
                                    }
                                    .into());
                                }
                                let origin_ed =
                                    verified_map.get(from_edition).ok_or_else(|| {
                                        PartialContractError::UnknownEdition {
                                            edition_id: from_edition.clone(),
                                        }
                                    })?;
                                let origin_obj_idx = origin_ed
                                    .objects_by_id
                                    .get(&obj.object_id)
                                    .copied()
                                    .ok_or_else(|| PartialContractError::UnknownObject {
                                        edition_id: from_edition.clone(),
                                        object_id: obj.object_id.clone(),
                                    })?;
                                let origin_obj = &origin_ed.manifest.objects[origin_obj_idx];
                                if obj.key_scope_id != origin_obj.key_scope_id {
                                    return Err(PartialContractError::KeyScopeBleed {
                                        edition_id: manifest.edition_id.clone(),
                                        object_id: Some(obj.object_id.clone()),
                                        key_scope_id: obj.key_scope_id.clone(),
                                    }
                                    .into());
                                }
                                if obj.chunk_ids != origin_obj.chunk_ids {
                                    return Err(
                                        PartialContractError::InheritedChunkSilentMutation {
                                            edition_id: manifest.edition_id.clone(),
                                            parent_edition_id: from_edition.clone(),
                                            chunk_id: obj.object_id.clone(),
                                        }
                                        .into(),
                                    );
                                }
                                for chunk_id in &obj.chunk_ids {
                                    let chunk_idx =
                                        *current.chunks_by_id.get(chunk_id).ok_or_else(|| {
                                            PartialContractError::UnknownChunkReference {
                                                edition_id: manifest.edition_id.clone(),
                                                object_id: obj.object_id.clone(),
                                                chunk_id: chunk_id.clone(),
                                            }
                                        })?;
                                    let chunk = &manifest.chunks[chunk_idx];
                                    let origin_chunk_idx =
                                        origin_ed.chunks_by_id.get(chunk_id).copied().ok_or_else(
                                            || PartialContractError::UnknownChunkReference {
                                                edition_id: from_edition.clone(),
                                                object_id: obj.object_id.clone(),
                                                chunk_id: chunk_id.clone(),
                                            },
                                        )?;
                                    let origin_chunk = &origin_ed.manifest.chunks[origin_chunk_idx];
                                    let latest_matches = parent_anc_chunks
                                        .get(chunk_id)
                                        .is_some_and(|(_, latest)| {
                                            latest.byte_offset == chunk.byte_offset
                                                && latest.byte_len == chunk.byte_len
                                                && latest.ciphertext_sha256
                                                    == chunk.ciphertext_sha256
                                                && latest.key_scope_id == chunk.key_scope_id
                                        });
                                    if chunk.replaces_sha256.is_some()
                                        || !latest_matches
                                        || chunk.byte_offset != origin_chunk.byte_offset
                                        || chunk.byte_len != origin_chunk.byte_len
                                        || chunk.ciphertext_sha256 != origin_chunk.ciphertext_sha256
                                        || chunk.key_scope_id != origin_chunk.key_scope_id
                                    {
                                        return Err(
                                            PartialContractError::InheritedChunkSilentMutation {
                                                edition_id: manifest.edition_id.clone(),
                                                parent_edition_id: from_edition.clone(),
                                                chunk_id: chunk_id.clone(),
                                            }
                                            .into(),
                                        );
                                    }
                                }
                            }
                        }
                    }

                    let mut scopes = parent_scopes.clone();
                    scopes.insert(manifest.key_scope_id.clone());
                    ancestor_scopes.insert(ed_id.clone(), scopes);

                    let mut eds = parent_anc_eds.clone();
                    eds.insert(ed_id.clone());
                    ancestor_editions.insert(ed_id.clone(), eds);

                    let mut chunks_map = parent_anc_chunks.clone();
                    for chunk in &manifest.chunks {
                        chunks_map
                            .insert(chunk.chunk_id.clone(), (manifest.key_epoch, chunk.clone()));
                    }
                    ancestor_chunks.insert(ed_id.clone(), chunks_map);
                }
            }
        }

        Ok(Self {
            room: expected_room,
            genesis_id: expected_genesis,
            editions: verified_map,
        })
    }

    pub fn room(&self) -> &str {
        &self.room
    }

    pub fn genesis_id(&self) -> &Digest {
        &self.genesis_id
    }

    pub fn edition(&self, edition_id: &str) -> Result<&EditionManifest> {
        self.editions
            .get(edition_id)
            .map(|entry| &entry.manifest)
            .ok_or_else(|| {
                PartialContractError::UnknownEdition {
                    edition_id: edition_id.to_owned(),
                }
                .into()
            })
    }

    /// Return the full lineage chain from root ancestor down to `edition_id` (e.g., `[A, B, C]`).
    pub fn lineage_chain(&self, edition_id: &str) -> Result<Vec<String>> {
        let mut chain = Vec::new();
        let mut cursor = Some(edition_id);
        while let Some(id) = cursor {
            let entry =
                self.editions
                    .get(id)
                    .ok_or_else(|| PartialContractError::UnknownEdition {
                        edition_id: id.to_owned(),
                    })?;
            chain.push(entry.manifest.edition_id.clone());
            cursor = entry.manifest.parent_edition.as_deref();
        }
        chain.reverse();
        Ok(chain)
    }

    /// Compute the minimal selected-object fetch closure for `requested_object_id` in `edition_id`.
    /// Includes ONLY the edition root + transitive bootstrap dependencies + chunks of `requested_object_id`.
    pub fn selected_fetch_closure(
        &self,
        edition_id: &str,
        requested_object_id: &str,
    ) -> Result<SelectedFetchClosure> {
        let entry =
            self.editions
                .get(edition_id)
                .ok_or_else(|| PartialContractError::UnknownEdition {
                    edition_id: edition_id.to_owned(),
                })?;
        if !entry.objects_by_id.contains_key(requested_object_id) {
            return Err(PartialContractError::UnknownObject {
                edition_id: edition_id.to_owned(),
                object_id: requested_object_id.to_owned(),
            }
            .into());
        }

        let mut required_object_ids = BTreeSet::new();
        let mut queue = VecDeque::new();
        for seed in [entry.manifest.root_object_id.as_str(), requested_object_id] {
            if required_object_ids.insert(seed.to_owned()) {
                queue.push_back(seed.to_owned());
            }
        }
        while let Some(current_id) = queue.pop_front() {
            let idx = entry.objects_by_id[&current_id];
            for dep in &entry.manifest.objects[idx].bootstrap_dependencies {
                if required_object_ids.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }

        let mut bootstrap_object_ids = required_object_ids.clone();
        bootstrap_object_ids.remove(requested_object_id);

        let mut required_chunk_ids = BTreeSet::new();
        let mut required_ciphertext_bytes = 0u64;
        for obj_id in &required_object_ids {
            let idx = entry.objects_by_id[obj_id];
            for chunk_id in &entry.manifest.objects[idx].chunk_ids {
                if required_chunk_ids.insert(chunk_id.clone()) {
                    let chunk_idx = entry.chunks_by_id[chunk_id];
                    required_ciphertext_bytes = required_ciphertext_bytes
                        .checked_add(entry.manifest.chunks[chunk_idx].byte_len)
                        .ok_or_else(|| PartialContractError::ChunkBoundsExceeded {
                            edition_id: edition_id.to_owned(),
                            chunk_id: chunk_id.clone(),
                        })?;
                }
            }
        }

        let excluded_object_ids: BTreeSet<String> = entry
            .objects_by_id
            .keys()
            .filter(|id| !required_object_ids.contains(*id))
            .cloned()
            .collect();
        let excluded_chunk_ids: BTreeSet<String> = entry
            .chunks_by_id
            .keys()
            .filter(|id| !required_chunk_ids.contains(*id))
            .cloned()
            .collect();

        Ok(SelectedFetchClosure {
            edition_id: edition_id.to_owned(),
            requested_object_id: requested_object_id.to_owned(),
            bootstrap_object_ids,
            required_object_ids,
            required_chunk_ids,
            excluded_object_ids,
            excluded_chunk_ids,
            required_ciphertext_bytes,
            total_archive_ciphertext_bytes: entry.total_ciphertext_bytes,
        })
    }

    /// Verify that a proposed set of chunk IDs matches ONLY the selected object's transitive
    /// bootstrap closure + chunks (never requiring unrelated chunks or exceeding `byte_limit`).
    pub fn verify_selected_fetch(
        &self,
        edition_id: &str,
        requested_object_id: &str,
        proposed_chunk_ids: &BTreeSet<String>,
        byte_limit: Option<u64>,
    ) -> Result<SelectedFetchClosure> {
        let closure = self.selected_fetch_closure(edition_id, requested_object_id)?;
        for chunk_id in proposed_chunk_ids {
            if !closure.required_chunk_ids.contains(chunk_id) {
                return Err(PartialContractError::UnrelatedChunkRequested {
                    edition_id: edition_id.to_owned(),
                    requested_object_id: requested_object_id.to_owned(),
                    chunk_id: chunk_id.clone(),
                }
                .into());
            }
        }
        for chunk_id in &closure.required_chunk_ids {
            if !proposed_chunk_ids.contains(chunk_id) {
                return Err(PartialContractError::MissingRequiredChunk {
                    edition_id: edition_id.to_owned(),
                    requested_object_id: requested_object_id.to_owned(),
                    chunk_id: chunk_id.clone(),
                }
                .into());
            }
        }
        check_byte_budget(closure.required_ciphertext_bytes, byte_limit)?;
        Ok(closure)
    }

    /// Resolve a deterministic, complementary selected-object fetch plan across surviving
    /// active partial holders, or return `PartialServiceOutcome::Unavailable { missing_chunks }`
    /// fail-closed whenever any required chunk has zero surviving holders.
    pub fn plan_partial_service(
        &self,
        edition_id: &str,
        requested_object_id: &str,
        holders: &[PartialHolderInventory],
        byte_limit: Option<u64>,
    ) -> Result<PartialServiceOutcome> {
        if holders.len() > MAX_HOLDERS {
            return Err(PartialContractError::TooManyHolders.into());
        }
        let closure = self.selected_fetch_closure(edition_id, requested_object_id)?;
        check_byte_budget(closure.required_ciphertext_bytes, byte_limit)?;

        let mut seen_holders = BTreeSet::new();
        let mut active_matching: Vec<&PartialHolderInventory> = Vec::new();
        for holder in holders {
            validate_token("holder_id", &holder.holder_id)?;
            validate_token("edition_id", &holder.edition_id)?;
            if !seen_holders.insert(holder.holder_id.as_str()) {
                return Err(PartialContractError::DuplicateHolderId {
                    holder_id: holder.holder_id.clone(),
                }
                .into());
            }
            for chunk_id in &holder.available_chunks {
                validate_token("available_chunk_id", chunk_id)?;
            }
            if holder.active && holder.edition_id == edition_id {
                active_matching.push(holder);
            }
        }
        active_matching.sort_by(|a, b| a.holder_id.cmp(&b.holder_id));

        let entry = &self.editions[edition_id];
        let mut missing_chunks = BTreeSet::new();
        let mut assigned_counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut assignments = Vec::with_capacity(closure.required_chunk_ids.len());

        for chunk_id in &closure.required_chunk_ids {
            // Deterministically select the least-loaded active holder (tie-break by holder_id)
            // that holds this exact required chunk for this edition.
            let chosen = active_matching
                .iter()
                .filter(|holder| holder.available_chunks.contains(chunk_id))
                .min_by_key(|holder| {
                    (
                        assigned_counts
                            .get(holder.holder_id.as_str())
                            .copied()
                            .unwrap_or(0),
                        holder.holder_id.as_str(),
                    )
                });

            match chosen {
                None => {
                    missing_chunks.insert(chunk_id.clone());
                }
                Some(holder) => {
                    *assigned_counts
                        .entry(holder.holder_id.as_str())
                        .or_insert(0) += 1;
                    let chunk = &entry.manifest.chunks[entry.chunks_by_id[chunk_id]];
                    assignments.push(ChunkAssignment {
                        chunk_id: chunk.chunk_id.clone(),
                        holder_id: holder.holder_id.clone(),
                        byte_offset: chunk.byte_offset,
                        byte_len: chunk.byte_len,
                        ciphertext_sha256: chunk.ciphertext_sha256.clone(),
                        key_scope_id: chunk.key_scope_id.clone(),
                    });
                }
            }
        }

        if !missing_chunks.is_empty() {
            return Ok(PartialServiceOutcome::Unavailable { missing_chunks });
        }

        Ok(PartialServiceOutcome::Servable {
            plan: PartialFetchPlan {
                edition_id: closure.edition_id,
                requested_object_id: closure.requested_object_id,
                bootstrap_object_ids: closure.bootstrap_object_ids,
                required_object_ids: closure.required_object_ids,
                assignments,
                total_fetch_bytes: closure.required_ciphertext_bytes,
                excluded_chunk_count: closure.excluded_chunk_ids.len(),
            },
        })
    }
}

fn valid_contract_token(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

fn validate_token(field: &str, value: &str) -> Result<()> {
    if !valid_contract_token(value) {
        return Err(PartialContractError::InvalidIdentifier {
            field: field.to_owned(),
            value: value.to_owned(),
        }
        .into());
    }
    Ok(())
}

fn check_byte_budget(required_bytes: u64, byte_limit: Option<u64>) -> Result<()> {
    if let Some(limit) = byte_limit {
        if limit == 0 {
            return Err(PartialContractError::InvalidByteBudget.into());
        }
        if required_bytes > limit {
            return Err(PartialContractError::BudgetExceeded {
                required_bytes,
                byte_limit: limit,
            }
            .into());
        }
    }
    Ok(())
}

fn validate_single_edition(
    manifest: EditionManifest,
    expected_room: &str,
    expected_genesis: &Digest,
) -> Result<VerifiedEdition> {
    if manifest.schema != PARTIAL_CONTRACT_SCHEMA {
        return Err(PartialContractError::SchemaMismatch.into());
    }
    validate_token("edition_id", &manifest.edition_id)?;
    if manifest.room != expected_room || &manifest.genesis_id != expected_genesis {
        return Err(PartialContractError::EditionScopeMismatch {
            edition_id: manifest.edition_id,
        }
        .into());
    }
    if let Some(parent) = &manifest.parent_edition {
        validate_token("parent_edition", parent)?;
    }
    if manifest.key_epoch == 0 {
        return Err(PartialContractError::InvalidKeyEpoch {
            edition_id: manifest.edition_id,
        }
        .into());
    }
    validate_token("key_scope_id", &manifest.key_scope_id)?;
    validate_token("root_object_id", &manifest.root_object_id)?;
    if manifest.bootstrap_mode != BootstrapMode::SelectedObjects {
        return Err(PartialContractError::WholeArchiveFetchForbidden.into());
    }
    if manifest.objects.is_empty() || manifest.objects.len() > MAX_OBJECTS_PER_EDITION {
        return Err(PartialContractError::TooManyObjects {
            edition_id: manifest.edition_id,
        }
        .into());
    }
    if manifest.chunks.is_empty() || manifest.chunks.len() > MAX_CHUNKS_PER_EDITION {
        return Err(PartialContractError::TooManyChunks {
            edition_id: manifest.edition_id,
        }
        .into());
    }

    // Validate chunk entries and reject duplicate/conflicting chunk positions or ciphertexts.
    let mut chunks_by_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut byte_ranges: Vec<(u64, u64, &str)> = Vec::with_capacity(manifest.chunks.len());
    let mut total_ciphertext_bytes = 0u64;

    for (idx, chunk) in manifest.chunks.iter().enumerate() {
        validate_token("chunk_id", &chunk.chunk_id)?;
        validate_token("chunk.key_scope_id", &chunk.key_scope_id)?;
        if !(MIN_CHUNK_CIPHERTEXT_BYTES..=MAX_CHUNK_CIPHERTEXT_BYTES).contains(&chunk.byte_len) {
            return Err(PartialContractError::ChunkBoundsExceeded {
                edition_id: manifest.edition_id.clone(),
                chunk_id: chunk.chunk_id.clone(),
            }
            .into());
        }
        let byte_end = chunk
            .byte_offset
            .checked_add(chunk.byte_len)
            .filter(|end| *end <= MAX_OBJECT_BYTE_OFFSET)
            .ok_or_else(|| PartialContractError::ChunkBoundsExceeded {
                edition_id: manifest.edition_id.clone(),
                chunk_id: chunk.chunk_id.clone(),
            })?;

        if let Some(&prev_idx) = chunks_by_id.get(&chunk.chunk_id) {
            let prev = &manifest.chunks[prev_idx];
            if prev.byte_offset != chunk.byte_offset || prev.byte_len != chunk.byte_len {
                return Err(PartialContractError::ChunkPositionConflict {
                    edition_id: manifest.edition_id.clone(),
                    chunk_id: chunk.chunk_id.clone(),
                }
                .into());
            }
            if prev.ciphertext_sha256 != chunk.ciphertext_sha256
                || prev.key_scope_id != chunk.key_scope_id
                || prev.replaces_sha256 != chunk.replaces_sha256
            {
                return Err(PartialContractError::ChunkCiphertextConflict {
                    edition_id: manifest.edition_id.clone(),
                    chunk_id: chunk.chunk_id.clone(),
                }
                .into());
            }
            return Err(PartialContractError::DuplicateChunkEntry {
                edition_id: manifest.edition_id.clone(),
                chunk_id: chunk.chunk_id.clone(),
            }
            .into());
        }
        chunks_by_id.insert(chunk.chunk_id.clone(), idx);
        byte_ranges.push((chunk.byte_offset, byte_end, chunk.chunk_id.as_str()));
        total_ciphertext_bytes = total_ciphertext_bytes
            .checked_add(chunk.byte_len)
            .ok_or_else(|| PartialContractError::ChunkBoundsExceeded {
                edition_id: manifest.edition_id.clone(),
                chunk_id: chunk.chunk_id.clone(),
            })?;
    }

    byte_ranges.sort_unstable();
    for pair in byte_ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(PartialContractError::ChunkPositionConflict {
                edition_id: manifest.edition_id.clone(),
                chunk_id: pair[1].2.to_owned(),
            }
            .into());
        }
    }
    drop(byte_ranges);

    // Validate objects, dependencies, key-scope consistency, and exclusive chunk ownership.
    let mut objects_by_id: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, obj) in manifest.objects.iter().enumerate() {
        validate_token("object_id", &obj.object_id)?;
        validate_token("object.key_scope_id", &obj.key_scope_id)?;
        if let ObjectLineage::Inherited { from_edition } = &obj.lineage {
            validate_token("from_edition", from_edition)?;
        }
        if objects_by_id.insert(obj.object_id.clone(), idx).is_some() {
            return Err(PartialContractError::DuplicateObjectId {
                edition_id: manifest.edition_id.clone(),
                object_id: obj.object_id.clone(),
            }
            .into());
        }
    }

    if !objects_by_id.contains_key(&manifest.root_object_id) {
        return Err(PartialContractError::UnknownObject {
            edition_id: manifest.edition_id.clone(),
            object_id: manifest.root_object_id.clone(),
        }
        .into());
    }

    let mut owned_chunks: BTreeMap<&str, &str> = BTreeMap::new();
    for obj in &manifest.objects {
        if obj.bootstrap_dependencies.len() > MAX_DEPENDENCIES_PER_OBJECT {
            return Err(PartialContractError::TooManyDependencies {
                edition_id: manifest.edition_id.clone(),
                object_id: obj.object_id.clone(),
            }
            .into());
        }
        let mut seen_deps = BTreeSet::new();
        for dep in &obj.bootstrap_dependencies {
            if !objects_by_id.contains_key(dep) || !seen_deps.insert(dep.as_str()) {
                return Err(PartialContractError::UnknownBootstrapDependency {
                    edition_id: manifest.edition_id.clone(),
                    object_id: obj.object_id.clone(),
                    dependency_id: dep.clone(),
                }
                .into());
            }
        }
        if obj.chunk_ids.is_empty() {
            return Err(PartialContractError::UnknownChunkReference {
                edition_id: manifest.edition_id.clone(),
                object_id: obj.object_id.clone(),
                chunk_id: "<empty>".to_owned(),
            }
            .into());
        }
        let mut seen_obj_chunks = BTreeSet::new();
        for chunk_id in &obj.chunk_ids {
            if !seen_obj_chunks.insert(chunk_id.as_str()) {
                return Err(PartialContractError::UnknownChunkReference {
                    edition_id: manifest.edition_id.clone(),
                    object_id: obj.object_id.clone(),
                    chunk_id: chunk_id.clone(),
                }
                .into());
            }
            let chunk_idx = chunks_by_id.get(chunk_id).copied().ok_or_else(|| {
                PartialContractError::UnknownChunkReference {
                    edition_id: manifest.edition_id.clone(),
                    object_id: obj.object_id.clone(),
                    chunk_id: chunk_id.clone(),
                }
            })?;
            let chunk = &manifest.chunks[chunk_idx];
            if chunk.key_scope_id != obj.key_scope_id {
                return Err(PartialContractError::KeyScopeBleed {
                    edition_id: manifest.edition_id.clone(),
                    object_id: Some(obj.object_id.clone()),
                    key_scope_id: chunk.key_scope_id.clone(),
                }
                .into());
            }
            if owned_chunks
                .insert(chunk_id.as_str(), obj.object_id.as_str())
                .is_some()
            {
                return Err(PartialContractError::ChunkSharedAcrossDistinctObjects {
                    edition_id: manifest.edition_id.clone(),
                    chunk_id: chunk_id.clone(),
                }
                .into());
            }
        }
    }

    for chunk in &manifest.chunks {
        if !owned_chunks.contains_key(chunk.chunk_id.as_str()) {
            return Err(PartialContractError::OrphanChunk {
                edition_id: manifest.edition_id.clone(),
                chunk_id: chunk.chunk_id.clone(),
            }
            .into());
        }
    }
    drop(owned_chunks);

    ensure_acyclic_dependencies(&manifest)?;

    Ok(VerifiedEdition {
        manifest,
        objects_by_id,
        chunks_by_id,
        total_ciphertext_bytes,
    })
}

fn ensure_acyclic_dependencies(manifest: &EditionManifest) -> Result<()> {
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for obj in &manifest.objects {
        indegree.insert(obj.object_id.as_str(), obj.bootstrap_dependencies.len());
        dependents.entry(obj.object_id.as_str()).or_default();
    }
    for obj in &manifest.objects {
        for dep in &obj.bootstrap_dependencies {
            dependents
                .entry(dep.as_str())
                .or_default()
                .push(obj.object_id.as_str());
        }
    }
    let mut ready: VecDeque<&str> = indegree
        .iter()
        .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
        .collect();
    let mut visited = 0usize;
    while let Some(id) = ready.pop_front() {
        visited += 1;
        if let Some(children) = dependents.get(id) {
            for &child in children {
                let deg = indegree.get_mut(child).expect("known object indegree");
                *deg -= 1;
                if *deg == 0 {
                    ready.push_back(child);
                }
            }
        }
    }
    if visited != manifest.objects.len() {
        return Err(PartialContractError::BootstrapDependencyCycle {
            edition_id: manifest.edition_id.clone(),
        }
        .into());
    }
    Ok(())
}

fn topological_edition_order(editions: &BTreeMap<String, VerifiedEdition>) -> Result<Vec<String>> {
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for (ed_id, entry) in editions {
        children.entry(ed_id.as_str()).or_default();
        match entry.manifest.parent_edition.as_deref() {
            None => {
                indegree.insert(ed_id.as_str(), 0);
            }
            Some(parent_id) => {
                if !editions.contains_key(parent_id) {
                    return Err(PartialContractError::UnknownEdition {
                        edition_id: parent_id.to_owned(),
                    }
                    .into());
                }
                indegree.insert(ed_id.as_str(), 1);
                children.entry(parent_id).or_default().push(ed_id.as_str());
            }
        }
    }

    let mut ready: VecDeque<&str> = indegree
        .iter()
        .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
        .collect();
    let mut ordered = Vec::with_capacity(editions.len());
    while let Some(id) = ready.pop_front() {
        ordered.push(id.to_owned());
        if let Some(next_ids) = children.get(id) {
            for &child in next_ids {
                let deg = indegree.get_mut(child).expect("known edition indegree");
                *deg -= 1;
                if *deg == 0 {
                    ready.push_back(child);
                }
            }
        }
    }

    if ordered.len() != editions.len() {
        let cycle_id = indegree
            .into_iter()
            .find_map(|(id, deg)| (deg > 0).then_some(id.to_owned()))
            .unwrap_or_else(|| "<unknown>".to_owned());
        return Err(PartialContractError::EditionLineageCycle {
            edition_id: cycle_id,
        }
        .into());
    }
    Ok(ordered)
}
