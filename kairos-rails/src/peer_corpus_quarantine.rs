//! Governed corpus quarantine, multi-lineage endorsement, discussion-to-corpus
//! promotion, and Kairos Peer Cache edition invalidation.
//!
//! New corpus entries (direct submissions or resolved room discussion conclusions)
//! stage in quarantine invisible to Kairos Peer Cache until
//! graduated positive-reputation P-256 endorsements cross both the configured
//! reputation threshold and minimum disjoint invite-lineage count (`>= 3`,
//! strictly excluding the contributor's own invite lineage). Retroactive poison
//! de-indexing advances the monotonic Chronos edition, emits a Peer Cache
//! invalidation tombstone covering both the source passage and every
//! source-linked multilingual translation, and records reputation-only provenance
//! slashing without confiscating already-settled Timē wages.
use crate::peer_governance::{Digest, PublicKey, Signature};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const VERSION: u8 = 1;
pub const MAX_WIRE_BYTES: usize = 32 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MEMBERS: usize = 8_192;
pub const MAX_CORPUS_ITEMS: usize = 4_096;
pub const MAX_TOMBSTONED_ITEM_IDS: usize = 65_536;
pub const MIN_DISTINCT_LINEAGES: usize = 3;
pub const MAX_ENDORSERS_PER_ITEM: usize = 128;
pub const MAX_TRANSLATIONS_TOTAL: usize = 16_384;
pub const MAX_LOG_ENTRIES: usize = 1_024;
pub const MAX_LANGUAGE_BYTES: usize = 32;
pub const MAX_JURISDICTION_BYTES: usize = 64;
pub const MAX_REASON_BYTES: usize = 256;
pub const MAX_DISCUSSION_ID_BYTES: usize = 80;
/// Hard anti-spam submission cap (ADR-18): max 2 proposals per contributor per UTC day.
pub const MAX_PROPOSALS_PER_USER_PER_DAY: u32 = 2;
/// Hard file attachment cap (ADR-18): max 2 uploaded files per proposal.
pub const MAX_FILES_PER_PROPOSAL: usize = 2;
pub const MS_PER_UTC_DAY: u64 = 86_400_000;
const MAX_DAILY_QUOTA_ENTRIES: usize = 32_768;

pub const CORPUS_SUBMISSION_DOMAIN: &str = "kairos-corpus-submission-v1";
pub const CORPUS_ENDORSEMENT_DOMAIN: &str = "kairos-corpus-endorsement-v1";
pub const CORPUS_TRANSLATION_DOMAIN: &str = "kairos-corpus-translation-v1";
pub const CORPUS_DEINDEX_DOMAIN: &str = "kairos-corpus-deindex-v1";
pub const CORPUS_SNAPSHOT_DOMAIN: &str = "kairos-corpus-quarantine-snapshot-v1";
pub const CORPUS_INV_LOG_GENESIS_DOMAIN: &str = "kairos-corpus-invalidations-genesis-v1";
pub const CORPUS_INV_LOG_STEP_DOMAIN: &str = "kairos-corpus-invalidations-step-v1";
pub const CORPUS_SLASH_LOG_GENESIS_DOMAIN: &str = "kairos-corpus-slash-log-genesis-v1";
pub const CORPUS_SLASH_LOG_STEP_DOMAIN: &str = "kairos-corpus-slash-log-step-v1";

fn canonical_bounded_bytes<T: Serialize>(
    domain: &str,
    value: &T,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(
        raw.len() <= max_bytes,
        "Corpus quarantine object exceeds byte limit"
    );
    let mut out = Vec::with_capacity(domain.len() + 1 + raw.len());
    out.extend_from_slice(domain.as_bytes());
    out.push(0);
    out.extend_from_slice(&raw);
    Ok(out)
}

fn canonical_bytes<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>> {
    canonical_bounded_bytes(domain, value, MAX_WIRE_BYTES)
}

fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<()> {
    struct NoDup;
    impl<'de> serde::de::DeserializeSeed<'de> for NoDup {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> std::result::Result<(), D::Error> {
            struct NoDupVisitor;
            impl<'de> serde::de::Visitor<'de> for NoDupVisitor {
                type Value = ();
                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a JSON value without duplicate object keys")
                }
                fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_str<E>(self, _: &str) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_unit<E>(self) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> std::result::Result<(), A::Error> {
                    while seq.next_element_seed(NoDup)?.is_some() {}
                    Ok(())
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<(), A::Error> {
                    let mut keys = BTreeSet::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if !keys.insert(key) {
                            return Err(serde::de::Error::custom("Duplicate JSON object key"));
                        }
                        map.next_value_seed(NoDup)?;
                    }
                    Ok(())
                }
            }
            deserializer.deserialize_any(NoDupVisitor)
        }
    }
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    serde::de::DeserializeSeed::deserialize(NoDup, &mut deserializer)?;
    deserializer.end()?;
    Ok(())
}

/// Parse untrusted JSON bytes under a strict byte ceiling, rejecting duplicate object
/// keys at any nesting depth, floating-point literals, and trailing bytes.
pub fn parse_bounded_json<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T> {
    ensure!(
        bytes.len() <= max_bytes,
        "Corpus quarantine JSON payload exceeds byte limit"
    );
    reject_duplicate_json_keys(bytes)?;
    Ok(serde_json::from_slice(bytes)?)
}

pub fn parse_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    parse_bounded_json(bytes, MAX_WIRE_BYTES)
}

pub fn parse_bounded_snapshot<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    parse_bounded_json(bytes, MAX_SNAPSHOT_BYTES)
}

fn sign_domain<T: Serialize>(domain: &str, value: &T, key: &SigningKey) -> Result<Signature> {
    let msg = canonical_bytes(domain, value)?;
    let sig: EcdsaSignature = key.sign(&msg);
    let normalized = sig.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(normalized.to_bytes()))
}

fn verify_domain<T: Serialize>(
    domain: &str,
    value: &T,
    key: &PublicKey,
    signature: &Signature,
) -> Result<()> {
    let msg = canonical_bytes(domain, value)?;
    let vk = key.canonical_verifying_key()?;
    let sig = signature.canonical_ecdsa_signature()?;
    vk.verify(&msg, &sig)
        .context("Invalid P-256 signature on corpus quarantine object")
}

fn valid_tag(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn daily_submission_key(contributor: &PublicKey, utc_day: u64) -> String {
    format!("{}:{utc_day}", contributor.as_str())
}

pub fn translation_key(
    source_item_id: &str,
    target_language: &str,
    translated_content_sha256: &Digest,
) -> String {
    format!(
        "{}:{}:{}",
        source_item_id,
        target_language,
        translated_content_sha256.as_str()
    )
}

fn initial_invalidations_head() -> Digest {
    Digest::hash(CORPUS_INV_LOG_GENESIS_DOMAIN.as_bytes())
}

fn advance_invalidations_head(
    prev: &Digest,
    tombstone: &PeerCacheInvalidationTombstone,
) -> Result<Digest> {
    let bytes = canonical_bounded_bytes(
        CORPUS_INV_LOG_STEP_DOMAIN,
        &(prev, tombstone),
        MAX_SNAPSHOT_BYTES,
    )?;
    Ok(Digest::hash(bytes))
}

fn initial_slash_log_head() -> Digest {
    Digest::hash(CORPUS_SLASH_LOG_GENESIS_DOMAIN.as_bytes())
}

fn advance_slash_log_head(prev: &Digest, event: &ReputationSlashEvent) -> Result<Digest> {
    let bytes = canonical_bytes(CORPUS_SLASH_LOG_STEP_DOMAIN, &(prev, event))?;
    Ok(Digest::hash(bytes))
}

/// Immutable room-scoped quarantine & provenance slashing policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantinePolicy {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    /// Minimum cumulative endorsement reputation required to leave quarantine.
    pub endorsement_rep_threshold: u64,
    /// Minimum disjoint invite-tree lineages required (must be >= 3, excluding contributor lineage).
    pub min_distinct_lineages: usize,
    /// Reputation burned from contributor on retroactive poison ruling (never confiscates Timē).
    pub contributor_poison_slash: u64,
    /// Reputation burned from each endorser who signed off on poisoned corpus.
    pub endorser_poison_slash: u64,
}

impl QuarantinePolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported quarantine policy version"
        );
        ensure!(crate::valid_id(&self.room), "Invalid room identifier");
        ensure!(
            self.endorsement_rep_threshold > 0,
            "Endorsement reputation threshold must be positive"
        );
        ensure!(
            (MIN_DISTINCT_LINEAGES..=MAX_ENDORSERS_PER_ITEM).contains(&self.min_distinct_lineages),
            "Minimum distinct lineages must be between 3 and 128"
        );
        ensure!(
            self.contributor_poison_slash > 0 && self.endorser_poison_slash > 0,
            "Poison slashing penalties must be positive"
        );
        Ok(())
    }
}

/// Room-local member trust standing and invite-tree lineage root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberTrustProfile {
    pub public_key: PublicKey,
    pub lineage_root: Digest,
    pub reputation: u64,
    /// Only peers that cleared dual-condition probation with positive rep may submit/endorse/translate.
    pub graduated: bool,
}

/// Source of a quarantined corpus entry (direct contribution or resolved room discussion).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CorpusOrigin {
    DirectSubmission,
    DiscussionConclusion {
        discussion_id: String,
        resolution_digest: Digest,
    },
}

impl CorpusOrigin {
    fn validate(&self) -> Result<()> {
        match self {
            Self::DirectSubmission => Ok(()),
            Self::DiscussionConclusion { discussion_id, .. } => {
                ensure!(
                    valid_tag(discussion_id, MAX_DISCUSSION_ID_BYTES),
                    "Invalid discussion_id tag"
                );
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusSubmissionClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub item_id: String,
    pub content_sha256: Digest,
    pub language: String,
    pub jurisdiction: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub origin: CorpusOrigin,
    pub contributor: PublicKey,
    pub submitted_at_ms: u64,
    /// Optional uploaded file digests attached to this proposal (hard-capped at <= 2 files).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attached_file_digests: Vec<Digest>,
}

impl CorpusSubmissionClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "Unsupported submission version");
        ensure!(crate::valid_id(&self.room), "Invalid submission room");
        ensure!(crate::valid_id(&self.item_id), "Invalid corpus item_id");
        ensure!(
            valid_tag(&self.language, MAX_LANGUAGE_BYTES),
            "Invalid BCP-47 language tag"
        );
        if let Some(j) = &self.jurisdiction {
            ensure!(
                valid_tag(j, MAX_JURISDICTION_BYTES),
                "Invalid jurisdiction tag"
            );
        }
        if let Some(exp) = self.expires_at_ms {
            ensure!(
                exp > self.submitted_at_ms,
                "Expiry timestamp must exceed submitted_at_ms"
            );
        }
        ensure!(
            self.attached_file_digests.len() <= MAX_FILES_PER_PROPOSAL,
            "Proposal exceeds maximum uploaded files per proposal (max 2)"
        );
        let mut seen_files = BTreeSet::new();
        for digest in &self.attached_file_digests {
            ensure!(
                seen_files.insert(digest.as_str()),
                "Duplicate attached file digest in proposal"
            );
        }
        self.origin.validate()?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCorpusSubmission {
    pub claims: CorpusSubmissionClaims,
    pub signature: Signature,
}

impl SignedCorpusSubmission {
    pub fn sign(claims: CorpusSubmissionClaims, key: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.contributor == PublicKey::from_signing_key(key),
            "Signing key does not match claims.contributor"
        );
        let signature = sign_domain(CORPUS_SUBMISSION_DOMAIN, &claims, key)?;
        Ok(Self { claims, signature })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain(
            CORPUS_SUBMISSION_DOMAIN,
            &self.claims,
            &self.claims.contributor,
            &self.signature,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusEndorsementClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub item_id: String,
    pub content_sha256: Digest,
    pub endorser: PublicKey,
    pub endorsed_at_ms: u64,
}

impl CorpusEndorsementClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "Unsupported endorsement version");
        ensure!(crate::valid_id(&self.room), "Invalid endorsement room");
        ensure!(
            crate::valid_id(&self.item_id),
            "Invalid endorsement item_id"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCorpusEndorsement {
    pub claims: CorpusEndorsementClaims,
    pub signature: Signature,
}

impl SignedCorpusEndorsement {
    pub fn sign(claims: CorpusEndorsementClaims, key: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.endorser == PublicKey::from_signing_key(key),
            "Signing key does not match claims.endorser"
        );
        let signature = sign_domain(CORPUS_ENDORSEMENT_DOMAIN, &claims, key)?;
        Ok(Self { claims, signature })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain(
            CORPUS_ENDORSEMENT_DOMAIN,
            &self.claims,
            &self.claims.endorser,
            &self.signature,
        )
    }
}

/// Cryptographic link binding a reusable Peer Cache translation to its governed source passage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranslationLinkClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub source_item_id: String,
    pub source_content_sha256: Digest,
    pub source_edition: u64,
    pub target_language: String,
    pub translated_content_sha256: Digest,
    pub translator: PublicKey,
    pub created_at_ms: u64,
}

impl TranslationLinkClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported translation link version"
        );
        ensure!(crate::valid_id(&self.room), "Invalid translation room");
        ensure!(
            crate::valid_id(&self.source_item_id),
            "Invalid source_item_id"
        );
        ensure!(self.source_edition > 0, "source_edition must be positive");
        ensure!(
            valid_tag(&self.target_language, MAX_LANGUAGE_BYTES),
            "Invalid target_language tag"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTranslationLink {
    pub claims: TranslationLinkClaims,
    pub signature: Signature,
}

impl SignedTranslationLink {
    pub fn sign(claims: TranslationLinkClaims, key: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.translator == PublicKey::from_signing_key(key),
            "Signing key does not match claims.translator"
        );
        let signature = sign_domain(CORPUS_TRANSLATION_DOMAIN, &claims, key)?;
        Ok(Self { claims, signature })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain(
            CORPUS_TRANSLATION_DOMAIN,
            &self.claims,
            &self.claims.translator,
            &self.signature,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernorSignature {
    pub governor: PublicKey,
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoisonDeindexClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub item_id: String,
    pub content_sha256: Digest,
    pub reason: String,
    pub decided_at_ms: u64,
}

impl PoisonDeindexClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "Unsupported de-index version");
        ensure!(crate::valid_id(&self.room), "Invalid de-index room");
        ensure!(crate::valid_id(&self.item_id), "Invalid de-index item_id");
        ensure!(
            !self.reason.trim().is_empty()
                && self.reason.len() <= MAX_REASON_BYTES
                && !self.reason.contains('\0'),
            "Invalid de-index reason"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPoisonDeindex {
    pub claims: PoisonDeindexClaims,
    pub approvals: Vec<GovernorSignature>,
}

impl SignedPoisonDeindex {
    pub fn create(claims: PoisonDeindexClaims, governor_keys: &[&SigningKey]) -> Result<Self> {
        claims.validate()?;
        ensure!(
            !governor_keys.is_empty(),
            "At least one governor signature is required"
        );
        let mut approvals = Vec::with_capacity(governor_keys.len());
        let mut seen = BTreeSet::new();
        for key in governor_keys {
            let pubkey = PublicKey::from_signing_key(key);
            ensure!(
                seen.insert(pubkey.clone()),
                "Duplicate governor signing key in de-index decision"
            );
            let signature = sign_domain(CORPUS_DEINDEX_DOMAIN, &claims, key)?;
            approvals.push(GovernorSignature {
                governor: pubkey,
                signature,
            });
        }
        Ok(Self { claims, approvals })
    }

    pub fn verify_quorum(
        &self,
        authorized_governors: &BTreeSet<PublicKey>,
        quorum_threshold: usize,
    ) -> Result<()> {
        self.claims.validate()?;
        ensure!(
            quorum_threshold > 0 && quorum_threshold <= authorized_governors.len(),
            "Invalid governor quorum threshold"
        );
        ensure!(
            self.approvals.len() <= authorized_governors.len(),
            "Too many governor approvals for authorized governor set"
        );
        let mut valid_signers = BTreeSet::new();
        for approval in &self.approvals {
            ensure!(
                authorized_governors.contains(&approval.governor),
                "Unauthorized governor in poison de-index ruling"
            );
            ensure!(
                valid_signers.insert(approval.governor.clone()),
                "Duplicate governor approval in poison de-index ruling"
            );
            verify_domain(
                CORPUS_DEINDEX_DOMAIN,
                &self.claims,
                &approval.governor,
                &approval.signature,
            )?;
        }
        ensure!(
            valid_signers.len() >= quorum_threshold,
            "Insufficient governor signatures for poison de-index ruling"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusStatus {
    Quarantined,
    Endorsed,
    DeindexedPoison,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndorsementRecord {
    pub endorser: PublicKey,
    pub lineage_root: Digest,
    pub reputation_at_endorsement: u64,
    pub endorsed_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantinedItemRecord {
    pub item_id: String,
    pub content_sha256: Digest,
    pub language: String,
    pub jurisdiction: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub origin: CorpusOrigin,
    pub contributor: PublicKey,
    pub contributor_lineage_root: Digest,
    pub submitted_at_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attached_file_digests: Vec<Digest>,
    pub status: CorpusStatus,
    pub endorsements: BTreeMap<PublicKey, EndorsementRecord>,
    pub activated_edition: Option<u64>,
    pub invalidated_edition: Option<u64>,
}

impl QuarantinedItemRecord {
    pub fn total_endorsement_reputation_u128(&self) -> u128 {
        self.endorsements.values().fold(0u128, |acc, rec| {
            acc + u128::from(rec.reputation_at_endorsement)
        })
    }

    pub fn distinct_lineage_count(&self) -> usize {
        self.endorsements
            .values()
            .map(|r| &r.lineage_root)
            .collect::<BTreeSet<_>>()
            .len()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranslationRecord {
    pub source_item_id: String,
    pub source_content_sha256: Digest,
    pub source_edition: u64,
    pub target_language: String,
    pub translated_content_sha256: Digest,
    pub translator: PublicKey,
    pub created_at_ms: u64,
    pub invalidated_at_edition: Option<u64>,
}

/// Immediate invalidation directive broadcast to Kairos Peer Cache holders upon poison de-index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerCacheInvalidationTombstone {
    pub chronos_edition: u64,
    pub item_id: String,
    pub content_sha256: Digest,
    pub invalidated_translation_digests: Vec<Digest>,
    pub reason: String,
    pub decided_at_ms: u64,
}

/// Immutable provenance slashing audit entry (strictly reputation-only; settled Timē untouched).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReputationSlashEvent {
    pub chronos_edition: u64,
    pub peer: PublicKey,
    pub role: String,
    pub item_id: String,
    pub reputation_burned: u64,
    /// Invariant: always 0 — slashing burns trust/reputation, never confiscates settled Timē wages.
    pub time_confiscated: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndorsementOutcome {
    pub item_id: String,
    pub status: CorpusStatus,
    pub total_reputation: u64,
    pub distinct_lineages: usize,
    pub chronos_edition: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeindexOutcome {
    pub tombstone: PeerCacheInvalidationTombstone,
    pub slash_events: Vec<ReputationSlashEvent>,
}

/// Serializable cold-reopen snapshot bound by a SHA-256 integrity digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineSnapshot {
    pub version: u8,
    pub policy: QuarantinePolicy,
    pub chronos_edition: u64,
    pub members: BTreeMap<PublicKey, MemberTrustProfile>,
    pub items: BTreeMap<String, QuarantinedItemRecord>,
    pub tombstoned_item_ids: BTreeSet<String>,
    pub translations: BTreeMap<String, TranslationRecord>,
    pub invalidations: VecDeque<PeerCacheInvalidationTombstone>,
    pub invalidations_head_sha256: Digest,
    pub slash_log: VecDeque<ReputationSlashEvent>,
    pub slash_log_head_sha256: Digest,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub daily_submissions: BTreeMap<String, u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSnapshotEnvelope {
    pub snapshot: QuarantineSnapshot,
    pub snapshot_sha256: Digest,
}

/// Room-scoped corpus quarantine state machine integrated with Chronos editions
/// and Kairos Peer Cache invalidation.
#[derive(Clone, Debug)]
pub struct CorpusQuarantineJournal {
    policy: QuarantinePolicy,
    chronos_edition: u64,
    members: BTreeMap<PublicKey, MemberTrustProfile>,
    items: BTreeMap<String, QuarantinedItemRecord>,
    tombstoned_item_ids: BTreeSet<String>,
    translations: BTreeMap<String, TranslationRecord>,
    invalidations: VecDeque<PeerCacheInvalidationTombstone>,
    invalidations_head_sha256: Digest,
    slash_log: VecDeque<ReputationSlashEvent>,
    slash_log_head_sha256: Digest,
    daily_submissions: BTreeMap<String, u32>,
}

impl CorpusQuarantineJournal {
    pub fn new(policy: QuarantinePolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            chronos_edition: 1,
            members: BTreeMap::new(),
            items: BTreeMap::new(),
            tombstoned_item_ids: BTreeSet::new(),
            translations: BTreeMap::new(),
            invalidations: VecDeque::new(),
            invalidations_head_sha256: initial_invalidations_head(),
            slash_log: VecDeque::new(),
            slash_log_head_sha256: initial_slash_log_head(),
            daily_submissions: BTreeMap::new(),
        })
    }

    pub fn submissions_used_on_day(&self, contributor: &PublicKey, utc_day: u64) -> u32 {
        self.daily_submissions
            .get(&daily_submission_key(contributor, utc_day))
            .copied()
            .unwrap_or(0)
    }

    pub fn policy(&self) -> &QuarantinePolicy {
        &self.policy
    }

    pub fn chronos_edition(&self) -> u64 {
        self.chronos_edition
    }

    pub fn member(&self, key: &PublicKey) -> Option<&MemberTrustProfile> {
        self.members.get(key)
    }

    pub fn item(&self, item_id: &str) -> Option<&QuarantinedItemRecord> {
        self.items.get(item_id)
    }

    pub fn tombstoned_item_ids(&self) -> &BTreeSet<String> {
        &self.tombstoned_item_ids
    }

    pub fn invalidations(&self) -> &VecDeque<PeerCacheInvalidationTombstone> {
        &self.invalidations
    }

    pub fn invalidations_head_sha256(&self) -> &Digest {
        &self.invalidations_head_sha256
    }

    pub fn slash_log(&self) -> &VecDeque<ReputationSlashEvent> {
        &self.slash_log
    }

    pub fn slash_log_head_sha256(&self) -> &Digest {
        &self.slash_log_head_sha256
    }

    pub fn upsert_member(&mut self, profile: MemberTrustProfile) -> Result<()> {
        ensure!(
            self.members.contains_key(&profile.public_key) || self.members.len() < MAX_MEMBERS,
            "Corpus quarantine member table limit reached"
        );
        self.members.insert(profile.public_key.clone(), profile);
        Ok(())
    }

    /// Stage a P-256-signed direct submission or resolved discussion conclusion in quarantine.
    /// Requires a graduated contributor with positive reputation; refuses already-expired or
    /// previously tombstoned item IDs.
    pub fn submit_to_quarantine(
        &mut self,
        signed: &SignedCorpusSubmission,
        now_ms: u64,
    ) -> Result<()> {
        signed.verify()?;
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "Submission room/genesis does not match journal policy"
        );
        let contributor = self
            .members
            .get(&c.contributor)
            .context("Unknown contributor key")?;
        ensure!(
            contributor.graduated && contributor.reputation > 0,
            "Contributor must be graduated with positive reputation"
        );
        ensure!(
            c.submitted_at_ms <= now_ms,
            "Submission timestamp cannot lie in the future"
        );
        if let Some(exp) = c.expires_at_ms {
            ensure!(now_ms < exp, "Cannot submit already-expired corpus item");
        }
        ensure!(
            !self.items.contains_key(&c.item_id) && !self.tombstoned_item_ids.contains(&c.item_id),
            "Duplicate or tombstoned corpus item_id refused"
        );
        ensure!(
            self.items.len() < MAX_CORPUS_ITEMS,
            "Corpus item table limit reached"
        );
        let utc_day = c.submitted_at_ms / MS_PER_UTC_DAY;
        let quota_key = daily_submission_key(&c.contributor, utc_day);
        let used_today = self.daily_submissions.get(&quota_key).copied().unwrap_or(0);
        ensure!(
            used_today < MAX_PROPOSALS_PER_USER_PER_DAY,
            "Daily proposal limit reached (max 2 proposals per user per UTC day)"
        );
        if self.daily_submissions.len() >= MAX_DAILY_QUOTA_ENTRIES
            && !self.daily_submissions.contains_key(&quota_key)
        {
            let keep_floor = utc_day.saturating_sub(2);
            self.daily_submissions.retain(|k, _| {
                k.rsplit_once(':')
                    .and_then(|(_, d)| d.parse::<u64>().ok())
                    .is_some_and(|d| d >= keep_floor)
            });
            ensure!(
                self.daily_submissions.len() < MAX_DAILY_QUOTA_ENTRIES,
                "Daily proposal quota table limit reached"
            );
        }

        let record = QuarantinedItemRecord {
            item_id: c.item_id.clone(),
            content_sha256: c.content_sha256.clone(),
            language: c.language.clone(),
            jurisdiction: c.jurisdiction.clone(),
            expires_at_ms: c.expires_at_ms,
            origin: c.origin.clone(),
            contributor: c.contributor.clone(),
            contributor_lineage_root: contributor.lineage_root.clone(),
            submitted_at_ms: c.submitted_at_ms,
            attached_file_digests: c.attached_file_digests.clone(),
            status: CorpusStatus::Quarantined,
            endorsements: BTreeMap::new(),
            activated_edition: None,
            invalidated_edition: None,
        };
        self.items.insert(c.item_id.clone(), record);
        self.daily_submissions.insert(quota_key, used_today + 1);
        Ok(())
    }

    /// Record a graduated member's P-256 endorsement (strictly excluding the contributor's
    /// invite lineage) and promote to Endorsed (advancing Chronos edition) once both
    /// reputation threshold AND disjoint-lineage quorum (`>= 3`) are satisfied.
    pub fn endorse(
        &mut self,
        signed: &SignedCorpusEndorsement,
        now_ms: u64,
    ) -> Result<EndorsementOutcome> {
        signed.verify()?;
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "Endorsement room/genesis does not match journal policy"
        );
        let member = self
            .members
            .get(&c.endorser)
            .context("Unknown endorser key")?
            .clone();
        ensure!(
            member.graduated && member.reputation > 0,
            "Endorser must be graduated with positive domain reputation"
        );

        let (new_total_u128, new_distinct_lineages, will_promote) = {
            let item = self
                .items
                .get(&c.item_id)
                .context("Unknown quarantined corpus item")?;
            ensure!(
                item.status == CorpusStatus::Quarantined,
                "Only quarantined items accept new endorsements"
            );
            ensure!(
                item.content_sha256 == c.content_sha256,
                "Endorsement content_sha256 does not match staged item"
            );
            ensure!(
                item.contributor != c.endorser,
                "Contributors cannot self-endorse their own corpus submission"
            );
            ensure!(
                member.lineage_root != item.contributor_lineage_root,
                "Endorser cannot share invite lineage with the corpus contributor"
            );
            ensure!(
                c.endorsed_at_ms >= item.submitted_at_ms && c.endorsed_at_ms <= now_ms,
                "Endorsement timestamp violates monotonicity against submission or current time"
            );
            if let Some(exp) = item.expires_at_ms {
                ensure!(
                    now_ms < exp && c.endorsed_at_ms < exp,
                    "Cannot endorse an expired corpus item"
                );
            }
            ensure!(
                !item.endorsements.contains_key(&c.endorser),
                "Duplicate endorsement from same peer refused"
            );
            ensure!(
                item.endorsements.len() < MAX_ENDORSERS_PER_ITEM,
                "Endorser count limit reached for item"
            );

            let total_u128 =
                item.total_endorsement_reputation_u128() + u128::from(member.reputation);
            let mut lineages: BTreeSet<&Digest> = item
                .endorsements
                .values()
                .map(|r| &r.lineage_root)
                .collect();
            lineages.insert(&member.lineage_root);
            let distinct = lineages.len();
            let promote = total_u128 >= u128::from(self.policy.endorsement_rep_threshold)
                && distinct >= self.policy.min_distinct_lineages;
            (total_u128, distinct, promote)
        };

        let next_edition = if will_promote {
            Some(
                self.chronos_edition
                    .checked_add(1)
                    .context("Chronos edition counter overflow")?,
            )
        } else {
            None
        };

        let item = self
            .items
            .get_mut(&c.item_id)
            .context("Unknown quarantined corpus item")?;
        item.endorsements.insert(
            c.endorser.clone(),
            EndorsementRecord {
                endorser: c.endorser.clone(),
                lineage_root: member.lineage_root,
                reputation_at_endorsement: member.reputation,
                endorsed_at_ms: c.endorsed_at_ms,
            },
        );
        if let Some(ed) = next_edition {
            self.chronos_edition = ed;
            item.status = CorpusStatus::Endorsed;
            item.activated_edition = Some(ed);
        }

        Ok(EndorsementOutcome {
            item_id: item.item_id.clone(),
            status: item.status,
            total_reputation: u64::try_from(new_total_u128).unwrap_or(u64::MAX),
            distinct_lineages: new_distinct_lineages,
            chronos_edition: self.chronos_edition,
        })
    }

    /// Hardened v2 small-room Axios governor-quorum promotion fallback (Audit H8 fix).
    /// Prevents permanent quarantine deadlock in 1-, 2-, and 3-founder invite-only rooms
    /// where fewer than `min_distinct_lineages` disjoint non-contributor lineages exist.
    /// Requires strictly distinct non-contributor governors >= `quorum_threshold`.
    pub fn promote_small_room_by_governor_quorum(
        &mut self,
        item_id: &str,
        approving_governors: &BTreeSet<PublicKey>,
        authorized_governors: &BTreeSet<PublicKey>,
        quorum_threshold: usize,
    ) -> Result<u64> {
        ensure!(
            quorum_threshold > 0 && quorum_threshold <= authorized_governors.len(),
            "Invalid governor quorum threshold for small-room corpus promotion"
        );
        let distinct_room_lineages: BTreeSet<&Digest> = self
            .members
            .values()
            .filter(|m| m.graduated && m.reputation > 0)
            .map(|m| &m.lineage_root)
            .collect();
        ensure!(
            distinct_room_lineages.len() <= self.policy.min_distinct_lineages,
            "Small-room governor fallback is only permitted when room has <= min_distinct_lineages lineages"
        );
        let item = self
            .items
            .get(item_id)
            .context("Unknown quarantined corpus item")?;
        ensure!(
            item.status == CorpusStatus::Quarantined,
            "Only quarantined items may be promoted"
        );
        let mut valid_approvals = 0usize;
        for gov in approving_governors {
            ensure!(
                authorized_governors.contains(gov),
                "Unauthorized governor in small-room promotion"
            );
            if gov != &item.contributor {
                valid_approvals += 1;
            }
        }
        ensure!(
            valid_approvals >= quorum_threshold,
            "Insufficient non-contributor governor approvals for small-room promotion"
        );
        let next_edition = self
            .chronos_edition
            .checked_add(1)
            .context("Chronos edition counter overflow")?;
        let item_mut = self
            .items
            .get_mut(item_id)
            .context("Unknown quarantined corpus item")?;
        self.chronos_edition = next_edition;
        item_mut.status = CorpusStatus::Endorsed;
        item_mut.activated_edition = Some(next_edition);
        Ok(next_edition)
    }

    /// Count how many proposals a given `lineage_root` has submitted on `utc_day`
    /// so rooms can enforce per-lineage daily flood caps (Audit H8 fix).
    pub fn lineage_submissions_on_day(&self, lineage_root: &Digest, utc_day: u64) -> usize {
        self.items
            .values()
            .filter(|rec| {
                &rec.contributor_lineage_root == lineage_root
                    && (rec.submitted_at_ms / MS_PER_UTC_DAY) == utc_day
            })
            .count()
    }

    /// Register a source-linked multilingual translation for an active, unexpired Endorsed passage.
    pub fn register_translation(
        &mut self,
        signed: &SignedTranslationLink,
        now_ms: u64,
    ) -> Result<()> {
        signed.verify()?;
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "Translation room/genesis does not match journal policy"
        );
        let translator = self
            .members
            .get(&c.translator)
            .context("Unknown translator key")?;
        ensure!(
            translator.graduated && translator.reputation > 0,
            "Translator must be graduated with positive reputation"
        );
        ensure!(
            self.translations.len() < MAX_TRANSLATIONS_TOTAL,
            "Translation table limit reached"
        );
        let source = self
            .items
            .get(&c.source_item_id)
            .context("Unknown source corpus item for translation")?;
        ensure!(
            source.status == CorpusStatus::Endorsed,
            "Translations may only link to currently endorsed corpus items"
        );
        ensure!(
            c.target_language != source.language,
            "Translation target_language must differ from source language"
        );
        ensure!(
            c.created_at_ms >= source.submitted_at_ms && c.created_at_ms <= now_ms,
            "Translation timestamp violates monotonicity against source submission or current time"
        );
        if let Some(exp) = source.expires_at_ms {
            ensure!(
                now_ms < exp && c.created_at_ms < exp,
                "Cannot register translation for an expired corpus item"
            );
        }
        ensure!(
            source.content_sha256 == c.source_content_sha256,
            "Translation source_content_sha256 mismatch"
        );
        ensure!(
            source.activated_edition == Some(c.source_edition),
            "Translation source_edition does not match current endorsed edition"
        );
        let key = translation_key(
            &c.source_item_id,
            &c.target_language,
            &c.translated_content_sha256,
        );
        ensure!(
            !self.translations.contains_key(&key),
            "Duplicate translation registration refused"
        );

        self.translations.insert(
            key,
            TranslationRecord {
                source_item_id: c.source_item_id.clone(),
                source_content_sha256: c.source_content_sha256.clone(),
                source_edition: c.source_edition,
                target_language: c.target_language.clone(),
                translated_content_sha256: c.translated_content_sha256.clone(),
                translator: c.translator.clone(),
                created_at_ms: c.created_at_ms,
                invalidated_at_edition: None,
            },
        );
        Ok(())
    }

    /// Prune expired and poison-deindexed corpus items (and their dependent translations),
    /// retaining compact tombstone IDs so pruned IDs cannot be re-submitted.
    pub fn prune_expired_and_deindexed(&mut self, now_ms: u64) -> Result<usize> {
        let to_prune: Vec<String> = self
            .items
            .iter()
            .filter_map(|(id, item)| {
                let expired = item.expires_at_ms.is_some_and(|exp| exp <= now_ms);
                if item.status == CorpusStatus::DeindexedPoison || expired {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        if to_prune.is_empty() {
            return Ok(0);
        }
        ensure!(
            self.tombstoned_item_ids
                .len()
                .checked_add(to_prune.len())
                .is_some_and(|n| n <= MAX_TOMBSTONED_ITEM_IDS),
            "Tombstoned corpus item ID table limit reached"
        );
        let pruned_set: BTreeSet<String> = to_prune.iter().cloned().collect();
        for id in &to_prune {
            self.items.remove(id);
            self.tombstoned_item_ids.insert(id.clone());
        }
        self.translations
            .retain(|_, tr| !pruned_set.contains(&tr.source_item_id));
        Ok(to_prune.len())
    }

    /// Return strictly active, non-expired Endorsed items visible to Kairos Peer Cache.
    /// Quarantined, expired, and de-indexed items are never returned.
    pub fn retrievable_peer_cache_items(&self, now_ms: u64) -> Vec<&QuarantinedItemRecord> {
        self.items
            .values()
            .filter(|item| {
                item.status == CorpusStatus::Endorsed
                    && item.expires_at_ms.is_none_or(|exp| exp > now_ms)
            })
            .collect()
    }

    /// Return strictly valid translations whose parent source passage remains Endorsed & unexpired.
    pub fn retrievable_translations(&self, now_ms: u64) -> Vec<&TranslationRecord> {
        self.translations
            .values()
            .filter(|tr| {
                tr.invalidated_at_edition.is_none()
                    && self.items.get(&tr.source_item_id).is_some_and(|src| {
                        src.status == CorpusStatus::Endorsed
                            && src.expires_at_ms.is_none_or(|exp| exp > now_ms)
                            && src.activated_edition == Some(tr.source_edition)
                    })
            })
            .collect()
    }

    /// Retroactively de-index poisoned corpus material via an authorized governor quorum:
    ///   1. Advances monotonic `chronos_edition`.
    ///   2. Retires the item AND every source-linked multilingual translation immediately.
    ///   3. Emits a `PeerCacheInvalidationTombstone` into the hash-chained ring buffer.
    ///   4. Slashes contributor and all endorsers in REPUTATION ONLY (`time_confiscated == 0`).
    pub fn deindex_poisoned(
        &mut self,
        signed: &SignedPoisonDeindex,
        authorized_governors: &BTreeSet<PublicKey>,
        quorum_threshold: usize,
    ) -> Result<DeindexOutcome> {
        signed.verify_quorum(authorized_governors, quorum_threshold)?;
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "De-index ruling room/genesis does not match journal policy"
        );

        let (contributor, endorsers): (PublicKey, Vec<PublicKey>) = {
            let item = self
                .items
                .get(&c.item_id)
                .context("Unknown corpus item in poison de-index ruling")?;
            ensure!(
                item.content_sha256 == c.content_sha256,
                "De-index content_sha256 mismatch"
            );
            ensure!(
                item.status != CorpusStatus::DeindexedPoison,
                "Corpus item is already de-indexed"
            );
            ensure!(
                c.decided_at_ms >= item.submitted_at_ms,
                "De-index decided_at_ms cannot precede item submitted_at_ms"
            );
            (
                item.contributor.clone(),
                item.endorsements.keys().cloned().collect(),
            )
        };

        let new_edition = self
            .chronos_edition
            .checked_add(1)
            .context("Chronos edition counter overflow")?;

        // Prepare tombstone, slash events, and hash-chain heads BEFORE mutating state.
        let invalidated_translation_digests: Vec<Digest> = self
            .translations
            .values()
            .filter(|tr| tr.source_item_id == c.item_id && tr.invalidated_at_edition.is_none())
            .map(|tr| tr.translated_content_sha256.clone())
            .collect();
        let tombstone = PeerCacheInvalidationTombstone {
            chronos_edition: new_edition,
            item_id: c.item_id.clone(),
            content_sha256: c.content_sha256.clone(),
            invalidated_translation_digests,
            reason: c.reason.clone(),
            decided_at_ms: c.decided_at_ms,
        };
        let new_inv_head = advance_invalidations_head(&self.invalidations_head_sha256, &tombstone)?;

        let mut slash_events = Vec::with_capacity(1 + endorsers.len());
        if let Some(profile) = self.members.get(&contributor) {
            let burned = profile.reputation.min(self.policy.contributor_poison_slash);
            slash_events.push(ReputationSlashEvent {
                chronos_edition: new_edition,
                peer: contributor.clone(),
                role: "contributor".into(),
                item_id: c.item_id.clone(),
                reputation_burned: burned,
                time_confiscated: 0,
            });
        }
        for endorser in &endorsers {
            if let Some(profile) = self.members.get(endorser) {
                let burned = profile.reputation.min(self.policy.endorser_poison_slash);
                slash_events.push(ReputationSlashEvent {
                    chronos_edition: new_edition,
                    peer: endorser.clone(),
                    role: "endorser".into(),
                    item_id: c.item_id.clone(),
                    reputation_burned: burned,
                    time_confiscated: 0,
                });
            }
        }
        let mut new_slash_head = self.slash_log_head_sha256.clone();
        for ev in &slash_events {
            new_slash_head = advance_slash_log_head(&new_slash_head, ev)?;
        }

        // Commit all mutations atomically.
        self.chronos_edition = new_edition;
        if let Some(item) = self.items.get_mut(&c.item_id) {
            item.status = CorpusStatus::DeindexedPoison;
            item.invalidated_edition = Some(new_edition);
        }
        for tr in self.translations.values_mut() {
            if tr.source_item_id == c.item_id && tr.invalidated_at_edition.is_none() {
                tr.invalidated_at_edition = Some(new_edition);
            }
        }
        if self.invalidations.len() >= MAX_LOG_ENTRIES {
            self.invalidations.pop_front();
        }
        self.invalidations.push_back(tombstone.clone());
        self.invalidations_head_sha256 = new_inv_head;

        for ev in &slash_events {
            if let Some(profile) = self.members.get_mut(&ev.peer) {
                profile.reputation = profile.reputation.saturating_sub(ev.reputation_burned);
            }
            if self.slash_log.len() >= MAX_LOG_ENTRIES {
                self.slash_log.pop_front();
            }
            self.slash_log.push_back(ev.clone());
        }
        self.slash_log_head_sha256 = new_slash_head;

        Ok(DeindexOutcome {
            tombstone,
            slash_events,
        })
    }

    /// Export a digest-bound snapshot for durable cold-reopen persistence.
    pub fn export_snapshot(&self) -> Result<SignedSnapshotEnvelope> {
        let snapshot = QuarantineSnapshot {
            version: VERSION,
            policy: self.policy.clone(),
            chronos_edition: self.chronos_edition,
            members: self.members.clone(),
            items: self.items.clone(),
            tombstoned_item_ids: self.tombstoned_item_ids.clone(),
            translations: self.translations.clone(),
            invalidations: self.invalidations.clone(),
            invalidations_head_sha256: self.invalidations_head_sha256.clone(),
            slash_log: self.slash_log.clone(),
            slash_log_head_sha256: self.slash_log_head_sha256.clone(),
            daily_submissions: self.daily_submissions.clone(),
        };
        let bytes = canonical_bounded_bytes(CORPUS_SNAPSHOT_DOMAIN, &snapshot, MAX_SNAPSHOT_BYTES)?;
        Ok(SignedSnapshotEnvelope {
            snapshot,
            snapshot_sha256: Digest::hash(bytes),
        })
    }

    fn validate_state(&self) -> Result<()> {
        self.policy.validate()?;
        ensure!(
            self.chronos_edition >= 1,
            "Snapshot chronos_edition must be >= 1"
        );
        ensure!(
            self.members.len() <= MAX_MEMBERS,
            "Snapshot member count exceeds MAX_MEMBERS"
        );
        ensure!(
            self.items.len() <= MAX_CORPUS_ITEMS,
            "Snapshot item count exceeds MAX_CORPUS_ITEMS"
        );
        ensure!(
            self.tombstoned_item_ids.len() <= MAX_TOMBSTONED_ITEM_IDS,
            "Snapshot tombstoned item ID count exceeds limit"
        );
        ensure!(
            self.translations.len() <= MAX_TRANSLATIONS_TOTAL,
            "Snapshot translation count exceeds MAX_TRANSLATIONS_TOTAL"
        );
        ensure!(
            self.invalidations.len() <= MAX_LOG_ENTRIES,
            "Snapshot invalidations ring buffer exceeds MAX_LOG_ENTRIES"
        );
        ensure!(
            self.slash_log.len() <= MAX_LOG_ENTRIES,
            "Snapshot slash_log ring buffer exceeds MAX_LOG_ENTRIES"
        );

        for (pk, m) in &self.members {
            ensure!(
                &m.public_key == pk,
                "Snapshot member map key does not match inner public_key"
            );
        }
        for tid in &self.tombstoned_item_ids {
            ensure!(
                crate::valid_id(tid),
                "Snapshot tombstoned_item_ids contains invalid item_id"
            );
            ensure!(
                !self.items.contains_key(tid),
                "Snapshot item cannot appear in both active items and tombstoned_item_ids"
            );
        }

        for (id, item) in &self.items {
            ensure!(
                &item.item_id == id && crate::valid_id(id),
                "Snapshot corpus item_id mismatch or invalid"
            );
            ensure!(
                valid_tag(&item.language, MAX_LANGUAGE_BYTES),
                "Snapshot item has invalid language tag"
            );
            if let Some(j) = &item.jurisdiction {
                ensure!(
                    valid_tag(j, MAX_JURISDICTION_BYTES),
                    "Snapshot item has invalid jurisdiction tag"
                );
            }
            if let Some(exp) = item.expires_at_ms {
                ensure!(
                    exp > item.submitted_at_ms,
                    "Snapshot item expires_at_ms must exceed submitted_at_ms"
                );
            }
            item.origin.validate()?;
            ensure!(
                item.attached_file_digests.len() <= MAX_FILES_PER_PROPOSAL,
                "Snapshot item exceeds maximum uploaded files per proposal (max 2)"
            );
            let mut seen_item_files = BTreeSet::new();
            for digest in &item.attached_file_digests {
                ensure!(
                    seen_item_files.insert(digest.as_str()),
                    "Snapshot item contains duplicate attached file digest"
                );
            }
            ensure!(
                item.endorsements.len() <= MAX_ENDORSERS_PER_ITEM,
                "Snapshot item endorsements exceed MAX_ENDORSERS_PER_ITEM"
            );
            for (epk, rec) in &item.endorsements {
                ensure!(
                    &rec.endorser == epk,
                    "Snapshot endorsement key does not match inner endorser"
                );
                ensure!(
                    epk != &item.contributor,
                    "Snapshot item contains illegal self-endorsement"
                );
                ensure!(
                    rec.lineage_root != item.contributor_lineage_root,
                    "Snapshot item contains same-lineage endorsement as contributor"
                );
                ensure!(
                    rec.reputation_at_endorsement > 0,
                    "Snapshot endorsement must carry positive reputation"
                );
                ensure!(
                    rec.endorsed_at_ms >= item.submitted_at_ms,
                    "Snapshot endorsement timestamp precedes submission"
                );
                if let Some(exp) = item.expires_at_ms {
                    ensure!(
                        rec.endorsed_at_ms < exp,
                        "Snapshot endorsement timestamp exceeds item expiry"
                    );
                }
            }
            match item.status {
                CorpusStatus::Quarantined => {
                    ensure!(
                        item.activated_edition.is_none() && item.invalidated_edition.is_none(),
                        "Snapshot quarantined item cannot carry activation or invalidation edition"
                    );
                }
                CorpusStatus::Endorsed => {
                    ensure!(
                        item.activated_edition
                            .is_some_and(|ed| ed >= 2 && ed <= self.chronos_edition)
                            && item.invalidated_edition.is_none(),
                        "Snapshot endorsed item has invalid edition metadata"
                    );
                    ensure!(
                        item.total_endorsement_reputation_u128()
                            >= u128::from(self.policy.endorsement_rep_threshold)
                            && item.distinct_lineage_count() >= self.policy.min_distinct_lineages,
                        "Snapshot endorsed item does not satisfy endorsement quorum thresholds"
                    );
                }
                CorpusStatus::DeindexedPoison => {
                    let inv_ed = item
                        .invalidated_edition
                        .context("Snapshot de-indexed item missing invalidated_edition")?;
                    ensure!(
                        inv_ed >= 2 && inv_ed <= self.chronos_edition,
                        "Snapshot de-indexed item has invalid invalidated_edition"
                    );
                    if let Some(act_ed) = item.activated_edition {
                        ensure!(
                            act_ed >= 2 && act_ed < inv_ed,
                            "Snapshot de-indexed item activated_edition must precede invalidated_edition"
                        );
                    }
                }
            }
        }

        for (key, tr) in &self.translations {
            let expected_key = translation_key(
                &tr.source_item_id,
                &tr.target_language,
                &tr.translated_content_sha256,
            );
            ensure!(
                key == &expected_key,
                "Snapshot translation map key does not match canonical composite key"
            );
            ensure!(
                crate::valid_id(&tr.source_item_id)
                    && valid_tag(&tr.target_language, MAX_LANGUAGE_BYTES),
                "Snapshot translation contains invalid source_item_id or target_language"
            );
            ensure!(
                tr.source_edition >= 2 && tr.source_edition <= self.chronos_edition,
                "Snapshot translation has invalid source_edition"
            );
            let src = self
                .items
                .get(&tr.source_item_id)
                .context("Snapshot translation references missing source item")?;
            ensure!(
                tr.target_language != src.language,
                "Snapshot translation target_language matches source language"
            );
            ensure!(
                tr.source_content_sha256 == src.content_sha256
                    && tr.created_at_ms >= src.submitted_at_ms,
                "Snapshot translation digest or timestamp inconsistent with source"
            );
            match src.status {
                CorpusStatus::Quarantined => {
                    anyhow::bail!("Snapshot translation attached to Quarantined item");
                }
                CorpusStatus::DeindexedPoison => {
                    ensure!(
                        tr.invalidated_at_edition.is_some(),
                        "Snapshot translation of DeindexedPoison item must be invalidated"
                    );
                }
                CorpusStatus::Endorsed => {}
            }
        }

        let mut prev_inv_ed: Option<u64> = None;
        for inv in &self.invalidations {
            ensure!(
                crate::valid_id(&inv.item_id)
                    && inv.chronos_edition >= 2
                    && inv.chronos_edition <= self.chronos_edition
                    && !inv.reason.trim().is_empty()
                    && inv.reason.len() <= MAX_REASON_BYTES
                    && !inv.reason.contains('\0'),
                "Snapshot invalidation entry failed validation"
            );
            if let Some(prev) = prev_inv_ed {
                ensure!(
                    inv.chronos_edition > prev,
                    "Snapshot invalidation editions must be strictly increasing"
                );
            }
            prev_inv_ed = Some(inv.chronos_edition);
        }
        if self.invalidations.is_empty() {
            ensure!(
                self.invalidations_head_sha256 == initial_invalidations_head(),
                "Snapshot empty invalidations head does not match genesis digest"
            );
        } else if self.invalidations.len() < MAX_LOG_ENTRIES {
            let mut head = initial_invalidations_head();
            for inv in &self.invalidations {
                head = advance_invalidations_head(&head, inv)?;
            }
            ensure!(
                head == self.invalidations_head_sha256,
                "Snapshot invalidations_head_sha256 chain verification failed"
            );
        }

        let mut prev_slash_ed: Option<u64> = None;
        for ev in &self.slash_log {
            ensure!(
                ev.time_confiscated == 0,
                "Snapshot slash_log violates reputation-only invariant (time_confiscated != 0)"
            );
            ensure!(
                crate::valid_id(&ev.item_id)
                    && ev.chronos_edition >= 2
                    && ev.chronos_edition <= self.chronos_edition
                    && (ev.role == "contributor" || ev.role == "endorser"),
                "Snapshot slash_log entry failed validation"
            );
            if let Some(prev) = prev_slash_ed {
                ensure!(
                    ev.chronos_edition >= prev,
                    "Snapshot slash_log editions must be non-decreasing"
                );
            }
            prev_slash_ed = Some(ev.chronos_edition);
        }
        if self.slash_log.is_empty() {
            ensure!(
                self.slash_log_head_sha256 == initial_slash_log_head(),
                "Snapshot empty slash_log head does not match genesis digest"
            );
        } else if self.slash_log.len() < MAX_LOG_ENTRIES {
            let mut head = initial_slash_log_head();
            for ev in &self.slash_log {
                head = advance_slash_log_head(&head, ev)?;
            }
            ensure!(
                head == self.slash_log_head_sha256,
                "Snapshot slash_log_head_sha256 chain verification failed"
            );
        }

        ensure!(
            self.daily_submissions.len() <= MAX_DAILY_QUOTA_ENTRIES,
            "Snapshot daily_submissions exceeds maximum table size"
        );
        for (quota_key, &count) in &self.daily_submissions {
            ensure!(
                (1..=MAX_PROPOSALS_PER_USER_PER_DAY).contains(&count),
                "Snapshot daily_submissions count outside 1..=2"
            );
            let Some((pk_str, day_str)) = quota_key.rsplit_once(':') else {
                anyhow::bail!("Snapshot daily_submissions key missing day separator");
            };
            ensure!(
                !pk_str.is_empty() && day_str.parse::<u64>().is_ok(),
                "Snapshot daily_submissions key has malformed contributor or day"
            );
        }

        Ok(())
    }

    /// Cold-reopen a snapshot while enforcing digest integrity, room/genesis binding,
    /// monotonic Chronos edition floor, and full internal invariant validation.
    pub fn restore_snapshot(
        envelope: &SignedSnapshotEnvelope,
        expected_snapshot_sha256: &Digest,
        expected_room: &str,
        expected_genesis_id: &Digest,
        local_edition_floor: u64,
    ) -> Result<Self> {
        ensure!(
            envelope.snapshot.version == VERSION,
            "Unsupported quarantine snapshot version"
        );
        envelope.snapshot.policy.validate()?;
        ensure!(
            envelope.snapshot.policy.room == expected_room
                && &envelope.snapshot.policy.genesis_id == expected_genesis_id,
            "Quarantine snapshot room/genesis mismatch"
        );
        let computed = Digest::hash(canonical_bounded_bytes(
            CORPUS_SNAPSHOT_DOMAIN,
            &envelope.snapshot,
            MAX_SNAPSHOT_BYTES,
        )?);
        ensure!(
            computed == envelope.snapshot_sha256 && computed == *expected_snapshot_sha256,
            "Quarantine snapshot SHA-256 digest mismatch"
        );
        ensure!(
            envelope.snapshot.chronos_edition >= local_edition_floor,
            "Chronos edition rollback refused on cold reopen"
        );
        let restored = Self {
            policy: envelope.snapshot.policy.clone(),
            chronos_edition: envelope.snapshot.chronos_edition,
            members: envelope.snapshot.members.clone(),
            items: envelope.snapshot.items.clone(),
            tombstoned_item_ids: envelope.snapshot.tombstoned_item_ids.clone(),
            translations: envelope.snapshot.translations.clone(),
            invalidations: envelope.snapshot.invalidations.clone(),
            invalidations_head_sha256: envelope.snapshot.invalidations_head_sha256.clone(),
            slash_log: envelope.snapshot.slash_log.clone(),
            slash_log_head_sha256: envelope.snapshot.slash_log_head_sha256.clone(),
            daily_submissions: envelope.snapshot.daily_submissions.clone(),
        };
        restored.validate_state()?;
        Ok(restored)
    }
}
