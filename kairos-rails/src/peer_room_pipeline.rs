//! Cross-room SHA-256 `InputRef` DAG pipelines for composable specialist intelligence.
//!
//! Instead of sharding a single transformer across high-latency consumer uplinks,
//! each specialist room runs a complete local model inside its sealed `memfd` room
//! sandbox and exchanges compact P-256-signed stage receipts whose `manifest_sha256`
//! and upstream `InputRef` digests cryptographically bind every downstream stage
//! to the exact pipeline manifest and verified upstream outputs. Supports both
//! linear chains and fan-in DAGs, enforces acyclicity via Kahn's topological sort,
//! and allows verifying a clean completed prefix (with true frontier `sink_outputs`)
//! for per-stage settlement when a later stage fails.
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
pub const MAX_MANIFEST_WIRE_BYTES: usize = 64 * 1024;
pub const MAX_TRANSCRIPT_BYTES: usize = 128 * 1024;
pub const MAX_PIPELINE_STAGES: usize = 16;
pub const MAX_UPSTREAM_DEPS_PER_STAGE: usize = 4;
pub const MAX_EXECUTORS_PER_STAGE: usize = 32;
pub const MAX_BOUNDARY_HASHES: usize = 64;
pub const INITIAL_INPUT_REF_KEY: &str = "__initial__";

pub const PIPELINE_MANIFEST_DOMAIN: &str = "kairos-room-pipeline-manifest-v1";
pub const PIPELINE_STAGE_DOMAIN: &str = "kairos-room-pipeline-stage-v1";
pub const PIPELINE_TRANSCRIPT_DOMAIN: &str = "kairos-room-pipeline-transcript-v1";

fn canonical_bounded_bytes<T: Serialize>(
    domain: &str,
    value: &T,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(
        raw.len() <= max_bytes,
        "Room pipeline object exceeds byte limit"
    );
    let mut out = Vec::with_capacity(domain.len() + 1 + raw.len());
    out.extend_from_slice(domain.as_bytes());
    out.push(0);
    out.extend_from_slice(&raw);
    Ok(out)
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
        "Room pipeline JSON payload exceeds byte limit"
    );
    reject_duplicate_json_keys(bytes)?;
    Ok(serde_json::from_slice(bytes)?)
}

pub fn parse_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    parse_bounded_json(bytes, MAX_WIRE_BYTES)
}

pub fn parse_bounded_manifest<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    parse_bounded_json(bytes, MAX_MANIFEST_WIRE_BYTES)
}

fn sign_domain_bounded<T: Serialize>(
    domain: &str,
    value: &T,
    max_bytes: usize,
    key: &SigningKey,
) -> Result<Signature> {
    let msg = canonical_bounded_bytes(domain, value, max_bytes)?;
    let sig: EcdsaSignature = key.sign(&msg);
    let normalized = sig.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(normalized.to_bytes()))
}

fn verify_domain_bounded<T: Serialize>(
    domain: &str,
    value: &T,
    max_bytes: usize,
    key: &PublicKey,
    signature: &Signature,
) -> Result<()> {
    let msg = canonical_bounded_bytes(domain, value, max_bytes)?;
    let vk = key.canonical_verifying_key()?;
    let sig = signature.canonical_ecdsa_signature()?;
    vk.verify(&msg, &sig)
        .context("Invalid P-256 signature on room pipeline object")
}

/// Declarative specification of one room stage inside a cross-room DAG pipeline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineStageSpec {
    pub stage_id: String,
    pub room: String,
    pub genesis_id: Digest,
    /// Upstream stage_ids whose verified output_sha256 become this stage's InputRefs.
    /// Empty for root stages consuming `initial_input_sha256`.
    pub depends_on: Vec<String>,
    /// Explicitly authorized executor public keys for this room stage.
    pub authorized_executors: BTreeSet<PublicKey>,
    /// When true, stage receipt must attach >= 1 deterministic boundary hash for spot-check audits.
    pub require_boundary_hashes: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineManifestClaims {
    pub version: u8,
    pub pipeline_id: String,
    pub initiator: PublicKey,
    pub initial_input_sha256: Digest,
    pub stages: Vec<PipelineStageSpec>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

impl PipelineManifestClaims {
    /// Canonical domain-separated SHA-256 digest binding every stage receipt to this exact manifest.
    pub fn manifest_sha256(&self) -> Result<Digest> {
        let bytes =
            canonical_bounded_bytes(PIPELINE_MANIFEST_DOMAIN, self, MAX_MANIFEST_WIRE_BYTES)?;
        Ok(Digest::hash(bytes))
    }

    /// Validate bounds and prove strict DAG acyclicity via Kahn's topological sort,
    /// returning deterministic topological stage order.
    pub fn validate_and_toposort(&self) -> Result<Vec<String>> {
        ensure!(
            self.version == VERSION,
            "Unsupported pipeline manifest version"
        );
        ensure!(crate::valid_id(&self.pipeline_id), "Invalid pipeline_id");
        ensure!(
            self.expires_at_ms > self.created_at_ms,
            "Pipeline expires_at_ms must exceed created_at_ms"
        );
        ensure!(
            (1..=MAX_PIPELINE_STAGES).contains(&self.stages.len()),
            "Pipeline must contain between 1 and 16 stages"
        );

        let mut stage_index: BTreeMap<&str, &PipelineStageSpec> = BTreeMap::new();
        for st in &self.stages {
            ensure!(
                crate::valid_id(&st.stage_id),
                "Invalid pipeline stage_id: {}",
                st.stage_id
            );
            ensure!(
                st.stage_id != INITIAL_INPUT_REF_KEY,
                "stage_id must not use reserved __initial__ sentinel"
            );
            ensure!(crate::valid_id(&st.room), "Invalid stage room");
            ensure!(
                (1..=MAX_EXECUTORS_PER_STAGE).contains(&st.authorized_executors.len()),
                "Each stage must declare 1..=32 authorized executors"
            );
            ensure!(
                st.depends_on.len() <= MAX_UPSTREAM_DEPS_PER_STAGE,
                "Stage exceeds maximum upstream dependency fan-in (4)"
            );
            ensure!(
                stage_index.insert(st.stage_id.as_str(), st).is_none(),
                "Duplicate stage_id refused in pipeline manifest"
            );
        }

        // Build adjacency and in-degree map for deterministic Kahn's topological sort.
        let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
        let mut outgoing: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for st in &self.stages {
            indegree.insert(st.stage_id.as_str(), 0);
            outgoing.insert(st.stage_id.as_str(), Vec::new());
        }
        for st in &self.stages {
            let mut seen_deps = BTreeSet::new();
            for dep in &st.depends_on {
                ensure!(
                    dep.as_str() != st.stage_id.as_str(),
                    "Self-loop refused in pipeline stage {}",
                    st.stage_id
                );
                ensure!(
                    stage_index.contains_key(dep.as_str()),
                    "Stage {} depends on unknown upstream stage {}",
                    st.stage_id,
                    dep
                );
                ensure!(
                    seen_deps.insert(dep.as_str()),
                    "Duplicate upstream dependency refused in stage {}",
                    st.stage_id
                );
                if let Some(children) = outgoing.get_mut(dep.as_str()) {
                    children.push(st.stage_id.as_str());
                }
                if let Some(deg) = indegree.get_mut(st.stage_id.as_str()) {
                    *deg += 1;
                }
            }
        }

        let mut ready: VecDeque<&str> = indegree
            .iter()
            .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
            .collect();
        ensure!(
            !ready.is_empty(),
            "Pipeline graph has no root stage (cycle detected)"
        );

        let mut order: Vec<String> = Vec::with_capacity(self.stages.len());
        while let Some(curr) = ready.pop_front() {
            order.push(curr.to_string());
            if let Some(children) = outgoing.get(curr) {
                let mut next_ready = Vec::new();
                for &child in children {
                    if let Some(deg) = indegree.get_mut(child) {
                        *deg -= 1;
                        if *deg == 0 {
                            next_ready.push(child);
                        }
                    }
                }
                next_ready.sort_unstable();
                for c in next_ready {
                    ready.push_back(c);
                }
            }
        }

        ensure!(
            order.len() == self.stages.len(),
            "Cycle detected in cross-room pipeline DAG"
        );
        Ok(order)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPipelineManifest {
    pub claims: PipelineManifestClaims,
    pub signature: Signature,
}

impl SignedPipelineManifest {
    pub fn manifest_sha256(&self) -> Result<Digest> {
        self.claims.manifest_sha256()
    }

    pub fn sign(claims: PipelineManifestClaims, key: &SigningKey) -> Result<Self> {
        claims.validate_and_toposort()?;
        ensure!(
            claims.initiator == PublicKey::from_signing_key(key),
            "Signing key does not match claims.initiator"
        );
        let signature = sign_domain_bounded(
            PIPELINE_MANIFEST_DOMAIN,
            &claims,
            MAX_MANIFEST_WIRE_BYTES,
            key,
        )?;
        Ok(Self { claims, signature })
    }

    pub fn verify(&self) -> Result<Vec<String>> {
        let order = self.claims.validate_and_toposort()?;
        verify_domain_bounded(
            PIPELINE_MANIFEST_DOMAIN,
            &self.claims,
            MAX_MANIFEST_WIRE_BYTES,
            &self.claims.initiator,
            &self.signature,
        )?;
        Ok(order)
    }
}

/// Signed per-room stage execution receipt binding exact manifest hash and upstream
/// InputRef digests to output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageReceiptClaims {
    pub version: u8,
    pub pipeline_id: String,
    /// Canonical SHA-256 digest of `PipelineManifestClaims`, preventing cross-manifest replay.
    pub manifest_sha256: Digest,
    pub stage_id: String,
    pub room: String,
    pub genesis_id: Digest,
    /// Exact InputRef bindings: `{"__initial__": initial_input_sha256}` for root stages,
    /// or `{dep_stage_id: upstream_output_sha256}` for downstream stages.
    pub upstream_input_refs: BTreeMap<String, Digest>,
    pub output_sha256: Digest,
    pub boundary_hashes: Vec<Digest>,
    pub executor: PublicKey,
    pub completed_at_ms: u64,
}

impl StageReceiptClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "Unsupported stage receipt version");
        ensure!(crate::valid_id(&self.pipeline_id), "Invalid pipeline_id");
        ensure!(crate::valid_id(&self.stage_id), "Invalid stage_id");
        ensure!(
            self.stage_id != INITIAL_INPUT_REF_KEY,
            "stage_id must not use reserved __initial__ sentinel"
        );
        ensure!(crate::valid_id(&self.room), "Invalid stage room");
        ensure!(
            !self.upstream_input_refs.is_empty()
                && self.upstream_input_refs.len() <= MAX_UPSTREAM_DEPS_PER_STAGE,
            "Stage receipt must declare 1..=4 upstream InputRefs"
        );
        if self.upstream_input_refs.contains_key(INITIAL_INPUT_REF_KEY) {
            ensure!(
                self.upstream_input_refs.len() == 1,
                "Root stage InputRefs must not mix __initial__ with stage dependencies"
            );
        } else {
            for dep_key in self.upstream_input_refs.keys() {
                ensure!(
                    crate::valid_id(dep_key) && dep_key != INITIAL_INPUT_REF_KEY,
                    "Invalid upstream InputRef key: {}",
                    dep_key
                );
            }
        }
        ensure!(
            self.boundary_hashes.len() <= MAX_BOUNDARY_HASHES,
            "Stage receipt exceeds boundary hash limit"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStageReceipt {
    pub claims: StageReceiptClaims,
    pub signature: Signature,
}

impl SignedStageReceipt {
    pub fn sign(claims: StageReceiptClaims, key: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.executor == PublicKey::from_signing_key(key),
            "Signing key does not match claims.executor"
        );
        let signature = sign_domain_bounded(PIPELINE_STAGE_DOMAIN, &claims, MAX_WIRE_BYTES, key)?;
        Ok(Self { claims, signature })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain_bounded(
            PIPELINE_STAGE_DOMAIN,
            &self.claims,
            MAX_WIRE_BYTES,
            &self.claims.executor,
            &self.signature,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedStageSummary {
    pub stage_id: String,
    pub room: String,
    pub genesis_id: Digest,
    pub executor: PublicKey,
    pub output_sha256: Digest,
    pub boundary_hashes: Vec<Digest>,
    pub boundary_hash_count: usize,
    pub completed_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedPipelineOutcome {
    pub pipeline_id: String,
    pub manifest_sha256: Digest,
    pub complete: bool,
    pub topological_order: Vec<String>,
    pub verified_stages: Vec<VerifiedStageSummary>,
    pub sink_outputs: BTreeMap<String, Digest>,
    pub transcript_sha256: Digest,
}

fn verify_one_stage(
    manifest: &PipelineManifestClaims,
    expected_manifest_sha256: &Digest,
    spec: &PipelineStageSpec,
    receipt: &SignedStageReceipt,
    verified_outputs: &BTreeMap<String, Digest>,
    now_ms: u64,
) -> Result<VerifiedStageSummary> {
    receipt.verify()?;
    let rc = &receipt.claims;
    ensure!(
        rc.pipeline_id == manifest.pipeline_id
            && &rc.manifest_sha256 == expected_manifest_sha256
            && rc.stage_id == spec.stage_id
            && rc.room == spec.room
            && rc.genesis_id == spec.genesis_id,
        "Stage receipt metadata or manifest_sha256 mismatch for stage {}",
        spec.stage_id
    );
    ensure!(
        spec.authorized_executors.contains(&rc.executor),
        "Unauthorized executor in stage {}",
        spec.stage_id
    );
    ensure!(
        rc.completed_at_ms >= manifest.created_at_ms
            && rc.completed_at_ms <= now_ms
            && rc.completed_at_ms <= manifest.expires_at_ms,
        "Stage {} completion timestamp falls outside active pipeline window",
        spec.stage_id
    );
    if spec.require_boundary_hashes {
        ensure!(
            !rc.boundary_hashes.is_empty(),
            "Stage {} requires deterministic boundary hashes for spot-check verification",
            spec.stage_id
        );
    }

    // Verify exact InputRef digest bindings against manifest root or verified upstream stages.
    let mut expected_refs: BTreeMap<String, Digest> = BTreeMap::new();
    if spec.depends_on.is_empty() {
        expected_refs.insert(
            INITIAL_INPUT_REF_KEY.to_string(),
            manifest.initial_input_sha256.clone(),
        );
    } else {
        for dep in &spec.depends_on {
            let up_out = verified_outputs.get(dep).with_context(|| {
                format!(
                    "Missing verified upstream stage {} required by {}",
                    dep, spec.stage_id
                )
            })?;
            expected_refs.insert(dep.clone(), up_out.clone());
        }
    }
    ensure!(
        rc.upstream_input_refs == expected_refs,
        "Stage {} InputRef digest mismatch against upstream outputs",
        spec.stage_id
    );

    Ok(VerifiedStageSummary {
        stage_id: spec.stage_id.clone(),
        room: spec.room.clone(),
        genesis_id: spec.genesis_id.clone(),
        executor: rc.executor.clone(),
        output_sha256: rc.output_sha256.clone(),
        boundary_hash_count: rc.boundary_hashes.len(),
        boundary_hashes: rc.boundary_hashes.clone(),
        completed_at_ms: rc.completed_at_ms,
    })
}

fn compute_frontier_sink_outputs(
    spec_map: &BTreeMap<&str, &PipelineStageSpec>,
    verified_outputs: &BTreeMap<String, Digest>,
) -> BTreeMap<String, Digest> {
    let mut depended_by_verified: BTreeSet<&str> = BTreeSet::new();
    for stage_id in verified_outputs.keys() {
        if let Some(spec) = spec_map.get(stage_id.as_str()) {
            for dep in &spec.depends_on {
                depended_by_verified.insert(dep.as_str());
            }
        }
    }
    let mut sink_outputs = BTreeMap::new();
    for (stage_id, out) in verified_outputs {
        if !depended_by_verified.contains(stage_id.as_str()) {
            sink_outputs.insert(stage_id.clone(), out.clone());
        }
    }
    sink_outputs
}

/// Verify a complete cross-room DAG pipeline end-to-end across all declared stages.
pub fn verify_pipeline_execution(
    manifest: &SignedPipelineManifest,
    receipts: &[SignedStageReceipt],
    now_ms: u64,
) -> Result<VerifiedPipelineOutcome> {
    let order = manifest.verify()?;
    ensure!(
        now_ms >= manifest.claims.created_at_ms,
        "Pipeline manifest is not yet active"
    );
    ensure!(
        now_ms <= manifest.claims.expires_at_ms,
        "Pipeline manifest expired"
    );
    ensure!(
        receipts.len() == manifest.claims.stages.len(),
        "Expected one receipt per declared pipeline stage"
    );
    let manifest_sha256 = manifest.manifest_sha256()?;

    let spec_map: BTreeMap<&str, &PipelineStageSpec> = manifest
        .claims
        .stages
        .iter()
        .map(|s| (s.stage_id.as_str(), s))
        .collect();
    let mut receipt_map: BTreeMap<&str, &SignedStageReceipt> = BTreeMap::new();
    for r in receipts {
        ensure!(
            receipt_map.insert(r.claims.stage_id.as_str(), r).is_none(),
            "Duplicate stage receipt refused for stage {}",
            r.claims.stage_id
        );
    }

    let mut verified_outputs: BTreeMap<String, Digest> = BTreeMap::new();
    let mut verified_stages: Vec<VerifiedStageSummary> = Vec::with_capacity(order.len());
    for stage_id in &order {
        let spec = spec_map
            .get(stage_id.as_str())
            .context("Missing stage spec")?;
        let receipt = receipt_map
            .get(stage_id.as_str())
            .with_context(|| format!("Missing stage receipt for {}", stage_id))?;
        let summary = verify_one_stage(
            &manifest.claims,
            &manifest_sha256,
            spec,
            receipt,
            &verified_outputs,
            now_ms,
        )?;
        verified_outputs.insert(stage_id.clone(), summary.output_sha256.clone());
        verified_stages.push(summary);
    }

    let sink_outputs = compute_frontier_sink_outputs(&spec_map, &verified_outputs);
    let complete = true;
    let transcript_sha256 = Digest::hash(canonical_bounded_bytes(
        PIPELINE_TRANSCRIPT_DOMAIN,
        &(&manifest_sha256, complete, &verified_stages),
        MAX_TRANSCRIPT_BYTES,
    )?);

    Ok(VerifiedPipelineOutcome {
        pipeline_id: manifest.claims.pipeline_id.clone(),
        manifest_sha256,
        complete,
        topological_order: order,
        verified_stages,
        sink_outputs,
        transcript_sha256,
    })
}

/// Verify a partial topological prefix of receipts for per-stage settlement when
/// a downstream room fails or times out (refuses orphan downstream receipts whose
/// upstream dependencies are missing, and returns only true frontier `sink_outputs`).
pub fn verify_partial_prefix(
    manifest: &SignedPipelineManifest,
    receipts: &[SignedStageReceipt],
    now_ms: u64,
) -> Result<VerifiedPipelineOutcome> {
    let order = manifest.verify()?;
    ensure!(
        now_ms >= manifest.claims.created_at_ms,
        "Pipeline manifest is not yet active"
    );
    ensure!(
        now_ms <= manifest.claims.expires_at_ms,
        "Pipeline manifest expired"
    );
    ensure!(
        !receipts.is_empty() && receipts.len() <= manifest.claims.stages.len(),
        "Partial prefix must supply 1..=stage_count receipts"
    );
    let manifest_sha256 = manifest.manifest_sha256()?;

    let spec_map: BTreeMap<&str, &PipelineStageSpec> = manifest
        .claims
        .stages
        .iter()
        .map(|s| (s.stage_id.as_str(), s))
        .collect();
    let mut receipt_map: BTreeMap<&str, &SignedStageReceipt> = BTreeMap::new();
    for r in receipts {
        ensure!(
            spec_map.contains_key(r.claims.stage_id.as_str()),
            "Unknown stage_id {} in partial prefix receipts",
            r.claims.stage_id
        );
        ensure!(
            receipt_map.insert(r.claims.stage_id.as_str(), r).is_none(),
            "Duplicate stage receipt refused for stage {}",
            r.claims.stage_id
        );
    }

    let mut verified_outputs: BTreeMap<String, Digest> = BTreeMap::new();
    let mut verified_stages: Vec<VerifiedStageSummary> = Vec::with_capacity(receipts.len());
    for stage_id in &order {
        if let Some(&receipt) = receipt_map.get(stage_id.as_str()) {
            let spec = spec_map
                .get(stage_id.as_str())
                .context("Missing stage spec")?;
            let summary = verify_one_stage(
                &manifest.claims,
                &manifest_sha256,
                spec,
                receipt,
                &verified_outputs,
                now_ms,
            )?;
            verified_outputs.insert(stage_id.clone(), summary.output_sha256.clone());
            verified_stages.push(summary);
        }
    }

    let complete = verified_stages.len() == manifest.claims.stages.len();
    let sink_outputs = compute_frontier_sink_outputs(&spec_map, &verified_outputs);
    let transcript_sha256 = Digest::hash(canonical_bounded_bytes(
        PIPELINE_TRANSCRIPT_DOMAIN,
        &(&manifest_sha256, complete, &verified_stages),
        MAX_TRANSCRIPT_BYTES,
    )?);

    Ok(VerifiedPipelineOutcome {
        pipeline_id: manifest.claims.pipeline_id.clone(),
        manifest_sha256,
        complete,
        topological_order: order,
        verified_stages,
        sink_outputs,
        transcript_sha256,
    })
}
