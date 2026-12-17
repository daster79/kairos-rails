//! Explicit segmented text archive SDK, distinct from KRS1 and local caches.
//!
//! Only the independently approved root, explicitly supplied descriptor pages
//! and selected chunks are authenticated. Declared whole-source hashes, totals
//! and origins are publisher-approved provenance, not recomputed corpus checks.
//! No downloader, filesystem access, joins or physical journal checks occur here.
use crate::{
    crypto, library,
    peer_governance::{Checkpoint, Digest, ReleaseRef},
};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

pub mod selection;
pub mod contract;

pub const FORMAT: &str = "kairos-segmented-text-1";
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_PAGE_BYTES: usize = 1024 * 1024;
pub const MAX_CHUNK_BYTES: usize = 256 * 1024;
pub const CHUNKS_PER_PAGE: u64 = 128;
pub const MAX_ARCHIVE_BYTES: u64 = 16 * (1u64 << 40);
pub const MAX_CHUNKS: u64 = 1u64 << 32;
pub const MAX_PROOF_DEPTH: usize = 25;
pub const ENVELOPE_OVERHEAD: usize = 32;
const MAGIC: &[u8; 4] = b"IQS1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveContext {
    pub room: String,
    pub genesis_id: Digest,
    /// Fresh publisher-chosen archive identity; it is not a release authority.
    pub archive_id: Digest,
}
impl ArchiveContext {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            crate::valid_id(&self.room),
            "Invalid segmented archive room"
        );
        Ok(())
    }
}

/// Retain this outside the downloaded archive. The existing KRS1 packer and
/// verifier cannot issue this format; a new-format encoder and explicit Axios
/// approval of these exact manifest/document digests are required.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchivePin {
    pub format: String,
    pub context: ArchiveContext,
    pub release: ReleaseRef,
}
impl ArchivePin {
    pub fn decode(bytes: &[u8], independently_retained_sha256: &Digest) -> Result<Self> {
        ensure!(
            bytes.len() <= 16 * 1024 && Digest::hash(bytes) == *independently_retained_sha256,
            "Segmented archive pin-file digest mismatch"
        );
        let shape: Value = serde_json::from_slice(bytes)?;
        ensure!(
            shape.is_object()
                && shape.get("context").is_some_and(Value::is_object)
                && shape.get("release").is_some_and(Value::is_object),
            "Archive pin requires objects"
        );
        let pin: Self = serde_json::from_slice(bytes)?;
        pin.validate()?;
        Ok(pin)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.format == FORMAT,
            "Unsupported segmented archive pin format"
        );
        self.context.validate()?;
        self.release.validate()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub context: ArchiveContext,
    pub source_count: u64,
    pub chunk_count: u64,
    pub page_count: u32,
    pub total_plaintext_bytes: u64,
    pub page_merkle_root: Digest,
}
impl Manifest {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.format == FORMAT,
            "Unsupported segmented archive manifest format"
        );
        self.context.validate()?;
        ensure!(
            (1..=MAX_CHUNKS).contains(&self.chunk_count)
                && (1..=self.chunk_count).contains(&self.source_count),
            "Invalid archive counts"
        );
        let pages = self
            .chunk_count
            .checked_add(CHUNKS_PER_PAGE - 1)
            .context("Archive page count overflow")?
            / CHUNKS_PER_PAGE;
        ensure!(
            u64::from(self.page_count) == pages,
            "Archive page count is not minimal"
        );
        ensure!(
            (self.chunk_count..=MAX_ARCHIVE_BYTES).contains(&self.total_plaintext_bytes)
                && self.total_plaintext_bytes
                    <= self
                        .chunk_count
                        .checked_mul(MAX_CHUNK_BYTES as u64)
                        .context("Archive byte capacity overflow")?,
            "Invalid archive declared byte total"
        );
        proof_depth(self.page_count)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub original: String,
    /// Declared by the approved page, not recomputed from selected chunks.
    pub declared_plaintext_sha256: Digest,
    pub declared_bytes: u64,
    pub declared_utf16: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkDescriptor {
    pub index: u64,
    pub source: Source,
    pub byte_start: u64,
    pub utf16_start: u64,
    pub plaintext_bytes: u32,
    pub plaintext_utf16: u32,
    pub plaintext_sha256: Digest,
    pub ciphertext_bytes: u32,
    pub ciphertext_sha256: Digest,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub format: String,
    pub archive_id: Digest,
    pub index: u32,
    pub chunks: Vec<ChunkDescriptor>,
}
impl Page {
    pub fn validate(&self, manifest: &Manifest) -> Result<()> {
        manifest.validate()?;
        ensure!(
            self.format == FORMAT
                && self.archive_id == manifest.context.archive_id
                && self.index < manifest.page_count,
            "Descriptor page scope mismatch"
        );
        let first = u64::from(self.index)
            .checked_mul(CHUNKS_PER_PAGE)
            .context("Page offset overflow")?;
        let expected = (manifest.chunk_count - first).min(CHUNKS_PER_PAGE) as usize;
        ensure!(
            self.chunks.len() == expected,
            "Descriptor page must contain its exact ordered chunk range"
        );
        let mut sources = std::collections::BTreeMap::<&str, &Source>::new();
        let mut page_bytes = 0u64;
        let mut source_ranges = std::collections::BTreeMap::<&str, Vec<(u64, u64)>>::new();
        for (position, chunk) in self.chunks.iter().enumerate() {
            ensure!(
                chunk.index
                    == first
                        .checked_add(position as u64)
                        .context("Chunk index overflow")?,
                "Duplicate or noncanonical chunk index"
            );
            library::relative(&chunk.source.original)?;
            ensure!(
                chunk.source.original.len() <= 4096
                    && !chunk.source.original.contains('\0')
                    && (1..=manifest.total_plaintext_bytes).contains(&chunk.source.declared_bytes)
                    && (1..=chunk.source.declared_bytes).contains(&chunk.source.declared_utf16)
                    && chunk.source.declared_bytes
                        <= chunk
                            .source
                            .declared_utf16
                            .checked_mul(3)
                            .context("Declared UTF-8 source bound overflow")?,
                "Invalid declared source provenance"
            );
            if let Some(previous) = sources.insert(&chunk.source.original, &chunk.source) {
                ensure!(
                    previous == &chunk.source,
                    "Inconsistent same-page source provenance"
                );
            }
            ensure!(
                (1..=MAX_CHUNK_BYTES as u32).contains(&chunk.plaintext_bytes)
                    && (1..=chunk.plaintext_bytes).contains(&chunk.plaintext_utf16)
                    && chunk.ciphertext_bytes
                        == chunk
                            .plaintext_bytes
                            .checked_add(ENVELOPE_OVERHEAD as u32)
                            .context("Chunk ciphertext length overflow")?,
                "Invalid bounded chunk lengths"
            );
            ensure!(
                chunk
                    .byte_start
                    .checked_add(u64::from(chunk.plaintext_bytes))
                    .context("Source byte range overflow")?
                    <= chunk.source.declared_bytes
                    && chunk
                        .utf16_start
                        .checked_add(u64::from(chunk.plaintext_utf16))
                        .context("Source UTF-16 range overflow")?
                        <= chunk.source.declared_utf16,
                "Chunk outside declared source range"
            );
            // For a UTF-8 prefix: UTF-16 units <= bytes <= 3 * UTF-16 units.
            ensure!(
                chunk.utf16_start <= chunk.byte_start
                    && chunk.byte_start
                        <= chunk
                            .utf16_start
                            .checked_mul(3)
                            .context("UTF-8 origin bound overflow")?,
                "Impossible declared UTF-8 source origin"
            );
            page_bytes = page_bytes
                .checked_add(u64::from(chunk.plaintext_bytes))
                .context("Page plaintext total overflow")?;
            ensure!(
                page_bytes <= manifest.total_plaintext_bytes,
                "Page exceeds archive declared byte total"
            );
            source_ranges
                .entry(&chunk.source.original)
                .or_default()
                .push((
                    chunk.byte_start,
                    chunk
                        .byte_start
                        .checked_add(u64::from(chunk.plaintext_bytes))
                        .context("Chunk range overflow")?,
                ));
        }
        for ranges in source_ranges.values_mut() {
            ranges.sort_unstable();
            ensure!(
                ranges.windows(2).all(|pair| pair[0].1 <= pair[1].0),
                "Overlapping same-page source chunks"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageProof {
    pub page_index: u32,
    /// Bottom-up siblings; direction comes only from the committed page index.
    pub siblings: Vec<Digest>,
}
fn proof_depth(page_count: u32) -> Result<usize> {
    ensure!(page_count > 0, "Empty archive page tree");
    let depth = (u32::BITS - (page_count - 1).leading_zeros()) as usize;
    ensure!(
        depth <= MAX_PROOF_DEPTH,
        "Archive proof depth exceeds limit"
    );
    Ok(depth)
}
fn tree_hash(
    domain: &str,
    context: &ArchiveContext,
    page_count: u32,
    level: usize,
    index: u32,
    left: &Digest,
    right: Option<&Digest>,
) -> Result<Digest> {
    Ok(Digest::hash(serde_json::to_vec(&(
        domain, FORMAT, context, page_count, level, index, left, right,
    ))?))
}
fn padding_hash(
    context: &ArchiveContext,
    page_count: u32,
    level: usize,
    index: u32,
) -> Result<Digest> {
    Ok(Digest::hash(serde_json::to_vec(&(
        "kairos-segmented-padding-1",
        FORMAT,
        context,
        page_count,
        level,
        index,
    ))?))
}
impl PageProof {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= 4096, "Archive page proof exceeds limit");
        let shape: Value = serde_json::from_slice(bytes)?;
        ensure!(shape.is_object(), "Archive page proof requires an object");
        Ok(serde_json::from_slice(bytes)?)
    }
    /// Format-builder helper, not authority. The result must equal the root in
    /// the independently pinned manifest when a page is consumed.
    pub fn root_for_encrypted_page(
        &self,
        context: &ArchiveContext,
        page_count: u32,
        encrypted: &[u8],
    ) -> Result<Digest> {
        context.validate()?;
        ensure!(
            (ENVELOPE_OVERHEAD..=MAX_PAGE_BYTES + ENVELOPE_OVERHEAD).contains(&encrypted.len()),
            "Descriptor page ciphertext exceeds limit"
        );
        let depth = proof_depth(page_count)?;
        ensure!(
            self.page_index < page_count && self.siblings.len() == depth,
            "Nonminimal or out-of-range page proof"
        );
        ensure!(
            self.siblings.iter().collect::<BTreeSet<_>>().len() == self.siblings.len(),
            "Duplicate page proof sibling"
        );
        let mut index = self.page_index;
        let mut hash = tree_hash(
            "kairos-segmented-page-leaf-1",
            context,
            page_count,
            0,
            index,
            &Digest::hash(encrypted),
            None,
        )?;
        for (level, sibling) in self.siblings.iter().enumerate() {
            let sibling_index = index ^ 1;
            let first = u64::from(sibling_index)
                .checked_shl(level as u32)
                .context("Proof subtree overflow")?;
            if first >= u64::from(page_count) {
                ensure!(
                    *sibling == padding_hash(context, page_count, level, sibling_index)?,
                    "Noncanonical archive padding proof"
                );
            }
            hash = if index & 1 == 0 {
                tree_hash(
                    "kairos-segmented-page-node-1",
                    context,
                    page_count,
                    level + 1,
                    index / 2,
                    &hash,
                    Some(sibling),
                )?
            } else {
                tree_hash(
                    "kairos-segmented-page-node-1",
                    context,
                    page_count,
                    level + 1,
                    index / 2,
                    sibling,
                    Some(&hash),
                )?
            };
            index /= 2;
        }
        Ok(hash)
    }
}

fn archive_key(root: &[u8], context: &ArchiveContext) -> Result<Zeroizing<[u8; 32]>> {
    context.validate()?;
    crypto::derive(
        root,
        &serde_json::to_vec(context)?,
        b"kairos-segmented-text-key-1",
    )
}
fn aad(context: &ArchiveContext, kind: &str) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(FORMAT, context, kind))?)
}
fn seal(
    root: &[u8],
    context: &ArchiveContext,
    kind: &str,
    plaintext: &[u8],
    max: usize,
) -> Result<Vec<u8>> {
    ensure!(plaintext.len() <= max, "Segmented plaintext exceeds limit");
    let key = archive_key(root, context)?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| anyhow!("Invalid archive key"))?;
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).expect("OS randomness unavailable");
    let encrypted = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &aad(context, kind)?,
            },
        )
        .map_err(|_| anyhow!("Segmented encryption failed"))?;
    let mut output = Vec::with_capacity(encrypted.len() + 16);
    output.extend_from_slice(MAGIC);
    output.extend_from_slice(&nonce);
    output.extend(encrypted);
    Ok(output)
}
fn open(
    root: &[u8],
    context: &ArchiveContext,
    kind: &str,
    encrypted: &[u8],
    max: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        (ENVELOPE_OVERHEAD..=max + ENVELOPE_OVERHEAD).contains(&encrypted.len())
            && &encrypted[..4] == MAGIC,
        "Unsupported or oversized segmented envelope; KRS1 is not this format"
    );
    let key = archive_key(root, context)?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| anyhow!("Invalid archive key"))?;
    let nonce = Nonce::from(<[u8; 12]>::try_from(&encrypted[4..16])?);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &encrypted[16..],
                aad: &aad(context, kind)?,
            },
        )
        .map_err(|_| anyhow!("Segmented content authentication failed"))?;
    ensure!(
        plaintext.len() <= max,
        "Segmented decoded plaintext exceeds limit"
    );
    Ok(Zeroizing::new(plaintext))
}

pub struct SealedManifest {
    pub encrypted: Vec<u8>,
    /// Supply this as the new-format ReleaseRef.approved_documents value.
    pub plaintext_sha256: Digest,
}
pub fn seal_manifest(root: &[u8], manifest: &Manifest) -> Result<SealedManifest> {
    manifest.validate()?;
    let plaintext = Zeroizing::new(serde_json::to_vec(manifest)?);
    Ok(SealedManifest {
        encrypted: seal(
            root,
            &manifest.context,
            "manifest",
            &plaintext,
            MAX_MANIFEST_BYTES,
        )?,
        plaintext_sha256: Digest::hash(&*plaintext),
    })
}
pub fn seal_page(root: &[u8], manifest: &Manifest, page: &Page) -> Result<Vec<u8>> {
    page.validate(manifest)?;
    let plaintext = Zeroizing::new(serde_json::to_vec(page)?);
    seal(
        root,
        &manifest.context,
        &format!("page:{}", page.index),
        &plaintext,
        MAX_PAGE_BYTES,
    )
}
pub fn seal_chunk(
    root: &[u8],
    context: &ArchiveContext,
    page_index: u32,
    chunk_index: u64,
    text: &str,
) -> Result<Vec<u8>> {
    ensure!(
        !text.is_empty()
            && chunk_index / CHUNKS_PER_PAGE == u64::from(page_index)
            && chunk_index < MAX_CHUNKS,
        "Invalid segmented chunk identity"
    );
    seal(
        root,
        context,
        &format!("chunk:{page_index}:{chunk_index}"),
        text.as_bytes(),
        MAX_CHUNK_BYTES,
    )
}

/// Captured root authority. Checking a supplied Checkpoint does not establish
/// physical retained-journal health; a Console must bracket any live operation.
pub struct Archive {
    pin: ArchivePin,
    manifest: Manifest,
    release_id: Digest,
}
pub struct VerifiedPage {
    manifest_sha256: Digest,
    release_id: Digest,
    encrypted_sha256: Digest,
    page: Page,
}
impl VerifiedPage {
    pub fn index(&self) -> u32 {
        self.page.index
    }
    pub fn descriptors(&self) -> &[ChunkDescriptor] {
        &self.page.chunks
    }
    pub fn encrypted_sha256(&self) -> &Digest {
        &self.encrypted_sha256
    }
}
impl Archive {
    pub fn open(encrypted_manifest: &[u8], root: &[u8], pin: &ArchivePin) -> Result<Self> {
        pin.validate()?;
        ensure!(
            encrypted_manifest.len() <= MAX_MANIFEST_BYTES + ENVELOPE_OVERHEAD
                && Digest::hash(encrypted_manifest) == pin.release.manifest_sha256,
            "Approved segmented manifest ciphertext mismatch"
        );
        let plaintext = open(
            root,
            &pin.context,
            "manifest",
            encrypted_manifest,
            MAX_MANIFEST_BYTES,
        )?;
        ensure!(
            Digest::hash(&*plaintext) == pin.release.approved_documents,
            "Approved segmented manifest plaintext mismatch"
        );
        let shape: Value = serde_json::from_slice(&plaintext)?;
        ensure!(
            shape.is_object() && shape.get("context").is_some_and(Value::is_object),
            "Segmented manifest requires objects"
        );
        let manifest: Manifest = serde_json::from_slice(&plaintext)?;
        manifest.validate()?;
        ensure!(
            manifest.context == pin.context,
            "Segmented manifest context mismatch"
        );
        Ok(Self {
            pin: pin.clone(),
            manifest,
            release_id: pin.release.id()?,
        })
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn pin(&self) -> &ArchivePin {
        &self.pin
    }
    pub fn release_id(&self) -> &Digest {
        &self.release_id
    }
    pub fn authorize_current(&self, checkpoint: &Checkpoint) -> Result<()> {
        ensure!(
            checkpoint.room() == self.pin.context.room
                && checkpoint.genesis_id() == &self.pin.context.genesis_id
                && checkpoint.release() == Some(&self.pin.release),
            "Segmented archive is not selected checkpoint authority"
        );
        Ok(())
    }
    pub fn verify_page(
        &self,
        root: &[u8],
        encrypted: &[u8],
        proof: &PageProof,
    ) -> Result<VerifiedPage> {
        ensure!(
            proof.root_for_encrypted_page(
                &self.pin.context,
                self.manifest.page_count,
                encrypted
            )? == self.manifest.page_merkle_root,
            "Descriptor page Merkle authentication failed"
        );
        let plaintext = open(
            root,
            &self.pin.context,
            &format!("page:{}", proof.page_index),
            encrypted,
            MAX_PAGE_BYTES,
        )?;
        let shape: Value = serde_json::from_slice(&plaintext)?;
        ensure!(
            shape.is_object() && shape.get("chunks").is_some_and(Value::is_array),
            "Descriptor page requires an object"
        );
        for chunk in shape["chunks"].as_array().context("Page chunks")? {
            ensure!(
                chunk.is_object() && chunk.get("source").is_some_and(Value::is_object),
                "Chunk descriptor requires objects"
            );
        }
        let page: Page = serde_json::from_slice(&plaintext)?;
        ensure!(
            page.index == proof.page_index,
            "Descriptor page index differs from proof"
        );
        page.validate(&self.manifest)?;
        Ok(VerifiedPage {
            manifest_sha256: self.pin.release.manifest_sha256.clone(),
            release_id: self.release_id.clone(),
            encrypted_sha256: Digest::hash(encrypted),
            page,
        })
    }
    pub fn verify_chunk(
        &self,
        root: &[u8],
        page: &VerifiedPage,
        chunk_index: u64,
        encrypted: &[u8],
    ) -> Result<Zeroizing<String>> {
        ensure!(
            page.manifest_sha256 == self.pin.release.manifest_sha256
                && page.release_id == self.release_id,
            "Descriptor page belongs to another pinned release"
        );
        let descriptor = page
            .page
            .chunks
            .iter()
            .find(|chunk| chunk.index == chunk_index)
            .context("Chunk absent from verified page")?;
        ensure!(
            encrypted.len() == descriptor.ciphertext_bytes as usize
                && Digest::hash(encrypted) == descriptor.ciphertext_sha256,
            "Selected chunk ciphertext mismatch"
        );
        let plaintext = open(
            root,
            &self.pin.context,
            &format!("chunk:{}:{chunk_index}", page.page.index),
            encrypted,
            MAX_CHUNK_BYTES,
        )?;
        let text = std::str::from_utf8(&plaintext)?;
        ensure!(
            text.len() == descriptor.plaintext_bytes as usize
                && text.encode_utf16().count() == descriptor.plaintext_utf16 as usize
                && Digest::hash(text) == descriptor.plaintext_sha256,
            "Selected chunk plaintext mismatch"
        );
        Ok(Zeroizing::new(text.to_owned()))
    }
}

#[cfg(test)]
pub(crate) mod tests;
