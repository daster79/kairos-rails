//! Small, explicit selections of authenticated segments. No full archive scan,
//! downloader or physical journal observation is hidden in this SDK adapter.
use super::*;
use crate::search;
use std::collections::BTreeMap;

pub const MAX_SELECTED_CHUNKS: usize = 32;
pub const MAX_SELECTED_TEXT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SELECTED_CIPHERTEXT_BYTES: u64 =
    (MAX_CHUNK_BYTES as u64 + ENVELOPE_OVERHEAD as u64) * MAX_SELECTED_CHUNKS as u64;
pub const SEARCH_PAGE_SIZE: usize = 12;
pub const MAX_PASSAGES_PER_CHUNK: usize = 625;
const CURSOR_FORMAT: &str = "kairos-segmented-search-cursor-1";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkChoice {
    pub page_index: u32,
    pub chunk_index: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    /// Budget for selected chunk ciphertext only. Descriptor pages are bounded
    /// and authenticated separately before they enter this adapter.
    pub max_ciphertext_bytes: u64,
    pub chunks: Vec<ChunkChoice>,
}
impl Selection {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= 16 * 1024, "Segment selection exceeds limit");
        let shape: Value = serde_json::from_slice(bytes)?;
        ensure!(
            shape.is_object()
                && shape.get("chunks").is_some_and(Value::is_array)
                && shape["chunks"]
                    .as_array()
                    .context("Selected chunks")?
                    .iter()
                    .all(Value::is_object),
            "Segment selection requires named objects"
        );
        let selected: Self = serde_json::from_slice(bytes)?;
        selected.validate()?;
        Ok(selected)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_SELECTED_CHUNKS).contains(&self.chunks.len())
                && (ENVELOPE_OVERHEAD as u64 + 1..=MAX_SELECTED_CIPHERTEXT_BYTES)
                    .contains(&self.max_ciphertext_bytes),
            "Select 1–32 bounded chunks with an explicit ciphertext budget"
        );
        let mut indices = BTreeSet::new();
        for choice in &self.chunks {
            ensure!(
                choice.chunk_index < MAX_CHUNKS
                    && choice.chunk_index / CHUNKS_PER_PAGE == u64::from(choice.page_index)
                    && indices.insert(choice.chunk_index),
                "Duplicate or inconsistent selected chunk identity"
            );
        }
        Ok(())
    }
}
pub struct ChunkInput<'a> {
    pub chunk_index: u64,
    pub encrypted: &'a [u8],
}
pub struct PageInput<'a> {
    pub encrypted: &'a [u8],
    pub proof: &'a PageProof,
}
/// Captured bounded bytes only. A bare SDK calculation reports no physical
/// journal health; use the actual Console wrapper for a current-room result.
pub struct SearchRequest<'a> {
    pub pin: &'a ArchivePin,
    pub root: &'a [u8],
    pub encrypted_manifest: &'a [u8],
    pub pages: &'a [PageInput<'a>],
    pub selection: &'a Selection,
    pub chunks: &'a [ChunkInput<'a>],
    pub query: &'a str,
    pub cursor: Option<&'a SearchCursor>,
}
impl SearchRequest<'_> {
    pub fn calculate(&self) -> Result<SearchPage> {
        self.selection.validate()?;
        ensure!(
            self.query.len() <= 800
                && !self.query.trim().is_empty()
                && search::utf16_len(self.query) <= 200,
            "Use a bounded segment query"
        );
        let required_pages: BTreeSet<_> = self
            .selection
            .chunks
            .iter()
            .map(|choice| choice.page_index)
            .collect();
        let required_chunks: BTreeSet<_> = self
            .selection
            .chunks
            .iter()
            .map(|choice| choice.chunk_index)
            .collect();
        ensure!(
            self.pages.len() == required_pages.len()
                && self.chunks.len() == required_chunks.len()
                && self
                    .pages
                    .iter()
                    .map(|page| page.proof.page_index)
                    .collect::<BTreeSet<_>>()
                    == required_pages
                && self
                    .chunks
                    .iter()
                    .map(|chunk| chunk.chunk_index)
                    .collect::<BTreeSet<_>>()
                    == required_chunks,
            "Request must contain exactly the selected pages and chunks"
        );
        ensure!(
            self.encrypted_manifest.len() <= MAX_MANIFEST_BYTES + ENVELOPE_OVERHEAD,
            "Selected manifest exceeds byte limit"
        );
        for page in self.pages {
            ensure!(
                page.encrypted.len() <= MAX_PAGE_BYTES + ENVELOPE_OVERHEAD
                    && page.proof.siblings.len() <= MAX_PROOF_DEPTH,
                "Selected page or proof exceeds byte limit"
            );
        }
        let mut actual_ciphertext_bytes = 0u64;
        for chunk in self.chunks {
            ensure!(
                chunk.encrypted.len() <= MAX_CHUNK_BYTES + ENVELOPE_OVERHEAD,
                "Selected chunk ciphertext exceeds byte limit"
            );
            actual_ciphertext_bytes = actual_ciphertext_bytes
                .checked_add(chunk.encrypted.len() as u64)
                .context("Selected actual ciphertext total overflow")?;
        }
        ensure!(
            actual_ciphertext_bytes <= self.selection.max_ciphertext_bytes,
            "Actual selected ciphertext exceeds explicit I/O budget"
        );
        let archive = Archive::open(self.encrypted_manifest, self.root, self.pin)?;
        let pages = self
            .pages
            .iter()
            .map(|page| archive.verify_page(self.root, page.encrypted, page.proof))
            .collect::<Result<Vec<_>>>()?;
        SelectedIndex::load(&archive, self.root, self.selection, &pages, self.chunks)?
            .search(self.query, self.cursor)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchCursor {
    format: String,
    scope_sha256: Digest,
    offset: usize,
}
impl SearchCursor {
    /// Navigation only. It supplies neither a key nor any journal authority.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= 4096, "Segment search cursor exceeds limit");
        let shape: Value = serde_json::from_slice(bytes)?;
        ensure!(shape.is_object(), "Segment cursor requires an object");
        Ok(serde_json::from_slice(bytes)?)
    }
}
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CitedHit {
    #[serde(flatten)]
    pub hit: search::Hit,
    pub room: String,
    pub genesis_id: Digest,
    pub release_id: Digest,
    pub manifest_sha256: Digest,
    pub descriptor_page_sha256: Digest,
    pub chunk_index: u64,
    pub chunk_ciphertext_sha256: Digest,
    pub chunk_plaintext_sha256: Digest,
    pub declared_source_plaintext_sha256: Digest,
    pub byte_start: u64,
    pub byte_end: u64,
    pub utf16_start: u64,
    pub utf16_end: u64,
    pub origin_scope: &'static str,
    pub whole_source_verified: bool,
}
#[derive(Serialize)]
pub struct SearchPage {
    pub hits: Vec<CitedHit>,
    pub next_cursor: Option<SearchCursor>,
    pub total_candidates: usize,
    pub offset: usize,
    pub candidate_limit_per_chunk: usize,
    pub selected_chunks: Vec<ChunkChoice>,
    pub unselected_chunks_searched: bool,
    pub data_scope: &'static str,
    pub physical_journal_health_checked: bool,
}
struct IndexedChunk {
    descriptor: ChunkDescriptor,
    page_sha256: Digest,
    index: search::Index,
}
pub struct SelectedIndex {
    pin: ArchivePin,
    release_id: Digest,
    selection_sha256: Digest,
    choices: Vec<ChunkChoice>,
    chunks: Vec<IndexedChunk>,
    authenticated_ciphertext_bytes: u64,
    retained_text_bytes: usize,
}
impl SelectedIndex {
    /// All input identities, lengths, source consistency and budgets resolve
    /// before decryption. One bounded AEAD chunk is opened at a time. No
    /// partially loaded index escapes if any selected chunk fails.
    pub fn load(
        archive: &Archive,
        root: &[u8],
        selection: &Selection,
        pages: &[VerifiedPage],
        ciphertexts: &[ChunkInput<'_>],
    ) -> Result<Self> {
        selection.validate()?;
        let required_pages: BTreeSet<_> = selection
            .chunks
            .iter()
            .map(|choice| choice.page_index)
            .collect();
        ensure!(
            pages.len() == required_pages.len() && ciphertexts.len() == selection.chunks.len(),
            "Supply exactly the explicitly selected pages and chunks"
        );
        let mut page_by_index = BTreeMap::new();
        for page in pages {
            ensure!(
                required_pages.contains(&page.index())
                    && page_by_index.insert(page.index(), page).is_none()
                    && page.manifest_sha256 == archive.pin.release.manifest_sha256
                    && page.release_id == archive.release_id,
                "Duplicate, extra or differently pinned descriptor page"
            );
        }
        let mut input_by_index = BTreeMap::new();
        for input in ciphertexts {
            ensure!(
                input_by_index.insert(input.chunk_index, input).is_none(),
                "Duplicate selected ciphertext input"
            );
        }
        let mut resolved = Vec::new();
        let mut source_bindings = BTreeMap::<&str, &Source>::new();
        let mut source_ranges = BTreeMap::<&str, Vec<(u64, u64, u64, u64)>>::new();
        let mut total_ciphertext = 0u64;
        let mut total_text = 0usize;
        for choice in &selection.chunks {
            let page = *page_by_index
                .get(&choice.page_index)
                .context("Selected descriptor page missing")?;
            let descriptor = page
                .descriptors()
                .iter()
                .find(|chunk| chunk.index == choice.chunk_index)
                .context("Selected chunk absent from authenticated page")?;
            let input = *input_by_index
                .get(&choice.chunk_index)
                .context("Selected chunk bytes missing")?;
            ensure!(
                input.encrypted.len() == descriptor.ciphertext_bytes as usize,
                "Selected chunk byte length differs"
            );
            total_ciphertext = total_ciphertext
                .checked_add(u64::from(descriptor.ciphertext_bytes))
                .context("Selected ciphertext total overflow")?;
            total_text = total_text
                .checked_add(descriptor.plaintext_bytes as usize)
                .context("Selected text total overflow")?;
            ensure!(
                total_ciphertext <= selection.max_ciphertext_bytes
                    && total_text <= MAX_SELECTED_TEXT_BYTES,
                "Selected chunks exceed explicit I/O or retained-text budget"
            );
            if let Some(previous) =
                source_bindings.insert(&descriptor.source.original, &descriptor.source)
            {
                ensure!(
                    previous == &descriptor.source,
                    "Selected pages disagree on whole-source declared provenance"
                );
            }
            source_ranges
                .entry(&descriptor.source.original)
                .or_default()
                .push((
                    descriptor.byte_start,
                    descriptor
                        .byte_start
                        .checked_add(u64::from(descriptor.plaintext_bytes))
                        .context("Selected source range overflow")?,
                    descriptor.utf16_start,
                    descriptor
                        .utf16_start
                        .checked_add(u64::from(descriptor.plaintext_utf16))
                        .context("Selected source UTF-16 overflow")?,
                ));
            resolved.push((page, descriptor, input));
        }
        ensure!(
            source_bindings.len() as u64 <= archive.manifest.source_count
                && total_text as u64 <= archive.manifest.total_plaintext_bytes,
            "Selected chunks exceed archive declared source or byte totals"
        );
        for ranges in source_ranges.values_mut() {
            ranges.sort_unstable();
            for pair in ranges.windows(2) {
                ensure!(
                    pair[0].1 <= pair[1].0 && pair[0].3 <= pair[1].2,
                    "Selected chunks overlap in their declared source"
                );
                let bytes = pair[1].0 - pair[0].1;
                let units = pair[1].2 - pair[0].3;
                ensure!(
                    units <= bytes
                        && bytes
                            <= units
                                .checked_mul(3)
                                .context("Source gap UTF-8 bound overflow")?,
                    "Selected source gaps have impossible declared UTF-8 origins"
                );
            }
        }
        let scope_descriptors: Vec<_> = resolved
            .iter()
            .map(|(page, descriptor, _)| (page.index(), page.encrypted_sha256(), *descriptor))
            .collect();
        let selection_sha256 = Digest::hash(serde_json::to_vec(&(selection, scope_descriptors))?);
        let mut chunks = Vec::new();
        for (page, descriptor, input) in resolved {
            let text = archive.verify_chunk(root, page, descriptor.index, input.encrypted)?;
            let id = Digest::hash(serde_json::to_vec(&(
                FORMAT,
                &archive.pin.context,
                &archive.release_id,
                descriptor.index,
            ))?);
            let document = search::Document {
                id: id.as_str().into(),
                title: descriptor.source.original.clone(),
                source: descriptor.source.original.clone(),
                version: descriptor.plaintext_sha256.as_str().into(),
                text: text.as_str().to_owned(),
            };
            let index = search::Index::with_limit(vec![document], MAX_PASSAGES_PER_CHUNK)?;
            chunks.push(IndexedChunk {
                descriptor: descriptor.clone(),
                page_sha256: page.encrypted_sha256().clone(),
                index,
            });
        }
        Ok(Self {
            pin: archive.pin.clone(),
            release_id: archive.release_id.clone(),
            selection_sha256,
            choices: selection.chunks.clone(),
            chunks,
            authenticated_ciphertext_bytes: total_ciphertext,
            retained_text_bytes: total_text,
        })
    }
    pub fn authorize_current(&self, checkpoint: &Checkpoint) -> Result<()> {
        ensure!(
            checkpoint.room() == self.pin.context.room
                && checkpoint.genesis_id() == &self.pin.context.genesis_id
                && checkpoint.release() == Some(&self.pin.release),
            "Selected segmented index is not checkpoint authority"
        );
        Ok(())
    }
    pub fn authenticated_ciphertext_bytes(&self) -> u64 {
        self.authenticated_ciphertext_bytes
    }
    pub fn retained_text_bytes(&self) -> usize {
        self.retained_text_bytes
    }
    pub fn search(&self, query: &str, cursor: Option<&SearchCursor>) -> Result<SearchPage> {
        ensure!(
            query.len() <= 800 && !query.trim().is_empty() && search::utf16_len(query) <= 200,
            "Use a segment search query of 1–200 UTF-16 characters"
        );
        let scope = Digest::hash(serde_json::to_vec(&(
            CURSOR_FORMAT,
            &self.pin.context,
            &self.pin.release,
            &self.selection_sha256,
            Digest::hash(query),
        ))?);
        let offset = match cursor {
            None => 0,
            Some(cursor) => {
                ensure!(
                    cursor.format == CURSOR_FORMAT
                        && cursor.scope_sha256 == scope
                        && cursor.offset > 0
                        && cursor.offset % SEARCH_PAGE_SIZE == 0
                        && cursor.offset <= MAX_SELECTED_CHUNKS * SEARCH_PAGE_SIZE,
                    "Segment search cursor scope or offset mismatch"
                );
                cursor.offset
            }
        };
        let mut hits = Vec::new();
        for chunk in &self.chunks {
            let source_text = &chunk.index.documents()[0].text;
            for hit in chunk.index.search(query)? {
                let start = utf16_byte_offset(source_text, hit.start)?;
                let end = utf16_byte_offset(source_text, hit.end)?;
                ensure!(
                    source_text.get(start..end) == Some(hit.text.as_str()),
                    "Selected chunk quotation changed"
                );
                hits.push(CitedHit {
                    byte_start: chunk
                        .descriptor
                        .byte_start
                        .checked_add(start as u64)
                        .context("Citation byte overflow")?,
                    byte_end: chunk
                        .descriptor
                        .byte_start
                        .checked_add(end as u64)
                        .context("Citation byte overflow")?,
                    utf16_start: chunk
                        .descriptor
                        .utf16_start
                        .checked_add(hit.start as u64)
                        .context("Citation UTF-16 overflow")?,
                    utf16_end: chunk
                        .descriptor
                        .utf16_start
                        .checked_add(hit.end as u64)
                        .context("Citation UTF-16 overflow")?,
                    hit,
                    room: self.pin.context.room.clone(),
                    genesis_id: self.pin.context.genesis_id.clone(),
                    release_id: self.release_id.clone(),
                    manifest_sha256: self.pin.release.manifest_sha256.clone(),
                    descriptor_page_sha256: chunk.page_sha256.clone(),
                    chunk_index: chunk.descriptor.index,
                    chunk_ciphertext_sha256: chunk.descriptor.ciphertext_sha256.clone(),
                    chunk_plaintext_sha256: chunk.descriptor.plaintext_sha256.clone(),
                    declared_source_plaintext_sha256: chunk
                        .descriptor
                        .source
                        .declared_plaintext_sha256
                        .clone(),
                    origin_scope: "publisher_approved_source_origin_plus_verified_chunk_offsets",
                    whole_source_verified: false,
                });
            }
        }
        hits.sort_by(|a, b| {
            a.chunk_index
                .cmp(&b.chunk_index)
                .then(a.byte_start.cmp(&b.byte_start))
        });
        let total = hits.len();
        ensure!(
            offset == 0 || offset < total,
            "Segment cursor is beyond selected candidates"
        );
        let page: Vec<_> = hits
            .into_iter()
            .skip(offset)
            .take(SEARCH_PAGE_SIZE)
            .collect();
        let next_offset = offset
            .checked_add(page.len())
            .context("Search page overflow")?;
        let next_cursor = (next_offset < total).then_some(SearchCursor {
            format: CURSOR_FORMAT.into(),
            scope_sha256: scope,
            offset: next_offset,
        });
        Ok(SearchPage {
            hits: page,
            next_cursor,
            total_candidates: total,
            offset,
            candidate_limit_per_chunk: SEARCH_PAGE_SIZE,
            selected_chunks: self.choices.clone(),
            unselected_chunks_searched: false,
            data_scope: "independently_pinned_explicit_segmented_chunks",
            physical_journal_health_checked: false,
        })
    }
}
fn utf16_byte_offset(text: &str, target: usize) -> Result<usize> {
    let mut units = 0usize;
    for (byte, character) in text.char_indices() {
        if units == target {
            return Ok(byte);
        }
        units = units
            .checked_add(character.len_utf16())
            .context("Citation UTF-16 overflow")?;
        ensure!(units <= target, "Citation bisects a UTF-16 character");
    }
    ensure!(units == target, "Citation outside selected chunk");
    Ok(text.len())
}

#[cfg(test)]
pub(crate) mod tests;
