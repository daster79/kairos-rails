use super::*;
use crate::peer_governance::{
    Candidate, Certificate, Genesis, Member, Policy, PublicKey, Quorums, Role, TorrentHash,
};

pub(crate) struct Fixture {
    pub root: [u8; 32],
    pub manifest: Manifest,
    pub pin: ArchivePin,
    pub encrypted_manifest: Vec<u8>,
    pub encrypted_page: Vec<u8>,
    pub page: Page,
    pub proof: PageProof,
    pub chunk: Vec<u8>,
    pub text: String,
    pub checkpoint: Checkpoint,
}
impl Fixture {
    pub fn new(logical_byte_start: u64, text: &str) -> Result<Self> {
        // Only the selected encrypted page/chunk exists. Large siblings and
        // totals are declared commitments, not a materialized TB corpus.
        let root = [81; 32];
        let signer = p256::ecdsa::SigningKey::from_slice(&[82; 32])?;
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
        let genesis = Genesis::new("segmented-sdk-room", policy.clone(), None)?;
        let genesis_id = genesis.id()?;
        let parent = genesis.checkpoint(&genesis_id, &[genesis.sign_possession(&signer)?])?;
        let context = ArchiveContext {
            room: genesis.room.clone(),
            genesis_id,
            archive_id: Digest::hash("segmented fixture archive"),
        };
        let chunk_index = logical_byte_start / MAX_CHUNK_BYTES as u64;
        ensure!(
            logical_byte_start.is_multiple_of(MAX_CHUNK_BYTES as u64)
                && chunk_index.is_multiple_of(CHUNKS_PER_PAGE),
            "Fixture offset must begin a descriptor page"
        );
        let chunk_count = chunk_index + 1;
        let page_index = (chunk_index / CHUNKS_PER_PAGE) as u32;
        let chunk = seal_chunk(&root, &context, page_index, chunk_index, text)?;
        let total_bytes = logical_byte_start + text.len() as u64;
        let total_utf16 = logical_byte_start + text.encode_utf16().count() as u64;
        let source = Source {
            original: "laws/raw.xml".into(),
            declared_plaintext_sha256: Digest::hash("publisher declared complete source"),
            declared_bytes: total_bytes,
            declared_utf16: total_utf16,
        };
        let mut manifest = Manifest {
            format: FORMAT.into(),
            context: context.clone(),
            source_count: 1,
            chunk_count,
            page_count: page_index + 1,
            total_plaintext_bytes: total_bytes,
            page_merkle_root: Digest::hash("temporary builder root"),
        };
        let page = Page {
            format: FORMAT.into(),
            archive_id: context.archive_id.clone(),
            index: page_index,
            chunks: vec![ChunkDescriptor {
                index: chunk_index,
                source,
                byte_start: logical_byte_start,
                utf16_start: logical_byte_start,
                plaintext_bytes: text.len() as u32,
                plaintext_utf16: text.encode_utf16().count() as u32,
                plaintext_sha256: Digest::hash(text),
                ciphertext_bytes: chunk.len() as u32,
                ciphertext_sha256: Digest::hash(&chunk),
            }],
        };
        let encrypted_page = seal_page(&root, &manifest, &page)?;
        let mut position = page_index;
        let siblings = (0..proof_depth(manifest.page_count)?)
            .map(|level| {
                let sibling = position ^ 1;
                let first = u64::from(sibling) << level;
                position /= 2;
                if first >= u64::from(manifest.page_count) {
                    padding_hash(&context, manifest.page_count, level, sibling)
                } else {
                    Ok(Digest::hash(format!(
                        "unmaterialized prior subtree {level}:{sibling}"
                    )))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let proof = PageProof {
            page_index,
            siblings,
        };
        manifest.page_merkle_root =
            proof.root_for_encrypted_page(&context, manifest.page_count, &encrypted_page)?;
        let sealed = seal_manifest(&root, &manifest)?;
        let release = ReleaseRef::new(
            Digest::hash(&sealed.encrypted),
            TorrentHash::parse("a".repeat(40))?,
            None,
            sealed.plaintext_sha256,
            vec![],
        )?;
        let candidate = Candidate::new(&parent, policy, Some(release.clone()))?;
        let approval = candidate.sign_approval(&parent, &signer)?;
        let checkpoint =
            Certificate::new(candidate, vec![approval], vec![])?.verify(&genesis, &parent)?;
        let pin = ArchivePin {
            format: FORMAT.into(),
            context,
            release,
        };
        Ok(Self {
            root,
            manifest,
            pin,
            encrypted_manifest: sealed.encrypted,
            encrypted_page,
            page,
            proof,
            chunk,
            text: text.into(),
            checkpoint,
        })
    }
    pub fn open(&self) -> Result<Archive> {
        Archive::open(&self.encrypted_manifest, &self.root, &self.pin)
    }
    pub fn install_raw_page(&mut self, plaintext: &[u8]) -> Result<()> {
        self.encrypted_page = seal(
            &self.root,
            &self.pin.context,
            &format!("page:{}", self.page.index),
            plaintext,
            MAX_PAGE_BYTES,
        )?;
        self.manifest.page_merkle_root = self.proof.root_for_encrypted_page(
            &self.pin.context,
            self.manifest.page_count,
            &self.encrypted_page,
        )?;
        let sealed = seal_manifest(&self.root, &self.manifest)?;
        self.encrypted_manifest = sealed.encrypted;
        self.pin.release.manifest_sha256 = Digest::hash(&self.encrypted_manifest);
        self.pin.release.approved_documents = sealed.plaintext_sha256;
        Ok(())
    }
}

#[test]
fn segmented_sdk_authenticates_real_selected_ciphertext_at_large_declared_offsets() -> Result<()> {
    let fixture = Fixture::new(
        1u64 << 40,
        "<law>Astronomy 😀 &amp; exact evidence.</law>\r\n",
    )?;
    let archive = fixture.open()?;
    archive.authorize_current(&fixture.checkpoint)?;
    let page = archive.verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)?;
    let descriptor = &page.descriptors()[0];
    let text = archive.verify_chunk(&fixture.root, &page, descriptor.index, &fixture.chunk)?;
    assert_eq!(&*text, &fixture.text);
    assert_eq!(descriptor.byte_start, 1u64 << 40);
    assert_eq!(descriptor.plaintext_sha256, Digest::hash(&*text));
    assert_ne!(
        descriptor.source.declared_plaintext_sha256,
        descriptor.plaintext_sha256
    );
    assert!(fixture.encrypted_manifest.len() < 2048);
    assert!(fixture.encrypted_page.len() < 2048);
    assert!(fixture.chunk.len() < 128);
    assert_eq!(archive.manifest().page_count, 32_769);
    assert_eq!(fixture.proof.siblings.len(), 16);
    // Existing governance can approve exact new-format digests after genesis;
    // this does not claim torrent packaging or physical journal verification.
    Ok(())
}

#[test]
fn segmented_sdk_refuses_wrong_pins_keys_scope_legacy_and_corrupted_aead() -> Result<()> {
    let fixture = Fixture::new(0, "Astronomy 😀 exact evidence.")?;
    let archive = fixture.open()?;
    let page = archive.verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)?;
    assert!(Archive::open(&fixture.encrypted_manifest, &[90; 32], &fixture.pin).is_err());
    let mut pin = fixture.pin.clone();
    pin.release.approved_documents = Digest::hash("wrong plaintext pin");
    assert!(Archive::open(&fixture.encrypted_manifest, &fixture.root, &pin).is_err());
    let mut pin = fixture.pin.clone();
    pin.context.archive_id = Digest::hash("another archive");
    assert!(Archive::open(&fixture.encrypted_manifest, &fixture.root, &pin).is_err());
    let mut encrypted = fixture.encrypted_manifest.clone();
    *encrypted.last_mut().context("ciphertext")? ^= 1;
    let mut pin = fixture.pin.clone();
    pin.release.manifest_sha256 = Digest::hash(&encrypted);
    assert!(Archive::open(&encrypted, &fixture.root, &pin).is_err());
    let mut encrypted = fixture.encrypted_manifest.clone();
    encrypted[..4].copy_from_slice(b"KRS1");
    pin.release.manifest_sha256 = Digest::hash(&encrypted);
    assert!(Archive::open(&encrypted, &fixture.root, &pin).is_err());
    let mut corrupt = fixture.chunk.clone();
    *corrupt.last_mut().context("chunk")? ^= 1;
    assert!(archive
        .verify_chunk(&fixture.root, &page, 0, &corrupt)
        .is_err());
    assert!(archive
        .verify_chunk(&[90; 32], &page, 0, &fixture.chunk)
        .is_err());
    assert!(archive
        .verify_chunk(&fixture.root, &page, 1, &fixture.chunk)
        .is_err());
    let mut changed = fixture.pin.clone();
    changed.release.proposal_refs = vec![Digest::hash("different full release")];
    let changed_archive = Archive::open(&fixture.encrypted_manifest, &fixture.root, &changed)?;
    assert!(changed_archive
        .verify_chunk(&fixture.root, &page, 0, &fixture.chunk)
        .is_err());
    assert!(changed_archive
        .authorize_current(&fixture.checkpoint)
        .is_err());
    Ok(())
}

#[test]
fn segmented_merkle_proofs_bind_count_position_domain_and_canonical_padding() -> Result<()> {
    let fixture = Fixture::new(1u64 << 40, "Astronomy evidence.")?;
    let archive = fixture.open()?;
    let mut corrupt = fixture.encrypted_page.clone();
    *corrupt.last_mut().context("page")? ^= 1;
    assert!(archive
        .verify_page(&fixture.root, &corrupt, &fixture.proof)
        .is_err());
    for length in [
        0,
        fixture.proof.siblings.len() - 1,
        fixture.proof.siblings.len() + 1,
    ] {
        let mut proof = fixture.proof.clone();
        proof.siblings.resize(length, Digest::hash("extra"));
        assert!(archive
            .verify_page(&fixture.root, &fixture.encrypted_page, &proof)
            .is_err());
    }
    let mut proof = fixture.proof.clone();
    proof.siblings[0] = Digest::hash("noncanonical empty leaf");
    assert!(proof
        .root_for_encrypted_page(
            &fixture.pin.context,
            fixture.manifest.page_count,
            &fixture.encrypted_page
        )
        .is_err());
    let mut proof = fixture.proof.clone();
    proof.siblings[1] = proof.siblings[0].clone();
    assert!(proof
        .root_for_encrypted_page(
            &fixture.pin.context,
            fixture.manifest.page_count,
            &fixture.encrypted_page
        )
        .is_err());
    let mut proof = fixture.proof.clone();
    proof.page_index = fixture.manifest.page_count;
    assert!(archive
        .verify_page(&fixture.root, &fixture.encrypted_page, &proof)
        .is_err());
    let wrong_count = 65_537;
    assert!(fixture
        .proof
        .root_for_encrypted_page(&fixture.pin.context, wrong_count, &fixture.encrypted_page)
        .is_err());
    let mut context = fixture.pin.context.clone();
    context.room = "other-segmented-room".into();
    assert_ne!(
        fixture
            .proof
            .root_for_encrypted_page(
                &context,
                fixture.manifest.page_count,
                &fixture.encrypted_page
            )
            .ok(),
        Some(fixture.manifest.page_merkle_root.clone())
    );
    Ok(())
}

#[test]
fn segmented_strict_decoding_and_authenticated_metadata_corruption_fail_closed() -> Result<()> {
    let mut fixture = Fixture::new(0, "Astronomy evidence.")?;
    let mut raw = serde_json::to_string(&fixture.page)?;
    raw = raw.replacen("\"index\":0", "\"index\":0,\"index\":0", 1);
    fixture.install_raw_page(raw.as_bytes())?;
    assert!(fixture
        .open()?
        .verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)
        .is_err());
    let mut shape = serde_json::to_value(&fixture.page)?;
    shape["chunks"][0]["byte_start"] = serde_json::json!(u64::MAX);
    fixture.install_raw_page(&serde_json::to_vec(&shape)?)?;
    assert!(fixture
        .open()?
        .verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)
        .is_err());
    let mut shape = serde_json::to_value(&fixture.page)?;
    shape["execute"] = serde_json::json!("unapproved behavior");
    fixture.install_raw_page(&serde_json::to_vec(&shape)?)?;
    assert!(fixture
        .open()?
        .verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)
        .is_err());
    let mut shape = serde_json::to_value(&fixture.page)?;
    shape["chunks"][0]["source"] = serde_json::json!(["laws/raw.xml", "not an object", 1, 1]);
    fixture.install_raw_page(&serde_json::to_vec(&shape)?)?;
    assert!(fixture
        .open()?
        .verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)
        .is_err());
    let raw_pin = serde_json::to_vec(&fixture.pin)?;
    assert!(ArchivePin::decode(&raw_pin, &Digest::hash("wrong independently saved pin")).is_err());
    assert_eq!(
        ArchivePin::decode(&raw_pin, &Digest::hash(&raw_pin))?.release,
        fixture.pin.release
    );
    let raw_pin = String::from_utf8(raw_pin)?.replacen(
        "\"format\":",
        "\"format\":\"kairos-segmented-text-1\",\"format\":",
        1,
    );
    assert!(ArchivePin::decode(raw_pin.as_bytes(), &Digest::hash(raw_pin.as_bytes())).is_err());
    assert!(PageProof::decode(br#"{"page_index":0,"page_index":0,"siblings":[]}"#).is_err());
    assert!(PageProof::decode(br#"[0,[]]"#).is_err());
    assert!(PageProof::decode(&vec![b' '; 4097]).is_err());
    let duplicate_manifest = serde_json::to_string(&fixture.manifest)?.replacen(
        "\"source_count\":1",
        "\"source_count\":1,\"source_count\":1",
        1,
    );
    let encrypted = seal(
        &fixture.root,
        &fixture.pin.context,
        "manifest",
        duplicate_manifest.as_bytes(),
        MAX_MANIFEST_BYTES,
    )?;
    let mut pin = fixture.pin.clone();
    pin.release.manifest_sha256 = Digest::hash(&encrypted);
    pin.release.approved_documents = Digest::hash(duplicate_manifest.as_bytes());
    assert!(Archive::open(&encrypted, &fixture.root, &pin).is_err());
    // Correctly pinned outer digests must not turn a broken inner tag or UTF-8
    // payload into an authenticated selected chunk.
    let mut fixture = Fixture::new(0, "Astronomy evidence.")?;
    *fixture.chunk.last_mut().context("chunk tag")? ^= 1;
    fixture.page.chunks[0].ciphertext_sha256 = Digest::hash(&fixture.chunk);
    fixture.install_raw_page(&serde_json::to_vec(&fixture.page)?)?;
    let archive = fixture.open()?;
    let page = archive.verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)?;
    assert!(archive
        .verify_chunk(&fixture.root, &page, 0, &fixture.chunk)
        .is_err());
    let mut fixture = Fixture::new(0, "Astronomy evidence.")?;
    fixture.chunk = seal(
        &fixture.root,
        &fixture.pin.context,
        "chunk:0:0",
        &[255],
        MAX_CHUNK_BYTES,
    )?;
    fixture.page.chunks[0].plaintext_bytes = 1;
    fixture.page.chunks[0].plaintext_utf16 = 1;
    fixture.page.chunks[0].plaintext_sha256 = Digest::hash([255]);
    fixture.page.chunks[0].ciphertext_bytes = fixture.chunk.len() as u32;
    fixture.page.chunks[0].ciphertext_sha256 = Digest::hash(&fixture.chunk);
    fixture.install_raw_page(&serde_json::to_vec(&fixture.page)?)?;
    let archive = fixture.open()?;
    let page = archive.verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)?;
    assert!(archive
        .verify_chunk(&fixture.root, &page, 0, &fixture.chunk)
        .is_err());
    Ok(())
}

#[test]
fn segmented_layout_and_decode_budgets_are_explicit_and_checked() -> Result<()> {
    let fixture = Fixture::new(0, "Astronomy evidence.")?;
    for (chunks, pages, bytes) in [
        (0, 0, 0),
        (1, 2, 32),
        (MAX_CHUNKS + 1, 1, 1),
        (1, 1, MAX_CHUNK_BYTES as u64 + 1),
    ] {
        let mut manifest = fixture.manifest.clone();
        manifest.chunk_count = chunks;
        manifest.page_count = pages;
        manifest.total_plaintext_bytes = bytes;
        assert!(manifest.validate().is_err());
    }
    let mut page = fixture.page.clone();
    page.chunks[0].index = 1;
    assert!(page.validate(&fixture.manifest).is_err());
    let mut page = fixture.page.clone();
    page.chunks[0].plaintext_bytes = MAX_CHUNK_BYTES as u32 + 1;
    assert!(page.validate(&fixture.manifest).is_err());
    let mut page = fixture.page.clone();
    page.chunks[0].utf16_start = 1;
    assert!(page.validate(&fixture.manifest).is_err());
    assert!(seal_chunk(
        &fixture.root,
        &fixture.pin.context,
        0,
        0,
        &"x".repeat(MAX_CHUNK_BYTES + 1)
    )
    .is_err());
    assert!(seal_chunk(
        &fixture.root,
        &fixture.pin.context,
        0,
        CHUNKS_PER_PAGE,
        "wrong page"
    )
    .is_err());
    let mut pin = fixture.pin.clone();
    pin.format = "kairos-encrypted-library-v1".into();
    assert!(pin.validate().is_err());
    let oversized = vec![0; MAX_MANIFEST_BYTES + ENVELOPE_OVERHEAD + 1];
    pin = fixture.pin.clone();
    pin.release.manifest_sha256 = Digest::hash(&oversized);
    assert!(Archive::open(&oversized, &fixture.root, &pin).is_err());
    Ok(())
}
