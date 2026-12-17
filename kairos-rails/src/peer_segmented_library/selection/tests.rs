use super::*;
use crate::peer_governance::{
    Candidate, Certificate, Genesis, Member, Policy, PublicKey, Quorums, Role,
};
use crate::peer_segmented_library::tests::Fixture;

fn choices(indices: &[u64], budget: u64) -> Selection {
    Selection {
        max_ciphertext_bytes: budget,
        chunks: indices
            .iter()
            .map(|index| ChunkChoice {
                page_index: (*index / CHUNKS_PER_PAGE) as u32,
                chunk_index: *index,
            })
            .collect(),
    }
}
pub(crate) fn two_chunk_fixture(first: &str, second: &str) -> Result<(Fixture, Vec<u8>)> {
    let mut fixture = Fixture::new(0, first)?;
    let second_encrypted = seal_chunk(&fixture.root, &fixture.pin.context, 0, 1, second)?;
    let complete = format!("{first}{second}");
    let source = Source {
        original: "laws/raw.xml".into(),
        declared_plaintext_sha256: Digest::hash(&complete),
        declared_bytes: complete.len() as u64,
        declared_utf16: complete.encode_utf16().count() as u64,
    };
    fixture.manifest.chunk_count = 2;
    fixture.manifest.total_plaintext_bytes = source.declared_bytes;
    fixture.page.chunks[0].source = source.clone();
    fixture.page.chunks.push(ChunkDescriptor {
        index: 1,
        source,
        byte_start: first.len() as u64,
        utf16_start: first.encode_utf16().count() as u64,
        plaintext_bytes: second.len() as u32,
        plaintext_utf16: second.encode_utf16().count() as u32,
        plaintext_sha256: Digest::hash(second),
        ciphertext_bytes: second_encrypted.len() as u32,
        ciphertext_sha256: Digest::hash(&second_encrypted),
    });
    fixture.install_raw_page(&serde_json::to_vec(&fixture.page)?)?;
    // Independently reproduce the same no-release genesis, then genuinely
    // certify the exact two-chunk release. No physical journal claim follows.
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
    assert_eq!(genesis.id()?, fixture.pin.context.genesis_id);
    let parent = genesis.checkpoint(&genesis.id()?, &[genesis.sign_possession(&signer)?])?;
    let candidate = Candidate::new(&parent, policy, Some(fixture.pin.release.clone()))?;
    let approval = candidate.sign_approval(&parent, &signer)?;
    fixture.checkpoint =
        Certificate::new(candidate, vec![approval], vec![])?.verify(&genesis, &parent)?;
    Ok((fixture, second_encrypted))
}

#[test]
fn selected_segments_cite_exact_unicode_and_raw_bytes_at_large_declared_origins() -> Result<()> {
    let text = "Prefix 😀.\r\n\r\n<law>Astronomy 😀 &amp; exact evidence.</law>\r\n";
    let fixture = Fixture::new(1u64 << 40, text)?;
    let archive = fixture.open()?;
    let pages =
        vec![archive.verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)?];
    let index = pages[0].descriptors()[0].index;
    let selected = SelectedIndex::load(
        &archive,
        &fixture.root,
        &choices(&[index], 1024),
        &pages,
        &[ChunkInput {
            chunk_index: index,
            encrypted: &fixture.chunk,
        }],
    )?;
    selected.authorize_current(&fixture.checkpoint)?;
    let result = selected.search("astronomy", None)?;
    assert_eq!(result.hits.len(), 1);
    let hit = &result.hits[0];
    let start = (hit.byte_start - (1u64 << 40)) as usize;
    let end = (hit.byte_end - (1u64 << 40)) as usize;
    assert_eq!(text.get(start..end), Some(hit.hit.text.as_str()));
    let utf16: Vec<_> = text.encode_utf16().collect();
    assert_eq!(
        String::from_utf16(
            &utf16[(hit.utf16_start - (1u64 << 40)) as usize
                ..(hit.utf16_end - (1u64 << 40)) as usize]
        )?,
        hit.hit.text
    );
    assert!(hit.hit.text.contains("😀 &amp;"));
    assert_eq!(hit.hit.version, Digest::hash(text).as_str());
    assert_ne!(
        hit.declared_source_plaintext_sha256,
        hit.chunk_plaintext_sha256
    );
    assert!(
        !hit.whole_source_verified
            && !result.unselected_chunks_searched
            && !result.physical_journal_health_checked
    );
    assert_eq!(
        selected.authenticated_ciphertext_bytes(),
        fixture.chunk.len() as u64
    );
    assert_eq!(selected.retained_text_bytes(), text.len());
    Ok(())
}

#[test]
fn selected_segments_open_only_explicit_chunks_and_fail_before_any_partial_result() -> Result<()> {
    let (fixture, mut second) = two_chunk_fixture(
        "Astronomy first 😀 evidence.\n\n",
        "Astronomy second exact evidence.",
    )?;
    let archive = fixture.open()?;
    let pages =
        vec![archive.verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)?];
    *second.last_mut().context("second tag")? ^= 1;
    // Unselected chunk bytes are not supplied or opened at all.
    let first = SelectedIndex::load(
        &archive,
        &fixture.root,
        &choices(&[0], 1024),
        &pages,
        &[ChunkInput {
            chunk_index: 0,
            encrypted: &fixture.chunk,
        }],
    )?;
    first.authorize_current(&fixture.checkpoint)?;
    assert_eq!(first.search("astronomy", None)?.hits.len(), 1);
    let both = [
        ChunkInput {
            chunk_index: 0,
            encrypted: &fixture.chunk,
        },
        ChunkInput {
            chunk_index: 1,
            encrypted: &second,
        },
    ];
    assert!(SelectedIndex::load(
        &archive,
        &fixture.root,
        &choices(&[0, 1], 1024),
        &pages,
        &both
    )
    .is_err());
    // Budget resolution precedes key use and every selected decryption.
    let failure = SelectedIndex::load(&archive, &[1; 32], &choices(&[0, 1], 33), &pages, &both)
        .err()
        .context("Expected budget failure")?;
    assert!(failure.to_string().contains("budget"));
    assert!(
        SelectedIndex::load(&archive, &fixture.root, &choices(&[0], 1024), &pages, &both).is_err()
    );
    assert!(SelectedIndex::load(
        &archive,
        &fixture.root,
        &choices(&[0], 1024),
        &[],
        &both[..1]
    )
    .is_err());
    assert!(SelectedIndex::load(
        &archive,
        &fixture.root,
        &choices(&[1], 1024),
        &pages,
        &both[..1]
    )
    .is_err());
    Ok(())
}

#[test]
fn segmented_search_cursor_traverses_real_bounded_candidates_and_binds_exact_selection(
) -> Result<()> {
    let a = (0..15)
        .map(|n| format!("Astronomy first 😀 evidence number {n}."))
        .collect::<Vec<_>>()
        .join("\n\n")
        + "\n\n";
    let b = (0..15)
        .map(|n| format!("Astronomy second evidence number {n}."))
        .collect::<Vec<_>>()
        .join("\n\n");
    let (fixture, second) = two_chunk_fixture(&a, &b)?;
    let archive = fixture.open()?;
    let pages =
        vec![archive.verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)?];
    let inputs = [
        ChunkInput {
            chunk_index: 0,
            encrypted: &fixture.chunk,
        },
        ChunkInput {
            chunk_index: 1,
            encrypted: &second,
        },
    ];
    let index = SelectedIndex::load(
        &archive,
        &fixture.root,
        &choices(&[0, 1], 4096),
        &pages,
        &inputs,
    )?;
    index.authorize_current(&fixture.checkpoint)?;
    let first = index.search("astronomy", None)?;
    assert_eq!(first.total_candidates, 24);
    assert_eq!(first.hits.len(), 12);
    let raw = serde_json::to_vec(first.next_cursor.as_ref().context("next cursor")?)?;
    let cursor = SearchCursor::decode(&raw)?;
    let next = index.search("astronomy", Some(&cursor))?;
    assert_eq!(next.hits.len(), 12);
    assert!(next.next_cursor.is_none());
    assert!(first.hits.iter().all(|hit| hit.chunk_index == 0));
    assert!(next.hits.iter().all(|hit| hit.chunk_index == 1));
    assert_eq!(
        serde_json::to_vec(&next)?,
        serde_json::to_vec(&index.search("astronomy", Some(&cursor))?)?
    );
    assert!(index.search("astronomy ", Some(&cursor)).is_err());
    let reversed = SelectedIndex::load(
        &archive,
        &fixture.root,
        &choices(&[1, 0], 4096),
        &pages,
        &inputs,
    )?;
    assert!(reversed.search("astronomy", Some(&cursor)).is_err());
    let narrower = SelectedIndex::load(
        &archive,
        &fixture.root,
        &choices(&[0], 4096),
        &pages,
        &inputs[..1],
    )?;
    assert!(narrower.search("astronomy", Some(&cursor)).is_err());
    for offset in [0, 13, 24, usize::MAX] {
        let mut malformed = cursor.clone();
        malformed.offset = offset;
        assert!(index.search("astronomy", Some(&malformed)).is_err());
    }
    assert!(index.search("", None).is_err());
    Ok(())
}

#[test]
fn segmented_selection_and_cursor_decoders_refuse_duplicate_unknown_positional_and_excessive_inputs(
) -> Result<()> {
    let selection = choices(&[0], 1024);
    Selection::decode(&serde_json::to_vec(&selection)?)?;
    assert!(Selection::decode(br#"{"max_ciphertext_bytes":1024,"max_ciphertext_bytes":1024,"chunks":[{"page_index":0,"chunk_index":0}]}"#).is_err());
    assert!(Selection::decode(br#"{"max_ciphertext_bytes":1024,"chunks":[[0,0]]}"#).is_err());
    assert!(Selection::decode(br#"{"max_ciphertext_bytes":1024,"chunks":[{"page_index":0,"chunk_index":0}],"fetch_all":true}"#).is_err());
    assert!(choices(&[], 1024).validate().is_err());
    assert!(choices(&[0, 0], 1024).validate().is_err());
    assert!(
        choices(&(0..33).collect::<Vec<_>>(), MAX_SELECTED_CIPHERTEXT_BYTES)
            .validate()
            .is_err()
    );
    assert!(choices(&[0], MAX_SELECTED_CIPHERTEXT_BYTES + 1)
        .validate()
        .is_err());
    assert!(SearchCursor::decode(br#"{"format":"kairos-segmented-search-cursor-1","format":"again","scope_sha256":"0000000000000000000000000000000000000000000000000000000000000000","offset":12}"#).is_err());
    assert!(SearchCursor::decode(br#"["cursor",0,12]"#).is_err());
    assert!(SearchCursor::decode(&vec![b' '; 4097]).is_err());
    let fixture = Fixture::new(0, "Astronomy evidence.")?;
    let archive = fixture.open()?;
    let pages =
        vec![archive.verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)?];
    let foreign = Fixture::new(0, "Changed astronomy evidence.")?;
    let foreign_archive = foreign.open()?;
    assert!(SelectedIndex::load(
        &foreign_archive,
        &fixture.root,
        &choices(&[0], 1024),
        &pages,
        &[ChunkInput {
            chunk_index: 0,
            encrypted: &fixture.chunk
        }]
    )
    .is_err());
    Ok(())
}

#[test]
fn selected_segment_index_refuses_pathological_passage_load_before_publishing() -> Result<()> {
    let text = (0..MAX_PASSAGES_PER_CHUNK + 1)
        .map(|n| format!("Astronomy passage {n}."))
        .collect::<Vec<_>>()
        .join("\n\n");
    let fixture = Fixture::new(0, &text)?;
    let archive = fixture.open()?;
    let pages =
        vec![archive.verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)?];
    let failed = SelectedIndex::load(
        &archive,
        &fixture.root,
        &choices(&[0], MAX_SELECTED_CIPHERTEXT_BYTES),
        &pages,
        &[ChunkInput {
            chunk_index: 0,
            encrypted: &fixture.chunk,
        }],
    )
    .err()
    .context("Expected passage budget failure")?;
    assert!(failed.to_string().contains("passage"));
    Ok(())
}
