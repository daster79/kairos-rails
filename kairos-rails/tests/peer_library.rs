use anyhow::Result;
use kairos_rails::{
    crypto, library,
    peer_library::{
        Snapshot, MAX_DOCUMENTS, MAX_DOCUMENT_BYTES, MAX_ENCRYPTED_NAME_BYTES,
        MAX_ORIGINAL_PATH_BYTES, MAX_PASSAGES, MAX_TEXT_BYTES,
    },
    search,
};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

const ROOT: [u8; 32] = [7; 32];
const ROOM: &str = "peer-library-room";

fn package(temp: &Path, files: &[(&str, &[u8])]) -> Result<PathBuf> {
    let source = temp.join("source");
    fs::create_dir(&source)?;
    for (name, text) in files {
        let file = source.join(name);
        fs::create_dir_all(file.parent().unwrap())?;
        fs::write(file, text)?;
    }
    let packed = temp.join("packed");
    library::pack_with_tracker(&source, &packed, &ROOT, ROOM, &json!({}), None)?;
    Ok(packed)
}

fn manifest(packed: &Path) -> Result<Value> {
    let key = crypto::room_key(&ROOT, ROOM)?;
    crypto::decrypt(
        &*key,
        ROOM,
        "library-manifest",
        &serde_json::from_slice(&fs::read(packed.join("manifest.krs.json"))?)?,
    )
}
fn rewrite_manifest(packed: &Path, value: &Value) -> Result<()> {
    let key = crypto::room_key(&ROOT, ROOM)?;
    let encrypted = crypto::encrypt(&*key, ROOM, "library-manifest", value)?;
    fs::write(
        packed.join("manifest.krs.json"),
        serde_json::to_vec(&encrypted)?,
    )?;
    Ok(())
}

#[test]
fn snapshot_search_matches_existing_ranking_and_cites_exact_packaged_text() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let a = "🌌 Astronomy and 法律.\r\n\r\nCafé systems support science and SCIENCE.";
    let b = "Astronomy systems.\n\n法廷 medicine.";
    let packed = package(
        temp.path(),
        &[
            ("notes/astro.MD", a.as_bytes()),
            ("law.txt", b.as_bytes()),
            ("empty.txt", b""),
            ("image.bin", &[0, 255, 10]),
        ],
    )?;
    let before = library::torrent(&packed)?.0;
    let snapshot = Snapshot::load(&packed, &ROOT, ROOM)?;
    let summary = snapshot.summary();
    assert_eq!(summary["document_count"], 3);
    assert_eq!(summary["skipped_files"], 1);
    assert_eq!(summary["text_bytes"], a.len() + b.len());
    assert_eq!(
        summary["release_id"],
        crypto::hash(fs::read(packed.join("manifest.krs.json"))?)
    );
    assert!(!summary.to_string().contains(temp.path().to_str().unwrap()));
    let documents = [("notes/astro.MD", a), ("law.txt", b), ("empty.txt", "")]
        .into_iter()
        .map(|(original, text)| search::Document {
            id: crypto::hash(format!("{ROOM}:library:{original}")),
            title: original.into(),
            source: original.into(),
            version: crypto::hash(text.as_bytes()),
            text: text.into(),
        })
        .collect::<Vec<_>>();
    for query in [
        "astronomy",
        "SCIENCE systems",
        "cafe\u{301}",
        "法律",
        "法",
        "medicine",
        "missing",
    ] {
        let hits = snapshot.search(query)?;
        assert_eq!(hits, search::search(&documents, query)?);
        assert_eq!(hits, snapshot.search(query)?);
        for hit in hits {
            let document = documents.iter().find(|doc| doc.id == hit.id).unwrap();
            let utf16 = document.text.encode_utf16().collect::<Vec<_>>();
            assert_eq!(String::from_utf16(&utf16[hit.start..hit.end])?, hit.text);
            assert_eq!(hit.version, crypto::hash(document.text.as_bytes()));
        }
    }
    assert!(snapshot.search("").is_err());
    assert!(snapshot.search("---").is_err());
    assert!(snapshot.search(&"🌌".repeat(101)).is_err());
    assert_eq!(library::torrent(&packed)?.0, before);
    assert_eq!(fs::read_dir(temp.path())?.count(), 3); // source, packed, torrent
    Ok(())
}

#[test]
fn snapshot_requires_the_room_key_manifest_and_authenticated_directory() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let packed = package(temp.path(), &[("valid.txt", b"science")])?;
    assert!(Snapshot::load(&packed, &[8; 32], ROOM).is_err());
    assert!(Snapshot::load(&packed, &ROOT, "another-room").is_err());
    let original = fs::read(packed.join("manifest.krs.json"))?;
    fs::write(packed.join("manifest.krs.json"), b"{}")?;
    assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err());
    fs::write(packed.join("manifest.krs.json"), original)?;
    let directory_path = packed.join("directory.krs.json");
    let directory = fs::read(&directory_path)?;
    fs::write(&directory_path, b"{}")?;
    assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err());
    let mut edited = manifest(&packed)?;
    edited["directory"]["sha256"] = json!(crypto::hash(b"{}"));
    rewrite_manifest(&packed, &edited)?;
    assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err()); // hash succeeds; authentication fails
    fs::write(&directory_path, directory)?;
    edited.as_object_mut().unwrap().remove("directory");
    rewrite_manifest(&packed, &edited)?;
    assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err());
    Ok(())
}

#[test]
fn legacy_snapshot_keeps_its_summary_and_search_after_source_files_disappear() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let text = "Astronomy 🌌 and exact science citations.";
    let packed = package(
        temp.path(),
        &[("astro.md", text.as_bytes()), ("image.bin", &[255])],
    )?;
    let snapshot = Snapshot::load(&packed, &ROOT, ROOM)?;
    let digest = crypto::hash(fs::read(packed.join("manifest.krs.json"))?);
    let hits = snapshot.search("science")?;
    assert_eq!(hits.len(), 1);
    assert!(snapshot.approval().is_none());
    fs::remove_dir_all(&packed)?;
    assert_eq!(snapshot.search("science")?, hits);
    assert_eq!(
        snapshot.summary(),
        json!({
            "status":"loaded", "document_count":1, "text_bytes":text.len(),
            "skipped_files":1, "release_id":digest,
        })
    );
    assert_eq!(snapshot.directory_search("", 0)?["entries"], json!([]));
    Ok(())
}

#[test]
fn snapshot_preflight_rejects_malformed_skipped_descriptors_before_text_payload_reads() -> Result<()>
{
    let temp = tempfile::tempdir()?;
    let packed = package(
        temp.path(),
        &[("valid.txt", b"science"), ("skipped.bin", &[255])],
    )?;
    let original = manifest(&packed)?;
    let files = original["files"].as_array().unwrap();
    let skipped = files
        .iter()
        .position(|file| file["original"] == "skipped.bin")
        .unwrap();
    let text = files
        .iter()
        .find(|file| file["original"] == "valid.txt")
        .unwrap();
    fs::remove_file(packed.join(text["name"].as_str().unwrap()))?;
    for (field, value, expected) in [
        ("original", json!("bad\u{0000}.bin"), "contains NUL"),
        ("original", json!("path//skipped.bin"), "Noncanonical"),
        (
            "sha256",
            json!("A".repeat(64)),
            "Invalid encrypted file digest",
        ),
        ("size", json!(u64::MAX), "Encrypted length overflow"),
    ] {
        let mut edited = original.clone();
        edited["files"][skipped][field] = value;
        rewrite_manifest(&packed, &edited)?;
        let error = Snapshot::load(&packed, &ROOT, ROOM).err().unwrap();
        assert!(error.to_string().contains(expected), "{error}");
    }
    let mut edited = original.clone();
    edited["files"][skipped]["unsupported"] = json!(true);
    rewrite_manifest(&packed, &edited)?;
    let error = Snapshot::load(&packed, &ROOT, ROOM).err().unwrap();
    assert!(
        error
            .to_string()
            .contains("Unsupported authenticated file descriptor"),
        "{error}"
    );
    Ok(())
}

#[test]
fn snapshot_rejects_ciphertext_hash_tag_length_and_incomplete_supported_files() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let packed = package(temp.path(), &[("a.txt", b"science"), ("b.md", b"medicine")])?;
    let clean_manifest = manifest(&packed)?;
    let encrypted = packed.join(clean_manifest["files"][1]["name"].as_str().unwrap());
    let original = fs::read(&encrypted)?;
    let mut bad = original.clone();
    *bad.last_mut().unwrap() ^= 1;
    fs::write(&encrypted, &bad)?;
    assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err()); // manifest digest mismatch
    let mut edited = clean_manifest.clone();
    edited["files"][1]["sha256"] = json!(crypto::hash(&bad));
    rewrite_manifest(&packed, &edited)?;
    assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err()); // authenticated manifest, bad GCM tag
    fs::write(&encrypted, &original)?;
    edited = clean_manifest.clone();
    edited["files"][1]["size"] = json!(original.len() - 31);
    rewrite_manifest(&packed, &edited)?;
    assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err());
    rewrite_manifest(&packed, &clean_manifest)?;
    fs::remove_file(encrypted)?;
    assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err()); // no partial first-document success
    Ok(())
}

#[test]
fn snapshot_rejects_invalid_utf8_and_unsafe_or_duplicate_manifest_paths() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let packed = package(temp.path(), &[("a.txt", &[255]), ("b.md", b"science")])?;
    assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err());
    let original = manifest(&packed)?;
    for bad_path in [
        "../outside.txt",
        "/absolute.txt",
        "back\\slash.txt",
        "stream:other.txt",
    ] {
        let mut edited = original.clone();
        edited["files"][0]["original"] = json!(bad_path);
        rewrite_manifest(&packed, &edited)?;
        assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err());
    }
    for bad_name in ["../file-000001.krs", "file-x.krs", "file-.krs"] {
        let mut edited = original.clone();
        edited["files"][0]["name"] = json!(bad_name);
        rewrite_manifest(&packed, &edited)?;
        assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err());
    }
    for duplicate_field in ["original", "name"] {
        let mut edited = original.clone();
        edited["files"][1][duplicate_field] = edited["files"][0][duplicate_field].clone();
        rewrite_manifest(&packed, &edited)?;
        let error = Snapshot::load(&packed, &ROOT, ROOM).err().unwrap();
        assert!(error.to_string().contains("Duplicate"));
    }
    Ok(())
}

#[test]
fn snapshot_enforces_document_and_corpus_limits_before_reading_payloads() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let packed = package(temp.path(), &[("valid.txt", b"science")])?;
    let original = manifest(&packed)?;
    for (count, size, expected_error) in [
        (1, MAX_DOCUMENT_BYTES + 1, "file exceeds"),
        (MAX_DOCUMENTS + 1, 0, "document limit"),
        (
            MAX_TEXT_BYTES / MAX_DOCUMENT_BYTES + 1,
            MAX_DOCUMENT_BYTES,
            "total text",
        ),
    ] {
        let mut edited = original.clone();
        edited["files"] = json!((0..count)
            .map(|i| json!({
                "original":format!("text-{i}.txt"), "name":format!("file-{i:06}.krs"),
                "size":size, "sha256":"0".repeat(64),
            }))
            .collect::<Vec<_>>());
        rewrite_manifest(&packed, &edited)?;
        let error = Snapshot::load(&packed, &ROOT, ROOM).err().unwrap();
        assert!(error.to_string().contains(expected_error), "{error}");
    }
    for (field, oversized) in [
        (
            "original",
            format!("{}.txt", "a".repeat(MAX_ORIGINAL_PATH_BYTES)),
        ),
        (
            "name",
            format!("file-{}.krs", "0".repeat(MAX_ENCRYPTED_NAME_BYTES)),
        ),
    ] {
        let mut edited = original.clone();
        edited["files"][0][field] = json!(oversized);
        rewrite_manifest(&packed, &edited)?;
        let error = Snapshot::load(&packed, &ROOT, ROOM).err().unwrap();
        assert!(error.to_string().contains("exceeds size limit"), "{error}");
    }
    Ok(())
}

#[test]
fn snapshot_bounds_index_growth_for_many_short_paragraphs() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let text = "a\n\n".repeat(MAX_PASSAGES + 1);
    assert!(text.len() < MAX_DOCUMENT_BYTES);
    let packed = package(temp.path(), &[("fragmented.txt", text.as_bytes())])?;
    let error = Snapshot::load(&packed, &ROOT, ROOM).err().unwrap();
    assert!(error.to_string().contains("passage index limit"), "{error}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn snapshot_rejects_symlink_and_non_regular_supported_payloads() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let packed = package(temp.path(), &[("valid.txt", b"science")])?;
    let encrypted = packed.join("file-000001.krs");
    let displaced = temp.path().join("encrypted-original");
    fs::rename(&encrypted, &displaced)?;
    std::os::unix::fs::symlink(&displaced, &encrypted)?;
    assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err());
    fs::remove_file(&encrypted)?;
    fs::create_dir(&encrypted)?;
    assert!(Snapshot::load(&packed, &ROOT, ROOM).is_err());
    Ok(())
}
