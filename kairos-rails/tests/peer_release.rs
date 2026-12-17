use anyhow::{Context, Result};
use kairos_rails::{
    crypto, library,
    peer_governance::{Digest, ReleaseRef, TorrentHash},
    peer_library::MAX_DOCUMENT_BYTES,
    peer_release::{
        describe_package, plan_selected_v1_pieces, verify_and_load_package, verify_package,
        VerifiedSelectedV1Plan, MAX_BENCODE_NODES, MAX_METAINFO_BYTES,
    },
};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

const ROOM: &str = "release-room-123";
const ROOT: [u8; 32] = [7; 32];

struct Package {
    _temp: tempfile::TempDir,
    source: PathBuf,
    torrent: PathBuf,
}
impl Package {
    fn new(tracker: Option<u16>, large: bool) -> Result<Self> {
        Self::with_text_and_index(tracker, large, b"Private legal document", &json!({}))
    }
    fn with_text_and_index(
        tracker: Option<u16>,
        large: bool,
        legal: &[u8],
        index: &Value,
    ) -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        fs::create_dir_all(input.join("nested"))?;
        fs::write(input.join("empty.txt"), [])?;
        fs::write(
            input.join("nested/legal.txt"),
            if large {
                vec![b'a'; 180_000]
            } else {
                legal.to_vec()
            },
        )?;
        // The search loader skips this extension; the release verifier must
        // still authenticate it, including its GCM tag and exact size.
        fs::write(
            input.join("skipped.bin"),
            if large {
                vec![0x91; 180_000]
            } else {
                vec![0x91; 137]
            },
        )?;
        let source = temp.path().join("packed");
        let packed = library::pack_with_tracker(&input, &source, &ROOT, ROOM, index, tracker)?;
        let torrent = PathBuf::from(packed["torrent"].as_str().context("Torrent filename")?);
        Ok(Self {
            _temp: temp,
            source,
            torrent,
        })
    }
    fn describe(&self) -> Result<ReleaseRef> {
        describe_package(&self.source, &self.torrent, &ROOT, ROOM, None, vec![])
    }
    fn manifest(&self) -> Result<Value> {
        let key = crypto::room_key(&ROOT, ROOM)?;
        crypto::decrypt(
            &*key,
            ROOM,
            "library-manifest",
            &serde_json::from_slice(&fs::read(self.source.join("manifest.krs.json"))?)?,
        )
    }
    fn write_manifest(&self, manifest: &Value) -> Result<()> {
        let key = crypto::room_key(&ROOT, ROOM)?;
        fs::write(
            self.source.join("manifest.krs.json"),
            serde_json::to_vec(&crypto::encrypt(&*key, ROOM, "library-manifest", manifest)?)?,
        )?;
        Ok(())
    }
    fn retorrent(&self) -> Result<TorrentHash> {
        let (raw, hash, _) = library::torrent_with_tracker(&self.source, None)?;
        fs::write(&self.torrent, raw)?;
        TorrentHash::parse(hash)
    }
}
fn error_contains<T>(result: Result<T>, expected: &str) {
    let error = match result {
        Ok(_) => panic!("Expected {expected}"),
        Err(error) => error,
    };
    assert!(
        format!("{error:#}").contains(expected),
        "Expected {expected}, got {error:#}"
    );
}

fn signed_directory(name: &str) -> Result<Value> {
    let key = SigningKey::from_slice(&[3; 32])?;
    let payload = json!({
        "version":1,"id":"advertised-room-123","name":name,
        "interest":"Legal","description":"Synthetic local index entry",
        "magnet":format!("magnet:?xt=urn:btih:{}", "a".repeat(40)),
        "archiveBytes":1,"roomUrl":"http://127.0.0.1:8787/?room=advertised-room-123",
        "updated":0,
    })
    .to_string();
    Ok(json!({"entries":[{
        "payload":payload,"signature":crypto::sign(&key,payload.as_bytes()),
        "publicKey":crypto::public_jwk(&key),
    }]}))
}

// Construct exact descriptor pins for intentionally invalid authenticated data.
// This does not use describe_package, which must itself reject those inputs.
fn unchecked_descriptor(package: &Package, manifest: &Value) -> Result<ReleaseRef> {
    let mut files = manifest["files"].as_array().context("Files array")?.clone();
    files.sort_by(|a, b| {
        a["original"]
            .as_str()
            .cmp(&b["original"].as_str())
            .then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
    });
    let mut canonical = b"kairos-approved-documents-v1\0".to_vec();
    canonical.extend(serde_json::to_vec(
        &json!({"version":1,"room":ROOM,"files":files}),
    )?);
    ReleaseRef::new(
        Digest::hash(fs::read(package.source.join("manifest.krs.json"))?),
        package.retorrent()?,
        None,
        Digest::hash(canonical),
        vec![],
    )
}

#[test]
fn integrated_loader_caches_checked_text_and_signed_directory_without_late_reads() -> Result<()> {
    let package = Package::with_text_and_index(
        None,
        false,
        b"Private approved legal document",
        &signed_directory("Approved room")?,
    )?;
    let release = package.describe()?;
    let snapshot =
        verify_and_load_package(&package.source, &package.torrent, &ROOT, ROOM, &release)?;
    assert_eq!(snapshot.summary()["document_count"], 2);
    assert_eq!(snapshot.summary()["skipped_files"], 1);
    assert_eq!(
        snapshot.summary()["release_id"],
        release.manifest_sha256.as_str()
    );
    assert!(snapshot.approval().is_none()); // The healthy checkpoint caller binds authority.
    let hits = snapshot.search("approved legal")?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].text, "Private approved legal document");
    assert_eq!(
        hits[0].version,
        crypto::hash(b"Private approved legal document")
    );
    let page = snapshot.directory_search("Approved", 0)?;
    assert_eq!(page["total"], 1);
    assert_eq!(page["entries"][0]["name"], "Approved room");
    let replacement = Package::with_text_and_index(
        None,
        false,
        b"Unapproved replacement document",
        &signed_directory("Replacement room")?,
    )?;
    for entry in fs::read_dir(&replacement.source)? {
        let entry = entry?;
        fs::copy(entry.path(), package.source.join(entry.file_name()))?;
    }
    fs::copy(&replacement.torrent, &package.torrent)?;
    error_contains(
        verify_and_load_package(&package.source, &package.torrent, &ROOT, ROOM, &release),
        "pinned release descriptor",
    );
    assert_eq!(snapshot.search("approved legal")?, hits);
    assert!(snapshot.search("replacement")?.is_empty());
    assert_eq!(snapshot.directory_search("Approved", 0)?, page);
    assert_eq!(snapshot.directory_search("Replacement", 0)?["total"], 0);
    fs::remove_dir_all(&package.source)?;
    fs::remove_file(&package.torrent)?;
    assert_eq!(snapshot.search("approved legal")?, hits);
    assert_eq!(snapshot.directory_search("Approved", 0)?, page);
    Ok(())
}

#[test]
fn integrated_loader_rejects_each_descriptor_pin_and_same_room_alternative_package() -> Result<()> {
    let package = Package::new(None, false)?;
    let release = package.describe()?;
    for field in ["manifest", "infohash", "documents"] {
        let mut wrong = release.clone();
        match field {
            "manifest" => wrong.manifest_sha256 = Digest::hash(b"unapproved manifest"),
            "infohash" => wrong.torrent_infohash = TorrentHash::parse("00".repeat(20))?,
            _ => wrong.approved_documents = Digest::hash(b"unapproved documents"),
        }
        error_contains(
            verify_and_load_package(&package.source, &package.torrent, &ROOT, ROOM, &wrong),
            "pinned release descriptor",
        );
    }
    let alternative = Package::new(None, false)?;
    let alternative_release = alternative.describe()?;
    assert_ne!(release.manifest_sha256, alternative_release.manifest_sha256);
    error_contains(
        verify_and_load_package(
            &alternative.source,
            &alternative.torrent,
            &ROOT,
            ROOM,
            &release,
        ),
        "pinned release descriptor",
    );
    error_contains(
        verify_and_load_package(&package.source, &alternative.torrent, &ROOT, ROOM, &release),
        "piece hash mismatch",
    );
    Ok(())
}

#[test]
fn integrated_loader_authenticates_nontext_gcm_even_with_matching_pieces_and_pins() -> Result<()> {
    let package = Package::new(None, true)?;
    let release = package.describe()?;
    let snapshot =
        verify_and_load_package(&package.source, &package.torrent, &ROOT, ROOM, &release)?;
    assert_eq!(snapshot.summary()["skipped_files"], 1);
    let mut manifest = package.manifest()?;
    let skipped = manifest["files"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|file| file["original"] == "skipped.bin")
        .unwrap();
    let path = package.source.join(skipped["name"].as_str().unwrap());
    let mut ciphertext = fs::read(&path)?;
    *ciphertext.last_mut().unwrap() ^= 1;
    fs::write(&path, &ciphertext)?;
    skipped["sha256"] = json!(crypto::hash(&ciphertext));
    package.write_manifest(&manifest)?;
    let pinned = unchecked_descriptor(&package, &manifest)?;
    error_contains(
        verify_and_load_package(&package.source, &package.torrent, &ROOT, ROOM, &pinned),
        "Encrypted file authentication failed",
    );
    Ok(())
}

#[test]
fn integrated_loader_rejects_authenticated_directory_with_wrong_aad() -> Result<()> {
    let package = Package::new(None, false)?;
    let key = crypto::room_key(&ROOT, ROOM)?;
    let wrong = serde_json::to_vec(&crypto::encrypt(
        &*key,
        ROOM,
        "wrong-directory-kind",
        &json!({}),
    )?)?;
    fs::write(package.source.join("directory.krs.json"), &wrong)?;
    let mut manifest = package.manifest()?;
    manifest["directory"]["sha256"] = json!(crypto::hash(&wrong));
    package.write_manifest(&manifest)?;
    let pinned = unchecked_descriptor(&package, &manifest)?;
    error_contains(
        verify_and_load_package(&package.source, &package.torrent, &ROOT, ROOM, &pinned),
        "authentication failed",
    );
    Ok(())
}

#[test]
fn integrated_loader_preserves_search_caps_without_restricting_offline_verification() -> Result<()>
{
    let package =
        Package::with_text_and_index(None, false, &vec![b'a'; MAX_DOCUMENT_BYTES + 1], &json!({}))?;
    let release = package.describe()?;
    verify_package(&package.source, &package.torrent, &ROOT, ROOM, &release)?;
    error_contains(
        verify_and_load_package(&package.source, &package.torrent, &ROOT, ROOM, &release),
        "Library text file exceeds size limit",
    );
    let invalid_utf8 = Package::with_text_and_index(None, false, &[0xff], &json!({}))?;
    let release = invalid_utf8.describe()?;
    verify_package(
        &invalid_utf8.source,
        &invalid_utf8.torrent,
        &ROOT,
        ROOM,
        &release,
    )?;
    error_contains(
        verify_and_load_package(
            &invalid_utf8.source,
            &invalid_utf8.torrent,
            &ROOT,
            ROOM,
            &release,
        ),
        "not UTF-8",
    );
    Ok(())
}

#[test]
fn native_tracker_and_no_tracker_packages_allow_renamed_root_directory() -> Result<()> {
    for tracker in [None, Some(8787)] {
        let mut package = Package::new(tracker, false)?;
        let (_, expected_infohash, _) = library::torrent_with_tracker(
            &package.source,
            tracker.map(|_| "http://localhost:8787/announce?room=release-room-123"),
        )?;
        let before = package.describe()?;
        assert_eq!(before.torrent_infohash.as_str(), expected_infohash);
        let renamed = package.source.with_file_name("renamed-root");
        fs::rename(&package.source, &renamed)?;
        package.source = renamed;
        assert_eq!(before, package.describe()?);
        let verified = verify_package(&package.source, &package.torrent, &ROOT, ROOM, &before)?;
        assert_eq!(verified.release(), &before);
        assert_eq!(verified.encrypted_file_count(), 3);
        assert_eq!(verified.file_count(), 8);
        assert_eq!(verified.pieces(), 1);
        let total = fs::read_dir(&package.source)?
            .map(|entry| Ok(entry?.metadata()?.len()))
            .collect::<Result<Vec<_>>>()?
            .iter()
            .sum::<u64>();
        assert_eq!(verified.total_bytes(), total);
        let output = serde_json::to_string(&verified)?;
        assert!(!output.contains("Private legal document"));
        assert!(!output.contains("skipped.bin"));
    }
    Ok(())
}

#[test]
fn cross_file_256k_pieces_and_skipped_binary_authenticate_completely() -> Result<()> {
    let package = Package::new(None, true)?;
    let release = package.describe()?;
    let verified = verify_package(&package.source, &package.torrent, &ROOT, ROOM, &release)?;
    assert_eq!(verified.pieces(), 2);
    assert_eq!(verified.encrypted_file_count(), 3);
    // These encrypted files are individually smaller than a piece, so the
    // native 256 KiB piece boundary necessarily spans their concatenation.
    let mut manifest = package.manifest()?;
    let skipped = manifest["files"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["original"] == "skipped.bin")
        .unwrap();
    let path = package.source.join(skipped["name"].as_str().unwrap());
    let mut raw = fs::read(&path)?;
    raw[120_000] ^= 1;
    fs::write(&path, &raw)?;
    error_contains(
        verify_package(&package.source, &package.torrent, &ROOT, ROOM, &release),
        "piece hash mismatch",
    );
    // Even freshly matching metainfo and an authenticated ciphertext digest
    // cannot turn an invalid GCM ciphertext into an approved descriptor.
    skipped["sha256"] = json!(crypto::hash(&raw));
    package.write_manifest(&manifest)?;
    package.retorrent()?;
    error_contains(package.describe(), "Encrypted file authentication failed");
    Ok(())
}

#[test]
fn exact_document_projection_is_domain_separated_sorted_and_pinned() -> Result<()> {
    let package = Package::new(None, false)?;
    let release = package.describe()?;
    let mut manifest = package.manifest()?;
    let mut files = manifest["files"].as_array().unwrap().clone();
    files.sort_by(|a, b| {
        a["original"]
            .as_str()
            .cmp(&b["original"].as_str())
            .then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
    });
    let files: Vec<_> = files.iter().map(|file| json!({
        "original":file["original"],"name":file["name"],"size":file["size"],"sha256":file["sha256"]
    })).collect();
    let mut canonical = b"kairos-approved-documents-v1\0".to_vec();
    canonical.extend(serde_json::to_vec(
        &json!({"version":1,"room":ROOM,"files":files}),
    )?);
    assert_eq!(release.approved_documents, Digest::hash(canonical));
    manifest["files"].as_array_mut().unwrap().reverse();
    package.write_manifest(&manifest)?;
    package.retorrent()?;
    let reordered = package.describe()?;
    assert_eq!(release.approved_documents, reordered.approved_documents);
    assert_ne!(release.manifest_sha256, reordered.manifest_sha256);
    error_contains(
        verify_package(&package.source, &package.torrent, &ROOT, ROOM, &release),
        "pinned release descriptor",
    );
    let mut wrong = reordered.clone();
    wrong.approved_documents = Digest::hash(b"unapproved documents");
    error_contains(
        verify_package(&package.source, &package.torrent, &ROOT, ROOM, &wrong),
        "pinned release descriptor",
    );
    Ok(())
}

#[test]
fn pinned_manifest_and_infohash_cannot_be_independently_matched_to_unrelated_files() -> Result<()> {
    let package = Package::new(None, false)?;
    let unrelated = Package::new(None, false)?;
    let release = package.describe()?;
    let other = unrelated.describe()?;
    assert_ne!(release.torrent_infohash, other.torrent_infohash);
    let mixed = ReleaseRef::new(
        release.manifest_sha256.clone(),
        other.torrent_infohash,
        None,
        release.approved_documents.clone(),
        vec![],
    )?;
    error_contains(
        verify_package(&package.source, &unrelated.torrent, &ROOT, ROOM, &mixed),
        "piece hash mismatch",
    );
    for field in ["manifest", "infohash"] {
        let mut wrong = release.clone();
        if field == "manifest" {
            wrong.manifest_sha256 = Digest::hash(b"another manifest");
        } else {
            wrong.torrent_infohash = TorrentHash::parse("00".repeat(20))?;
        }
        error_contains(
            verify_package(&package.source, &package.torrent, &ROOT, ROOM, &wrong),
            "pinned release descriptor",
        );
    }
    Ok(())
}

#[test]
fn length_tamper_missing_extra_and_empty_directory_are_rejected() -> Result<()> {
    let package = Package::new(None, false)?;
    let release = package.describe()?;
    let path = package.source.join("file-000002.krs");
    let original = fs::read(&path)?;
    let mut altered = original.clone();
    altered[18] ^= 1;
    fs::write(&path, &altered)?;
    error_contains(
        verify_package(&package.source, &package.torrent, &ROOT, ROOM, &release),
        "piece hash mismatch",
    );
    fs::write(&path, &original[..original.len() - 1])?;
    error_contains(package.describe(), "length differs from metainfo");
    altered = original.clone();
    altered.push(0);
    fs::write(&path, &altered)?;
    error_contains(package.describe(), "length differs from metainfo");
    fs::remove_file(&path)?;
    error_contains(package.describe(), "path set differs");
    fs::write(&path, &original)?;
    fs::write(package.source.join("extra.txt"), b"undeclared")?;
    error_contains(package.describe(), "path set differs");
    package.retorrent()?;
    error_contains(package.describe(), "outside the authenticated manifest");
    fs::remove_file(package.source.join("extra.txt"))?;
    fs::create_dir(package.source.join("empty-directory"))?;
    error_contains(package.describe(), "subdirectories or nonregular");
    Ok(())
}

#[test]
fn wrong_keys_room_and_unsupported_formats_are_rejected() -> Result<()> {
    let package = Package::new(None, false)?;
    error_contains(
        describe_package(
            &package.source,
            &package.torrent,
            &[8; 32],
            ROOM,
            None,
            vec![],
        ),
        "authentication failed",
    );
    error_contains(
        describe_package(
            &package.source,
            &package.torrent,
            &ROOT[..31],
            ROOM,
            None,
            vec![],
        ),
        "Invalid root key",
    );
    error_contains(
        describe_package(
            &package.source,
            &package.torrent,
            &ROOT,
            "other-room-123",
            None,
            vec![],
        ),
        "another room or format",
    );
    let release = package.describe()?;
    let mut v2 = release;
    v2.torrent_infohash = TorrentHash::parse("00".repeat(32))?;
    error_contains(
        verify_package(&package.source, &package.torrent, &ROOT, ROOM, &v2),
        "v2 release verification is unsupported",
    );
    fs::write(
        package.source.join("00-room.kairos"),
        serde_json::to_vec(&json!({"room":ROOM,"format":"kairos-encrypted-library-v2"}))?,
    )?;
    package.retorrent()?;
    error_contains(package.describe(), "another room or format");
    Ok(())
}

#[test]
fn authenticated_directory_and_file_headers_tags_and_lengths_are_required() -> Result<()> {
    let package = Package::new(None, false)?;
    let original_manifest = package.manifest()?;
    let path = package.source.join("file-000003.krs");
    let original = fs::read(&path)?;
    for mutation in ["header", "tag", "length"] {
        let mut raw = original.clone();
        match mutation {
            "header" => raw[0] ^= 1,
            "tag" => *raw.last_mut().unwrap() ^= 1,
            _ => {
                raw.pop();
            }
        }
        fs::write(&path, &raw)?;
        let mut manifest = original_manifest.clone();
        manifest["files"][2]["sha256"] = json!(crypto::hash(&raw));
        package.write_manifest(&manifest)?;
        package.retorrent()?;
        error_contains(
            package.describe(),
            match mutation {
                "header" => "Invalid encrypted file header",
                "tag" => "Encrypted file authentication failed",
                _ => "Manifest ciphertext differs",
            },
        );
    }
    fs::write(&path, &original)?;
    let path = package.source.join("directory.krs.json");
    let key = crypto::room_key(&ROOT, ROOM)?;
    // This is valid GCM data, but it is not authenticated for directory-index.
    fs::write(
        &path,
        serde_json::to_vec(&crypto::encrypt(
            &*key,
            ROOM,
            "library-manifest",
            &json!({}),
        )?)?,
    )?;
    let mut manifest = original_manifest;
    manifest["directory"]["sha256"] = json!(crypto::hash(fs::read(path)?));
    package.write_manifest(&manifest)?;
    package.retorrent()?;
    error_contains(package.describe(), "authentication failed");
    Ok(())
}

#[test]
fn strict_authenticated_manifest_descriptors_reject_aliases_duplicates_and_versions() -> Result<()>
{
    let package = Package::new(None, false)?;
    let original = package.manifest()?;
    for (change, expected) in [
        ("version", "Unsupported authenticated manifest version"),
        ("extra", "Unsupported authenticated file descriptor"),
        ("duplicate", "Duplicate or noncanonical original path"),
        ("duplicate-name", "Unsafe or duplicate encrypted filename"),
        ("path-alias", "Duplicate or noncanonical original path"),
        ("path-parent", "Unsafe library path"),
        ("path-nul", "contains NUL"),
        ("size-overflow", "Encrypted length overflow"),
        ("digest-alias", "lowercase hexadecimal"),
        (
            "directory-extra",
            "Unsupported authenticated directory descriptor",
        ),
    ] {
        let mut manifest = original.clone();
        match change {
            "version" => manifest["version"] = json!(2),
            "extra" => manifest["files"][0]["future"] = json!(true),
            "duplicate" => {
                let duplicate = manifest["files"][0].clone();
                manifest["files"].as_array_mut().unwrap().push(duplicate);
            }
            "duplicate-name" => manifest["files"][1]["name"] = manifest["files"][0]["name"].clone(),
            "path-alias" => manifest["files"][0]["original"] = json!("nested//alias.txt"),
            "path-parent" => manifest["files"][0]["original"] = json!("../escape.txt"),
            "path-nul" => manifest["files"][0]["original"] = json!("bad\u{0}name"),
            "size-overflow" => manifest["files"][0]["size"] = json!(u64::MAX),
            "digest-alias" => manifest["files"][0]["sha256"] = json!("AA".repeat(32)),
            _ => manifest["directory"]["future"] = json!(true),
        }
        package.write_manifest(&manifest)?;
        package.retorrent()?;
        error_contains(package.describe(), expected);
    }
    Ok(())
}

#[test]
fn parent_and_proposal_refs_are_preserved_but_require_governance_for_lineage() -> Result<()> {
    let package = Package::new(None, false)?;
    let parent = Digest::hash(b"governance parent release");
    let mut refs = vec![Digest::hash(b"proposal one"), Digest::hash(b"proposal two")];
    refs.sort();
    let mut unsorted = refs.clone();
    unsorted.reverse();
    let release = describe_package(
        &package.source,
        &package.torrent,
        &ROOT,
        ROOM,
        Some(parent.clone()),
        unsorted,
    )?;
    assert_eq!(release.parent_release, Some(parent));
    assert_eq!(release.proposal_refs, refs);
    assert_eq!(
        verify_package(&package.source, &package.torrent, &ROOT, ROOM, &release)?.release(),
        &release
    );
    // Package bytes alone cannot establish ancestry: candidate evaluation must
    // independently compare this reference to its verified checkpoint.
    let mut different_parent = release.clone();
    different_parent.parent_release = Some(Digest::hash(b"another claimed parent"));
    verify_package(
        &package.source,
        &package.torrent,
        &ROOT,
        ROOM,
        &different_parent,
    )?;
    let duplicate = vec![refs[0].clone(), refs[0].clone()];
    assert!(describe_package(
        &package.source,
        &package.torrent,
        &ROOT,
        ROOM,
        None,
        duplicate
    )
    .is_err());
    let mut invalid = release;
    invalid.proposal_refs.reverse();
    assert!(verify_package(&package.source, &package.torrent, &ROOT, ROOM, &invalid).is_err());
    Ok(())
}

// A tiny encoder builds hostile inputs without duplicating the production
// parser, and without trusting another permissive bencode implementation.
enum Bencode {
    Bytes(Vec<u8>),
    Integer(u64),
    List(Vec<Bencode>),
    Dict(BTreeMap<Vec<u8>, Bencode>),
}
impl Bencode {
    fn bytes(value: impl AsRef<[u8]>) -> Self {
        Self::Bytes(value.as_ref().to_vec())
    }
    fn dict(entries: impl IntoIterator<Item = (&'static str, Bencode)>) -> Self {
        Self::Dict(
            entries
                .into_iter()
                .map(|(key, value)| (key.as_bytes().to_vec(), value))
                .collect(),
        )
    }
    fn write(&self, output: &mut Vec<u8>) {
        match self {
            Self::Bytes(value) => {
                output.extend(format!("{}:", value.len()).as_bytes());
                output.extend(value);
            }
            Self::Integer(value) => output.extend(format!("i{value}e").as_bytes()),
            Self::List(values) => {
                output.push(b'l');
                for value in values {
                    value.write(output);
                }
                output.push(b'e');
            }
            Self::Dict(values) => {
                output.push(b'd');
                for (key, value) in values {
                    Self::bytes(key).write(output);
                    value.write(output);
                }
                output.push(b'e');
            }
        }
    }
    fn encoded(&self) -> Vec<u8> {
        let mut output = vec![];
        self.write(&mut output);
        output
    }
}
fn info(files: Vec<(Vec<u8>, u64)>, piece_length: u64, hashes: Vec<u8>) -> Bencode {
    Bencode::dict([
        (
            "files",
            Bencode::List(
                files
                    .into_iter()
                    .map(|(path, length)| {
                        Bencode::dict([
                            ("length", Bencode::Integer(length)),
                            ("path", Bencode::List(vec![Bencode::bytes(path)])),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("name", Bencode::bytes("native-package")),
        ("piece length", Bencode::Integer(piece_length)),
        ("pieces", Bencode::bytes(hashes)),
    ])
}
fn fake_info() -> Bencode {
    info(vec![(b"file-000001.krs".to_vec(), 1)], 1, vec![0; 20])
}
fn top(info: Bencode) -> Vec<u8> {
    Bencode::dict([("info", info)]).encoded()
}

#[test]
fn canonical_bencode_limits_reject_duplicates_unsigned_aliases_depth_and_nodes() -> Result<()> {
    let package = Package::new(None, false)?;
    let mut trailing = top(fake_info());
    trailing.push(b'e');
    let mut deep = vec![b'l'; 17];
    deep.extend(b"0:");
    deep.extend(vec![b'e'; 17]);
    let mut nodes = vec![b'l'];
    for _ in 0..MAX_BENCODE_NODES {
        nodes.extend(b"0:");
    }
    nodes.push(b'e');
    for (raw, expected) in [
        (b"d1:ai0e1:ai0ee".to_vec(), "sorted and unique"),
        (b"d1:zi0e1:ai0ee".to_vec(), "sorted and unique"),
        (b"d04:infodee".to_vec(), "Noncanonical unsigned"),
        (b"d4:infoi-1ee".to_vec(), "Noncanonical unsigned"),
        (b"d4:infoi01ee".to_vec(), "Noncanonical unsigned"),
        (b"d4:infoi18446744073709551616ee".to_vec(), "overflow"),
        (b"18446744073709551616:".to_vec(), "overflow"),
        (b"9999999:x".to_vec(), "Truncated bencode"),
        (trailing, "Trailing bencode bytes"),
        (deep, "depth limit"),
        (nodes, "node budget exceeded"),
    ] {
        fs::write(&package.torrent, raw)?;
        error_contains(package.describe(), expected);
    }
    let large = fs::File::create(&package.torrent)?;
    large.set_len(MAX_METAINFO_BYTES + 1)?;
    error_contains(package.describe(), "size limit");
    Ok(())
}

#[test]
fn metainfo_rejects_unsafe_duplicate_paths_and_checked_size_piece_errors() -> Result<()> {
    let package = Package::new(None, false)?;
    for path in [
        b"..".as_slice(),
        b".".as_slice(),
        b"".as_slice(),
        b"/escape".as_slice(),
        b"a/b".as_slice(),
        b"a\\b".as_slice(),
        b"a:b".as_slice(),
        b"a\0b".as_slice(),
        b"CON.txt".as_slice(),
        b"trailing.".as_slice(),
        b"trailing ".as_slice(),
    ] {
        fs::write(
            &package.torrent,
            top(info(vec![(path.to_vec(), 1)], 1, vec![0; 20])),
        )?;
        error_contains(package.describe(), "Unsafe");
    }
    fs::write(
        &package.torrent,
        top(info(vec![(vec![0xff], 1)], 1, vec![0; 20])),
    )?;
    error_contains(package.describe(), "must be UTF-8");
    for (files, length, hashes, expected) in [
        (
            vec![(b"a".to_vec(), 1), (b"a".to_vec(), 1)],
            1,
            vec![0; 40],
            "Duplicate",
        ),
        (
            vec![(b"a".to_vec(), u64::MAX), (b"b".to_vec(), 1)],
            1,
            vec![],
            "total length overflow",
        ),
        (vec![(b"a".to_vec(), 1)], 0, vec![0; 20], "must be positive"),
        (
            vec![(b"a".to_vec(), 1)],
            1,
            vec![0; 19],
            "Invalid v1 piece hash list",
        ),
        (
            vec![(b"a".to_vec(), 2)],
            1,
            vec![0; 20],
            "Piece count does not match",
        ),
    ] {
        fs::write(&package.torrent, top(info(files, length, hashes)))?;
        error_contains(package.describe(), expected);
    }
    Ok(())
}

#[test]
fn metainfo_v2_single_file_and_symlink_attributes_are_explicitly_unsupported() -> Result<()> {
    let package = Package::new(None, false)?;
    for field in ["meta version", "file tree", "length"] {
        let mut value = fake_info();
        if let Bencode::Dict(map) = &mut value {
            map.insert(field.as_bytes().to_vec(), Bencode::Integer(2));
        }
        fs::write(&package.torrent, top(value))?;
        error_contains(
            package.describe(),
            if field == "length" {
                "Single-file torrents are unsupported"
            } else {
                "v2 metainfo is unsupported"
            },
        );
    }
    for field in ["attr", "symlink path"] {
        let mut value = fake_info();
        if let Bencode::Dict(map) = &mut value {
            if let Bencode::List(files) = map.get_mut(b"files".as_slice()).unwrap() {
                if let Bencode::Dict(file) = &mut files[0] {
                    file.insert(field.as_bytes().to_vec(), Bencode::bytes("l"));
                }
            }
        }
        fs::write(&package.torrent, top(value))?;
        error_contains(package.describe(), "symlinks/attributes are unsupported");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn source_file_and_metainfo_symlinks_and_nonregular_entries_are_rejected() -> Result<()> {
    use std::os::unix::fs::symlink;
    let package = Package::new(None, false)?;
    let alias = package.source.with_file_name("source-alias");
    symlink(&package.source, &alias)?;
    error_contains(
        describe_package(&alias, &package.torrent, &ROOT, ROOM, None, vec![]),
        "without a symlink",
    );
    let alias = package.torrent.with_file_name("torrent-alias");
    symlink(&package.torrent, &alias)?;
    assert!(describe_package(&package.source, &alias, &ROOT, ROOM, None, vec![]).is_err());
    let path = package.source.join("file-000003.krs");
    let moved = package.source.with_file_name("moved.krs");
    fs::rename(&path, &moved)?;
    symlink(&moved, &path)?;
    error_contains(package.describe(), "symlinks, subdirectories or nonregular");
    fs::remove_file(&path)?;
    fs::rename(&moved, &path)?;
    // A FIFO must fail during path inspection without opening or blocking.
    let fifo = package.source.join("fifo");
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let fifo_name = CString::new(fifo.as_os_str().as_bytes())?;
    assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
    error_contains(package.describe(), "nonregular");
    Ok(())
}

const V1_PIECE_BYTES: usize = 256 * 1024;

fn selected_piece_fixture(files: &[(&str, &[u8])]) -> Result<tempfile::TempDir> {
    let folder = tempfile::tempdir()?;
    for (name, bytes) in files {
        fs::write(folder.path().join(name), bytes)?;
    }
    Ok(folder)
}

#[test]
fn selected_v1_ingress_verifies_full_boundary_bytes_under_exact_membership() -> Result<()> {
    let before = [0x01; 4];
    let selected = vec![0x02; V1_PIECE_BYTES + 5];
    let gap = vec![0x03; 2 * V1_PIECE_BYTES - 9];
    let folder = selected_piece_fixture(&[
        ("a-before", &before),
        ("b-selected", &selected),
        ("c-gap", &gap),
    ])?;
    let (raw, infohash, _) = library::torrent(folder.path())?;
    let infohash = TorrentHash::parse(infohash)?;
    let pin = Digest::hash(&raw);
    let requested = [PathBuf::from("b-selected")];
    let plan = VerifiedSelectedV1Plan::new(&raw, &pin, &infohash, &requested)?;
    assert_eq!(plan.metainfo_sha256(), &pin);
    assert_eq!(
        plan.plan(),
        &plan_selected_v1_pieces(&raw, &infohash, &requested)?
    );

    let split = V1_PIECE_BYTES - before.len();
    let piece0 = [&before[..], &selected[..split]].concat();
    let first = plan.verify_piece(0, &piece0)?;
    assert_eq!(plan.piece_len(0)?, V1_PIECE_BYTES as u64);
    assert_eq!(first.index(), 0);
    assert_eq!(first.selection().plan().infohash, infohash);
    assert_eq!(first.bytes(), piece0);
    assert_eq!(first.boundary_bytes(), before.len() as u64);
    let first_slice = first.selected_file_slices().collect::<Vec<_>>();
    assert_eq!(first_slice.len(), 1);
    assert_eq!(first_slice[0].file.path, Path::new("b-selected"));
    assert_eq!(first_slice[0].offset_in_file, 0);
    assert_eq!(first_slice[0].bytes, &selected[..split]);

    let piece1 = [&selected[split..], &gap[..V1_PIECE_BYTES - 9]].concat();
    let second = plan.verify_piece(1, &piece1)?;
    assert_eq!(plan.piece_len(1)?, V1_PIECE_BYTES as u64);
    let second_slice = second.selected_file_slices().collect::<Vec<_>>();
    assert_eq!(second_slice.len(), 1);
    assert_eq!(second_slice[0].file.path, Path::new("b-selected"));
    assert_eq!(second_slice[0].offset_in_file, split as u64);
    assert_eq!(second_slice[0].bytes, &selected[split..]);
    assert_eq!(second.boundary_bytes(), (V1_PIECE_BYTES - 9) as u64);

    error_contains(
        plan.verify_piece(1, &selected[split..]),
        "incorrect full length",
    );
    let mut changed = piece1;
    changed[V1_PIECE_BYTES - 1] ^= 1;
    error_contains(plan.verify_piece(1, &changed), "piece hash mismatch");
    error_contains(plan.verify_piece(1, &piece0), "piece hash mismatch");
    error_contains(
        plan.verify_piece(2, &gap[V1_PIECE_BYTES - 9..]),
        "outside the selected",
    );
    assert!(plan.piece_len(u64::MAX).is_err());
    Ok(())
}

#[test]
fn selected_v1_ingress_checks_short_tail_and_exact_file_boundaries() -> Result<()> {
    let block = vec![0x11; V1_PIECE_BYTES];
    let folder = selected_piece_fixture(&[
        ("a-exact", &block),
        ("b-empty", &[]),
        ("c-selected", &[0x23, 0x31]),
        ("d-tail", &[0x42, 0x51, 0x60]),
    ])?;
    let (raw, infohash, _) = library::torrent(folder.path())?;
    let infohash = TorrentHash::parse(infohash)?;
    let pin = Digest::hash(&raw);
    let tail = [0x23, 0x31, 0x42, 0x51, 0x60];
    let exact = VerifiedSelectedV1Plan::new(
        &raw,
        &pin,
        &infohash,
        &["a-exact", "b-empty"].map(PathBuf::from),
    )?;
    assert_eq!(exact.verify_piece(0, &block)?.boundary_bytes(), 0);
    error_contains(exact.verify_piece(1, &tail), "outside the selected");
    let empty = VerifiedSelectedV1Plan::new(&raw, &pin, &infohash, &[PathBuf::from("b-empty")])?;
    assert_eq!(empty.plan().required_pieces, 0);
    error_contains(empty.verify_piece(1, &tail), "outside the selected");

    let selected =
        VerifiedSelectedV1Plan::new(&raw, &pin, &infohash, &[PathBuf::from("c-selected")])?;
    assert_eq!(selected.piece_len(1)?, 5);
    let piece = selected.verify_piece(1, &tail)?;
    assert_eq!(piece.boundary_bytes(), 3);
    let slice = piece.selected_file_slices().collect::<Vec<_>>();
    assert_eq!(slice.len(), 1);
    assert_eq!(slice[0].file.path, Path::new("c-selected"));
    assert_eq!(slice[0].offset_in_file, 0);
    assert_eq!(slice[0].bytes, &tail[..2]);
    error_contains(
        selected.verify_piece(1, &tail[..4]),
        "incorrect full length",
    );
    let mut padded = vec![0; V1_PIECE_BYTES];
    padded[..5].copy_from_slice(&tail);
    error_contains(selected.verify_piece(1, &padded), "incorrect full length");
    Ok(())
}

#[test]
fn selected_v1_ingress_pins_outer_metadata_infohash_and_path_spelling() -> Result<()> {
    let folder = selected_piece_fixture(&[("a", b"native")])?;
    let (raw, infohash, _) = library::torrent(folder.path())?;
    let infohash = TorrentHash::parse(infohash)?;
    let pin = Digest::hash(&raw);
    let selected = [PathBuf::from("a")];
    let (with_announce, unchanged, _) =
        library::torrent_with_tracker(folder.path(), Some("http://127.0.0.1:8787/announce"))?;
    assert_ne!(Digest::hash(&with_announce), pin);
    assert_eq!(unchanged, infohash.as_str());
    assert!(plan_selected_v1_pieces(&with_announce, &infohash, &selected).is_ok());
    error_contains(
        VerifiedSelectedV1Plan::new(&with_announce, &pin, &infohash, &selected),
        "full-file SHA-256",
    );
    let foreign = TorrentHash::parse("0".repeat(40))?;
    error_contains(
        VerifiedSelectedV1Plan::new(&raw, &pin, &foreign, &selected),
        "selected v1 infohash",
    );
    for path in ["./a", "a/", "missing"] {
        error_contains(
            VerifiedSelectedV1Plan::new(&raw, &pin, &infohash, &[PathBuf::from(path)]),
            "absent from metainfo",
        );
    }
    let mut malformed = raw;
    malformed.push(b'e');
    error_contains(
        VerifiedSelectedV1Plan::new(&malformed, &Digest::hash(&malformed), &infohash, &selected),
        "Trailing bencode bytes",
    );
    Ok(())
}
