//! Bounded, local-only cited search of an authenticated encrypted library release.
//!
//! The legacy loader authenticates supported text. Governed loading supplies a
//! fully verified package's authenticated directory and text to the pure
//! assembler, then binds the snapshot to a healthy verified checkpoint.
use crate::{
    crypto, library, peer_directory,
    peer_governance::{Checkpoint, Digest, TorrentHash},
    search,
};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, collections::HashSet, path::Path};
use zeroize::Zeroizing;

pub const MAX_DOCUMENTS: usize = 500;
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;
pub const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_PASSAGES: usize = 20_000;
pub const MAX_ORIGINAL_PATH_BYTES: usize = 1024;
pub const MAX_ENCRYPTED_NAME_BYTES: usize = 32;

/// Validated, owned metadata for a selected text file. This is a load plan, not
/// evidence that the corresponding ciphertext or plaintext has authenticated.
pub(crate) struct TextSpec {
    pub(crate) original: String,
    pub(crate) name: String,
    pub(crate) size: u64,
    pub(crate) sha256: String,
}

pub(crate) struct SnapshotPlan {
    supported: Vec<TextSpec>,
    text_bytes: usize,
    skipped_files: usize,
}
impl SnapshotPlan {
    /// Validate every descriptor and all text budgets before payload loading.
    /// This method performs no filesystem access and retains no room key.
    pub(crate) fn from_manifest(manifest: &Value) -> Result<Self> {
        let files = manifest["files"]
            .as_array()
            .context("Invalid library manifest")?;
        ensure!(
            files.len() <= 100_000,
            "Manifest exceeds library file limit"
        );
        let mut names = HashSet::new();
        let mut originals = HashSet::new();
        let mut supported = Vec::new();
        let mut text_bytes = 0usize;
        let mut skipped_files = 0;
        for file in files {
            let object = file.as_object().context("Manifest file object required")?;
            ensure!(
                object.len() == 4
                    && ["original", "name", "size", "sha256"]
                        .iter()
                        .all(|key| object.contains_key(*key)),
                "Unsupported authenticated file descriptor"
            );
            let original = file["original"]
                .as_str()
                .context("Original filename required")?;
            ensure!(
                original.len() <= MAX_ORIGINAL_PATH_BYTES,
                "Original library path exceeds size limit"
            );
            ensure!(
                !original.contains('\0'),
                "Original library path contains NUL"
            );
            let relative = library::relative(original)?;
            let normalized = relative
                .components()
                .map(|part| {
                    part.as_os_str()
                        .to_str()
                        .context("Library path must be UTF-8")
                })
                .collect::<Result<Vec<_>>>()?
                .join("/");
            ensure!(normalized == original, "Noncanonical original library path");
            ensure!(
                originals.insert(relative.clone()),
                "Duplicate original library path"
            );
            let name = file["name"]
                .as_str()
                .context("Encrypted filename required")?;
            ensure!(
                name.len() <= MAX_ENCRYPTED_NAME_BYTES,
                "Encrypted library filename exceeds size limit"
            );
            ensure!(library::encrypted_name(name), "Unsafe encrypted filename");
            ensure!(names.insert(name), "Duplicate encrypted library filename");
            let size = file["size"].as_u64().context("File length required")?;
            size.checked_add(32).context("Encrypted length overflow")?;
            let hash = file["sha256"]
                .as_str()
                .context("Encrypted file digest required")?;
            Digest::parse(hash).context("Invalid encrypted file digest")?;
            let extension = relative
                .extension()
                .and_then(|extension| extension.to_str())
                .unwrap_or_default();
            if !extension.eq_ignore_ascii_case("txt") && !extension.eq_ignore_ascii_case("md") {
                skipped_files += 1;
                continue;
            }
            ensure!(
                supported.len() < MAX_DOCUMENTS,
                "Library exceeds supported document limit"
            );
            ensure!(
                size <= MAX_DOCUMENT_BYTES as u64,
                "Library text file exceeds size limit"
            );
            text_bytes = text_bytes
                .checked_add(size as usize)
                .context("Library text size overflow")?;
            ensure!(
                text_bytes <= MAX_TEXT_BYTES,
                "Library exceeds total text size limit"
            );
            supported.push(TextSpec {
                original: original.into(),
                name: name.into(),
                size,
                sha256: hash.into(),
            });
        }
        Ok(Self {
            supported,
            text_bytes,
            skipped_files,
        })
    }

    pub(crate) fn supported(&self) -> &[TextSpec] {
        &self.supported
    }
}

/// The exact approval selected when this immutable snapshot was loaded. It
/// neither indicates current journal health nor enforces live peer admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LoadedApproval {
    pub genesis_id: Digest,
    pub checkpoint_id: Digest,
    pub epoch: u64,
    pub release_id: Digest,
    pub manifest_sha256: Digest,
    pub torrent_infohash: TorrentHash,
    pub approved_documents: Digest,
}

/// A complete immutable text corpus and authenticated directory. Plaintext is
/// retained only in memory; loading never writes it or modifies the package.
pub struct Snapshot {
    index: search::Index,
    directory: peer_directory::Directory,
    document_count: usize,
    text_bytes: usize,
    skipped_files: usize,
    /// The raw encrypted manifest digest, preserved for legacy callers.
    release_id: String,
    room: String,
    approval: Option<LoadedApproval>,
}
impl Snapshot {
    /// Immutable authenticated text, for compiled local work only. No room root
    /// or mutable package path is retained or supplied to a child task.
    pub(crate) fn documents(&self) -> &[search::Document] {
        self.index.documents()
    }

    pub fn load(source: &Path, root: &[u8], room: &str) -> Result<Self> {
        ensure!(crate::valid_id(room), "Invalid room ID");
        ensure!(source.is_dir(), "Library source must be a directory");
        let (manifest, release_id) = library::authenticated_manifest(source, root, room)?;
        let plan = SnapshotPlan::from_manifest(&manifest)?;
        let directory = peer_directory::Directory::from_index(&library::index_from_manifest(
            source, root, room, &manifest,
        )?)?;
        let key = crypto::derive(root, room.as_bytes(), b"KRS-library-files-v1")?;
        let mut texts = BTreeMap::new();
        for spec in plan.supported() {
            let plaintext = library::bounded_plaintext(
                &source.join(&spec.name),
                &*key,
                &format!("{room}:file:{}", spec.name),
                spec.size,
                &spec.sha256,
                MAX_DOCUMENT_BYTES,
            )
            .with_context(|| format!("Unable to load library text {}", spec.original))?;
            texts.insert(spec.name.clone(), Zeroizing::new(plaintext));
        }
        Self::assemble(plan, room, directory, release_id, texts)
    }

    /// Assemble only previously authenticated text and directory data. No file
    /// path or key is accepted, so this method cannot reread mutable files.
    pub(crate) fn assemble(
        plan: SnapshotPlan,
        room: &str,
        directory: peer_directory::Directory,
        manifest_digest: String,
        texts: BTreeMap<String, Zeroizing<Vec<u8>>>,
    ) -> Result<Self> {
        ensure!(crate::valid_id(room), "Invalid room ID");
        Digest::parse(manifest_digest.clone()).context("Invalid manifest digest")?;
        ensure!(
            texts.len() == plan.supported.len(),
            "Captured text set differs from selected library files"
        );
        // Validate the complete capture set while every byte buffer remains
        // zeroizing. No ordinary document String exists on these error paths.
        for spec in plan.supported() {
            let bytes = texts
                .get(&spec.name)
                .context("Selected library text capture missing")?;
            ensure!(
                bytes.len() as u64 == spec.size,
                "Captured library text length mismatch"
            );
            std::str::from_utf8(bytes)
                .with_context(|| format!("Library text is not UTF-8: {}", spec.original))?;
        }
        let mut documents = Vec::with_capacity(plan.supported.len());
        for spec in plan.supported() {
            let bytes = &texts[&spec.name];
            let text = std::str::from_utf8(bytes)?.to_owned();
            documents.push(search::Document {
                id: crypto::hash(format!("{room}:library:{}", spec.original)),
                title: spec.original.clone(),
                source: spec.original.clone(),
                version: crypto::hash(bytes.as_slice()),
                text,
            });
        }
        Ok(Self {
            document_count: documents.len(),
            index: search::Index::with_limit(documents, MAX_PASSAGES)?,
            directory,
            text_bytes: plan.text_bytes,
            skipped_files: plan.skipped_files,
            release_id: manifest_digest,
            room: room.into(),
            approval: None,
        })
    }

    /// Called only by the guarded console after complete selected-package
    /// verification. This does not replace the console's current health check.
    pub(crate) fn bind_approval(mut self, checkpoint: &Checkpoint) -> Result<Self> {
        ensure!(self.approval.is_none(), "Library approval is already bound");
        ensure!(
            checkpoint.room() == self.room,
            "Library approval room mismatch"
        );
        let release = checkpoint
            .release()
            .context("Governance checkpoint has no selected library release")?;
        release.validate()?;
        ensure!(
            Digest::parse(self.release_id.clone())? == release.manifest_sha256,
            "Loaded manifest differs from selected approved release"
        );
        self.approval = Some(LoadedApproval {
            genesis_id: checkpoint.genesis_id().clone(),
            checkpoint_id: checkpoint.id().clone(),
            epoch: checkpoint.epoch(),
            release_id: release.id()?,
            manifest_sha256: release.manifest_sha256.clone(),
            torrent_infohash: release.torrent_infohash.clone(),
            approved_documents: release.approved_documents.clone(),
        });
        Ok(self)
    }

    pub fn approval(&self) -> Option<&LoadedApproval> {
        self.approval.as_ref()
    }

    pub fn summary(&self) -> Value {
        let mut summary = json!({
            "status": "loaded",
            "document_count": self.document_count,
            "text_bytes": self.text_bytes,
            "skipped_files": self.skipped_files,
            "release_id": self.release_id,
        });
        if let Some(approval) = self.approval() {
            summary["loaded_library"] = json!(approval);
            summary["data_scope"] = json!("approved_at_startup");
        }
        summary
    }

    pub fn search(&self, query: &str) -> Result<Vec<search::Hit>> {
        self.index.search(query)
    }

    pub fn directory_summary(&self) -> Value {
        self.directory.summary()
    }

    pub fn directory_search(&self, query: &str, offset: usize) -> Result<Value> {
        self.directory.search(query, offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_governance::{
        Genesis, Member, PinnedGenesis, Policy, PublicKey, Quorums, ReleaseRef, Role,
    };
    use p256::ecdsa::SigningKey;
    use std::fs;

    const ROOM: &str = "snapshot-assembly-room";
    const ROOT: [u8; 32] = [19; 32];

    struct AuthenticatedInputs {
        temp: tempfile::TempDir,
        manifest: Value,
        manifest_digest: String,
        directory: Value,
        texts: BTreeMap<String, Zeroizing<Vec<u8>>>,
    }
    impl AuthenticatedInputs {
        fn new(text: &[u8]) -> Result<Self> {
            let temp = tempfile::tempdir()?;
            let source = temp.path().join("source");
            fs::create_dir(&source)?;
            fs::write(source.join("astro.txt"), text)?;
            fs::write(source.join("empty.MD"), b"")?;
            fs::write(source.join("skipped.bin"), [0, 255, 1])?;
            let packed = temp.path().join("packed");
            library::pack_with_tracker(&source, &packed, &ROOT, ROOM, &json!({}), None)?;
            let (manifest, manifest_digest) =
                library::authenticated_manifest(&packed, &ROOT, ROOM)?;
            let directory = library::index_from_manifest(&packed, &ROOT, ROOM, &manifest)?;
            let plan = SnapshotPlan::from_manifest(&manifest)?;
            let key = crypto::derive(&ROOT, ROOM.as_bytes(), b"KRS-library-files-v1")?;
            let mut texts = BTreeMap::new();
            for spec in plan.supported() {
                texts.insert(
                    spec.name.clone(),
                    Zeroizing::new(library::bounded_plaintext(
                        &packed.join(&spec.name),
                        &*key,
                        &format!("{ROOM}:file:{}", spec.name),
                        spec.size,
                        &spec.sha256,
                        MAX_DOCUMENT_BYTES,
                    )?),
                );
            }
            Ok(Self {
                temp,
                manifest,
                manifest_digest,
                directory,
                texts,
            })
        }
        fn assemble(&self, texts: BTreeMap<String, Zeroizing<Vec<u8>>>) -> Result<Snapshot> {
            Snapshot::assemble(
                SnapshotPlan::from_manifest(&self.manifest)?,
                ROOM,
                peer_directory::Directory::from_index(&self.directory)?,
                self.manifest_digest.clone(),
                texts,
            )
        }
        fn release(&self) -> Result<ReleaseRef> {
            ReleaseRef::new(
                Digest::parse(self.manifest_digest.clone())?,
                TorrentHash::parse("1".repeat(40))?,
                None,
                Digest::hash(b"unit-test selected descriptor"),
                vec![],
            )
        }
    }

    fn checkpoint(room: &str, release: Option<ReleaseRef>) -> Result<Checkpoint> {
        let key = SigningKey::from_slice(&[13; 32])?;
        let policy = Policy::new(
            vec![Member {
                key: PublicKey::from_signing_key(&key),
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
        let genesis = Genesis::new(room, policy, release)?;
        let proof = genesis.sign_possession(&key)?;
        let pin = genesis.id()?;
        PinnedGenesis::new(genesis, vec![proof])?.verify(&pin)
    }

    #[test]
    fn pure_assembly_uses_owned_authenticated_inputs_after_package_removal() -> Result<()> {
        let text = "Astronomy science 🌌.\n\nExact cited text.";
        let inputs = AuthenticatedInputs::new(text.as_bytes())?;
        fs::remove_dir_all(inputs.temp.path().join("packed"))?;
        let snapshot = inputs.assemble(inputs.texts.clone())?;
        assert!(snapshot.approval().is_none());
        assert_eq!(
            snapshot.summary(),
            json!({
                "status":"loaded", "document_count":2, "text_bytes":text.len(),
                "skipped_files":1, "release_id":inputs.manifest_digest,
            })
        );
        let hits = snapshot.search("astronomy")?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].source, "astro.txt");
        assert_eq!(hits[0].version, crypto::hash(text.as_bytes()));
        let utf16 = text.encode_utf16().collect::<Vec<_>>();
        assert_eq!(
            String::from_utf16(&utf16[hits[0].start..hits[0].end])?,
            hits[0].text
        );
        assert_eq!(snapshot.directory_summary()["known_rooms"], 0);
        assert_eq!(snapshot.directory_search("", 0)?["entries"], json!([]));
        Ok(())
    }

    #[test]
    fn assembler_rejects_missing_extra_replaced_wrong_length_and_invalid_utf8_captures(
    ) -> Result<()> {
        let inputs = AuthenticatedInputs::new(b"Astronomy science.")?;
        let name = inputs
            .texts
            .iter()
            .find(|(_, bytes)| !bytes.is_empty())
            .unwrap()
            .0;
        let mut missing = inputs.texts.clone();
        missing.remove(name);
        assert!(inputs.assemble(missing).is_err());
        let mut extra = inputs.texts.clone();
        extra.insert("file-999999.krs".into(), Zeroizing::new(vec![]));
        assert!(inputs.assemble(extra).is_err());
        let mut replaced = inputs.texts.clone();
        let bytes = replaced.remove(name).unwrap();
        replaced.insert("file-999999.krs".into(), bytes);
        assert!(inputs.assemble(replaced).is_err());
        let mut short = inputs.texts.clone();
        short.get_mut(name).unwrap().pop();
        assert!(inputs.assemble(short).is_err());
        let mut invalid = inputs.texts.clone();
        invalid.get_mut(name).unwrap()[0] = 255;
        assert!(inputs.assemble(invalid).is_err());
        Ok(())
    }

    #[test]
    fn authenticated_capture_assembly_still_enforces_the_passage_budget() -> Result<()> {
        let text = "science\n\n".repeat(MAX_PASSAGES + 1);
        assert!(text.len() <= MAX_DOCUMENT_BYTES);
        let inputs = AuthenticatedInputs::new(text.as_bytes())?;
        let error = inputs.assemble(inputs.texts.clone()).err().unwrap();
        assert!(error.to_string().contains("passage index limit"), "{error}");
        Ok(())
    }

    #[test]
    fn approval_binding_checks_verified_checkpoint_context_and_preserves_manifest_identity(
    ) -> Result<()> {
        let inputs = AuthenticatedInputs::new(b"Astronomy science.")?;
        let release = inputs.release()?;
        let selected = checkpoint(ROOM, Some(release.clone()))?;
        fs::remove_dir_all(inputs.temp.path().join("packed"))?;
        assert!(inputs
            .assemble(inputs.texts.clone())?
            .bind_approval(&checkpoint("another-room", Some(release.clone()))?)
            .is_err());
        assert!(inputs
            .assemble(inputs.texts.clone())?
            .bind_approval(&checkpoint(ROOM, None)?)
            .is_err());
        let mut wrong = release.clone();
        wrong.manifest_sha256 = Digest::hash(b"different manifest");
        assert!(inputs
            .assemble(inputs.texts.clone())?
            .bind_approval(&checkpoint(ROOM, Some(wrong))?)
            .is_err());
        let snapshot = inputs
            .assemble(inputs.texts.clone())?
            .bind_approval(&selected)?;
        let approval = snapshot.approval().unwrap();
        assert_eq!(
            approval,
            &LoadedApproval {
                genesis_id: selected.genesis_id().clone(),
                checkpoint_id: selected.id().clone(),
                epoch: 0,
                release_id: release.id()?,
                manifest_sha256: release.manifest_sha256.clone(),
                torrent_infohash: release.torrent_infohash.clone(),
                approved_documents: release.approved_documents.clone(),
            }
        );
        let summary = snapshot.summary();
        assert_eq!(summary["release_id"], inputs.manifest_digest);
        assert_eq!(summary["loaded_library"], serde_json::to_value(approval)?);
        assert_eq!(summary["data_scope"], "approved_at_startup");
        assert!(!summary
            .to_string()
            .contains(inputs.temp.path().to_str().unwrap()));
        assert!(snapshot.bind_approval(&selected).is_err());
        Ok(())
    }
}
