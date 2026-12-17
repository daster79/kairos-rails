//! Explicit, offline verification of a complete native encrypted library package.
//!
//! This verifies bytes and authentication, never Axios approval or ancestry.
//! Parent/proposal references are supplied by the caller and checked by governance.
//! Cached search/directory snapshots use captured authenticated bytes, with no
//! later package read. Files may change after verification; the result is not an immutable FD snapshot,
//! and intermediate-directory replacement races are not excluded by this adapter.
use crate::{
    crypto, library,
    peer_governance::{Digest, ReleaseRef, TorrentHash},
    peer_library::{Snapshot, SnapshotPlan, MAX_DOCUMENT_BYTES},
};
use anyhow::{anyhow, ensure, Context, Result};
use openssl::symm::{Cipher, Crypter, Mode};
use serde::Serialize;
use sha1::{Digest as HashDigest, Sha1};
use sha2::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use walkdir::WalkDir;
use zeroize::Zeroizing;

pub const MAX_METAINFO_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_BENCODE_DEPTH: usize = 16;
pub const MAX_BENCODE_NODES: usize = 1_000_000;
pub const MAX_FILES: usize = 100_000;
const BUFFER: usize = 65_536;
const REQUIRED: [&str; 5] = [
    "00-room.kairos",
    "01-open-room.html",
    "room.json",
    "directory.krs.json",
    "manifest.krs.json",
];

#[derive(Clone, Debug, Serialize)]
pub struct VerifiedPackage {
    release: ReleaseRef,
    file_count: usize,
    encrypted_file_count: usize,
    total_bytes: u64,
    pieces: usize,
}
impl VerifiedPackage {
    pub fn release(&self) -> &ReleaseRef {
        &self.release
    }
    pub fn file_count(&self) -> usize {
        self.file_count
    }
    pub fn encrypted_file_count(&self) -> usize {
        self.encrypted_file_count
    }
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
    pub fn pieces(&self) -> usize {
        self.pieces
    }
}

enum Value<'a> {
    Bytes(&'a [u8]),
    Int(u64),
    List(Vec<Node<'a>>),
    Dict(Vec<(&'a [u8], Node<'a>)>),
}
struct Node<'a> {
    value: Value<'a>,
    start: usize,
    end: usize,
}
impl<'a> Node<'a> {
    fn bytes(&self) -> Result<&'a [u8]> {
        match &self.value {
            Value::Bytes(value) => Ok(value),
            _ => anyhow::bail!("Bencode byte string required"),
        }
    }
    fn integer(&self) -> Result<u64> {
        match &self.value {
            Value::Int(value) => Ok(*value),
            _ => anyhow::bail!("Unsigned bencode integer required"),
        }
    }
    fn list(&self) -> Result<&[Node<'a>]> {
        match &self.value {
            Value::List(value) => Ok(value),
            _ => anyhow::bail!("Bencode list required"),
        }
    }
    fn dict(&self) -> Result<&[(&'a [u8], Node<'a>)]> {
        match &self.value {
            Value::Dict(value) => Ok(value),
            _ => anyhow::bail!("Bencode dictionary required"),
        }
    }
    fn optional(&self, key: &[u8]) -> Result<Option<&Node<'a>>> {
        Ok(self
            .dict()?
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value))
    }
    fn get(&self, key: &[u8]) -> Result<&Node<'a>> {
        self.optional(key)?
            .context("Required metainfo field missing")
    }
}
struct Parser<'a> {
    raw: &'a [u8],
    at: usize,
    nodes: usize,
}
impl<'a> Parser<'a> {
    fn count(&mut self) -> Result<()> {
        self.nodes = self
            .nodes
            .checked_add(1)
            .context("Bencode node count overflow")?;
        ensure!(
            self.nodes <= MAX_BENCODE_NODES,
            "Bencode node budget exceeded"
        );
        Ok(())
    }
    fn unsigned(&mut self, delimiter: u8) -> Result<u64> {
        let start = self.at;
        let mut value = 0u64;
        while let Some(byte) = self.raw.get(self.at).copied() {
            if !byte.is_ascii_digit() {
                break;
            }
            value = value
                .checked_mul(10)
                .and_then(|value| value.checked_add(u64::from(byte - b'0')))
                .context("Bencode unsigned integer overflow")?;
            self.at += 1;
        }
        ensure!(
            self.at > start
                && !(self.at > start + 1 && self.raw[start] == b'0')
                && self.raw.get(self.at) == Some(&delimiter),
            "Noncanonical unsigned bencode number"
        );
        self.at += 1;
        Ok(value)
    }
    fn byte_string(&mut self) -> Result<&'a [u8]> {
        let length = usize::try_from(self.unsigned(b':')?)
            .context("Bencode length exceeds platform size")?;
        let end = self
            .at
            .checked_add(length)
            .context("Bencode length overflow")?;
        let value = self
            .raw
            .get(self.at..end)
            .context("Truncated bencode byte string")?;
        self.at = end;
        Ok(value)
    }
    fn node(&mut self, depth: usize) -> Result<Node<'a>> {
        ensure!(
            depth <= MAX_BENCODE_DEPTH,
            "Bencode nesting exceeds depth limit"
        );
        self.count()?;
        let start = self.at;
        let kind = *self.raw.get(self.at).context("Truncated bencode")?;
        let value = match kind {
            b'0'..=b'9' => Value::Bytes(self.byte_string()?),
            b'i' => {
                self.at += 1;
                Value::Int(self.unsigned(b'e')?)
            }
            b'l' => {
                self.at += 1;
                let mut values = Vec::new();
                while self.raw.get(self.at) != Some(&b'e') {
                    values.push(self.node(depth + 1)?);
                }
                self.at += 1;
                Value::List(values)
            }
            b'd' => {
                self.at += 1;
                let mut values = Vec::new();
                let mut previous: Option<&[u8]> = None;
                while self.raw.get(self.at) != Some(&b'e') {
                    self.count()?;
                    let key = self.byte_string()?;
                    ensure!(
                        previous.is_none_or(|previous| previous < key),
                        "Bencode dictionary keys must be sorted and unique"
                    );
                    previous = Some(key);
                    values.push((key, self.node(depth + 1)?));
                }
                self.at += 1;
                Value::Dict(values)
            }
            _ => anyhow::bail!("Invalid bencode token"),
        };
        Ok(Node {
            value,
            start,
            end: self.at,
        })
    }
}

fn component(bytes: &[u8]) -> Result<&str> {
    let value = std::str::from_utf8(bytes).context("Torrent paths must be UTF-8")?;
    ensure!(
        !value.is_empty()
            && value != "."
            && value != ".."
            && !value.contains(['/', '\\', ':', '\0'])
            && value.len() <= 1024,
        "Unsafe torrent path component"
    );
    // Device names and trailing-dot/space aliases have special meaning on Windows.
    let stem = value
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let reserved = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    ensure!(
        !value.ends_with(['.', ' ']) && !reserved.contains(&stem.as_str()),
        "Unsafe platform-dependent torrent path"
    );
    Ok(value)
}
struct TorrentFile {
    path: PathBuf,
    length: u64,
}
struct Metainfo<'a> {
    infohash: TorrentHash,
    files: Vec<TorrentFile>,
    piece_length: u64,
    hashes: &'a [u8],
    total: u64,
}
fn metainfo(raw: &[u8]) -> Result<Metainfo<'_>> {
    ensure!(
        raw.len() as u64 <= MAX_METAINFO_BYTES,
        "Metainfo exceeds 32 MiB"
    );
    let mut parser = Parser {
        raw,
        at: 0,
        nodes: 0,
    };
    let top = parser.node(0)?;
    ensure!(parser.at == raw.len(), "Trailing bencode bytes");
    let info = top.get(b"info")?;
    ensure!(
        info.optional(b"meta version")?.is_none() && info.optional(b"file tree")?.is_none(),
        "BitTorrent v2 metainfo is unsupported"
    );
    component(info.get(b"name")?.bytes()?)?;
    ensure!(
        info.optional(b"length")?.is_none(),
        "Single-file torrents are unsupported for native packages"
    );
    let files = info.get(b"files")?.list()?;
    ensure!(
        !files.is_empty() && files.len() <= MAX_FILES,
        "Use at most 100,000 package files"
    );
    let mut result = Vec::with_capacity(files.len());
    let mut paths = BTreeSet::new();
    let mut total = 0u64;
    for entry in files {
        ensure!(
            entry.optional(b"attr")?.is_none() && entry.optional(b"symlink path")?.is_none(),
            "Torrent symlinks/attributes are unsupported"
        );
        let length = entry.get(b"length")?.integer()?;
        total = total
            .checked_add(length)
            .context("Torrent total length overflow")?;
        let parts = entry.get(b"path")?.list()?;
        ensure!(
            !parts.is_empty() && parts.len() <= 128,
            "Invalid torrent file path"
        );
        let mut path = PathBuf::new();
        for part in parts {
            path.push(component(part.bytes()?)?);
        }
        ensure!(
            path.as_os_str().len() <= 4096 && paths.insert(path.clone()),
            "Duplicate or oversized torrent file path"
        );
        result.push(TorrentFile { path, length });
    }
    let piece_length = info.get(b"piece length")?.integer()?;
    ensure!(piece_length > 0, "Torrent piece length must be positive");
    let hashes = info.get(b"pieces")?.bytes()?;
    ensure!(hashes.len() % 20 == 0, "Invalid v1 piece hash list");
    let expected = total / piece_length + u64::from(!total.is_multiple_of(piece_length));
    ensure!(
        expected == u64::try_from(hashes.len() / 20)?,
        "Piece count does not match package lengths"
    );
    let infohash = TorrentHash::parse(hex::encode(Sha1::digest(&raw[info.start..info.end])))?;
    Ok(Metainfo {
        infohash,
        files: result,
        piece_length,
        hashes,
        total,
    })
}

/// A selected file in its original v1 metainfo order and concatenated byte stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SelectedV1File {
    pub index: usize,
    pub path: PathBuf,
    pub offset: u64,
    pub length: u64,
}

/// A half-open range of zero-based v1 piece indices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SelectedV1PieceRange {
    pub start: u64,
    pub end_exclusive: u64,
}

/// Metainfo geometry only. Counts describe a complete fetch of the selected
/// pieces, before considering local availability or any transport overhead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SelectedV1PiecePlan {
    pub infohash: TorrentHash,
    pub files: Vec<SelectedV1File>,
    pub piece_ranges: Vec<SelectedV1PieceRange>,
    pub piece_length: u64,
    pub selected_file_bytes: u64,
    pub required_piece_bytes: u64,
    pub boundary_bytes: u64,
    pub required_pieces: u64,
    pub total_bytes: u64,
    pub total_pieces: u64,
}

/// Plan the union of pieces needed for exact, native-relative paths under an
/// independently selected v1 infohash. Reads only metainfo. Zero-length files
/// keep their index and offset but require no pieces.
pub fn plan_selected_v1_pieces(
    raw: &[u8],
    expected_infohash: &TorrentHash,
    selected_paths: &[PathBuf],
) -> Result<SelectedV1PiecePlan> {
    let requested = selected_v1_paths(selected_paths)?;
    plan_selected_metainfo(metainfo(raw)?, expected_infohash, requested)
}

fn selected_v1_paths(selected_paths: &[PathBuf]) -> Result<BTreeSet<&OsStr>> {
    ensure!(
        (1..=MAX_FILES).contains(&selected_paths.len()),
        "Select 1–100,000 torrent paths"
    );
    let mut requested = BTreeSet::new();
    for path in selected_paths {
        // Match the exact path spelling without normalizing aliases.
        ensure!(
            requested.insert(path.as_os_str()),
            "Duplicate selected torrent path"
        );
    }
    Ok(requested)
}

fn plan_selected_metainfo(
    meta: Metainfo<'_>,
    expected_infohash: &TorrentHash,
    mut requested: BTreeSet<&OsStr>,
) -> Result<SelectedV1PiecePlan> {
    ensure!(
        &meta.infohash == expected_infohash,
        "Metainfo differs from selected v1 infohash"
    );
    let total_pieces = u64::try_from(meta.hashes.len() / 20)?;
    let mut files = Vec::with_capacity(requested.len());
    let mut piece_ranges: Vec<SelectedV1PieceRange> = Vec::new();
    let mut selected_file_bytes = 0u64;
    let mut offset = 0u64;

    for (index, file) in meta.files.into_iter().enumerate() {
        let end = offset
            .checked_add(file.length)
            .context("Torrent file offset overflow")?;
        if requested.remove(file.path.as_os_str()) {
            files.push(SelectedV1File {
                index,
                path: file.path,
                offset,
                length: file.length,
            });
            selected_file_bytes += file.length;
            if offset < end {
                let start = offset / meta.piece_length;
                let end_exclusive = (end - 1) / meta.piece_length + 1;
                if let Some(last) = piece_ranges
                    .last_mut()
                    .filter(|last| last.end_exclusive >= start)
                {
                    last.end_exclusive = end_exclusive;
                } else {
                    piece_ranges.push(SelectedV1PieceRange {
                        start,
                        end_exclusive,
                    });
                }
            }
        }
        offset = end;
    }
    ensure!(
        requested.is_empty(),
        "Selected torrent path is absent from metainfo"
    );

    let mut required_pieces = 0;
    let mut required_piece_bytes = 0;
    for range in &piece_ranges {
        let start = range.start * meta.piece_length;
        // Only the final piece can end short. Its rounded endpoint may overflow.
        let end = if range.end_exclusive == total_pieces {
            meta.total
        } else {
            range.end_exclusive * meta.piece_length
        };
        required_pieces += range.end_exclusive - range.start;
        required_piece_bytes += end - start;
    }
    Ok(SelectedV1PiecePlan {
        infohash: meta.infohash,
        files,
        piece_ranges,
        piece_length: meta.piece_length,
        selected_file_bytes,
        required_piece_bytes,
        boundary_bytes: required_piece_bytes - selected_file_bytes,
        required_pieces,
        total_bytes: meta.total,
        total_pieces,
    })
}

/// An immutable piece selection verified against independently pinned metainfo
/// bytes and a v1 infohash. The caller still selects the paths and establishes
/// current release authority and permission before any transport or adoption.
pub struct VerifiedSelectedV1Plan {
    metainfo_sha256: Digest,
    plan: SelectedV1PiecePlan,
    selected_hashes: Vec<Box<[u8]>>,
}

impl VerifiedSelectedV1Plan {
    pub fn new(
        raw: &[u8],
        expected_metainfo_sha256: &Digest,
        expected_infohash: &TorrentHash,
        selected_paths: &[PathBuf],
    ) -> Result<Self> {
        ensure!(
            raw.len() as u64 <= MAX_METAINFO_BYTES,
            "Metainfo exceeds 32 MiB"
        );
        ensure!(
            &Digest::hash(raw) == expected_metainfo_sha256,
            "Metainfo differs from selected full-file SHA-256"
        );
        let requested = selected_v1_paths(selected_paths)?;
        let meta = metainfo(raw)?;
        let hashes = meta.hashes;
        let plan = plan_selected_metainfo(meta, expected_infohash, requested)?;
        // The parser's bounded hash list has exactly one SHA-1 per piece.
        let selected_hashes = plan
            .piece_ranges
            .iter()
            .map(|range| {
                let first = usize::try_from(range.start)? * 20;
                let end = usize::try_from(range.end_exclusive)? * 20;
                Ok(hashes[first..end].into())
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            metainfo_sha256: expected_metainfo_sha256.clone(),
            plan,
            selected_hashes,
        })
    }

    pub fn metainfo_sha256(&self) -> &Digest {
        &self.metainfo_sha256
    }

    pub fn plan(&self) -> &SelectedV1PiecePlan {
        &self.plan
    }

    fn selected_range(&self, index: u64) -> Result<usize> {
        let ranges = &self.plan.piece_ranges;
        let range = ranges.partition_point(|range| range.end_exclusive <= index);
        ensure!(
            ranges.get(range).is_some_and(|range| range.start <= index),
            "Piece is outside the selected v1 file ranges"
        );
        Ok(range)
    }

    fn piece_span(&self, index: u64) -> (u64, u64) {
        // Membership establishes that start is in the stream. Subtract before
        // capping the length, since the nominal final endpoint may overflow.
        let start = index * self.plan.piece_length;
        let length = self.plan.piece_length.min(self.plan.total_bytes - start);
        (start, length)
    }

    /// Exact full transport length, including spill from neighboring files.
    pub fn piece_len(&self, index: u64) -> Result<u64> {
        self.selected_range(index)?;
        Ok(self.piece_span(index).1)
    }

    /// Authenticate one complete selected v1 piece, including its boundary spill.
    /// A successful check neither credits an attempt nor authenticates IQS1
    /// content, selects a current release, or authorizes visibility.
    pub fn verify_piece<'a>(
        &'a self,
        index: u64,
        bytes: &'a [u8],
    ) -> Result<VerifiedSelectedV1Piece<'a>> {
        let range = self.selected_range(index)?;
        let (start, length) = self.piece_span(index);
        ensure!(
            bytes.len() as u64 == length,
            "Selected v1 piece has an incorrect full length"
        );
        let offset = usize::try_from(index - self.plan.piece_ranges[range].start)? * 20;
        ensure!(
            Sha1::digest(bytes)[..] == self.selected_hashes[range][offset..offset + 20],
            "Selected v1 piece hash mismatch"
        );
        Ok(VerifiedSelectedV1Piece {
            selection: self,
            index,
            start,
            bytes,
        })
    }
}

/// Borrowed evidence for exact v1 transport bytes under one pinned selection.
/// Neighboring bytes are verified as part of the piece, with file-local output
/// available only for files within the selection.
pub struct VerifiedSelectedV1Piece<'a> {
    selection: &'a VerifiedSelectedV1Plan,
    index: u64,
    start: u64,
    bytes: &'a [u8],
}

/// Contiguous bytes of one selected file within a verified piece.
pub struct SelectedV1FileSlice<'a> {
    pub file: &'a SelectedV1File,
    pub offset_in_file: u64,
    pub bytes: &'a [u8],
}

impl VerifiedSelectedV1Piece<'_> {
    pub fn selection(&self) -> &VerifiedSelectedV1Plan {
        self.selection
    }

    pub fn index(&self) -> u64 {
        self.index
    }

    /// The full transport piece. Use selected_file_slices for selected files.
    pub fn bytes(&self) -> &[u8] {
        self.bytes
    }

    pub fn selected_file_slices(&self) -> impl Iterator<Item = SelectedV1FileSlice<'_>> + '_ {
        let files = &self.selection.plan.files;
        let end = self.start + self.bytes.len() as u64;
        let first = files.partition_point(|file| file.offset + file.length <= self.start);
        files[first..]
            .iter()
            .take_while(move |file| file.offset < end)
            .filter_map(move |file| {
                let low = file.offset.max(self.start);
                let high = (file.offset + file.length).min(end);
                (low < high).then(|| SelectedV1FileSlice {
                    file,
                    offset_in_file: low - file.offset,
                    bytes: &self.bytes[(low - self.start) as usize..(high - self.start) as usize],
                })
            })
    }

    pub fn boundary_bytes(&self) -> u64 {
        let selected_bytes = self
            .selected_file_slices()
            .map(|slice| slice.bytes.len() as u64)
            .sum::<u64>();
        self.bytes.len() as u64 - selected_bytes
    }
}

/// Check actual v1 metainfo against an independently retained bounded file
/// capture. This reuses the strict native parser; no filesystem reread, approval
/// or release adoption occurs. Callers still guard their physical file family.
pub(crate) fn verify_captured_torrent(
    raw: &[u8],
    captured: &[(PathBuf, &[u8])],
) -> Result<TorrentHash> {
    ensure!(
        (1..=64).contains(&captured.len()),
        "Use 1–64 captured torrent files"
    );
    let mut selected = BTreeMap::new();
    let mut total = 0u64;
    for (path, bytes) in captured {
        ensure!(
            selected.insert(path.clone(), *bytes).is_none(),
            "Duplicate captured torrent path"
        );
        total = total
            .checked_add(bytes.len() as u64)
            .context("Captured torrent size overflow")?;
        ensure!(total <= 16 * 1024 * 1024, "Captured torrent exceeds 16 MiB");
    }
    let meta = metainfo(raw)?;
    ensure!(
        meta.files.len() == selected.len()
            && meta.total == total
            && meta.piece_length <= 1024 * 1024,
        "Metainfo differs from bounded captured files"
    );
    let mut digest = Sha1::new();
    let mut used = 0u64;
    let mut piece = 0usize;
    for file in &meta.files {
        let bytes = selected
            .remove(&file.path)
            .context("Metainfo contains uncaptured file")?;
        ensure!(
            bytes.len() as u64 == file.length,
            "Metainfo captured length differs"
        );
        let mut offset = 0;
        while offset < bytes.len() {
            let take = (meta.piece_length - used).min((bytes.len() - offset) as u64) as usize;
            digest.update(&bytes[offset..offset + take]);
            used += take as u64;
            offset += take;
            if used == meta.piece_length {
                ensure!(
                    digest.finalize_reset()[..] == meta.hashes[piece * 20..(piece + 1) * 20],
                    "Torrent piece differs from original capture"
                );
                piece += 1;
                used = 0;
            }
        }
    }
    if used != 0 {
        ensure!(
            digest.finalize()[..] == meta.hashes[piece * 20..(piece + 1) * 20],
            "Final torrent piece differs from original capture"
        );
        piece += 1;
    }
    ensure!(
        selected.is_empty() && piece == meta.hashes.len() / 20,
        "Captured torrent family is incomplete"
    );
    Ok(meta.infohash)
}

fn open_regular(path: &Path) -> Result<File> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "Package paths must be regular files, without symlinks"
    );
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "A regular package file is required"
    );
    Ok(file)
}
fn pathset(source: &Path) -> Result<BTreeSet<PathBuf>> {
    ensure!(
        fs::symlink_metadata(source)?.is_dir(),
        "Package source must be a directory without a symlink"
    );
    let mut paths = BTreeSet::new();
    for entry in WalkDir::new(source).min_depth(1).follow_links(false) {
        let entry = entry?;
        ensure!(
            entry.file_type().is_file(),
            "Native packages cannot contain symlinks, subdirectories or nonregular entries"
        );
        paths.insert(entry.path().strip_prefix(source)?.to_path_buf());
        ensure!(paths.len() <= MAX_FILES, "Package exceeds file limit");
    }
    Ok(paths)
}
#[derive(Clone)]
struct Observed {
    length: u64,
    sha256: Digest,
}
fn pieces(source: &Path, meta: &Metainfo<'_>) -> Result<BTreeMap<PathBuf, Observed>> {
    let expected: BTreeSet<_> = meta.files.iter().map(|file| file.path.clone()).collect();
    ensure!(
        pathset(source)? == expected,
        "Package path set differs from metainfo"
    );
    let mut observed = BTreeMap::new();
    let mut piece = Sha1::new();
    let mut in_piece = 0u64;
    let mut index = 0usize;
    let mut buffer = [0u8; BUFFER];
    for entry in &meta.files {
        let mut file = open_regular(&source.join(&entry.path))?;
        ensure!(
            file.metadata()?.len() == entry.length,
            "Package file length differs from metainfo"
        );
        let mut remaining = entry.length;
        let mut digest = Sha256::new();
        while remaining > 0 {
            let take = usize::try_from(remaining.min(BUFFER as u64))?;
            file.read_exact(&mut buffer[..take])
                .context("Truncated package file")?;
            digest.update(&buffer[..take]);
            remaining -= take as u64;
            let mut at = 0;
            while at < take {
                let chunk =
                    usize::try_from((meta.piece_length - in_piece).min((take - at) as u64))?;
                piece.update(&buffer[at..at + chunk]);
                in_piece += chunk as u64;
                at += chunk;
                if in_piece == meta.piece_length {
                    let actual = piece.finalize_reset();
                    ensure!(
                        meta.hashes.get(index * 20..(index + 1) * 20) == Some(&actual[..]),
                        "Torrent piece hash mismatch"
                    );
                    index += 1;
                    in_piece = 0;
                }
            }
        }
        let mut extra = [0; 1];
        ensure!(
            file.read(&mut extra)? == 0 && file.metadata()?.len() == entry.length,
            "Package file grew during verification"
        );
        observed.insert(
            entry.path.clone(),
            Observed {
                length: entry.length,
                sha256: Digest::parse(hex::encode(digest.finalize()))?,
            },
        );
    }
    if in_piece > 0 {
        let actual = piece.finalize();
        ensure!(
            meta.hashes.get(index * 20..(index + 1) * 20) == Some(&actual[..]),
            "Final torrent piece hash mismatch"
        );
        index += 1;
    }
    ensure!(
        index == meta.hashes.len() / 20,
        "Unverified torrent pieces remain"
    );
    Ok(observed)
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentFile {
    pub original: String,
    pub name: String,
    pub size: u64,
    pub sha256: Digest,
    // The release signs this permission through manifest_sha256. Keep the
    // existing approved_documents projection limited to document descriptors.
    #[serde(skip)]
    pub(crate) reuse_allowed: bool,
}
#[derive(Serialize)]
struct DocumentManifest<'a> {
    version: u8,
    room: &'a str,
    files: &'a [DocumentFile],
}
fn documents(manifest: &serde_json::Value, room: &str) -> Result<(Vec<DocumentFile>, Digest)> {
    let files = manifest["files"]
        .as_array()
        .context("Authenticated files array required")?;
    ensure!(
        files.len() <= MAX_FILES,
        "Authenticated manifest exceeds file limit"
    );
    let mut reuse = BTreeSet::new();
    if let Some(policy) = manifest.get("private_task_reuse") {
        let paths = policy
            .as_array()
            .context("Private task reuse must list original paths")?;
        ensure!(
            paths.len() <= files.len(),
            "Too many private task reuse paths"
        );
        for path in paths {
            ensure!(
                reuse.insert(
                    path.as_str()
                        .context("Private task reuse path must be text")?
                ),
                "Duplicate private task reuse path"
            );
        }
    }
    let mut result = Vec::with_capacity(files.len());
    let mut originals = BTreeSet::new();
    let mut names = BTreeSet::new();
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
            original.len() <= 4096 && !original.contains('\0'),
            "Original library path exceeds limit or contains NUL"
        );
        let path = library::relative(original).map_err(|error| {
            if error.to_string().contains("Noncanonical") {
                anyhow!("Duplicate or noncanonical original path")
            } else {
                error
            }
        })?;
        let normalized = path
            .components()
            .map(|part| {
                part.as_os_str()
                    .to_str()
                    .context("Library path must be UTF-8")
            })
            .collect::<Result<Vec<_>>>()?
            .join("/");
        ensure!(
            normalized == original && originals.insert(original.to_owned()),
            "Duplicate or noncanonical original path"
        );
        let name = file["name"]
            .as_str()
            .context("Encrypted filename required")?;
        ensure!(
            name.len() <= 32 && library::encrypted_name(name) && names.insert(name.to_owned()),
            "Unsafe or duplicate encrypted filename"
        );
        let size = file["size"].as_u64().context("Plaintext size required")?;
        size.checked_add(32).context("Encrypted length overflow")?;
        let sha256 = Digest::parse(
            file["sha256"]
                .as_str()
                .context("Ciphertext digest required")?,
        )?;
        result.push(DocumentFile {
            original: original.into(),
            name: name.into(),
            size,
            sha256,
            reuse_allowed: reuse.remove(original),
        });
    }
    ensure!(
        reuse.is_empty(),
        "Private task reuse path is absent from the manifest"
    );
    result.sort_by(|a, b| {
        a.original
            .cmp(&b.original)
            .then_with(|| a.name.cmp(&b.name))
    });
    let mut hash = Sha256::new();
    hash.update(b"kairos-approved-documents-v1\0");
    hash.update(serde_json::to_vec(&DocumentManifest {
        version: 1,
        room,
        files: &result,
    })?);
    Ok((result, Digest::parse(hex::encode(hash.finalize()))?))
}

fn authenticate_file(
    source: &Path,
    key: &[u8],
    room: &str,
    entry: &DocumentFile,
    observed: &Observed,
    capture: bool,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let expected = entry
        .size
        .checked_add(32)
        .context("Encrypted length overflow")?;
    ensure!(
        observed.length == expected && observed.sha256 == entry.sha256,
        "Manifest ciphertext differs from torrent package"
    );
    let mut file = open_regular(&source.join(&entry.name))?;
    ensure!(
        file.metadata()?.len() == expected,
        "Encrypted file length mismatch"
    );
    let mut header = [0; 16];
    file.read_exact(&mut header)?;
    ensure!(&header[..4] == b"KRS1", "Invalid encrypted file header");
    file.seek(SeekFrom::End(-16))?;
    let mut tag = [0; 16];
    file.read_exact(&mut tag)?;
    file.seek(SeekFrom::Start(16))?;
    let mut cipher = Crypter::new(
        Cipher::aes_256_gcm(),
        Mode::Decrypt,
        key,
        Some(&header[4..]),
    )?;
    cipher.pad(false);
    cipher.aad_update(format!("{room}:file:{}", entry.name).as_bytes())?;
    cipher.set_tag(&tag)?;
    let mut digest = Sha256::new();
    digest.update(header);
    let mut input = [0; BUFFER];
    let mut plaintext = Zeroizing::new(vec![0; BUFFER + 16]);
    let mut captured = if capture {
        ensure!(
            entry.size <= MAX_DOCUMENT_BYTES as u64,
            "Library text file exceeds size limit"
        );
        Some(Zeroizing::new(Vec::with_capacity(usize::try_from(
            entry.size,
        )?)))
    } else {
        None
    };
    let mut remaining = entry.size;
    let mut decrypted = 0u64;
    while remaining > 0 {
        let take = usize::try_from(remaining.min(BUFFER as u64))?;
        file.read_exact(&mut input[..take])
            .context("Truncated encrypted file")?;
        digest.update(&input[..take]);
        let written = cipher.update(&input[..take], &mut plaintext)?;
        decrypted = decrypted
            .checked_add(written as u64)
            .context("Plaintext length overflow")?;
        ensure!(decrypted <= entry.size, "Plaintext length exceeds manifest");
        if let Some(captured) = &mut captured {
            captured.extend_from_slice(&plaintext[..written]);
        }
        remaining -= take as u64;
    }
    let written = cipher
        .finalize(&mut plaintext)
        .context("Encrypted file authentication failed")?;
    decrypted = decrypted
        .checked_add(written as u64)
        .context("Plaintext length overflow")?;
    ensure!(decrypted <= entry.size, "Plaintext length exceeds manifest");
    if let Some(captured) = &mut captured {
        captured.extend_from_slice(&plaintext[..written]);
    }
    digest.update(tag);
    ensure!(
        decrypted == entry.size
            && Digest::parse(hex::encode(digest.finalize()))? == entry.sha256
            && file.metadata()?.len() == expected,
        "Encrypted file integrity or plaintext length mismatch"
    );
    Ok(captured)
}

struct Description {
    manifest: Digest,
    documents: Digest,
    infohash: TorrentHash,
    files: usize,
    encrypted: usize,
    bytes: u64,
    pieces: usize,
}
fn inspect(
    source: &Path,
    torrent: &Path,
    root: &[u8],
    room: &str,
    capture_for: Option<&ReleaseRef>,
) -> Result<(Description, Option<Snapshot>)> {
    ensure!(crate::valid_id(room), "Invalid room ID");
    let raw = library::read_bytes(torrent, MAX_METAINFO_BYTES)?;
    let meta = metainfo(&raw)?;
    let observed = pieces(source, &meta)?;
    for name in ["room.json", "00-room.kairos"] {
        let raw = library::read_bytes(&source.join(name), 10000)?;
        ensure!(
            Digest::hash(&raw)
                == observed
                    .get(Path::new(name))
                    .context("Required package metadata missing")?
                    .sha256,
            "Room descriptor differs from verified torrent bytes"
        );
        let value: serde_json::Value = serde_json::from_slice(&raw)?;
        ensure!(
            value["room"] == room && value["format"] == "kairos-encrypted-library-v1",
            "Package descriptor belongs to another room or format"
        );
    }
    let manifest_raw = library::read_bytes(&source.join("manifest.krs.json"), 32_000_000)?;
    let (manifest, id) = library::authenticated_manifest_bytes(&manifest_raw, root, room)?;
    let manifest_id = Digest::parse(id)?;
    ensure!(
        observed
            .get(Path::new("manifest.krs.json"))
            .is_some_and(|entry| entry.sha256 == manifest_id),
        "Authenticated manifest differs from verified torrent bytes"
    );
    ensure!(
        manifest.as_object().is_some_and(|object| object.len()
            == 2 + usize::from(object.contains_key("private_task_reuse"))
            && object.contains_key("files")
            && object.contains_key("directory")),
        "Unsupported authenticated manifest version"
    );
    let directory = &manifest["directory"];
    ensure!(
        directory.as_object().is_some_and(|object| object.len() == 2
            && object.contains_key("name")
            && object.contains_key("sha256"))
            && directory["name"] == "directory.krs.json",
        "Unsupported authenticated directory descriptor"
    );
    let directory_hash = Digest::parse(
        directory["sha256"]
            .as_str()
            .context("Directory digest required")?,
    )?;
    ensure!(
        observed
            .get(Path::new("directory.krs.json"))
            .is_some_and(|entry| entry.sha256 == directory_hash),
        "Authenticated directory differs from verified torrent bytes"
    );
    let directory_raw = library::read_bytes(&source.join("directory.krs.json"), 2_800_000)?;
    let index = library::index_from_manifest_bytes(&directory_raw, root, room, &manifest)?;
    let (files, approved_documents) = documents(&manifest, room)?;
    if let Some(release) = capture_for {
        ensure!(
            meta.infohash == release.torrent_infohash
                && manifest_id == release.manifest_sha256
                && approved_documents == release.approved_documents,
            "Package does not match the pinned release descriptor"
        );
    }
    // Reject all metadata-known search limits before collecting any plaintext.
    // UTF-8 and passage limits are checked by the assembler before publication.
    let plan = capture_for
        .map(|_| SnapshotPlan::from_manifest(&manifest))
        .transpose()?;
    let supported: BTreeSet<_> = plan
        .iter()
        .flat_map(SnapshotPlan::supported)
        .map(|spec| spec.name.clone())
        .collect();
    let directory = capture_for
        .map(|_| crate::peer_directory::Directory::from_index(&index))
        .transpose()?;
    let mut allowed: BTreeSet<PathBuf> = REQUIRED.iter().map(PathBuf::from).collect();
    allowed.extend(files.iter().map(|file| PathBuf::from(&file.name)));
    ensure!(
        observed.keys().cloned().collect::<BTreeSet<_>>() == allowed,
        "Package contains files outside the authenticated manifest and native metadata"
    );
    let key = crypto::derive(root, room.as_bytes(), b"KRS-library-files-v1")?;
    let mut texts = BTreeMap::new();
    for file in &files {
        let captured = authenticate_file(
            source,
            &*key,
            room,
            file,
            observed
                .get(Path::new(&file.name))
                .context("Authenticated ciphertext missing")?,
            supported.contains(&file.name),
        )?;
        if let Some(plaintext) = captured {
            ensure!(
                texts.insert(file.name.clone(), plaintext).is_none(),
                "Duplicate captured library text"
            );
        }
    }
    ensure!(
        pathset(source)? == allowed,
        "Package path set changed during verification"
    );
    let snapshot = plan
        .map(|plan| {
            Snapshot::assemble(
                plan,
                room,
                directory.context("Captured directory required")?,
                manifest_id.as_str().to_owned(),
                texts,
            )
        })
        .transpose()?;
    Ok((
        Description {
            manifest: manifest_id,
            documents: approved_documents,
            infohash: meta.infohash,
            files: observed.len(),
            encrypted: files.len(),
            bytes: meta.total,
            pieces: meta.hashes.len() / 20,
        },
        snapshot,
    ))
}

/// Describe fully verified bytes. This neither approves them nor proves lineage.
///
/// `approved_documents` is SHA-256 of `kairos-approved-documents-v1\0` followed
/// by compact typed JSON `{version:1,room,files}`. Files are sorted by original
/// then encrypted name; each descriptor contains, in order, `original`, `name`,
/// plaintext `size`, and ciphertext `sha256`. Repacking changes this digest.
pub fn describe_package(
    source: &Path,
    torrent: &Path,
    root: &[u8],
    room: &str,
    parent: Option<Digest>,
    proposal_refs: Vec<Digest>,
) -> Result<ReleaseRef> {
    let (observed, _) = inspect(source, torrent, root, room, None)?;
    ReleaseRef::new(
        observed.manifest,
        observed.infohash,
        parent,
        observed.documents,
        proposal_refs,
    )
}
/// Check the exact pinned descriptor against complete package/torrent bytes.
pub fn verify_package(
    source: &Path,
    torrent: &Path,
    root: &[u8],
    room: &str,
    release: &ReleaseRef,
) -> Result<VerifiedPackage> {
    release.validate()?;
    ensure!(
        release.torrent_infohash.as_str().len() == 40,
        "BitTorrent v2 release verification is unsupported"
    );
    let (observed, _) = inspect(source, torrent, root, room, None)?;
    ensure!(
        observed.infohash == release.torrent_infohash
            && observed.manifest == release.manifest_sha256
            && observed.documents == release.approved_documents,
        "Package does not match the pinned release descriptor"
    );
    Ok(VerifiedPackage {
        release: release.clone(),
        file_count: observed.files,
        encrypted_file_count: observed.encrypted,
        total_bytes: observed.bytes,
        pieces: observed.pieces,
    })
}

/// Verify a complete approved package and cache only its supported text/index.
///
/// Captures come from the same hash/GCM authentication stream. No source path or
/// root key reaches Snapshot assembly, and no partial corpus is returned. This
/// proves exact descriptor bytes, not governance authority; the caller must
/// select `release` from a healthy independently pinned checkpoint.
pub fn verify_and_load_package(
    source: &Path,
    torrent: &Path,
    root: &[u8],
    room: &str,
    release: &ReleaseRef,
) -> Result<Snapshot> {
    release.validate()?;
    ensure!(
        release.torrent_infohash.as_str().len() == 40,
        "BitTorrent v2 release verification is unsupported"
    );
    let (_, snapshot) = inspect(source, torrent, root, room, Some(release))?;
    snapshot.context("Verified library snapshot missing")
}

/// Authenticated metadata for an explicitly selected subset of a pinned release.
/// Unselected payload availability and torrent pieces are intentionally unknown.
pub struct SelectedMetadata {
    pub files: Vec<DocumentFile>,
    pub directory: crate::peer_directory::Directory,
    pub package_bytes: u64,
}

pub fn authenticate_selected_metadata(
    source: &Path,
    torrent: &Path,
    root: &[u8],
    room: &str,
    release: &ReleaseRef,
) -> Result<SelectedMetadata> {
    ensure!(crate::valid_id(room), "Invalid room ID");
    release.validate()?;
    ensure!(
        fs::symlink_metadata(source)?.is_dir(),
        "Package source must be a directory without a symlink"
    );
    let raw = library::read_bytes(torrent, MAX_METAINFO_BYTES)?;
    let meta = metainfo(&raw)?;
    ensure!(
        meta.infohash == release.torrent_infohash,
        "Metainfo differs from selected approved release"
    );
    let raw = library::read_bytes(&source.join("manifest.krs.json"), 32_000_000)?;
    let (manifest, digest) = library::authenticated_manifest_bytes(&raw, root, room)?;
    ensure!(
        Digest::parse(digest)? == release.manifest_sha256,
        "Manifest differs from selected approved release"
    );
    ensure!(
        manifest.as_object().is_some_and(|object| object.len()
            == 2 + usize::from(object.contains_key("private_task_reuse"))
            && object.contains_key("files")
            && object.contains_key("directory")),
        "Unsupported authenticated manifest version"
    );
    ensure!(
        manifest["directory"]
            .as_object()
            .is_some_and(|object| object.len() == 2
                && object.contains_key("name")
                && object.contains_key("sha256")),
        "Unsupported authenticated directory descriptor"
    );
    let (files, approved_documents) = documents(&manifest, room)?;
    ensure!(
        approved_documents == release.approved_documents,
        "Documents differ from selected approved release"
    );
    let mut expected: BTreeMap<PathBuf, u64> = files
        .iter()
        .map(|file| {
            Ok((
                PathBuf::from(&file.name),
                file.size
                    .checked_add(32)
                    .context("Encrypted length overflow")?,
            ))
        })
        .collect::<Result<_>>()?;
    for name in REQUIRED {
        let entry = meta
            .files
            .iter()
            .find(|file| file.path == Path::new(name))
            .context("Required native metadata missing from metainfo")?;
        expected.insert(PathBuf::from(name), entry.length);
    }
    ensure!(
        meta.files.len() == expected.len()
            && meta
                .files
                .iter()
                .all(|file| expected.get(&file.path) == Some(&file.length)),
        "Metainfo file descriptors differ from authenticated manifest"
    );
    ensure!(
        expected[Path::new("manifest.krs.json")] == raw.len() as u64,
        "Manifest length differs from approved metainfo"
    );
    let directory_raw = library::read_bytes(&source.join("directory.krs.json"), 2_800_000)?;
    ensure!(
        expected[Path::new("directory.krs.json")] == directory_raw.len() as u64,
        "Directory length differs from approved metainfo"
    );
    let index = library::index_from_manifest_bytes(&directory_raw, root, room, &manifest)?;
    Ok(SelectedMetadata {
        files,
        directory: crate::peer_directory::Directory::from_index(&index)?,
        package_bytes: meta.total,
    })
}

#[cfg(test)]
mod selected_v1_piece_plan_tests {
    use super::*;

    const PIECE_BYTES: usize = 256 * 1024;

    fn canonical_metainfo(files: &[(&str, &[u8])]) -> (Vec<u8>, TorrentHash) {
        let captured: Vec<_> = files
            .iter()
            .map(|&(path, bytes)| (PathBuf::from(path), bytes))
            .collect();
        let (raw, infohash, _) = library::torrent_captured("archive", &captured).unwrap();
        (raw, TorrentHash::parse(infohash).unwrap())
    }

    #[test]
    fn selected_v1_merges_shared_pieces_and_counts_short_final_piece() {
        let gap = vec![0; 2 * PIECE_BYTES - 15];
        let (raw, infohash) = canonical_metainfo(&[
            ("a-before", &[0; 4]),
            ("b-selected", &[1; 5]),
            ("c-selected", &[2; 6]),
            ("d-gap", &gap),
            ("e-selected-final", &[3; 7]),
            ("f-after", &[0; 3]),
        ]);
        let selected = ["e-selected-final", "c-selected", "b-selected"].map(PathBuf::from);
        let plan = plan_selected_v1_pieces(&raw, &infohash, &selected).unwrap();

        assert_eq!(plan.infohash, infohash);
        assert_eq!(
            plan.files
                .iter()
                .map(|file| (file.index, file.path.as_path(), file.offset, file.length))
                .collect::<Vec<_>>(),
            [
                (1, Path::new("b-selected"), 4, 5),
                (2, Path::new("c-selected"), 9, 6),
                (4, Path::new("e-selected-final"), 2 * PIECE_BYTES as u64, 7),
            ],
        );
        assert_eq!(
            plan.piece_ranges,
            [
                SelectedV1PieceRange {
                    start: 0,
                    end_exclusive: 1,
                },
                SelectedV1PieceRange {
                    start: 2,
                    end_exclusive: 3,
                },
            ],
        );
        assert_eq!(plan.piece_length, PIECE_BYTES as u64);
        assert_eq!(plan.selected_file_bytes, 18);
        assert_eq!(plan.required_piece_bytes, PIECE_BYTES as u64 + 10);
        assert_eq!(plan.boundary_bytes, PIECE_BYTES as u64 - 8);
        assert_eq!(plan.required_pieces, 2);
        assert_eq!(plan.total_bytes, 2 * PIECE_BYTES as u64 + 10);
        assert_eq!(plan.total_pieces, 3);
    }

    #[test]
    fn selected_v1_respects_exact_boundaries_and_zero_length_files() {
        let block = vec![1; PIECE_BYTES];
        let (raw, infohash) = canonical_metainfo(&[
            ("a-empty", &[]),
            ("b-exact", &block),
            ("c-empty", &[]),
            ("d-next", &[2; 4]),
        ]);
        let selected = ["a-empty", "b-exact", "c-empty"].map(PathBuf::from);
        let plan = plan_selected_v1_pieces(&raw, &infohash, &selected).unwrap();

        assert_eq!(plan.files.len(), 3);
        assert_eq!(plan.files[0].length, 0);
        assert_eq!(plan.files[2].offset, PIECE_BYTES as u64);
        assert_eq!(plan.files[2].length, 0);
        assert_eq!(
            plan.piece_ranges,
            [SelectedV1PieceRange {
                start: 0,
                end_exclusive: 1,
            }],
        );
        assert_eq!(plan.required_pieces, 1);
        assert_eq!(plan.required_piece_bytes, PIECE_BYTES as u64);
        assert_eq!(plan.boundary_bytes, 0);

        let empty = plan_selected_v1_pieces(&raw, &infohash, &[PathBuf::from("c-empty")]).unwrap();
        assert_eq!(empty.files[0].index, 2);
        assert!(empty.piece_ranges.is_empty());
        assert_eq!(empty.required_pieces, 0);
        assert_eq!(empty.required_piece_bytes, 0);
        assert_eq!(empty.boundary_bytes, 0);
    }

    #[test]
    fn selected_v1_merges_adjacent_pieces_when_unselected_bytes_share_a_piece() {
        let block = vec![1; PIECE_BYTES];
        let (raw, infohash) =
            canonical_metainfo(&[("a-first", &block), ("b-gap", &[2; 3]), ("c-last", &[3; 4])]);
        let selected = ["a-first", "c-last"].map(PathBuf::from);
        let plan = plan_selected_v1_pieces(&raw, &infohash, &selected).unwrap();

        assert_eq!(
            plan.piece_ranges,
            [SelectedV1PieceRange {
                start: 0,
                end_exclusive: 2,
            }],
        );
        assert_eq!(plan.required_piece_bytes, plan.total_bytes);
        assert_eq!(plan.required_pieces, plan.total_pieces);
        assert_eq!(plan.boundary_bytes, 3);
    }

    #[test]
    fn selected_v1_refuses_invalid_metadata_hash_and_path_selections() {
        let (raw, infohash) = canonical_metainfo(&[("a", &[1]), ("b", &[2])]);
        for paths in [
            vec![],
            vec![PathBuf::from("a"), PathBuf::from("a")],
            vec![PathBuf::from("a"), PathBuf::from("missing")],
            vec![PathBuf::from("./a")],
            vec![PathBuf::from("a/")],
        ] {
            assert!(plan_selected_v1_pieces(&raw, &infohash, &paths).is_err());
        }
        let selected = [PathBuf::from("a")];
        let (_, foreign_infohash) = canonical_metainfo(&[("a", &[1]), ("b", &[3])]);
        assert!(plan_selected_v1_pieces(&raw, &foreign_infohash, &selected).is_err());

        let mut malformed = raw;
        malformed.push(b'e');
        assert!(plan_selected_v1_pieces(&malformed, &infohash, &selected).is_err());
    }

    #[test]
    fn selected_v1_caps_final_endpoint_without_wrapping_u64() {
        // Synthetic metadata exercises offsets a real fixture cannot allocate.
        let info = format!(
            "d5:filesld6:lengthi{}e4:pathl1:aeed6:lengthi1e4:pathl1:beee4:name1:x12:piece lengthi{}e6:pieces40:{}e",
            u64::MAX - 1,
            1u64 << 63,
            "0".repeat(40),
        );
        let raw = format!("d4:info{info}e");
        let infohash = TorrentHash::parse(hex::encode(Sha1::digest(info.as_bytes()))).unwrap();
        let plan =
            plan_selected_v1_pieces(raw.as_bytes(), &infohash, &[PathBuf::from("b")]).unwrap();

        assert_eq!(plan.files[0].offset, u64::MAX - 1);
        assert_eq!(plan.total_bytes, u64::MAX);
        assert_eq!(plan.total_pieces, 2);
        assert_eq!(plan.required_pieces, 1);
        assert_eq!(plan.required_piece_bytes, (1u64 << 63) - 1);
        assert_eq!(plan.boundary_bytes, (1u64 << 63) - 2);

        let overflow_info = info.replacen(&(u64::MAX - 1).to_string(), &u64::MAX.to_string(), 1);
        let overflow = format!("d4:info{overflow_info}e");
        let overflow_hash =
            TorrentHash::parse(hex::encode(Sha1::digest(overflow_info.as_bytes()))).unwrap();
        assert!(plan_selected_v1_pieces(
            overflow.as_bytes(),
            &overflow_hash,
            &[PathBuf::from("b")]
        )
        .is_err());
    }
}
