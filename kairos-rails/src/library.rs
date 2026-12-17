use crate::{crypto, discovery};
use anyhow::{ensure, Context, Result};
use openssl::symm::{decrypt_aead, Cipher, Crypter, Mode};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
};
use walkdir::WalkDir;

fn files(folder: &Path) -> Result<Vec<PathBuf>> {
    let mut result = vec![];
    for entry in WalkDir::new(folder).follow_links(false) {
        let entry = entry?;
        ensure!(
            !entry.file_type().is_symlink(),
            "Symbolic links are not accepted in a library package"
        );
        if entry.file_type().is_file() {
            result.push(entry.path().strip_prefix(folder)?.to_owned());
        }
    }
    result.sort();
    ensure!(
        result.len() <= 100000,
        "This packer supports up to 100,000 files per release"
    );
    Ok(result)
}
fn file_hash(file: &Path) -> Result<String> {
    let mut input = open_regular(file)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hex::encode(hash.finalize()))
}
fn new_file(file: &Path) -> Result<File> {
    Ok(OpenOptions::new().write(true).create_new(true).open(file)?)
}
fn open_regular(file: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // NONBLOCK prevents a substituted FIFO from hanging before metadata can
        // reject it; it has no effect on ordinary files.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let input = options.open(file)?;
    ensure!(input.metadata()?.is_file(), "A regular file is required");
    Ok(input)
}
fn bytes_from_reader(reader: impl Read, max: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(max + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= max, "Metadata exceeds size limit");
    Ok(bytes)
}
pub(crate) fn read_json(file: &Path, max: u64) -> Result<Value> {
    Ok(serde_json::from_slice(&read_bytes(file, max)?)?)
}
pub(crate) fn read_bytes(file: &Path, max: u64) -> Result<Vec<u8>> {
    let input = open_regular(file)?;
    ensure!(
        input.metadata()?.len() <= max,
        "Metadata exceeds size limit"
    );
    // Enforce the cap on the bytes read, even if a download grows after metadata.
    bytes_from_reader(input, max)
}
fn write_json(file: &Path, value: &Value) -> Result<()> {
    serde_json::to_writer(new_file(file)?, value)?;
    Ok(())
}
fn destination(source: &Path, target: &Path) -> Result<PathBuf> {
    ensure!(!target.exists(), "Use a new destination");
    let source = fs::canonicalize(source)?;
    let absolute = if target.is_absolute() {
        target.to_owned()
    } else {
        std::env::current_dir()?.join(target)
    };
    let parent = fs::canonicalize(absolute.parent().context("Destination parent required")?)?;
    let destination = parent.join(
        absolute
            .file_name()
            .context("Destination filename required")?,
    );
    ensure!(
        !destination.starts_with(&source),
        "Destination must be outside the source folder"
    );
    Ok(destination)
}
pub(crate) fn relative(original: &str) -> Result<PathBuf> {
    ensure!(
        !original.is_empty()
            && !original.contains('\0')
            && !original.contains('\\')
            && !original.contains(':')
            && !original.starts_with('/')
            && !original.ends_with('/'),
        "Unsafe library path"
    );
    for segment in original.split('/') {
        ensure!(segment != "..", "Unsafe library path");
        ensure!(
            !segment.is_empty() && segment != ".",
            "Noncanonical library path"
        );
    }
    let path = Path::new(original);
    ensure!(
        path.components().all(|c| matches!(c, Component::Normal(_))),
        "Unsafe library path"
    );
    Ok(path.into())
}
pub(crate) fn encrypted_name(name: &str) -> bool {
    name.starts_with("file-")
        && name.ends_with(".krs")
        && name[5..name.len() - 4].bytes().all(|b| b.is_ascii_digit())
        && name.len() > 9
}
fn encrypt_file(input: &Path, output: &Path, key: &[u8], aad: &str) -> Result<u64> {
    let mut iv = [0; 12];
    getrandom::fill(&mut iv).expect("OS randomness unavailable");
    let mut cipher = Crypter::new(Cipher::aes_256_gcm(), Mode::Encrypt, key, Some(&iv))?;
    cipher.pad(false);
    cipher.aad_update(aad.as_bytes())?;
    let mut source = open_regular(input)?;
    let mut target = new_file(output)?;
    target.write_all(b"KRS1")?;
    target.write_all(&iv)?;
    let mut buffer = [0; 65536];
    let mut encrypted = vec![0; 65552];
    let mut total = 0;
    loop {
        let n = source.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        let written = cipher.update(&buffer[..n], &mut encrypted)?;
        target.write_all(&encrypted[..written])?;
        total += n as u64;
    }
    let n = cipher.finalize(&mut encrypted)?;
    target.write_all(&encrypted[..n])?;
    let mut tag = [0; 16];
    cipher.get_tag(&mut tag)?;
    target.write_all(&tag)?;
    target.sync_all()?;
    Ok(total)
}
fn decrypt_file(
    input: &Path,
    output: &Path,
    key: &[u8],
    aad: &str,
    expected: u64,
    expected_hash: Option<&str>,
) -> Result<()> {
    let mut source = open_regular(input)?;
    let expected_len = expected
        .checked_add(32)
        .context("Encrypted file length overflow")?;
    let length = source.metadata()?.len();
    ensure!(length == expected_len, "Encrypted file length mismatch");
    let mut header = [0; 16];
    source.read_exact(&mut header)?;
    ensure!(&header[..4] == b"KRS1", "Invalid encrypted file header");
    source.seek(SeekFrom::Start(expected_len - 16))?;
    let mut tag = [0; 16];
    source.read_exact(&mut tag)?;
    source.seek(SeekFrom::Start(16))?;
    let mut cipher = Crypter::new(
        Cipher::aes_256_gcm(),
        Mode::Decrypt,
        key,
        Some(&header[4..]),
    )?;
    cipher.pad(false);
    cipher.aad_update(aad.as_bytes())?;
    cipher.set_tag(&tag)?;
    let mut hash = Sha256::new();
    hash.update(header);
    let result = (|| -> Result<()> {
        let mut target = new_file(output)?;
        let mut buffer = [0; 65536];
        let mut plain = vec![0; 65552];
        let mut remaining = expected;
        let mut total = 0;
        while remaining > 0 {
            let chunk_limit = remaining.min(buffer.len() as u64) as usize;
            let n = source.read(&mut buffer[..chunk_limit])?;
            ensure!(n > 0, "Unexpected end of encrypted file");
            hash.update(&buffer[..n]);
            let written = cipher.update(&buffer[..n], &mut plain)?;
            target.write_all(&plain[..written])?;
            total += written as u64;
            remaining -= n as u64;
        }
        let mut tail_tag = [0; 16];
        source.read_exact(&mut tail_tag)?;
        ensure!(tail_tag == tag, "Encrypted file changed during decryption");
        let mut extra = [0; 1];
        ensure!(
            source.read(&mut extra)? == 0,
            "Encrypted file grew during decryption"
        );
        hash.update(tail_tag);
        if let Some(expected_hash) = expected_hash {
            ensure!(
                hex::encode(hash.finalize()) == expected_hash,
                "Encrypted file integrity check failed"
            );
        }
        let final_bytes = cipher
            .finalize(&mut plain)
            .context("Encrypted file authentication failed")?;
        target.write_all(&plain[..final_bytes])?;
        total += final_bytes as u64;
        ensure!(total == expected, "Decrypted length mismatch");
        target.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(output);
    }
    result
}
enum Bencode {
    Bytes(Vec<u8>),
    Int(u64),
    List(Vec<Bencode>),
    Dict(BTreeMap<Vec<u8>, Bencode>),
}
fn bytes(value: impl AsRef<[u8]>) -> Bencode {
    Bencode::Bytes(value.as_ref().to_vec())
}
fn dict(pairs: Vec<(&str, Bencode)>) -> Bencode {
    Bencode::Dict(
        pairs
            .into_iter()
            .map(|(k, v)| (k.as_bytes().to_vec(), v))
            .collect(),
    )
}
fn bencode(value: &Bencode, out: &mut Vec<u8>) {
    match value {
        Bencode::Bytes(b) => {
            out.extend_from_slice(format!("{}:", b.len()).as_bytes());
            out.extend_from_slice(b);
        }
        Bencode::Int(n) => out.extend_from_slice(format!("i{n}e").as_bytes()),
        Bencode::List(values) => {
            out.push(b'l');
            for v in values {
                bencode(v, out);
            }
            out.push(b'e');
        }
        Bencode::Dict(values) => {
            out.push(b'd');
            for (k, v) in values {
                bencode(&bytes(k), out);
                bencode(v, out);
            }
            out.push(b'e');
        }
    }
}
pub fn torrent(folder: &Path) -> Result<(Vec<u8>, String, String)> {
    torrent_with_tracker(folder, None)
}
pub fn torrent_with_tracker(
    folder: &Path,
    tracker: Option<&str>,
) -> Result<(Vec<u8>, String, String)> {
    let mut info_files = vec![];
    let mut piece = Vec::with_capacity(262144);
    let mut hashes = vec![];
    for rel in files(folder)? {
        let full = folder.join(&rel);
        let mut source = open_regular(&full)?;
        let size = source.metadata()?.len();
        let path = rel
            .components()
            .map(|c| {
                Ok(bytes(
                    c.as_os_str()
                        .to_str()
                        .context("Torrent path must be UTF-8")?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        info_files.push(dict(vec![
            ("length", Bencode::Int(size)),
            ("path", Bencode::List(path)),
        ]));
        let mut buffer = [0; 65536];
        loop {
            let n = source.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            let mut offset = 0;
            while offset < n {
                let take = (262144 - piece.len()).min(n - offset);
                piece.extend_from_slice(&buffer[offset..offset + take]);
                offset += take;
                if piece.len() == 262144 {
                    hashes.extend_from_slice(&Sha1::digest(&piece));
                    piece.clear();
                }
            }
        }
    }
    if !piece.is_empty() {
        hashes.extend_from_slice(&Sha1::digest(&piece));
    }
    let name = folder
        .file_name()
        .and_then(|v| v.to_str())
        .context("Torrent directory name required")?;
    let info = dict(vec![
        ("name", bytes(name)),
        ("piece length", Bencode::Int(262144)),
        ("files", Bencode::List(info_files)),
        ("pieces", bytes(hashes)),
    ]);
    encode_torrent(info, name, tracker)
}

/// Canonical v1 metainfo from an explicit immutable capture. No filesystem
/// discovery/reopen or mutable EOF reading participates. Total hashing/allocation
/// is bounded to 64 named files and 16 MiB, before the first piece calculation.
pub(crate) fn torrent_captured(
    name: &str,
    captured: &[(PathBuf, &[u8])],
) -> Result<(Vec<u8>, String, String)> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "Captured torrent name requires bounded simple characters"
    );
    ensure!(
        (1..=64).contains(&captured.len()),
        "Select 1–64 captured torrent files"
    );
    let mut ordered = BTreeMap::new();
    let mut total = 0u64;
    for (path, captured_bytes) in captured {
        let text = path
            .to_str()
            .context("Captured torrent paths must be UTF-8")?;
        ensure!(
            text.len() <= 4096 && path.components().count() <= 128,
            "Captured torrent path exceeds limit"
        );
        relative(text)?;
        ensure!(
            ordered.insert(path, *captured_bytes).is_none(),
            "Duplicate captured torrent path"
        );
        total = total
            .checked_add(captured_bytes.len() as u64)
            .context("Captured torrent total overflow")?;
        ensure!(total <= 16 * 1024 * 1024, "Captured torrent exceeds 16 MiB");
    }
    let mut info_files = Vec::with_capacity(ordered.len());
    let mut piece = Vec::with_capacity(262144);
    let mut hashes = Vec::new();
    for (path, captured_bytes) in ordered {
        let components = path
            .components()
            .map(|part| {
                Ok(bytes(
                    part.as_os_str()
                        .to_str()
                        .context("Captured torrent path component")?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        info_files.push(dict(vec![
            ("length", Bencode::Int(captured_bytes.len() as u64)),
            ("path", Bencode::List(components)),
        ]));
        let mut offset = 0;
        while offset < captured_bytes.len() {
            let take = (262144 - piece.len()).min(captured_bytes.len() - offset);
            piece.extend_from_slice(&captured_bytes[offset..offset + take]);
            offset += take;
            if piece.len() == 262144 {
                hashes.extend_from_slice(&Sha1::digest(&piece));
                piece.clear();
            }
        }
    }
    if !piece.is_empty() {
        hashes.extend_from_slice(&Sha1::digest(&piece));
    }
    let info = dict(vec![
        ("name", bytes(name)),
        ("piece length", Bencode::Int(262144)),
        ("files", Bencode::List(info_files)),
        ("pieces", bytes(hashes)),
    ]);
    encode_torrent(info, name, None)
}

fn encode_torrent(
    info: Bencode,
    name: &str,
    tracker: Option<&str>,
) -> Result<(Vec<u8>, String, String)> {
    let mut encoded = vec![];
    bencode(&info, &mut encoded);
    let hash = hex::encode(Sha1::digest(&encoded));
    let mut metainfo = vec![];
    let mut fields = vec![
        ("created by", bytes("Kairos Rust encrypted library packer")),
        ("info", info),
    ];
    if let Some(tracker) = tracker {
        let url = crate::discovery::feed_url(tracker)?;
        ensure!(
            crate::discovery::loopback(&url)
                && ["/announce", "/kairos/announce"].contains(&url.path()),
            "Local Ting tracker required"
        );
        fields.push(("announce", bytes(tracker)));
        fields.push((
            "announce-list",
            Bencode::List(vec![Bencode::List(vec![bytes(tracker)])]),
        ));
    }
    bencode(&dict(fields), &mut metainfo);
    let mut magnet = url::Url::parse("magnet:?")?;
    magnet
        .query_pairs_mut()
        .append_pair("xt", &format!("urn:btih:{hash}"))
        .append_pair("dn", name);
    if let Some(tracker) = tracker {
        magnet.query_pairs_mut().append_pair("tr", tracker);
    }
    Ok((metainfo, hash, magnet.to_string()))
}
pub fn pack(source: &Path, target: &Path, root: &[u8], room: &str, index: &Value) -> Result<Value> {
    pack_with_tracker(source, target, root, room, index, Some(8787))
}
pub fn pack_with_tracker(
    source: &Path,
    target: &Path,
    root: &[u8],
    room: &str,
    index: &Value,
    tracker_port: Option<u16>,
) -> Result<Value> {
    pack_with_document_reuse(source, target, root, room, index, tracker_port, &[])
}

/// Declare which exact original documents may be copied into private tasks
/// after the room approves the package's authenticated manifest.
pub fn pack_with_document_reuse(
    source: &Path,
    target: &Path,
    root: &[u8],
    room: &str,
    index: &Value,
    tracker_port: Option<u16>,
    reuse_documents: &[String],
) -> Result<Value> {
    ensure!(crate::valid_id(room), "Invalid room ID");
    ensure!(source.is_dir(), "Source must be a directory");
    let source = fs::canonicalize(source)?;
    let target = destination(&source, target)?;
    let inputs = files(&source)?;
    ensure!(!inputs.is_empty(), "Source library is empty");
    // Encode separators from path components, never by rewriting characters in
    // a Unix filename. Every emitted name must pass the unpacker's path policy.
    let original_names = inputs
        .iter()
        .map(|path| {
            let name = path
                .components()
                .map(|part| {
                    part.as_os_str()
                        .to_str()
                        .context("Library filenames must be UTF-8")
                })
                .collect::<Result<Vec<_>>>()?
                .join("/");
            relative(&name)?;
            Ok(name)
        })
        .collect::<Result<Vec<_>>>()?;
    let reuse: BTreeSet<_> = reuse_documents.iter().collect();
    let originals: BTreeSet<_> = original_names.iter().collect();
    ensure!(
        reuse.len() == reuse_documents.len() && reuse.is_subset(&originals),
        "Private task reuse requires distinct original paths in the package"
    );
    let index = discovery::index(index)?;
    let key = crypto::room_key(root, room)?;
    let file_key = crypto::derive(root, room.as_bytes(), b"KRS-library-files-v1")?;
    fs::create_dir(&target)?;
    let result = (|| {
        let tracker = tracker_port
            .map(|port| crate::tracker::announce_url(Some(room), port))
            .transpose()?;
        write_json(
            &target.join("00-room.kairos"),
            &json!({"format":"kairos-encrypted-library-v1","room":room}),
        )?;
        let port = tracker_port.unwrap_or(8787);
        let url = format!("http://localhost:{port}/?room={room}&popout=1");
        new_file(&target.join("01-open-room.html"))?.write_all(
            crate::bootstrap::opener_html(&url, "Open this Kairos room", None)?.as_bytes(),
        )?;
        let mut manifest = vec![];
        for (i, original) in inputs.iter().enumerate() {
            let name = format!("file-{:06}.krs", i + 1);
            let encrypted = target.join(&name);
            let size = encrypt_file(
                &source.join(original),
                &encrypted,
                &*file_key,
                &format!("{room}:file:{name}"),
            )?;
            manifest.push(json!({"original":original_names[i],"name":name,"size":size,"sha256":file_hash(&encrypted)?}));
        }
        write_json(
            &target.join("room.json"),
            &json!({"format":"kairos-encrypted-library-v1","room":room}),
        )?;
        write_json(
            &target.join("directory.krs.json"),
            &serde_json::to_value(crypto::encrypt(&*key, room, "directory-index", &index)?)?,
        )?;
        let mut payload = json!({"files":manifest,"directory":{"name":"directory.krs.json","sha256":file_hash(&target.join("directory.krs.json"))?}});
        if !reuse.is_empty() {
            payload["private_task_reuse"] = json!(reuse);
        }
        write_json(
            &target.join("manifest.krs.json"),
            &serde_json::to_value(crypto::encrypt(&*key, room, "library-manifest", &payload)?)?,
        )?;
        let (bytes, hash, magnet) = torrent_with_tracker(&target, tracker.as_deref())?;
        let mut torrent_file = target.as_os_str().to_os_string();
        torrent_file.push(".torrent");
        let torrent_file = PathBuf::from(torrent_file);
        let mut output = new_file(&torrent_file)?;
        output.write_all(&bytes)?;
        output.sync_all()?;
        Ok(
            json!({"files":inputs.len(),"torrent":torrent_file,"magnet":magnet,"infohash":hash,"tracker":tracker,"opener":target.join("01-open-room.html")}),
        )
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&target);
    }
    result
}
fn manifest(source: &Path, root: &[u8], room: &str) -> Result<Value> {
    Ok(authenticated_manifest(source, root, room)?.0)
}
pub(crate) fn authenticated_manifest(
    source: &Path,
    root: &[u8],
    room: &str,
) -> Result<(Value, String)> {
    let meta = read_json(&source.join("room.json"), 10000)?;
    ensure!(
        meta["room"] == room && meta["format"] == "kairos-encrypted-library-v1",
        "This package belongs to another room"
    );
    let raw = read_bytes(&source.join("manifest.krs.json"), 32_000_000)?;
    authenticated_manifest_bytes(&raw, root, room)
}

/// Authenticate and identify the exact manifest bytes already read by a caller.
/// Room descriptor validation remains the package reader's responsibility.
pub(crate) fn authenticated_manifest_bytes(
    raw: &[u8],
    root: &[u8],
    room: &str,
) -> Result<(Value, String)> {
    ensure!(raw.len() <= 32_000_000, "Metadata exceeds size limit");
    let key = crypto::room_key(root, room)?;
    let manifest = crypto::decrypt(
        &*key,
        room,
        "library-manifest",
        &serde_json::from_slice(raw)?,
    )?;
    Ok((manifest, crypto::hash(raw)))
}
pub(crate) fn index_from_manifest(
    source: &Path,
    root: &[u8],
    room: &str,
    manifest: &Value,
) -> Result<Value> {
    let raw = read_bytes(&source.join("directory.krs.json"), 2_800_000)?;
    index_from_manifest_bytes(&raw, root, room, manifest)
}

/// Authenticate the exact directory bytes matched to an authenticated manifest.
pub(crate) fn index_from_manifest_bytes(
    raw: &[u8],
    root: &[u8],
    room: &str,
    manifest: &Value,
) -> Result<Value> {
    ensure!(raw.len() <= 2_800_000, "Metadata exceeds size limit");
    let directory = &manifest["directory"];
    ensure!(
        directory["name"] == "directory.krs.json",
        "No valid directory index in this package"
    );
    ensure!(
        crypto::hash(raw) == directory["sha256"],
        "Directory index integrity check failed"
    );
    let key = crypto::room_key(root, room)?;
    discovery::index(&crypto::decrypt(
        &*key,
        room,
        "directory-index",
        &serde_json::from_slice(raw)?,
    )?)
}

/// Authenticate one bounded file using the exact ciphertext bytes read from one
/// regular-file descriptor. No unauthenticated plaintext is written to disk.
pub(crate) fn bounded_plaintext(
    input: &Path,
    key: &[u8],
    aad: &str,
    expected: u64,
    expected_hash: &str,
    max: usize,
) -> Result<Vec<u8>> {
    ensure!(
        expected <= max as u64,
        "Library text file exceeds size limit"
    );
    let raw = read_bytes(input, expected + 32)?;
    ensure!(
        raw.len() as u64 == expected + 32,
        "Encrypted file length mismatch"
    );
    ensure!(&raw[..4] == b"KRS1", "Invalid encrypted file header");
    ensure!(
        crypto::hash(&raw) == expected_hash,
        "Encrypted file integrity check failed"
    );
    let plaintext = decrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(&raw[4..16]),
        aad.as_bytes(),
        &raw[16..raw.len() - 16],
        &raw[raw.len() - 16..],
    )
    .context("Encrypted file authentication failed")?;
    ensure!(
        plaintext.len() as u64 == expected,
        "Decrypted length mismatch"
    );
    Ok(plaintext)
}
pub fn index(source: &Path, root: &[u8], room: &str) -> Result<Value> {
    index_from_manifest(source, root, room, &manifest(source, root, room)?)
}
pub fn unpack(source: &Path, target: &Path, root: &[u8], room: &str) -> Result<Value> {
    let target = destination(source, target)?;
    let manifest = manifest(source, root, room)?;
    let files = manifest["files"]
        .as_array()
        .context("Invalid library manifest")?;
    ensure!(files.len() <= 100000, "Manifest exceeds this pilot's bound");
    let index = if manifest.get("directory").is_some() {
        index_from_manifest(source, root, room, &manifest)?
    } else {
        Value::Null
    };
    let key = crypto::derive(root, room.as_bytes(), b"KRS-library-files-v1")?;
    let stage_parent = target.parent().context("Destination parent required")?;
    let stage_dir = stage_parent.join(format!(".krs-unpack-stage-{}", crate::id()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&stage_dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(&stage_dir)?;
    }
    if let Err(error) = fs::create_dir(&target) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(error.into());
    }
    let result = (|| {
        let mut seen_outputs = BTreeSet::new();
        for (item_index, f) in files.iter().enumerate() {
            let original = relative(
                f["original"]
                    .as_str()
                    .context("Original filename required")?,
            )?;
            ensure!(
                seen_outputs.insert(original.clone()),
                "Duplicate output path"
            );
            let name = f["name"].as_str().context("Encrypted filename required")?;
            ensure!(encrypted_name(name), "Unsafe encrypted filename");
            let expected_hash = f["sha256"]
                .as_str()
                .context("Encrypted file digest required")?;
            let encrypted = source.join(name);
            let output = target.join(&original);
            let staged = stage_dir.join(format!("item-{item_index}"));
            decrypt_file(
                &encrypted,
                &staged,
                &*key,
                &format!("{room}:file:{name}"),
                f["size"].as_u64().context("File length required")?,
                Some(expected_hash),
            )?;
            fs::create_dir_all(output.parent().context("Output parent required")?)?;
            ensure!(!output.exists(), "Duplicate output path");
            fs::rename(&staged, &output)?;
        }
        Ok(json!({"files":files.len(),"index":index}))
    })();
    let _ = fs::remove_dir_all(&stage_dir);
    if result.is_err() {
        let _ = fs::remove_dir_all(&target);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_lengths_describe_the_consumed_stream() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("source");
        for size in [0, 1, 150_000] {
            let contents = vec![42; size];
            fs::write(&input, &contents)?;
            let encrypted = temp.path().join(format!("encrypted-{size}"));
            let consumed = encrypt_file(&input, &encrypted, &[7; 32], "test")?;
            assert_eq!(consumed, size as u64);
            assert_eq!(fs::metadata(&encrypted)?.len(), consumed + 32);
            // Metadata can change after encryption; the authenticated stream's
            // recorded size must still describe the bytes actually consumed.
            fs::write(&input, b"changed after encryption")?;
            let restored = temp.path().join(format!("restored-{size}"));
            let digest = file_hash(&encrypted)?;
            decrypt_file(
                &encrypted,
                &restored,
                &[7; 32],
                "test",
                consumed,
                Some(&digest),
            )?;
            assert_eq!(fs::read(restored)?, contents);
        }
        Ok(())
    }

    #[test]
    fn relative_rejects_noncanonical_and_unsafe_paths() {
        for bad in [
            "", "a\0b", "dir/", "/abs", "a//b", ".", "./a", "a/./b", "a/.", "..", "../a", "a/../b",
            "a/..", "a\\b", "C:foo",
        ] {
            assert!(relative(bad).is_err(), "path {bad:?} must be rejected");
        }
        assert_eq!(relative("docs/a.txt").unwrap(), PathBuf::from("docs/a.txt"));
        assert_eq!(
            relative("foo.krs-partial").unwrap(),
            PathBuf::from("foo.krs-partial")
        );
    }

    #[test]
    fn decrypt_file_verifies_length_sha256_and_deletes_output_on_gcm_failure() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("plain");
        fs::write(&input, b"authenticated payload")?;
        let encrypted = temp.path().join("enc");
        let consumed = encrypt_file(&input, &encrypted, &[9; 32], "aad")?;
        let digest = file_hash(&encrypted)?;

        let wrong_len = temp.path().join("wrong-len");
        assert!(decrypt_file(
            &encrypted,
            &wrong_len,
            &[9; 32],
            "aad",
            consumed + 1,
            Some(&digest),
        )
        .is_err());
        assert!(!wrong_len.exists());

        let wrong_hash = temp.path().join("wrong-hash");
        assert!(decrypt_file(
            &encrypted,
            &wrong_hash,
            &[9; 32],
            "aad",
            consumed,
            Some(&"0".repeat(64)),
        )
        .is_err());
        assert!(!wrong_hash.exists());

        let tampered = temp.path().join("tampered");
        let mut raw = fs::read(&encrypted)?;
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        fs::write(&tampered, &raw)?;
        let tampered_digest = file_hash(&tampered)?;
        let failed_gcm = temp.path().join("failed-gcm");
        assert!(decrypt_file(
            &tampered,
            &failed_gcm,
            &[9; 32],
            "aad",
            consumed,
            Some(&tampered_digest),
        )
        .is_err());
        assert!(!failed_gcm.exists());
        Ok(())
    }

    #[test]
    fn unpack_stages_outside_target_avoiding_partial_filename_collision() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let plain = temp.path().join("plain");
        fs::create_dir(&plain)?;
        fs::write(plain.join("foo"), b"primary file")?;
        fs::write(plain.join("foo.krs-partial"), b"literal partial filename")?;
        let packed = temp.path().join("packed");
        let root = [11u8; 32];
        pack_with_tracker(&plain, &packed, &root, "stage-room", &json!({}), None)?;
        let unpacked = temp.path().join("unpacked");
        unpack(&packed, &unpacked, &root, "stage-room")?;
        assert_eq!(fs::read(unpacked.join("foo"))?, b"primary file");
        assert_eq!(
            fs::read(unpacked.join("foo.krs-partial"))?,
            b"literal partial filename"
        );
        for entry in fs::read_dir(temp.path())? {
            let name = entry?.file_name();
            assert!(!name.to_string_lossy().starts_with(".krs-unpack-stage-"));
        }
        Ok(())
    }

    #[test]
    fn metadata_limit_applies_to_actual_bytes_read() -> Result<()> {
        let mut reader = std::io::Cursor::new(b"{}              ");
        assert!(bytes_from_reader(&mut reader, 8).is_err());
        assert_eq!(reader.position(), 9);
        assert_eq!(bytes_from_reader(&b"{}      "[..], 8)?, b"{}      ");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn metadata_reader_rejects_symlinks_and_non_regular_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("actual.json");
        fs::write(&file, b"{}")?;
        let link = temp.path().join("linked.json");
        std::os::unix::fs::symlink(file, &link)?;
        assert!(read_json(&link, 8).is_err());
        assert!(read_json(temp.path(), 8).is_err());
        Ok(())
    }
}
