//! Bounded discovery of signed room metadata from an authenticated library.
//!
//! This snapshot performs no network or filesystem access. A self-signature
//! identifies the publisher; it does not represent approval by Axios.
use crate::discovery;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use unicode_normalization::UnicodeNormalization;

pub const MAX_ENTRIES: usize = 1000;
pub const MAX_QUERY_UTF16: usize = 200;
pub const PAGE_LIMIT: usize = 50;

struct Entry {
    room: String,
    publisher: String,
    name: String,
    interest: String,
    description: String,
    magnet: String,
    archive_bytes: u64,
    updated: i64,
    normalized_name: String,
    metadata: String,
}
impl Entry {
    fn public(&self) -> Value {
        json!({
            "room": self.room,
            "publisher": self.publisher,
            "name": self.name,
            "interest": self.interest,
            "description": self.description,
            "magnet": self.magnet,
            "archive_bytes": self.archive_bytes,
            "updated": self.updated,
        })
    }
}

fn normalize(value: &str) -> String {
    value.nfkc().collect::<String>().to_lowercase()
}

/// An immutable, SQL-free catalogue with only public announcement metadata.
/// It retains neither library root keys nor feed URLs or remote room URLs.
pub struct Directory {
    entries: Vec<Entry>,
}
impl Directory {
    pub fn from_index(value: &Value) -> Result<Self> {
        // Reuse the signed discovery format and its newest-per-publisher/room
        // deduplication. Distinct publishers advertising one room remain distinct.
        let index = discovery::index(value)?;
        let announcements = index["entries"]
            .as_array()
            .context("Announcements must be an array")?;
        ensure!(
            announcements.len() <= MAX_ENTRIES,
            "Use at most 1000 announcements"
        );
        let mut entries = Vec::with_capacity(announcements.len());
        for envelope in announcements {
            let announcement = discovery::verify(envelope)?;
            let manifest = announcement.manifest;
            let room = manifest["id"].as_str().context("Room ID required")?;
            let name = manifest["name"].as_str().context("Room name required")?;
            let interest = manifest["interest"].as_str().context("Interest required")?;
            let description = manifest["description"]
                .as_str()
                .context("Description required")?;
            let magnet = manifest["magnet"]
                .as_str()
                .context("Library magnet required")?;
            let archive_bytes = manifest["archiveBytes"]
                .as_u64()
                .context("Archive size required")?;
            let updated = manifest["updated"]
                .as_i64()
                .context("Update timestamp required")?;
            let metadata = normalize(&format!(
                "{name}\n{interest}\n{description}\n{room}\n{}",
                announcement.publisher
            ));
            entries.push(Entry {
                room: room.into(),
                publisher: announcement.publisher,
                name: name.into(),
                interest: interest.into(),
                description: description.into(),
                magnet: magnet.into(),
                archive_bytes,
                updated,
                normalized_name: normalize(name),
                metadata,
            });
        }
        entries.sort_by(|a, b| {
            a.normalized_name
                .cmp(&b.normalized_name)
                .then_with(|| a.room.cmp(&b.room))
                .then_with(|| a.publisher.cmp(&b.publisher))
        });
        Ok(Self { entries })
    }

    pub fn summary(&self) -> Value {
        json!({"status": "loaded", "known_rooms": self.entries.len()})
    }

    /// Match every whitespace-separated term across normalized public metadata.
    /// Empty queries browse the catalogue in its deterministic order.
    pub fn search(&self, query: &str, offset: usize) -> Result<Value> {
        ensure!(
            query.encode_utf16().take(MAX_QUERY_UTF16 + 1).count() <= MAX_QUERY_UTF16,
            "Directory query exceeds 200 UTF-16 characters"
        );
        ensure!(offset <= MAX_ENTRIES, "Directory offset exceeds 1000");
        let normalized = normalize(query);
        let terms: Vec<_> = normalized.split_whitespace().collect();
        let matches: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| terms.iter().all(|term| entry.metadata.contains(*term)))
            .collect();
        let entries: Vec<_> = matches
            .iter()
            .skip(offset)
            .take(PAGE_LIMIT)
            .map(|entry| entry.public())
            .collect();
        Ok(json!({
            "entries": entries,
            "total": matches.len(),
            "offset": offset,
            "limit": PAGE_LIMIT,
        }))
    }

    /// Return the signed public magnet for an explicitly selected publisher/room.
    /// This performs no torrent launch or remote-room request.
    pub fn magnet(&self, room: &str, publisher: &str) -> Result<String> {
        self.entries
            .iter()
            .find(|entry| entry.room == room && entry.publisher == publisher)
            .map(|entry| entry.magnet.clone())
            .context("Room announcement not found")
    }
}
