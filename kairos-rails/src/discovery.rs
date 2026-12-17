use crate::{crypto, now_ms, valid_id};
use anyhow::{ensure, Context, Result};
use serde::de::{Deserialize, Deserializer, Error as DeError, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Number, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Write};
use url::{Host, Url};

const MAX_INDEX_BYTES: usize = 2_000_000;

struct StrictJsonValue(Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Value;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, value: bool) -> std::result::Result<Value, E> {
                Ok(Value::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> std::result::Result<Value, E> {
                Ok(Value::Number(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> std::result::Result<Value, E> {
                Ok(Value::Number(value.into()))
            }

            fn visit_f64<E>(self, value: f64) -> std::result::Result<Value, E>
            where
                E: DeError,
            {
                Number::from_f64(value)
                    .map(Value::Number)
                    .ok_or_else(|| E::custom("Invalid JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> std::result::Result<Value, E>
            where
                E: DeError,
            {
                Ok(Value::String(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> std::result::Result<Value, E> {
                Ok(Value::String(value))
            }

            fn visit_none<E>(self) -> std::result::Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_some<D>(self, deserializer: D) -> std::result::Result<Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                StrictJsonValue::deserialize(deserializer).map(|value| value.0)
            }

            fn visit_unit<E>(self) -> std::result::Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(StrictJsonValue(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Value::Array(items))
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut object = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if object.contains_key(&key) {
                        return Err(DeError::custom(format!("Duplicate JSON key: {key}")));
                    }
                    let StrictJsonValue(value) = map.next_value()?;
                    object.insert(key, value);
                }
                Ok(Value::Object(object))
            }
        }

        deserializer
            .deserialize_any(StrictVisitor)
            .map(StrictJsonValue)
    }
}

pub(crate) fn parse_strict_json(raw: &str) -> Result<Value> {
    Ok(serde_json::from_str::<StrictJsonValue>(raw)?.0)
}

fn bounded_json_size(value: &Value, limit: usize) -> Result<usize> {
    struct LimitWriter {
        written: usize,
        limit: usize,
        exceeded: bool,
    }

    impl Write for LimitWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let Some(next) = self
                .written
                .checked_add(buf.len())
                .filter(|&total| total <= self.limit)
            else {
                self.exceeded = true;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Directory index exceeds size limit",
                ));
            };
            self.written = next;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut writer = LimitWriter {
        written: 0,
        limit,
        exceeded: false,
    };
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(writer.written),
        Err(_) if writer.exceeded => anyhow::bail!("Directory index exceeds 2 MB"),
        Err(err) => Err(err.into()),
    }
}

pub fn loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    }
}
pub fn feed_url(value: &str) -> Result<Url> {
    ensure!(value.len() <= 2048, "Invalid feed URL");
    let u = Url::parse(value)?;
    ensure!(
        u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && (u.scheme() == "https" || (u.scheme() == "http" && loopback(&u))),
        "Feed requires HTTPS or localhost without credentials"
    );
    Ok(u)
}
pub fn magnet(value: &str) -> Result<String> {
    ensure!(value.len() <= 4096, "Magnet exceeds size limit");
    let u = Url::parse(value)?;
    ensure!(u.scheme() == "magnet", "Use a BitTorrent magnet");
    let valid = u.query_pairs().filter(|(k, _)| k == "xt").any(|(_, v)| {
        if let Some(h) = v.strip_prefix("urn:btih:") {
            (h.len() == 40 && h.bytes().all(|c| c.is_ascii_hexdigit()))
                || (h.len() == 32
                    && h.bytes()
                        .all(|c| c.is_ascii_alphabetic() || (b'2'..=b'7').contains(&c)))
        } else if let Some(h) = v.strip_prefix("urn:btmh:1220") {
            h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit())
        } else {
            false
        }
    });
    ensure!(valid, "Use a v1 or v2 BitTorrent magnet");
    Ok(u.to_string())
}
/// Resolve one exact public torrent topic for local activation/registration.
/// Other advertised magnet parameters never select a room or program.
pub fn magnet_infohash(value: &str) -> Result<String> {
    let canonical = magnet(value)?;
    let url = Url::parse(&canonical)?;
    ensure!(
        url.host().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path().is_empty()
            && url.fragment().is_none(),
        "Use a plain public BitTorrent magnet"
    );
    let topics: Vec<_> = url
        .query_pairs()
        .filter(|(key, _)| key == "xt")
        .map(|(_, value)| value.into_owned())
        .collect();
    ensure!(
        topics.len() == 1,
        "Magnet must identify exactly one torrent"
    );
    let topic = &topics[0];
    if let Some(hash) = topic.strip_prefix("urn:btmh:1220") {
        ensure!(hash.len() == 64, "Invalid v2 infohash");
        return crate::activation::torrent_hash(hash);
    }
    let hash = topic
        .strip_prefix("urn:btih:")
        .context("Unsupported torrent topic")?;
    if hash.len() == 40 {
        return crate::activation::torrent_hash(hash);
    }
    ensure!(hash.len() == 32, "Invalid v1 infohash");
    let mut accumulator = 0u32;
    let mut bits = 0;
    let mut bytes = Vec::with_capacity(20);
    for byte in hash.bytes() {
        let value = match byte.to_ascii_uppercase() {
            b'A'..=b'Z' => byte.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => anyhow::bail!("Invalid base32 infohash"),
        };
        accumulator = (accumulator << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    ensure!(bytes.len() == 20 && bits == 0, "Invalid base32 infohash");
    Ok(hex::encode(bytes))
}
pub struct Announcement {
    pub manifest: Value,
    pub publisher: String,
    pub envelope: Value,
}
pub fn verify(envelope: &Value) -> Result<Announcement> {
    let payload = envelope["payload"]
        .as_str()
        .context("Signed payload required")?;
    let signature = envelope["signature"]
        .as_str()
        .context("Signature required")?;
    ensure!(
        payload.len() <= 36000 && payload.encode_utf16().count() <= 9000 && signature.len() <= 200,
        "Announcement exceeds size limit"
    );
    crypto::verify(&envelope["publicKey"], payload.as_bytes(), signature)?;
    let manifest = parse_strict_json(payload)?;
    let object = manifest.as_object().context("Invalid public manifest")?;
    let fields = [
        "version",
        "id",
        "name",
        "interest",
        "description",
        "magnet",
        "archiveBytes",
        "roomUrl",
        "updated",
    ];
    ensure!(
        object.keys().all(|k| fields.contains(&k.as_str())) && manifest["version"] == 1,
        "Invalid public manifest"
    );
    let room = manifest["id"].as_str().context("Room ID required")?;
    let name = manifest["name"].as_str().context("Room name required")?;
    let interest = manifest["interest"].as_str().context("Interest required")?;
    let description = manifest["description"]
        .as_str()
        .context("Description required")?;
    let archive = manifest["archiveBytes"]
        .as_u64()
        .context("Archive size required")?;
    let updated = manifest["updated"]
        .as_i64()
        .context("Update timestamp required")?;
    ensure!(
        valid_id(room)
            && (2..=64).contains(&name.trim().encode_utf16().count())
            && interest.encode_utf16().count() <= 100
            && description.encode_utf16().count() <= 500
            && archive <= 9_007_199_254_740_991
            && (0..=now_ms() + 120000).contains(&updated),
        "Invalid public manifest fields"
    );
    magnet(
        manifest["magnet"]
            .as_str()
            .context("Library magnet required")?,
    )?;
    let url = feed_url(manifest["roomUrl"].as_str().context("Room URL required")?)?;
    let pairs: Vec<_> = url.query_pairs().collect();
    ensure!(
        pairs.len() == 1 && pairs[0].0 == "room" && pairs[0].1 == room,
        "Room URL must not contain a private invitation"
    );
    let public = &envelope["publicKey"];
    let publisher = crypto::publisher(public)?;
    Ok(Announcement {
        manifest,
        publisher,
        envelope: json!({"payload":payload,"signature":signature,
        "publicKey":{"kty":"EC","crv":"P-256","x":public["x"],"y":public["y"]}}),
    })
}
pub struct VerifiedIndex {
    pub announcements: Vec<Announcement>,
    pub feeds: Vec<String>,
}
pub fn index_verified(value: &Value) -> Result<VerifiedIndex> {
    if let Some(format) = value.get("format") {
        ensure!(
            format == "kairos-directory-index-v1",
            "Unsupported directory index"
        );
    }
    if let Some(version) = value.get("version") {
        ensure!(version == 1, "Unsupported directory version");
    }
    bounded_json_size(value, MAX_INDEX_BYTES)?;
    let empty = vec![];
    let entries = match value.get("entries") {
        Some(v) => v.as_array().context("Announcements must be an array")?,
        None => &empty,
    };
    ensure!(entries.len() <= 1000, "Use at most 1000 announcements");
    let feeds = match value.get("feeds") {
        Some(v) => v.as_array().context("Feeds must be an array")?,
        None => &empty,
    };
    ensure!(feeds.len() <= 20, "Use at most 20 update feeds");
    let mut positions = HashMap::new();
    let mut announcements: Vec<Announcement> = vec![];
    for e in entries {
        let verified = verify(e)?;
        let k = format!(
            "{}:{}",
            verified.publisher,
            verified.manifest["id"].as_str().unwrap_or_default()
        );
        if let Some(&position) = positions.get(&k) {
            let old: &Announcement = &announcements[position];
            if verified.manifest["updated"].as_i64() > old.manifest["updated"].as_i64() {
                announcements[position] = verified;
            }
        } else {
            positions.insert(k, announcements.len());
            announcements.push(verified);
        }
    }
    let mut seen = HashSet::new();
    let mut updates = vec![];
    for f in feeds {
        let u = feed_url(f.as_str().context("Feed URL must be a string")?)?.to_string();
        if seen.insert(u.clone()) {
            updates.push(u);
        }
    }
    Ok(VerifiedIndex {
        announcements,
        feeds: updates,
    })
}
pub fn index(value: &Value) -> Result<Value> {
    let verified = index_verified(value)?;
    Ok(json!({
        "format": "kairos-directory-index-v1",
        "version": 1,
        "generated": now_ms(),
        "entries": verified
            .announcements
            .into_iter()
            .map(|a| a.envelope)
            .collect::<Vec<_>>(),
        "feeds": verified.feeds,
    }))
}

#[cfg(test)]
mod tests {
    use super::{bounded_json_size, index, index_verified, parse_strict_json, verify};
    use crate::{crypto, now_ms};
    use p256::ecdsa::SigningKey;
    use serde_json::json;

    #[test]
    fn strict_json_rejects_duplicate_keys_at_any_nesting_level() {
        assert!(parse_strict_json(r#"{"a":1,"b":[true,false,null,1.5,{"c":"ok"}]}"#).is_ok());
        assert!(parse_strict_json(r#"{"id":"a","id":"b"}"#).is_err());
        assert!(parse_strict_json(r#"{"id":"a","\u0069d":"b"}"#).is_err());
        assert!(parse_strict_json(r#"{"outer":{"x":1,"x":2}}"#).is_err());
        assert!(parse_strict_json(r#"[{"k":1,"k":2}]"#).is_err());
    }

    #[test]
    fn verify_rejects_signed_payload_with_duplicate_keys() {
        let key = SigningKey::from_slice(&[3u8; 32]).unwrap();
        let now = now_ms();
        let payload = format!(
            r#"{{"version":1,"id":"room-one-123","id":"room-two-123","name":"Duplicate room","interest":"Law","description":"Duplicate key test","magnet":"magnet:?xt=urn:btih:{}","archiveBytes":100,"roomUrl":"http://localhost:8787/?room=room-two-123","updated":{now}}}"#,
            "a".repeat(40)
        );
        let envelope = json!({
            "payload": payload,
            "signature": crypto::sign(&key, payload.as_bytes()),
            "publicKey": crypto::public_jwk(&key),
        });
        assert!(verify(&envelope).is_err());
    }

    #[test]
    fn bounded_json_size_matches_compact_serialization_and_enforces_limit() {
        let value = json!({"format": "kairos-directory-index-v1", "entries": ["hello\"world"]});
        let expected = value.to_string().len();
        assert_eq!(bounded_json_size(&value, expected).unwrap(), expected);
        assert!(bounded_json_size(&value, expected - 1).is_err());
    }

    #[test]
    fn index_verified_deduplicates_and_matches_index_output() {
        let key = SigningKey::from_slice(&[5u8; 32]).unwrap();
        let now = now_ms();
        let make = |updated: i64, description: &str| {
            let payload = json!({
                "version": 1,
                "id": "room-alpha-123",
                "name": "Alpha room",
                "interest": "Research",
                "description": description,
                "magnet": format!("magnet:?xt=urn:btih:{}", "b".repeat(40)),
                "archiveBytes": 42,
                "roomUrl": "http://localhost:8787/?room=room-alpha-123",
                "updated": updated,
            })
            .to_string();
            json!({
                "payload": payload,
                "signature": crypto::sign(&key, payload.as_bytes()),
                "publicKey": crypto::public_jwk(&key),
            })
        };
        let input = json!({
            "entries": [make(now - 500, "old"), make(now, "new")],
            "feeds": ["https://example.org/a.json", "https://example.org/a.json"],
        });
        let verified = index_verified(&input).unwrap();
        assert_eq!(verified.announcements.len(), 1);
        assert_eq!(verified.announcements[0].manifest["description"], "new");
        assert_eq!(verified.feeds, ["https://example.org/a.json"]);
        let rendered = index(&input).unwrap();
        assert_eq!(rendered["entries"].as_array().unwrap().len(), 1);
        assert_eq!(rendered["feeds"], json!(["https://example.org/a.json"]));
    }
}
