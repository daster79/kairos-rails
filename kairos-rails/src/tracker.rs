//! Standard BitTorrent HTTP announce messages used as local room-activation signals.
//! This is an activation tracker, not a public peer rendezvous service or a credit proof.
use anyhow::{ensure, Context, Result};
use std::{collections::HashMap, sync::Mutex};

#[derive(Clone, Debug)]
pub struct Announce {
    pub hash: String,
    pub peer: String,
    pub port: u16,
    pub event: String,
    /// Remaining bytes reported by the local client, not verified contribution.
    pub left: Option<u64>,
    pub room: Option<String>,
    pub directory: bool,
}
fn decode(input: &str) -> Result<Vec<u8>> {
    let mut result = vec![];
    let mut bytes = input.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'%' => {
                let h = bytes.next().context("Incomplete percent escape")?;
                let l = bytes.next().context("Incomplete percent escape")?;
                let hex = |v: u8| (v as char).to_digit(16).context("Invalid percent escape");
                result.push((hex(h)? * 16 + hex(l)?) as u8);
            }
            b'+' => result.push(b' '),
            b => result.push(b),
        }
    }
    Ok(result)
}
impl Announce {
    pub fn parse(query: &str) -> Result<Self> {
        ensure!(query.len() <= 4096, "Announce query exceeds size limit");
        let mut fields = HashMap::new();
        for field in query.split('&') {
            let (name, value) = field.split_once('=').context("Invalid announce field")?;
            let name = String::from_utf8(decode(name)?)?;
            ensure!(
                fields.insert(name, decode(value)?).is_none(),
                "Repeated announce field"
            );
        }
        let hash = fields.get("info_hash").context("Torrent hash required")?;
        let peer = fields.get("peer_id").context("Peer ID required")?;
        ensure!(
            [20, 32].contains(&hash.len()) && peer.len() == 20,
            "Invalid torrent hash or peer ID"
        );
        let text = |name: &str| -> Result<String> {
            Ok(String::from_utf8(
                fields.get(name).cloned().unwrap_or_default(),
            )?)
        };
        let port = text("port")?.parse::<u16>()?;
        ensure!(port > 0, "Invalid peer port");
        let event = text("event")?;
        ensure!(
            ["", "started", "stopped", "completed"].contains(&event.as_str()),
            "Invalid announce event"
        );
        let left = fields
            .get("left")
            .map(|value| -> Result<u64> {
                String::from_utf8(value.clone())?
                    .parse::<u64>()
                    .context("Invalid remaining byte count")
            })
            .transpose()?;
        let room = text("room")?;
        ensure!(room.is_empty() || crate::valid_id(&room), "Invalid room ID");
        let kind = text("kind")?;
        ensure!(
            kind.is_empty() || kind == "directory",
            "Unsupported tracker kind"
        );
        ensure!(
            kind != "directory" || room.is_empty(),
            "Directory announce cannot select a room"
        );
        Ok(Self {
            hash: hex::encode(hash),
            peer: hex::encode(peer),
            port,
            event,
            left,
            room: (!room.is_empty()).then_some(room),
            directory: kind == "directory",
        })
    }
}
#[derive(Default)]
pub struct Sessions {
    peers: Mutex<HashMap<(String, String, u16), i64>>,
}
impl Sessions {
    pub fn observe(&self, a: &Announce, at: i64) -> Result<bool> {
        let mut peers = self
            .peers
            .lock()
            .map_err(|_| anyhow::anyhow!("Tracker state unavailable"))?;
        peers.retain(|_, seen| at.saturating_sub(*seen) < 180_000);
        let key = (a.hash.clone(), a.peer.clone(), a.port);
        let active = peers.keys().any(|(hash, _, _)| hash == &a.hash);
        if a.event == "stopped" {
            peers.remove(&key);
            return Ok(false);
        }
        ensure!(
            peers.contains_key(&key) || peers.len() < 4096,
            "Local tracker session limit reached"
        );
        peers.insert(key, at);
        Ok(!active)
    }
    pub fn retry(&self, a: &Announce) {
        if let Ok(mut peers) = self.peers.lock() {
            peers.remove(&(a.hash.clone(), a.peer.clone(), a.port));
        }
    }
}
pub fn success() -> Vec<u8> {
    b"d8:completei0e10:incompletei0e8:intervali30e12:min intervali15e5:peers0:e".to_vec()
}
pub fn failure(message: &str) -> Vec<u8> {
    format!("d14:failure reason{}:{}e", message.len(), message).into_bytes()
}

pub fn announce_url(room: Option<&str>, port: u16) -> Result<String> {
    ensure!(port > 0, "Invalid local tracker port");
    let mut url = url::Url::parse(&format!("http://127.0.0.1:{port}/announce"))?;
    match room {
        Some(room) => {
            ensure!(crate::valid_id(room), "Invalid room ID");
            url.query_pairs_mut().append_pair("room", room);
        }
        None => {
            url.query_pairs_mut().append_pair("kind", "directory");
        }
    }
    Ok(url.to_string())
}
