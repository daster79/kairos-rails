//! Pure, bounded selection policy for an explicitly configured worker pool.
//!
//! These helpers neither discover workers nor prove their eligibility. The
//! transport owns bounded probes and advances its cursor only when registering
//! the outgoing request. Registration does not prove delivery to the worker.

use crate::peer_governance::PublicKey;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_PEERS: usize = 16;
pub const MAX_PARALLEL_PROBES: usize = 3;
pub const PROBE_TIMEOUT_MS: u64 = 500;
pub const SELECTION_DEADLINE_MS: u64 = 3000;

/// An exact worker key or the literal selector for the configured pool.
/// Serialization retains the existing explicit-key string wire format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Recipient {
    Peer(PublicKey),
    Pool,
}

impl Recipient {
    pub fn parse(value: &str) -> Result<Self> {
        if value == "pool" {
            Ok(Self::Pool)
        } else {
            Ok(Self::Peer(PublicKey::parse(value)?))
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Peer(peer) => peer.as_str(),
            Self::Pool => "pool",
        }
    }
}

impl TryFrom<String> for Recipient {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

impl From<Recipient> for String {
    fn from(value: Recipient) -> Self {
        value.as_str().to_owned()
    }
}

/// Sort the unique configured keys, starting immediately after the last pool
/// recipient committed at outgoing request registration. A removed cursor starts
/// at the first key. Reading this order never advances the caller's cursor.
pub fn rotating_order(
    peers: &BTreeSet<PublicKey>,
    last: Option<&PublicKey>,
) -> Result<Vec<PublicKey>> {
    ensure!(!peers.is_empty(), "Configured worker pool is empty");
    ensure!(
        peers.len() <= MAX_PEERS,
        "Configured worker pool exceeds 16 peers"
    );
    let mut order: Vec<_> = peers.iter().cloned().collect();
    if let Some(index) = last.and_then(|peer| order.iter().position(|entry| entry == peer)) {
        let start = (index + 1) % order.len();
        order.rotate_left(start);
    }
    Ok(order)
}

/// Choose the earliest eligible peer in a validated rotating order, so same-wave
/// completion timing cannot reorder selection. Eligibility must come from the
/// transport's current bounded probes, not from this helper.
pub fn choose_same_wave(order: &[PublicKey], eligible: &BTreeSet<PublicKey>) -> Option<PublicKey> {
    order.iter().find(|peer| eligible.contains(*peer)).cloned()
}
