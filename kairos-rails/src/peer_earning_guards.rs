//! Nonmonetary E1-E6 Timē earning guards, anti-self-dealing dual-signed relay
//! receipts, epoch-bound Proof-of-Retrievability, strict <=20% standby cap,
//! and upper-tail idle demurrage (§4.1-4.3).
//!
//! Designed strictly for non-transferable, non-speculative local room accounting:
//!   - There is NO transfer operation anywhere by construction.
//!   - E1 Compute always dominates E2 Relay, E3 Storage PoR, E5 Corpus, E6 Duty,
//!     and E4 Standby.
//!   - E2 Dual-Signed Relay Receipts enforce the combined E2+E4 anti-self-dealing
//!     invariant `(10_000 - e4_max_share_bps) * (2 * burn - e2) > e4_max_share_bps * (e2 - burn)`
//!     and credit only net relay gain to `total_earned`, so self-dealing between an
//!     attacker's own keys strictly loses Timē even with E4 standby harvesting.
//!   - E4 Surprise Standby micro-challenges are strictly capped at `<= 20%` of
//!     cumulative earned Timē (an idle farm doing zero real work earns 0).
//!   - Upper-tail demurrage decays ONLY excess balance strictly above the room's
//!     90th-percentile cap over positive-balance accounts and NEVER decays newcomer
//!     Charis goodwill.
use crate::peer_governance::{Digest, PublicKey, Signature};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const VERSION: u8 = 1;
pub const BPS_DENOMINATOR: u32 = 10_000;
pub const MAX_E4_STANDBY_BPS: u32 = 2_000; // Hard 20.00% ceiling on standby earnings
pub const DEFAULT_UPPER_TAIL_DEMURRAGE_BPS: u32 = 100; // 1.00%/month strictly above 90th percentile
pub const DEFAULT_FREE_DAILY_TASKS: u64 = 2; // ADR-02 / ADR-18 zero-balance daily tasks per device
/// Sybil-proof friend referral reward: 10 non-decayed free Charis turns unlocked once an
/// invited friend genuinely graduates 3-part probation (never inflates E4 standby ceiling).
pub const DEFAULT_REFERRAL_BONUS_TURNS: u64 = 10;
pub const MAX_REFERRAL_REWARDS_PER_REFERRER: u32 = 20;
pub const REFERRAL_REWARD_DOMAIN: &str = "kairos-referral-bonus-v1";
pub const MAX_WIRE_BYTES: usize = 32 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ACCOUNTS: usize = 8_192;
pub const MAX_REPLAY_IDS: usize = 65_536;
pub const MAX_UNITS_PER_RECEIPT: u64 = 10_000;
pub const MIN_DEMURRAGE_POSITIVE_ACCOUNTS: usize = 10;

pub const RELAY_RECEIPT_DOMAIN: &str = "kairos-e2-relay-receipt-v1";
pub const STORAGE_POR_DOMAIN: &str = "kairos-e3-storage-por-v1";
pub const EARNING_SNAPSHOT_DOMAIN: &str = "kairos-earning-guards-snapshot-v1";

fn canonical_bounded_bytes<T: Serialize>(
    domain: &str,
    value: &T,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(
        raw.len() <= max_bytes,
        "Earning guard object exceeds byte limit"
    );
    let mut out = Vec::with_capacity(domain.len() + 1 + raw.len());
    out.extend_from_slice(domain.as_bytes());
    out.push(0);
    out.extend_from_slice(&raw);
    Ok(out)
}

fn canonical_bytes<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>> {
    canonical_bounded_bytes(domain, value, MAX_WIRE_BYTES)
}

fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<()> {
    struct NoDup;
    impl<'de> serde::de::DeserializeSeed<'de> for NoDup {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> std::result::Result<(), D::Error> {
            struct NoDupVisitor;
            impl<'de> serde::de::Visitor<'de> for NoDupVisitor {
                type Value = ();
                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a JSON value without duplicate object keys")
                }
                fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_str<E>(self, _: &str) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_unit<E>(self) -> std::result::Result<(), E> {
                    Ok(())
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> std::result::Result<(), A::Error> {
                    while seq.next_element_seed(NoDup)?.is_some() {}
                    Ok(())
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<(), A::Error> {
                    let mut keys = BTreeSet::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if !keys.insert(key) {
                            return Err(serde::de::Error::custom("Duplicate JSON object key"));
                        }
                        map.next_value_seed(NoDup)?;
                    }
                    Ok(())
                }
            }
            deserializer.deserialize_any(NoDupVisitor)
        }
    }
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    serde::de::DeserializeSeed::deserialize(NoDup, &mut deserializer)?;
    deserializer.end()?;
    Ok(())
}

/// Parse untrusted JSON bytes under a strict byte cap, rejecting duplicate keys at any depth,
/// floating-point numbers, unknown fields (via `deny_unknown_fields`), and trailing bytes.
pub fn parse_bounded_json<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T> {
    ensure!(
        bytes.len() <= max_bytes,
        "Earning guard JSON payload exceeds byte limit"
    );
    reject_duplicate_json_keys(bytes)?;
    Ok(serde_json::from_slice(bytes)?)
}

pub fn parse_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    parse_bounded_json(bytes, MAX_WIRE_BYTES)
}

pub fn parse_bounded_snapshot<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    parse_bounded_json(bytes, MAX_SNAPSHOT_BYTES)
}

fn sign_domain<T: Serialize>(domain: &str, value: &T, key: &SigningKey) -> Result<Signature> {
    let msg = canonical_bytes(domain, value)?;
    let sig: EcdsaSignature = key.sign(&msg);
    let normalized = sig.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(normalized.to_bytes()))
}

fn verify_domain<T: Serialize>(
    domain: &str,
    value: &T,
    key: &PublicKey,
    signature: &Signature,
) -> Result<()> {
    let msg = canonical_bytes(domain, value)?;
    let vk = key.canonical_verifying_key()?;
    let sig = signature.canonical_ecdsa_signature()?;
    vk.verify(&msg, &sig)
        .context("Invalid P-256 signature on earning guard proof")
}

fn por_claim_key(holder: &PublicKey, epoch_nonce: &Digest, chunk_index: u32) -> String {
    format!(
        "{}:{}:{}",
        holder.as_str(),
        epoch_nonce.as_str(),
        chunk_index
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EarningCategory {
    E1Compute,
    E2Relay,
    E3StoragePor,
    E4Standby,
    E5Corpus,
    E6Duty,
}

/// Room-scoped nonmonetary E1-E6 rate policy enforcing protocol-fixed invariants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EarningGuardPolicy {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub e1_compute_rate: u64,
    pub e2_relay_rate: u64,
    /// Symmetric burn paid by BOTH relay and receiver per unit (must satisfy E2+E4 burn bound).
    pub e2_burn_per_side: u64,
    pub e3_storage_por_rate: u64,
    pub e4_standby_rate: u64,
    pub e5_corpus_rate: u64,
    pub e6_duty_rate: u64,
    /// Maximum cumulative standby share in bps (must be <= 2000 = 20%).
    pub e4_max_share_bps: u32,
    /// Upper-tail monthly demurrage rate in bps (e.g. 100 = 1%/mo above 90th percentile).
    pub upper_tail_demurrage_bps: u32,
    /// Maximum allowed verifier-observed response latency for E3 PoR challenges.
    pub por_max_response_ms: u64,
    /// Starter non-decayed Charis goodwill for newcomers (equal access).
    pub default_charis_allowance: u64,
}

impl EarningGuardPolicy {
    /// Recommended ADR-18 nonmonetary E1-E6 room defaults:
    /// - E1 Compute highest (`100`), with strong E2 Relay (`40`, burn `25`), E3 Storage PoR (`35`),
    ///   and E5 Corpus (`30`) so laptops without GPUs earn steady Timē;
    /// - E4 Standby capped at `<= 20%` (`2000 bps`);
    /// - Upper-tail demurrage ON by default (`100 bps` = `1%/mo` strictly above 90th percentile);
    /// - `default_charis_allowance = 2` (2 free completed daily tasks per device, never decayed).
    pub fn default_for_room(room: impl Into<String>, genesis_id: Digest) -> Self {
        Self {
            version: VERSION,
            room: room.into(),
            genesis_id,
            e1_compute_rate: 100,
            e2_relay_rate: 40,
            e2_burn_per_side: 25,
            e3_storage_por_rate: 35,
            e4_standby_rate: 10,
            e5_corpus_rate: 30,
            e6_duty_rate: 25,
            e4_max_share_bps: MAX_E4_STANDBY_BPS,
            upper_tail_demurrage_bps: DEFAULT_UPPER_TAIL_DEMURRAGE_BPS,
            por_max_response_ms: 5_000,
            default_charis_allowance: DEFAULT_FREE_DAILY_TASKS,
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported earning guard policy version"
        );
        ensure!(crate::valid_id(&self.room), "Invalid earning policy room");
        // Protocol-fixed ordering: E1 Compute > E2/E3/E5/E6 > 0; E2/E3 > E4 > 0.
        ensure!(
            self.e5_corpus_rate > 0 && self.e6_duty_rate > 0,
            "E5 corpus and E6 duty rates must be positive"
        );
        ensure!(
            self.e1_compute_rate > self.e2_relay_rate
                && self.e1_compute_rate > self.e3_storage_por_rate
                && self.e1_compute_rate > self.e5_corpus_rate
                && self.e1_compute_rate > self.e6_duty_rate,
            "E1 compute must strictly dominate all other earning rates"
        );
        ensure!(
            self.e2_relay_rate > self.e4_standby_rate
                && self.e3_storage_por_rate > self.e4_standby_rate
                && self.e4_standby_rate > 0,
            "E2 relay and E3 storage PoR must strictly exceed positive E4 standby rate"
        );
        ensure!(
            self.e4_max_share_bps > 0 && self.e4_max_share_bps <= MAX_E4_STANDBY_BPS,
            "e4_max_share_bps must lie in 1..=2000 (<= 20%)"
        );
        // Combined E2 + E4 anti-self-dealing invariant:
        // Honest relay nets positive (`e2 > burn`), while self-dealing Sybil pair loses
        // `2 * burn - e2` per unit and unlocks at most `(e4_bps / (10_000 - e4_bps)) * (e2 - burn)`
        // in E4 standby credit. Require strict net loss:
        //   (10_000 - e4_max_share_bps) * (2 * burn - e2) > e4_max_share_bps * (e2 - burn).
        let relay_net_per_unit = u128::from(self.e2_relay_rate)
            .checked_sub(u128::from(self.e2_burn_per_side))
            .filter(|&v| v > 0)
            .context("E2 invariant failed: require e2_relay_rate > e2_burn_per_side")?;
        let sybil_loss_per_unit = u128::from(self.e2_burn_per_side)
            .checked_mul(2)
            .and_then(|two_b| two_b.checked_sub(u128::from(self.e2_relay_rate)))
            .filter(|&v| v > 0)
            .context("E2 anti-self-dealing failed: require 2 * burn > e2_relay_rate")?;
        let lhs = u128::from(BPS_DENOMINATOR - self.e4_max_share_bps)
            .checked_mul(sybil_loss_per_unit)
            .context("E2+E4 anti-self-dealing lhs overflow")?;
        let rhs = u128::from(self.e4_max_share_bps)
            .checked_mul(relay_net_per_unit)
            .context("E2+E4 anti-self-dealing rhs overflow")?;
        ensure!(
            lhs > rhs,
            "E2+E4 anti-self-dealing invariant failed: combined relay + standby self-dealing must strictly lose Timē"
        );
        ensure!(
            self.upper_tail_demurrage_bps <= 1_000,
            "upper_tail_demurrage_bps must not exceed 1000 bps (10%)"
        );
        ensure!(
            self.por_max_response_ms > 0,
            "por_max_response_ms must be positive"
        );
        Ok(())
    }
}

/// Dual-signed E2 relay transfer receipt requiring BOTH relay and distinct receiver signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayTransferClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub receipt_id: String,
    pub relay: PublicKey,
    pub receiver: PublicKey,
    pub payload_sha256: Digest,
    pub units: u64,
    pub completed_at_ms: u64,
}

impl RelayTransferClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "Unsupported relay receipt version");
        ensure!(crate::valid_id(&self.room), "Invalid relay room");
        ensure!(crate::valid_id(&self.receipt_id), "Invalid receipt_id");
        ensure!(
            self.relay != self.receiver,
            "Relay and receiver must be distinct public keys"
        );
        ensure!(
            self.units > 0 && self.units <= MAX_UNITS_PER_RECEIPT,
            "Relay units must be in 1..=10000"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRelayTransferReceipt {
    pub claims: RelayTransferClaims,
    pub relay_signature: Signature,
    pub receiver_signature: Signature,
}

impl SignedRelayTransferReceipt {
    pub fn sign_both(
        claims: RelayTransferClaims,
        relay_key: &SigningKey,
        receiver_key: &SigningKey,
    ) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.relay == PublicKey::from_signing_key(relay_key)
                && claims.receiver == PublicKey::from_signing_key(receiver_key),
            "Signing keys must match claims.relay and claims.receiver"
        );
        let relay_signature = sign_domain(RELAY_RECEIPT_DOMAIN, &claims, relay_key)?;
        let receiver_signature = sign_domain(RELAY_RECEIPT_DOMAIN, &claims, receiver_key)?;
        Ok(Self {
            claims,
            relay_signature,
            receiver_signature,
        })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain(
            RELAY_RECEIPT_DOMAIN,
            &self.claims,
            &self.claims.relay,
            &self.relay_signature,
        )?;
        verify_domain(
            RELAY_RECEIPT_DOMAIN,
            &self.claims,
            &self.claims.receiver,
            &self.receiver_signature,
        )
    }
}

/// Epoch-nonce-bound E3 Proof-of-Retrievability storage challenge response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePorClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub challenge_id: String,
    pub holder: PublicKey,
    pub epoch_nonce: Digest,
    pub chunk_index: u32,
    pub observed_chunk_sha256: Digest,
    pub challenged_at_ms: u64,
    pub responded_at_ms: u64,
}

impl StoragePorClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "Unsupported PoR proof version");
        ensure!(crate::valid_id(&self.room), "Invalid PoR room");
        ensure!(crate::valid_id(&self.challenge_id), "Invalid challenge_id");
        ensure!(
            self.responded_at_ms >= self.challenged_at_ms,
            "PoR response timestamp cannot precede challenge timestamp"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStoragePorProof {
    pub claims: StoragePorClaims,
    pub signature: Signature,
}

impl SignedStoragePorProof {
    pub fn sign(claims: StoragePorClaims, holder_key: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.holder == PublicKey::from_signing_key(holder_key),
            "Signing key does not match claims.holder"
        );
        let signature = sign_domain(STORAGE_POR_DOMAIN, &claims, holder_key)?;
        Ok(Self { claims, signature })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain(
            STORAGE_POR_DOMAIN,
            &self.claims,
            &self.claims.holder,
            &self.signature,
        )
    }
}

/// Authoritative verifier-observed challenge specification for E3 Storage PoR settlement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoragePorChallengeSpec<'a> {
    pub challenge_id: &'a str,
    pub epoch_id: u64,
    pub epoch_nonce: &'a Digest,
    pub chunk_index: u32,
    pub expected_chunk_sha256: &'a Digest,
    pub challenged_at_ms: u64,
    pub observed_responded_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NonmonetaryTimeAccount {
    pub peer: PublicKey,
    pub time_balance: u64,
    /// Non-transferable Timē temporarily escrowed (e.g., for prediction calibration stakes).
    pub escrowed_time: u64,
    /// Starter newcomer goodwill — never subject to demurrage.
    pub charis_balance: u64,
    pub total_earned: u64,
    pub e4_standby_earned: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelaySettlementOutcome {
    pub relay_net_delta: i128,
    pub receiver_net_delta: i128,
    pub combined_sybil_net: i128,
}

/// Dual-signed friend referral claim binding referrer and invited friend to a room.
/// Rewards free non-decayed Charis turns ONLY after the invited friend graduates 3-part probation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferralBonusClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub referrer: PublicKey,
    pub invitee: PublicKey,
    pub graduated_day: u64,
}

impl ReferralBonusClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported referral bonus version"
        );
        ensure!(crate::valid_id(&self.room), "Invalid referral bonus room");
        ensure!(
            self.referrer != self.invitee,
            "Self-referral bonus is forbidden"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReferralBonus {
    pub claims: ReferralBonusClaims,
    pub referrer_signature: Signature,
    pub invitee_signature: Signature,
}

impl SignedReferralBonus {
    pub fn sign_both(
        claims: ReferralBonusClaims,
        referrer_key: &SigningKey,
        invitee_key: &SigningKey,
    ) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.referrer == PublicKey::from_signing_key(referrer_key),
            "Referrer signing key does not match claims.referrer"
        );
        ensure!(
            claims.invitee == PublicKey::from_signing_key(invitee_key),
            "Invitee signing key does not match claims.invitee"
        );
        let referrer_signature = sign_domain(REFERRAL_REWARD_DOMAIN, &claims, referrer_key)?;
        let invitee_signature = sign_domain(REFERRAL_REWARD_DOMAIN, &claims, invitee_key)?;
        Ok(Self {
            claims,
            referrer_signature,
            invitee_signature,
        })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain(
            REFERRAL_REWARD_DOMAIN,
            &self.claims,
            &self.claims.referrer,
            &self.referrer_signature,
        )?;
        verify_domain(
            REFERRAL_REWARD_DOMAIN,
            &self.claims,
            &self.claims.invitee,
            &self.invitee_signature,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EarningGuardSnapshot {
    pub version: u8,
    pub policy: EarningGuardPolicy,
    pub ledger_seq: u64,
    pub min_accepted_epoch: u64,
    pub accounts: BTreeMap<PublicKey, NonmonetaryTimeAccount>,
    pub seen_replay_ids: BTreeMap<String, u64>,
    pub seen_por_claims: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub settled_referral_invitees: BTreeSet<PublicKey>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub referrer_reward_counts: BTreeMap<PublicKey, u32>,
    /// Unvested E1 work-gated escrow credits per peer (Audit C4 fix).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unvested_e1_escrow: BTreeMap<PublicKey, Vec<u64>>,
    /// Per-pair per-epoch E2 relay volume tracking for OTC throttling (Audit H4 fix).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pair_epoch_e2_units: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEarningSnapshotEnvelope {
    pub snapshot: EarningGuardSnapshot,
    pub snapshot_sha256: Digest,
}

/// Room-scoped nonmonetary Timē earning guard coordinator (zero transferability).
#[derive(Clone, Debug)]
pub struct EarningGuardLedger {
    policy: EarningGuardPolicy,
    ledger_seq: u64,
    min_accepted_epoch: u64,
    accounts: BTreeMap<PublicKey, NonmonetaryTimeAccount>,
    seen_replay_ids: BTreeMap<String, u64>,
    seen_por_claims: BTreeMap<String, u64>,
    settled_referral_invitees: BTreeSet<PublicKey>,
    referrer_reward_counts: BTreeMap<PublicKey, u32>,
    unvested_e1_escrow: BTreeMap<PublicKey, Vec<u64>>,
    pair_epoch_e2_units: BTreeMap<String, u64>,
}

impl EarningGuardLedger {
    pub fn new(policy: EarningGuardPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            ledger_seq: 0,
            min_accepted_epoch: 0,
            accounts: BTreeMap::new(),
            seen_replay_ids: BTreeMap::new(),
            seen_por_claims: BTreeMap::new(),
            settled_referral_invitees: BTreeSet::new(),
            referrer_reward_counts: BTreeMap::new(),
            unvested_e1_escrow: BTreeMap::new(),
            pair_epoch_e2_units: BTreeMap::new(),
        })
    }

    /// Total unvested E1 Timē currently held in pre-settlement escrow for `peer`.
    pub fn unvested_e1_balance(&self, peer: &PublicKey) -> u64 {
        self.unvested_e1_escrow
            .get(peer)
            .map(|queue| queue.iter().copied().sum())
            .unwrap_or(0)
    }

    /// Credit verified E1 compute units into a work-gated pre-settlement escrow.
    /// Once accumulated units reach `vesting_window`, vest the entire pending balance.
    /// A zero window settles the new reward immediately, leaving previous escrow intact.
    /// Returns `(remaining_unvested, vested_now)`.
    pub fn credit_verified_compute_escrowed(
        &mut self,
        peer: &PublicKey,
        units: u64,
        vesting_window: usize,
    ) -> Result<(u64, u64)> {
        ensure!(
            units > 0 && units <= MAX_UNITS_PER_RECEIPT,
            "Earning units must be in 1..=10000"
        );
        let acc = self.accounts.get(peer).context("Unknown peer account")?;
        let reward = self
            .policy
            .e1_compute_rate
            .checked_mul(units)
            .context("E1 escrow credit overflow")?;
        let pending = self.unvested_e1_balance(peer);
        let (remaining, vested) = if vesting_window == 0 {
            (pending, reward)
        } else {
            let accumulated = pending
                .checked_add(reward)
                .context("E1 escrow balance overflow")?;
            // The room rate is fixed, so pending credits in existing snapshots encode
            // the exact completed unit count without an additional persisted field.
            let accumulated_units = accumulated / self.policy.e1_compute_rate;
            if u128::from(accumulated_units) >= vesting_window as u128 {
                (0, accumulated)
            } else {
                (accumulated, 0)
            }
        };
        let new_balance = acc
            .time_balance
            .checked_add(vested)
            .context("time_balance overflow")?;
        let new_total = acc
            .total_earned
            .checked_add(vested)
            .context("total_earned overflow")?;
        let next_seq = self
            .ledger_seq
            .checked_add(1)
            .context("ledger_seq overflow")?;

        if vesting_window != 0 {
            if vested > 0 {
                self.unvested_e1_escrow.remove(peer);
            } else {
                self.unvested_e1_escrow
                    .entry(peer.clone())
                    .or_default()
                    .push(reward);
            }
        }
        if let Some(acc_mut) = self.accounts.get_mut(peer) {
            acc_mut.time_balance = new_balance;
            acc_mut.total_earned = new_total;
        }
        self.ledger_seq = next_seq;
        Ok((remaining, vested))
    }

    /// Forfeit ONLY unvested pre-settlement E1 escrow upon verified audit divergence.
    /// Already-settled `time_balance` is NEVER confiscated (`settled_time_confiscated == 0`).
    pub fn forfeit_unvested_e1_escrow(&mut self, peer: &PublicKey) -> Result<u64> {
        ensure!(self.accounts.contains_key(peer), "Unknown peer account");
        let forfeited = self.unvested_e1_balance(peer);
        if forfeited > 0 {
            let next_seq = self
                .ledger_seq
                .checked_add(1)
                .context("ledger_seq overflow")?;
            self.unvested_e1_escrow.remove(peer);
            self.ledger_seq = next_seq;
        }
        Ok(forfeited)
    }

    /// Settle a dual-signed E2 relay receipt with a strict per-pair per-epoch unit ceiling
    /// shared across both directions to throttle covert bilateral OTC Timē transfers.
    pub fn settle_relay_receipt_capped(
        &mut self,
        signed: &SignedRelayTransferReceipt,
        epoch_id: u64,
        max_pair_units_per_epoch: u64,
    ) -> Result<RelaySettlementOutcome> {
        ensure!(
            max_pair_units_per_epoch > 0,
            "max_pair_units_per_epoch must be positive"
        );
        let (first, second) = if signed.claims.relay < signed.claims.receiver {
            (&signed.claims.relay, &signed.claims.receiver)
        } else {
            (&signed.claims.receiver, &signed.claims.relay)
        };
        let pair_key = format!("{}:{}:{}", first.as_str(), second.as_str(), epoch_id);
        // Older snapshots may contain separate counters for the two relay directions.
        // Charge both against the shared cap before consolidating on success.
        let reverse_key = format!("{}:{}:{}", second.as_str(), first.as_str(), epoch_id);
        let used = self
            .pair_epoch_e2_units
            .get(&pair_key)
            .copied()
            .unwrap_or(0);
        let reverse_used = self
            .pair_epoch_e2_units
            .get(&reverse_key)
            .copied()
            .unwrap_or(0);
        let projected = used
            .checked_add(reverse_used)
            .and_then(|total| total.checked_add(signed.claims.units))
            .context("Pair epoch E2 volume overflow")?;
        ensure!(
            projected <= max_pair_units_per_epoch,
            "Per-pair per-epoch E2 relay volume cap exceeded (OTC transfer throttle)"
        );
        let outcome = self.settle_relay_receipt(signed, epoch_id)?;
        self.pair_epoch_e2_units.remove(&reverse_key);
        self.pair_epoch_e2_units.insert(pair_key, projected);
        Ok(outcome)
    }

    pub fn referral_rewards_claimed(&self, referrer: &PublicKey) -> u32 {
        self.referrer_reward_counts
            .get(referrer)
            .copied()
            .unwrap_or(0)
    }

    pub fn policy(&self) -> &EarningGuardPolicy {
        &self.policy
    }

    pub fn ledger_seq(&self) -> u64 {
        self.ledger_seq
    }

    pub fn min_accepted_epoch(&self) -> u64 {
        self.min_accepted_epoch
    }

    pub fn account(&self, peer: &PublicKey) -> Option<&NonmonetaryTimeAccount> {
        self.accounts.get(peer)
    }

    pub fn seen_replay_count(&self) -> usize {
        self.seen_replay_ids.len()
    }

    pub fn seen_por_claim_count(&self) -> usize {
        self.seen_por_claims.len()
    }

    pub fn ensure_account(&mut self, peer: PublicKey) -> Result<&NonmonetaryTimeAccount> {
        if !self.accounts.contains_key(&peer) {
            ensure!(
                self.accounts.len() < MAX_ACCOUNTS,
                "Earning guard account table limit reached"
            );
            let next_seq = self
                .ledger_seq
                .checked_add(1)
                .context("ledger_seq overflow")?;
            self.accounts.insert(
                peer.clone(),
                NonmonetaryTimeAccount {
                    peer: peer.clone(),
                    time_balance: 0,
                    escrowed_time: 0,
                    charis_balance: self.policy.default_charis_allowance,
                    total_earned: 0,
                    e4_standby_earned: 0,
                },
            );
            self.ledger_seq = next_seq;
        }
        self.accounts
            .get(&peer)
            .context("Account missing after insert")
    }

    /// Retire an inactive account once staked Timē and unvested E1 escrow are cleared,
    /// so `MAX_ACCOUNTS` never bricks a room.
    pub fn retire_inactive_account(&mut self, peer: &PublicKey) -> Result<()> {
        let acc = self
            .accounts
            .get(peer)
            .context("Unknown peer account to retire")?;
        ensure!(
            acc.escrowed_time == 0,
            "Cannot retire account while Timē remains in escrow"
        );
        ensure!(
            self.unvested_e1_balance(peer) == 0,
            "Cannot retire account while unvested E1 Timē remains in escrow"
        );
        let next_seq = self
            .ledger_seq
            .checked_add(1)
            .context("ledger_seq overflow")?;
        self.accounts.remove(peer);
        // Legacy snapshots could retain an empty escrow queue after settlement.
        self.unvested_e1_escrow.remove(peer);
        self.ledger_seq = next_seq;
        Ok(())
    }

    /// Atomically escrow nonmonetary Timē (e.g., for opt-in prediction calibration stakes).
    pub fn escrow_stake(&mut self, peer: &PublicKey, amount: u64) -> Result<()> {
        ensure!(amount > 0, "Escrow stake amount must be positive");
        let acc = self
            .accounts
            .get(peer)
            .context("Unknown peer account for escrow")?;
        ensure!(
            acc.time_balance >= amount,
            "Insufficient Timē balance to escrow stake"
        );
        let new_balance = acc.time_balance - amount;
        let new_escrowed = acc
            .escrowed_time
            .checked_add(amount)
            .context("escrowed_time overflow")?;
        let next_seq = self
            .ledger_seq
            .checked_add(1)
            .context("ledger_seq overflow")?;

        if let Some(acc_mut) = self.accounts.get_mut(peer) {
            acc_mut.time_balance = new_balance;
            acc_mut.escrowed_time = new_escrowed;
        }
        self.ledger_seq = next_seq;
        Ok(())
    }

    /// Atomically release `staked_amount` from escrow and return `returned_amount <= staked_amount`
    /// back to `time_balance` without ever inflating `total_earned`.
    pub fn settle_escrow_return(
        &mut self,
        peer: &PublicKey,
        staked_amount: u64,
        returned_amount: u64,
    ) -> Result<()> {
        ensure!(
            staked_amount > 0,
            "Escrow settlement staked_amount must be positive"
        );
        ensure!(
            returned_amount <= staked_amount,
            "Returned escrow amount cannot exceed staked_amount"
        );
        let acc = self
            .accounts
            .get(peer)
            .context("Unknown peer account for escrow return")?;
        ensure!(
            acc.escrowed_time >= staked_amount,
            "Insufficient escrowed_time for settlement release"
        );
        let new_escrowed = acc.escrowed_time - staked_amount;
        let new_balance = acc
            .time_balance
            .checked_add(returned_amount)
            .context("time_balance overflow on escrow return")?;
        let next_seq = self
            .ledger_seq
            .checked_add(1)
            .context("ledger_seq overflow")?;

        if let Some(acc_mut) = self.accounts.get_mut(peer) {
            acc_mut.escrowed_time = new_escrowed;
            acc_mut.time_balance = new_balance;
        }
        self.ledger_seq = next_seq;
        Ok(())
    }

    /// Prune replay tracking and relay cap records strictly older than `min_epoch`, and raise
    /// the monotonic epoch floor so pruned receipts can never be replayed.
    /// Returns the number of replay ID and PoR claim records removed.
    pub fn prune_replay_state_below_epoch(&mut self, min_epoch: u64) -> Result<usize> {
        ensure!(
            min_epoch >= self.min_accepted_epoch,
            "Cannot decrease replay pruning epoch floor"
        );
        let next_seq = self
            .ledger_seq
            .checked_add(1)
            .context("ledger_seq overflow")?;
        // The last segment is the epoch for both canonical and legacy directional keys.
        // Identify all expired pair records before mutating any state.
        let mut expired_pair_keys = Vec::new();
        for key in self.pair_epoch_e2_units.keys() {
            let (_, epoch) = key
                .rsplit_once(':')
                .context("Invalid relay pair epoch key")?;
            let epoch = epoch.parse::<u64>().context("Invalid relay pair epoch")?;
            if epoch < min_epoch {
                expired_pair_keys.push(key.clone());
            }
        }
        let before = self.seen_replay_ids.len() + self.seen_por_claims.len();
        self.seen_replay_ids.retain(|_, &mut ep| ep >= min_epoch);
        self.seen_por_claims.retain(|_, &mut ep| ep >= min_epoch);
        for key in expired_pair_keys {
            self.pair_epoch_e2_units.remove(&key);
        }
        let after = self.seen_replay_ids.len() + self.seen_por_claims.len();
        self.min_accepted_epoch = min_epoch;
        self.ledger_seq = next_seq;
        Ok(before.saturating_sub(after))
    }

    fn credit(&mut self, peer: &PublicKey, category: EarningCategory, units: u64) -> Result<u64> {
        ensure!(units > 0, "Earning units must be positive");
        let rate = match category {
            EarningCategory::E1Compute => self.policy.e1_compute_rate,
            EarningCategory::E2Relay => self.policy.e2_relay_rate,
            EarningCategory::E3StoragePor => self.policy.e3_storage_por_rate,
            EarningCategory::E4Standby => self.policy.e4_standby_rate,
            EarningCategory::E5Corpus => self.policy.e5_corpus_rate,
            EarningCategory::E6Duty => self.policy.e6_duty_rate,
        };
        let raw = rate.checked_mul(units).context("Earning credit overflow")?;
        let acc = self.accounts.get(peer).context("Unknown peer account")?;

        let (credited, new_e4) = if category == EarningCategory::E4Standby {
            // Exact integer bound enforcing:
            // (e4 + delta) * 10000 <= max_bps * (total + delta)
            // => delta <= (max_bps * total - 10000 * e4) / (10000 - max_bps)
            let cap_num = u128::from(self.policy.e4_max_share_bps) * u128::from(acc.total_earned);
            let cur_num = u128::from(BPS_DENOMINATOR) * u128::from(acc.e4_standby_earned);
            let denom = u128::from(BPS_DENOMINATOR - self.policy.e4_max_share_bps);
            let max_allowed = if cap_num > cur_num {
                u64::try_from((cap_num - cur_num) / denom).unwrap_or(u64::MAX)
            } else {
                0
            };
            let actual = raw.min(max_allowed);
            let updated_e4 = acc
                .e4_standby_earned
                .checked_add(actual)
                .context("e4_standby_earned overflow")?;
            (actual, updated_e4)
        } else {
            (raw, acc.e4_standby_earned)
        };

        let new_balance = acc
            .time_balance
            .checked_add(credited)
            .context("time_balance overflow")?;
        let new_total = acc
            .total_earned
            .checked_add(credited)
            .context("total_earned overflow")?;
        if credited == 0 {
            return Ok(0);
        }
        let next_seq = self
            .ledger_seq
            .checked_add(1)
            .context("ledger_seq overflow")?;

        if let Some(acc_mut) = self.accounts.get_mut(peer) {
            acc_mut.e4_standby_earned = new_e4;
            acc_mut.time_balance = new_balance;
            acc_mut.total_earned = new_total;
        }
        self.ledger_seq = next_seq;
        Ok(credited)
    }

    pub fn credit_verified_compute(&mut self, peer: &PublicKey, units: u64) -> Result<u64> {
        self.credit(peer, EarningCategory::E1Compute, units)
    }

    pub fn credit_endorsed_corpus(&mut self, peer: &PublicKey, units: u64) -> Result<u64> {
        self.credit(peer, EarningCategory::E5Corpus, units)
    }

    pub fn credit_governance_duty(&mut self, peer: &PublicKey, units: u64) -> Result<u64> {
        self.credit(peer, EarningCategory::E6Duty, units)
    }

    /// Settle a dual-signed E2 relay transfer receipt with symmetric burn on both parties.
    /// Credits only the NET relay gain `(e2_relay_rate - e2_burn_per_side) * units` to
    /// `total_earned` so E2 + E4 self-dealing strictly loses Timē.
    pub fn settle_relay_receipt(
        &mut self,
        signed: &SignedRelayTransferReceipt,
        epoch_id: u64,
    ) -> Result<RelaySettlementOutcome> {
        signed.verify()?;
        ensure!(
            epoch_id >= self.min_accepted_epoch,
            "Relay receipt epoch_id below pruned replay floor"
        );
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "Relay receipt room/genesis mismatch"
        );
        let replay_key = format!("e2:{}", c.receipt_id);
        ensure!(
            !self.seen_replay_ids.contains_key(&replay_key),
            "Duplicate relay receipt_id replay refused"
        );
        ensure!(
            self.seen_replay_ids.len() < MAX_REPLAY_IDS,
            "Replay receipt ID table full"
        );

        let burn = self
            .policy
            .e2_burn_per_side
            .checked_mul(c.units)
            .context("Relay burn overflow")?;
        let raw_earned = self
            .policy
            .e2_relay_rate
            .checked_mul(c.units)
            .context("Relay earning overflow")?;
        let net_earned = raw_earned
            .checked_sub(burn)
            .context("Relay rate must exceed burn")?;

        let relay_acc = self.accounts.get(&c.relay).context("Unknown relay peer")?;
        let recv_acc = self
            .accounts
            .get(&c.receiver)
            .context("Unknown receiver peer")?;
        ensure!(
            relay_acc.time_balance >= burn && recv_acc.time_balance >= burn,
            "Both relay and receiver require sufficient Timē for anti-self-dealing burn"
        );
        let new_relay_balance = (relay_acc.time_balance - burn)
            .checked_add(raw_earned)
            .context("Relay time_balance overflow")?;
        let new_relay_total = relay_acc
            .total_earned
            .checked_add(net_earned)
            .context("Relay total_earned overflow")?;
        let new_recv_balance = recv_acc.time_balance - burn;
        let next_seq = self
            .ledger_seq
            .checked_add(1)
            .context("ledger_seq overflow")?;

        if let Some(r_mut) = self.accounts.get_mut(&c.relay) {
            r_mut.time_balance = new_relay_balance;
            r_mut.total_earned = new_relay_total;
        }
        if let Some(v_mut) = self.accounts.get_mut(&c.receiver) {
            v_mut.time_balance = new_recv_balance;
        }
        self.seen_replay_ids.insert(replay_key, epoch_id);
        self.ledger_seq = next_seq;

        let relay_net = i128::from(raw_earned) - i128::from(burn);
        let recv_net = -i128::from(burn);
        Ok(RelaySettlementOutcome {
            relay_net_delta: relay_net,
            receiver_net_delta: recv_net,
            combined_sybil_net: relay_net + recv_net,
        })
    }

    /// Settle an epoch-nonce-bound E3 Proof-of-Retrievability storage challenge against
    /// verifier-authoritative challenge parameters and observed response timestamp.
    pub fn settle_storage_por(
        &mut self,
        signed: &SignedStoragePorProof,
        spec: &StoragePorChallengeSpec<'_>,
        units: u64,
    ) -> Result<u64> {
        signed.verify()?;
        ensure!(
            units > 0 && units <= MAX_UNITS_PER_RECEIPT,
            "PoR units must be in 1..=10000"
        );
        ensure!(
            spec.epoch_id >= self.min_accepted_epoch,
            "PoR epoch_id below pruned replay floor"
        );
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "PoR proof room/genesis mismatch"
        );
        ensure!(
            c.challenge_id == spec.challenge_id,
            "PoR challenge_id mismatch"
        );
        ensure!(
            c.chunk_index == spec.chunk_index,
            "PoR chunk_index mismatch"
        );
        ensure!(
            c.challenged_at_ms == spec.challenged_at_ms,
            "PoR challenged_at_ms mismatch"
        );
        ensure!(
            &c.epoch_nonce == spec.epoch_nonce,
            "PoR epoch_nonce mismatch"
        );
        ensure!(
            &c.observed_chunk_sha256 == spec.expected_chunk_sha256,
            "PoR observed chunk digest mismatch"
        );
        ensure!(
            spec.observed_responded_at_ms >= spec.challenged_at_ms,
            "Observed PoR response time cannot precede challenge timestamp"
        );
        let observed_latency = spec.observed_responded_at_ms - spec.challenged_at_ms;
        ensure!(
            observed_latency <= self.policy.por_max_response_ms,
            "PoR verifier-observed response exceeded latency deadline"
        );

        let replay_key = format!("e3:{}", c.challenge_id);
        ensure!(
            !self.seen_replay_ids.contains_key(&replay_key),
            "Duplicate PoR challenge_id replay refused"
        );
        ensure!(
            self.seen_replay_ids.len() < MAX_REPLAY_IDS,
            "Replay receipt ID table full"
        );
        let claim_key = por_claim_key(&c.holder, &c.epoch_nonce, c.chunk_index);
        ensure!(
            !self.seen_por_claims.contains_key(&claim_key),
            "Duplicate PoR claim for (holder, epoch_nonce, chunk_index) refused"
        );
        ensure!(
            self.seen_por_claims.len() < MAX_REPLAY_IDS,
            "PoR claim deduplication table full"
        );

        let credited = self
            .policy
            .e3_storage_por_rate
            .checked_mul(units)
            .context("PoR earning credit overflow")?;
        let acc = self
            .accounts
            .get(&c.holder)
            .context("Unknown PoR holder account")?;
        let new_balance = acc
            .time_balance
            .checked_add(credited)
            .context("time_balance overflow")?;
        let new_total = acc
            .total_earned
            .checked_add(credited)
            .context("total_earned overflow")?;
        let next_seq = self
            .ledger_seq
            .checked_add(1)
            .context("ledger_seq overflow")?;

        if let Some(acc_mut) = self.accounts.get_mut(&c.holder) {
            acc_mut.time_balance = new_balance;
            acc_mut.total_earned = new_total;
        }
        self.seen_replay_ids.insert(replay_key, spec.epoch_id);
        self.seen_por_claims.insert(claim_key, spec.epoch_id);
        self.ledger_seq = next_seq;
        Ok(credited)
    }

    /// Credit an E4 surprise standby micro-challenge strictly within the <= 20% cumulative cap.
    pub fn settle_standby_microchallenge(
        &mut self,
        peer: &PublicKey,
        solved_within_deadline: bool,
        units: u64,
    ) -> Result<u64> {
        ensure!(units > 0, "Earning units must be positive");
        ensure!(self.accounts.contains_key(peer), "Unknown peer account");
        if !solved_within_deadline {
            return Ok(0);
        }
        self.credit(peer, EarningCategory::E4Standby, units)
    }

    /// Apply monthly upper-tail demurrage ONLY to excess balance strictly above the room's
    /// 90th-percentile balance cap computed over positive-balance accounts (requiring at least
    /// `MIN_DEMURRAGE_POSITIVE_ACCOUNTS` positive accounts so zero-balance Sybil floods cannot
    /// depress the cap). Newcomer `charis_balance` is never decayed.
    pub fn apply_upper_tail_demurrage(&mut self) -> Result<BTreeMap<PublicKey, u64>> {
        // Include stakes in the base. A debit can only consume liquid credit.
        let mut balances: Vec<u64> = self
            .accounts
            .values()
            .map(|a| a.time_balance.saturating_add(a.escrowed_time))
            .filter(|&b| b > 0)
            .collect();
        if balances.len() < MIN_DEMURRAGE_POSITIVE_ACCOUNTS
            || self.policy.upper_tail_demurrage_bps == 0
        {
            return Ok(BTreeMap::new());
        }
        balances.sort_unstable();
        let idx = ((balances.len() - 1) * 90) / 100;
        let cap = balances[idx];

        let mut decayed = BTreeMap::new();
        for (pk, acc) in &self.accounts {
            let total_held = acc.time_balance.saturating_add(acc.escrowed_time);
            if total_held > cap {
                let excess = total_held - cap;
                let raw_loss = ((u128::from(excess)
                    * u128::from(self.policy.upper_tail_demurrage_bps))
                    / u128::from(BPS_DENOMINATOR)) as u64;
                let loss = raw_loss.min(acc.time_balance);
                if loss > 0 {
                    decayed.insert(pk.clone(), loss);
                }
            }
        }
        if decayed.is_empty() {
            return Ok(decayed);
        }
        let next_seq = self
            .ledger_seq
            .checked_add(1)
            .context("ledger_seq overflow")?;
        for (pk, loss) in &decayed {
            if let Some(acc) = self.accounts.get_mut(pk) {
                acc.time_balance = acc.time_balance.saturating_sub(*loss);
            }
        }
        self.ledger_seq = next_seq;
        Ok(decayed)
    }

    /// Optional flat charge. The legacy API name refers to a uniform rate.
    /// Per-account rounding and the liquid debit cap can change the total
    /// collected when users divide holdings or lock all their funds.
    pub fn apply_flat_sybil_invariant_demurrage(&mut self) -> Result<BTreeMap<PublicKey, u64>> {
        if self.policy.upper_tail_demurrage_bps == 0 {
            return Ok(BTreeMap::new());
        }
        let mut decayed = BTreeMap::new();
        for (pk, acc) in &self.accounts {
            let total_held = acc.time_balance.saturating_add(acc.escrowed_time);
            if total_held > 0 {
                let raw_loss = ((u128::from(total_held)
                    * u128::from(self.policy.upper_tail_demurrage_bps))
                    / u128::from(BPS_DENOMINATOR)) as u64;
                let loss = raw_loss.min(acc.time_balance);
                if loss > 0 {
                    decayed.insert(pk.clone(), loss);
                }
            }
        }
        if decayed.is_empty() {
            return Ok(decayed);
        }
        let next_seq = self
            .ledger_seq
            .checked_add(1)
            .context("ledger_seq overflow")?;
        for (pk, loss) in &decayed {
            if let Some(acc) = self.accounts.get_mut(pk) {
                acc.time_balance = acc.time_balance.saturating_sub(*loss);
            }
        }
        self.ledger_seq = next_seq;
        Ok(decayed)
    }

    /// Award Sybil-proof free bonus turns (`DEFAULT_REFERRAL_BONUS_TURNS = 10`) to a user
    /// who helped a real friend discover Kairos, strictly gated on the friend graduating
    /// 3-part probation. Credited to non-decayed `charis_balance` (never inflates `total_earned`,
    /// preserving the `<= 20%` E4 standby ceiling and zero-transferability invariants).
    pub fn claim_graduated_referral_bonus(
        &mut self,
        signed: &SignedReferralBonus,
        invitee_graduated: bool,
    ) -> Result<u64> {
        signed.verify()?;
        ensure!(
            invitee_graduated,
            "Invited friend must graduate 3-part probation before referral turns unlock"
        );
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "Referral bonus room/genesis mismatch"
        );
        ensure!(
            !self.settled_referral_invitees.contains(&c.invitee),
            "Referral bonus already claimed for this invited friend"
        );
        ensure!(
            self.settled_referral_invitees.len() < MAX_ACCOUNTS,
            "Settled referral invitees table limit reached"
        );
        let prior_claims = self
            .referrer_reward_counts
            .get(&c.referrer)
            .copied()
            .unwrap_or(0);
        ensure!(
            prior_claims < MAX_REFERRAL_REWARDS_PER_REFERRER,
            "Referrer reached maximum lifetime referral turn rewards"
        );
        ensure!(
            self.accounts.contains_key(&c.referrer) && self.accounts.contains_key(&c.invitee),
            "Both referrer and invited friend must have active room accounts"
        );
        let new_charis = self
            .accounts
            .get(&c.referrer)
            .unwrap()
            .charis_balance
            .checked_add(DEFAULT_REFERRAL_BONUS_TURNS)
            .context("Referrer charis_balance overflow")?;
        let next_seq = self
            .ledger_seq
            .checked_add(1)
            .context("ledger_seq overflow")?;

        if let Some(acc) = self.accounts.get_mut(&c.referrer) {
            acc.charis_balance = new_charis;
        }
        self.settled_referral_invitees.insert(c.invitee.clone());
        self.referrer_reward_counts
            .insert(c.referrer.clone(), prior_claims + 1);
        self.ledger_seq = next_seq;
        Ok(DEFAULT_REFERRAL_BONUS_TURNS)
    }

    pub fn export_snapshot(&self) -> Result<SignedEarningSnapshotEnvelope> {
        let snapshot = EarningGuardSnapshot {
            version: VERSION,
            policy: self.policy.clone(),
            ledger_seq: self.ledger_seq,
            min_accepted_epoch: self.min_accepted_epoch,
            accounts: self.accounts.clone(),
            seen_replay_ids: self.seen_replay_ids.clone(),
            seen_por_claims: self.seen_por_claims.clone(),
            settled_referral_invitees: self.settled_referral_invitees.clone(),
            referrer_reward_counts: self.referrer_reward_counts.clone(),
            unvested_e1_escrow: self.unvested_e1_escrow.clone(),
            pair_epoch_e2_units: self.pair_epoch_e2_units.clone(),
        };
        let bytes =
            canonical_bounded_bytes(EARNING_SNAPSHOT_DOMAIN, &snapshot, MAX_SNAPSHOT_BYTES)?;
        Ok(SignedEarningSnapshotEnvelope {
            snapshot,
            snapshot_sha256: Digest::hash(bytes),
        })
    }

    fn validate_state(&self) -> Result<()> {
        self.policy.validate()?;
        ensure!(
            self.accounts.len() <= MAX_ACCOUNTS,
            "Snapshot account count exceeds MAX_ACCOUNTS"
        );
        ensure!(
            self.seen_replay_ids.len() <= MAX_REPLAY_IDS,
            "Snapshot replay ID table exceeds MAX_REPLAY_IDS"
        );
        ensure!(
            self.seen_por_claims.len() <= MAX_REPLAY_IDS,
            "Snapshot PoR claim table exceeds MAX_REPLAY_IDS"
        );
        for (pk, acc) in &self.accounts {
            ensure!(
                &acc.peer == pk,
                "Snapshot account map key does not match inner peer"
            );
            ensure!(
                acc.e4_standby_earned <= acc.total_earned,
                "Snapshot e4_standby_earned exceeds total_earned"
            );
            let e4_lhs = u128::from(BPS_DENOMINATOR) * u128::from(acc.e4_standby_earned);
            let e4_rhs = u128::from(self.policy.e4_max_share_bps) * u128::from(acc.total_earned);
            ensure!(
                e4_lhs <= e4_rhs,
                "Snapshot violates <= e4_max_share_bps standby ceiling"
            );
            let held = u128::from(acc.time_balance) + u128::from(acc.escrowed_time);
            ensure!(
                held <= u128::from(acc.total_earned),
                "Snapshot account balance + escrow exceeds cumulative earned Timē"
            );
        }
        // Existing snapshot entries store individual credits at this room's fixed E1 rate.
        // Reject inconsistent unit counts or balances that cannot be represented in Timē.
        for (peer, queue) in &self.unvested_e1_escrow {
            ensure!(
                queue.is_empty() || self.accounts.contains_key(peer),
                "Snapshot has unvested E1 escrow without an active account"
            );
            let mut pending = 0u64;
            for &amount in queue {
                ensure!(
                    amount > 0
                        && amount % self.policy.e1_compute_rate == 0
                        && amount / self.policy.e1_compute_rate <= MAX_UNITS_PER_RECEIPT,
                    "Snapshot E1 escrow credit is not a valid number of compute units"
                );
                pending = pending
                    .checked_add(amount)
                    .context("Snapshot E1 escrow balance overflow")?;
            }
        }
        // Accept either historical direction and allow stale counters so the
        // next floor advance can reclaim them. Never admit alternate spellings
        // that could evade the pair cap or make a subsequent prune impossible.
        for key in self.pair_epoch_e2_units.keys() {
            let mut parts = key.split(':');
            let first = PublicKey::parse(parts.next().context("Missing first relay key")?)?;
            let second = PublicKey::parse(parts.next().context("Missing second relay key")?)?;
            let text = parts.next().context("Missing relay epoch")?;
            let epoch = text.parse::<u64>().context("Invalid relay epoch")?;
            ensure!(
                first != second && parts.next().is_none() && epoch.to_string() == text,
                "Invalid relay pair or noncanonical epoch"
            );
        }
        for (key, &epoch) in &self.seen_replay_ids {
            ensure!(
                epoch >= self.min_accepted_epoch,
                "Snapshot replay entry epoch precedes min_accepted_epoch"
            );
            let suffix = key
                .strip_prefix("e2:")
                .or_else(|| key.strip_prefix("e3:"))
                .context("Snapshot replay key missing e2:/e3: namespace prefix")?;
            ensure!(
                crate::valid_id(suffix),
                "Snapshot replay key contains invalid receipt/challenge identifier"
            );
        }
        for (key, &epoch) in &self.seen_por_claims {
            ensure!(
                epoch >= self.min_accepted_epoch,
                "Snapshot PoR claim epoch precedes min_accepted_epoch"
            );
            let mut parts = key.split(':');
            let holder_str = parts.next().context("Invalid PoR claim key holder")?;
            let nonce_str = parts.next().context("Invalid PoR claim key nonce")?;
            let chunk_str = parts.next().context("Invalid PoR claim key chunk")?;
            ensure!(
                parts.next().is_none(),
                "Malformed PoR claim key with extra segments"
            );
            PublicKey::parse(holder_str)?;
            Digest::parse(nonce_str)?;
            chunk_str
                .parse::<u32>()
                .context("Invalid PoR claim chunk_index")?;
        }
        ensure!(
            self.settled_referral_invitees.len() <= MAX_ACCOUNTS,
            "Snapshot settled_referral_invitees exceeds MAX_ACCOUNTS"
        );
        ensure!(
            self.referrer_reward_counts.len() <= MAX_ACCOUNTS,
            "Snapshot referrer_reward_counts exceeds MAX_ACCOUNTS"
        );
        let mut total_referral_counts: usize = 0;
        for &count in self.referrer_reward_counts.values() {
            ensure!(
                (1..=MAX_REFERRAL_REWARDS_PER_REFERRER).contains(&count),
                "Snapshot referrer reward count outside valid bounds"
            );
            total_referral_counts = total_referral_counts
                .checked_add(count as usize)
                .context("Snapshot referrer count sum overflow")?;
        }
        ensure!(
            total_referral_counts == self.settled_referral_invitees.len(),
            "Snapshot referrer reward counts do not match settled invitees"
        );
        Ok(())
    }

    pub fn restore_snapshot(
        envelope: &SignedEarningSnapshotEnvelope,
        expected_snapshot_sha256: &Digest,
        expected_room: &str,
        expected_genesis_id: &Digest,
        local_seq_floor: u64,
    ) -> Result<Self> {
        ensure!(
            envelope.snapshot.version == VERSION,
            "Unsupported earning guard snapshot version"
        );
        envelope.snapshot.policy.validate()?;
        ensure!(
            envelope.snapshot.policy.room == expected_room
                && &envelope.snapshot.policy.genesis_id == expected_genesis_id,
            "Earning guard snapshot room/genesis mismatch"
        );
        let computed = Digest::hash(canonical_bounded_bytes(
            EARNING_SNAPSHOT_DOMAIN,
            &envelope.snapshot,
            MAX_SNAPSHOT_BYTES,
        )?);
        ensure!(
            computed == envelope.snapshot_sha256 && computed == *expected_snapshot_sha256,
            "Earning guard snapshot SHA-256 mismatch"
        );
        ensure!(
            envelope.snapshot.ledger_seq >= local_seq_floor,
            "Earning guard sequence rollback refused on cold reopen"
        );
        let restored = Self {
            policy: envelope.snapshot.policy.clone(),
            ledger_seq: envelope.snapshot.ledger_seq,
            min_accepted_epoch: envelope.snapshot.min_accepted_epoch,
            accounts: envelope.snapshot.accounts.clone(),
            seen_replay_ids: envelope.snapshot.seen_replay_ids.clone(),
            seen_por_claims: envelope.snapshot.seen_por_claims.clone(),
            settled_referral_invitees: envelope.snapshot.settled_referral_invitees.clone(),
            referrer_reward_counts: envelope.snapshot.referrer_reward_counts.clone(),
            unvested_e1_escrow: envelope.snapshot.unvested_e1_escrow.clone(),
            pair_epoch_e2_units: envelope.snapshot.pair_epoch_e2_units.clone(),
        };
        restored.validate_state()?;
        Ok(restored)
    }
}
