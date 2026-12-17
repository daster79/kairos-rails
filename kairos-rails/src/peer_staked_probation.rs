//! Staked invitations, tail-taper bonding, depth-decaying invite-tree audit
//! elevation, and 3-part dual-condition probation (§3.1-3.2).
//!
//! Protects self-governed rooms from Sybil floods without monetary paywalls:
//!   - New peers enter probation and graduate only after meeting verified work,
//!     wall-clock tenure, AND distinct active days (blocking 1-day burst washing).
//!   - Inviters lock domain reputation (`>= min_invite_stake`) on a 180-day full
//!     bond followed by a linear tail taper through day 365 (deterring post-bond
//!     sleeper cells), with authoritative monotonic day clocks blocking backdating.
//!   - Slashing an invitee burns REPUTATION ONLY (`time_confiscated == 0`),
//!     slashes the inviter's effective tapered bond (and only boosts inviter audit
//!     when effective bond > 0), resets probation progress if ungraduated, and
//!     applies exponential depth-decaying audit elevation capped at
//!     `max_tree_flag_depth` (<= 3).
use crate::peer_governance::{Digest, PublicKey, Signature};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const VERSION: u8 = 1;
pub const BPS_DENOMINATOR: u32 = 10_000;
pub const MAX_WIRE_BYTES: usize = 32 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MEMBERS: usize = 8_192;
pub const MAX_TREE_FLAG_DEPTH: u8 = 3;

pub const INVITE_VOUCH_DOMAIN: &str = "kairos-staked-invite-vouch-v1";
pub const OPEN_ENROLLMENT_DOMAIN: &str = "kairos-open-probation-enroll-v1";
pub const PROBATION_SNAPSHOT_DOMAIN: &str = "kairos-staked-probation-snapshot-v1";

fn canonical_bounded_bytes<T: Serialize>(
    domain: &str,
    value: &T,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(
        raw.len() <= max_bytes,
        "Staked probation object exceeds byte limit"
    );
    let mut out = Vec::with_capacity(domain.len() + 1 + raw.len());
    out.extend_from_slice(domain.as_bytes());
    out.push(0);
    out.extend_from_slice(&raw);
    Ok(out)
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

/// Parse untrusted JSON bytes under a strict byte ceiling, rejecting duplicate object
/// keys at any nesting depth, floating-point literals, and trailing bytes.
pub fn parse_bounded_json<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T> {
    ensure!(
        bytes.len() <= max_bytes,
        "Staked probation JSON payload exceeds byte limit"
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
    let msg = canonical_bounded_bytes(domain, value, MAX_WIRE_BYTES)?;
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
    let msg = canonical_bounded_bytes(domain, value, MAX_WIRE_BYTES)?;
    let vk = key.canonical_verifying_key()?;
    let sig = signature.canonical_ecdsa_signature()?;
    vk.verify(&msg, &sig)
        .context("Invalid P-256 signature on staked invite vouch")
}

/// Deterministic shared lineage root for all unbonded `layered_open_entry` peers in a room.
/// Prevents N self-enrolled Sybils from fabricating N distinct lineages to bypass
/// multi-lineage corpus quarantine (`>= 3` lineages) or adaptive-audit lineage disjointness.
pub fn open_entry_pool_lineage(room: &str, genesis_id: &Digest) -> Digest {
    let mut buf = Vec::with_capacity(64 + room.len() + genesis_id.as_str().len());
    buf.extend_from_slice(b"kairos-open-entry-lineage-pool-v1\0");
    buf.extend_from_slice(room.as_bytes());
    buf.push(0);
    buf.extend_from_slice(genesis_id.as_str().as_bytes());
    Digest::hash(buf)
}

/// Room-scoped entry security & invite-bonding parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbationPolicy {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    /// Minimum verified work units required to graduate probation.
    pub min_verified_units: u64,
    /// Minimum wall-clock days since join required to graduate probation.
    pub min_tenure_days: u64,
    /// Minimum distinct active days (blocks 1-day burst + 29-day idle washing).
    pub min_distinct_active_days: u32,
    /// Reputation granted upon legitimate probation graduation.
    pub graduation_base_reputation: u64,
    /// Minimum reputation bond an inviter must lock per invited peer (> 0).
    pub min_invite_stake: u64,
    /// Days during which 100% of inviter's bond remains slashable (default 180).
    pub full_bond_days: u64,
    /// Day at which linear tail taper reaches 0% (default 365, deters sleeper cells).
    pub taper_end_days: u64,
    /// Maximum invite-tree hops receiving decaying audit boost on slash (1..=3, default 3).
    pub max_tree_flag_depth: u8,
    /// Audit rate boost (bps) applied to depth-1 children; halves at each hop.
    pub depth1_audit_boost_bps: u32,
    /// Audit rate boost (bps) applied to inviter when their bonded invitee is slashed.
    pub inviter_audit_boost_bps: u32,
}

impl ProbationPolicy {
    /// Recommended ADR-18 room defaults: 30d tenure, 10 distinct active days,
    /// 180d full invite bond tapering linearly to 365d, and depth-3 audit boost.
    pub fn default_for_room(room: impl Into<String>, genesis_id: Digest) -> Self {
        Self {
            version: VERSION,
            room: room.into(),
            genesis_id,
            min_verified_units: 10,
            min_tenure_days: 30,
            min_distinct_active_days: 10,
            graduation_base_reputation: 10,
            min_invite_stake: 5,
            full_bond_days: 180,
            taper_end_days: 365,
            max_tree_flag_depth: MAX_TREE_FLAG_DEPTH,
            depth1_audit_boost_bps: 1_500,
            inviter_audit_boost_bps: 2_000,
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported probation policy version"
        );
        ensure!(crate::valid_id(&self.room), "Invalid probation room");
        ensure!(
            self.min_verified_units > 0
                && self.min_tenure_days > 0
                && self.min_distinct_active_days > 0,
            "All three probation graduation thresholds must be positive"
        );
        ensure!(
            u64::from(self.min_distinct_active_days) <= self.min_tenure_days.saturating_add(1),
            "min_distinct_active_days cannot exceed min_tenure_days + 1"
        );
        ensure!(
            self.graduation_base_reputation > 0,
            "graduation_base_reputation must be positive"
        );
        ensure!(
            self.min_invite_stake > 0,
            "min_invite_stake must be positive"
        );
        ensure!(
            self.full_bond_days > 0 && self.taper_end_days > self.full_bond_days,
            "Bond requires 0 < full_bond_days < taper_end_days"
        );
        ensure!(
            (1..=MAX_TREE_FLAG_DEPTH).contains(&self.max_tree_flag_depth),
            "max_tree_flag_depth must be between 1 and 3"
        );
        ensure!(
            self.depth1_audit_boost_bps > 0
                && self.depth1_audit_boost_bps <= BPS_DENOMINATOR
                && self.inviter_audit_boost_bps <= BPS_DENOMINATOR,
            "Audit boost values must be within valid basis-point bounds"
        );
        Ok(())
    }
}

/// Self-signed open-entry probation enrollment for public rooms (Layered Open Entry, ADR-18).
/// Allows any newcomer to enter Probation without an inviter, access daily Charis tasks,
/// and earn Timē immediately while graduation still requires all 3 probation conditions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenProbationEnrollmentClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub peer: PublicKey,
    pub created_day: u64,
}

impl OpenProbationEnrollmentClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported open probation enrollment version"
        );
        ensure!(
            crate::valid_id(&self.room),
            "Invalid open probation enrollment room"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOpenProbationEnrollment {
    pub claims: OpenProbationEnrollmentClaims,
    pub signature: Signature,
}

impl SignedOpenProbationEnrollment {
    pub fn sign(claims: OpenProbationEnrollmentClaims, peer_key: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.peer == PublicKey::from_signing_key(peer_key),
            "Signing key does not match claims.peer"
        );
        let signature = sign_domain(OPEN_ENROLLMENT_DOMAIN, &claims, peer_key)?;
        Ok(Self { claims, signature })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain(
            OPEN_ENROLLMENT_DOMAIN,
            &self.claims,
            &self.claims.peer,
            &self.signature,
        )
    }
}

/// Signed invitation vouch locking an inviter's domain reputation on an invitee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteVouchClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub inviter: PublicKey,
    pub invitee: PublicKey,
    pub staked_reputation: u64,
    pub created_day: u64,
}

impl InviteVouchClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "Unsupported invite vouch version");
        ensure!(crate::valid_id(&self.room), "Invalid invite vouch room");
        ensure!(
            self.inviter != self.invitee,
            "Peer cannot self-invite in staked vouch"
        );
        ensure!(
            self.staked_reputation > 0,
            "Invite vouch must stake positive reputation"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedInviteVouch {
    pub claims: InviteVouchClaims,
    pub signature: Signature,
}

impl SignedInviteVouch {
    pub fn sign(claims: InviteVouchClaims, key: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.inviter == PublicKey::from_signing_key(key),
            "Signing key does not match claims.inviter"
        );
        let signature = sign_domain(INVITE_VOUCH_DOMAIN, &claims, key)?;
        Ok(Self { claims, signature })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain(
            INVITE_VOUCH_DOMAIN,
            &self.claims,
            &self.claims.inviter,
            &self.signature,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteBondRecord {
    pub inviter: PublicKey,
    pub invitee: PublicKey,
    pub staked_reputation: u64,
    pub created_day: u64,
    pub active: bool,
}

impl InviteBondRecord {
    /// Exact integer tail-taper curve: 100% through `full_bond_days`, linear decay to 0 at `taper_end_days`.
    pub fn effective_stake(&self, current_day: u64, policy: &ProbationPolicy) -> u64 {
        if !self.active {
            return 0;
        }
        let elapsed = current_day.saturating_sub(self.created_day);
        if elapsed <= policy.full_bond_days {
            return self.staked_reputation;
        }
        if elapsed >= policy.taper_end_days {
            return 0;
        }
        let remaining = policy.taper_end_days - elapsed;
        let span = policy.taper_end_days - policy.full_bond_days;
        ((u128::from(self.staked_reputation) * u128::from(remaining)) / u128::from(span)) as u64
    }

    /// Hardened v2 tail-taper curve retaining a permanent residual liability floor
    /// (`residual_bps`, e.g., 2000 = 20%) past `taper_end_days` to deter Day-365+ sleeper cells.
    pub fn effective_stake_with_residual_floor(
        &self,
        current_day: u64,
        policy: &ProbationPolicy,
        residual_bps: u32,
    ) -> u64 {
        if !self.active {
            return 0;
        }
        let floor = ((u128::from(self.staked_reputation) * u128::from(residual_bps.min(BPS_DENOMINATOR)))
            / u128::from(BPS_DENOMINATOR)) as u64;
        self.effective_stake(current_day, policy).max(floor)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbationMemberState {
    pub peer: PublicKey,
    pub invited_by: Option<PublicKey>,
    pub lineage_root: Digest,
    pub joined_day: u64,
    pub reputation: u64,
    pub staked_rep_locked: u64,
    pub verified_units: u64,
    pub active_days: BTreeSet<u64>,
    pub graduated: bool,
    pub audit_boost_bps: u32,
    pub slash_count: u32,
}

impl ProbationMemberState {
    pub fn available_reputation(&self) -> u64 {
        self.reputation.saturating_sub(self.staked_rep_locked)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeSlashOutcome {
    pub probation_seq: u64,
    pub peer: PublicKey,
    pub reputation_burned: u64,
    /// Invariant: always 0 — slashing burns reputation only, never confiscates settled Timē.
    pub time_confiscated: u64,
    pub inviter_bond_burned: u64,
    pub flagged_descendants_bps: BTreeMap<PublicKey, u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbationSnapshot {
    pub version: u8,
    pub policy: ProbationPolicy,
    pub probation_seq: u64,
    pub last_seen_day: u64,
    pub members: BTreeMap<PublicKey, ProbationMemberState>,
    pub bonds: BTreeMap<PublicKey, InviteBondRecord>,
    pub children: BTreeMap<PublicKey, Vec<PublicKey>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedProbationSnapshotEnvelope {
    pub snapshot: ProbationSnapshot,
    pub snapshot_sha256: Digest,
}

#[derive(Clone, Debug)]
pub struct StakedProbationJournal {
    policy: ProbationPolicy,
    probation_seq: u64,
    last_seen_day: u64,
    members: BTreeMap<PublicKey, ProbationMemberState>,
    bonds: BTreeMap<PublicKey, InviteBondRecord>,
    children: BTreeMap<PublicKey, Vec<PublicKey>>,
}

impl StakedProbationJournal {
    pub fn new(policy: ProbationPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            probation_seq: 0,
            last_seen_day: 0,
            members: BTreeMap::new(),
            bonds: BTreeMap::new(),
            children: BTreeMap::new(),
        })
    }

    pub fn policy(&self) -> &ProbationPolicy {
        &self.policy
    }

    pub fn probation_seq(&self) -> u64 {
        self.probation_seq
    }

    pub fn last_seen_day(&self) -> u64 {
        self.last_seen_day
    }

    pub fn member(&self, key: &PublicKey) -> Option<&ProbationMemberState> {
        self.members.get(key)
    }

    pub fn bond(&self, invitee: &PublicKey) -> Option<&InviteBondRecord> {
        self.bonds.get(invitee)
    }

    pub fn register_founder(
        &mut self,
        founder: PublicKey,
        initial_reputation: u64,
        joined_day: u64,
    ) -> Result<()> {
        ensure!(
            joined_day >= self.last_seen_day,
            "Founder join day cannot precede monotonic journal day"
        );
        ensure!(
            !self.members.contains_key(&founder),
            "Founder key already registered"
        );
        ensure!(
            self.members.len() < MAX_MEMBERS,
            "Probation member table limit reached"
        );
        ensure!(
            initial_reputation > 0,
            "Founder must hold positive initial reputation"
        );
        let next_seq = self
            .probation_seq
            .checked_add(1)
            .context("probation_seq overflow")?;
        let lineage_root = founder.id();
        self.members.insert(
            founder.clone(),
            ProbationMemberState {
                peer: founder.clone(),
                invited_by: None,
                lineage_root,
                joined_day,
                reputation: initial_reputation,
                staked_rep_locked: 0,
                verified_units: 0,
                active_days: BTreeSet::new(),
                graduated: true,
                audit_boost_bps: 0,
                slash_count: 0,
            },
        );
        self.children.entry(founder).or_default();
        self.last_seen_day = joined_day;
        self.probation_seq = next_seq;
        Ok(())
    }

    /// Admit a newcomer directly into public-room Probation with zero inviter required
    /// (Layered Open Entry, ADR-18). Newcomers immediately gain room access and Timē earning
    /// eligibility, while graduation to governance/endorsement still requires all 3 probation
    /// conditions (verified_units + tenure_days + distinct_active_days).
    pub fn enroll_open_probation(
        &mut self,
        signed: &SignedOpenProbationEnrollment,
        current_day: u64,
    ) -> Result<()> {
        signed.verify()?;
        ensure!(
            current_day >= self.last_seen_day,
            "Enrollment current_day cannot precede monotonic journal day"
        );
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "Open enrollment room/genesis mismatch"
        );
        ensure!(
            c.created_day <= current_day && current_day.saturating_sub(c.created_day) <= 1,
            "Open enrollment created_day must lie within [current_day - 1, current_day]"
        );
        ensure!(
            !self.members.contains_key(&c.peer),
            "Peer is already registered in probation journal"
        );
        ensure!(
            self.members.len() < MAX_MEMBERS,
            "Probation member table limit reached"
        );
        let next_seq = self
            .probation_seq
            .checked_add(1)
            .context("probation_seq overflow")?;
        // Security fix (Audit H8): unbonded self-enrolled peers MUST share a single
        // room-scoped OPEN_ENTRY_POOL lineage root so 4 unbonded Sybils cannot claim
        // 4 distinct lineages to bypass multi-lineage quarantine or audit disjointness.
        let lineage_root = open_entry_pool_lineage(&self.policy.room, &self.policy.genesis_id);
        self.probation_seq = next_seq;
        self.last_seen_day = current_day;
        self.children.entry(c.peer.clone()).or_default();
        self.members.insert(
            c.peer.clone(),
            ProbationMemberState {
                peer: c.peer.clone(),
                invited_by: None,
                lineage_root,
                joined_day: c.created_day,
                reputation: 0,
                staked_rep_locked: 0,
                verified_units: 0,
                active_days: BTreeSet::new(),
                graduated: false,
                audit_boost_bps: 0,
                slash_count: 0,
            },
        );
        Ok(())
    }

    /// Admit a new peer into Probation backed by a graduated inviter's signed reputation bond,
    /// enforcing authoritative monotonic day bounds and `min_invite_stake`.
    pub fn apply_staked_invite(
        &mut self,
        signed: &SignedInviteVouch,
        current_day: u64,
    ) -> Result<()> {
        signed.verify()?;
        ensure!(
            current_day >= self.last_seen_day,
            "Invite current_day cannot precede monotonic journal day"
        );
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "Invite vouch room/genesis mismatch"
        );
        ensure!(
            c.created_day <= current_day && current_day.saturating_sub(c.created_day) <= 1,
            "Invite created_day must lie within [current_day - 1, current_day]"
        );
        ensure!(
            c.staked_reputation >= self.policy.min_invite_stake,
            "Invite staked_reputation below room policy min_invite_stake"
        );
        ensure!(
            !self.members.contains_key(&c.invitee),
            "Invitee is already registered in this room"
        );
        ensure!(
            self.members.len() < MAX_MEMBERS,
            "Probation member table limit reached"
        );

        let inviter = self
            .members
            .get(&c.inviter)
            .context("Unknown inviter key")?;
        ensure!(
            inviter.graduated,
            "Probation peers cannot invite new members"
        );
        ensure!(
            c.created_day >= inviter.joined_day,
            "Invite created_day cannot precede inviter joined_day"
        );
        ensure!(
            c.staked_reputation <= inviter.available_reputation(),
            "Insufficient available reputation to lock invite bond"
        );
        let new_locked = inviter
            .staked_rep_locked
            .checked_add(c.staked_reputation)
            .context("Locked stake overflow")?;
        let inviter_lineage = inviter.lineage_root.clone();
        let next_seq = self
            .probation_seq
            .checked_add(1)
            .context("probation_seq overflow")?;

        if let Some(inv_mut) = self.members.get_mut(&c.inviter) {
            inv_mut.staked_rep_locked = new_locked;
        }
        self.probation_seq = next_seq;
        self.last_seen_day = current_day;
        self.bonds.insert(
            c.invitee.clone(),
            InviteBondRecord {
                inviter: c.inviter.clone(),
                invitee: c.invitee.clone(),
                staked_reputation: c.staked_reputation,
                created_day: c.created_day,
                active: true,
            },
        );
        self.children
            .entry(c.inviter.clone())
            .or_default()
            .push(c.invitee.clone());
        self.children.entry(c.invitee.clone()).or_default();
        self.members.insert(
            c.invitee.clone(),
            ProbationMemberState {
                peer: c.invitee.clone(),
                invited_by: Some(c.inviter.clone()),
                lineage_root: inviter_lineage,
                joined_day: c.created_day,
                reputation: 0,
                staked_rep_locked: 0,
                verified_units: 0,
                active_days: BTreeSet::new(),
                graduated: false,
                audit_boost_bps: 0,
                slash_count: 0,
            },
        );
        Ok(())
    }

    /// Record verified work on `current_day` and graduate only if ALL 3 probation
    /// conditions hold: verified_units, wall-clock tenure, AND distinct active days.
    /// Once graduated, `active_days` is cleared and stops growing to bound snapshot size.
    pub fn record_verified_work(
        &mut self,
        peer: &PublicKey,
        units: u64,
        current_day: u64,
    ) -> Result<bool> {
        ensure!(units > 0, "Verified work units must be positive");
        ensure!(
            current_day >= self.last_seen_day,
            "Work day cannot precede monotonic journal day"
        );
        let st_ro = self.members.get(peer).context("Unknown member")?;
        ensure!(
            current_day >= st_ro.joined_day,
            "Work day cannot precede member join day"
        );
        let next_seq = self
            .probation_seq
            .checked_add(1)
            .context("probation_seq overflow")?;

        let st = self.members.get_mut(peer).context("Unknown member")?;
        st.verified_units = st.verified_units.saturating_add(units);

        if !st.graduated {
            st.active_days.insert(current_day);
            let tenure = current_day.saturating_sub(st.joined_day);
            if st.verified_units >= self.policy.min_verified_units
                && tenure >= self.policy.min_tenure_days
                && st.active_days.len() >= self.policy.min_distinct_active_days as usize
            {
                st.graduated = true;
                st.reputation = st.reputation.max(self.policy.graduation_base_reputation);
                st.active_days.clear();
            }
        }
        let graduated = st.graduated;
        self.last_seen_day = current_day;
        self.probation_seq = next_seq;
        Ok(graduated)
    }

    /// Release an expired invite bond once `current_day >= created_day + taper_end_days`.
    pub fn release_expired_bond(&mut self, invitee: &PublicKey, current_day: u64) -> Result<bool> {
        ensure!(
            current_day >= self.last_seen_day,
            "Bond release day cannot precede monotonic journal day"
        );
        let (inviter, staked, should_release) = {
            let bond = self
                .bonds
                .get(invitee)
                .context("Unknown invite bond for invitee")?;
            let elapsed = current_day.saturating_sub(bond.created_day);
            let release = bond.active && elapsed >= self.policy.taper_end_days;
            (bond.inviter.clone(), bond.staked_reputation, release)
        };
        if !should_release {
            self.last_seen_day = current_day;
            return Ok(false);
        }
        let next_seq = self
            .probation_seq
            .checked_add(1)
            .context("probation_seq overflow")?;
        if let Some(bond) = self.bonds.get_mut(invitee) {
            bond.active = false;
        }
        if let Some(inv) = self.members.get_mut(&inviter) {
            inv.staked_rep_locked = inv.staked_rep_locked.saturating_sub(staked);
        }
        self.last_seen_day = current_day;
        self.probation_seq = next_seq;
        Ok(true)
    }

    /// Retire a slashed zero-reputation peer with no locked stake and no active bonds so
    /// `MAX_MEMBERS` never permanently bricks a room.
    pub fn retire_slashed_peer(&mut self, peer: &PublicKey) -> Result<()> {
        let (invited_by, reputation, staked_locked) = {
            let st = self.members.get(peer).context("Unknown peer to retire")?;
            (st.invited_by.clone(), st.reputation, st.staked_rep_locked)
        };
        ensure!(
            reputation == 0 && staked_locked == 0,
            "Only peers with zero reputation and zero locked stake may be retired"
        );
        ensure!(
            !self
                .bonds
                .values()
                .any(|b| b.active && (&b.invitee == peer || &b.inviter == peer)),
            "Cannot retire peer with an active invite bond"
        );
        let next_seq = self
            .probation_seq
            .checked_add(1)
            .context("probation_seq overflow")?;

        self.members.remove(peer);
        self.bonds.remove(peer);
        if let Some(parent) = invited_by {
            if let Some(siblings) = self.children.get_mut(&parent) {
                siblings.retain(|k| k != peer);
            }
        }
        if let Some(detached_children) = self.children.remove(peer) {
            for child_pk in detached_children {
                if let Some(child) = self.members.get_mut(&child_pk) {
                    child.invited_by = None;
                }
                if self
                    .bonds
                    .get(&child_pk)
                    .is_some_and(|b| !b.active && &b.inviter == peer)
                {
                    self.bonds.remove(&child_pk);
                }
            }
        }
        self.probation_seq = next_seq;
        Ok(())
    }

    /// Slash a misbehaving peer in REPUTATION ONLY (`time_confiscated == 0`), burn their
    /// inviter's effective tail-tapered bond (applying inviter audit boost only if effective > 0),
    /// reset ungraduated probation progress, and propagate depth-decaying audit elevation
    /// down the invite subtree (capped at `max_tree_flag_depth <= 3`).
    pub fn slash_and_propagate(
        &mut self,
        peer: &PublicKey,
        rep_penalty: u64,
        current_day: u64,
    ) -> Result<TreeSlashOutcome> {
        ensure!(rep_penalty > 0, "Slashing penalty must be positive");
        ensure!(
            current_day >= self.last_seen_day,
            "Slash day cannot precede monotonic journal day"
        );
        ensure!(self.members.contains_key(peer), "Unknown peer");
        let next_seq = self
            .probation_seq
            .checked_add(1)
            .context("probation_seq overflow")?;

        let burned = {
            let st = self.members.get_mut(peer).context("Unknown peer")?;
            let burned = st.reputation.min(rep_penalty);
            st.reputation = st.reputation.saturating_sub(burned);
            st.slash_count = st.slash_count.saturating_add(1);
            st.audit_boost_bps = st
                .audit_boost_bps
                .saturating_add(5_000)
                .min(BPS_DENOMINATOR);
            if !st.graduated {
                st.verified_units = 0;
                st.active_days.clear();
                st.joined_day = current_day;
            }
            burned
        };

        let mut inviter_bond_burned = 0u64;
        if let Some(bond) = self.bonds.get_mut(peer) {
            if bond.active {
                let effective = bond.effective_stake(current_day, &self.policy);
                let locked = bond.staked_reputation;
                let inviter_key = bond.inviter.clone();
                bond.active = false;
                if let Some(inviter) = self.members.get_mut(&inviter_key) {
                    inviter.staked_rep_locked = inviter.staked_rep_locked.saturating_sub(locked);
                    if effective > 0 {
                        let inv_burn = inviter.reputation.min(effective);
                        inviter.reputation = inviter.reputation.saturating_sub(inv_burn);
                        inviter.audit_boost_bps = inviter
                            .audit_boost_bps
                            .saturating_add(self.policy.inviter_audit_boost_bps)
                            .min(BPS_DENOMINATOR);
                        inviter_bond_burned = inv_burn;
                    }
                }
            }
        }

        // BFS down invite subtree with explicit visited set and exact integer halving per hop.
        let mut visited: BTreeSet<PublicKey> = BTreeSet::new();
        visited.insert(peer.clone());
        let mut flagged_descendants_bps: BTreeMap<PublicKey, u32> = BTreeMap::new();
        let mut queue: VecDeque<(PublicKey, u8)> = VecDeque::new();
        if let Some(direct) = self.children.get(peer) {
            for child in direct {
                if visited.insert(child.clone()) {
                    queue.push_back((child.clone(), 1));
                }
            }
        }
        while let Some((curr, depth)) = queue.pop_front() {
            if depth > self.policy.max_tree_flag_depth {
                continue;
            }
            let boost = self.policy.depth1_audit_boost_bps >> (depth - 1);
            if boost > 0 {
                if let Some(m) = self.members.get_mut(&curr) {
                    m.audit_boost_bps =
                        m.audit_boost_bps.saturating_add(boost).min(BPS_DENOMINATOR);
                }
                flagged_descendants_bps.insert(curr.clone(), boost);
            }
            if depth < self.policy.max_tree_flag_depth {
                if let Some(next_children) = self.children.get(&curr) {
                    for gc in next_children {
                        if visited.insert(gc.clone()) {
                            queue.push_back((gc.clone(), depth.saturating_add(1)));
                        }
                    }
                }
            }
        }

        self.last_seen_day = current_day;
        self.probation_seq = next_seq;
        Ok(TreeSlashOutcome {
            probation_seq: self.probation_seq,
            peer: peer.clone(),
            reputation_burned: burned,
            time_confiscated: 0,
            inviter_bond_burned,
            flagged_descendants_bps,
        })
    }

    /// Hardened v2 slash-and-propagate: preserves `time_confiscated == 0`, enforces a
    /// permanent `residual_bond_bps` floor (e.g., 2000 = 20%) + inviter audit boost past
    /// `taper_end_days` to deter Day-365+ sleeper cells, and propagates depth-decaying
    /// audit elevation BIDIRECTIONALLY (both downward descendants AND upward ancestors)
    /// across at most `max_tree_flag_depth <= 3` hops.
    pub fn slash_and_propagate_v2(
        &mut self,
        peer: &PublicKey,
        rep_penalty: u64,
        current_day: u64,
        residual_bond_bps: u32,
    ) -> Result<TreeSlashOutcome> {
        ensure!(rep_penalty > 0, "Slashing penalty must be positive");
        ensure!(
            current_day >= self.last_seen_day,
            "Slash day cannot precede monotonic journal day"
        );
        ensure!(self.members.contains_key(peer), "Unknown peer");
        let next_seq = self
            .probation_seq
            .checked_add(1)
            .context("probation_seq overflow")?;

        let burned = {
            let st = self.members.get_mut(peer).context("Unknown peer")?;
            let burned = st.reputation.min(rep_penalty);
            st.reputation = st.reputation.saturating_sub(burned);
            st.slash_count = st.slash_count.saturating_add(1);
            st.audit_boost_bps = st
                .audit_boost_bps
                .saturating_add(5_000)
                .min(BPS_DENOMINATOR);
            if !st.graduated {
                st.verified_units = 0;
                st.active_days.clear();
                st.joined_day = current_day;
            }
            burned
        };

        let mut inviter_bond_burned = 0u64;
        if let Some(bond) = self.bonds.get_mut(peer) {
            let effective = if bond.active {
                bond.effective_stake_with_residual_floor(
                    current_day,
                    &self.policy,
                    residual_bond_bps,
                )
            } else {
                // Even after nominal expiry, apply permanent residual lineage liability
                ((u128::from(bond.staked_reputation)
                    * u128::from(residual_bond_bps.min(BPS_DENOMINATOR)))
                    / u128::from(BPS_DENOMINATOR)) as u64
            };
            let locked = if bond.active { bond.staked_reputation } else { 0 };
            let inviter_key = bond.inviter.clone();
            bond.active = false;
            if let Some(inviter) = self.members.get_mut(&inviter_key) {
                inviter.staked_rep_locked = inviter.staked_rep_locked.saturating_sub(locked);
                let inv_burn = inviter.reputation.min(effective);
                inviter.reputation = inviter.reputation.saturating_sub(inv_burn);
                inviter.audit_boost_bps = inviter
                    .audit_boost_bps
                    .saturating_add(self.policy.inviter_audit_boost_bps)
                    .min(BPS_DENOMINATOR);
                inviter_bond_burned = inv_burn;
            }
        }

        // Bidirectional BFS (both downward descendants AND upward ancestors) capped at <=3 hops.
        let mut visited: BTreeSet<PublicKey> = BTreeSet::new();
        visited.insert(peer.clone());
        let mut flagged_bps: BTreeMap<PublicKey, u32> = BTreeMap::new();
        let mut queue: VecDeque<(PublicKey, u8)> = VecDeque::new();
        if let Some(direct) = self.children.get(peer) {
            for child in direct {
                if visited.insert(child.clone()) {
                    queue.push_back((child.clone(), 1));
                }
            }
        }
        if let Some(parent) = self.members.get(peer).and_then(|m| m.invited_by.clone()) {
            if visited.insert(parent.clone()) {
                queue.push_back((parent, 1));
            }
        }
        while let Some((curr, depth)) = queue.pop_front() {
            if depth > self.policy.max_tree_flag_depth {
                continue;
            }
            let boost = self.policy.depth1_audit_boost_bps >> (depth - 1);
            if boost > 0 {
                if let Some(m) = self.members.get_mut(&curr) {
                    m.audit_boost_bps =
                        m.audit_boost_bps.saturating_add(boost).min(BPS_DENOMINATOR);
                }
                flagged_bps.insert(curr.clone(), boost);
            }
            if depth < self.policy.max_tree_flag_depth {
                if let Some(next_children) = self.children.get(&curr) {
                    for gc in next_children {
                        if visited.insert(gc.clone()) {
                            queue.push_back((gc.clone(), depth.saturating_add(1)));
                        }
                    }
                }
                if let Some(up) = self.members.get(&curr).and_then(|m| m.invited_by.clone()) {
                    if visited.insert(up.clone()) {
                        queue.push_back((up, depth.saturating_add(1)));
                    }
                }
            }
        }

        self.last_seen_day = current_day;
        self.probation_seq = next_seq;
        Ok(TreeSlashOutcome {
            probation_seq: self.probation_seq,
            peer: peer.clone(),
            reputation_burned: burned,
            time_confiscated: 0,
            inviter_bond_burned,
            flagged_descendants_bps: flagged_bps,
        })
    }

    pub fn export_snapshot(&self) -> Result<SignedProbationSnapshotEnvelope> {
        let snapshot = ProbationSnapshot {
            version: VERSION,
            policy: self.policy.clone(),
            probation_seq: self.probation_seq,
            last_seen_day: self.last_seen_day,
            members: self.members.clone(),
            bonds: self.bonds.clone(),
            children: self.children.clone(),
        };
        let bytes =
            canonical_bounded_bytes(PROBATION_SNAPSHOT_DOMAIN, &snapshot, MAX_SNAPSHOT_BYTES)?;
        Ok(SignedProbationSnapshotEnvelope {
            snapshot,
            snapshot_sha256: Digest::hash(bytes),
        })
    }

    fn validate_state(&self) -> Result<()> {
        self.policy.validate()?;
        ensure!(
            self.members.len() <= MAX_MEMBERS,
            "Snapshot member count exceeds MAX_MEMBERS"
        );
        ensure!(
            self.bonds.len() <= MAX_MEMBERS,
            "Snapshot bond count exceeds MAX_MEMBERS"
        );
        ensure!(
            self.children.len() <= MAX_MEMBERS,
            "Snapshot children map exceeds MAX_MEMBERS"
        );

        for (pk, m) in &self.members {
            ensure!(
                &m.peer == pk,
                "Snapshot member map key does not match inner peer"
            );
            ensure!(
                m.audit_boost_bps <= BPS_DENOMINATOR,
                "Snapshot member audit_boost_bps exceeds 10000"
            );
            ensure!(
                m.joined_day <= self.last_seen_day,
                "Snapshot member joined_day exceeds last_seen_day"
            );
            if m.graduated {
                ensure!(
                    m.active_days.is_empty(),
                    "Snapshot graduated member retains unpruned active_days"
                );
            }
            if let Some(inv) = &m.invited_by {
                ensure!(inv != pk, "Snapshot member cannot self-invite");
                let parent = self
                    .members
                    .get(inv)
                    .context("Snapshot invited_by references unknown member")?;
                ensure!(
                    m.lineage_root == parent.lineage_root,
                    "Snapshot member lineage_root does not match inviter lineage_root"
                );
                ensure!(
                    self.children.get(inv).is_some_and(|kids| kids.contains(pk)),
                    "Snapshot children map missing edge for invited_by"
                );
            }
        }

        let mut expected_locked: BTreeMap<&PublicKey, u64> = BTreeMap::new();
        for (invitee_pk, bond) in &self.bonds {
            ensure!(
                &bond.invitee == invitee_pk,
                "Snapshot bond map key does not match inner invitee"
            );
            ensure!(bond.inviter != bond.invitee, "Snapshot contains self-bond");
            ensure!(
                bond.staked_reputation >= self.policy.min_invite_stake,
                "Snapshot bond stake below min_invite_stake"
            );
            ensure!(
                bond.created_day <= self.last_seen_day,
                "Snapshot bond created_day exceeds last_seen_day"
            );
            ensure!(
                self.members.contains_key(&bond.invitee)
                    && self.members.contains_key(&bond.inviter),
                "Snapshot bond references unknown member"
            );
            if bond.active {
                let entry = expected_locked.entry(&bond.inviter).or_insert(0);
                *entry = entry
                    .checked_add(bond.staked_reputation)
                    .context("Snapshot active bond stake sum overflow")?;
            }
        }

        for (pk, m) in &self.members {
            let expected = expected_locked.get(pk).copied().unwrap_or(0);
            ensure!(
                m.staked_rep_locked == expected,
                "Snapshot staked_rep_locked does not match active bonds sum"
            );
        }

        for (parent, kids) in &self.children {
            ensure!(
                self.members.contains_key(parent),
                "Snapshot children map contains unknown parent"
            );
            let mut seen_kids = BTreeSet::new();
            for kid in kids {
                ensure!(kid != parent, "Snapshot children map contains self-loop");
                ensure!(
                    seen_kids.insert(kid),
                    "Snapshot children list contains duplicate child"
                );
                let child = self
                    .members
                    .get(kid)
                    .context("Snapshot children list references unknown child")?;
                ensure!(
                    child.invited_by.as_ref() == Some(parent),
                    "Snapshot children edge inconsistent with child invited_by"
                );
            }
        }

        // Strict iterative forest acyclicity check (O(V), stack-safe up to MAX_MEMBERS).
        let mut color: BTreeMap<&PublicKey, u8> = BTreeMap::new();
        for start in self.members.keys() {
            if color.get(start).copied().unwrap_or(0) != 0 {
                continue;
            }
            let mut path = Vec::new();
            let mut curr = Some(start);
            while let Some(node) = curr {
                match color.get(node).copied().unwrap_or(0) {
                    1 => anyhow::bail!("Cycle detected in snapshot invite forest"),
                    2 => break,
                    _ => {
                        color.insert(node, 1);
                        path.push(node);
                        curr = self.members.get(node).and_then(|m| m.invited_by.as_ref());
                    }
                }
            }
            for node in path {
                color.insert(node, 2);
            }
        }
        Ok(())
    }

    pub fn restore_snapshot(
        envelope: &SignedProbationSnapshotEnvelope,
        expected_snapshot_sha256: &Digest,
        expected_room: &str,
        expected_genesis_id: &Digest,
        local_seq_floor: u64,
    ) -> Result<Self> {
        ensure!(
            envelope.snapshot.version == VERSION,
            "Unsupported probation snapshot version"
        );
        envelope.snapshot.policy.validate()?;
        ensure!(
            envelope.snapshot.policy.room == expected_room
                && &envelope.snapshot.policy.genesis_id == expected_genesis_id,
            "Probation snapshot room/genesis mismatch"
        );
        let computed = Digest::hash(canonical_bounded_bytes(
            PROBATION_SNAPSHOT_DOMAIN,
            &envelope.snapshot,
            MAX_SNAPSHOT_BYTES,
        )?);
        ensure!(
            computed == envelope.snapshot_sha256 && computed == *expected_snapshot_sha256,
            "Probation snapshot SHA-256 mismatch"
        );
        ensure!(
            envelope.snapshot.probation_seq >= local_seq_floor,
            "Probation sequence rollback refused on cold reopen"
        );
        let restored = Self {
            policy: envelope.snapshot.policy.clone(),
            probation_seq: envelope.snapshot.probation_seq,
            last_seen_day: envelope.snapshot.last_seen_day,
            members: envelope.snapshot.members.clone(),
            bonds: envelope.snapshot.bonds.clone(),
            children: envelope.snapshot.children.clone(),
        };
        restored.validate_state()?;
        Ok(restored)
    }
}
