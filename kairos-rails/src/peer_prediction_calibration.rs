//! Opt-in, disabled-by-default nonmonetary Brier-scored prediction calibration (§6).
//!
//! Built for a one-time ossified release so communities can optionally enable
//! empirical forecasting calibration via Axios governance without risking equal
//! access, financialization, or single-oracle capture:
//!   - Disabled by default (`enabled: false`): ordinary rooms never invoke it.
//!   - Purely nonmonetary: exact integer basis-point Brier Scores (`0..=10_000`)
//!     and bounded non-transferable Timē stakes (`min_time_stake..=max_time_stake`)
//!     backed by atomic `EarningGuardLedger` escrow.
//!   - Bounded influence (`min_weight_bps = 5_000` to `max_weight_bps = 15_000`,
//!     i.e. 0.50x to 1.50x), remaining strictly neutral (1.00x) until a graduated
//!     peer accrues `>= min_resolved_for_weight` (>= 10) resolved questions, and
//!     returning `0` if a peer is demoted (`graduated == false`).
//!   - Mandatory `MarketOutcome::Voided` escape hatch resolved by an Axios
//!     `t`-of-`n` governor quorum, refunding 100% of stakes with zero score
//!     penalty whenever a question is ambiguous.
//!   - Anti-wash-betting & anti-hindsight: graduated peers only, one forecast per
//!     peer per market, strictly before authoritative `now_ms < close_at_ms`.
use crate::{
    peer_earning_guards::EarningGuardLedger,
    peer_governance::{Digest, PublicKey, Signature},
};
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
pub const UNINFORMED_BRIER_BPS: u32 = 2_500; // (0.5 - y)^2 = 0.25 -> 2500 bps
pub const MIN_RESOLVED_FLOOR: u32 = 10;
pub const DEFAULT_MIN_TIME_STAKE: u64 = 10;
pub const MAX_WIRE_BYTES: usize = 32 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FORECASTERS: usize = 8_192;
pub const MAX_MARKETS: usize = 2_048;
pub const MAX_FORECASTS_PER_MARKET: usize = 512;
pub const MAX_PRUNED_MARKET_IDS: usize = 65_536;
pub const MAX_QUESTION_BYTES: usize = 256;

pub const MARKET_OPEN_DOMAIN: &str = "kairos-pred-market-open-v1";
pub const FORECAST_DOMAIN: &str = "kairos-pred-forecast-v1";
pub const MARKET_RESOLVE_DOMAIN: &str = "kairos-pred-market-resolve-v1";
pub const CALIBRATION_SNAPSHOT_DOMAIN: &str = "kairos-pred-calibration-snapshot-v1";

fn canonical_bounded_bytes<T: Serialize>(
    domain: &str,
    value: &T,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(
        raw.len() <= max_bytes,
        "Prediction calibration object exceeds byte limit"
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
        "Prediction calibration JSON payload exceeds byte limit"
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
        .context("Invalid P-256 signature on prediction calibration object")
}

/// Room-scoped opt-in calibration policy (disabled by default for equal-access rooms).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationPolicy {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    /// Must be explicitly opted in by Axios governance (`false` by default).
    pub enabled: bool,
    /// Minimum resolved non-voided markets before calibration weight moves off 1.00x (>= 10).
    pub min_resolved_for_weight: u32,
    /// Lower calibration multiplier bound in bps (e.g. 5000 = 0.50x).
    pub min_weight_bps: u32,
    /// Upper calibration multiplier bound in bps (e.g. 15000 = 1.50x; hard ceiling 15000).
    pub max_weight_bps: u32,
    /// Minimum nonmonetary Timē stake per forecast (> 0, default 10).
    pub min_time_stake: u64,
    /// Maximum nonmonetary Timē stake per forecast.
    pub max_time_stake: u64,
}

impl CalibrationPolicy {
    pub fn disabled_default(room: impl Into<String>, genesis_id: Digest) -> Self {
        Self {
            version: VERSION,
            room: room.into(),
            genesis_id,
            enabled: false,
            min_resolved_for_weight: MIN_RESOLVED_FLOOR,
            min_weight_bps: 5_000,
            max_weight_bps: 15_000,
            min_time_stake: DEFAULT_MIN_TIME_STAKE,
            max_time_stake: 1_000,
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported calibration policy version"
        );
        ensure!(crate::valid_id(&self.room), "Invalid calibration room");
        ensure!(
            self.min_resolved_for_weight >= MIN_RESOLVED_FLOOR,
            "min_resolved_for_weight must be at least 10"
        );
        ensure!(
            (2_500..=BPS_DENOMINATOR).contains(&self.min_weight_bps)
                && (BPS_DENOMINATOR..=15_000).contains(&self.max_weight_bps),
            "Calibration weight bounds must satisfy 2500 <= min <= 10000 <= max <= 15000"
        );
        ensure!(
            self.min_time_stake > 0 && self.min_time_stake <= self.max_time_stake,
            "Stake bounds must satisfy 0 < min_time_stake <= max_time_stake"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarketOutcome {
    Yes,
    No,
    /// Mandatory escape hatch for ambiguous questions: 100% stake refund, zero score impact.
    Voided,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketOpenClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub market_id: String,
    pub question: String,
    pub opener: PublicKey,
    pub opened_at_ms: u64,
    pub close_at_ms: u64,
}

impl MarketOpenClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "Unsupported market open version");
        ensure!(crate::valid_id(&self.room), "Invalid market room");
        ensure!(crate::valid_id(&self.market_id), "Invalid market_id");
        ensure!(
            !self.question.trim().is_empty()
                && self.question.len() <= MAX_QUESTION_BYTES
                && !self.question.contains('\0'),
            "Invalid market question text"
        );
        ensure!(
            self.close_at_ms > self.opened_at_ms,
            "close_at_ms must exceed opened_at_ms"
        );
        // Security fix (Audit H5): bound market duration (<= 365 days) so whales cannot
        // park Timē in `escrowed_time` until `u64::MAX` to evade demurrage indefinitely.
        const MAX_MARKET_DURATION_MS: u64 = 365 * 86_400_000;
        ensure!(
            self.close_at_ms.saturating_sub(self.opened_at_ms) <= MAX_MARKET_DURATION_MS,
            "Market duration cannot exceed 365 days"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMarketOpen {
    pub claims: MarketOpenClaims,
    pub signature: Signature,
}

impl SignedMarketOpen {
    pub fn sign(claims: MarketOpenClaims, key: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.opener == PublicKey::from_signing_key(key),
            "Signing key does not match claims.opener"
        );
        let signature = sign_domain(MARKET_OPEN_DOMAIN, &claims, key)?;
        Ok(Self { claims, signature })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain(
            MARKET_OPEN_DOMAIN,
            &self.claims,
            &self.claims.opener,
            &self.signature,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForecastClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub market_id: String,
    pub forecaster: PublicKey,
    /// Stated probability of `Yes` in basis points (`0..=10000`).
    pub prob_bps: u32,
    pub time_stake: u64,
    pub submitted_at_ms: u64,
}

impl ForecastClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "Unsupported forecast version");
        ensure!(crate::valid_id(&self.room), "Invalid forecast room");
        ensure!(crate::valid_id(&self.market_id), "Invalid market_id");
        ensure!(
            self.prob_bps <= BPS_DENOMINATOR,
            "prob_bps must lie in 0..=10000"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedForecast {
    pub claims: ForecastClaims,
    pub signature: Signature,
}

impl SignedForecast {
    pub fn sign(claims: ForecastClaims, key: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.forecaster == PublicKey::from_signing_key(key),
            "Signing key does not match claims.forecaster"
        );
        let signature = sign_domain(FORECAST_DOMAIN, &claims, key)?;
        Ok(Self { claims, signature })
    }

    pub fn verify(&self) -> Result<()> {
        self.claims.validate()?;
        verify_domain(
            FORECAST_DOMAIN,
            &self.claims,
            &self.claims.forecaster,
            &self.signature,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernorMarketApproval {
    pub governor: PublicKey,
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketResolutionClaims {
    pub version: u8,
    pub room: String,
    pub genesis_id: Digest,
    pub market_id: String,
    pub outcome: MarketOutcome,
    pub resolved_at_ms: u64,
}

impl MarketResolutionClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "Unsupported market resolution version"
        );
        ensure!(crate::valid_id(&self.room), "Invalid resolution room");
        ensure!(crate::valid_id(&self.market_id), "Invalid market_id");
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMarketResolution {
    pub claims: MarketResolutionClaims,
    pub approvals: Vec<GovernorMarketApproval>,
}

impl SignedMarketResolution {
    pub fn create(claims: MarketResolutionClaims, governor_keys: &[&SigningKey]) -> Result<Self> {
        claims.validate()?;
        ensure!(
            !governor_keys.is_empty(),
            "At least one governor signature is required"
        );
        let mut seen = BTreeSet::new();
        let mut approvals = Vec::with_capacity(governor_keys.len());
        for k in governor_keys {
            let pk = PublicKey::from_signing_key(k);
            ensure!(
                seen.insert(pk.clone()),
                "Duplicate governor key in market resolution"
            );
            let signature = sign_domain(MARKET_RESOLVE_DOMAIN, &claims, k)?;
            approvals.push(GovernorMarketApproval {
                governor: pk,
                signature,
            });
        }
        Ok(Self { claims, approvals })
    }

    pub fn verify_quorum(
        &self,
        authorized_governors: &BTreeSet<PublicKey>,
        quorum_threshold: usize,
    ) -> Result<()> {
        self.claims.validate()?;
        ensure!(
            quorum_threshold > 0 && quorum_threshold <= authorized_governors.len(),
            "Invalid governor quorum threshold"
        );
        ensure!(
            self.approvals.len() <= authorized_governors.len(),
            "Too many governor approvals for authorized governor set"
        );
        let mut valid = BTreeSet::new();
        for app in &self.approvals {
            ensure!(
                authorized_governors.contains(&app.governor),
                "Unauthorized governor in market resolution"
            );
            ensure!(
                valid.insert(app.governor.clone()),
                "Duplicate governor approval in market resolution"
            );
            verify_domain(
                MARKET_RESOLVE_DOMAIN,
                &self.claims,
                &app.governor,
                &app.signature,
            )?;
        }
        ensure!(
            valid.len() >= quorum_threshold,
            "Insufficient governor quorum for market resolution"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForecasterRecord {
    pub peer: PublicKey,
    pub graduated: bool,
    pub resolved_count: u32,
    pub cumulative_brier_bps: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForecastEntry {
    pub prob_bps: u32,
    pub time_stake: u64,
    pub submitted_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketRecord {
    pub market_id: String,
    pub question: String,
    pub opener: PublicKey,
    pub opened_at_ms: u64,
    pub close_at_ms: u64,
    pub forecasts: BTreeMap<PublicKey, ForecastEntry>,
    pub outcome: Option<MarketOutcome>,
    pub resolved_at_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForecastSettlement {
    pub forecaster: PublicKey,
    pub brier_bps: Option<u32>,
    pub time_stake_returned: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationSnapshot {
    pub version: u8,
    pub policy: CalibrationPolicy,
    pub calibration_seq: u64,
    pub forecasters: BTreeMap<PublicKey, ForecasterRecord>,
    pub markets: BTreeMap<String, MarketRecord>,
    pub pruned_market_ids: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCalibrationSnapshotEnvelope {
    pub snapshot: CalibrationSnapshot,
    pub snapshot_sha256: Digest,
}

/// Exact integer basis-point Brier score: `((prob_bps - y_bps)^2) / 10_000` in `0..=10_000`.
pub fn compute_brier_bps(prob_bps: u32, outcome: MarketOutcome) -> Option<u32> {
    let target = match outcome {
        MarketOutcome::Yes => i64::from(BPS_DENOMINATOR),
        MarketOutcome::No => 0i64,
        MarketOutcome::Voided => return None,
    };
    let clamped = prob_bps.min(BPS_DENOMINATOR);
    let diff = (i64::from(clamped) - target).unsigned_abs();
    Some(((diff * diff) / u64::from(BPS_DENOMINATOR)) as u32)
}

struct PlannedSettlement {
    forecaster: PublicKey,
    staked: u64,
    settlement: ForecastSettlement,
}

#[derive(Clone, Debug)]
pub struct PredictionCalibrationJournal {
    policy: CalibrationPolicy,
    calibration_seq: u64,
    forecasters: BTreeMap<PublicKey, ForecasterRecord>,
    markets: BTreeMap<String, MarketRecord>,
    pruned_market_ids: BTreeSet<String>,
}

impl PredictionCalibrationJournal {
    pub fn new(policy: CalibrationPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            calibration_seq: 0,
            forecasters: BTreeMap::new(),
            markets: BTreeMap::new(),
            pruned_market_ids: BTreeSet::new(),
        })
    }

    pub fn policy(&self) -> &CalibrationPolicy {
        &self.policy
    }

    pub fn calibration_seq(&self) -> u64 {
        self.calibration_seq
    }

    pub fn forecaster(&self, key: &PublicKey) -> Option<&ForecasterRecord> {
        self.forecasters.get(key)
    }

    pub fn market_count(&self) -> usize {
        self.markets.len()
    }

    pub fn pruned_market_ids(&self) -> &BTreeSet<String> {
        &self.pruned_market_ids
    }

    pub fn register_forecaster(&mut self, peer: PublicKey, graduated: bool) -> Result<()> {
        ensure!(
            self.forecasters.contains_key(&peer) || self.forecasters.len() < MAX_FORECASTERS,
            "Forecaster table limit reached"
        );
        let next_seq = self
            .calibration_seq
            .checked_add(1)
            .context("calibration_seq overflow")?;
        self.forecasters
            .entry(peer.clone())
            .and_modify(|f| f.graduated = graduated)
            .or_insert(ForecasterRecord {
                peer,
                graduated,
                resolved_count: 0,
                cumulative_brier_bps: 0,
            });
        self.calibration_seq = next_seq;
        Ok(())
    }

    /// Return the peer's bounded endorsement weight multiplier in basis points (`5000..=15000`).
    /// Always strictly neutral (`10000 = 1.00x`) when predictions are disabled OR until a
    /// graduated peer accrues `>= min_resolved_for_weight` non-voided resolved markets.
    /// Returns `0` for demoted or ungraduated registered peers when predictions are enabled
    /// (never inflating a previously penalized peer upward from `0.50x` to `1.00x`).
    pub fn calibration_weight_bps(&self, peer: &PublicKey) -> u32 {
        if !self.policy.enabled {
            return BPS_DENOMINATOR;
        }
        let Some(rec) = self.forecasters.get(peer) else {
            return BPS_DENOMINATOR;
        };
        if !rec.graduated {
            return 0;
        }
        if rec.resolved_count < self.policy.min_resolved_for_weight {
            return BPS_DENOMINATOR;
        }
        let mean_brier = (rec.cumulative_brier_bps / u64::from(rec.resolved_count)) as i64;
        // Exact integer Brier Skill scaling:
        // weight_bps = 10_000 + 5_000 * (2_500 - mean_brier) / 2_500 = 10_000 + 2 * (2_500 - mean_brier)
        let delta = 2i64 * (i64::from(UNINFORMED_BRIER_BPS) - mean_brier);
        let raw = i64::from(BPS_DENOMINATOR) + delta;
        raw.clamp(
            i64::from(self.policy.min_weight_bps),
            i64::from(self.policy.max_weight_bps),
        ) as u32
    }

    pub fn open_market(&mut self, signed: &SignedMarketOpen, now_ms: u64) -> Result<()> {
        ensure!(
            self.policy.enabled,
            "Prediction calibration is disabled by room policy"
        );
        signed.verify()?;
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "Market room/genesis mismatch"
        );
        ensure!(
            c.opened_at_ms <= now_ms && now_ms < c.close_at_ms,
            "Market open window invalid against authoritative now_ms"
        );
        let opener = self
            .forecasters
            .get(&c.opener)
            .context("Unknown market opener")?;
        ensure!(opener.graduated, "Probation peers cannot open markets");
        ensure!(
            !self.markets.contains_key(&c.market_id)
                && !self.pruned_market_ids.contains(&c.market_id),
            "Duplicate or pruned market_id refused"
        );
        ensure!(
            self.markets.len() < MAX_MARKETS,
            "Market table limit reached"
        );

        let next_seq = self
            .calibration_seq
            .checked_add(1)
            .context("calibration_seq overflow")?;
        self.markets.insert(
            c.market_id.clone(),
            MarketRecord {
                market_id: c.market_id.clone(),
                question: c.question.clone(),
                opener: c.opener.clone(),
                opened_at_ms: c.opened_at_ms,
                close_at_ms: c.close_at_ms,
                forecasts: BTreeMap::new(),
                outcome: None,
                resolved_at_ms: None,
            },
        );
        self.calibration_seq = next_seq;
        Ok(())
    }

    fn validate_forecast_submission(&self, signed: &SignedForecast, now_ms: u64) -> Result<u64> {
        ensure!(
            self.policy.enabled,
            "Prediction calibration is disabled by room policy"
        );
        signed.verify()?;
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "Forecast room/genesis mismatch"
        );
        ensure!(
            c.time_stake >= self.policy.min_time_stake
                && c.time_stake <= self.policy.max_time_stake,
            "Forecast stake outside room policy [min_time_stake, max_time_stake]"
        );
        let rec = self
            .forecasters
            .get(&c.forecaster)
            .context("Unknown forecaster")?;
        ensure!(rec.graduated, "Probation peers cannot submit forecasts");

        let market = self
            .markets
            .get(&c.market_id)
            .context("Unknown market_id")?;
        ensure!(market.outcome.is_none(), "Market is already resolved");
        // D4: Enforce authoritative now_ms strictly before close_at_ms to block hindsight forecasting.
        ensure!(
            now_ms >= market.opened_at_ms && now_ms < market.close_at_ms,
            "Market is not open at authoritative now_ms"
        );
        ensure!(
            c.submitted_at_ms >= market.opened_at_ms
                && c.submitted_at_ms <= now_ms
                && c.submitted_at_ms < market.close_at_ms,
            "Forecast submitted_at_ms outside valid open market window"
        );
        ensure!(
            !market.forecasts.contains_key(&c.forecaster),
            "One forecast per peer per market (anti-wash-betting)"
        );
        ensure!(
            market.forecasts.len() < MAX_FORECASTS_PER_MARKET,
            "Market forecast count limit reached"
        );
        self.calibration_seq
            .checked_add(1)
            .context("calibration_seq overflow")
    }

    pub fn submit_forecast(&mut self, signed: &SignedForecast, now_ms: u64) -> Result<()> {
        let next_seq = self.validate_forecast_submission(signed, now_ms)?;
        let c = &signed.claims;
        if let Some(market) = self.markets.get_mut(&c.market_id) {
            market.forecasts.insert(
                c.forecaster.clone(),
                ForecastEntry {
                    prob_bps: c.prob_bps,
                    time_stake: c.time_stake,
                    submitted_at_ms: c.submitted_at_ms,
                },
            );
        }
        self.calibration_seq = next_seq;
        Ok(())
    }

    /// Atomically escrow the forecaster's Timē stake in `EarningGuardLedger` and record their
    /// signed forecast. Fails cleanly with zero state change in either ledger or journal if
    /// any check fails.
    pub fn submit_forecast_with_escrow(
        &mut self,
        signed: &SignedForecast,
        ledger: &mut EarningGuardLedger,
        now_ms: u64,
    ) -> Result<()> {
        ensure!(
            ledger.policy().room == self.policy.room
                && ledger.policy().genesis_id == self.policy.genesis_id,
            "Earning guard ledger room/genesis mismatch with calibration journal"
        );
        let next_seq = self.validate_forecast_submission(signed, now_ms)?;
        let c = &signed.claims;
        ledger.escrow_stake(&c.forecaster, c.time_stake)?;
        if let Some(market) = self.markets.get_mut(&c.market_id) {
            market.forecasts.insert(
                c.forecaster.clone(),
                ForecastEntry {
                    prob_bps: c.prob_bps,
                    time_stake: c.time_stake,
                    submitted_at_ms: c.submitted_at_ms,
                },
            );
        }
        self.calibration_seq = next_seq;
        Ok(())
    }

    fn prepare_resolution(
        &self,
        signed: &SignedMarketResolution,
        authorized_governors: &BTreeSet<PublicKey>,
        quorum_threshold: usize,
        now_ms: u64,
    ) -> Result<(u64, Vec<PlannedSettlement>)> {
        ensure!(
            self.policy.enabled,
            "Prediction calibration is disabled by room policy"
        );
        signed.verify_quorum(authorized_governors, quorum_threshold)?;
        let c = &signed.claims;
        ensure!(
            c.room == self.policy.room && c.genesis_id == self.policy.genesis_id,
            "Resolution room/genesis mismatch"
        );
        let market = self
            .markets
            .get(&c.market_id)
            .context("Unknown market_id")?;
        ensure!(market.outcome.is_none(), "Market already resolved");
        // Security fix (Audit ECON-06): prevent conflict of interest where a governor
        // resolves or voids a prediction market in which they hold an active forecast.
        for app in &signed.approvals {
            ensure!(
                !market.forecasts.contains_key(&app.governor),
                "Governor resolving a prediction market cannot hold an active forecast in that market"
            );
        }
        // L2: Even Voided resolutions must occur at or after market.opened_at_ms.
        ensure!(
            c.resolved_at_ms >= market.opened_at_ms && c.resolved_at_ms <= now_ms,
            "Resolution timestamp must lie in [opened_at_ms, now_ms]"
        );
        if c.outcome != MarketOutcome::Voided {
            ensure!(
                now_ms >= market.close_at_ms && c.resolved_at_ms >= market.close_at_ms,
                "Non-voided resolution cannot occur before market close_at_ms"
            );
        }
        let next_seq = self
            .calibration_seq
            .checked_add(1)
            .context("calibration_seq overflow")?;

        let mut plan = Vec::with_capacity(market.forecasts.len());
        for (pk, entry) in &market.forecasts {
            let settlement = match compute_brier_bps(entry.prob_bps, c.outcome) {
                None => ForecastSettlement {
                    forecaster: pk.clone(),
                    brier_bps: None,
                    time_stake_returned: entry.time_stake,
                },
                Some(brier) => {
                    let returned = ((u128::from(entry.time_stake)
                        * u128::from(BPS_DENOMINATOR - brier))
                        / u128::from(BPS_DENOMINATOR)) as u64;
                    ForecastSettlement {
                        forecaster: pk.clone(),
                        brier_bps: Some(brier),
                        time_stake_returned: returned,
                    }
                }
            };
            plan.push(PlannedSettlement {
                forecaster: pk.clone(),
                staked: entry.time_stake,
                settlement,
            });
        }
        Ok((next_seq, plan))
    }

    pub fn resolve_market(
        &mut self,
        signed: &SignedMarketResolution,
        authorized_governors: &BTreeSet<PublicKey>,
        quorum_threshold: usize,
        now_ms: u64,
    ) -> Result<Vec<ForecastSettlement>> {
        let (next_seq, plan) =
            self.prepare_resolution(signed, authorized_governors, quorum_threshold, now_ms)?;
        let c = &signed.claims;
        if let Some(market) = self.markets.get_mut(&c.market_id) {
            market.outcome = Some(c.outcome);
            market.resolved_at_ms = Some(c.resolved_at_ms);
        }
        let mut settlements = Vec::with_capacity(plan.len());
        for item in plan {
            if let Some(brier) = item.settlement.brier_bps {
                if let Some(f) = self.forecasters.get_mut(&item.forecaster) {
                    f.resolved_count = f.resolved_count.saturating_add(1);
                    f.cumulative_brier_bps =
                        f.cumulative_brier_bps.saturating_add(u64::from(brier));
                }
            }
            settlements.push(item.settlement);
        }
        self.calibration_seq = next_seq;
        Ok(settlements)
    }

    /// Atomically resolve a market and settle all forecasters' escrowed Timē returns in
    /// `EarningGuardLedger`. Pre-validates every ledger escrow account before mutating either.
    pub fn resolve_market_with_escrow(
        &mut self,
        signed: &SignedMarketResolution,
        authorized_governors: &BTreeSet<PublicKey>,
        quorum_threshold: usize,
        ledger: &mut EarningGuardLedger,
        now_ms: u64,
    ) -> Result<Vec<ForecastSettlement>> {
        ensure!(
            ledger.policy().room == self.policy.room
                && ledger.policy().genesis_id == self.policy.genesis_id,
            "Earning guard ledger room/genesis mismatch with calibration journal"
        );
        let (next_seq, plan) =
            self.prepare_resolution(signed, authorized_governors, quorum_threshold, now_ms)?;
        // Pre-verify all ledger escrow releases before mutating anything.
        ledger
            .ledger_seq()
            .checked_add(plan.len() as u64)
            .context("ledger_seq overflow during market settlement")?;
        for item in &plan {
            let acc = ledger
                .account(&item.forecaster)
                .context("Forecaster missing from earning guard ledger")?;
            ensure!(
                acc.escrowed_time >= item.staked,
                "Forecaster escrowed_time insufficient for market settlement"
            );
            ensure!(
                acc.time_balance
                    .checked_add(item.settlement.time_stake_returned)
                    .is_some(),
                "Forecaster time_balance overflow on escrow settlement"
            );
        }

        let c = &signed.claims;
        if let Some(market) = self.markets.get_mut(&c.market_id) {
            market.outcome = Some(c.outcome);
            market.resolved_at_ms = Some(c.resolved_at_ms);
        }
        let mut settlements = Vec::with_capacity(plan.len());
        for item in plan {
            ledger.settle_escrow_return(
                &item.forecaster,
                item.staked,
                item.settlement.time_stake_returned,
            )?;
            if let Some(brier) = item.settlement.brier_bps {
                if let Some(f) = self.forecasters.get_mut(&item.forecaster) {
                    f.resolved_count = f.resolved_count.saturating_add(1);
                    f.cumulative_brier_bps =
                        f.cumulative_brier_bps.saturating_add(u64::from(brier));
                }
            }
            settlements.push(item.settlement);
        }
        self.calibration_seq = next_seq;
        Ok(settlements)
    }

    /// Prune settled markets resolved strictly before `resolved_before_ms`, retaining their
    /// market IDs in `pruned_market_ids` so `MAX_MARKETS` never permanently bricks a room.
    pub fn prune_settled_markets(&mut self, resolved_before_ms: u64) -> Result<usize> {
        let to_prune: Vec<String> = self
            .markets
            .iter()
            .filter_map(|(id, m)| {
                if m.outcome.is_some() && m.resolved_at_ms.is_some_and(|ts| ts < resolved_before_ms)
                {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        if to_prune.is_empty() {
            return Ok(0);
        }
        ensure!(
            self.pruned_market_ids
                .len()
                .checked_add(to_prune.len())
                .is_some_and(|n| n <= MAX_PRUNED_MARKET_IDS),
            "Pruned market ID table limit reached"
        );
        let next_seq = self
            .calibration_seq
            .checked_add(1)
            .context("calibration_seq overflow")?;
        for id in &to_prune {
            self.markets.remove(id);
            self.pruned_market_ids.insert(id.clone());
        }
        self.calibration_seq = next_seq;
        Ok(to_prune.len())
    }

    pub fn export_snapshot(&self) -> Result<SignedCalibrationSnapshotEnvelope> {
        let snapshot = CalibrationSnapshot {
            version: VERSION,
            policy: self.policy.clone(),
            calibration_seq: self.calibration_seq,
            forecasters: self.forecasters.clone(),
            markets: self.markets.clone(),
            pruned_market_ids: self.pruned_market_ids.clone(),
        };
        let bytes =
            canonical_bounded_bytes(CALIBRATION_SNAPSHOT_DOMAIN, &snapshot, MAX_SNAPSHOT_BYTES)?;
        Ok(SignedCalibrationSnapshotEnvelope {
            snapshot,
            snapshot_sha256: Digest::hash(bytes),
        })
    }

    fn validate_state(&self) -> Result<()> {
        self.policy.validate()?;
        ensure!(
            self.forecasters.len() <= MAX_FORECASTERS,
            "Snapshot forecaster count exceeds MAX_FORECASTERS"
        );
        ensure!(
            self.markets.len() <= MAX_MARKETS,
            "Snapshot market count exceeds MAX_MARKETS"
        );
        ensure!(
            self.pruned_market_ids.len() <= MAX_PRUNED_MARKET_IDS,
            "Snapshot pruned_market_ids exceeds limit"
        );
        for (pk, f) in &self.forecasters {
            ensure!(
                &f.peer == pk,
                "Snapshot forecaster key does not match inner peer"
            );
            let max_brier = u128::from(f.resolved_count) * u128::from(BPS_DENOMINATOR);
            ensure!(
                u128::from(f.cumulative_brier_bps) <= max_brier,
                "Snapshot cumulative_brier_bps exceeds resolved_count * 10000"
            );
        }
        for mid in &self.pruned_market_ids {
            ensure!(
                crate::valid_id(mid) && !self.markets.contains_key(mid),
                "Snapshot pruned_market_ids invalid or collides with active market"
            );
        }
        for (mid, m) in &self.markets {
            ensure!(
                &m.market_id == mid && crate::valid_id(mid),
                "Snapshot market_id mismatch or invalid"
            );
            ensure!(
                !m.question.trim().is_empty()
                    && m.question.len() <= MAX_QUESTION_BYTES
                    && !m.question.contains('\0'),
                "Snapshot market question invalid"
            );
            ensure!(
                m.close_at_ms > m.opened_at_ms,
                "Snapshot market close_at_ms must exceed opened_at_ms"
            );
            ensure!(
                m.forecasts.len() <= MAX_FORECASTS_PER_MARKET,
                "Snapshot market forecasts exceed MAX_FORECASTS_PER_MARKET"
            );
            for entry in m.forecasts.values() {
                ensure!(
                    entry.prob_bps <= BPS_DENOMINATOR,
                    "Snapshot forecast prob_bps exceeds 10000"
                );
                ensure!(
                    entry.time_stake >= self.policy.min_time_stake
                        && entry.time_stake <= self.policy.max_time_stake,
                    "Snapshot forecast time_stake outside policy bounds"
                );
                ensure!(
                    entry.submitted_at_ms >= m.opened_at_ms
                        && entry.submitted_at_ms < m.close_at_ms,
                    "Snapshot forecast submitted_at_ms outside market open window"
                );
            }
            match (m.outcome, m.resolved_at_ms) {
                (None, None) => {}
                (Some(outcome), Some(res_ts)) => {
                    ensure!(
                        res_ts >= m.opened_at_ms,
                        "Snapshot resolved_at_ms precedes market opened_at_ms"
                    );
                    if outcome != MarketOutcome::Voided {
                        ensure!(
                            res_ts >= m.close_at_ms,
                            "Snapshot non-voided resolved_at_ms precedes market close_at_ms"
                        );
                    }
                }
                _ => {
                    anyhow::bail!("Snapshot market outcome and resolved_at_ms must match presence")
                }
            }
        }
        Ok(())
    }

    pub fn restore_snapshot(
        envelope: &SignedCalibrationSnapshotEnvelope,
        expected_snapshot_sha256: &Digest,
        expected_room: &str,
        expected_genesis_id: &Digest,
        local_seq_floor: u64,
    ) -> Result<Self> {
        ensure!(
            envelope.snapshot.version == VERSION,
            "Unsupported calibration snapshot version"
        );
        envelope.snapshot.policy.validate()?;
        ensure!(
            envelope.snapshot.policy.room == expected_room
                && &envelope.snapshot.policy.genesis_id == expected_genesis_id,
            "Calibration snapshot room/genesis mismatch"
        );
        let computed = Digest::hash(canonical_bounded_bytes(
            CALIBRATION_SNAPSHOT_DOMAIN,
            &envelope.snapshot,
            MAX_SNAPSHOT_BYTES,
        )?);
        ensure!(
            computed == envelope.snapshot_sha256 && computed == *expected_snapshot_sha256,
            "Calibration snapshot SHA-256 mismatch"
        );
        ensure!(
            envelope.snapshot.calibration_seq >= local_seq_floor,
            "Calibration sequence rollback refused on cold reopen"
        );
        let restored = Self {
            policy: envelope.snapshot.policy.clone(),
            calibration_seq: envelope.snapshot.calibration_seq,
            forecasters: envelope.snapshot.forecasters.clone(),
            markets: envelope.snapshot.markets.clone(),
            pruned_market_ids: envelope.snapshot.pruned_market_ids.clone(),
        };
        restored.validate_state()?;
        Ok(restored)
    }
}
