//! Explicit resource-sharing-time rates. An issuer must establish eligibility;
//! these calculations do not prove work or reward an advertised device offer.
use crate::{peer_governance::Digest, peer_turns::MAX_VALUE};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

/// Require object syntax, retaining duplicate-field rejection in the target.
pub fn object<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<T, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            map: A,
        ) -> std::result::Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    deserializer.deserialize_map(Object(std::marker::PhantomData))
}

/// RAM/storage occupancy is integrated over eligible sharing time, in MiB-ms.
/// Served bytes integrate bandwidth over that same interval, not an offer rate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceTime {
    pub sharing_ms: u64,
    pub cpu_ms: u64,
    pub ram_mib_ms: u64,
    pub storage_mib_ms: u64,
    pub served_bytes: u64,
}
impl ResourceTime {
    fn values(&self) -> [u64; 5] {
        [
            self.sharing_ms,
            self.cpu_ms,
            self.ram_mib_ms,
            self.storage_mib_ms,
            self.served_bytes,
        ]
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.values().iter().all(|v| *v <= MAX_VALUE),
            "Resource-time value exceeds representation bound"
        );
        Ok(())
    }
}

/// All rates and caps are explicit creator/room choices; there are no defaults.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rates {
    pub version: u8,
    #[serde(deserialize_with = "object")]
    pub weights: ResourceTime,
    #[serde(deserialize_with = "object")]
    pub max_resources: ResourceTime,
    pub resource_time_per_turn: u64,
    pub max_credit_per_receipt: u64,
    pub max_credit_per_window: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Quote {
    pub amount: u64,
    pub carry_out: u64,
    /// Decimal text avoids loss when wide exact arithmetic reaches a browser.
    pub weighted_resource_time: String,
}

/// Issuer-attested duration and order. This is not a distributed clock proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    pub sequence: u64,
    pub start_ms: u64,
    pub end_ms: u64,
}
impl Interval {
    pub fn validate(
        &self,
        window_start: u64,
        window_end: u64,
        issued_at: u64,
        sharing_ms: u64,
    ) -> Result<()> {
        ensure!(
            (1..=MAX_VALUE).contains(&self.sequence),
            "Chronos sequence out of bounds"
        );
        ensure!(
            window_start < window_end && window_end <= MAX_VALUE,
            "Chronos window out of bounds"
        );
        ensure!(
            self.start_ms >= window_start
                && self.start_ms < self.end_ms
                && self.end_ms <= issued_at
                && issued_at < window_end,
            "Chronos sharing must finish within its issuance window"
        );
        ensure!(
            self.end_ms - self.start_ms == sharing_ms,
            "Eligible resource-sharing duration does not match Chronos interval"
        );
        Ok(())
    }
}

/// Public evidence declarations bound into a signed receipt, never self-minted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contribution {
    pub rates: Digest,
    #[serde(deserialize_with = "object")]
    pub interval: Interval,
    #[serde(deserialize_with = "object")]
    pub resources: ResourceTime,
    pub carry_in: u64,
}
impl Contribution {
    pub fn quote(
        &self,
        rates: &Rates,
        window_start: u64,
        window_end: u64,
        issued_at: u64,
    ) -> Result<Quote> {
        ensure!(
            self.rates == rates.id()?,
            "Chronos rates do not match independently pinned policy"
        );
        self.interval.validate(
            window_start,
            window_end,
            issued_at,
            self.resources.sharing_ms,
        )?;
        rates.quote(&self.resources, self.carry_in)
    }
}

/// Rebuilt from accepted signed entries. Expiry clears window totals and carry,
/// while sequence and interval history survive to prevent time being reused.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Sequence {
    pub last_sequence: u64,
    pub last_end_ms: u64,
    pub window_sharing_ms: u64,
    pub window_earned: u64,
    pub carry_resource_time: u64,
}
impl Sequence {
    pub fn new_window(&mut self) {
        self.window_sharing_ms = 0;
        self.window_earned = 0;
        self.carry_resource_time = 0;
    }
    /// Prepare a fully checked successor; rejection leaves the old state intact.
    pub fn next(
        &self,
        contribution: &Contribution,
        rates: &Rates,
        window_start: u64,
        window_end: u64,
        issued_at: u64,
    ) -> Result<(Self, Quote)> {
        let quote = contribution.quote(rates, window_start, window_end, issued_at)?;
        let interval = &contribution.interval;
        let next_sequence = self
            .last_sequence
            .checked_add(1)
            .context("Chronos sequence overflow")?;
        ensure!(
            interval.sequence == next_sequence,
            "Chronos sequence is not the next retained sequence"
        );
        ensure!(
            interval.start_ms >= self.last_end_ms,
            "Chronos sharing overlaps previously credited time"
        );
        ensure!(
            contribution.carry_in == self.carry_resource_time,
            "Chronos carry differs from retained fractional credit"
        );
        let earned = self
            .window_earned
            .checked_add(quote.amount)
            .context("Window credit overflow")?;
        ensure!(
            earned <= rates.max_credit_per_window,
            "Chronos earned credit exceeds configured window cap"
        );
        let sharing = self
            .window_sharing_ms
            .checked_add(contribution.resources.sharing_ms)
            .context("Sharing duration overflow")?;
        ensure!(
            sharing <= window_end - window_start,
            "Accumulated sharing exceeds its expiry window"
        );
        Ok((
            Self {
                last_sequence: interval.sequence,
                last_end_ms: interval.end_ms,
                window_sharing_ms: sharing,
                window_earned: earned,
                carry_resource_time: quote.carry_out,
            },
            quote,
        ))
    }
}
impl Rates {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "Unsupported Chronos rate version");
        self.weights.validate()?;
        self.max_resources.validate()?;
        ensure!(
            self.weights.values().iter().any(|v| *v > 0),
            "At least one resource-time weight is required"
        );
        ensure!(
            self.max_resources.sharing_ms > 0,
            "Eligible sharing time must have an explicit positive cap"
        );
        ensure!(
            (1..=MAX_VALUE).contains(&self.resource_time_per_turn),
            "Resource-time denominator out of bounds"
        );
        ensure!(
            (1..=MAX_VALUE).contains(&self.max_credit_per_receipt)
                && (self.max_credit_per_receipt..=MAX_VALUE).contains(&self.max_credit_per_window),
            "Credit caps out of bounds"
        );
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        let mut bytes = b"kairos-chronos-rates-v1\0".to_vec();
        bytes.extend(serde_json::to_vec(self)?);
        Ok(Digest::hash(bytes))
    }
    pub fn quote(&self, resources: &ResourceTime, carry_in: u64) -> Result<Quote> {
        self.validate()?;
        resources.validate()?;
        ensure!(
            resources.sharing_ms > 0,
            "Resources must belong to positive eligible sharing time"
        );
        ensure!(
            carry_in < self.resource_time_per_turn,
            "Fractional carry exceeds denominator"
        );
        let values = resources.values();
        ensure!(
            values
                .iter()
                .zip(self.max_resources.values())
                .all(|(v, cap)| *v <= cap),
            "Resource-time interval exceeds configured cap"
        );
        let mut weighted = 0u128;
        for (value, weight) in values.iter().zip(self.weights.values()) {
            weighted = weighted
                .checked_add(u128::from(*value) * u128::from(weight))
                .context("Resource-time sum overflow")?;
        }
        let total = weighted
            .checked_add(u128::from(carry_in))
            .context("Resource-time carry overflow")?;
        let denominator = u128::from(self.resource_time_per_turn);
        let amount = total / denominator;
        ensure!(
            amount <= u128::from(self.max_credit_per_receipt),
            "Receipt exceeds configured credit cap"
        );
        Ok(Quote {
            amount: amount as u64,
            carry_out: (total % denominator) as u64,
            weighted_resource_time: weighted.to_string(),
        })
    }
}
