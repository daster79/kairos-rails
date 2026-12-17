//! Deterministic projections from explicitly issuer-attested elapsed time.
//!
//! No system clock, login event, advertised offer or unsigned sample earns
//! anything here. Projections are not durable account receipts. A production
//! adapter must journal the exact transition under the current account witness
//! before releasing credit; cloning a projection bypasses in-memory ordering.
use super::*;
use anyhow::Context;

const TICK_DOMAIN: &[u8] = b"kairos-time-trial-tick-v1\0";
const CHECKPOINT_DOMAIN: &[u8] = b"kairos-time-trial-checkpoint-v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TickClaims {
    pub version: u8,
    pub policy: Digest,
    pub account: Digest,
    pub member: PublicKey,
    pub previous: Digest,
    pub sequence: u64,
    pub start_ms: u64,
    pub end_ms: u64,
    /// A pinned issuer's eligibility declaration, not measured-work proof.
    pub eligible_sharing_ms: u64,
}
impl TickClaims {
    fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "Unsupported recharge tick version");
        ensure!(
            (1..=MAX_VALUE).contains(&self.sequence),
            "Invalid recharge sequence"
        );
        timestamp(self.start_ms)?;
        timestamp(self.end_ms)?;
        ensure!(
            self.start_ms < self.end_ms,
            "Recharge interval must be positive"
        );
        ensure!(
            self.eligible_sharing_ms <= self.end_ms - self.start_ms,
            "Sharing exceeds attested elapsed time"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTick {
    #[serde(deserialize_with = "object")]
    pub claims: TickClaims,
    pub signature: Signature,
}
impl SignedTick {
    /// The signer separately establishes clock/eligibility authority. This
    /// helper authenticates its declaration and performs no measurements.
    pub fn issue(claims: TickClaims, issuer: &SigningKey) -> Result<Self> {
        claims.validate()?;
        let signature: EcdsaSignature = issuer.sign(&domain_bytes(TICK_DOMAIN, &claims)?);
        let signature = signature.normalize_s();
        let result = Self {
            claims,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        result.canonical_bytes()?;
        Ok(result)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        bounded(self)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_BYTES && bytes.first() == Some(&b'{'),
            "Invalid recharge object size or shape"
        );
        let tick: Self = serde_json::from_slice(bytes)?;
        ensure!(
            tick.canonical_bytes()? == bytes,
            "Noncanonical recharge tick"
        );
        Ok(tick)
    }
}

/// A pure, private-field arithmetic checkpoint, not a retained ledger owner.
/// It cannot deserialize arbitrary balances. The zero constructor does not
/// authenticate enrollment time; the caller must separately establish that.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Checkpoint {
    policy: Digest,
    account: Digest,
    member: PublicKey,
    sequence: u64,
    at_ms: u64,
    window_start_ms: u64,
    rested_balance: u64,
    sharing_balance: u64,
    rested_carry_ms: u64,
    sharing_carry_ms: u64,
    sharing_day_start_ms: u64,
    sharing_day_earned: u64,
}
impl Checkpoint {
    pub fn id(&self) -> Result<Digest> {
        Ok(Digest::hash(domain_bytes(CHECKPOINT_DOMAIN, self)?))
    }
    pub fn account(&self) -> &Digest {
        &self.account
    }
    pub fn member(&self) -> &PublicKey {
        &self.member
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn at_ms(&self) -> u64 {
        self.at_ms
    }
    pub fn rested_balance(&self) -> u64 {
        self.rested_balance
    }
    pub fn sharing_balance(&self) -> u64 {
        self.sharing_balance
    }
    pub fn balance(&self) -> u64 {
        self.rested_balance + self.sharing_balance
    }
    pub fn rested_carry_ms(&self) -> u64 {
        self.rested_carry_ms
    }
    pub fn sharing_carry_ms(&self) -> u64 {
        self.sharing_carry_ms
    }
    pub fn sharing_day_earned(&self) -> u64 {
        self.sharing_day_earned
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RechargeProjection {
    pub previous: Digest,
    pub expired_turns: u64,
    pub rested_turns: u64,
    pub sharing_turns: u64,
    pub next: Checkpoint,
    pub rewards_issued: bool,
    pub global_consensus: bool,
}

impl VerifiedPolicy {
    /// Explicitly chosen starting time with zero credit, never retroactive
    /// issuance or proof that enrollment/eligibility occurred at this time.
    pub fn zero_checkpoint(
        &self,
        account: Digest,
        member: PublicKey,
        at_ms: u64,
    ) -> Result<Checkpoint> {
        timestamp(at_ms)?;
        Ok(Checkpoint {
            policy: self.id().clone(),
            account,
            member,
            sequence: 0,
            at_ms,
            window_start_ms: window_start(self.claims(), at_ms),
            rested_balance: 0,
            sharing_balance: 0,
            rested_carry_ms: 0,
            sharing_carry_ms: 0,
            sharing_day_start_ms: at_ms / DAY_MS * DAY_MS,
            sharing_day_earned: 0,
        })
    }

    /// Both online and offline members use the same signed elapsed-time rule.
    /// Positive sharing must be split at UTC-day/expiry boundaries by the
    /// issuer, so no unlocated duration can bypass the retained daily cap.
    /// Saturation discards excess time/fractions; full banks do not hide a
    /// surplus that can burst into credit after a later spend.
    pub fn project_recharge(
        &self,
        prior: &Checkpoint,
        tick: &SignedTick,
    ) -> Result<RechargeProjection> {
        tick.canonical_bytes()?;
        let claims = &tick.claims;
        let previous = prior.id()?;
        ensure!(
            prior.policy == *self.id()
                && claims.policy == *self.id()
                && claims.account == prior.account
                && claims.member == prior.member
                && claims.previous == previous,
            "Recharge differs from selected policy, account, member or checkpoint"
        );
        ensure!(
            claims.sequence
                == prior
                    .sequence
                    .checked_add(1)
                    .context("Recharge sequence overflow")?
                && claims.start_ms == prior.at_ms,
            "Recharge is not the next retained interval and sequence"
        );
        self.claims().issuer.canonical_verifying_key()?.verify(
            &domain_bytes(TICK_DOMAIN, claims)?,
            &tick.signature.canonical_ecdsa_signature()?,
        )?;
        let policy = self.claims();
        let window = window_start(policy, claims.end_ms);
        // Intervals are half-open: an exact-midnight endpoint still belongs
        // to the day containing its last eligible millisecond. Snapshot time
        // remains end_ms, so expiry cannot resurrect prior-window credit.
        let last_included_ms = claims.end_ms - 1;
        let earning_window = window_start(policy, last_included_ms);
        let earning_day = last_included_ms / DAY_MS * DAY_MS;
        let snapshot_day = claims.end_ms / DAY_MS * DAY_MS;
        if claims.eligible_sharing_ms > 0 {
            ensure!(
                claims.start_ms >= earning_window
                    && claims.start_ms / DAY_MS * DAY_MS == earning_day,
                "Positive sharing crosses the interior of a UTC daily or expiry boundary"
            );
        }
        let mut next = prior.clone();
        let expired_turns = if window != prior.window_start_ms {
            let expired = next.balance();
            next.rested_balance = 0;
            next.sharing_balance = 0;
            next.rested_carry_ms = 0;
            next.sharing_carry_ms = 0;
            next.window_start_ms = window;
            expired
        } else {
            0
        };
        if earning_day != next.sharing_day_start_ms {
            next.sharing_day_start_ms = earning_day;
            next.sharing_day_earned = 0;
            // The last day's fractional eligible time does not bypass today's
            // issuance cap or survive into a second eligible interval.
            next.sharing_carry_ms = 0;
        }
        let elapsed = claims.end_ms - claims.start_ms.max(window);
        let rested_capacity =
            (policy.rested_bank_cap - next.rested_balance).min(policy.wallet_cap - next.balance());
        let (rested_turns, rested_carry) = accrue(
            next.rested_carry_ms,
            elapsed,
            policy.rested_ms_per_turn,
            rested_capacity,
        )?;
        next.rested_balance += rested_turns;
        next.rested_carry_ms = rested_carry;
        let sharing_capacity = (policy.sharing_turns_per_day - next.sharing_day_earned)
            .min(policy.wallet_cap - next.balance());
        let (sharing_turns, sharing_carry) = accrue(
            next.sharing_carry_ms,
            if earning_window == window {
                claims.eligible_sharing_ms
            } else {
                0
            },
            policy.sharing_ms_per_turn,
            sharing_capacity,
        )?;
        next.sharing_balance += sharing_turns;
        next.sharing_carry_ms = sharing_carry;
        next.sharing_day_earned += sharing_turns;
        if snapshot_day != earning_day {
            // Finish attribution under the old day's retained cap, then make
            // the exact-boundary snapshot ready for the next day. Fractions
            // remain daily and never cross the reset as a hidden extra turn.
            next.sharing_day_start_ms = snapshot_day;
            next.sharing_day_earned = 0;
            next.sharing_carry_ms = 0;
        }
        next.sequence = claims.sequence;
        next.at_ms = claims.end_ms;
        Ok(RechargeProjection {
            previous,
            expired_turns,
            rested_turns,
            sharing_turns,
            next,
            rewards_issued: false,
            global_consensus: false,
        })
    }
}

fn timestamp(at_ms: u64) -> Result<()> {
    ensure!(
        at_ms <= MAX_VALUE - 4 * DAY_MS,
        "Recharge timestamp exceeds representation bounds"
    );
    Ok(())
}
fn window_start(policy: &PolicyClaims, at_ms: u64) -> u64 {
    let duration = u64::from(policy.expiry_days) * DAY_MS;
    at_ms / duration * duration
}
fn accrue(carry: u64, elapsed: u64, denominator: u64, capacity: u64) -> Result<(u64, u64)> {
    let total = carry
        .checked_add(elapsed)
        .context("Recharge fractional time overflow")?;
    let amount = (total / denominator).min(capacity);
    let carry_out = if amount == capacity {
        0
    } else {
        total % denominator
    };
    Ok((amount, carry_out))
}
