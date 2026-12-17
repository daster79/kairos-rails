//! Opt-in versioned three-pool attribution. No implicit legacy migration/rates.
use super::*;
use crate::peer_time_policy::{
    rested_claim::{EnrollmentClaims, RechargeClaims, SignedEnrollment, SignedRecharge},
    SignedPolicy as SignedRestedPolicy, VerifiedPolicy as VerifiedRestedPolicy,
};

const MAX_MIXED_BYTES: usize = 32 * 1024;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MixedPin {
    pub policy_id: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pool {
    Rested,
    Charis,
    Earned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MixedEarningEvidence {
    VerifiedRequestedDelivery,
    RecordedCitedSearchCpu,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolAmounts {
    pub rested: u64,
    pub charis: u64,
    pub earned: u64,
}
impl PoolAmounts {
    fn total(self) -> Result<u64> {
        self.rested
            .checked_add(self.charis)
            .and_then(|n| n.checked_add(self.earned))
            .filter(|n| *n <= MAX_VALUE)
            .context("Mixed pool total exceeds representation bound")
    }
    fn get(self, pool: Pool) -> u64 {
        match pool {
            Pool::Rested => self.rested,
            Pool::Charis => self.charis,
            Pool::Earned => self.earned,
        }
    }
    fn get_mut(&mut self, pool: Pool) -> &mut u64 {
        match pool {
            Pool::Rested => &mut self.rested,
            Pool::Charis => &mut self.charis,
            Pool::Earned => &mut self.earned,
        }
    }
    fn add(&mut self, pool: Pool, amount: u64) -> Result<()> {
        let next = self
            .get(pool)
            .checked_add(amount)
            .context("Mixed pool credit overflow")?;
        *self.get_mut(pool) = next;
        self.total()?;
        Ok(())
    }
    fn subtract(self, other: Self) -> Result<Self> {
        Ok(Self {
            rested: self
                .rested
                .checked_sub(other.rested)
                .context("Mixed rested subtraction differs")?,
            charis: self
                .charis
                .checked_sub(other.charis)
                .context("Mixed Charis subtraction differs")?,
            earned: self
                .earned
                .checked_sub(other.earned)
                .context("Mixed earned subtraction differs")?,
        })
    }
    fn allocated(self, mut amount: u64, order: &[Pool; 3]) -> Result<Self> {
        ensure!(
            amount <= self.total()?,
            "Insufficient mixed pool balance for original hold"
        );
        let mut result = Self::default();
        for pool in order {
            let selected = amount.min(self.get(*pool));
            *result.get_mut(*pool) = selected;
            amount -= selected;
        }
        ensure!(
            amount == 0,
            "Selected mixed spend order did not allocate complete hold"
        );
        Ok(result)
    }
}

/// All rates/caps and the exact source order are explicit selected policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MixedPolicyClaims {
    pub version: u8,
    pub room: String,
    pub issuer: PublicKey,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub rested_policy: SignedRestedPolicy,
    pub earning_rates: Digest,
    pub service_policy: Digest,
    pub earning_evidence: MixedEarningEvidence,
    pub charis_eligibility_policy: Digest,
    pub charis_allowance: u64,
    pub spend_order: [Pool; 3],
}
impl MixedPolicyClaims {
    fn validate(&self) -> Result<()> {
        ensure!(
            matches!(
                (self.version, self.earning_evidence),
                (1, MixedEarningEvidence::VerifiedRequestedDelivery)
                    | (2, MixedEarningEvidence::RecordedCitedSearchCpu)
            ) && crate::valid_id(&self.room)
                && self.charis_allowance <= MAX_VALUE,
            "Unsupported mixed account policy or quantities"
        );
        self.rested_policy.canonical_bytes()?;
        ensure!(
            self.rested_policy.claims.room == self.room
                && self.rested_policy.claims.issuer == self.issuer,
            "Mixed rested policy room or issuer differs"
        );
        ensure!(
            self.spend_order.iter().copied().collect::<BTreeSet<_>>()
                == BTreeSet::from([Pool::Rested, Pool::Charis, Pool::Earned]),
            "Mixed spend order must name all three pools exactly once"
        );
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_MIXED_BYTES,
            "Mixed policy exceeds bounded envelope"
        );
        Ok(())
    }
    pub fn id(&self) -> Result<Digest> {
        self.validate()?;
        Ok(Digest::hash(mixed_bytes(
            if self.version == 1 {
                b"kairos-three-pool-policy-id-v1\0"
            } else {
                b"kairos-three-pool-policy-id-v2\0"
            },
            self,
        )?))
    }
}
fn mixed_bytes<T: Serialize>(domain: &[u8], value: &T) -> Result<Vec<u8>> {
    let mut bytes = domain.to_vec();
    bytes.extend(serde_json::to_vec(value)?);
    ensure!(
        bytes.len() <= MAX_MIXED_BYTES,
        "Mixed statement exceeds bounded envelope"
    );
    Ok(bytes)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMixedPolicy {
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub claims: MixedPolicyClaims,
    pub signature: Signature,
}
#[derive(Clone)]
pub struct VerifiedMixedPolicy {
    envelope: SignedMixedPolicy,
    id: Digest,
    rested: VerifiedRestedPolicy,
}
impl VerifiedMixedPolicy {
    pub fn id(&self) -> &Digest {
        &self.id
    }
    pub fn claims(&self) -> &MixedPolicyClaims {
        &self.envelope.claims
    }
}
impl SignedMixedPolicy {
    pub fn issue(claims: MixedPolicyClaims, issuer: &SigningKey) -> Result<Self> {
        claims.validate()?;
        ensure!(
            claims.issuer == PublicKey::from_signing_key(issuer),
            "Mixed policy signing key differs"
        );
        let signature: EcdsaSignature = issuer.sign(&mixed_bytes(
            if claims.version == 1 {
                b"kairos-three-pool-policy-signature-v1\0"
            } else {
                b"kairos-three-pool-policy-signature-v2\0"
            },
            &claims,
        )?);
        let value = Self {
            claims,
            signature: Signature::parse(
                URL_SAFE_NO_PAD.encode(signature.normalize_s().to_bytes()),
            )?,
        };
        value.canonical_bytes()?;
        Ok(value)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_MIXED_BYTES,
            "Mixed signed policy exceeds bound"
        );
        Ok(bytes)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_MIXED_BYTES && bytes.first() == Some(&b'{'),
            "Mixed policy requires bounded canonical object"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical mixed policy"
        );
        Ok(value)
    }
    pub fn verify(&self, scope: &Scope) -> Result<VerifiedMixedPolicy> {
        self.canonical_bytes()?;
        scope.validate()?;
        let id = self.claims.id()?;
        ensure!(
            scope.policy.mixed.as_ref().map(|p| &p.policy_id) == Some(&id)
                && scope.policy.rested.is_none()
                && scope
                    .policy
                    .earning
                    .as_ref()
                    .map(crate::peer_chronos::Rates::id)
                    .transpose()?
                    == Some(self.claims.earning_rates.clone())
                && scope.policy.service.as_ref().map(|p| &p.policy_id)
                    == Some(&self.claims.service_policy)
                && scope
                    .policy
                    .charis_approval
                    .as_ref()
                    .map(|p| &p.eligibility_policy)
                    == Some(&self.claims.charis_eligibility_policy)
                && scope.policy.charis_allowance == self.claims.charis_allowance
                && scope.room == self.claims.room
                && scope.issuer == self.claims.issuer
                && scope.policy.window_days == self.claims.rested_policy.claims.expiry_days,
            "Mixed policy differs from original independently selected account pins"
        );
        let weights = &scope
            .policy
            .earning
            .as_ref()
            .context("Mixed earning rates absent")?
            .weights;
        match self.claims.earning_evidence {
            MixedEarningEvidence::VerifiedRequestedDelivery => ensure!(
                weights.served_bytes > 0
                    && weights.sharing_ms == 0
                    && weights.cpu_ms == 0
                    && weights.ram_mib_ms == 0
                    && weights.storage_mib_ms == 0,
                "Mixed version one earns only independently verified requested delivery bytes"
            ),
            MixedEarningEvidence::RecordedCitedSearchCpu => ensure!(
                weights.sharing_ms > 0
                    && weights.cpu_ms > 0
                    && weights.served_bytes == 0
                    && weights.ram_mib_ms == 0
                    && weights.storage_mib_ms == 0,
                "Mixed version two earns only explicitly selected recorded CPU/sharing quantities"
            ),
        }
        ensure!(
            self.claims.charis_allowance <= self.claims.rested_policy.claims.wallet_cap,
            "Selected Charis allowance exceeds mixed wallet ceiling"
        );
        let signature =
            EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(self.signature.as_str())?)?;
        VerifyingKey::from_sec1_bytes(&hex::decode(scope.issuer.as_str())?)?.verify(
            &mixed_bytes(
                if self.claims.version == 1 {
                    b"kairos-three-pool-policy-signature-v1\0"
                } else {
                    b"kairos-three-pool-policy-signature-v2\0"
                },
                &self.claims,
            )?,
            &signature,
        )?;
        let rested = self.claims.rested_policy.verify(
            &scope.room,
            &scope.issuer,
            &self.claims.rested_policy.claims.id()?,
        )?;
        Ok(VerifiedMixedPolicy {
            envelope: self.clone(),
            id,
            rested,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MixedEnrollment {
    pub version: u8,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub policy: SignedMixedPolicy,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub rested_enrollment: SignedEnrollment,
}
impl MixedEnrollment {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        ensure!(self.version == 1, "Unsupported mixed enrollment version");
        self.policy.canonical_bytes()?;
        self.rested_enrollment.canonical_bytes()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_MIXED_BYTES,
            "Mixed enrollment exceeds bound"
        );
        Ok(bytes)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_MIXED_BYTES && bytes.first() == Some(&b'{'),
            "Mixed enrollment requires bounded canonical object"
        );
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.canonical_bytes()? == bytes,
            "Noncanonical mixed enrollment"
        );
        Ok(value)
    }
    fn id(&self) -> Result<Digest> {
        let mut bytes = b"kairos-three-pool-enrollment-v1\0".to_vec();
        bytes.extend(self.canonical_bytes()?);
        Ok(Digest::hash(bytes))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum MixedOutcome {
    Enrolled { welcome: u64 },
    Recharged { statement: Digest, amount: u64 },
    Duplicate,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MixedStatus {
    pub version: u8,
    pub policy: Digest,
    pub account: Digest,
    pub available: PoolAmounts,
    pub held: PoolAmounts,
    pub wallet_cap: u64,
    pub rested_bank_cap: u64,
    pub rested_sequence: u64,
    pub rested_boundary_ms: u64,
    pub rested_fractional_ms: u64,
    pub earned_fractional_resource_time: u64,
    pub execution_permission: bool,
    pub global_consensus: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MixedReservationAudit {
    pub version: u8,
    pub policy: Digest,
    pub reservation: Digest,
    pub original_window_start_ms: u64,
    pub held: PoolAmounts,
    pub charged: PoolAmounts,
    pub refunded: PoolAmounts,
    pub expired: PoolAmounts,
    /// Accounting closure only; it is never permission to execute or a claim
    /// that an original worker was cleaned up.
    pub settled: bool,
    pub terminal_status: &'static str,
    /// These flags retain the original uncertain-close execution block. False
    /// flags do not authorize dispatch or establish actual worker cleanup.
    pub execution_unresolved: bool,
    pub admission_blocked_until_cleanup: bool,
    pub execution_permission: bool,
}
#[derive(Clone)]
struct MixedPoolSettlement {
    charged: PoolAmounts,
    refunded: PoolAmounts,
    expired: PoolAmounts,
}
#[derive(Clone)]
pub(super) struct MixedReplay {
    policy: VerifiedMixedPolicy,
    enrollment: Digest,
    sequence: u64,
    last_boundary_ms: u64,
    carry_ms: u64,
    last_statement: Option<Digest>,
    available: PoolAmounts,
    audits: BTreeMap<Digest, MixedPoolSettlement>,
}
impl MixedReplay {
    pub(super) fn expire(&mut self) {
        self.available = PoolAmounts::default();
        self.carry_ms = 0;
    }
}

impl Replay {
    pub(super) fn selected_mixed_earning_evidence(&self) -> Option<MixedEarningEvidence> {
        self.mixed
            .as_ref()
            .map(|mixed| mixed.policy.claims().earning_evidence)
    }
    fn mixed_hold_at(&self, window: u64) -> Result<PoolAmounts> {
        let Some(job) = &self.active_service else {
            return Ok(PoolAmounts::default());
        };
        let reserve = self
            .service_jobs
            .get(job)
            .context("Active mixed service reservation absent")?;
        if reserve.quote.claims.window_start_ms != window {
            return Ok(PoolAmounts::default());
        }
        reserve
            .mixed_hold
            .context("Active reservation lacks original mixed pool allocation")
    }
    pub(super) fn mixed_invariant(&self, scope: &Scope) -> Result<()> {
        if scope.policy.mixed.is_none() {
            ensure!(self.mixed.is_none(), "Unselected mixed pool state");
            return Ok(());
        }
        let Some(state) = &self.mixed else {
            ensure!(
                self.balance == 0 && self.active_service.is_none(),
                "Mixed account must enroll before using any pool"
            );
            return Ok(());
        };
        let held = self.mixed_hold_at(self.window)?;
        ensure!(
            state.available.total()? == self.balance
                && held.total()? == self.service_hold(self.window)?,
            "Mixed source totals differ from original aggregate accounting"
        );
        let policy = state.policy.rested.claims();
        ensure!(
            state.carry_ms < policy.rested_ms_per_turn,
            "Mixed rested fraction exceeds denominator"
        );
        ensure!(
            self.balance
                .checked_add(held.total()?)
                .context("Mixed wallet overflow")?
                <= policy.wallet_cap
                && state
                    .available
                    .rested
                    .checked_add(held.rested)
                    .context("Mixed rested bank overflow")?
                    <= policy.rested_bank_cap,
            "Available plus held mixed pools exceed original wallet or rested ceiling"
        );
        Ok(())
    }
    pub(super) fn mixed_credit(&mut self, scope: &Scope, pool: Pool, amount: u64) -> Result<()> {
        if scope.policy.mixed.is_some() {
            self.mixed
                .as_mut()
                .context("Mixed account has no original enrollment")?
                .available
                .add(pool, amount)?;
        }
        self.credit(amount)?;
        self.mixed_invariant(scope)
    }
    pub(super) fn mixed_reserve(
        &mut self,
        scope: &Scope,
        amount: u64,
    ) -> Result<Option<PoolAmounts>> {
        if scope.policy.mixed.is_none() {
            return Ok(None);
        }
        let state = self
            .mixed
            .as_mut()
            .context("Mixed account has no original enrollment")?;
        let held = state
            .available
            .allocated(amount, &state.policy.claims().spend_order)?;
        state.available = state.available.subtract(held)?;
        Ok(Some(held))
    }
    pub(super) fn mixed_settle(
        &mut self,
        scope: &Scope,
        reserve: &ServiceReservation,
        charged: u64,
        refunded: u64,
        expired: u64,
        current: bool,
    ) -> Result<()> {
        if scope.policy.mixed.is_none() {
            ensure!(
                reserve.mixed_hold.is_none(),
                "Legacy reservation has unselected pool allocation"
            );
            return Ok(());
        }
        let state = self
            .mixed
            .as_mut()
            .context("Mixed account has no original enrollment")?;
        let held = reserve
            .mixed_hold
            .context("Original mixed hold allocation absent")?;
        ensure!(
            held.total()? == reserve.quote.claims.maximum_turns,
            "Mixed hold differs from original quote maximum"
        );
        let spent = held.allocated(charged, &state.policy.claims().spend_order)?;
        let unused = held.subtract(spent)?;
        let returned = if current {
            unused
        } else {
            PoolAmounts::default()
        };
        let elapsed = if current {
            PoolAmounts::default()
        } else {
            unused
        };
        ensure!(
            returned.total()? == refunded && elapsed.total()? == expired,
            "Mixed refund/expiry differs from original terminal conservation"
        );
        for pool in [Pool::Rested, Pool::Charis, Pool::Earned] {
            state.available.add(pool, returned.get(pool))?;
        }
        let audit = MixedPoolSettlement {
            charged: spent,
            refunded: returned,
            expired: elapsed,
        };
        ensure!(
            state
                .audits
                .insert(reserve.reservation.clone(), audit)
                .is_none(),
            "Mixed terminal attribution was already retained"
        );
        Ok(())
    }
    pub(super) fn mixed_before_other_entry(&mut self, scope: &Scope, at_ms: u64) -> Result<()> {
        if scope.policy.mixed.is_none() || self.mixed.is_none() {
            return Ok(());
        }
        let held = self.mixed_hold_at(self.window)?;
        let state = self.mixed.as_ref().unwrap();
        let policy = state.policy.rested.claims();
        let rested_used = state
            .available
            .rested
            .checked_add(held.rested)
            .context("Mixed rested overflow")?;
        let wallet_used = self
            .balance
            .checked_add(held.total()?)
            .context("Mixed wallet overflow")?;
        let remaining_turns = policy
            .rested_bank_cap
            .saturating_sub(rested_used)
            .min(policy.wallet_cap.saturating_sub(wallet_used));
        let ms_per_turn = policy.rested_ms_per_turn;
        let state = self.mixed.as_mut().unwrap();
        if remaining_turns == 0 {
            state.last_boundary_ms = state.last_boundary_ms.max(at_ms);
            state.carry_ms = 0;
        } else {
            let max_accrual_ms = remaining_turns.saturating_mul(ms_per_turn);
            let max_elapsed_ms = max_accrual_ms.saturating_sub(state.carry_ms);
            let floor_boundary = at_ms.saturating_sub(max_elapsed_ms);
            state.last_boundary_ms = state.last_boundary_ms.max(floor_boundary);
        }
        Ok(())
    }
    pub(super) fn apply_mixed_enrollment(
        &mut self,
        scope: &Scope,
        enrollment: &MixedEnrollment,
        previous: &Digest,
        at_ms: u64,
    ) -> Result<()> {
        enrollment.canonical_bytes()?;
        let policy = enrollment.policy.verify(scope)?;
        ensure!(
            self.mixed.is_none()
                && self.balance == 0
                && !self.charis
                && self.jobs.is_empty()
                && self.active_service.is_none(),
            "Mixed enrollment requires original empty pools/history"
        );
        let grant = &enrollment.rested_enrollment;
        let rested = grant.verify(&scope.room, &scope.issuer, policy.rested.id())?;
        ensure!(
            grant.policy == policy.claims().rested_policy
                && grant.claims.account == scope.id()?
                && grant.claims.member == scope.member
                && grant.claims.previous == *previous
                && grant.claims.at_ms == at_ms,
            "Mixed enrollment differs from full selected policy, account, member, prefix or time"
        );
        let welcome = rested.claims().beginner_welcome_turns.unwrap_or(0);
        self.mixed = Some(MixedReplay {
            policy,
            enrollment: enrollment.id()?,
            sequence: 0,
            last_boundary_ms: at_ms,
            carry_ms: 0,
            last_statement: None,
            available: PoolAmounts::default(),
            audits: BTreeMap::new(),
        });
        self.mixed_credit(scope, Pool::Rested, welcome)
    }
    pub(super) fn apply_mixed_recharge(
        &mut self,
        scope: &Scope,
        grant: &SignedRecharge,
        previous: &Digest,
        at_ms: u64,
    ) -> Result<u64> {
        let state = self
            .mixed
            .as_ref()
            .context("Mixed account has no retained enrollment")?;
        let id = grant.verify(&state.policy.rested)?;
        let claims = &grant.claims;
        ensure!(claims.account==scope.id()? && claims.member==scope.member && claims.previous==*previous
                && claims.sequence==state.sequence.checked_add(1).context("Mixed recharge sequence overflow")?
                && claims.start_ms==state.last_boundary_ms && claims.issued_at_ms==at_ms
                && scope.policy.window_start(claims.end_ms)?==self.window,
                "Mixed recharge differs from exact original account, prefix, sequence, boundary or current window");
        let held = self.mixed_hold_at(self.window)?;
        let policy = state.policy.rested.claims();
        let rested_used = state
            .available
            .rested
            .checked_add(held.rested)
            .context("Mixed rested occupied overflow")?;
        let wallet_used = self
            .balance
            .checked_add(held.total()?)
            .context("Mixed wallet occupied overflow")?;
        let capacity = policy
            .rested_bank_cap
            .checked_sub(rested_used)
            .context("Mixed rested cap exceeded")?
            .min(
                policy
                    .wallet_cap
                    .checked_sub(wallet_used)
                    .context("Mixed wallet cap exceeded")?,
            );
        let elapsed = claims
            .end_ms
            .checked_sub(claims.start_ms.max(self.window))
            .context("Mixed recharge elapsed regressed")?;
        let total = state
            .carry_ms
            .checked_add(elapsed)
            .context("Mixed fractional rested time overflow")?;
        let amount = (total / policy.rested_ms_per_turn).min(capacity);
        let carry = if amount == capacity {
            0
        } else {
            total % policy.rested_ms_per_turn
        };
        self.mixed_credit(scope, Pool::Rested, amount)?;
        let state = self.mixed.as_mut().unwrap();
        state.sequence = claims.sequence;
        state.last_boundary_ms = claims.end_ms;
        state.carry_ms = carry;
        state.last_statement = Some(id);
        Ok(amount)
    }
}

pub(super) fn retained_enrollment<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<MixedEnrollment>, D::Error> {
    let value: MixedEnrollment = crate::peer_chronos::object(deserializer)?;
    MixedEnrollment::parse_canonical(&value.canonical_bytes().map_err(de::Error::custom)?)
        .map(Box::new)
        .map_err(de::Error::custom)
}

impl Ledger {
    pub(super) fn issue_mixed_enrollment(
        &self,
        policy: &VerifiedMixedPolicy,
        issuer: &SigningKey,
        at_ms: u64,
    ) -> Result<MixedEnrollment> {
        self.guarded_ordinary_read(|| {
            ensure!(
                self.witness.is_some(),
                "Mixed account requires original selected witness"
            );
            self.replay.available(&self.record.scope, at_ms)?;
            let policy = policy.envelope.verify(&self.record.scope)?;
            ensure!(
                self.replay.mixed.is_none(),
                "Mixed account already enrolled"
            );
            let grant = SignedEnrollment::issue(
                EnrollmentClaims {
                    version: policy.rested.claims().version,
                    policy: policy.rested.id().clone(),
                    account: self.record.scope.id()?,
                    member: self.member().clone(),
                    previous: self
                        .replay
                        .logical_revision
                        .clone()
                        .context("Actual account prefix absent")?,
                    at_ms,
                },
                &policy.rested,
                issuer,
            )?;
            let value = MixedEnrollment {
                version: 1,
                policy: policy.envelope,
                rested_enrollment: grant,
            };
            let mut check = self.replay.clone();
            check.apply(
                &self.record.scope,
                self.service_policy.as_ref(),
                &Entry::MixedEnrollment {
                    at_ms,
                    enrollment: Box::new(value.clone()),
                },
            )?;
            Ok(value)
        })
    }
    pub(super) fn accept_mixed_enrollment(
        &mut self,
        enrollment: &MixedEnrollment,
        at_ms: u64,
    ) -> Result<MixedOutcome> {
        self.guarded_ordinary_mutation(|ledger| {
            ensure!(
                ledger.witness.is_some(),
                "Mixed account requires original selected witness"
            );
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            enrollment.policy.verify(&ledger.record.scope)?;
            if let Some(state) = &ledger.replay.mixed {
                ensure!(
                    state.enrollment == enrollment.id()?,
                    "Different enrollment cannot replace original mixed history"
                );
                return Ok(MixedOutcome::Duplicate);
            }
            ledger.append(Entry::MixedEnrollment {
                at_ms,
                enrollment: Box::new(enrollment.clone()),
            })?;
            Ok(MixedOutcome::Enrolled {
                welcome: ledger
                    .replay
                    .mixed
                    .as_ref()
                    .unwrap()
                    .policy
                    .rested
                    .claims()
                    .beginner_welcome_turns
                    .unwrap_or(0),
            })
        })
    }
    pub(super) fn issue_mixed_recharge(
        &self,
        issuer: &SigningKey,
        end_ms: u64,
        issued_at_ms: u64,
    ) -> Result<SignedRecharge> {
        self.guarded_ordinary_read(|| {
            ensure!(
                self.witness.is_some(),
                "Mixed account requires original selected witness"
            );
            self.replay.available(&self.record.scope, issued_at_ms)?;
            let state = self
                .replay
                .mixed
                .as_ref()
                .context("Mixed account has no original enrollment")?;
            let grant = SignedRecharge::issue(
                RechargeClaims {
                    version: state.policy.rested.claims().version,
                    policy: state.policy.rested.id().clone(),
                    account: self.record.scope.id()?,
                    member: self.member().clone(),
                    previous: self
                        .replay
                        .logical_revision
                        .clone()
                        .context("Actual account prefix absent")?,
                    sequence: state
                        .sequence
                        .checked_add(1)
                        .context("Mixed recharge sequence overflow")?,
                    start_ms: state.last_boundary_ms,
                    end_ms,
                    issued_at_ms,
                },
                &state.policy.rested,
                issuer,
            )?;
            let mut check = self.replay.clone();
            check.apply(
                &self.record.scope,
                self.service_policy.as_ref(),
                &Entry::MixedRecharge {
                    at_ms: issued_at_ms,
                    grant: Box::new(grant.clone()),
                },
            )?;
            Ok(grant)
        })
    }
    pub(super) fn accept_mixed_recharge(
        &mut self,
        grant: &SignedRecharge,
        at_ms: u64,
    ) -> Result<MixedOutcome> {
        self.guarded_ordinary_mutation(|ledger| {
            ensure!(
                ledger.witness.is_some(),
                "Mixed account requires original selected witness"
            );
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            let state = ledger
                .replay
                .mixed
                .as_ref()
                .context("Mixed account has no original enrollment")?;
            let id = grant.verify(&state.policy.rested)?;
            ensure!(
                grant.claims.account == ledger.record.scope.id()?
                    && grant.claims.member == *ledger.member(),
                "Mixed recharge differs from actual selected account/member"
            );
            if state.last_statement.as_ref() == Some(&id) {
                return Ok(MixedOutcome::Duplicate);
            }
            let before = ledger.replay.available(&ledger.record.scope, at_ms)?;
            ledger.append(Entry::MixedRecharge {
                at_ms,
                grant: Box::new(grant.clone()),
            })?;
            Ok(MixedOutcome::Recharged {
                statement: id,
                amount: ledger
                    .replay
                    .balance
                    .checked_sub(before)
                    .context("Mixed credited amount underflow")?,
            })
        })
    }
    pub(super) fn mixed_status(&self, at_ms: u64) -> Result<MixedStatus> {
        self.guarded_ordinary_read(|| {
            ensure!(
                self.witness.is_some(),
                "Mixed account requires original selected witness"
            );
            self.replay.available(&self.record.scope, at_ms)?;
            self.replay.mixed_invariant(&self.record.scope)?;
            let state = self
                .replay
                .mixed
                .as_ref()
                .context("Mixed account has no original enrollment")?;
            let current = self.policy().window_start(at_ms)? == self.replay.window;
            Ok(MixedStatus {
                version: 1,
                policy: state.policy.id().clone(),
                account: self.record.scope.id()?,
                available: if current {
                    state.available
                } else {
                    PoolAmounts::default()
                },
                held: self
                    .replay
                    .mixed_hold_at(self.policy().window_start(at_ms)?)?,
                wallet_cap: state.policy.rested.claims().wallet_cap,
                rested_bank_cap: state.policy.rested.claims().rested_bank_cap,
                rested_sequence: state.sequence,
                rested_boundary_ms: state.last_boundary_ms,
                rested_fractional_ms: if current { state.carry_ms } else { 0 },
                earned_fractional_resource_time: if current {
                    self.replay.chronos.carry_resource_time
                } else {
                    0
                },
                execution_permission: false,
                global_consensus: false,
            })
        })
    }
    pub(super) fn mixed_reservation_audit(
        &self,
        job: &Digest,
    ) -> Result<Option<MixedReservationAudit>> {
        self.guarded_ordinary_read(|| {
            ensure!(
                self.witness.is_some(),
                "Mixed account requires original selected witness"
            );
            let state = self
                .replay
                .mixed
                .as_ref()
                .context("Mixed account has no original enrollment")?;
            let Some(reserve) = self.replay.service_jobs.get(job) else {
                return Ok(None);
            };
            let settled = state.audits.get(&reserve.reservation);
            ensure!(
                settled.is_some() == reserve.terminal.is_some(),
                "Mixed pool attribution differs from original retained terminal"
            );
            let uncertain = reserve
                .terminal
                .as_ref()
                .and_then(ServiceTerminal::uncertain);
            Ok(Some(MixedReservationAudit {
                version: 1,
                policy: state.policy.id().clone(),
                reservation: reserve.reservation.clone(),
                original_window_start_ms: reserve.quote.claims.window_start_ms,
                held: reserve
                    .mixed_hold
                    .context("Original mixed hold allocation absent")?,
                charged: settled.map(|audit| audit.charged).unwrap_or_default(),
                refunded: settled.map(|audit| audit.refunded).unwrap_or_default(),
                expired: settled.map(|audit| audit.expired).unwrap_or_default(),
                settled: settled.is_some(),
                terminal_status: match &reserve.terminal {
                    Some(ServiceTerminal::Normal(_)) => "durable_normal_settlement",
                    Some(ServiceTerminal::Uncertain(_)) => {
                        "durable_uncertain_close_execution_unresolved"
                    }
                    None => "durable_unresolved_hold",
                },
                execution_unresolved: uncertain
                    .is_some_and(|terminal| terminal.audit.execution_unresolved),
                admission_blocked_until_cleanup: uncertain
                    .is_some_and(|terminal| terminal.audit.admission_blocked_until_cleanup),
                execution_permission: false,
            }))
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        peer_chronos::{Rates, ResourceTime},
        peer_remote_work::WorkScope,
        peer_service_job::{JobBinding, ServiceInterval, SettlementClaims},
        peer_service_time::{FairUse, OutcomeRules, RamBasis, ServicePolicyClaims, ServiceTariff},
        peer_time_policy::{ClassLimit, PolicyClaims, RequestClass, SignedPolicy},
    };

    fn elapsed(micros: u64) -> ServiceResourceTime {
        ServiceResourceTime {
            elapsed_micros: micros,
            cpu_micros: 0,
            ram_mib_micros: 0,
            transferred_bytes: 0,
        }
    }

    #[test]
    fn mixed_cap_minus_one_long_idle_spend_cannot_burst_beyond_rested_cap() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = fs::canonicalize(temp.path())?;
        let issuer = SigningKey::from_slice(&[0xC4; 32])?;
        let member = SigningKey::from_slice(&[0xC5; 32])?;
        let executor = SigningKey::from_slice(&[0xC6; 32])?;
        let room = "mixed_burst_bypass_regression".to_owned();

        let rates = Rates {
            version: 1,
            weights: ResourceTime {
                sharing_ms: 0,
                cpu_ms: 0,
                ram_mib_ms: 0,
                storage_mib_ms: 0,
                served_bytes: 1,
            },
            max_resources: ResourceTime {
                sharing_ms: 100_000,
                cpu_ms: 0,
                ram_mib_ms: 0,
                storage_mib_ms: 0,
                served_bytes: 100_000,
            },
            resource_time_per_turn: 1000,
            max_credit_per_receipt: 10,
            max_credit_per_window: 100,
        };
        let service_signed = SignedServicePolicy::issue(
            ServicePolicyClaims {
                version: 1,
                room: room.clone(),
                issuer: PublicKey::from_signing_key(&issuer),
                tariffs: vec![ServiceTariff {
                    kind: ServiceKind::CitedSearch,
                    weights: elapsed(1),
                    weighted_resource_time_per_turn: 1000,
                    max_resources: elapsed(8000),
                    max_turns_per_job: 8,
                    ram_basis: RamBasis::ReservedAddressSpaceDuration,
                    outcomes: OutcomeRules {
                        completed: ChargeBasis::AttestedResourceTime,
                        not_started: ChargeBasis::NoCharge,
                        canceled_reaped: ChargeBasis::NoCharge,
                        failed_reaped: ChargeBasis::AttestedResourceTime,
                        uncertain_closed: ChargeBasis::ReservationCeiling,
                    },
                }],
                fairness: FairUse {
                    max_concurrent_jobs: 1,
                    max_jobs_per_window: 100,
                    max_turns_per_window: 1000,
                    max_consumed_resources: elapsed(1_000_000),
                    max_reservation_lifetime_ms: 1000,
                    max_settlement_delay_ms: 60_000,
                },
            },
            &issuer,
        )?;
        let service = service_signed.verify(
            &room,
            &service_signed.claims.issuer,
            &service_signed.claims.id()?,
        )?;
        let rested_signed = SignedPolicy::issue(
            PolicyClaims {
                version: 1,
                room: room.clone(),
                issuer: PublicKey::from_signing_key(&issuer),
                rested_ms_per_turn: 100,
                rested_bank_cap: 4,
                sharing_ms_per_turn: 100,
                sharing_turns_per_day: 20,
                wallet_cap: 12,
                expiry_days: 3,
                beginner_welcome_turns: None,
                classes: vec![ClassLimit {
                    class: RequestClass::Lookup,
                    turns: 1,
                    max_input_bytes: 1024,
                    max_output_bytes: 1024,
                    max_wall_ms: 1000,
                }],
            },
            &issuer,
        )?;
        let charis_policy = Digest::hash("mixed-burst-charis-policy");
        let mixed_signed = SignedMixedPolicy::issue(
            MixedPolicyClaims {
                version: 1,
                room: room.clone(),
                issuer: PublicKey::from_signing_key(&issuer),
                rested_policy: rested_signed,
                earning_rates: rates.id()?,
                service_policy: service.id().clone(),
                earning_evidence: MixedEarningEvidence::VerifiedRequestedDelivery,
                charis_eligibility_policy: charis_policy.clone(),
                charis_allowance: 3,
                spend_order: [Pool::Rested, Pool::Charis, Pool::Earned],
            },
            &issuer,
        )?;
        let mut policy = Policy::new(3, 3)?;
        policy.earning = Some(rates);
        policy.charis_approval = Some(CharisApproval {
            eligibility_policy: charis_policy,
        });
        policy.service = Some(ServicePin {
            policy_id: service.id().clone(),
        });
        policy.mixed = Some(MixedPin {
            policy_id: mixed_signed.claims.id()?,
        });
        let scope = Scope {
            room,
            member: PublicKey::from_signing_key(&member),
            issuer: PublicKey::from_signing_key(&issuer),
            policy,
        };
        let mixed_policy = mixed_signed.verify(&scope)?;
        let mut owner = SharedAccountOwner::create(
            &base.join("account"),
            &[0xD2; 32],
            &scope,
            &service,
            &base.join("witness"),
            "mixed-burst-test-passphrase",
        )?;

        let enrollment = owner.issue_mixed_enrollment(&mixed_policy, &issuer, 0)?;
        assert_eq!(
            owner.accept_mixed_enrollment(&enrollment, 0)?,
            MixedOutcome::Enrolled { welcome: 0 }
        );

        // Recharge to cap - 1 = 3 rested turns with 50 ms fractional carry.
        let r1 = owner.issue_mixed_recharge(&issuer, 350, 350)?;
        assert!(matches!(
            owner.accept_mixed_recharge(&r1, 350)?,
            MixedOutcome::Recharged { amount: 3, .. }
        ));
        assert_eq!(owner.mixed_status(350)?.rested_fractional_ms, 50);

        // Idle 9,650 ms (enough for 96 turns), spend all 3 rested turns at t = 10_000..10_010.
        let proposal = ServiceProposal {
            job: JobBinding {
                job: Digest::hash("mixed-burst-job"),
                input: Digest::hash("mixed-burst-input"),
                kind: ServiceKind::CitedSearch,
                genesis: Digest::hash("mixed-burst-genesis"),
                checkpoint: Digest::hash("mixed-burst-checkpoint"),
                epoch: 1,
                approved_release: Digest::hash("mixed-burst-release"),
                requester_work: WorkScope::new(Digest::hash("mixed-burst-req"), 1)?,
                executor: PublicKey::from_signing_key(&executor),
                executor_work: WorkScope::new(Digest::hash("mixed-burst-exec"), 1)?,
                request: None,
            },
            maximum_resources: elapsed(3000),
            expires_at_ms: 11_000,
        };
        let quote = owner.quote_service_reservation(&proposal, 10_000)?;
        assert_eq!(quote.claims.maximum_turns, 3);
        let selected = owner.selection()?;
        let consent = SignedAccountServiceConsent::issue(
            AccountServiceConsentClaims {
                version: 1,
                account_scope: scope.id()?,
                member: scope.member.clone(),
                selected: selected.clone(),
                job: proposal.job.job.clone(),
                consent: ServiceConsent {
                    quote_id: quote.quote_id.clone(),
                    maximum_turns: 3,
                },
                issued_at_ms: 10_000,
                expires_at_ms: 11_000,
            },
            &scope,
            &selected,
            &quote,
            &member,
        )?;
        let reservation = match owner.reserve_member_service(&quote, &consent, 10_000)? {
            ReserveOutcome::Reserved { reservation } => reservation,
            _ => anyhow::bail!("Expected fresh mixed reservation"),
        };
        let context = ServiceContext::new(&scope, &service)?;
        let checked = quote.check(&context, &quote.quote_id, 10_000)?;
        let terminal = TerminalContext::new(&context, &checked, &reservation)?;
        let settlement = SignedSettlement::issue(
            SettlementClaims {
                version: 1,
                account_scope: scope.id()?,
                service_policy: service.id().clone(),
                reservation,
                job_binding: proposal.job.id()?,
                original_window_start_ms: quote.claims.window_start_ms,
                outcome: ServiceOutcome::Completed,
                resources: elapsed(3000),
                interval: Some(ServiceInterval {
                    started_at_ms: 10_000,
                    elapsed_micros: 3000,
                }),
                output: Some(Digest::hash("mixed-burst-output")),
                issued_at_ms: 10_010,
                issuer: scope.issuer.clone(),
            },
            &terminal,
            &issuer,
        )?;
        owner.settle_service(&settlement, 10_010)?;
        assert_eq!(owner.mixed_status(10_010)?.available.rested, 0);

        // Immediate recharge at 10_010 MUST accrue at most 1 turn (cap - 3), never 4!
        let r2 = owner.issue_mixed_recharge(&issuer, 10_010, 10_010)?;
        assert!(matches!(
            owner.accept_mixed_recharge(&r2, 10_010)?,
            MixedOutcome::Recharged { amount: 1, .. }
        ));
        let status = owner.mixed_status(10_010)?;
        assert_eq!(status.available.rested, 1);
        assert_eq!(status.rested_fractional_ms, 0);
        Ok(())
    }
}
