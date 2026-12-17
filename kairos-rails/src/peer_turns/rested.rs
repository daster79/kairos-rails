//! First retained recurring-goodwill account contract: a rested-only bank.
//!
//! This explicit scope admits zero legacy Charis allowance and no earned
//! receipts or manual debit/refund path. Version one starts empty; an explicitly
//! pinned version two policy can fill the SAME bank once during authenticated
//! enrollment with its configured beginner welcome. Existing service reservations and settlements
//! remain the only spending path. Available plus current-window held credit is
//! the bank, so reserving then canceling cannot create refill space. Mixed
//! rested/earned pools require a later attribution contract, not an implicit
//! migration. Time is issuer attested; no local clock produces credit.
use super::*;
use crate::peer_time_policy::{
    rested_claim::{EnrollmentClaims, RechargeClaims, SignedEnrollment, SignedRecharge},
    VerifiedPolicy,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestedPin {
    pub policy_id: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum RestedOutcome {
    Enrolled,
    EnrolledWithWelcome { amount: u64 },
    Credited { statement: Digest, amount: u64 },
    Duplicate,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RestedStatus {
    pub policy: Digest,
    pub account: Digest,
    pub sequence: u64,
    pub last_boundary_ms: u64,
    pub fractional_ms: u64,
    pub available_turns: u64,
    pub current_held_turns: u64,
    pub bank_cap: u64,
    /// Present only after the retained once-only version two enrollment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub beginner_welcome_turns: Option<u64>,
    pub accounting_contract: &'static str,
    pub time_source: &'static str,
    pub global_consensus: bool,
}

#[derive(Clone)]
pub(super) struct RestedReplay {
    policy: VerifiedPolicy,
    enrollment: Digest,
    sequence: u64,
    last_boundary_ms: u64,
    carry_ms: u64,
    last_statement: Option<Digest>,
}
impl RestedReplay {
    pub(super) fn expire(&mut self) {
        self.carry_ms = 0;
    }
}

pub(super) fn validate_configuration(scope: &Scope, policy: &VerifiedPolicy) -> Result<()> {
    ensure!(
        scope.policy.rested.as_ref().map(|pin| &pin.policy_id) == Some(policy.id()),
        "Rested policy differs from independently selected scope pin"
    );
    ensure!(scope.policy.charis_allowance == 0 && scope.policy.earning.is_none() && scope.policy.service.is_some(), "Rested account requires zero legacy Charis allowance, no earning receipts and an explicit service policy");
    ensure!(
        policy.claims().room == scope.room
            && policy.claims().issuer == scope.issuer
            && policy.claims().expiry_days == scope.policy.window_days,
        "Rested room, issuer or expiry differs from account scope"
    );
    Ok(())
}

impl Replay {
    pub(super) fn apply_rested_enrollment(
        &mut self,
        scope: &Scope,
        grant: &SignedEnrollment,
        previous: &Digest,
        at_ms: u64,
    ) -> Result<()> {
        ensure!(self.rested.is_none(), "Rested account was already enrolled");
        let pin = scope
            .policy
            .rested
            .as_ref()
            .context("Account has no independently selected rested pin")?;
        let policy = grant.verify(&scope.room, &scope.issuer, &pin.policy_id)?;
        validate_configuration(scope, &policy)?;
        let claims = &grant.claims;
        ensure!(
            claims.account == scope.id()?
                && claims.member == scope.member
                && &claims.previous == previous
                && claims.at_ms == at_ms,
            "Rested enrollment differs from actual account, member, original prefix or signed time"
        );
        ensure!(
            self.balance == 0
                && self.service_hold(self.window)? == 0
                && self.active_service.is_none(),
            "Rested enrollment requires an empty account and no active hold"
        );
        // The signed full policy and exact original account prefix jointly
        // authorize this configured amount. Enrollment itself is retained once,
        // so expiry/restart cannot manufacture another welcome issuance.
        if let Some(amount) = policy.claims().beginner_welcome_turns {
            self.credit(amount)?;
        }
        self.rested = Some(RestedReplay {
            policy,
            enrollment: grant.id()?,
            sequence: 0,
            last_boundary_ms: at_ms,
            carry_ms: 0,
            last_statement: None,
        });
        Ok(())
    }

    pub(super) fn apply_rested_recharge(
        &mut self,
        scope: &Scope,
        grant: &SignedRecharge,
        previous: &Digest,
        at_ms: u64,
    ) -> Result<u64> {
        let state = self
            .rested
            .as_ref()
            .context("Rested account has no retained signed enrollment")?;
        let statement = grant.verify(&state.policy)?;
        let claims = &grant.claims;
        ensure!(
            claims.account == scope.id()?
                && claims.member == scope.member
                && &claims.previous == previous,
            "Rested claim differs from actual account, member or current prefix"
        );
        ensure!(
            claims.sequence
                == state
                    .sequence
                    .checked_add(1)
                    .context("Rested sequence overflow")?
                && claims.start_ms == state.last_boundary_ms,
            "Rested claim is not the next retained sequence and boundary"
        );
        ensure!(
            claims.issued_at_ms == at_ms
                && scope.policy.window_start(claims.end_ms)? == self.window,
            "Rested signed issuance/end must belong to the current retained expiry window"
        );
        let policy = state.policy.claims();
        let occupied = self
            .balance
            .checked_add(self.service_hold(self.window)?)
            .context("Rested occupied bank overflow")?;
        ensure!(
            occupied <= policy.rested_bank_cap.min(policy.wallet_cap),
            "Rested account exceeds independently pinned bank ceiling"
        );
        let capacity = policy.rested_bank_cap.min(policy.wallet_cap) - occupied;
        let elapsed = claims.end_ms - claims.start_ms.max(self.window);
        let total = state
            .carry_ms
            .checked_add(elapsed)
            .context("Rested exact fractional time overflow")?;
        let amount = (total / policy.rested_ms_per_turn).min(capacity);
        let carry = if amount == capacity {
            0
        } else {
            total % policy.rested_ms_per_turn
        };
        self.credit(amount)?;
        let state = self.rested.as_mut().unwrap();
        state.sequence = claims.sequence;
        state.last_boundary_ms = claims.end_ms;
        state.carry_ms = carry;
        state.last_statement = Some(statement);
        Ok(amount)
    }

    /// Full-bank time cannot be kept as a hidden refill by first spending or
    /// settling and then importing a long-delayed tick, and partially occupied
    /// banks cannot stockpile more pre-entry idle time than their remaining
    /// headroom `(cap - occupied) * rested_ms_per_turn`. This can only discard
    /// excess capped time, never earn from the unsigned acceptance clock.
    pub(super) fn rested_before_other_entry(&mut self, at_ms: u64) -> Result<()> {
        let Some(state) = self.rested.as_ref() else {
            return Ok(());
        };
        let policy = state.policy.claims();
        let cap = policy.rested_bank_cap.min(policy.wallet_cap);
        let ms_per_turn = policy.rested_ms_per_turn;
        let occupied = self
            .balance
            .checked_add(self.service_hold(self.window)?)
            .context("Rested occupied bank overflow")?;
        let remaining_turns = cap.saturating_sub(occupied);
        let state = self.rested.as_mut().unwrap();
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

    pub(super) fn rested_invariant(&self) -> Result<()> {
        if let Some(state) = &self.rested {
            let occupied = self
                .balance
                .checked_add(self.service_hold(self.window)?)
                .context("Rested occupied bank overflow")?;
            ensure!(
                occupied
                    <= state
                        .policy
                        .claims()
                        .rested_bank_cap
                        .min(state.policy.claims().wallet_cap),
                "Available plus held rested bank exceeds its configured ceiling"
            );
        }
        Ok(())
    }
}

impl Ledger {
    pub fn issue_rested_enrollment(
        &self,
        policy: &VerifiedPolicy,
        issuer: &SigningKey,
        at_ms: u64,
    ) -> Result<SignedEnrollment> {
        self.guarded_ordinary_read(|| {
            self.replay.available(&self.record.scope, at_ms)?;
            validate_configuration(&self.record.scope, policy)?;
            ensure!(
                self.replay.rested.is_none(),
                "Rested account already enrolled"
            );
            SignedEnrollment::issue(
                EnrollmentClaims {
                    version: policy.claims().version,
                    policy: policy.id().clone(),
                    account: self.record.scope.id()?,
                    member: self.member().clone(),
                    previous: self
                        .replay
                        .logical_revision
                        .clone()
                        .context("Actual account prefix absent")?,
                    at_ms,
                },
                policy,
                issuer,
            )
        })
    }

    pub fn accept_rested_enrollment(
        &mut self,
        grant: &SignedEnrollment,
        at_ms: u64,
    ) -> Result<RestedOutcome> {
        self.guarded_ordinary_mutation(|ledger| {
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            if let Some(state) = &ledger.replay.rested {
                let id = grant.id()?;
                grant.verify(ledger.room(), ledger.issuer(), state.policy.id())?;
                ensure!(
                    state.enrollment == id,
                    "Different enrollment cannot replace retained rested history"
                );
                return Ok(RestedOutcome::Duplicate);
            }
            ledger.append(Entry::RestedEnrollment {
                at_ms,
                grant: Box::new(grant.clone()),
            })?;
            Ok(
                match ledger
                    .replay
                    .rested
                    .as_ref()
                    .and_then(|state| state.policy.claims().beginner_welcome_turns)
                {
                    Some(amount) => RestedOutcome::EnrolledWithWelcome { amount },
                    None => RestedOutcome::Enrolled,
                },
            )
        })
    }

    /// Select scope, prefix, next sequence and fractional history from the
    /// actual guarded account; the member cannot supply a balance or amount.
    /// Signing does not append or reserve: any mutation makes the claim stale.
    pub fn issue_rested_recharge(
        &self,
        issuer: &SigningKey,
        end_ms: u64,
        issued_at_ms: u64,
    ) -> Result<SignedRecharge> {
        self.guarded_ordinary_read(|| {
            self.replay.available(&self.record.scope, issued_at_ms)?;
            let state = self
                .replay
                .rested
                .as_ref()
                .context("Rested account has no retained enrollment")?;
            let claims = RechargeClaims {
                version: state.policy.claims().version,
                policy: state.policy.id().clone(),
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
                    .context("Rested sequence overflow")?,
                start_ms: state.last_boundary_ms,
                end_ms,
                issued_at_ms,
            };
            let grant = SignedRecharge::issue(claims, &state.policy, issuer)?;
            let mut check = self.replay.clone();
            let window = self.policy().window_start(issued_at_ms)?;
            if window != check.window {
                check.balance = 0;
                check.window = window;
                check.rested.as_mut().unwrap().carry_ms = 0;
            }
            let previous = check.logical_revision.clone().unwrap();
            check.apply_rested_recharge(&self.record.scope, &grant, &previous, issued_at_ms)?;
            Ok(grant)
        })
    }

    pub fn accept_rested_recharge(
        &mut self,
        grant: &SignedRecharge,
        at_ms: u64,
    ) -> Result<RestedOutcome> {
        self.guarded_ordinary_mutation(|ledger| {
            ledger.replay.available(&ledger.record.scope, at_ms)?;
            let state = ledger
                .replay
                .rested
                .as_ref()
                .context("Rested account has no retained enrollment")?;
            let id = grant.verify(&state.policy)?;
            ensure!(
                grant.claims.account == ledger.record.scope.id()?
                    && grant.claims.member == *ledger.member(),
                "Rested claim differs from selected account/member"
            );
            if state.last_statement.as_ref() == Some(&id) {
                return Ok(RestedOutcome::Duplicate);
            }
            let before = ledger.replay.available(&ledger.record.scope, at_ms)?;
            ledger.append(Entry::RestedRecharge {
                at_ms,
                grant: Box::new(grant.clone()),
            })?;
            let amount = ledger
                .replay
                .balance
                .checked_sub(before)
                .context("Rested credited balance underflow")?;
            Ok(RestedOutcome::Credited {
                statement: id,
                amount,
            })
        })
    }

    pub fn rested_status(&self, at_ms: u64) -> Result<RestedStatus> {
        self.guarded_ordinary_read(|| {
            let available = self.replay.available(&self.record.scope, at_ms)?;
            let state = self
                .replay
                .rested
                .as_ref()
                .context("Rested account has no retained enrollment")?;
            let window = self.policy().window_start(at_ms)?;
            Ok(RestedStatus {
                policy: state.policy.id().clone(),
                account: self.record.scope.id()?,
                sequence: state.sequence,
                last_boundary_ms: state.last_boundary_ms,
                fractional_ms: if window == self.replay.window {
                    state.carry_ms
                } else {
                    0
                },
                available_turns: available,
                current_held_turns: self.replay.service_hold(window)?,
                bank_cap: state
                    .policy
                    .claims()
                    .rested_bank_cap
                    .min(state.policy.claims().wallet_cap),
                beginner_welcome_turns: state.policy.claims().beginner_welcome_turns,
                accounting_contract: if state.policy.claims().version == 2 {
                    "rested_only_service_accounts_v2"
                } else {
                    "rested_only_service_accounts_v1"
                },
                time_source: "independently_pinned_issuer_attestation",
                global_consensus: false,
            })
        })
    }
}

pub(super) fn retained_enrollment<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<SignedEnrollment>, D::Error> {
    let value: SignedEnrollment = crate::peer_chronos::object(deserializer)?;
    SignedEnrollment::parse_canonical(&value.canonical_bytes().map_err(de::Error::custom)?)
        .map(Box::new)
        .map_err(de::Error::custom)
}
pub(super) fn retained_recharge<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Box<SignedRecharge>, D::Error> {
    let value: SignedRecharge = crate::peer_chronos::object(deserializer)?;
    SignedRecharge::parse_canonical(&value.canonical_bytes().map_err(de::Error::custom)?)
        .map(Box::new)
        .map_err(de::Error::custom)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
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
    fn cap_minus_one_long_idle_spend_cannot_burst_beyond_cap() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = fs::canonicalize(temp.path())?;
        let issuer = SigningKey::from_slice(&[0xC1; 32])?;
        let member = SigningKey::from_slice(&[0xC2; 32])?;
        let executor = SigningKey::from_slice(&[0xC3; 32])?;
        let room = "rested_burst_bypass_regression".to_owned();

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
        let rested_claims = PolicyClaims {
            version: 1,
            room: room.clone(),
            issuer: PublicKey::from_signing_key(&issuer),
            rested_ms_per_turn: 100,
            rested_bank_cap: 8,
            sharing_ms_per_turn: 100,
            sharing_turns_per_day: 20,
            wallet_cap: 12,
            expiry_days: 4,
            beginner_welcome_turns: None,
            classes: vec![ClassLimit {
                class: RequestClass::Lookup,
                turns: 1,
                max_input_bytes: 1024,
                max_output_bytes: 1024,
                max_wall_ms: 1000,
            }],
        };
        let rested = SignedPolicy::issue(rested_claims.clone(), &issuer)?.verify(
            &room,
            &rested_claims.issuer,
            &rested_claims.id()?,
        )?;
        let mut policy = Policy::new(0, 4)?;
        policy.service = Some(ServicePin {
            policy_id: service.id().clone(),
        });
        policy.rested = Some(RestedPin {
            policy_id: rested.id().clone(),
        });
        let scope = Scope {
            room,
            member: PublicKey::from_signing_key(&member),
            issuer: PublicKey::from_signing_key(&issuer),
            policy,
        };
        let mut ledger = Ledger::create_with_service_policy(
            &base.join("account"),
            &[0xD1; 32],
            &scope,
            &service,
        )?;

        let enroll = ledger.issue_rested_enrollment(&rested, &issuer, 0)?;
        assert_eq!(
            ledger.accept_rested_enrollment(&enroll, 0)?,
            RestedOutcome::Enrolled
        );

        // Helper closure to execute a full 7-turn reserve + completed settlement.
        let run_spend =
            |ledger: &mut Ledger, tag: &str, start_ms: u64, settle_ms: u64| -> Result<()> {
                let proposal = ServiceProposal {
                    job: JobBinding {
                        job: Digest::hash(tag),
                        input: Digest::hash("burst-input"),
                        kind: ServiceKind::CitedSearch,
                        genesis: Digest::hash("burst-genesis"),
                        checkpoint: Digest::hash("burst-checkpoint"),
                        epoch: 1,
                        approved_release: Digest::hash("burst-release"),
                        requester_work: WorkScope::new(Digest::hash("burst-req"), 1)?,
                        executor: PublicKey::from_signing_key(&executor),
                        executor_work: WorkScope::new(Digest::hash("burst-exec"), 1)?,
                        request: None,
                    },
                    maximum_resources: elapsed(7000),
                    expires_at_ms: start_ms + 1000,
                };
                let quote = ledger.quote_service_reservation(&proposal, start_ms)?;
                assert_eq!(quote.claims.maximum_turns, 7);
                let consent = ServiceConsent {
                    quote_id: quote.quote_id.clone(),
                    maximum_turns: 7,
                };
                let reservation = match ledger.reserve_service(&quote, &consent, start_ms)? {
                    ReserveOutcome::Reserved { reservation } => reservation,
                    _ => anyhow::bail!("Expected fresh reservation"),
                };
                let context = ServiceContext::new(&scope, &service)?;
                let checked = quote.check(&context, &quote.quote_id, start_ms)?;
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
                        resources: elapsed(7000),
                        interval: Some(ServiceInterval {
                            started_at_ms: start_ms,
                            elapsed_micros: 7000,
                        }),
                        output: Some(Digest::hash("burst-output")),
                        issued_at_ms: settle_ms,
                        issuer: scope.issuer.clone(),
                    },
                    &terminal,
                    &issuer,
                )?;
                ledger.settle_service(&settlement, settle_ms)?;
                Ok(())
            };

        // 1. Sit at cap - 1 = 7 turns (carry_ms = 0), idle 9,300 ms, spend all 7, then recharge immediately.
        let r1 = ledger.issue_rested_recharge(&issuer, 700, 700)?;
        assert!(matches!(
            ledger.accept_rested_recharge(&r1, 700)?,
            RestedOutcome::Credited { amount: 7, .. }
        ));
        run_spend(&mut ledger, "burst-job-1", 10_000, 10_010)?;
        assert_eq!(ledger.view(10_010)?.balance, 0);
        let r2 = ledger.issue_rested_recharge(&issuer, 10_010, 10_010)?;
        assert!(matches!(
            ledger.accept_rested_recharge(&r2, 10_010)?,
            RestedOutcome::Credited { amount: 1, .. }
        ));
        assert_eq!(ledger.view(10_010)?.balance, 1);
        assert_eq!(ledger.rested_status(10_010)?.fractional_ms, 0);

        // 2. Sit at cap - 1 = 7 turns WITH carry_ms = 99, idle ~9,300 ms, spend all 7, then recharge.
        // Accrual MUST still be strictly capped at 1 turn with 0 leftover carry.
        let r3 = ledger.issue_rested_recharge(&issuer, 10_709, 10_709)?;
        assert!(matches!(
            ledger.accept_rested_recharge(&r3, 10_709)?,
            RestedOutcome::Credited { amount: 6, .. }
        ));
        assert_eq!(ledger.rested_status(10_709)?.fractional_ms, 99);
        run_spend(&mut ledger, "burst-job-2", 20_000, 20_010)?;
        assert_eq!(ledger.view(20_010)?.balance, 0);
        let r4 = ledger.issue_rested_recharge(&issuer, 20_010, 20_010)?;
        assert!(matches!(
            ledger.accept_rested_recharge(&r4, 20_010)?,
            RestedOutcome::Credited { amount: 1, .. }
        ));
        assert_eq!(ledger.view(20_010)?.balance, 1);
        assert_eq!(ledger.rested_status(20_010)?.fractional_ms, 0);

        // 3. Legitimate subsequent recharge after waiting 300 ms accrues 3 full turns cleanly.
        let r5 = ledger.issue_rested_recharge(&issuer, 20_310, 20_310)?;
        assert!(matches!(
            ledger.accept_rested_recharge(&r5, 20_310)?,
            RestedOutcome::Credited { amount: 3, .. }
        ));
        assert_eq!(ledger.view(20_310)?.balance, 4);
        Ok(())
    }
}
