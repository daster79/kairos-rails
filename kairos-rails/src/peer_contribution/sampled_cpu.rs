//! Explicit valuation of a parent's sampled CPU lower bound. This optional SDK
//! path does not infer final CPU accounting or any unobserved RAM/network/disk
//! integral, and requires separate signed usefulness and full-interval approval.
use super::*;

const CPU_ACCEPTANCE_DOMAIN: &[u8] = b"kairos-parent-sampled-cpu-acceptance-v1\0";

/// The issuer explicitly selects how many whole sampled CPU milliseconds were
/// useful. The selected positive interval must cover the entire floor-rounded
/// supervision duration; a whole-job counter cannot be attributed to a shorter
/// interval. Mapping that duration into UTC remains the issuer's decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SampledCpuAcceptanceClaims {
    pub version: u8,
    #[serde(deserialize_with = "object")]
    pub useful: UsefulAcceptanceClaims,
    pub eligible_cpu_ms: u64,
}
impl SampledCpuAcceptanceClaims {
    fn validate_shape(&self) -> Result<()> {
        ensure!(
            self.version == 1,
            "Unsupported sampled CPU acceptance version"
        );
        self.useful.validate_shape()?;
        ensure!(
            (1..=MAX_VALUE).contains(&self.eligible_cpu_ms),
            "Useful sampled CPU must be positive and bounded"
        );
        bounded(self)?;
        Ok(())
    }
    fn check(&self, scope: &Scope, observed: &ObservedWork) -> Result<()> {
        self.check_recorded(
            scope,
            &observed.id()?,
            &observed.accepted_result,
            observed.supervision_elapsed_micros,
            observed.sampled_cpu_lower_bound_micros,
        )
    }
    // Shared arithmetic for recorded signed declarations. This deliberately
    // returns no ObservedWork or current manager/cleanup authority.
    pub(super) fn check_recorded(
        &self,
        scope: &Scope,
        observation_id: &Digest,
        accepted_result: &Digest,
        supervision_elapsed_micros: u64,
        sampled_cpu_lower_bound_micros: Option<u64>,
    ) -> Result<()> {
        self.validate_shape()?;
        self.useful.check_recorded(
            scope,
            observation_id,
            accepted_result,
            supervision_elapsed_micros,
        )?;
        let sampled = sampled_cpu_lower_bound_micros
            .context("No parent-owned sampled CPU lower bound is available")?;
        ensure!(
            self.eligible_cpu_ms <= sampled / 1000,
            "Selected useful CPU exceeds the floor-rounded parent sample"
        );
        ensure!(
            self.useful.eligible_interval.end_ms - self.useful.eligible_interval.start_ms
                == supervision_elapsed_micros / 1000,
            "Whole-job CPU lower bound requires the full floor-rounded supervision interval"
        );
        Ok(())
    }
}

/// Separate explicit CPU-lower-bound contract; existing duration-only acceptance
/// does not acquire CPU eligibility. This signature authenticates an issuer's
/// decision about the parent's observation, not independent remote work proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSampledCpuAcceptance {
    #[serde(deserialize_with = "object")]
    pub claims: SampledCpuAcceptanceClaims,
    pub signature: Signature,
}
impl SignedSampledCpuAcceptance {
    pub fn issue(
        claims: SampledCpuAcceptanceClaims,
        scope: &Scope,
        observed: &ObservedWork,
        issuer: &SigningKey,
    ) -> Result<Self> {
        claims.check(scope, observed)?;
        ensure!(
            scope.issuer == PublicKey::from_signing_key(issuer),
            "Sampled CPU signer differs from selected account issuer"
        );
        let signature: EcdsaSignature = issuer.sign(&cpu_signing_bytes(&claims)?);
        let signature = signature.normalize_s();
        let acceptance = Self {
            claims,
            signature: Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))?,
        };
        acceptance.canonical_bytes()?;
        Ok(acceptance)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate_shape()?;
        bounded(self)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_ACCEPTANCE_BYTES && bytes.first() == Some(&b'{'),
            "Sampled CPU acceptance requires a bounded canonical object"
        );
        let acceptance: Self = serde_json::from_slice(bytes)?;
        ensure!(
            acceptance.canonical_bytes()? == bytes,
            "Noncanonical sampled CPU acceptance bytes"
        );
        Ok(acceptance)
    }
    pub(super) fn verify_selected_signature(&self, scope: &Scope) -> Result<()> {
        self.canonical_bytes()?;
        let key = VerifyingKey::from_sec1_bytes(&hex::decode(scope.issuer.as_str())?)?;
        let signature =
            EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(self.signature.as_str())?)?;
        key.verify(&cpu_signing_bytes(&self.claims)?, &signature)
            .context("Invalid independently pinned sampled CPU acceptance signature")
    }
    /// Prepare unsigned existing Chronos claims. No receipt, credit, reservation
    /// or job permission is created, and the original actual job is retained.
    pub fn prepare_time_claims(
        &self,
        scope: &Scope,
        observed: &ObservedWork,
        carry_in: u64,
        at_ms: u64,
    ) -> Result<TimeReceiptClaims> {
        self.canonical_bytes()?;
        self.claims.check(scope, observed)?;
        ensure!(
            self.claims.useful.issued_at_ms <= at_ms
                && scope.policy.window_start(self.claims.useful.issued_at_ms)?
                    == scope.policy.window_start(at_ms)?,
            "Sampled CPU acceptance is outside the current expiry window"
        );
        self.verify_selected_signature(scope)?;
        let rates = scope
            .policy
            .earning
            .as_ref()
            .context("Creator resource-time earning rates are unconfigured")?;
        ensure!(
            rates.weights.sharing_ms > 0 && rates.weights.cpu_ms > 0
                && rates.weights.ram_mib_ms == 0 && rates.weights.storage_mib_ms == 0
                && rates.weights.served_bytes == 0,
            "Sampled CPU acceptance requires explicit sharing/CPU rates and excludes unavailable RAM/storage/transfer integrals"
        );
        let interval = self.claims.useful.eligible_interval.clone();
        let contribution = Contribution {
            rates: rates.id()?,
            resources: ResourceTime {
                sharing_ms: interval.end_ms - interval.start_ms,
                cpu_ms: self.claims.eligible_cpu_ms,
                ..ResourceTime::default()
            },
            interval,
            carry_in,
        };
        contribution.quote(
            rates,
            scope.policy.window_start(at_ms)?,
            scope.policy.window_end(at_ms)?,
            self.claims.useful.issued_at_ms,
        )?;
        Ok(TimeReceiptClaims {
            room: scope.room.clone(),
            member: scope.member.clone(),
            issued_at_ms: self.claims.useful.issued_at_ms,
            job: observed.job.clone(),
            approved_release: observed.approved_release.clone(),
            contribution,
        })
    }
}
fn cpu_signing_bytes(claims: &SampledCpuAcceptanceClaims) -> Result<Vec<u8>> {
    let mut bytes = CPU_ACCEPTANCE_DOMAIN.to_vec();
    bytes.extend(bounded(claims)?);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{peer_chronos::Rates, peer_turns::Policy};

    fn fixture() -> Result<(Scope, ObservedWork, SampledCpuAcceptanceClaims, SigningKey)> {
        let issuer = SigningKey::from_slice(&[91; 32])?;
        let mut policy = Policy::new(7, 3)?;
        // Tiny explicit synthetic weights, never creator defaults.
        policy.earning = Some(Rates {
            version: 1,
            weights: ResourceTime {
                sharing_ms: 1,
                cpu_ms: 2,
                ..ResourceTime::default()
            },
            max_resources: ResourceTime {
                sharing_ms: 1000,
                cpu_ms: 1000,
                ..ResourceTime::default()
            },
            resource_time_per_turn: 100,
            max_credit_per_receipt: 20,
            max_credit_per_window: 40,
        });
        let scope = Scope {
            room: "synthetic_sampled_cpu_room".into(),
            member: PublicKey::from_signing_key(&SigningKey::from_slice(&[92; 32])?),
            issuer: PublicKey::from_signing_key(&issuer),
            policy,
        };
        let observed = ObservedWork {
            job: Digest::hash(b"synthetic actual CPU job"),
            generation: 7,
            approved_release: Digest::hash(b"synthetic CPU release"),
            accepted_result: Digest::hash(b"synthetic explicit CPU result"),
            supervision_elapsed_micros: 175_999,
            sampled_cpu_lower_bound_micros: Some(10_999),
            sampled_memory: None,
            cpu_accounting_complete: false,
            ram_occupancy_integral_available: false,
            storage_retention_integral_available: false,
            served_volume_available: false,
        };
        let claims = SampledCpuAcceptanceClaims {
            version: 1,
            useful: UsefulAcceptanceClaims {
                version: 1,
                account_scope: scope.id()?,
                observed_work: observed.id()?,
                accepted_result: observed.accepted_result.clone(),
                issued_at_ms: 1175,
                eligible_interval: Interval {
                    sequence: 1,
                    start_ms: 1000,
                    end_ms: 1175,
                },
            },
            eligible_cpu_ms: 9,
        };
        Ok((scope, observed, claims, issuer))
    }

    #[test]
    fn sampled_cpu_explicit_acceptance_uses_exact_floor_quantities_and_retains_job() -> Result<()> {
        let (scope, observed, claims, issuer) = fixture()?;
        let acceptance = SignedSampledCpuAcceptance::issue(claims, &scope, &observed, &issuer)?;
        let prepared = acceptance.prepare_time_claims(&scope, &observed, 0, 1175)?;
        assert_eq!(prepared.job, observed.job);
        assert_eq!(prepared.approved_release, observed.approved_release);
        assert_eq!(prepared.contribution.resources.sharing_ms, 175);
        assert_eq!(prepared.contribution.resources.cpu_ms, 9);
        let quote = prepared.quote(&scope, 1175)?;
        assert_eq!((quote.amount, quote.carry_out), (1, 93));
        assert!(!observed.cpu_accounting_complete);
        assert!(!observed.ram_occupancy_integral_available);
        Ok(())
    }

    #[test]
    fn sampled_cpu_refuses_rounded_up_counters_partial_intervals_and_absent_samples() -> Result<()>
    {
        let (scope, observed, claims, issuer) = fixture()?;
        for case in 0..3 {
            let mut candidate = claims.clone();
            match case {
                0 => candidate.eligible_cpu_ms = 11,
                1 => candidate.eligible_cpu_ms = 0,
                _ => candidate.useful.eligible_interval.start_ms += 1,
            }
            assert!(
                SignedSampledCpuAcceptance::issue(candidate, &scope, &observed, &issuer).is_err()
            );
        }
        let mut missing = observed;
        missing.sampled_cpu_lower_bound_micros = None;
        let mut candidate = claims;
        candidate.useful.observed_work = missing.id()?;
        assert!(SignedSampledCpuAcceptance::issue(candidate, &scope, &missing, &issuer).is_err());
        Ok(())
    }

    #[test]
    fn sampled_cpu_scope_signature_observation_and_current_expiry_are_independent_checks(
    ) -> Result<()> {
        let (scope, observed, claims, issuer) = fixture()?;
        assert!(SignedSampledCpuAcceptance::issue(
            claims.clone(),
            &scope,
            &observed,
            &SigningKey::from_slice(&[93; 32])?
        )
        .is_err());
        let acceptance = SignedSampledCpuAcceptance::issue(claims, &scope, &observed, &issuer)?;
        let mut changed = observed.clone();
        changed.sampled_cpu_lower_bound_micros = Some(100_000);
        assert!(acceptance
            .prepare_time_claims(&scope, &changed, 0, 1175)
            .is_err());
        let mut wrong = scope.clone();
        wrong.member = PublicKey::from_signing_key(&SigningKey::from_slice(&[94; 32])?);
        assert!(acceptance
            .prepare_time_claims(&wrong, &observed, 0, 1175)
            .is_err());
        let mut forged = acceptance.clone();
        forged.claims.eligible_cpu_ms = 8;
        assert!(forged
            .prepare_time_claims(&scope, &observed, 0, 1175)
            .is_err());
        assert!(acceptance
            .prepare_time_claims(&scope, &observed, 0, 1174)
            .is_err());
        assert!(acceptance
            .prepare_time_claims(&scope, &observed, 0, 259_200_000)
            .is_err());
        Ok(())
    }

    #[test]
    fn sampled_cpu_does_not_accept_unobserved_integrals_or_change_duration_only_contract(
    ) -> Result<()> {
        let (scope, observed, claims, issuer) = fixture()?;
        let duration_only =
            SignedUsefulAcceptance::issue(claims.useful.clone(), &scope, &observed, &issuer)?;
        assert!(duration_only
            .prepare_time_claims(&scope, &observed, 0, 1175)
            .is_err());
        for case in 0..4 {
            let mut changed = scope.clone();
            let rates = changed.policy.earning.as_mut().unwrap();
            match case {
                0 => {
                    rates.weights.ram_mib_ms = 1;
                    rates.max_resources.ram_mib_ms = 1000;
                }
                1 => {
                    rates.weights.storage_mib_ms = 1;
                    rates.max_resources.storage_mib_ms = 1000;
                }
                2 => {
                    rates.weights.served_bytes = 1;
                    rates.max_resources.served_bytes = 1000;
                }
                _ => rates.weights.cpu_ms = 0,
            }
            let mut candidate = claims.clone();
            candidate.useful.account_scope = changed.id()?;
            let acceptance =
                SignedSampledCpuAcceptance::issue(candidate, &changed, &observed, &issuer)?;
            assert!(acceptance
                .prepare_time_claims(&changed, &observed, 0, 1175)
                .is_err());
        }
        Ok(())
    }

    #[test]
    fn sampled_cpu_canonical_wire_rejects_duplicate_unknown_nested_arrays_and_oversize(
    ) -> Result<()> {
        let (scope, observed, claims, issuer) = fixture()?;
        let acceptance = SignedSampledCpuAcceptance::issue(claims, &scope, &observed, &issuer)?;
        let bytes = acceptance.canonical_bytes()?;
        assert_eq!(
            SignedSampledCpuAcceptance::parse_canonical(&bytes)?,
            acceptance
        );
        let duplicate = String::from_utf8(bytes.clone())?.replacen(
            "\"eligible_cpu_ms\":9",
            "\"eligible_cpu_ms\":9,\"eligible_cpu_ms\":9",
            1,
        );
        assert!(SignedSampledCpuAcceptance::parse_canonical(duplicate.as_bytes()).is_err());
        let unknown = String::from_utf8(bytes.clone())?.replacen(
            "\"eligible_cpu_ms\":9",
            "\"unknown\":1,\"eligible_cpu_ms\":9",
            1,
        );
        assert!(SignedSampledCpuAcceptance::parse_canonical(unknown.as_bytes()).is_err());
        let mut array: serde_json::Value = serde_json::from_slice(&bytes)?;
        array["claims"]["useful"] = serde_json::json!([]);
        assert!(SignedSampledCpuAcceptance::parse_canonical(&serde_json::to_vec(&array)?).is_err());
        let mut spaced = bytes;
        spaced.push(b'\n');
        assert!(SignedSampledCpuAcceptance::parse_canonical(&spaced).is_err());
        assert!(
            SignedSampledCpuAcceptance::parse_canonical(&vec![b' '; MAX_ACCEPTANCE_BYTES + 1])
                .is_err()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sampled_cpu_original_job_and_fraction_are_deduplicated_after_retained_reopen() -> Result<()>
    {
        use crate::peer_turns::{AcceptOutcome, Ledger, Receipt};
        let (scope, observed, claims, issuer) = fixture()?;
        let acceptance = SignedSampledCpuAcceptance::issue(claims, &scope, &observed, &issuer)?;
        let prepared = acceptance.prepare_time_claims(&scope, &observed, 0, 1175)?;
        let receipt = Receipt::issue_time(prepared.clone(), &scope.policy, &issuer)?;
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("sampled-cpu-ledger");
        let private = [0x95; 32];
        let mut ledger = Ledger::create(&directory, &private, &scope)?;
        assert!(matches!(
            ledger.accept(&receipt, 1175)?,
            AcceptOutcome::Credited { amount: 1, .. }
        ));
        let retained = std::fs::read(directory.join("ledger.bin"))?;
        assert!(matches!(
            ledger.accept(&receipt, 1175)?,
            AcceptOutcome::Duplicate { .. }
        ));
        assert_eq!(std::fs::read(directory.join("ledger.bin"))?, retained);
        drop(ledger);
        let mut reopened = Ledger::open(&directory, &private, &scope)?;
        assert!(matches!(
            reopened.accept(&receipt, 1175)?,
            AcceptOutcome::Duplicate { .. }
        ));
        let mut repeated = prepared;
        repeated.issued_at_ms = 1350;
        repeated.contribution.interval = Interval {
            sequence: 2,
            start_ms: 1175,
            end_ms: 1350,
        };
        repeated.contribution.carry_in = 93;
        let second = Receipt::issue_time(repeated, &scope.policy, &issuer)?;
        assert!(reopened.accept(&second, 1350).is_err());
        assert_eq!(std::fs::read(directory.join("ledger.bin"))?, retained);
        assert_eq!(
            reopened.view(1350)?.chronos.unwrap().carry_resource_time,
            93
        );
        assert_eq!(reopened.view(259_200_000)?.balance, 0);
        Ok(())
    }
}
