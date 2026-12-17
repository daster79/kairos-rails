//! Prepare caller-declared sharing claims from an actual retained local account.
//! The account supplies its own scope, next sequence and exact fractional carry.
//! This read-only calculation does not authenticate resources or issue rewards.
use super::*;
use crate::peer_chronos::{Interval, ResourceTime};

/// An explicit duration/resources declaration, never an account or rate override.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharingQuoteInput {
    pub issued_at_ms: u64,
    pub job: Digest,
    pub approved_release: Digest,
    pub start_ms: u64,
    pub end_ms: u64,
    #[serde(deserialize_with = "crate::peer_chronos::object")]
    pub resources: ResourceTime,
}
impl SharingQuoteInput {
    /// Decode original typed objects, retaining nested duplicate-field checks.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        ensure!(
            raw.len() <= MAX_RECEIPT_BYTES,
            "Sharing quote input exceeds four KiB"
        );
        ensure!(
            raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{'),
            "Sharing quote input must be a JSON object"
        );
        Ok(serde_json::from_slice(raw)?)
    }
}

/// Suitable claims for the existing explicit issuer-sign/import flow. Returning
/// this result neither reserves its sequence/carry nor establishes eligibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PreparedSharingQuote {
    pub unsigned: bool,
    pub evidence_source: &'static str,
    pub rewards_issued: bool,
    pub execution_permission: bool,
    pub global_consensus: bool,
    pub claims: TimeReceiptClaims,
    pub quote: Quote,
}
impl Ledger {
    /// Select original retained account data and validate the exact resulting
    /// claim against existing earning rules. Concurrent import can make these
    /// claims stale; neither this method nor its retries advance the account.
    pub fn prepare_sharing_quote(
        &self,
        input: &SharingQuoteInput,
        at_ms: u64,
    ) -> Result<PreparedSharingQuote> {
        self.guarded_ordinary_read(|| {
            self.replay.available(&self.record.scope, at_ms)?;
            let rates = self
                .policy()
                .earning
                .as_ref()
                .context("No configured earning rates")?;
            let window = self.policy().window_start(at_ms)?;
            let mut sequence = self.replay.chronos.clone();
            if window != self.replay.window {
                sequence.new_window();
            }
            let claims = TimeReceiptClaims {
                room: self.room().into(),
                member: self.member().clone(),
                issued_at_ms: input.issued_at_ms,
                job: input.job.clone(),
                approved_release: input.approved_release.clone(),
                contribution: Contribution {
                    rates: rates.id()?,
                    interval: Interval {
                        sequence: sequence
                            .last_sequence
                            .checked_add(1)
                            .context("Chronos sequence overflow")?,
                        start_ms: input.start_ms,
                        end_ms: input.end_ms,
                    },
                    resources: input.resources.clone(),
                    carry_in: sequence.carry_resource_time,
                },
            };
            // Reuse the actual public account quote path: scope/time, existing
            // job IDs, non-overlap, sequence, exact fractions and caps all apply.
            let quote = self.quote(&claims, at_ms)?;
            Ok(PreparedSharingQuote {
                unsigned: true,
                evidence_source: "caller_declared",
                rewards_issued: false,
                execution_permission: false,
                global_consensus: false,
                claims,
                quote,
            })
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    const PRIVATE: [u8; 32] = [0x91; 32];
    const AT: u64 = 30 * DAY_MS + 1000;
    fn fixture() -> Result<(tempfile::TempDir, Ledger, SigningKey)> {
        let temp = tempfile::tempdir()?;
        let issuer = SigningKey::from_slice(&[92; 32])?;
        let mut policy = Policy::new(3, 3)?;
        policy.earning = Some(crate::peer_chronos::Rates {
            version: 1,
            weights: ResourceTime {
                sharing_ms: 1,
                ..Default::default()
            },
            max_resources: ResourceTime {
                sharing_ms: 1000,
                ..Default::default()
            },
            resource_time_per_turn: 100,
            max_credit_per_receipt: 10,
            max_credit_per_window: 15,
        });
        let scope = Scope {
            room: "synthetic_prepared_sharing_account".into(),
            member: PublicKey::from_signing_key(&SigningKey::from_slice(&[93; 32])?),
            issuer: PublicKey::from_signing_key(&issuer),
            policy,
        };
        let ledger = Ledger::create(&temp.path().join("account"), &PRIVATE, &scope)?;
        Ok((temp, ledger, issuer))
    }
    fn input(job: &str, start_ms: u64, end_ms: u64) -> SharingQuoteInput {
        SharingQuoteInput {
            issued_at_ms: end_ms,
            job: Digest::hash(job),
            approved_release: Digest::hash("synthetic approved sharing release"),
            start_ms,
            end_ms,
            resources: ResourceTime {
                sharing_ms: end_ms - start_ms,
                ..Default::default()
            },
        }
    }
    fn import(
        ledger: &mut Ledger,
        issuer: &SigningKey,
        prepared: PreparedSharingQuote,
    ) -> Result<()> {
        let at = prepared.claims.issued_at_ms;
        let receipt = Receipt::issue_time(prepared.claims, ledger.policy(), issuer)?;
        ledger.accept(&receipt, at)?;
        Ok(())
    }
    #[test]
    fn prepared_sharing_selects_actual_account_and_makes_no_write_or_reservation() -> Result<()> {
        let (_temp, ledger, _) = fixture()?;
        let request = input("synthetic first prepared sharing", AT - 75, AT);
        let before = fs::read(ledger.directory.join(RECORD))?;
        let prepared = ledger.prepare_sharing_quote(&request, AT)?;
        assert!(prepared.unsigned);
        assert_eq!(prepared.evidence_source, "caller_declared");
        assert!(
            !prepared.rewards_issued
                && !prepared.execution_permission
                && !prepared.global_consensus
        );
        assert_eq!(prepared.claims.room, ledger.room());
        assert_eq!(&prepared.claims.member, ledger.member());
        assert_eq!(
            prepared.claims.contribution.rates,
            ledger.policy().earning.as_ref().unwrap().id()?
        );
        assert_eq!(
            (
                prepared.claims.contribution.interval.sequence,
                prepared.claims.contribution.carry_in
            ),
            (1, 0)
        );
        assert_eq!((prepared.quote.amount, prepared.quote.carry_out), (0, 75));
        assert_eq!(prepared, ledger.prepare_sharing_quote(&request, AT)?);
        assert_eq!(ledger.view(AT)?.balance, 0);
        assert!(ledger.record.entries.is_empty());
        assert_eq!(fs::read(ledger.directory.join(RECORD))?, before);
        Ok(())
    }
    #[test]
    fn prepared_sharing_uses_retained_fraction_and_lifetime_sequence_after_verified_reopen(
    ) -> Result<()> {
        let (temp, mut ledger, issuer) = fixture()?;
        let first =
            ledger.prepare_sharing_quote(&input("synthetic retained fraction", AT - 75, AT), AT)?;
        import(&mut ledger, &issuer, first)?;
        let scope = ledger.selected_scope()?;
        drop(ledger);
        let mut ledger = Ledger::open(&temp.path().join("account"), &PRIVATE, &scope)?;
        let next = ledger
            .prepare_sharing_quote(&input("synthetic next fraction", AT, AT + 25), AT + 25)?;
        assert_eq!(
            (
                next.claims.contribution.interval.sequence,
                next.claims.contribution.carry_in
            ),
            (2, 75)
        );
        assert_eq!((next.quote.amount, next.quote.carry_out), (1, 0));
        import(&mut ledger, &issuer, next)?;
        assert_eq!(ledger.view(AT + 25)?.balance, 1);
        Ok(())
    }
    #[test]
    fn prepared_sharing_expiry_clears_fraction_but_preserves_sequence_and_once_only_charis(
    ) -> Result<()> {
        let (_temp, mut ledger, issuer) = fixture()?;
        ledger.claim_charis(AT)?;
        let first =
            ledger.prepare_sharing_quote(&input("synthetic expiring fraction", AT - 75, AT), AT)?;
        import(&mut ledger, &issuer, first)?;
        let end = ledger.policy().window_end(AT)?;
        let before = fs::read(ledger.directory.join(RECORD))?;
        let next = ledger
            .prepare_sharing_quote(&input("synthetic after expiry", end, end + 25), end + 25)?;
        assert_eq!(
            (
                next.claims.contribution.interval.sequence,
                next.claims.contribution.carry_in
            ),
            (2, 0)
        );
        assert_eq!((next.quote.amount, next.quote.carry_out), (0, 25));
        assert_eq!(ledger.view(end + 25)?.balance, 0);
        assert_eq!(fs::read(ledger.directory.join(RECORD))?, before);
        import(&mut ledger, &issuer, next)?;
        assert_eq!(ledger.claim_charis(end + 25)?, CharisOutcome::Duplicate);
        Ok(())
    }
    #[test]
    fn prepared_sharing_rejects_overlap_future_cross_window_and_resource_mismatch() -> Result<()> {
        let (_temp, mut ledger, issuer) = fixture()?;
        let first =
            ledger.prepare_sharing_quote(&input("synthetic prior interval", AT - 75, AT), AT)?;
        import(&mut ledger, &issuer, first)?;
        let original = fs::read(ledger.directory.join(RECORD))?;
        let mut mismatch = input("synthetic mismatch", AT, AT + 25);
        mismatch.resources.sharing_ms -= 1;
        let mut resource = input("synthetic resource cap", AT, AT + 25);
        resource.resources.cpu_ms = 1;
        let end = ledger.policy().window_end(AT)?;
        for (request, now) in [
            (input("synthetic overlap", AT - 1, AT + 25), AT + 25),
            (input("synthetic future", AT, AT + 25), AT + 24),
            (input("synthetic crosses window", end - 1, end + 1), end + 1),
            (mismatch, AT + 25),
            (resource, AT + 25),
        ] {
            assert!(ledger.prepare_sharing_quote(&request, now).is_err());
            assert_eq!(fs::read(ledger.directory.join(RECORD))?, original);
        }
        Ok(())
    }
    #[test]
    fn prepared_sharing_cap_counts_earned_time_after_spend_and_legacy_has_no_invented_rates(
    ) -> Result<()> {
        let (_temp, mut ledger, issuer) = fixture()?;
        let first =
            ledger.prepare_sharing_quote(&input("synthetic earned ten", AT - 1000, AT), AT)?;
        import(&mut ledger, &issuer, first)?;
        ledger.spend(&Digest::hash("synthetic spend earned ten"), 10, AT)?;
        let original = fs::read(ledger.directory.join(RECORD))?;
        assert!(ledger
            .prepare_sharing_quote(
                &input("synthetic exceed window cap", AT, AT + 600),
                AT + 600
            )
            .is_err());
        assert_eq!(fs::read(ledger.directory.join(RECORD))?, original);
        let temp = tempfile::tempdir()?;
        let mut scope = ledger.selected_scope()?;
        scope.policy.earning = None;
        let legacy = Ledger::create(&temp.path().join("legacy"), &PRIVATE, &scope)?;
        let original = fs::read(legacy.directory.join(RECORD))?;
        assert!(legacy
            .prepare_sharing_quote(&input("synthetic legacy declaration", AT, AT + 25), AT + 25)
            .is_err());
        assert_eq!(fs::read(legacy.directory.join(RECORD))?, original);
        Ok(())
    }
    #[test]
    fn prepared_sharing_claims_become_stale_after_an_actual_import_and_cannot_reuse_job(
    ) -> Result<()> {
        let (_temp, mut ledger, issuer) = fixture()?;
        let a = input("synthetic original job", AT - 75, AT);
        let b = input("synthetic concurrent job", AT - 75, AT);
        let prepared = ledger.prepare_sharing_quote(&a, AT)?;
        let other = ledger.prepare_sharing_quote(&b, AT)?;
        import(&mut ledger, &issuer, other)?;
        let stale = Receipt::issue_time(prepared.claims, ledger.policy(), &issuer)?;
        let original = fs::read(ledger.directory.join(RECORD))?;
        assert!(ledger.accept(&stale, AT).is_err());
        assert!(ledger
            .prepare_sharing_quote(&input("synthetic concurrent job", AT, AT + 25), AT + 25)
            .is_err());
        assert_eq!(fs::read(ledger.directory.join(RECORD))?, original);
        Ok(())
    }
    #[test]
    fn prepared_sharing_input_rejects_account_rate_amount_overrides_and_nested_duplicates(
    ) -> Result<()> {
        let request = input("synthetic strict prepared input", AT - 75, AT);
        let raw = serde_json::to_vec(&request)?;
        assert_eq!(SharingQuoteInput::parse(&raw)?, request);
        for field in ["room", "member", "rates", "sequence", "carry_in", "amount"] {
            let mut value = serde_json::to_value(&request)?;
            value[field] = serde_json::json!(1);
            assert!(SharingQuoteInput::parse(&serde_json::to_vec(&value)?).is_err());
        }
        for value in [serde_json::json!([]), serde_json::json!(null)] {
            let mut request = serde_json::to_value(&request)?;
            request["resources"] = value;
            assert!(SharingQuoteInput::parse(&serde_json::to_vec(&request)?).is_err());
        }
        let duplicate = String::from_utf8(raw.clone())?
            .replace("\"sharing_ms\":75", "\"sharing_ms\":75,\"sharing_ms\":75");
        assert_ne!(duplicate.as_bytes(), raw);
        assert!(SharingQuoteInput::parse(duplicate.as_bytes()).is_err());
        assert!(SharingQuoteInput::parse(b"[]").is_err());
        assert!(SharingQuoteInput::parse(&vec![b' '; MAX_RECEIPT_BYTES + 1]).is_err());
        Ok(())
    }
}
