//! Pure positive CPU facts are synthetic; they create no fake supervisor state.
use super::super::tests::cpu_contract;
use super::*;
use crate::peer_work;
#[cfg(unix)]
#[path = "tests/mixed_earning.rs"]
mod mixed_earning;

struct Fixture {
    input: TaskInput,
    output: TaskOutput,
    current: VerifiedCurrentCitedSearch,
    scope: Scope,
    issuer: SigningKey,
    policy: VerifiedCitedSearchCpuEvidencePolicy,
    acceptance: SignedSampledCpuAcceptance,
}
impl Fixture {
    fn new() -> Result<Self> {
        let (input, _, current, scope, claims, issuer) = cpu_contract()?;
        let output = peer_work::task(&input)?;
        let acceptance = super::super::sign_verified_cpu(&current, claims, &scope, &issuer)?;
        let policy_claims = CitedSearchCpuEvidencePolicyClaims {
            version: 1,
            account_scope: scope.id()?,
            input: input.id()?,
            required_document: input.documents[0].id.clone(),
            minimum_hits: 1,
            maximum_eligible_cpu_ms: 10,
            issued_at_ms: 900,
            expires_at_ms: 1800,
        };
        let selected_policy = policy_claims.id()?;
        let policy = SignedCitedSearchCpuEvidencePolicy::issue(policy_claims, &scope, &issuer)?
            .verify(&scope, &selected_policy, 1175)?;
        Ok(Self {
            input,
            output,
            current,
            scope,
            issuer,
            policy,
            acceptance,
        })
    }
    fn record(&self) -> Result<SignedCitedSearchCpuEvidence> {
        record_current_cpu(
            &self.current,
            &self.output,
            &self.input,
            &self.policy,
            &self.acceptance,
            (&self.scope, &self.issuer, 1175),
        )
    }
    fn resign_outer(&self, evidence: &mut SignedCitedSearchCpuEvidence) -> Result<()> {
        evidence.signature = signature(
            EVIDENCE_SIGNATURE,
            &evidence.claims,
            MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES,
            &self.issuer,
        )?;
        Ok(())
    }
}

#[test]
fn durable_cpu_evidence_synthetic_roundtrip_recomputes_exact_result_and_preserves_original_job(
) -> Result<()> {
    let f = Fixture::new()?;
    let evidence = f.record()?;
    let encoded = evidence.canonical_bytes()?;
    let parsed = SignedCitedSearchCpuEvidence::parse_canonical(&encoded)?;
    assert!(parsed == evidence);
    let checked = parsed.verify(&f.scope, f.policy.id(), 1175)?;
    assert_eq!(checked.policy(), f.policy.id());
    assert_eq!(checked.original_job(), &f.input.job_id);
    assert_eq!(checked.approved_release(), &f.input.release_id);
    assert_eq!(checked.accepted_result(), f.current.result.result_id());
    assert_eq!(checked.declared_resources().cpu_ms, 9);
    assert_eq!(checked.declared_resources().sharing_ms, 175);
    assert_eq!(checked.declared_interval().sequence, 1);
    assert_eq!(
        parsed.claims.acceptance.canonical_bytes()?,
        f.acceptance.canonical_bytes()?
    );
    // Worker-provided timers are signed metadata, never CPU/duration authority.
    let mut changed = parsed;
    changed.claims.output.cpu_micros = 0;
    changed.claims.output.wall_micros = 0;
    f.resign_outer(&mut changed)?;
    let checked = changed.verify(&f.scope, f.policy.id(), 1175)?;
    assert_eq!(checked.declared_resources().cpu_ms, 9);
    assert_eq!(checked.declared_resources().sharing_ms, 175);
    Ok(())
}

#[test]
fn durable_cpu_evidence_refuses_changed_signed_facts_even_with_authentic_outer_resigning(
) -> Result<()> {
    let f = Fixture::new()?;
    let original = f.record()?;
    for case in 0..8 {
        let mut changed = original.clone();
        match case {
            0 => {
                let TaskResult::CitedSearch { hits } = &mut changed.claims.output.result else {
                    unreachable!()
                };
                hits.clear();
                changed.claims.output.verify(&changed.claims.input)?;
            }
            1 => changed.claims.acceptance.claims.eligible_cpu_ms -= 1,
            2 => changed.claims.source.sampled_cpu_lower_bound_micros = 8_999,
            3 => changed.claims.source.supervision_elapsed_micros = 174_999,
            4 => {
                changed.claims.source.original_observation =
                    Digest::hash(b"another recorded observation")
            }
            5 => changed.claims.source.job = Digest::hash(b"relabeled original job"),
            6 => changed.claims.source.generation += 1,
            _ => changed.claims.source.approved_release = Digest::hash(b"another release"),
        }
        f.resign_outer(&mut changed)?;
        assert!(
            changed.verify(&f.scope, f.policy.id(), 1175).is_err(),
            "case {case}"
        );
    }
    assert!(original.verify(&f.scope, f.policy.id(), 1175).is_ok());
    Ok(())
}

#[test]
fn durable_cpu_evidence_requires_external_policy_scope_both_signatures_and_original_expiry(
) -> Result<()> {
    let f = Fixture::new()?;
    let original = f.record()?;
    assert!(original
        .verify(&f.scope, &Digest::hash(b"unselected evidence policy"), 1175)
        .is_err());
    assert!(original.verify(&f.scope, f.policy.id(), 899).is_err());
    assert!(original.verify(&f.scope, f.policy.id(), 1800).is_err());
    assert!(original.verify(&f.scope, f.policy.id(), 1174).is_err());
    let mut scope = f.scope.clone();
    scope.room = "another_selected_cpu_room".into();
    assert!(original.verify(&scope, f.policy.id(), 1175).is_err());
    let mut changed = original.clone();
    changed.signature = signature(
        EVIDENCE_SIGNATURE,
        &changed.claims,
        MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES,
        &SigningKey::from_slice(&[0xA1; 32])?,
    )?;
    assert!(changed.verify(&f.scope, f.policy.id(), 1175).is_err());
    let mut changed = original.clone();
    changed.claims.policy.signature = f.acceptance.signature.clone();
    f.resign_outer(&mut changed)?;
    assert!(changed.verify(&f.scope, f.policy.id(), 1175).is_err());
    let mut low_cap = original;
    low_cap.claims.policy.claims.maximum_eligible_cpu_ms = 8;
    low_cap.claims.policy = SignedCitedSearchCpuEvidencePolicy::issue(
        low_cap.claims.policy.claims.clone(),
        &f.scope,
        &f.issuer,
    )?;
    let selected_lower_policy = low_cap.claims.policy.claims.id()?;
    f.resign_outer(&mut low_cap)?;
    assert!(low_cap
        .verify(&f.scope, &selected_lower_policy, 1175)
        .is_err());
    Ok(())
}

#[test]
fn durable_cpu_evidence_canonical_parser_refuses_oversize_duplicates_arrays_and_unknown_fields(
) -> Result<()> {
    let f = Fixture::new()?;
    let raw = f.record()?.canonical_bytes()?;
    let policy_raw = f.policy.envelope.canonical_bytes()?;
    assert!(SignedCitedSearchCpuEvidencePolicy::parse_canonical(&policy_raw)? == f.policy.envelope);
    assert!(
        SignedCitedSearchCpuEvidencePolicy::parse_canonical(&vec![b' '; MAX_POLICY_BYTES + 1])
            .is_err()
    );
    let mut spaced = raw.clone();
    spaced.push(b'\n');
    assert!(SignedCitedSearchCpuEvidence::parse_canonical(&spaced).is_err());
    assert!(SignedCitedSearchCpuEvidence::parse_canonical(&vec![
        b' ';
        MAX_CITED_SEARCH_CPU_EVIDENCE_BYTES
            + 1
    ])
    .is_err());
    let duplicate =
        String::from_utf8(raw.clone())?.replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
    assert!(SignedCitedSearchCpuEvidence::parse_canonical(duplicate.as_bytes()).is_err());
    for case in 0..4 {
        let mut value: serde_json::Value = serde_json::from_slice(&raw)?;
        match case {
            0 => value["claims"]["source"] = serde_json::json!([]),
            1 => {
                value["claims"]["policy"]["claims"]["maximum_eligible_cpu_ms"] =
                    serde_json::json!(0)
            }
            2 => value["claims"]["source"]["unobserved_storage_mib_ms"] = serde_json::json!(1),
            _ => value["claims"]["input"] = serde_json::json!([]),
        }
        assert!(
            SignedCitedSearchCpuEvidence::parse_canonical(&serde_json::to_vec(&value)?).is_err()
        );
    }
    let mut large = f.input.clone();
    large.documents[0].text = "x".repeat(MAX_VERIFIER_TEXT_BYTES + 1);
    large.documents[0].version = Digest::hash(large.documents[0].text.as_bytes());
    large.validate()?;
    assert!(CitedSearchCriterion::select(&large, large.documents[0].id.clone(), 1).is_err());
    Ok(())
}

#[test]
fn actual_empty_manager_cannot_issue_durable_cpu_evidence_from_historical_synthetic_facts(
) -> Result<()> {
    let f = Fixture::new()?;
    let manager = WorkManager::new()?;
    let before = manager.view()?;
    assert!(manager
        .issue_current_cited_search_cpu_evidence(
            &f.input,
            &f.policy,
            &f.acceptance,
            &f.scope,
            &f.issuer,
            1175
        )?
        .is_none());
    assert_eq!(manager.view()?, before);
    assert!(!manager.child_active()?);
    Ok(())
}
