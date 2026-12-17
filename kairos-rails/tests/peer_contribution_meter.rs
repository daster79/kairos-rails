use anyhow::Result;
use kairos_rails::{
    peer_contribution_meter::{LocalCursor, LocalDelta, LocalSample, MAX_SAMPLE_GAP_MS},
    peer_governance::{Digest, TorrentHash},
    peer_turns::MAX_VALUE,
};

fn sample(sequence: u64, elapsed_ms: u64) -> Result<LocalSample> {
    Ok(LocalSample {
        version: 1,
        stream: Digest::hash(b"synthetic selected original client"),
        torrent: TorrentHash::parse("a".repeat(40))?,
        sequence,
        elapsed_ms,
        uploaded_bytes: elapsed_ms * 2,
        reported_seed_ms: elapsed_ms,
        reported_completed_bytes: 1_048_576,
        actively_seeding: true,
    })
}

#[test]
fn local_delta_preserves_exact_upload_and_conservative_time_without_storage_integral() -> Result<()>
{
    let first = sample(1, 0)?;
    let mut last = sample(2, 10_250)?;
    last.reported_completed_bytes = 524_288;
    let delta = LocalDelta::between(&first, &last)?;
    assert_eq!(delta.elapsed_ms(), 10_250);
    assert_eq!(delta.uploaded_bytes(), 20_500);
    assert_eq!(delta.seed_time_lower_bound_ms(), 9250);
    assert_eq!(delta.minimum_endpoint_completed_bytes(), 524_288);
    assert_eq!(delta.stream(), &first.stream);
    assert_eq!(delta.torrent(), &first.torrent);
    assert_eq!(delta.id()?, LocalDelta::between(&first, &last)?.id()?);
    let public = serde_json::to_string(&delta)?;
    assert!(!public.contains("storage_mib_ms") && !public.contains("cpu_ms"));
    last.actively_seeding = false;
    let stopped = LocalDelta::between(&first, &last)?;
    assert_eq!(stopped.seed_time_lower_bound_ms(), 0);
    assert_eq!(stopped.uploaded_bytes(), 20_500);
    assert_ne!(stopped.id()?, delta.id()?);
    Ok(())
}

#[test]
fn selected_stream_and_sample_order_reject_reset_replay_skip_gap_and_clock_regression() -> Result<()>
{
    let first = sample(1, 1000)?;
    for case in 0..10 {
        let mut last = sample(2, 3000)?;
        match case {
            0 => last.stream = Digest::hash(b"new original client lifetime"),
            1 => last.torrent = TorrentHash::parse("b".repeat(40))?,
            2 => last.sequence = 1,
            3 => last.sequence = 3,
            4 => last.elapsed_ms = 1000,
            5 => last.elapsed_ms = 999,
            6 => last.elapsed_ms = 1001 + MAX_SAMPLE_GAP_MS,
            7 => last.uploaded_bytes = first.uploaded_bytes - 1,
            8 => last.reported_seed_ms = first.reported_seed_ms - 1,
            _ => last.reported_seed_ms = first.reported_seed_ms + 3001,
        }
        assert!(LocalDelta::between(&first, &last).is_err(), "case {case}");
    }
    Ok(())
}

#[test]
fn cursor_retains_original_baseline_and_failure_is_sticky_after_restored_counters() -> Result<()> {
    let mut cursor = LocalCursor::start(sample(1, 0)?)?;
    let delta = cursor.observe(sample(2, 2000)?)?;
    assert_eq!(delta.uploaded_bytes(), 4000);
    assert!(cursor.observe(sample(2, 2000)?).is_err());
    assert!(cursor.observe(sample(3, 4000)?).is_err());
    assert!(LocalCursor::start(sample(2, 0)?).is_err());
    let mut separate = LocalCursor::start(sample(1, 0)?)?;
    separate.invalidate();
    assert!(separate.observe(sample(2, 2000)?).is_err());
    Ok(())
}

#[test]
fn strict_local_sample_wire_rejects_alias_unknown_duplicate_array_and_unbounded_fields(
) -> Result<()> {
    let sample = sample(1, 0)?;
    let bytes = sample.canonical_bytes()?;
    assert_eq!(LocalSample::parse_canonical(&bytes)?, sample);
    let json = String::from_utf8(bytes)?;
    for raw in [
        format!("[{json}]"),
        format!(" {json}"),
        json.replacen("{", "{\"unknown\":0,", 1),
        json.replacen("{", "{\"version\":1,", 1),
    ] {
        assert!(LocalSample::parse_canonical(raw.as_bytes()).is_err());
    }
    let mut bad = sample;
    bad.uploaded_bytes = MAX_VALUE + 1;
    assert!(bad.canonical_bytes().is_err());
    bad.uploaded_bytes = 0;
    bad.sequence = 0;
    assert!(bad.canonical_bytes().is_err());
    Ok(())
}

use kairos_rails::{
    peer_chronos::{Interval, Rates, ResourceTime},
    peer_contribution_meter::{
        EligibilityClaims, EligibilitySequence, MeterSelection, SignedEligibility,
    },
    peer_governance::PublicKey,
    peer_turns::{Policy, Scope},
};
use p256::ecdsa::SigningKey;

fn selection() -> Result<(MeterSelection, SigningKey)> {
    let issuer = SigningKey::from_slice(&[71; 32])?;
    let mut policy = Policy::new(7, 3)?;
    policy.earning = Some(rates());
    let scope = Scope {
        room: "synthetic_meter_scope".into(),
        member: PublicKey::from_signing_key(&SigningKey::from_slice(&[72; 32])?),
        issuer: PublicKey::from_signing_key(&issuer),
        policy,
    };
    Ok((MeterSelection::from_scope(&scope)?, issuer))
}
fn claims(
    selection: &MeterSelection,
    delta: &LocalDelta,
    sequence: u64,
    start_ms: u64,
    served: u64,
) -> Result<EligibilityClaims> {
    let selected = serde_json::to_value(selection)?;
    let duration = if served > 0 {
        delta.elapsed_ms()
    } else {
        delta.seed_time_lower_bound_ms()
    };
    Ok(EligibilityClaims {
        version: 1,
        account_scope: serde_json::from_value(selected["account_scope"].clone())?,
        local_delta: delta.id()?,
        useful_evidence: Digest::hash(format!("synthetic reviewed interval {sequence}")),
        issued_at_ms: start_ms + duration,
        interval: Interval {
            sequence,
            start_ms,
            end_ms: start_ms + duration,
        },
        eligible_served_bytes: served,
    })
}
fn rates() -> Rates {
    Rates {
        version: 1,
        weights: ResourceTime {
            sharing_ms: 1,
            served_bytes: 1,
            ..Default::default()
        },
        max_resources: ResourceTime {
            sharing_ms: 300_000,
            served_bytes: 1_000_000,
            ..Default::default()
        },
        resource_time_per_turn: 1000,
        max_credit_per_receipt: 1000,
        max_credit_per_window: 2000,
    }
}

#[test]
fn reviewed_signed_seed_and_served_intervals_prepare_only_explicit_bounded_chronos_resources(
) -> Result<()> {
    let (selection, issuer) = selection()?;
    let delta = LocalDelta::between(&sample(1, 0)?, &sample(2, 10_000)?)?;
    let seed = SignedEligibility::issue_reviewed(
        claims(&selection, &delta, 1, 1000, 0)?,
        &selection,
        &delta,
        &issuer,
        10_000,
    )?;
    let roundtrip = SignedEligibility::parse_canonical(&seed.canonical_bytes()?)?;
    let mut state = EligibilitySequence::start(selection.clone());
    let accepted = state.accept(&roundtrip, &delta, 10_000)?;
    assert_eq!(accepted.resources().sharing_ms, 9000);
    assert_eq!(accepted.resources().storage_mib_ms, 0);
    let contribution = accepted.contribution(&rates(), 7)?;
    assert_eq!(contribution.carry_in, 7);
    assert_eq!(contribution.resources.served_bytes, 0);
    assert_eq!(contribution.quote(&rates(), 0, 100_000, 10_000)?.amount, 9);
    let mut unavailable = rates();
    unavailable.weights.storage_mib_ms = 1;
    assert!(accepted.contribution(&unavailable, 7).is_err());
    let next = LocalDelta::between(&sample(2, 10_000)?, &sample(3, 20_000)?)?;
    let transfer = SignedEligibility::issue_reviewed(
        claims(&selection, &next, 2, 10_000, 10_000)?,
        &selection,
        &next,
        &issuer,
        20_000,
    )?;
    let accepted = state.accept(&transfer, &next, 20_000)?;
    assert_eq!(accepted.resources().sharing_ms, 10_000);
    assert_eq!(accepted.resources().served_bytes, 10_000);
    assert_eq!(accepted.resources().cpu_ms, 0);
    Ok(())
}

#[test]
fn future_forged_scope_changed_delta_and_wrong_issuer_never_become_accepted_evidence() -> Result<()>
{
    let (selection, issuer) = selection()?;
    let delta = LocalDelta::between(&sample(1, 0)?, &sample(2, 10_000)?)?;
    let signed = SignedEligibility::issue_reviewed(
        claims(&selection, &delta, 1, 1000, 0)?,
        &selection,
        &delta,
        &issuer,
        10_000,
    )?;
    let mut state = EligibilitySequence::start(selection.clone());
    assert!(state.accept(&signed, &delta, 9999).is_err());
    assert!(state.accept(&signed, &delta, 259_200_000).is_err());
    let mut forged = signed.clone();
    forged.claims.useful_evidence = Digest::hash(b"forged evidence");
    assert!(state.accept(&forged, &delta, 10_000).is_err());
    let mut changed_sample = sample(2, 10_000)?;
    changed_sample.uploaded_bytes += 1;
    let changed = LocalDelta::between(&sample(1, 0)?, &changed_sample)?;
    assert!(state.accept(&signed, &changed, 10_000).is_err());
    let mut wrong_scope = signed.claims.clone();
    wrong_scope.account_scope = Digest::hash(b"wrong account");
    assert!(
        SignedEligibility::issue_reviewed(wrong_scope, &selection, &delta, &issuer, 10_000)
            .is_err()
    );
    assert!(SignedEligibility::issue_reviewed(
        signed.claims.clone(),
        &selection,
        &delta,
        &SigningKey::from_slice(&[73; 32])?,
        10_000
    )
    .is_err());
    assert!(state.accept(&signed, &delta, 10_000).is_ok());
    Ok(())
}

#[test]
fn shared_account_interval_and_local_source_guards_reject_cross_swarm_overlap_and_relabelled_replay(
) -> Result<()> {
    let (selection, issuer) = selection()?;
    let delta = LocalDelta::between(&sample(1, 0)?, &sample(2, 10_000)?)?;
    let signed = SignedEligibility::issue_reviewed(
        claims(&selection, &delta, 1, 1000, 0)?,
        &selection,
        &delta,
        &issuer,
        10_000,
    )?;
    let mut state = EligibilitySequence::start(selection.clone());
    state.accept(&signed, &delta, 10_000)?;
    assert!(state.accept(&signed, &delta, 10_000).is_err());
    let replay = SignedEligibility::issue_reviewed(
        claims(&selection, &delta, 2, 10_000, 0)?,
        &selection,
        &delta,
        &issuer,
        19_000,
    )?;
    assert!(state.accept(&replay, &delta, 19_000).is_err());
    let mut first_b = sample(1, 0)?;
    first_b.stream = Digest::hash(b"synthetic source B");
    first_b.torrent = TorrentHash::parse("b".repeat(40))?;
    let mut last_b = sample(2, 10_000)?;
    last_b.stream = first_b.stream.clone();
    last_b.torrent = first_b.torrent.clone();
    let delta_b = LocalDelta::between(&first_b, &last_b)?;
    let overlapping = SignedEligibility::issue_reviewed(
        claims(&selection, &delta_b, 2, 9999, 0)?,
        &selection,
        &delta_b,
        &issuer,
        18_999,
    )?;
    assert!(state.accept(&overlapping, &delta_b, 18_999).is_err());
    let later = SignedEligibility::issue_reviewed(
        claims(&selection, &delta_b, 2, 10_000, 0)?,
        &selection,
        &delta_b,
        &issuer,
        19_000,
    )?;
    assert!(state.accept(&later, &delta_b, 19_000).is_ok());
    Ok(())
}

#[test]
fn served_counter_cannot_be_sliced_into_shorter_time_or_reused_as_new_useful_evidence() -> Result<()>
{
    let (selection, issuer) = selection()?;
    let delta = LocalDelta::between(&sample(1, 0)?, &sample(2, 10_000)?)?;
    let mut input = claims(&selection, &delta, 1, 0, delta.uploaded_bytes())?;
    input.interval.end_ms -= 1;
    assert!(SignedEligibility::issue_reviewed(input, &selection, &delta, &issuer, 10_000).is_err());
    input = claims(&selection, &delta, 1, 0, delta.uploaded_bytes() + 1)?;
    assert!(SignedEligibility::issue_reviewed(input, &selection, &delta, &issuer, 10_000).is_err());
    let original = claims(&selection, &delta, 1, 0, delta.uploaded_bytes())?;
    let signed =
        SignedEligibility::issue_reviewed(original.clone(), &selection, &delta, &issuer, 10_000)?;
    let mut state = EligibilitySequence::start(selection.clone());
    state.accept(&signed, &delta, 10_000)?;
    let next = LocalDelta::between(&sample(2, 10_000)?, &sample(3, 20_000)?)?;
    let mut duplicate = claims(&selection, &next, 2, 10_000, next.uploaded_bytes())?;
    duplicate.useful_evidence = original.useful_evidence;
    let duplicate =
        SignedEligibility::issue_reviewed(duplicate, &selection, &next, &issuer, 20_000)?;
    assert!(state.accept(&duplicate, &next, 20_000).is_err());
    let good = SignedEligibility::issue_reviewed(
        claims(&selection, &next, 2, 10_000, next.uploaded_bytes())?,
        &selection,
        &next,
        &issuer,
        20_000,
    )?;
    assert!(state.accept(&good, &next, 20_000).is_ok());
    Ok(())
}

#[test]
fn strict_signed_wire_rejects_unknown_duplicate_array_nested_and_member_self_issuer() -> Result<()>
{
    let (selection, issuer) = selection()?;
    let delta = LocalDelta::between(&sample(1, 0)?, &sample(2, 10_000)?)?;
    let signed = SignedEligibility::issue_reviewed(
        claims(&selection, &delta, 1, 1000, 0)?,
        &selection,
        &delta,
        &issuer,
        10_000,
    )?;
    let raw = String::from_utf8(signed.canonical_bytes()?)?;
    for changed in [
        format!("[{raw}]"),
        raw.replacen("{", "{\"unknown\":1,", 1),
        raw.replacen("\"claims\":{", "\"claims\":{\"version\":1,", 1),
        raw.replacen("\"interval\":{", "\"interval\":[{", 1),
    ] {
        assert!(SignedEligibility::parse_canonical(changed.as_bytes()).is_err());
    }
    let key = PublicKey::from_signing_key(&issuer);
    let self_scope = Scope {
        room: "synthetic_self_attestation".into(),
        member: key.clone(),
        issuer: key,
        policy: Policy::new(7, 3)?,
    };
    assert!(MeterSelection::from_scope(&self_scope).is_err());
    Ok(())
}

#[test]
fn unconfigured_earning_or_changed_rate_policy_never_produces_an_unsigned_credit_contribution(
) -> Result<()> {
    let issuer = SigningKey::from_slice(&[71; 32])?;
    let scope = Scope {
        room: "synthetic_unconfigured_meter".into(),
        member: PublicKey::from_signing_key(&SigningKey::from_slice(&[72; 32])?),
        issuer: PublicKey::from_signing_key(&issuer),
        policy: Policy::new(7, 3)?,
    };
    let selection = MeterSelection::from_scope(&scope)?;
    let delta = LocalDelta::between(&sample(1, 0)?, &sample(2, 10_000)?)?;
    let signed = SignedEligibility::issue_reviewed(
        claims(&selection, &delta, 1, 1000, 0)?,
        &selection,
        &delta,
        &issuer,
        10_000,
    )?;
    let mut sequence = EligibilitySequence::start(selection);
    let accepted = sequence.accept(&signed, &delta, 10_000)?;
    assert!(accepted.contribution(&rates(), 0).is_err());
    let raw = serde_json::to_value(&signed)?;
    let mut claims_array = raw.clone();
    let claims = claims_array["claims"].take();
    claims_array["claims"] = serde_json::json!([claims]);
    assert!(SignedEligibility::parse_canonical(&serde_json::to_vec(&claims_array)?).is_err());
    let mut interval_array = raw;
    let interval = interval_array["claims"]["interval"].take();
    interval_array["claims"]["interval"] = serde_json::json!([interval]);
    assert!(SignedEligibility::parse_canonical(&serde_json::to_vec(&interval_array)?).is_err());
    Ok(())
}
