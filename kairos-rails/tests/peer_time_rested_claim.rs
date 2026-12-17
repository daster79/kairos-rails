use anyhow::Result;
use kairos_rails::{
    peer_governance::{Digest, PublicKey},
    peer_time_policy::{
        rested_claim::{EnrollmentClaims, RechargeClaims, SignedEnrollment, SignedRecharge},
        PolicyClaims, SignedPolicy, VerifiedPolicy,
    },
};
use p256::ecdsa::SigningKey;

fn fixture() -> Result<(SigningKey, VerifiedPolicy)> {
    let key = SigningKey::from_slice(&[98; 32])?;
    let claims = PolicyClaims::balanced_candidate(
        "synthetic_rested_claim_room".into(),
        PublicKey::from_signing_key(&key),
    )?;
    let verified = SignedPolicy::issue(claims.clone(), &key)?.verify(
        &claims.room,
        &claims.issuer,
        &claims.id()?,
    )?;
    Ok((key, verified))
}
fn enrollment(policy: &VerifiedPolicy) -> Result<EnrollmentClaims> {
    Ok(EnrollmentClaims {
        version: 1,
        policy: policy.id().clone(),
        account: Digest::hash(b"actual selected account scope"),
        member: PublicKey::from_signing_key(&SigningKey::from_slice(&[99; 32])?),
        previous: Digest::hash(b"actual selected account prefix"),
        at_ms: 1000,
    })
}
fn recharge(policy: &VerifiedPolicy) -> Result<RechargeClaims> {
    let enrolled = enrollment(policy)?;
    Ok(RechargeClaims {
        version: 1,
        policy: enrolled.policy,
        account: enrolled.account,
        member: enrolled.member,
        previous: enrolled.previous,
        sequence: 1,
        start_ms: 1000,
        end_ms: 2000,
        issued_at_ms: 2000,
    })
}

#[test]
fn signed_enrollment_binds_selected_policy_and_original_account_prefix() -> Result<()> {
    let (key, policy) = fixture()?;
    let signed = SignedEnrollment::issue(enrollment(&policy)?, &policy, &key)?;
    let bytes = signed.canonical_bytes()?;
    assert_eq!(SignedEnrollment::parse_canonical(&bytes)?, signed);
    assert_eq!(
        signed
            .verify(&policy.claims().room, &policy.claims().issuer, policy.id())?
            .id(),
        policy.id()
    );
    let mut changed = signed;
    changed.claims.previous = Digest::hash(b"other account prefix");
    assert!(changed
        .verify(&policy.claims().room, &policy.claims().issuer, policy.id())
        .is_err());
    Ok(())
}

#[test]
fn recharge_authenticates_clock_order_scope_and_sequence_without_amount_override() -> Result<()> {
    let (key, policy) = fixture()?;
    let signed = SignedRecharge::issue(recharge(&policy)?, &policy, &key)?;
    let bytes = signed.canonical_bytes()?;
    assert_eq!(SignedRecharge::parse_canonical(&bytes)?, signed);
    assert_eq!(
        signed.verify(&policy)?,
        SignedRecharge::parse_canonical(&bytes)?.verify(&policy)?
    );
    for choice in 0..5 {
        let mut bad = signed.clone();
        match choice {
            0 => bad.claims.account = Digest::hash(b"another account"),
            1 => bad.claims.previous = Digest::hash(b"another prefix"),
            2 => bad.claims.sequence += 1,
            3 => bad.claims.end_ms -= 1,
            _ => {
                bad.claims.member =
                    PublicKey::from_signing_key(&SigningKey::from_slice(&[100; 32])?)
            }
        }
        assert!(bad.verify(&policy).is_err());
    }
    assert!(SignedRecharge::issue(
        recharge(&policy)?,
        &policy,
        &SigningKey::from_slice(&[100; 32])?
    )
    .is_err());
    Ok(())
}

#[test]
fn rested_claim_wires_reject_unknown_duplicate_array_alias_and_overflow() -> Result<()> {
    let (key, policy) = fixture()?;
    let signed = SignedRecharge::issue(recharge(&policy)?, &policy, &key)?;
    let raw = String::from_utf8(signed.canonical_bytes()?)?;
    for bad in [
        raw.replacen("\"version\":1", "\"version\":1,\"version\":1", 1),
        raw.replacen("\"version\":1", "\"version\":1,\"amount\":999", 1),
        raw.replacen("\"claims\":{", "\"claims\":[", 1),
    ] {
        assert!(SignedRecharge::parse_canonical(bad.as_bytes()).is_err());
    }
    let mut claims = recharge(&policy)?;
    claims.issued_at_ms = u64::MAX;
    assert!(SignedRecharge::issue(claims, &policy, &key).is_err());
    let mut claims = recharge(&policy)?;
    claims.start_ms = claims.end_ms;
    assert!(SignedRecharge::issue(claims, &policy, &key).is_err());
    Ok(())
}

#[test]
fn enrollment_rejects_unknown_nested_policy_and_wrong_independent_pins() -> Result<()> {
    let (key, policy) = fixture()?;
    let signed = SignedEnrollment::issue(enrollment(&policy)?, &policy, &key)?;
    let raw = String::from_utf8(signed.canonical_bytes()?)?;
    let malformed = raw.replacen(
        "\"rested_bank_cap\":8",
        "\"rested_bank_cap\":8,\"mint\":true",
        1,
    );
    assert!(SignedEnrollment::parse_canonical(malformed.as_bytes()).is_err());
    assert!(signed
        .verify("another_valid_room", &policy.claims().issuer, policy.id())
        .is_err());
    assert!(signed
        .verify(
            &policy.claims().room,
            &policy.claims().issuer,
            &Digest::hash(b"another policy")
        )
        .is_err());
    Ok(())
}

#[test]
fn welcome_enrollment_and_recharge_use_explicit_matching_version_two_contracts() -> Result<()> {
    let (key, original) = fixture()?;
    let claims = original.claims().clone().with_beginner_welcome(5)?;
    let policy = SignedPolicy::issue(claims.clone(), &key)?.verify(
        &claims.room,
        &claims.issuer,
        &claims.id()?,
    )?;
    let mut enrollment_claims = enrollment(&policy)?;
    enrollment_claims.version = 2;
    let signed = SignedEnrollment::issue(enrollment_claims.clone(), &policy, &key)?;
    assert_eq!(
        SignedEnrollment::parse_canonical(&signed.canonical_bytes()?)?,
        signed
    );
    signed.verify(&claims.room, &claims.issuer, policy.id())?;
    let mut recharge_claims = recharge(&policy)?;
    recharge_claims.version = 2;
    let granted = SignedRecharge::issue(recharge_claims.clone(), &policy, &key)?;
    assert_eq!(
        SignedRecharge::parse_canonical(&granted.canonical_bytes()?)?,
        granted
    );
    granted.verify(&policy)?;
    enrollment_claims.version = 1;
    assert!(SignedEnrollment::issue(enrollment_claims, &policy, &key).is_err());
    recharge_claims.version = 1;
    assert!(SignedRecharge::issue(recharge_claims, &policy, &key).is_err());
    let mut downgraded = granted;
    downgraded.claims.version = 1;
    assert!(downgraded.verify(&policy).is_err());
    let mut downgraded = signed;
    downgraded.claims.version = 1;
    assert!(downgraded
        .verify(&claims.room, &claims.issuer, policy.id())
        .is_err());
    Ok(())
}

#[test]
fn welcome_amount_cannot_be_changed_under_original_enrollment_or_policy_signature() -> Result<()> {
    let (key, original) = fixture()?;
    let claims = original.claims().clone().with_beginner_welcome(5)?;
    let policy = SignedPolicy::issue(claims.clone(), &key)?.verify(
        &claims.room,
        &claims.issuer,
        &claims.id()?,
    )?;
    let mut enrollment_claims = enrollment(&policy)?;
    enrollment_claims.version = 2;
    let mut signed = SignedEnrollment::issue(enrollment_claims, &policy, &key)?;
    signed.policy.claims.beginner_welcome_turns = Some(6);
    signed.claims.policy = signed.policy.claims.id()?;
    let altered_pin = signed.claims.policy.clone();
    // Even selecting the altered pin cannot authenticate the old signatures
    // for a larger allowance; amount changes require a new signed policy.
    assert!(signed
        .verify(&claims.room, &claims.issuer, &altered_pin)
        .is_err());
    Ok(())
}
