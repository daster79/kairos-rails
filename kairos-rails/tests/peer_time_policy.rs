use anyhow::Result;
use kairos_rails::{
    peer_governance::{Digest, PublicKey},
    peer_time_policy::{PolicyClaims, RequestBudget, RequestClass, SignedPolicy, MAX_BYTES},
    peer_turns::MAX_VALUE,
};
use p256::ecdsa::SigningKey;

fn fixture() -> Result<(SigningKey, PolicyClaims)> {
    let issuer = SigningKey::from_slice(&[93; 32])?;
    let claims = PolicyClaims::balanced_candidate(
        "synthetic_time_trial_room".into(),
        PublicKey::from_signing_key(&issuer),
    )?;
    Ok((issuer, claims))
}

#[test]
fn policy_requires_independent_room_issuer_and_digest_pins() -> Result<()> {
    let (issuer, claims) = fixture()?;
    let signed = SignedPolicy::issue(claims.clone(), &issuer)?;
    let verified = signed.verify(&claims.room, &claims.issuer, &claims.id()?)?;
    assert_eq!(verified.claims(), &claims);
    assert!(signed
        .verify("another_valid_room", &claims.issuer, &claims.id()?)
        .is_err());
    let wrong = PublicKey::from_signing_key(&SigningKey::from_slice(&[94; 32])?);
    assert!(signed.verify(&claims.room, &wrong, &claims.id()?).is_err());
    assert!(signed
        .verify(
            &claims.room,
            &claims.issuer,
            &Digest::hash(b"different policy")
        )
        .is_err());
    assert!(SignedPolicy::issue(claims, &SigningKey::from_slice(&[94; 32])?).is_err());
    Ok(())
}

#[test]
fn policy_canonical_decoder_rejects_duplicate_unknown_array_and_oversize() -> Result<()> {
    let (issuer, claims) = fixture()?;
    let signed = SignedPolicy::issue(claims, &issuer)?;
    let bytes = signed.canonical_bytes()?;
    assert_eq!(SignedPolicy::parse_canonical(&bytes)?, signed);
    let raw = String::from_utf8(bytes)?;
    let duplicate = raw.replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
    let unknown = raw.replacen("\"version\":1", "\"version\":1,\"bonus\":100", 1);
    let alias = raw.replacen("\"claims\":{", "\"claims\":[", 1);
    let whitespace = format!(" {raw}");
    let class_alias = raw.replacen("{\"class\":\"lookup\",\"turns\":1,\"max_input_bytes\":32768,\"max_output_bytes\":8192,\"max_wall_ms\":5000}", "[\"lookup\",1,32768,8192,5000]", 1);
    assert_ne!(class_alias, raw);
    for malformed in [
        duplicate.as_bytes(),
        unknown.as_bytes(),
        alias.as_bytes(),
        class_alias.as_bytes(),
        b"[]",
        b"null",
        whitespace.as_bytes(),
    ] {
        assert!(SignedPolicy::parse_canonical(malformed).is_err());
    }
    assert!(SignedPolicy::parse_canonical(&vec![b' '; MAX_BYTES + 1]).is_err());
    Ok(())
}

#[test]
fn signed_policy_cannot_be_repriced_or_reversioned_after_signature() -> Result<()> {
    let (issuer, claims) = fixture()?;
    let mut signed = SignedPolicy::issue(claims.clone(), &issuer)?;
    signed.claims.sharing_ms_per_turn -= 1;
    // Even a caller independently selecting the altered digest cannot bless an
    // old signature for new rates.
    assert!(signed
        .verify(&claims.room, &claims.issuer, &signed.claims.id()?)
        .is_err());
    signed.claims.version = 2;
    assert!(signed.canonical_bytes().is_err());
    Ok(())
}

#[test]
fn policy_rejects_overflow_zero_denominators_bad_caps_and_ambiguous_classes() -> Result<()> {
    let (_, base) = fixture()?;
    let mut bad = base.clone();
    bad.rested_ms_per_turn = 0;
    assert!(bad.validate().is_err());
    bad = base.clone();
    bad.sharing_ms_per_turn = MAX_VALUE + 1;
    assert!(bad.validate().is_err());
    bad = base.clone();
    bad.wallet_cap = bad.rested_bank_cap - 1;
    assert!(bad.validate().is_err());
    bad = base.clone();
    bad.expiry_days = 2;
    assert!(bad.validate().is_err());
    bad = base.clone();
    bad.classes.push(bad.classes[0].clone());
    assert!(bad.validate().is_err());
    bad = base.clone();
    bad.classes[0].max_wall_ms = 15_001;
    assert!(bad.validate().is_err());
    bad = base;
    bad.classes[0].turns = bad.wallet_cap + 1;
    assert!(bad.validate().is_err());
    Ok(())
}

#[test]
fn quotes_pin_account_request_class_and_declared_resource_ceiling() -> Result<()> {
    let (issuer, claims) = fixture()?;
    let verified = SignedPolicy::issue(claims.clone(), &issuer)?.verify(
        &claims.room,
        &claims.issuer,
        &claims.id()?,
    )?;
    let account = Digest::hash(b"independently selected account");
    let request = Digest::hash(b"specific request bytes");
    for (class, turns) in [
        (RequestClass::Lookup, 1),
        (RequestClass::Short, 2),
        (RequestClass::Medium, 4),
    ] {
        let budget = RequestBudget {
            class,
            input_bytes: 100,
            output_bytes: 200,
            wall_ms: 1000,
        };
        let quote = verified.quote(account.clone(), request.clone(), budget.clone())?;
        assert_eq!(
            (
                quote.policy,
                quote.account,
                quote.request,
                quote.budget,
                quote.maximum_turns
            ),
            (
                claims.id()?,
                account.clone(),
                request.clone(),
                budget,
                turns
            )
        );
    }
    assert!(verified
        .quote(
            account.clone(),
            request.clone(),
            RequestBudget {
                class: RequestClass::Lookup,
                input_bytes: 32 * 1024 + 1,
                output_bytes: 200,
                wall_ms: 1000
            }
        )
        .is_err());
    assert!(verified
        .quote(
            account,
            request,
            RequestBudget {
                class: RequestClass::Lookup,
                input_bytes: 0,
                output_bytes: 200,
                wall_ms: 1000
            }
        )
        .is_err());
    Ok(())
}

#[test]
fn unsupported_request_class_has_no_implicit_price_or_fallback() -> Result<()> {
    let (issuer, mut claims) = fixture()?;
    claims.classes.truncate(1);
    let verified = SignedPolicy::issue(claims.clone(), &issuer)?.verify(
        &claims.room,
        &claims.issuer,
        &claims.id()?,
    )?;
    assert!(verified
        .quote(
            Digest::hash(b"account"),
            Digest::hash(b"request"),
            RequestBudget {
                class: RequestClass::Short,
                input_bytes: 1,
                output_bytes: 1,
                wall_ms: 1
            }
        )
        .is_err());
    Ok(())
}

#[test]
fn welcome_requires_explicit_version_two_selection_and_positive_bounded_amount() -> Result<()> {
    let (issuer, original) = fixture()?;
    assert_eq!(
        (original.version, original.beginner_welcome_turns),
        (1, None)
    );
    assert!(original.clone().with_beginner_welcome(0).is_err());
    assert!(original.clone().with_beginner_welcome(9).is_err());
    let selected = original.clone().with_beginner_welcome(5)?;
    assert_eq!(
        (selected.version, selected.beginner_welcome_turns),
        (2, Some(5))
    );
    assert_ne!(selected.id()?, original.id()?);
    let signed = SignedPolicy::issue(selected.clone(), &issuer)?;
    assert_eq!(
        signed
            .verify(&selected.room, &selected.issuer, &selected.id()?)?
            .claims(),
        &selected
    );
    let mut invalid = original.clone();
    invalid.beginner_welcome_turns = Some(5);
    assert!(invalid.validate().is_err());
    invalid = selected;
    invalid.beginner_welcome_turns = None;
    assert!(invalid.validate().is_err());
    invalid.version = 3;
    assert!(invalid.validate().is_err());
    Ok(())
}

#[test]
fn welcome_absence_keeps_the_original_version_one_policy_wire_bytes() -> Result<()> {
    let (_, claims) = fixture()?;
    let expected = format!(concat!(
        "{{\"version\":1,\"room\":\"synthetic_time_trial_room\",\"issuer\":\"{}\",",
        "\"rested_ms_per_turn\":10800000,\"rested_bank_cap\":8,\"sharing_ms_per_turn\":2400000,",
        "\"sharing_turns_per_day\":24,\"wallet_cap\":32,\"expiry_days\":4,\"classes\":[",
        "{{\"class\":\"lookup\",\"turns\":1,\"max_input_bytes\":32768,\"max_output_bytes\":8192,\"max_wall_ms\":5000}},",
        "{{\"class\":\"short\",\"turns\":2,\"max_input_bytes\":65536,\"max_output_bytes\":16384,\"max_wall_ms\":10000}},",
        "{{\"class\":\"medium\",\"turns\":4,\"max_input_bytes\":262144,\"max_output_bytes\":65536,\"max_wall_ms\":15000}}]}}"
    ), claims.issuer.as_str());
    assert_eq!(serde_json::to_string(&claims)?, expected);
    Ok(())
}

#[test]
fn welcome_optional_wire_rejects_null_alias_float_duplicate_and_version_mismatch() -> Result<()> {
    let (issuer, original) = fixture()?;
    let selected = original.with_beginner_welcome(5)?;
    let raw = String::from_utf8(SignedPolicy::issue(selected, &issuer)?.canonical_bytes()?)?;
    for replacement in [
        "\"beginner_welcome_turns\":null",
        "\"beginner_welcome_turns\":[]",
        "\"beginner_welcome_turns\":true",
        "\"beginner_welcome_turns\":5.0",
        "\"beginner_welcome_turns\":-1",
        "\"beginner_welcome_turns\":5,\"beginner_welcome_turns\":5",
    ] {
        let malformed = raw.replacen("\"beginner_welcome_turns\":5", replacement, 1);
        assert_ne!(malformed, raw);
        assert!(SignedPolicy::parse_canonical(malformed.as_bytes()).is_err());
    }
    let downgrade = raw.replacen("\"version\":2", "\"version\":1", 1);
    assert!(SignedPolicy::parse_canonical(downgrade.as_bytes()).is_err());
    Ok(())
}
