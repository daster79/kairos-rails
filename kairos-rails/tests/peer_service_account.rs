#![cfg(unix)]
//! Public synthetic account vectors and rates, not live identities or economics.
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use kairos_rails::{
    crypto,
    peer_governance::{Digest, PublicKey},
    peer_service_time::{
        ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
        ServiceResourceTime, ServiceTariff, SignedServicePolicy, VerifiedServicePolicy,
    },
    peer_turns::{
        Ledger, Limits, Policy, Receipt, ReceiptClaims, Scope, ServicePin, TimeReceiptClaims,
    },
};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
};
const PRIVATE: [u8; 32] = [0x72; 32];
const ROOM: &str = "synthetic-service-legacy-golden";
const AT: u64 = 30 * 86_400_000 + 1000;
fn key(byte: u8) -> SigningKey {
    SigningKey::from_slice(&[byte; 32]).unwrap()
}
fn resources(elapsed: u64) -> ServiceResourceTime {
    ServiceResourceTime {
        elapsed_micros: elapsed,
        cpu_micros: 0,
        ram_mib_micros: 0,
        transferred_bytes: 0,
    }
}
fn claims() -> ServicePolicyClaims {
    ServicePolicyClaims {
        version: 1,
        room: ROOM.into(),
        issuer: PublicKey::from_signing_key(&key(2)),
        tariffs: vec![ServiceTariff {
            kind: ServiceKind::CitedSearch,
            weights: resources(1),
            weighted_resource_time_per_turn: 1000,
            max_resources: resources(1_000_000),
            max_turns_per_job: 1000,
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
            max_turns_per_window: 10000,
            max_consumed_resources: resources(10_000_000),
            max_reservation_lifetime_ms: 1000,
            max_settlement_delay_ms: 60000,
        },
    }
}
fn verified(claims: ServicePolicyClaims, issuer: &SigningKey) -> VerifiedServicePolicy {
    let signed = SignedServicePolicy::issue(claims, issuer).unwrap();
    signed
        .verify(
            &signed.claims.room,
            &signed.claims.issuer,
            &signed.claims.id().unwrap(),
        )
        .unwrap()
}
fn scope(service: Option<ServicePin>) -> Result<Scope> {
    let mut policy = Policy::new(3, 4)?;
    policy.service = service;
    Ok(Scope {
        room: ROOM.into(),
        member: PublicKey::from_signing_key(&key(3)),
        issuer: PublicKey::from_signing_key(&key(2)),
        policy,
    })
}
fn configured() -> Result<(Scope, VerifiedServicePolicy)> {
    let policy = verified(claims(), &key(2));
    let scope = scope(Some(ServicePin {
        policy_id: policy.id().clone(),
    }))?;
    Ok((scope, policy))
}
fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/service-account-legacy-v1.json")).unwrap()
}
fn decrypt(raw: &[u8], scope: &Scope) -> Result<Vec<u8>> {
    let magic = b"KRS-TIME-LEDGER\x01";
    let id = scope.id()?;
    let key = crypto::derive(
        &PRIVATE,
        id.as_str().as_bytes(),
        b"KRS-local-time-ledger-v1",
    )?;
    let cipher = Aes256Gcm::new_from_slice(&*key)?;
    let nonce: [u8; 12] = raw[magic.len()..magic.len() + 12].try_into()?;
    cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &raw[magic.len() + 12..],
                aad: id.as_str().as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("Synthetic record decrypt failed"))
}
fn encrypt_text(plain: &str, scope: &Scope) -> Result<Vec<u8>> {
    let id = scope.id()?;
    let key = crypto::derive(
        &PRIVATE,
        id.as_str().as_bytes(),
        b"KRS-local-time-ledger-v1",
    )?;
    let cipher = Aes256Gcm::new_from_slice(&*key)?;
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).expect("OS randomness unavailable");
    let encrypted = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain.as_bytes(),
                aad: id.as_str().as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("Synthetic record encrypt failed"))?;
    let mut output = b"KRS-TIME-LEDGER\x01".to_vec();
    output.extend(nonce);
    output.extend(encrypted);
    Ok(output)
}
fn record(raw: &[u8], scope: &Scope) -> Result<Value> {
    Ok(serde_json::from_slice(&decrypt(raw, scope)?)?)
}
fn private_write(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[test]
fn service_pin_is_strict_optional_and_absent_policy_bytes_are_unchanged() -> Result<()> {
    let legacy = Policy::new(3, 4)?;
    assert_eq!(
        serde_json::to_string(&legacy)?,
        "{\"version\":1,\"charis_allowance\":3,\"window_days\":4}"
    );
    assert!(legacy.service.is_none());
    let pin = Digest::hash(b"synthetic independent price pin");
    let valid=format!("{{\"version\":1,\"charis_allowance\":3,\"window_days\":4,\"service\":{{\"policy_id\":\"{}\"}}}}",pin.as_str());
    let policy: Policy = serde_json::from_str(&valid)?;
    assert_eq!(policy.service.unwrap().policy_id, pin);
    for value in [
        "null",
        "[]",
        "[\"bad\"]",
        "{}",
        "{\"policy_id\":null}",
        "{\"policy_id\":\"bad\"}",
    ] {
        let raw = format!(
            "{{\"version\":1,\"charis_allowance\":3,\"window_days\":4,\"service\":{value}}}"
        );
        assert!(serde_json::from_str::<Policy>(&raw).is_err());
    }
    let duplicate = valid.replace(
        &format!("\"policy_id\":\"{}\"", pin.as_str()),
        &format!(
            "\"policy_id\":\"{}\",\"policy_id\":\"{}\"",
            pin.as_str(),
            pin.as_str()
        ),
    );
    assert!(serde_json::from_str::<Policy>(&duplicate).is_err());
    let duplicate = valid.replace(
        "\"service\":",
        &format!(
            "\"service\":{{\"policy_id\":\"{}\"}},\"service\":",
            pin.as_str()
        ),
    );
    assert!(serde_json::from_str::<Policy>(&duplicate).is_err());
    let unknown = valid.replace("\"policy_id\":", "\"unknown\":1,\"policy_id\":");
    assert!(serde_json::from_str::<Policy>(&unknown).is_err());
    Ok(())
}

#[test]
fn configured_creation_requires_exact_verified_policy_before_filesystem_mutation() -> Result<()> {
    let (scope, policy) = configured()?;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("absent");
    assert!(Ledger::create(&dir, &PRIVATE, &scope).is_err());
    assert!(!dir.exists());
    assert!(Ledger::create_with_limits(&dir, &PRIVATE, &scope, Limits::default()).is_err());
    assert!(!dir.exists());
    let mut wrong = scope.clone();
    wrong.policy.service.as_mut().unwrap().policy_id = Digest::hash(b"wrong pinned tariff");
    assert!(Ledger::create_with_service_policy(&dir, &PRIVATE, &wrong, &policy).is_err());
    assert!(!dir.exists());
    wrong = scope.clone();
    wrong.room = "another_synthetic_room".into();
    assert!(Ledger::create_with_service_policy(&dir, &PRIVATE, &wrong, &policy).is_err());
    assert!(!dir.exists());
    wrong = scope.clone();
    wrong.issuer = PublicKey::from_signing_key(&key(4));
    assert!(Ledger::create_with_service_policy(&dir, &PRIVATE, &wrong, &policy).is_err());
    assert!(!dir.exists());
    let none = crate::scope(None)?;
    assert!(Ledger::create_with_service_policy(&dir, &PRIVATE, &none, &policy).is_err());
    assert!(!dir.exists());
    let very_small = Limits::new(128, 1)?;
    assert!(Ledger::create_with_service_policy_and_limits(
        &dir, &PRIVATE, &scope, &policy, very_small
    )
    .is_err());
    assert!(!dir.exists());
    Ok(())
}

#[test]
fn exact_full_policy_is_retained_and_reverified_on_open_without_rewriting() -> Result<()> {
    let (scope, policy) = configured()?;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("ledger");
    let mut ledger = Ledger::create_with_service_policy(&dir, &PRIVATE, &scope, &policy)?;
    ledger.claim_charis(AT)?;
    let before = fs::read(dir.join("ledger.bin"))?;
    let saved = record(&before, &scope)?;
    assert_eq!(
        saved["service_policy"],
        serde_json::to_value(policy.envelope())?
    );
    assert_eq!(
        saved["scope"]["policy"]["service"]["policy_id"],
        json!(policy.id())
    );
    assert_eq!(ledger.view(AT)?.balance, 3);
    drop(ledger);
    let reopened = Ledger::open(&dir, &PRIVATE, &scope)?;
    assert_eq!(reopened.view(AT)?.balance, 3);
    assert_eq!(
        reopened
            .quote_service_declared(ServiceKind::CitedSearch, &resources(1001), 0)?
            .quote
            .amount,
        2
    );
    assert_eq!(fs::read(dir.join("ledger.bin"))?, before);
    Ok(())
}

#[test]
fn declared_quote_is_unsigned_read_only_and_never_uses_claimed_history_as_balance() -> Result<()> {
    let (scope, policy) = configured()?;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("ledger");
    let ledger = Ledger::create_with_service_policy(&dir, &PRIVATE, &scope, &policy)?;
    let before = fs::read(dir.join("ledger.bin"))?;
    let view = ledger.view(AT)?;
    let quote = ledger.quote_service_declared(ServiceKind::CitedSearch, &resources(1), 1)?;
    assert!(quote.unsigned);
    assert_eq!(quote.history_source, "caller_declared");
    assert_eq!(quote.accounting_scope, "local_retained_account");
    assert_eq!(quote.account_scope, scope.id()?);
    assert_eq!(quote.quote.amount, 0);
    assert_eq!(quote.quote.accounted_weighted_after, "2");
    assert_eq!(ledger.view(AT)?, view);
    assert_eq!(view.balance, 0);
    assert_eq!(fs::read(dir.join("ledger.bin"))?, before);
    assert!(ledger
        .quote_service_declared(ServiceKind::VocabularyTrain, &resources(1), 0)
        .is_err());
    assert!(ledger
        .quote_service_declared(ServiceKind::CitedSearch, &resources(0), 0)
        .is_err());
    assert_eq!(ledger.view(AT)?, view);
    assert_eq!(fs::read(dir.join("ledger.bin"))?, before);
    Ok(())
}

#[test]
fn guarded_quote_rejects_changed_missing_bytes_and_retains_existing_same_content_limit(
) -> Result<()> {
    for mutation in 0..3 {
        let (scope, policy) = configured()?;
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("ledger");
        let ledger = Ledger::create_with_service_policy(&dir, &PRIVATE, &scope, &policy)?;
        let path = dir.join("ledger.bin");
        match mutation {
            0 => {
                let mut raw = fs::read(&path)?;
                let index = raw.len() - 1;
                raw[index] ^= 1;
                fs::write(&path, raw)?;
            }
            1 => fs::remove_file(&path)?,
            _ => {
                let raw = fs::read(&path)?;
                fs::remove_file(&path)?;
                private_write(&path, &raw)?;
            }
        }
        if mutation == 2 {
            // Content-preserving replacement has the same fingerprint and is
            // accepted by the existing byte guard; no inode-isolation claim.
            assert!(ledger
                .quote_service_declared(ServiceKind::CitedSearch, &resources(1), 0)
                .is_ok());
        } else {
            assert!(ledger
                .quote_service_declared(ServiceKind::CitedSearch, &resources(1), 0)
                .is_err());
        }
    }
    Ok(())
}

#[test]
fn legacy_scope_kdf_record_and_both_receipt_formats_match_preattachment_goldens() -> Result<()> {
    let golden = fixture();
    for kind in ["legacy", "chronos"] {
        let expected = &golden[kind];
        let scope: Scope = serde_json::from_str(expected["scope_bytes"].as_str().unwrap())?;
        assert!(scope.policy.service.is_none());
        assert_eq!(
            serde_json::to_string(&scope.policy)?,
            expected["policy_bytes"]
        );
        assert_eq!(serde_json::to_string(&scope)?, expected["scope_bytes"]);
        assert_eq!(scope.id()?.as_str(), expected["scope_id"]);
        let receipt = Receipt::parse(expected["receipt_bytes"].as_str().unwrap().as_bytes())?;
        assert_eq!(serde_json::to_string(&receipt)?, expected["receipt_bytes"]);
        assert_eq!(receipt.id()?.as_str(), expected["receipt_id"]);
        receipt.verify(&scope, AT)?;
        let reissued = if let Some(contribution) = &receipt.contribution {
            Receipt::issue_time(
                TimeReceiptClaims {
                    room: receipt.room.clone(),
                    member: receipt.member.clone(),
                    issued_at_ms: receipt.issued_at_ms,
                    job: receipt.job.clone(),
                    approved_release: receipt.approved_release.clone(),
                    contribution: contribution.clone(),
                },
                &scope.policy,
                &key(2),
            )?
        } else {
            Receipt::issue(
                ReceiptClaims {
                    room: receipt.room.clone(),
                    member: receipt.member.clone(),
                    window_start_ms: receipt.window_start_ms,
                    issued_at_ms: receipt.issued_at_ms,
                    job: receipt.job.clone(),
                    approved_release: receipt.approved_release.clone(),
                    resources: receipt.resources.clone(),
                    amount: receipt.amount,
                },
                &key(2),
            )?
        };
        assert_eq!(serde_json::to_string(&reissued)?, expected["receipt_bytes"]);
        assert_eq!(reissued.id()?.as_str(), expected["receipt_id"]);
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("ledger");
        let mut ledger = Ledger::create(&dir, &PRIVATE, &scope)?;
        assert_eq!(
            String::from_utf8(decrypt(&fs::read(dir.join("ledger.bin"))?, &scope)?)?,
            expected["empty_record_bytes"]
        );
        ledger.claim_charis(AT)?;
        ledger.accept(&receipt, AT)?;
        assert_eq!(
            String::from_utf8(decrypt(&fs::read(dir.join("ledger.bin"))?, &scope)?)?,
            expected["populated_record_bytes"]
        );
    }
    Ok(())
}

#[test]
fn rails_ciphertexts_open_with_preattachment_account_scope_without_rewrite() -> Result<()> {
    let golden = fixture();
    for kind in ["legacy", "chronos"] {
        let expected = &golden[kind];
        let scope: Scope = serde_json::from_str(expected["scope_bytes"].as_str().unwrap())?;
        let raw = STANDARD.decode(expected["populated_ciphertext_base64"].as_str().unwrap())?;
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("ledger");
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        private_write(&dir.join("process.lock"), &[])?;
        private_write(&dir.join("ledger.bin"), &raw)?;
        let ledger = Ledger::open(&dir, &PRIVATE, &scope)?;
        assert_eq!(json!(ledger.view(AT)?.balance), expected["balance"]);
        assert_eq!(fs::read(dir.join("ledger.bin"))?, raw);
        assert!(ledger
            .quote_service_declared(ServiceKind::CitedSearch, &resources(1), 0)
            .is_err());
    }
    Ok(())
}

#[test]
fn old_account_cannot_silently_gain_lose_or_change_its_service_pin() -> Result<()> {
    let (configured, policy) = configured()?;
    let legacy = scope(None)?;
    assert_ne!(configured.id()?, legacy.id()?);
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("legacy");
    drop(Ledger::create(&dir, &PRIVATE, &legacy)?);
    let before = fs::read(dir.join("ledger.bin"))?;
    assert!(Ledger::open(&dir, &PRIVATE, &configured).is_err());
    assert_eq!(fs::read(dir.join("ledger.bin"))?, before);
    drop(Ledger::open(&dir, &PRIVATE, &legacy)?);
    let dir = temp.path().join("configured");
    drop(Ledger::create_with_service_policy(
        &dir,
        &PRIVATE,
        &configured,
        &policy,
    )?);
    let before = fs::read(dir.join("ledger.bin"))?;
    assert!(Ledger::open(&dir, &PRIVATE, &legacy).is_err());
    let mut changed = configured.clone();
    changed.policy.service.as_mut().unwrap().policy_id = Digest::hash(b"different tariff");
    assert!(Ledger::open(&dir, &PRIVATE, &changed).is_err());
    assert_eq!(fs::read(dir.join("ledger.bin"))?, before);
    Ok(())
}

#[test]
fn missing_malformed_or_mismatched_full_retained_policy_fails_closed_without_repair() -> Result<()>
{
    let (scope, policy) = configured()?;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("ledger");
    drop(Ledger::create_with_service_policy(
        &dir, &PRIVATE, &scope, &policy,
    )?);
    let path = dir.join("ledger.bin");
    let original = record(&fs::read(&path)?, &scope)?;
    let mut cases = Vec::new();
    let mut value = original.clone();
    value.as_object_mut().unwrap().remove("service_policy");
    cases.push(value);
    let mut value = original.clone();
    value["service_policy"] = Value::Null;
    cases.push(value);
    let mut value = original.clone();
    value["service_policy"] = json!([]);
    cases.push(value);
    let mut value = original.clone();
    value["service_policy"]["extra"] = json!(true);
    cases.push(value);
    let mut other = claims();
    other.tariffs[0].weighted_resource_time_per_turn = 1001;
    let different = SignedServicePolicy::issue(other, &key(2))?;
    let mut value = original.clone();
    value["service_policy"] = serde_json::to_value(different)?;
    cases.push(value);
    let mut other = claims();
    other.room = "another_synthetic_room".into();
    let mut value = original.clone();
    value["service_policy"] = serde_json::to_value(SignedServicePolicy::issue(other, &key(2))?)?;
    cases.push(value);
    let mut other = claims();
    other.issuer = PublicKey::from_signing_key(&key(4));
    let foreign = SignedServicePolicy::issue(other, &key(4))?;
    let mut value = original.clone();
    value["service_policy"] = serde_json::to_value(&foreign)?;
    cases.push(value);
    let mut value = original.clone();
    value["service_policy"]["signature"] = json!(foreign.signature);
    cases.push(value);
    for value in cases {
        let raw = encrypt_text(&serde_json::to_string(&value)?, &scope)?;
        private_write(&path, &raw)?;
        assert!(Ledger::open(&dir, &PRIVATE, &scope).is_err());
        assert_eq!(fs::read(&path)?, raw);
    }
    let duplicate = serde_json::to_string(&original)?.replace(
        "\"service_policy\":{\"claims\":{\"version\":1,",
        "\"service_policy\":{\"claims\":{\"version\":1,\"version\":1,",
    );
    assert_ne!(duplicate, serde_json::to_string(&original)?);
    let raw = encrypt_text(&duplicate, &scope)?;
    private_write(&path, &raw)?;
    assert!(Ledger::open(&dir, &PRIVATE, &scope).is_err());
    assert_eq!(fs::read(&path)?, raw);
    Ok(())
}

#[test]
fn unconfigured_record_cannot_retain_a_full_service_envelope() -> Result<()> {
    let scope = scope(None)?;
    let (_, policy) = configured()?;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("ledger");
    drop(Ledger::create(&dir, &PRIVATE, &scope)?);
    let path = dir.join("ledger.bin");
    let mut value = record(&fs::read(&path)?, &scope)?;
    value["service_policy"] = serde_json::to_value(policy.envelope())?;
    let raw = encrypt_text(&serde_json::to_string(&value)?, &scope)?;
    private_write(&path, &raw)?;
    assert!(Ledger::open(&dir, &PRIVATE, &scope).is_err());
    assert_eq!(fs::read(&path)?, raw);
    Ok(())
}

#[test]
fn old_receipts_remain_account_local_and_service_pin_does_not_create_shared_debit_authority(
) -> Result<()> {
    let (configured, policy) = configured()?;
    let legacy = scope(None)?;
    let receipt = Receipt::parse(
        fixture()["legacy"]["receipt_bytes"]
            .as_str()
            .unwrap()
            .as_bytes(),
    )?;
    let temp = tempfile::tempdir()?;
    let mut old = Ledger::create(&temp.path().join("old"), &PRIVATE, &legacy)?;
    let mut new = Ledger::create_with_service_policy(
        &temp.path().join("new"),
        &PRIVATE,
        &configured,
        &policy,
    )?;
    old.accept(&receipt, AT)?;
    new.accept(&receipt, AT)?;
    assert_eq!(old.view(AT)?.balance, 7);
    assert_eq!(new.view(AT)?.balance, 7);
    assert!(!new.view(AT)?.global_consensus);
    assert!(matches!(
        new.accept(&receipt, AT)?,
        kairos_rails::peer_turns::AcceptOutcome::Duplicate { .. }
    ));
    Ok(())
}
