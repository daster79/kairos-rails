#![cfg(unix)]

use anyhow::Result;
use kairos_rails::{
    crypto,
    peer_governance::{Digest, PublicKey},
    peer_turns::{
        AcceptOutcome, CharisOutcome, Ledger, Limits, Policy, Receipt, ReceiptClaims,
        RefundOutcome, Resources, Scope, SpendOutcome, MAX_LEDGER_BYTES, MAX_RECEIPT_BYTES,
        MAX_VALUE,
    },
};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
};

const PRIVATE: [u8; 32] = [0x72; 32];
const DAY: u64 = 86_400_000;
const AT: u64 = 30 * DAY + 1000;

#[test]
fn earning_policy_is_scope_bound_and_legacy_policy_bytes_stay_unchanged() -> Result<()> {
    let legacy = Policy::new(3, 4)?;
    assert_eq!(
        serde_json::to_string(&legacy)?,
        "{\"version\":1,\"charis_allowance\":3,\"window_days\":4}"
    );
    let fixture = Fixture::new(0, 3)?;
    let mut next = fixture.scope.clone();
    next.policy.earning = Some(kairos_rails::peer_chronos::Rates {
        version: 1,
        weights: kairos_rails::peer_chronos::ResourceTime {
            sharing_ms: 1,
            ..Default::default()
        },
        max_resources: kairos_rails::peer_chronos::ResourceTime {
            sharing_ms: 1000,
            ..Default::default()
        },
        resource_time_per_turn: 100,
        max_credit_per_receipt: 10,
        max_credit_per_window: 20,
    });
    next.validate()?;
    assert_ne!(next.id()?, fixture.scope.id()?);
    let ledger = fixture.create()?;
    drop(ledger);
    assert!(Ledger::open(&fixture.directory, &PRIVATE, &next).is_err());
    for raw in [
        "{\"version\":1,\"charis_allowance\":3,\"window_days\":4,\"earning\":null}",
        "{\"version\":1,\"charis_allowance\":3,\"window_days\":4,\"earning\":[]}",
    ] {
        assert!(serde_json::from_str::<Policy>(raw).is_err());
    }
    next.policy
        .earning
        .as_mut()
        .unwrap()
        .max_resources
        .sharing_ms = 3 * DAY + 1;
    assert!(next.validate().is_err());
    Ok(())
}

#[test]
fn configured_earning_policy_cannot_be_bypassed_by_explicit_amount_receipt() -> Result<()> {
    let mut fixture = Fixture::new(0, 3)?;
    fixture.scope.policy.earning = Some(kairos_rails::peer_chronos::Rates {
        version: 1,
        weights: kairos_rails::peer_chronos::ResourceTime {
            sharing_ms: 1,
            ..Default::default()
        },
        max_resources: kairos_rails::peer_chronos::ResourceTime {
            sharing_ms: 1000,
            ..Default::default()
        },
        resource_time_per_turn: 100,
        max_credit_per_receipt: 10,
        max_credit_per_window: 20,
    });
    let mut ledger = fixture.create()?;
    let receipt = fixture.receipt("bypass", 9, AT)?;
    let before = fixture.raw()?;
    assert!(ledger.accept(&receipt, AT).is_err());
    assert_eq!(fixture.raw()?, before);
    assert_eq!(ledger.view(AT)?.balance, 0);
    Ok(())
}

struct Fixture {
    _temp: tempfile::TempDir,
    directory: PathBuf,
    issuer: SigningKey,
    scope: Scope,
}
impl Fixture {
    fn new(charis: u64, days: u8) -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let issuer = SigningKey::from_slice(&[2; 32])?;
        let member = SigningKey::from_slice(&[3; 32])?;
        let scope = Scope {
            room: "peer-time-ledger-room".into(),
            member: PublicKey::from_signing_key(&member),
            issuer: PublicKey::from_signing_key(&issuer),
            policy: Policy::new(charis, days)?,
        };
        Ok(Self {
            directory: temp.path().join("ledger"),
            _temp: temp,
            issuer,
            scope,
        })
    }
    fn create(&self) -> Result<Ledger> {
        Ledger::create(&self.directory, &PRIVATE, &self.scope)
    }
    fn open(&self) -> Result<Ledger> {
        Ledger::open(&self.directory, &PRIVATE, &self.scope)
    }
    fn raw(&self) -> Result<Vec<u8>> {
        Ok(fs::read(self.directory.join("ledger.bin"))?)
    }
    fn claims(&self, job: &str, amount: u64, at: u64) -> Result<ReceiptClaims> {
        Ok(ReceiptClaims {
            room: self.scope.room.clone(),
            member: self.scope.member.clone(),
            window_start_ms: self.scope.policy.window_start(at)?,
            issued_at_ms: at,
            job: Digest::hash(job),
            approved_release: Digest::hash("approved-startup-release"),
            resources: Resources {
                cpu_ms: 7,
                wall_ms: 12,
                served_bytes: 127,
                stored_bytes: 512,
                availability_ms: 12,
            },
            amount,
        })
    }
    fn receipt(&self, job: &str, amount: u64, at: u64) -> Result<Receipt> {
        Receipt::issue(self.claims(job, amount, at)?, &self.issuer)
    }
}

#[test]
fn policy_has_explicit_charis_and_three_or_four_day_windows_without_conversion_rates() -> Result<()>
{
    for days in [3, 4] {
        let policy = Policy::new(17, days)?;
        let period = u64::from(days) * DAY;
        assert_eq!(policy.window_start(period - 1)?, 0);
        assert_eq!(policy.window_start(period)?, period);
        assert_eq!(policy.window_end(period)?, 2 * period);
    }
    assert!(Policy::new(1, 2).is_err());
    assert!(Policy::new(1, 5).is_err());
    assert!(Policy::new(MAX_VALUE + 1, 3).is_err());
    let resources = Resources {
        cpu_ms: MAX_VALUE + 1,
        ..Resources::default()
    };
    assert!(resources.validate().is_err());
    let fixture = Fixture::new(0, 3)?;
    let ledger = fixture.create()?;
    assert_eq!(ledger.view(AT)?.balance, 0);
    assert!(!ledger.view(AT)?.charis_claimed);
    assert_eq!(ledger.issuer(), &fixture.scope.issuer);
    assert_eq!(ledger.member(), &fixture.scope.member);
    assert_eq!(ledger.room(), fixture.scope.room);
    Ok(())
}

#[test]
fn pinned_receipt_signature_binds_every_claim_without_mutating_on_tamper() -> Result<()> {
    let fixture = Fixture::new(0, 3)?;
    let mut ledger = fixture.create()?;
    let receipt = fixture.receipt("job-a", 5, AT)?;
    let mut cases = Vec::new();
    macro_rules! tamper {
        ($field:ident,$value:expr) => {{
            let mut bad = receipt.clone();
            bad.$field = $value;
            cases.push(bad);
        }};
    }
    tamper!(version, 2);
    tamper!(room, "another-time-room".into());
    tamper!(
        member,
        PublicKey::from_signing_key(&SigningKey::from_slice(&[4; 32])?)
    );
    tamper!(
        issuer,
        PublicKey::from_signing_key(&SigningKey::from_slice(&[5; 32])?)
    );
    tamper!(window_start_ms, receipt.window_start_ms + 1);
    tamper!(issued_at_ms, receipt.issued_at_ms - 1);
    tamper!(job, Digest::hash("another-job"));
    tamper!(approved_release, Digest::hash("unapproved-release"));
    tamper!(amount, 6);
    for field in 0..5 {
        let mut bad = receipt.clone();
        match field {
            0 => bad.resources.cpu_ms += 1,
            1 => bad.resources.wall_ms += 1,
            2 => bad.resources.served_bytes += 1,
            3 => bad.resources.stored_bytes += 1,
            _ => bad.resources.availability_ms += 1,
        }
        cases.push(bad);
    }
    let other = SigningKey::from_slice(&[6; 32])?;
    cases.push(Receipt::issue(fixture.claims("job-a", 5, AT)?, &other)?);
    let raw = fixture.raw()?;
    for bad in cases {
        assert!(ledger.accept(&bad, AT).is_err());
        assert_eq!(fixture.raw()?, raw);
        assert_eq!(ledger.view(AT)?.balance, 0);
    }
    assert!(matches!(
        ledger.accept(&receipt, AT)?,
        AcceptOutcome::Credited { amount: 5, .. }
    ));
    assert_eq!(ledger.view(AT)?.balance, 5);
    Ok(())
}

#[test]
fn receipt_input_is_strict_bounded_and_preserves_duplicate_field_rejection() -> Result<()> {
    let fixture = Fixture::new(0, 3)?;
    let receipt = fixture.receipt("job-a", 5, AT)?;
    let raw = serde_json::to_vec(&receipt)?;
    assert_eq!(Receipt::parse(&raw)?, receipt);
    let mut unknown = serde_json::to_value(&receipt)?;
    unknown["unknown"] = json!(true);
    assert!(Receipt::parse(&serde_json::to_vec(&unknown)?).is_err());
    let duplicate =
        String::from_utf8(raw.clone())?.replace("\"amount\":5", "\"amount\":5,\"amount\":5");
    assert!(Receipt::parse(duplicate.as_bytes()).is_err());
    for value in [
        json!([]),
        json!(null),
        json!({"amount":-1}),
        json!({"signature":"A".repeat(86)}),
    ] {
        assert!(Receipt::parse(&serde_json::to_vec(&value)?).is_err());
    }
    let mut oversized = raw;
    oversized.resize(MAX_RECEIPT_BYTES + 1, b' ');
    assert!(Receipt::parse(&oversized).is_err());
    Ok(())
}

#[test]
fn receipt_and_job_replay_are_retained_across_restart_and_new_windows() -> Result<()> {
    let fixture = Fixture::new(0, 3)?;
    let mut ledger = fixture.create()?;
    let receipt = fixture.receipt("job-a", 5, AT)?;
    ledger.accept(&receipt, AT)?;
    let raw = fixture.raw()?;
    assert!(matches!(
        ledger.accept(&receipt, AT + 1)?,
        AcceptOutcome::Duplicate { .. }
    ));
    assert_eq!(fixture.raw()?, raw);
    drop(ledger);
    let mut ledger = fixture.open()?;
    assert!(matches!(
        ledger.accept(&receipt, AT + 1)?,
        AcceptOutcome::Duplicate { .. }
    ));
    let conflicting = fixture.receipt("job-a", 6, AT + 1)?;
    assert!(ledger.accept(&conflicting, AT + 1).is_err());
    let next = fixture.scope.policy.window_end(AT)?;
    assert!(ledger.accept(&receipt, next).is_err());
    let recycled = fixture.receipt("job-a", 5, next)?;
    assert!(ledger.accept(&recycled, next).is_err());
    assert_eq!(fixture.raw()?, raw);
    assert_eq!(ledger.view(next)?.balance, 0);
    assert_eq!(ledger.view(next)?.receipts, 1);
    Ok(())
}

#[test]
fn charis_is_explicit_once_per_retained_account_and_does_not_renew_at_expiry() -> Result<()> {
    let fixture = Fixture::new(9, 3)?;
    let mut ledger = fixture.create()?;
    let raw = fixture.raw()?;
    assert_eq!(ledger.view(AT)?.balance, 0);
    assert_eq!(fixture.raw()?, raw);
    assert_eq!(
        ledger.claim_charis(AT)?,
        CharisOutcome::Granted { amount: 9 }
    );
    let raw = fixture.raw()?;
    assert_eq!(ledger.claim_charis(AT + 1)?, CharisOutcome::Duplicate);
    assert_eq!(fixture.raw()?, raw);
    let next = fixture.scope.policy.window_end(AT)?;
    drop(ledger);
    let mut ledger = fixture.open()?;
    assert_eq!(ledger.view(next)?.balance, 0);
    assert!(ledger.view(next)?.charis_claimed);
    assert_eq!(ledger.claim_charis(next)?, CharisOutcome::Duplicate);
    assert_eq!(fixture.raw()?, raw);
    Ok(())
}

#[test]
fn spend_and_refund_are_atomic_idempotent_and_survive_restart() -> Result<()> {
    let fixture = Fixture::new(10, 3)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let operation = Digest::hash("local-search-operation");
    assert_eq!(ledger.spend(&operation, 6, AT + 1)?, SpendOutcome::Spent);
    let raw = fixture.raw()?;
    assert_eq!(
        ledger.spend(&operation, 6, AT + 2)?,
        SpendOutcome::Duplicate { refunded: false }
    );
    assert!(ledger.spend(&operation, 5, AT + 2).is_err());
    assert!(ledger
        .spend(&Digest::hash("insufficient"), 5, AT + 2)
        .is_err());
    assert!(ledger.refund(&Digest::hash("unknown"), AT + 2).is_err());
    assert_eq!(fixture.raw()?, raw);
    drop(ledger);
    let mut ledger = fixture.open()?;
    assert_eq!(ledger.view(AT + 3)?.balance, 4);
    assert_eq!(
        ledger.refund(&operation, AT + 3)?,
        RefundOutcome::Refunded { amount: 6 }
    );
    let raw = fixture.raw()?;
    assert_eq!(ledger.refund(&operation, AT + 4)?, RefundOutcome::Duplicate);
    assert_eq!(
        ledger.spend(&operation, 6, AT + 4)?,
        SpendOutcome::Duplicate { refunded: true }
    );
    assert_eq!(fixture.raw()?, raw);
    assert_eq!(ledger.view(AT + 4)?.balance, 10);
    assert_eq!(ledger.view(AT + 4)?.spends, 1);
    assert_eq!(ledger.view(AT + 4)?.refunds, 1);
    Ok(())
}

#[test]
fn exact_window_expiry_changes_view_revision_and_refunds_never_revive_expired_credit() -> Result<()>
{
    for days in [3, 4] {
        let fixture = Fixture::new(10, days)?;
        let mut ledger = fixture.create()?;
        ledger.claim_charis(AT)?;
        let operation = Digest::hash("expired-operation");
        ledger.spend(&operation, 6, AT + 1)?;
        let end = fixture.scope.policy.window_end(AT)?;
        let previous = ledger.view(end - 1)?;
        assert_eq!(previous.balance, 4);
        let expired = ledger.view(end)?;
        assert_eq!(expired.balance, 0);
        assert_ne!(previous.revision, expired.revision);
        assert_eq!(ledger.refund(&operation, end)?, RefundOutcome::Expired);
        assert_eq!(ledger.view(end)?.balance, 0);
        ledger.accept(&fixture.receipt("new-job", 7, end)?, end)?;
        assert_eq!(
            ledger.refund(&operation, end + 1)?,
            RefundOutcome::Duplicate
        );
        assert_eq!(ledger.view(end + 1)?.balance, 7);
        assert!(ledger.view(AT).is_err());
        assert!(ledger.spend(&Digest::hash("rewound"), 1, AT).is_err());
        drop(ledger);
        assert_eq!(fixture.open()?.view(end + 1)?.balance, 7);
    }
    Ok(())
}

#[test]
fn entry_byte_and_balance_caps_reject_without_poisoning_valid_state() -> Result<()> {
    let fixture = Fixture::new(1, 3)?;
    let mut ledger = Ledger::create_with_limits(
        &fixture.directory,
        &PRIVATE,
        &fixture.scope,
        Limits::new(MAX_LEDGER_BYTES, 1)?,
    )?;
    ledger.claim_charis(AT)?;
    let raw = fixture.raw()?;
    assert!(ledger
        .accept(&fixture.receipt("job-a", 2, AT)?, AT)
        .is_err());
    assert_eq!(fixture.raw()?, raw);
    assert_eq!(ledger.view(AT)?.balance, 1);
    assert_eq!(ledger.claim_charis(AT)?, CharisOutcome::Duplicate);

    let baseline = Fixture::new(0, 3)?;
    drop(baseline.create()?);
    let limit = baseline.raw()?.len() as u64 + 16;
    let small = Fixture::new(0, 3)?;
    let mut ledger = Ledger::create_with_limits(
        &small.directory,
        &PRIVATE,
        &small.scope,
        Limits::new(limit, 10)?,
    )?;
    let raw = small.raw()?;
    assert!(ledger.accept(&small.receipt("job-a", 2, AT)?, AT).is_err());
    assert_eq!(small.raw()?, raw);
    assert_eq!(ledger.view(AT)?.balance, 0);

    let large = Fixture::new(MAX_VALUE, 3)?;
    let mut ledger = large.create()?;
    ledger.claim_charis(AT)?;
    let raw = large.raw()?;
    assert!(ledger
        .accept(&large.receipt("overflow", 1, AT)?, AT)
        .is_err());
    assert_eq!(large.raw()?, raw);
    assert_eq!(ledger.view(AT)?.balance, MAX_VALUE);
    Ok(())
}

#[test]
fn retained_only_private_files_and_process_lock_never_migrate_or_recreate_missing_state(
) -> Result<()> {
    let fixture = Fixture::new(9, 3)?;
    assert!(fixture.open().is_err());
    assert!(!fixture.directory.exists());
    let ledger = fixture.create()?;
    assert!(fixture.open().is_err());
    assert!(fixture.create().is_err());
    let names = fs::read_dir(&fixture.directory)?
        .map(|entry| entry.unwrap().file_name())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        names,
        std::collections::BTreeSet::from(["process.lock".into(), "ledger.bin".into()])
    );
    for path in [
        &fixture.directory,
        &fixture.directory.join("process.lock"),
        &fixture.directory.join("ledger.bin"),
    ] {
        assert_eq!(fs::metadata(path)?.permissions().mode() & 0o077, 0);
    }
    let encoded = serde_json::to_vec(&ledger.view(AT)?)?;
    assert!(!String::from_utf8(encoded)?.contains(fixture.directory.to_str().unwrap()));
    assert!(!String::from_utf8_lossy(&fixture.raw()?).contains("charis_allowance"));
    assert_eq!(ledger.view(AT)?.status, "local_authority");
    assert!(!ledger.view(AT)?.global_consensus);
    drop(ledger);
    fs::remove_file(fixture.directory.join("ledger.bin"))?;
    assert!(fixture.open().is_err());
    assert!(fixture.create().is_err());
    assert!(!fixture.directory.join("ledger.bin").exists());

    let hosted = Fixture::new(1, 3)?;
    fs::create_dir(&hosted.directory)?;
    fs::write(
        hosted.directory.join("hosted.sqlite"),
        b"not a migration source",
    )?;
    assert!(hosted.open().is_err());
    assert!(hosted.create().is_err());
    assert_eq!(
        fs::read(hosted.directory.join("hosted.sqlite"))?,
        b"not a migration source"
    );
    Ok(())
}

#[test]
fn wrong_key_scope_policy_corruption_and_truncation_reject_without_repair() -> Result<()> {
    let fixture = Fixture::new(9, 3)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let good = fixture.raw()?;
    drop(ledger);
    assert!(Ledger::open(&fixture.directory, &[0; 32], &fixture.scope).is_err());
    for field in 0..4 {
        let mut scope = fixture.scope.clone();
        match field {
            0 => scope.room = "wrong-ledger-room".into(),
            1 => scope.policy = Policy::new(10, 3)?,
            2 => scope.member = PublicKey::from_signing_key(&SigningKey::from_slice(&[7; 32])?),
            _ => scope.issuer = PublicKey::from_signing_key(&SigningKey::from_slice(&[8; 32])?),
        }
        assert!(Ledger::open(&fixture.directory, &PRIVATE, &scope).is_err());
        assert_eq!(fixture.raw()?, good);
    }
    let mut corrupt = good.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    for bad in [Vec::new(), good[..good.len() - 1].to_vec(), corrupt] {
        fs::write(fixture.directory.join("ledger.bin"), &bad)?;
        assert!(fixture.open().is_err());
        assert_eq!(fixture.raw()?, bad);
    }
    fs::write(fixture.directory.join("ledger.bin"), good)?;
    assert_eq!(fixture.open()?.view(AT)?.balance, 9);
    Ok(())
}

#[test]
fn disk_replacement_poisoning_and_partial_commits_require_explicit_reopen() -> Result<()> {
    let fixture = Fixture::new(9, 3)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let good = fixture.raw()?;
    let mut changed = good.clone();
    *changed.last_mut().unwrap() ^= 1;
    fs::write(fixture.directory.join("ledger.bin"), changed)?;
    assert!(ledger.view(AT).is_err());
    assert!(ledger.spend(&Digest::hash("blocked"), 1, AT).is_err());
    fs::write(fixture.directory.join("ledger.bin"), &good)?;
    assert!(ledger.view(AT).is_err());
    drop(ledger);
    assert_eq!(fixture.open()?.view(AT)?.balance, 9);
    let leftover = fixture.directory.join(".commit-interrupted.tmp");
    fs::write(&leftover, b"partial")?;
    fs::set_permissions(&leftover, fs::Permissions::from_mode(0o600))?;
    assert!(fixture.open().is_err());
    assert_eq!(fs::read(leftover)?, b"partial");
    assert_eq!(fixture.raw()?, good);
    Ok(())
}

#[test]
fn symlink_hardlink_private_mode_and_lock_inode_replacement_fail_closed() -> Result<()> {
    let fixture = Fixture::new(9, 3)?;
    let ledger = fixture.create()?;
    let alias = fixture._temp.path().join("alias");
    symlink(&fixture.directory, &alias)?;
    assert!(Ledger::open(&alias, &PRIVATE, &fixture.scope).is_err());
    let record_alias = fixture._temp.path().join("record-alias");
    fs::hard_link(fixture.directory.join("ledger.bin"), &record_alias)?;
    assert!(ledger.view(AT).is_err());
    fs::remove_file(record_alias)?;
    assert!(ledger.view(AT).is_ok());
    let lock = fixture.directory.join("process.lock");
    fs::rename(&lock, fixture._temp.path().join("old-process.lock"))?;
    fs::write(&lock, [])?;
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600))?;
    assert!(ledger.view(AT).is_err());
    drop(ledger);
    fs::set_permissions(
        fixture.directory.join("ledger.bin"),
        fs::Permissions::from_mode(0o644),
    )?;
    assert!(fixture.open().is_err());
    fs::set_permissions(
        fixture.directory.join("ledger.bin"),
        fs::Permissions::from_mode(0o600),
    )?;
    fs::set_permissions(&fixture.directory, fs::Permissions::from_mode(0o755))?;
    assert!(fixture.open().is_err());
    fs::set_permissions(&fixture.directory, fs::Permissions::from_mode(0o700))?;
    assert!(fixture.open().is_ok());
    Ok(())
}

fn forge_record(fixture: &Fixture, bytes: &[u8], edit: impl FnOnce(&mut Value)) -> Result<Vec<u8>> {
    use aes_gcm::{
        aead::{Aead, KeyInit, Payload},
        Aes256Gcm, Nonce,
    };
    let magic = b"KRS-TIME-LEDGER\x01";
    let id = fixture.scope.id()?;
    let key = crypto::derive(
        &PRIVATE,
        id.as_str().as_bytes(),
        b"KRS-local-time-ledger-v1",
    )?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).unwrap();
    let nonce: [u8; 12] = bytes[magic.len()..magic.len() + 12].try_into()?;
    let plain = cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &bytes[magic.len() + 12..],
                aad: id.as_str().as_bytes(),
            },
        )
        .unwrap();
    let mut record: Value = serde_json::from_slice(&plain)?;
    edit(&mut record);
    let nonce = [0x91; 12];
    let encrypted = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &serde_json::to_vec(&record)?,
                aad: id.as_str().as_bytes(),
            },
        )
        .unwrap();
    let mut output = magic.to_vec();
    output.extend(nonce);
    output.extend(encrypted);
    Ok(output)
}

#[test]
fn encryption_key_holder_cannot_forge_issuer_authority_or_invalid_accounting_replay() -> Result<()>
{
    let fixture = Fixture::new(9, 3)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    ledger.accept(&fixture.receipt("job-a", 5, AT)?, AT)?;
    let good = fixture.raw()?;
    drop(ledger);
    for variant in 0..4 {
        let forged = forge_record(&fixture, &good, |record| match variant {
            0 => record["entries"][1]["receipt"]["amount"] = json!(999),
            1 => {
                let duplicate = record["entries"][0].clone();
                record["entries"].as_array_mut().unwrap().push(duplicate);
            }
            2 => record["entries"]
                .as_array_mut()
                .unwrap()
                .push(json!({"kind":"refund","at_ms":AT,"operation":Digest::hash("never-spent")})),
            _ => record["trusted_balance"] = json!(999),
        })?;
        fs::write(fixture.directory.join("ledger.bin"), &forged)?;
        assert!(fixture.open().is_err());
        assert_eq!(fixture.raw()?, forged);
    }
    fs::write(fixture.directory.join("ledger.bin"), good)?;
    assert_eq!(fixture.open()?.view(AT)?.balance, 14);
    Ok(())
}

fn retained_copy(source: &Path, target: &Path) -> Result<()> {
    fs::create_dir(target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(0o700))?;
    for name in ["ledger.bin", "process.lock"] {
        fs::copy(source.join(name), target.join(name))?;
    }
    Ok(())
}

#[test]
fn complete_valid_backup_and_clones_explicitly_do_not_provide_global_double_spend_prevention(
) -> Result<()> {
    let fixture = Fixture::new(9, 3)?;
    let mut original = fixture.create()?;
    let old = fixture.raw()?;
    let clone_dir = fixture._temp.path().join("cloned-ledger");
    retained_copy(&fixture.directory, &clone_dir)?;
    let mut cloned = Ledger::open(&clone_dir, &PRIVATE, &fixture.scope)?;
    let receipt = fixture.receipt("same-global-job", 5, AT)?;
    let operation = Digest::hash("same-global-spend");
    for ledger in [&mut original, &mut cloned] {
        assert_eq!(
            ledger.claim_charis(AT)?,
            CharisOutcome::Granted { amount: 9 }
        );
        assert!(matches!(
            ledger.accept(&receipt, AT)?,
            AcceptOutcome::Credited { amount: 5, .. }
        ));
        assert_eq!(ledger.spend(&operation, 14, AT)?, SpendOutcome::Spent);
        assert_eq!(ledger.view(AT)?.balance, 0);
        assert!(!ledger.view(AT)?.global_consensus);
    }
    drop(original);
    fs::write(fixture.directory.join("ledger.bin"), old)?;
    let mut restored = fixture.open()?;
    // A complete authenticated old state is valid under the same local pins.
    // No protected external monotonic anchor detects the erased operations.
    assert_eq!(
        restored.claim_charis(AT)?,
        CharisOutcome::Granted { amount: 9 }
    );
    assert!(matches!(
        restored.accept(&receipt, AT)?,
        AcceptOutcome::Credited { amount: 5, .. }
    ));
    assert_eq!(restored.spend(&operation, 14, AT)?, SpendOutcome::Spent);
    Ok(())
}

#[test]
#[ignore = "Requires an unprivileged Unix process; root bypasses directory write denial"]
fn denied_atomic_write_preserves_previous_ledger_and_requires_reopen() -> Result<()> {
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "Run this test explicitly under an unprivileged Unix account"
    );
    let fixture = Fixture::new(9, 3)?;
    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let good = fixture.raw()?;
    fs::set_permissions(&fixture.directory, fs::Permissions::from_mode(0o500))?;
    let result = ledger.spend(&Digest::hash("denied-write"), 1, AT);
    fs::set_permissions(&fixture.directory, fs::Permissions::from_mode(0o700))?;
    let error = result.unwrap_err();
    assert!(
        format!("{error:#}").contains("mode 0700")
            || error.chain().any(|cause| cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)),
        "unexpected error on read-only 0o500 ledger directory: {error:#}"
    );
    assert_eq!(fixture.raw()?, good);
    assert!(ledger.view(AT).is_err());
    drop(ledger);
    assert_eq!(fixture.open()?.view(AT)?.balance, 9);
    Ok(())
}

#[test]
fn write_byte_limit_preserves_retained_balance_and_allows_exact_fit_and_replay() -> Result<()> {
    let fixture = Fixture::new(10, 3)?;
    let operation = Digest::hash("write-quota-spend");
    let measurement = fixture._temp.path().join("measurement");
    let mut measuring = Ledger::create(&measurement, &PRIVATE, &fixture.scope)?;
    measuring.claim_charis(AT)?;
    measuring.spend(&operation, 1, AT)?;
    let exact_bytes = fs::metadata(measurement.join("ledger.bin"))?.len();
    drop(measuring);

    let mut ledger = fixture.create()?;
    ledger.claim_charis(AT)?;
    let before = fixture.raw()?;
    let before_view = ledger.view(AT)?;
    ledger.set_write_byte_limit(exact_bytes - 1)?;
    assert!(ledger.spend(&operation, 1, AT).is_err());
    assert_eq!(fixture.raw()?, before);
    assert_eq!(ledger.view(AT)?, before_view);
    assert_eq!(fs::read_dir(&fixture.directory)?.count(), 2);
    assert_eq!(ledger.claim_charis(AT)?, CharisOutcome::Duplicate);

    ledger.set_write_byte_limit(exact_bytes)?;
    assert_eq!(ledger.spend(&operation, 1, AT)?, SpendOutcome::Spent);
    assert_eq!(fixture.raw()?.len() as u64, exact_bytes);
    let after = fixture.raw()?;
    let after_view = ledger.view(AT)?;
    assert_eq!(after_view.balance, 9);
    assert!(ledger.set_write_byte_limit(0).is_err());
    assert!(ledger.set_write_byte_limit(MAX_LEDGER_BYTES + 1).is_err());
    assert!(ledger.refund(&operation, AT).is_err());
    assert_eq!(fixture.raw()?, after);
    assert_eq!(ledger.view(AT)?, after_view);

    // Lowering below the existing record must not invalidate history/duplicates.
    ledger.set_write_byte_limit(1)?;
    assert_eq!(ledger.view(AT)?, after_view);
    assert_eq!(
        ledger.spend(&operation, 1, AT)?,
        SpendOutcome::Duplicate { refunded: false }
    );
    assert_eq!(ledger.claim_charis(AT)?, CharisOutcome::Duplicate);
    assert_eq!(fixture.raw()?, after);
    assert_eq!(fs::read_dir(&fixture.directory)?.count(), 2);
    drop(ledger);
    let mut ledger = fixture.open()?;
    ledger.set_write_byte_limit(1)?;
    assert_eq!(ledger.view(AT)?, after_view);
    assert_eq!(
        ledger.spend(&operation, 1, AT)?,
        SpendOutcome::Duplicate { refunded: false }
    );
    ledger.set_write_byte_limit(MAX_LEDGER_BYTES)?;
    assert_eq!(
        ledger.refund(&operation, AT)?,
        RefundOutcome::Refunded { amount: 1 }
    );
    assert_eq!(ledger.view(AT)?.balance, 10);
    assert_eq!(fs::read_dir(&fixture.directory)?.count(), 2);
    Ok(())
}

#[test]
fn compact_settled_windows_frees_entries_and_bytes_and_blocks_prior_window_replay_across_reopen(
) -> Result<()> {
    let fixture = Fixture::new(10, 3)?;
    let limits = Limits::new(MAX_LEDGER_BYTES, 12)?;
    let mut ledger =
        Ledger::create_with_limits(&fixture.directory, &PRIVATE, &fixture.scope, limits)?;

    // Window 1: 8 entries (1 Charis + 4 receipts + 2 spends + 1 refund)
    let w1 = AT;
    ledger.claim_charis(w1)?;
    let old_receipt_w1 = fixture.receipt("w1-job-0", 5, w1 + 1)?;
    ledger.accept(&old_receipt_w1, w1 + 1)?;
    for idx in 1..4u64 {
        ledger.accept(
            &fixture.receipt(&format!("w1-job-{idx}"), 5, w1 + 1 + idx)?,
            w1 + 1 + idx,
        )?;
    }
    let op_refunded = Digest::hash("w1-spend-refunded");
    let op_spent = Digest::hash("w1-spend-kept");
    ledger.spend(&op_refunded, 4, w1 + 10)?;
    ledger.spend(&op_spent, 4, w1 + 11)?;
    assert_eq!(
        ledger.refund(&op_refunded, w1 + 12)?,
        RefundOutcome::Refunded { amount: 4 }
    );

    // Window 2: 4 entries (3 receipts + 1 spend) -> total 12 entries (fills max_entries = 12!)
    let w2 = fixture.scope.policy.window_end(w1)?;
    let old_receipt_w2 = fixture.receipt("w2-job-0", 5, w2 + 1)?;
    ledger.accept(&old_receipt_w2, w2 + 1)?;
    ledger.accept(&fixture.receipt("w2-job-1", 5, w2 + 2)?, w2 + 2)?;
    ledger.accept(&fixture.receipt("w2-job-2", 5, w2 + 3)?, w2 + 3)?;
    ledger.spend(&Digest::hash("w2-spend-0"), 5, w2 + 4)?;
    assert_eq!(ledger.retained_entry_count()?, 12);

    // Window 3: uncompacted ledger hits max_entries = 12 cap and rejects the 13th entry.
    let w3 = fixture.scope.policy.window_end(w2)?;
    let w3_receipt_1 = fixture.receipt("w3-job-1", 7, w3 + 10)?;
    assert!(ledger.accept(&w3_receipt_1, w3 + 10).is_err());

    // Compaction at W3 archives all 12 settled entries from W1 & W2 and frees entry/byte headroom.
    let receipt = ledger.compact_settled_windows(w3)?;
    assert_eq!(receipt.newly_archived_entries, 12);
    assert_eq!(receipt.archived_entry_count, 12);
    assert_eq!(receipt.retained_entry_count, 0);
    assert_eq!(receipt.min_compacted_window_start_ms, w3);
    assert!(receipt.bytes_after < receipt.bytes_before);
    assert_eq!(ledger.retained_entry_count()?, 0);

    // Idempotent second compaction in the same window is a zero-rewrite no-op.
    let raw_after_compact = fixture.raw()?;
    let noop = ledger.compact_settled_windows(w3 + 1)?;
    assert_eq!(noop.newly_archived_entries, 0);
    assert_eq!(noop.archived_entry_count, 12);
    assert_eq!(fixture.raw()?, raw_after_compact);

    // New W3 activity succeeds past the previously exhausted entry cap.
    assert!(matches!(
        ledger.accept(&w3_receipt_1, w3 + 10)?,
        AcceptOutcome::Credited { amount: 7, .. }
    ));
    let w3_receipt_2 = fixture.receipt("w3-job-2", 6, w3 + 11)?;
    ledger.accept(&w3_receipt_2, w3 + 11)?;
    let w3_spend = Digest::hash("w3-spend-0");
    assert_eq!(ledger.spend(&w3_spend, 4, w3 + 12)?, SpendOutcome::Spent);
    assert_eq!(ledger.retained_entry_count()?, 3);

    let expected_view = ledger.view(w3 + 20)?;
    assert_eq!(expected_view.balance, 9);
    assert!(expected_view.charis_claimed);
    assert_eq!(expected_view.receipts, 9);
    assert_eq!(expected_view.spends, 4);
    assert_eq!(expected_view.refunds, 1);

    // Cold reopen preserves exact balance, cumulative totals, checkpoint metadata, and anti-replay.
    drop(ledger);
    let mut reopened =
        Ledger::open_with_limits(&fixture.directory, &PRIVATE, &fixture.scope, limits)?;
    assert_eq!(reopened.view(w3 + 20)?, expected_view);
    assert_eq!(reopened.retained_entry_count()?, 3);
    let checkpoint = reopened
        .checkpoint()?
        .expect("compaction checkpoint present");
    assert_eq!(checkpoint.archived_entry_count, 12);
    assert_eq!(checkpoint.min_compacted_window_start_ms, w3);
    assert!(checkpoint.starter_granted);
    assert_eq!(checkpoint.archived_receipt_count, 7);
    assert_eq!(checkpoint.archived_spend_count, 3);
    assert_eq!(checkpoint.archived_refund_count, 1);
    assert_eq!(checkpoint.lifetime_credited_turns, 45);
    assert_eq!(checkpoint.lifetime_spent_turns, 13);
    assert_eq!(checkpoint.lifetime_refunded_turns, 4);

    // Prior-window receipts and starter allowance can never be replayed or re-claimed.
    assert!(reopened.accept(&old_receipt_w1, w1 + 1).is_err());
    assert!(reopened.accept(&old_receipt_w1, w3 + 20).is_err());
    assert!(reopened.accept(&old_receipt_w2, w2 + 100).is_err());
    assert!(reopened.accept(&old_receipt_w2, w3 + 20).is_err());
    assert!(reopened.view(w2 + 100).is_err());
    assert_eq!(reopened.claim_charis(w3 + 20)?, CharisOutcome::Duplicate);

    // Second compaction in Window 4 chains cleanly from the prior checkpoint.
    let w4 = fixture.scope.policy.window_end(w3)?;
    let receipt2 = reopened.compact_settled_windows(w4)?;
    assert_eq!(receipt2.newly_archived_entries, 3);
    assert_eq!(receipt2.archived_entry_count, 15);
    assert_eq!(receipt2.retained_entry_count, 0);
    assert_eq!(receipt2.min_compacted_window_start_ms, w4);
    assert_ne!(
        receipt2.archived_chain_digest,
        receipt.archived_chain_digest
    );
    drop(reopened);

    let mut reopened2 =
        Ledger::open_with_limits(&fixture.directory, &PRIVATE, &fixture.scope, limits)?;
    let view_w4 = reopened2.view(w4 + 5)?;
    assert_eq!(view_w4.balance, 0);
    assert!(view_w4.charis_claimed);
    assert_eq!(view_w4.receipts, 9);
    assert_eq!(view_w4.spends, 4);
    assert_eq!(view_w4.refunds, 1);
    assert!(reopened2.accept(&w3_receipt_1, w3 + 10).is_err());
    assert!(reopened2.accept(&w3_receipt_1, w4 + 5).is_err());

    // Tampering with checkpoint invariants fails closed on reopen without repairing bytes.
    let good = fixture.raw()?;
    drop(reopened2);
    for case in 0..4 {
        let tampered = forge_record(&fixture, &good, |record| match case {
            0 => record["checkpoint"]["archived_entry_count"] = json!(0),
            1 => record["checkpoint"]["min_compacted_window_start_ms"] = json!(123),
            2 => record["checkpoint"] = Value::Null,
            _ => record["checkpoint"]["unexpected"] = json!(true),
        })?;
        fs::write(fixture.directory.join("ledger.bin"), &tampered)?;
        assert!(
            fixture.open().is_err(),
            "accepted tampered checkpoint {case}"
        );
        assert_eq!(fixture.raw()?, tampered);
    }
    fs::write(fixture.directory.join("ledger.bin"), &good)?;
    assert_eq!(fixture.open()?.view(w4 + 5)?, view_w4);
    Ok(())
}

#[test]
fn compact_settled_windows_preserves_chronos_monotonic_floors_across_reopen() -> Result<()> {
    use kairos_rails::{
        peer_chronos::{Rates, ResourceTime},
        peer_turns::SharingQuoteInput,
    };

    let mut fixture = Fixture::new(0, 3)?;
    fixture.scope.policy.earning = Some(Rates {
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
        max_credit_per_window: 20,
    });
    let mut ledger = fixture.create()?;

    let q1 = ledger.prepare_sharing_quote(
        &SharingQuoteInput {
            issued_at_ms: AT,
            job: Digest::hash("chronos-w1-job-1"),
            approved_release: Digest::hash("chronos-release"),
            start_ms: AT - 150,
            end_ms: AT,
            resources: ResourceTime {
                sharing_ms: 150,
                ..Default::default()
            },
        },
        AT,
    )?;
    let r1 = Receipt::issue_time(q1.claims, ledger.policy(), &fixture.issuer)?;
    ledger.accept(&r1, AT)?;

    let q2 = ledger.prepare_sharing_quote(
        &SharingQuoteInput {
            issued_at_ms: AT + 100,
            job: Digest::hash("chronos-w1-job-2"),
            approved_release: Digest::hash("chronos-release"),
            start_ms: AT,
            end_ms: AT + 100,
            resources: ResourceTime {
                sharing_ms: 100,
                ..Default::default()
            },
        },
        AT + 100,
    )?;
    let r2 = Receipt::issue_time(q2.claims, ledger.policy(), &fixture.issuer)?;
    ledger.accept(&r2, AT + 100)?;
    assert_eq!(ledger.view(AT + 100)?.balance, 2);

    let w2 = fixture.scope.policy.window_end(AT)?;
    let compacted = ledger.compact_settled_windows(w2)?;
    assert_eq!(compacted.newly_archived_entries, 2);
    assert_eq!(compacted.retained_entry_count, 0);
    drop(ledger);

    let mut reopened = fixture.open()?;
    let cp = reopened.checkpoint()?.expect("chronos checkpoint present");
    assert_eq!(cp.last_chronos_sequence, 2);
    assert_eq!(cp.last_chronos_end_ms, AT + 100);
    assert!(reopened.accept(&r1, AT).is_err());
    assert!(reopened.accept(&r2, w2 + 100).is_err());

    // Next Chronos quote in W2 strictly continues at sequence 3 with carry reset to 0.
    let q3 = reopened.prepare_sharing_quote(
        &SharingQuoteInput {
            issued_at_ms: w2 + 200,
            job: Digest::hash("chronos-w2-job-3"),
            approved_release: Digest::hash("chronos-release"),
            start_ms: w2 + 100,
            end_ms: w2 + 200,
            resources: ResourceTime {
                sharing_ms: 100,
                ..Default::default()
            },
        },
        w2 + 200,
    )?;
    assert_eq!(q3.claims.contribution.interval.sequence, 3);
    assert_eq!(q3.claims.contribution.carry_in, 0);
    let mut forged_seq = q3.claims.clone();
    forged_seq.contribution.interval.sequence = 1;
    let bad_receipt = Receipt::issue_time(forged_seq, reopened.policy(), &fixture.issuer)?;
    assert!(reopened.accept(&bad_receipt, w2 + 200).is_err());

    let r3 = Receipt::issue_time(q3.claims, reopened.policy(), &fixture.issuer)?;
    assert!(matches!(
        reopened.accept(&r3, w2 + 200)?,
        AcceptOutcome::Credited { amount: 1, .. }
    ));
    assert_eq!(reopened.view(w2 + 200)?.balance, 1);
    assert_eq!(reopened.view(w2 + 200)?.receipts, 3);
    Ok(())
}

#[test]
fn compact_settled_windows_never_discards_active_service_holds_or_cleanup_blocks() -> Result<()> {
    use kairos_rails::{
        peer_remote_work::WorkScope,
        peer_service_job::{
            JobBinding, ServiceConsent, ServiceContext, ServiceInterval, ServiceOutcome,
            ServiceProposal, SettlementClaims, SignedSettlement, SignedUncertainClose,
            TerminalContext, UncertainCloseClaims,
        },
        peer_service_time::{
            ChargeBasis, FairUse, OutcomeRules, RamBasis, ServiceKind, ServicePolicyClaims,
            ServiceResourceTime, ServiceTariff, SignedServicePolicy,
        },
        peer_turns::{ReserveOutcome, ServicePin, SettleOutcome, UncertainCloseOutcome},
    };

    let issuer = SigningKey::from_slice(&[51; 32])?;
    let member = SigningKey::from_slice(&[52; 32])?;
    let elapsed = |micros: u64| ServiceResourceTime {
        elapsed_micros: micros,
        cpu_micros: 0,
        ram_mib_micros: 0,
        transferred_bytes: 0,
    };
    let signed_service = SignedServicePolicy::issue(
        ServicePolicyClaims {
            version: 1,
            room: "compact-service-safety-room".into(),
            issuer: PublicKey::from_signing_key(&issuer),
            tariffs: vec![ServiceTariff {
                kind: ServiceKind::CitedSearch,
                weights: elapsed(1),
                weighted_resource_time_per_turn: 1000,
                max_resources: elapsed(1_000_000),
                max_turns_per_job: 1000,
                ram_basis: RamBasis::ReservedAddressSpaceDuration,
                outcomes: OutcomeRules {
                    completed: ChargeBasis::AttestedResourceTime,
                    not_started: ChargeBasis::NoCharge,
                    canceled_reaped: ChargeBasis::AttestedResourceTime,
                    failed_reaped: ChargeBasis::AttestedResourceTime,
                    uncertain_closed: ChargeBasis::ReservationCeiling,
                },
            }],
            fairness: FairUse {
                max_concurrent_jobs: 1,
                max_jobs_per_window: 100,
                max_turns_per_window: 10_000,
                max_consumed_resources: elapsed(10_000_000),
                max_reservation_lifetime_ms: 1000,
                max_settlement_delay_ms: 60_000,
            },
        },
        &issuer,
    )?;
    let verified_service = signed_service.verify(
        &signed_service.claims.room,
        &signed_service.claims.issuer,
        &signed_service.claims.id()?,
    )?;
    let mut policy = Policy::new(10, 4)?;
    policy.service = Some(ServicePin {
        policy_id: verified_service.id().clone(),
    });
    let scope = Scope {
        room: signed_service.claims.room.clone(),
        member: PublicKey::from_signing_key(&member),
        issuer: PublicKey::from_signing_key(&issuer),
        policy,
    };
    let make_credit = |label: &str, amount: u64, at: u64| -> Result<Receipt> {
        Receipt::issue(
            ReceiptClaims {
                room: scope.room.clone(),
                member: scope.member.clone(),
                window_start_ms: scope.policy.window_start(at)?,
                issued_at_ms: at,
                job: Digest::hash(label),
                approved_release: Digest::hash("service-compact-release"),
                resources: Resources::default(),
                amount,
            },
            &issuer,
        )
    };
    let make_proposal = |label: &str, expires_at_ms: u64| -> Result<ServiceProposal> {
        Ok(ServiceProposal {
            job: JobBinding {
                job: Digest::hash(label),
                input: Digest::hash("service-input"),
                kind: ServiceKind::CitedSearch,
                genesis: Digest::hash("service-genesis"),
                checkpoint: Digest::hash("service-checkpoint"),
                epoch: 1,
                approved_release: Digest::hash("service-compact-release"),
                requester_work: WorkScope::new(Digest::hash("req"), 1)?,
                executor: scope.member.clone(),
                executor_work: WorkScope::new(Digest::hash("exec"), 1)?,
                request: None,
            },
            maximum_resources: elapsed(1500),
            expires_at_ms,
        })
    };

    let w0 = AT;
    let w1 = scope.policy.window_end(w0)?;
    let w2 = scope.policy.window_end(w1)?;
    let w3 = scope.policy.window_end(w2)?;

    // Part A: Active unresolved service hold in W1 is NEVER discarded when compacting at W2,
    // while strictly settled W0 entries ARE compacted cleanly.
    let temp_a = tempfile::tempdir()?;
    let dir_a = temp_a.path().join("active-hold");
    let mut ledger_a =
        Ledger::create_with_service_policy(&dir_a, &PRIVATE, &scope, &verified_service)?;
    ledger_a.claim_charis(w0)?;
    ledger_a.accept(&make_credit("a-w0-1", 5, w0 + 1)?, w0 + 1)?;
    ledger_a.accept(&make_credit("a-w0-2", 5, w0 + 2)?, w0 + 2)?;
    let reserve_at = w2 - 10;
    ledger_a.accept(&make_credit("a-w1-fund", 5, reserve_at)?, reserve_at)?;
    let prop_a = make_proposal("a-active-hold-job", w2)?;
    let quote_a = ledger_a.quote_service_reservation(&prop_a, reserve_at)?;
    let res_a = match ledger_a.reserve_service(
        &quote_a,
        &ServiceConsent {
            quote_id: quote_a.quote_id.clone(),
            maximum_turns: quote_a.claims.maximum_turns,
        },
        reserve_at,
    )? {
        ReserveOutcome::Reserved { reservation } => reservation,
        other => anyhow::bail!("Expected Reserved, got {other:?}"),
    };

    let compact_a = ledger_a.compact_settled_windows(w2 + 1)?;
    assert_eq!(compact_a.newly_archived_entries, 3);
    assert_eq!(compact_a.retained_entry_count, 2);
    assert_eq!(compact_a.min_compacted_window_start_ms, w1);
    drop(ledger_a);

    let mut reopened_a = Ledger::open(&dir_a, &PRIVATE, &scope)?;
    assert_eq!(
        reopened_a.service_status(&prop_a.job.job, w2 + 1)?.status,
        "durable_unresolved_hold"
    );
    // Settling the retained hold after compaction & cold reopen succeeds cleanly.
    let ctx_a = ServiceContext::new(&scope, &verified_service)?;
    let checked_a = quote_a.check(&ctx_a, &quote_a.quote_id, reserve_at)?;
    let term_a = TerminalContext::new(&ctx_a, &checked_a, &res_a)?;
    let settle_a = SignedSettlement::issue(
        SettlementClaims {
            version: 1,
            account_scope: quote_a.claims.account_scope.clone(),
            service_policy: quote_a.claims.service_policy.clone(),
            reservation: res_a,
            job_binding: quote_a.claims.job_binding.clone(),
            original_window_start_ms: quote_a.claims.window_start_ms,
            outcome: ServiceOutcome::Completed,
            resources: elapsed(750),
            interval: Some(ServiceInterval {
                started_at_ms: reserve_at,
                elapsed_micros: 750,
            }),
            output: Some(Digest::hash("settled-output")),
            issued_at_ms: w2 + 1,
            issuer: scope.issuer.clone(),
        },
        &term_a,
        &issuer,
    )?;
    assert!(matches!(
        reopened_a.settle_service(&settle_a, w2 + 1)?,
        SettleOutcome::Settled { .. }
    ));
    // Once settled and expired in W3, the W1+W2 reservation/settlement entries compact away cleanly.
    let compact_a2 = reopened_a.compact_settled_windows(w3)?;
    assert_eq!(compact_a2.newly_archived_entries, 3);
    assert_eq!(compact_a2.retained_entry_count, 0);
    assert_eq!(compact_a2.min_compacted_window_start_ms, w3);

    // Part B: Uncertain-close cleanup block in W1 is NEVER discarded when compacting at W2.
    let temp_b = tempfile::tempdir()?;
    let dir_b = temp_b.path().join("cleanup-block");
    let mut ledger_b =
        Ledger::create_with_service_policy(&dir_b, &PRIVATE, &scope, &verified_service)?;
    ledger_b.claim_charis(w0)?;
    ledger_b.accept(&make_credit("b-w0-1", 5, w0 + 1)?, w0 + 1)?;
    ledger_b.accept(&make_credit("b-w1-fund", 5, w1 + 1000)?, w1 + 1000)?;
    let prop_b = make_proposal("b-cleanup-block-job", w1 + 2000)?;
    let quote_b = ledger_b.quote_service_reservation(&prop_b, w1 + 1000)?;
    let res_b = match ledger_b.reserve_service(
        &quote_b,
        &ServiceConsent {
            quote_id: quote_b.quote_id.clone(),
            maximum_turns: quote_b.claims.maximum_turns,
        },
        w1 + 1000,
    )? {
        ReserveOutcome::Reserved { reservation } => reservation,
        other => anyhow::bail!("Expected Reserved, got {other:?}"),
    };
    let close_at = w1 + 2000 + 60_001;
    let ctx_b = ServiceContext::new(&scope, &verified_service)?;
    let checked_b = quote_b.check(&ctx_b, &quote_b.quote_id, w1 + 1000)?;
    let term_b = TerminalContext::new(&ctx_b, &checked_b, &res_b)?;
    let uncertain_b = SignedUncertainClose::issue(
        UncertainCloseClaims {
            version: 1,
            account_scope: quote_b.claims.account_scope.clone(),
            service_policy: quote_b.claims.service_policy.clone(),
            reservation: res_b,
            job_binding: quote_b.claims.job_binding.clone(),
            original_window_start_ms: quote_b.claims.window_start_ms,
            issued_at_ms: close_at,
            valid_until_ms: close_at + 1000,
            issuer: scope.issuer.clone(),
        },
        &term_b,
        &issuer,
    )?;
    assert!(matches!(
        ledger_b.reconcile_service(&uncertain_b, close_at)?,
        UncertainCloseOutcome::Closed { .. }
    ));

    let compact_b = ledger_b.compact_settled_windows(w2)?;
    assert_eq!(compact_b.newly_archived_entries, 2);
    assert_eq!(compact_b.retained_entry_count, 3);
    assert_eq!(compact_b.min_compacted_window_start_ms, w1);
    drop(ledger_b);

    let mut reopened_b = Ledger::open(&dir_b, &PRIVATE, &scope)?;
    let status_b = reopened_b.service_status(&prop_b.job.job, w2)?;
    assert_eq!(
        status_b.status,
        "durable_uncertain_close_execution_unresolved"
    );
    assert!(
        status_b
            .uncertain_terminal
            .expect("uncertain audit present")
            .admission_blocked_until_cleanup
    );
    // Even with fresh credit in W2, new service admission remains blocked by the retained cleanup block.
    reopened_b.accept(&make_credit("b-w2-credit", 5, w2)?, w2)?;
    let next_prop = make_proposal("b-blocked-follow-up", w2 + 1000)?;
    assert!(reopened_b
        .quote_service_reservation(&next_prop, w2)
        .is_err());
    Ok(())
}
