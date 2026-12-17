#![cfg(unix)]

use anyhow::Result;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
pub use kairos_rails::{
    peer_admission, peer_device_binding, peer_epoch_secret, peer_governance, peer_governance_state,
};
use kairos_rails::{
    peer_admission::Permission,
    peer_device_binding::{
        answer_device_binding, begin_device_binding, verify_device_binding,
        DeviceDeliveryChallenge, DeviceDeliveryPrivateKey, DeviceDeliveryResponse,
        MAX_CHALLENGE_BYTES, MAX_CHALLENGE_LIFETIME_MS, MAX_RESPONSE_BYTES,
    },
    peer_epoch_secret::DeliveryPublicKey,
    peer_governance::{Digest, PublicKey},
    peer_governance_state::{CheckpointFloor, GovernanceJournal},
};
use serde_json::{json, Value};
use std::{cell::Cell, fs};

#[path = "support/device_binding_fixture.rs"]
mod fixture;
use fixture::{Fixture, JOURNAL_ROOT, NOW};
const DENIED: &str = "Ordinary device participation proof unavailable; verify selected authority, keys and current time separately";
fn denied<T>(result: Result<T>) {
    assert_eq!(
        result
            .err()
            .expect("Expected safe device binding denial")
            .to_string(),
        DENIED
    );
}
fn mutate(raw: &[u8], change: impl FnOnce(&mut Value)) -> Result<Vec<u8>> {
    let mut value: Value = serde_json::from_slice(raw)?;
    change(&mut value);
    Ok(serde_json::to_vec(&value)?)
}

#[test]
fn actual_certified_journal_grant_and_independent_device_complete_root_free_exchange() -> Result<()>
{
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join("journal");
    let journal = f.journal(&directory)?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    let before = fs::read(directory.join("journal.bin"))?;
    let (challenge, pending) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    let raw = challenge.to_bytes()?;
    let challenge = DeviceDeliveryChallenge::from_bytes(&raw)?;
    assert_eq!(pending.challenge_id()?, challenge.id()?);
    assert_eq!(challenge.expires_at_ms(), NOW + MAX_CHALLENGE_LIFETIME_MS);
    let response =
        answer_device_binding(&journal, &pins, &challenge, &device, &f.chat, &mut || {
            Ok(NOW + 1)
        })?;
    let response = DeviceDeliveryResponse::from_bytes(&response.to_bytes()?)?;
    let fact = verify_device_binding(&journal, &pins, pending, &response, &mut || Ok(NOW + 2))?;
    assert_eq!(fact.scope().grant_id(), &grant.id()?);
    assert_eq!(fact.scope().checkpoint(), journal.checkpoint()?.id());
    assert_eq!(
        fact.scope().issuer(),
        &PublicKey::from_signing_key(&f.signing[1])
    );
    assert_eq!(
        fact.scope().chat_key(),
        &PublicKey::from_signing_key(&f.chat)
    );
    assert_eq!(fact.scope().delivery_key(), device.public_key());
    assert_eq!(
        fact.scope().epoch_secret(),
        journal.checkpoint()?.epoch_secret().unwrap()
    );
    assert_eq!(fact.challenge_id(), &challenge.id()?);
    assert_eq!(fact.response_id().as_str().len(), 64);
    assert_eq!(fact.verified_at_ms(), NOW + 2);
    assert_eq!(fact.expires_at_ms(), challenge.expires_at_ms());
    assert_eq!(fs::read(directory.join("journal.bin"))?, before);
    let value: Value = serde_json::from_slice(&raw)?;
    assert!(value.get("root").is_none());
    assert!(value.get("purpose_key").is_none());
    assert_eq!(
        grant.claims.permissions,
        vec![Permission::Chat, Permission::Offer, Permission::Proposal]
    );
    Ok(())
}

#[test]
fn wrong_device_chat_and_admitted_issuer_signers_cannot_substitute() -> Result<()> {
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let journal = f.journal(&temp.path().join("j"))?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let other = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    denied(begin_device_binding(
        &journal,
        &pins,
        &grant,
        &f.signing[2],
        &mut || Ok(NOW),
    ));
    let (challenge, _) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    denied(answer_device_binding(
        &journal,
        &pins,
        &challenge,
        &other,
        &f.chat,
        &mut || Ok(NOW),
    ));
    denied(answer_device_binding(
        &journal,
        &pins,
        &challenge,
        &device,
        &f.signing[2],
        &mut || Ok(NOW),
    ));
    assert_ne!(device.public_key(), other.public_key());
    Ok(())
}

#[test]
fn every_pin_and_complete_descriptor_substitution_denies_without_self_selection() -> Result<()> {
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let journal = f.journal(&temp.path().join("j"))?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    let wrong = Digest::hash(b"different selected device scope");
    let other = DeviceDeliveryPrivateKey::generate()?;
    let mut alternatives = Vec::new();
    let mut p = pins.clone();
    p.genesis = wrong.clone();
    alternatives.push(p);
    let mut p = pins.clone();
    p.room = "different-room-scope".into();
    alternatives.push(p);
    let mut p = pins.clone();
    p.checkpoint = wrong.clone();
    alternatives.push(p);
    let mut p = pins.clone();
    p.epoch += 1;
    alternatives.push(p);
    let mut p = pins.clone();
    p.grant_id = wrong.clone();
    alternatives.push(p);
    let mut p = pins.clone();
    p.issuer = PublicKey::from_signing_key(&f.signing[2]);
    alternatives.push(p);
    let mut p = pins.clone();
    p.chat_key = PublicKey::from_signing_key(&f.signing[2]);
    alternatives.push(p);
    let mut p = pins.clone();
    p.delivery_key = other.public_key().clone();
    alternatives.push(p);
    for field in 0..8 {
        let mut p = pins.clone();
        match field {
            0 => p.epoch_secret.bundle_digest = wrong.clone(),
            1 => p.epoch_secret.bindings_digest = wrong.clone(),
            2 => p.epoch_secret.recipients_digest = wrong.clone(),
            3 => p.epoch_secret.root_commitment = wrong.clone(),
            4 => p.epoch_secret.scope.parent = wrong.clone(),
            5 => p.epoch_secret.scope.parent_policy = wrong.clone(),
            6 => p.epoch_secret.scope.resulting_policy = wrong.clone(),
            _ => p.epoch_secret.version = 2,
        };
        alternatives.push(p);
    }
    let (challenge, _) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    for p in alternatives {
        // Another selected delivery key can begin its own exchange, but cannot
        // select or answer an existing challenge addressed to this device.
        if p.delivery_key == pins.delivery_key {
            denied(begin_device_binding(
                &journal,
                &p,
                &grant,
                &f.signing[1],
                &mut || Ok(NOW),
            ));
        }
        denied(answer_device_binding(
            &journal,
            &p,
            &challenge,
            &device,
            &f.chat,
            &mut || Ok(NOW),
        ));
    }
    Ok(())
}

#[test]
fn device_delivery_point_cannot_reuse_chat_or_any_policy_signing_point() -> Result<()> {
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let journal = f.journal(&temp.path().join("j"))?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    for signer in std::iter::once(&f.chat).chain(f.signing.iter()) {
        let mut p = pins.clone();
        p.delivery_key = DeliveryPublicKey::parse(
            URL_SAFE_NO_PAD.encode(signer.verifying_key().to_sec1_point(false).as_bytes()),
        )?;
        denied(begin_device_binding(
            &journal,
            &p,
            &grant,
            &f.signing[1],
            &mut || Ok(NOW),
        ));
        assert_ne!(&p.delivery_key, device.public_key());
    }
    Ok(())
}

#[test]
fn a_different_valid_grant_or_changed_permission_is_not_the_selected_grant() -> Result<()> {
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let journal = f.journal(&temp.path().join("j"))?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    for other in [
        f.grant_for(&f.checkpoint, 1, NOW + 1000, vec![Permission::Chat])?,
        f.grant_for(
            &f.checkpoint,
            2,
            NOW + 300_000,
            grant.claims.permissions.clone(),
        )?,
    ] {
        assert_ne!(grant.id()?, other.id()?);
        denied(begin_device_binding(
            &journal,
            &pins,
            &other,
            &f.signing[1],
            &mut || Ok(NOW),
        ));
    }
    let mut changed = grant.clone();
    changed.claims.expires_at_ms -= 1;
    let mut selected = pins.clone();
    selected.grant_id = changed.id()?;
    denied(begin_device_binding(
        &journal,
        &selected,
        &changed,
        &f.signing[1],
        &mut || Ok(NOW),
    ));
    Ok(())
}

#[test]
fn response_cannot_be_replayed_against_a_new_pending_exchange_or_device() -> Result<()> {
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let journal = f.journal(&temp.path().join("j"))?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    let (first, pending) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    let response =
        answer_device_binding(&journal, &pins, &first, &device, &f.chat, &mut || Ok(NOW))?;
    verify_device_binding(&journal, &pins, pending, &response, &mut || Ok(NOW))?;
    let (second, pending) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    assert_ne!(first.id()?, second.id()?);
    assert_ne!(first.to_bytes()?, second.to_bytes()?);
    denied(verify_device_binding(
        &journal,
        &pins,
        pending,
        &response,
        &mut || Ok(NOW),
    ));
    let other = DeviceDeliveryPrivateKey::generate()?;
    let other_pins = f.pins(&grant, &other)?;
    let (_, other_pending) =
        begin_device_binding(&journal, &other_pins, &grant, &f.signing[1], &mut || {
            Ok(NOW)
        })?;
    denied(verify_device_binding(
        &journal,
        &other_pins,
        other_pending,
        &response,
        &mut || Ok(NOW),
    ));
    Ok(())
}

#[test]
fn tampered_signed_challenge_response_selectors_signatures_and_token_are_denied() -> Result<()> {
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let journal = f.journal(&temp.path().join("j"))?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    let (challenge, _) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    let (other, _) = begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    let original: Value = serde_json::from_slice(&challenge.to_bytes()?)?;
    let other: Value = serde_json::from_slice(&other.to_bytes()?)?;
    for field in ["encapped_key", "ciphertext", "signature"] {
        let raw = mutate(&challenge.to_bytes()?, |v| v[field] = other[field].clone())?;
        let changed = DeviceDeliveryChallenge::from_bytes(&raw)?;
        denied(answer_device_binding(
            &journal,
            &pins,
            &changed,
            &device,
            &f.chat,
            &mut || Ok(NOW),
        ));
    }
    for field in ["identifier", "token_commitment"] {
        let raw = mutate(&challenge.to_bytes()?, |v| {
            v["claims"][field] = json!(Digest::hash(field))
        })?;
        let changed = DeviceDeliveryChallenge::from_bytes(&raw)?;
        denied(answer_device_binding(
            &journal,
            &pins,
            &changed,
            &device,
            &f.chat,
            &mut || Ok(NOW),
        ));
    }
    for field in ["scope", "challenge", "token", "signature"] {
        let (fresh, pending) =
            begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
        let response =
            answer_device_binding(&journal, &pins, &fresh, &device, &f.chat, &mut || Ok(NOW))?;
        let raw = response.to_bytes()?;
        let changed = mutate(&raw, |v| {
            if field == "signature" {
                v[field] = original["signature"].clone();
            } else {
                v["claims"][field] = if field == "token" {
                    json!(URL_SAFE_NO_PAD.encode([0; 32]))
                } else {
                    json!(Digest::hash(field))
                };
            }
        })?;
        let changed = DeviceDeliveryResponse::from_bytes(&changed)?;
        denied(verify_device_binding(
            &journal,
            &pins,
            pending,
            &changed,
            &mut || Ok(NOW),
        ));
    }
    Ok(())
}

#[test]
fn canonical_versions_suites_decoded_lengths_duplicate_unknown_and_oversize_inputs_fail(
) -> Result<()> {
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let journal = f.journal(&temp.path().join("j"))?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    let (challenge, _) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    let raw = challenge.to_bytes()?;
    let mut space = vec![b' '];
    space.extend_from_slice(&raw);
    denied(DeviceDeliveryChallenge::from_bytes(&space));
    denied(DeviceDeliveryChallenge::from_bytes(&vec![
        b' ';
        MAX_CHALLENGE_BYTES
            + 1
    ]));
    let duplicate =
        std::str::from_utf8(&raw)?.replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
    denied(DeviceDeliveryChallenge::from_bytes(duplicate.as_bytes()));
    for change in [
        mutate(&raw, |v| v["extra"] = json!(true))?,
        mutate(&raw, |v| v["claims"]["version"] = json!(2))?,
        mutate(&raw, |v| v["claims"]["suite"] = json!("other-suite"))?,
        mutate(&raw, |v| {
            v["encapped_key"] = json!(URL_SAFE_NO_PAD.encode([0; 65]))
        })?,
        mutate(&raw, |v| {
            v["ciphertext"] = json!(URL_SAFE_NO_PAD.encode([0; 47]))
        })?,
        mutate(&raw, |v| {
            v["ciphertext"] = json!(format!("{}=", v["ciphertext"].as_str().unwrap()))
        })?,
    ] {
        denied(DeviceDeliveryChallenge::from_bytes(&change));
    }
    let response =
        answer_device_binding(&journal, &pins, &challenge, &device, &f.chat, &mut || {
            Ok(NOW)
        })?;
    let raw = response.to_bytes()?;
    denied(DeviceDeliveryResponse::from_bytes(&vec![
        b' ';
        MAX_RESPONSE_BYTES
            + 1
    ]));
    for change in [
        mutate(&raw, |v| v["claims"]["version"] = json!(2))?,
        mutate(&raw, |v| {
            v["claims"]["token"] = json!(URL_SAFE_NO_PAD.encode([0; 31]))
        })?,
        mutate(&raw, |v| v["extra"] = json!("unexpected"))?,
    ] {
        denied(DeviceDeliveryResponse::from_bytes(&change));
    }
    Ok(())
}

#[test]
fn expiry_is_bounded_by_current_grant_and_equal_expiry_is_denied() -> Result<()> {
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let journal = f.journal(&temp.path().join("j"))?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant_for(&f.checkpoint, 1, NOW + 10, vec![Permission::Chat])?;
    let pins = f.pins(&grant, &device)?;
    let (challenge, pending) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    assert_eq!(challenge.expires_at_ms(), NOW + 10);
    let response =
        answer_device_binding(&journal, &pins, &challenge, &device, &f.chat, &mut || {
            Ok(NOW + 9)
        })?;
    denied(answer_device_binding(
        &journal,
        &pins,
        &challenge,
        &device,
        &f.chat,
        &mut || Ok(NOW + 10),
    ));
    denied(verify_device_binding(
        &journal,
        &pins,
        pending,
        &response,
        &mut || Ok(NOW + 10),
    ));
    denied(begin_device_binding(
        &journal,
        &pins,
        &grant,
        &f.signing[1],
        &mut || Ok(NOW - 1),
    ));
    Ok(())
}

#[test]
fn clock_postcheck_denies_decrease_expiry_and_errors_even_after_calculation_failure() -> Result<()>
{
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let journal = f.journal(&temp.path().join("j"))?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    for times in [[NOW, NOW - 1], [NOW, NOW + MAX_CHALLENGE_LIFETIME_MS]] {
        let calls = Cell::new(0);
        let mut clock = || {
            let n = calls.get();
            calls.set(n + 1);
            Ok(times[n])
        };
        denied(begin_device_binding(
            &journal,
            &pins,
            &grant,
            &f.signing[1],
            &mut clock,
        ));
        assert_eq!(calls.get(), 2);
    }
    // Wrong signer fails calculation but neither final clock call nor health
    // inspection may be skipped. A pre-clock error must also perform post work.
    for fail_at in [0, 1, 2] {
        let calls = Cell::new(0);
        let mut clock = || {
            let n = calls.get();
            calls.set(n + 1);
            if n == fail_at {
                Err(anyhow::anyhow!("synthetic private clock path"))
            } else {
                Ok(NOW)
            }
        };
        denied(begin_device_binding(
            &journal,
            &pins,
            &grant,
            &f.signing[2],
            &mut clock,
        ));
        assert_eq!(calls.get(), 2);
    }
    Ok(())
}

#[test]
fn real_journal_advance_and_retained_fork_deny_all_old_selected_operations() -> Result<()> {
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let mut journal = f.journal(&temp.path().join("j"))?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    let (challenge, pending) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    let response =
        answer_device_binding(&journal, &pins, &challenge, &device, &f.chat, &mut || {
            Ok(NOW)
        })?;
    let (next, checkpoint) = f.next()?;
    journal.import(&next)?;
    assert_eq!(journal.checkpoint()?.id(), checkpoint.id());
    denied(begin_device_binding(
        &journal,
        &pins,
        &grant,
        &f.signing[1],
        &mut || Ok(NOW),
    ));
    denied(answer_device_binding(
        &journal,
        &pins,
        &challenge,
        &device,
        &f.chat,
        &mut || Ok(NOW),
    ));
    denied(verify_device_binding(
        &journal,
        &pins,
        pending,
        &response,
        &mut || Ok(NOW),
    ));
    assert!(f
        .grant_for(&checkpoint, 0, NOW + 1000, vec![Permission::Chat])
        .is_err());
    journal.import(&f.sibling()?)?;
    assert!(journal.is_frozen());
    denied(begin_device_binding(
        &journal,
        &pins,
        &grant,
        &f.signing[1],
        &mut || Ok(NOW),
    ));
    Ok(())
}

#[test]
fn real_missing_replaced_and_postcheck_modified_journal_fail_without_result() -> Result<()> {
    for mutation in 0..3 {
        let f = Fixture::new()?;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("j");
        let journal = f.journal(&path)?;
        let device = DeviceDeliveryPrivateKey::generate()?;
        let grant = f.grant()?;
        let pins = f.pins(&grant, &device)?;
        let file = path.join("journal.bin");
        let original = fs::read(&file)?;
        let calls = Cell::new(0);
        let mut clock = || {
            let n = calls.get();
            calls.set(n + 1);
            if n == 1 {
                match mutation {
                    0 => fs::remove_file(&file)?,
                    1 => {
                        fs::rename(&file, path.join("old.bin"))?;
                        fs::write(&file, &original)?;
                    }
                    _ => {
                        let mut bytes = original.clone();
                        bytes[0] ^= 1;
                        fs::write(&file, bytes)?;
                    }
                }
            }
            Ok(NOW)
        };
        denied(begin_device_binding(
            &journal,
            &pins,
            &grant,
            &f.signing[1],
            &mut clock,
        ));
        assert_eq!(calls.get(), 2);
        assert!(journal.checkpoint().is_err());
    }
    Ok(())
}

#[test]
fn journal_restart_preserves_authority_but_cannot_recreate_discarded_pending() -> Result<()> {
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("j");
    let journal = f.journal(&path)?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    let (challenge, pending) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    let response =
        answer_device_binding(&journal, &pins, &challenge, &device, &f.chat, &mut || {
            Ok(NOW)
        })?;
    let challenge_bytes = challenge.to_bytes()?;
    let response_bytes = response.to_bytes()?;
    drop(pending);
    drop(journal);
    let journal = GovernanceJournal::open(
        &path,
        &JOURNAL_ROOT,
        &f.genesis,
        f.parent.id(),
        &CheckpointFloor::from_checkpoint(&f.checkpoint),
    )?;
    let parsed = DeviceDeliveryChallenge::from_bytes(&challenge_bytes)?;
    assert_eq!(parsed.id()?, challenge.id()?);
    let response = DeviceDeliveryResponse::from_bytes(&response_bytes)?;
    let (_, new_pending) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    denied(verify_device_binding(
        &journal,
        &pins,
        new_pending,
        &response,
        &mut || Ok(NOW),
    ));
    Ok(())
}

#[test]
fn safe_debug_omits_device_scalar_pending_token_and_response_token() -> Result<()> {
    let f = Fixture::new()?;
    let temp = tempfile::tempdir()?;
    let journal = f.journal(&temp.path().join("j"))?;
    let device = DeviceDeliveryPrivateKey::generate()?;
    let grant = f.grant()?;
    let pins = f.pins(&grant, &device)?;
    let (challenge, pending) =
        begin_device_binding(&journal, &pins, &grant, &f.signing[1], &mut || Ok(NOW))?;
    let response =
        answer_device_binding(&journal, &pins, &challenge, &device, &f.chat, &mut || {
            Ok(NOW)
        })?;
    let token = serde_json::from_slice::<Value>(&response.to_bytes()?)?["claims"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    for debug in [
        format!("{device:?}"),
        format!("{pending:?}"),
        format!("{response:?}"),
    ] {
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&token));
    }
    let device_debug = format!("{device:?}");
    assert!(!device_debug.contains("secret_bytes"));
    assert_eq!(fs::read_dir(temp.path())?.count(), 1);
    Ok(())
}
