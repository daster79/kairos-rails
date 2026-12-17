use anyhow::Result;
use kairos_rails::{
    peer_governance::PublicKey,
    peer_pool::{choose_same_wave, rotating_order, Recipient, MAX_PEERS},
};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn peer(index: u8) -> Result<PublicKey> {
    Ok(PublicKey::from_signing_key(&SigningKey::from_slice(
        &[index; 32],
    )?))
}

fn peers(count: u8) -> Result<BTreeSet<PublicKey>> {
    (1..=count).map(peer).collect()
}

#[test]
fn recipient_preserves_strict_string_wire_format() -> Result<()> {
    let key = peer(1)?;
    for (text, expected) in [
        ("pool".to_owned(), Recipient::Pool),
        (key.as_str().to_owned(), Recipient::Peer(key)),
    ] {
        assert_eq!(Recipient::parse(&text)?, expected);
        assert_eq!(expected.as_str(), text);
        let encoded = serde_json::to_value(&expected)?;
        assert_eq!(encoded, Value::String(text));
        assert_eq!(serde_json::from_value::<Recipient>(encoded)?, expected);
    }
    Ok(())
}

#[test]
fn recipient_rejects_noncanonical_selectors_and_keys() -> Result<()> {
    let key = peer(1)?;
    let uppercase = key.as_str().to_ascii_uppercase();
    let padded = format!(" {} ", key.as_str());
    let off_curve = format!("02{}", "f".repeat(64));
    let wrong_prefix = format!("04{}", &key.as_str()[2..]);
    for text in [
        "",
        "Pool",
        "POOL",
        " pool",
        "pool ",
        "pool\n",
        "all",
        "*",
        "0x02",
        &uppercase,
        &padded,
        &off_curve,
        &wrong_prefix,
    ] {
        assert!(Recipient::parse(text).is_err(), "Accepted {text:?}");
        assert!(serde_json::from_value::<Recipient>(json!(text)).is_err());
    }
    Ok(())
}

#[test]
fn recipient_rejects_every_nonstring_json_shape() {
    for value in [
        Value::Null,
        json!(false),
        json!(1),
        json!(1.5),
        json!(["pool"]),
        json!({"Pool": null}),
        json!({"recipient": "pool"}),
    ] {
        assert!(serde_json::from_value::<Recipient>(value).is_err());
    }
}

#[test]
fn rotation_uses_canonical_order_and_wraps_after_last_registered_request() -> Result<()> {
    let configured = peers(4)?;
    let sorted: Vec<_> = configured.iter().cloned().collect();
    assert_eq!(rotating_order(&configured, None)?, sorted);
    for index in 0..sorted.len() {
        let expected: Vec<_> = sorted[index + 1..]
            .iter()
            .chain(&sorted[..=index])
            .cloned()
            .collect();
        assert_eq!(rotating_order(&configured, Some(&sorted[index]))?, expected);
    }
    let singleton = peers(1)?;
    assert_eq!(
        rotating_order(&singleton, singleton.first())?,
        singleton.iter().cloned().collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn absent_registration_cursor_restarts_at_first_without_changing_configuration() -> Result<()> {
    let configured = peers(3)?;
    let before = configured.clone();
    let removed = peer(4)?;
    assert!(!configured.contains(&removed));
    let expected: Vec<_> = configured.iter().cloned().collect();
    assert_eq!(rotating_order(&configured, Some(&removed))?, expected);
    assert_eq!(configured, before);
    Ok(())
}

#[test]
fn configured_pool_rejects_empty_and_over_limit_but_allows_sixteen_unique_keys() -> Result<()> {
    assert!(rotating_order(&BTreeSet::new(), None).is_err());
    let full = peers(16)?;
    assert_eq!(full.len(), MAX_PEERS);
    assert_eq!(rotating_order(&full, None)?.len(), MAX_PEERS);
    assert!(rotating_order(&peers(17)?, None).is_err());
    Ok(())
}

#[test]
fn same_wave_selection_skips_busy_peers_in_rotating_order_not_key_order() -> Result<()> {
    let configured = peers(4)?;
    let sorted: Vec<_> = configured.iter().cloned().collect();
    let order = rotating_order(&configured, Some(&sorted[1]))?;
    assert_eq!(
        order,
        vec![
            sorted[2].clone(),
            sorted[3].clone(),
            sorted[0].clone(),
            sorted[1].clone()
        ]
    );
    let eligible = BTreeSet::from([sorted[3].clone(), sorted[0].clone()]);
    assert_eq!(choose_same_wave(&order, &eligible), Some(sorted[3].clone()));
    // The probe completion order is absent from the selector. Inserting the
    // earlier rotating peer later must still make it win this same wave.
    let mut arriving = BTreeSet::from([sorted[0].clone()]);
    arriving.insert(sorted[3].clone());
    assert_eq!(choose_same_wave(&order, &arriving), Some(sorted[3].clone()));
    Ok(())
}

#[test]
fn misses_and_probes_do_not_advance_the_registration_cursor() -> Result<()> {
    let configured = peers(3)?;
    let sorted: Vec<_> = configured.iter().cloned().collect();
    let last = sorted[0].clone();
    let order = rotating_order(&configured, Some(&last))?;
    assert_eq!(choose_same_wave(&order, &BTreeSet::new()), None);
    assert_eq!(choose_same_wave(&order, &BTreeSet::from([peer(4)?])), None);
    assert_eq!(choose_same_wave(&[], &configured), None);
    assert_eq!(rotating_order(&configured, Some(&last))?, order);

    let eligible = BTreeSet::from([sorted[2].clone()]);
    let selected = choose_same_wave(&order, &eligible);
    assert_eq!(selected, Some(sorted[2].clone()));
    // Only committing the selected peer at outgoing request registration changes
    // the next order; the commitment does not prove delivery to that peer.
    assert_eq!(rotating_order(&configured, Some(&last))?, order);
    assert_eq!(rotating_order(&configured, selected.as_ref())?, sorted);
    Ok(())
}
