//! Synthetic exact point equations only; no authority, device possession,
//! protocol round trips, browser pixels or release latency is established.
use super::*;
use crate::peer_epoch_secret::DeliveryPublicKey;
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hpke::Deserializable;
use p256::ecdsa::SigningKey;
use std::{
    hint::black_box,
    panic::{catch_unwind, AssertUnwindSafe},
    time::{Duration, Instant},
};

fn point_text(byte: u8) -> Result<String> {
    let key = SigningKey::from_slice(&[byte; 32])?;
    Ok(URL_SAFE_NO_PAD.encode(key.verifying_key().to_sec1_point(false).as_bytes()))
}

// Exact original DeliveryPublicKey::parse validation before this proposal.
// Keep this reference independent of the new helper/cache lookup.
fn original_parse(value: String) -> Result<()> {
    ensure!(value.len() == 87, "Invalid delivery public key length");
    let raw = URL_SAFE_NO_PAD.decode(&value)?;
    ensure!(
        raw.len() == 65 && raw[0] == 4 && URL_SAFE_NO_PAD.encode(&raw) == value,
        "Delivery public key must use canonical uncompressed P-256 encoding"
    );
    let key = <DhP256HkdfSha256 as Kem>::PublicKey::from_bytes(&raw)?;
    ensure!(
        &key.to_bytes()[..] == raw.as_slice(),
        "Noncanonical delivery point"
    );
    black_box(value);
    Ok(())
}

// Preserve the independent original conversion: do not derive the reference
// through the HPKE helper or the newly shared policy_point implementation.
fn original_policy_point(key: &DeliveryPublicKey) -> Result<crate::peer_governance::PublicKey> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let point = p256::PublicKey::from_sec1_bytes(&URL_SAFE_NO_PAD.decode(key.as_str())?)?;
    crate::peer_governance::PublicKey::parse(hex::encode(point.to_sec1_point(true).as_bytes()))
}

#[test]
fn delivery_policy_conversion_matches_original_both_parities_and_opposite_points() -> Result<()> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let cache = OwnerSignatureMathCache::default();
    let _scope = cache.enter();
    let mut parities = std::collections::BTreeSet::new();
    for byte in 1..=64 {
        let text = point_text(byte)?;
        let key = DeliveryPublicKey::parse(text)?;
        let expected = original_policy_point(&key)?;
        let before = fresh_delivery_point_parses();
        let hits = cache.delivery_point_snapshot().1;
        assert_eq!(key.policy_point()?, expected);
        assert_eq!(key.policy_point()?, expected);
        assert_eq!(fresh_delivery_point_parses(), before);
        assert_eq!(cache.delivery_point_snapshot().1, hits + 2);
        assert!(cache.delivery_point_snapshot().0 <= MAX_DELIVERY_POINT_ENTRIES);
        parities.insert(expected.as_str()[..2].to_owned());
    }
    assert_eq!(parities, ["02".to_owned(), "03".to_owned()].into());
    let positive = p256::PublicKey::from_sec1_bytes(&URL_SAFE_NO_PAD.decode(point_text(7)?)?)?;
    let negative = p256::PublicKey::from_affine(-*positive.as_affine())?;
    let a =
        DeliveryPublicKey::parse(URL_SAFE_NO_PAD.encode(positive.to_sec1_point(false).as_bytes()))?;
    let b =
        DeliveryPublicKey::parse(URL_SAFE_NO_PAD.encode(negative.to_sec1_point(false).as_bytes()))?;
    let a = a.policy_point()?;
    let b = b.policy_point()?;
    assert_eq!(&a.as_str()[2..], &b.as_str()[2..]);
    assert_ne!(
        a, b,
        "opposite curve points must retain their distinct y parity"
    );
    // Independent P-256 addition vector for scalar 379 has a leading-zero X.
    let mut scalar = [0_u8; 32];
    scalar[30..].copy_from_slice(&379_u16.to_be_bytes());
    let leading = SigningKey::from_slice(&scalar)?;
    let leading = DeliveryPublicKey::parse(
        URL_SAFE_NO_PAD.encode(leading.verifying_key().to_sec1_point(false).as_bytes()),
    )?;
    let expected = "02005543894af3d00ed7d740abdbd75c96b06877b787db5f70eea78b90a8d7c00a";
    assert_eq!(original_policy_point(&leading)?.as_str(), expected);
    assert_eq!(leading.policy_point()?.as_str(), expected);
    Ok(())
}

#[test]
fn delivery_policy_conversion_preserves_outside_busy_and_poison_fallbacks() -> Result<()> {
    let key = DeliveryPublicKey::parse(point_text(7)?)?;
    let expected = original_policy_point(&key)?;
    let before = fresh_delivery_point_parses();
    assert_eq!(key.policy_point()?, expected);
    assert_eq!(key.policy_point()?, expected);
    assert_eq!(fresh_delivery_point_parses(), before + 2);
    let cache = OwnerSignatureMathCache::default();
    {
        let _scope = cache.enter();
        assert_eq!(key.policy_point()?, expected);
        assert_eq!(cache.delivery_point_snapshot().0, 1);
        {
            let _held = cache.state.lock().unwrap();
            let before = fresh_delivery_point_parses();
            assert_eq!(key.policy_point()?, expected);
            assert_eq!(fresh_delivery_point_parses(), before + 1);
        }
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _held = cache.state.lock().unwrap();
            panic!("TEST-ONLY policy-point cache poison");
        }));
        let before = fresh_delivery_point_parses();
        assert_eq!(key.policy_point()?, expected);
        assert_eq!(fresh_delivery_point_parses(), before + 1);
    }
    let before = fresh_delivery_point_parses();
    assert_eq!(key.policy_point()?, expected);
    assert_eq!(fresh_delivery_point_parses(), before + 1);
    Ok(())
}

#[test]
fn exact_delivery_public_point_reuse_stays_owner_local_and_nested_scopes_restore() -> Result<()> {
    let text = point_text(7)?;
    let outside = fresh_delivery_point_parses();
    DeliveryPublicKey::parse(text.clone())?;
    DeliveryPublicKey::parse(text.clone())?;
    assert_eq!(fresh_delivery_point_parses() - outside, 2);
    let first = OwnerSignatureMathCache::default();
    let second = OwnerSignatureMathCache::default();
    {
        let _first_scope = first.enter();
        let began = fresh_delivery_point_parses();
        DeliveryPublicKey::parse(text.clone())?;
        DeliveryPublicKey::parse(text.clone())?;
        assert_eq!(fresh_delivery_point_parses() - began, 1);
        assert_eq!(first.delivery_point_snapshot(), (1, 1));
        {
            let _second_scope = second.enter();
            let before = fresh_delivery_point_parses();
            DeliveryPublicKey::parse(text.clone())?;
            assert_eq!(fresh_delivery_point_parses() - before, 1);
            assert_eq!(second.delivery_point_snapshot(), (1, 0));
        }
        DeliveryPublicKey::parse(text.clone())?;
        assert_eq!(first.delivery_point_snapshot(), (1, 2));
        assert_eq!(second.delivery_point_snapshot(), (1, 0));
    }
    let before = fresh_delivery_point_parses();
    DeliveryPublicKey::parse(text)?;
    assert_eq!(fresh_delivery_point_parses() - before, 1);
    Ok(())
}

#[test]
fn warm_delivery_point_reuse_preserves_original_text_and_curve_refusals() -> Result<()> {
    let cache = OwnerSignatureMathCache::default();
    let _scope = cache.enter();
    let text = point_text(7)?;
    DeliveryPublicKey::parse(text.clone())?;
    let mut off_curve = [0_u8; 65];
    off_curve[0] = 4;
    let mut hybrid = URL_SAFE_NO_PAD.decode(&text)?;
    hybrid[0] = 6;
    let compressed = SigningKey::from_slice(&[7; 32])?
        .verifying_key()
        .to_sec1_point(true);
    for invalid in [
        String::new(),
        format!("{text}="),
        "!".repeat(87),
        "A".repeat(87),
        URL_SAFE_NO_PAD.encode([0]),
        URL_SAFE_NO_PAD.encode(off_curve),
        URL_SAFE_NO_PAD.encode(hybrid),
        URL_SAFE_NO_PAD.encode(compressed.as_bytes()),
    ] {
        assert!(original_parse(invalid.clone()).is_err());
        assert!(DeliveryPublicKey::parse(invalid).is_err());
        assert_eq!(cache.delivery_point_snapshot().0, 1);
    }
    let other = point_text(8)?;
    assert!(original_parse(other.clone()).is_ok());
    DeliveryPublicKey::parse(other)?;
    assert_eq!(cache.delivery_point_snapshot().0, 2);
    // A successful typed point cannot be retained under another full encoding.
    let original =
        <DhP256HkdfSha256 as Kem>::PublicKey::from_bytes(&URL_SAFE_NO_PAD.decode(text)?)?;
    let absent = URL_SAFE_NO_PAD.decode(point_text(9)?)?;
    retain_delivery_point(&absent, &original);
    assert!(delivery_point(&absent).is_none());
    assert_eq!(cache.delivery_point_snapshot().0, 2);
    Ok(())
}

#[test]
fn delivery_point_capacity_busy_and_poison_fall_back_to_original_parser() -> Result<()> {
    let cache = OwnerSignatureMathCache::default();
    let _scope = cache.enter();
    let first = point_text(1)?;
    for byte in 1..=u8::try_from(MAX_DELIVERY_POINT_ENTRIES + 1)? {
        DeliveryPublicKey::parse(point_text(byte)?)?;
    }
    assert_eq!(
        cache.delivery_point_snapshot().0,
        MAX_DELIVERY_POINT_ENTRIES
    );
    let before = fresh_delivery_point_parses();
    DeliveryPublicKey::parse(first.clone())?;
    assert_eq!(fresh_delivery_point_parses() - before, 1);
    assert_eq!(
        cache.delivery_point_snapshot().0,
        MAX_DELIVERY_POINT_ENTRIES
    );
    {
        let _held = cache.state.lock().unwrap();
        let before = fresh_delivery_point_parses();
        DeliveryPublicKey::parse(first.clone())?;
        assert_eq!(fresh_delivery_point_parses() - before, 1);
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _held = cache.state.lock().unwrap();
        panic!("TEST-ONLY delivery public-point collector poison");
    }));
    let before = fresh_delivery_point_parses();
    DeliveryPublicKey::parse(first)?;
    assert_eq!(fresh_delivery_point_parses() - before, 1);
    let mut off_curve = [0_u8; 65];
    off_curve[0] = 4;
    assert!(DeliveryPublicKey::parse(URL_SAFE_NO_PAD.encode(off_curve)).is_err());
    Ok(())
}

#[test]
fn distinct_delivery_points_are_not_keyed_by_prefix_or_signature_cache_entries() -> Result<()> {
    let cache = OwnerSignatureMathCache::default();
    let _scope = cache.enter();
    let a = point_text(7)?;
    let b = point_text(8)?;
    let before = fresh_delivery_point_parses();
    assert_ne!(a, b);
    for text in [a.clone(), b.clone(), a, b] {
        original_parse(text.clone())?;
        DeliveryPublicKey::parse(text)?;
    }
    assert_eq!(fresh_delivery_point_parses() - before, 2);
    assert_eq!(cache.delivery_point_snapshot(), (2, 2));
    // Public delivery parsing stores no signature equation or signing point.
    assert_eq!(cache.snapshot(), (0, 0, 0));
    assert_eq!(cache.point_snapshot(), (0, 0));
    Ok(())
}

#[derive(serde::Serialize)]
struct Timing {
    wall_ns: u64,
    process_cpu_ns: u64,
}
fn measure(deadline: Instant, mut parse: impl FnMut() -> Result<()>) -> Result<Timing> {
    ensure!(
        Instant::now() < deadline,
        "Delivery point profile budget expired"
    );
    let wall = Instant::now();
    let cpu = cpu_time::ProcessTime::try_now()?.as_duration();
    for _ in 0..128 {
        ensure!(
            Instant::now() < deadline,
            "Delivery point profile budget expired"
        );
        parse()?;
    }
    let process_cpu = cpu_time::ProcessTime::try_now()?
        .as_duration()
        .checked_sub(cpu)
        .ok_or_else(|| anyhow::anyhow!("Delivery point profile CPU decreased"))?;
    let wall = wall.elapsed();
    ensure!(
        Instant::now() < deadline,
        "Delivery point profile budget expired"
    );
    Ok(Timing {
        wall_ns: u64::try_from(wall.as_nanos())?,
        process_cpu_ns: u64::try_from(process_cpu.as_nanos())?,
    })
}

#[test]
#[ignore = "Explicit paired public-point parsing constituent profile; --ignored --exact --nocapture --test-threads=1; synthetic point, not Native/browser/release latency qualification"]
fn paired_original_and_owner_reused_delivery_public_point_parsing() -> Result<()> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(15))
        .ok_or_else(|| anyhow::anyhow!("Delivery point profile deadline overflow"))?;
    let text = point_text(7)?;
    let cache = OwnerSignatureMathCache::default();
    let _scope = cache.enter();
    original_parse(text.clone())?;
    DeliveryPublicKey::parse(text.clone())?;
    let mut rows = Vec::with_capacity(8);
    for round in 0..8 {
        let before = fresh_delivery_point_parses();
        let hits = cache.delivery_point_snapshot().1;
        let mut fresh = || original_parse(black_box(text.clone()));
        let mut reused = || DeliveryPublicKey::parse(black_box(text.clone())).map(|_| ());
        let (original, reused) = if round % 2 == 0 {
            (
                measure(deadline, &mut fresh)?,
                measure(deadline, &mut reused)?,
            )
        } else {
            let reused = measure(deadline, &mut reused)?;
            (measure(deadline, &mut fresh)?, reused)
        };
        let new_decodes = fresh_delivery_point_parses() - before;
        let hits = cache.delivery_point_snapshot().1 - hits;
        ensure!(
            new_decodes == 0 && hits == 128,
            "Delivery point profile did not reuse exact facts"
        );
        rows.push(
            serde_json::json!({"round":round, "original_first":round % 2 == 0,
            "operations_per_path":128, "original":original, "owner_reused":reused,
            "reused_path_fresh_decodes":new_decodes,"reused_path_hits":hits}),
        );
    }
    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({"version":1,
        "scope":"paired_same_process_public_point_parsing_constituent",
        "debug_assertions":cfg!(debug_assertions),"release_latency_qualified":false,
        "native_receive_measured":false,"browser_measured":false,"rows":rows}))?
    );
    Ok(())
}
