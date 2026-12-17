use super::*;
use kairos_rails::peer_contribution::coalesced::{coalesce_delivery_fetch, MAX_COALESCED_DELIVERY_WAITERS};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::sync::oneshot;

fn selection(fixture: &Fixture, release: &str, bytes: &[u8]) -> Result<DeliverySelection> {
    DeliverySelection::new(
        fixture.scope.clone(),
        PublicKey::from_signing_key(&key(73)),
        digest(release),
        sample(1, 0)?.torrent,
        Digest::hash(bytes),
        bytes.len() as u64,
    )
}

fn request(selection: &DeliverySelection, nonce: &str) -> Result<SignedDeliveryRequest> {
    SignedDeliveryRequest::issue(selection, digest(nonce), AT - 1000, AT + 1000, &key(73))
}

#[tokio::test]
async fn shared_fetch_survives_speculative_cancellation_and_earns_once() -> Result<()> {
    let bytes: Vec<_> = (0..1024).map(|index| (index % 251) as u8).collect();
    let mut fixture = configured()?;
    let mut owner = witnessed(&mut fixture)?;
    let selection = selection(&fixture, "generated object edition", &bytes)?;
    let original = request(&selection, "original foreground")?;
    let speculative = request(&selection, "speculative waiter")?;
    let foreground = request(&selection, "joined foreground")?;
    let foreground_id = foreground.id()?;
    let original_id = original.id()?;
    assert_ne!(foreground_id, original_id);
    let recipient = key(73);
    let response = SignedDeliveryResponse::issue(&selection, &original, &bytes, &key(72), AT - 1)?;
    let (release, released) = oneshot::channel();
    let dispatches = AtomicUsize::new(0);
    let serves = AtomicUsize::new(0);
    let (original, joined) = coalesce_delivery_fetch(
        &selection,
        original,
        vec![speculative, foreground],
        AT - 2,
        {
            let (dispatches, serves, bytes) = (&dispatches, &serves, &bytes);
            let response = response.clone();
            move |request| async move {
                assert_eq!(request.id()?, original_id);
                dispatches.fetch_add(1, Ordering::Relaxed);
                released.await?;
                serves.fetch_add(1, Ordering::Relaxed);
                Ok((response, bytes.clone()))
            }
        },
    )?;
    let mut joined = joined.into_iter();
    let mut speculative = Box::pin(joined.next().unwrap().receive(|| AT - 1));
    let mut foreground = Box::pin(joined.next().unwrap().receive(|| AT - 1));
    let mut original = Box::pin(original.accept(&recipient, || AT - 1));
    assert!(futures_util::poll!(&mut speculative).is_pending());
    assert!(futures_util::poll!(&mut original).is_pending());
    assert!(futures_util::poll!(&mut foreground).is_pending());
    assert_eq!(dispatches.load(Ordering::Relaxed), 1);
    assert_eq!(serves.load(Ordering::Relaxed), 0);
    drop(speculative);
    assert!(futures_util::poll!(&mut original).is_pending());
    assert!(futures_util::poll!(&mut foreground).is_pending());
    release.send(()).unwrap();
    let ((accepted, received), (joined_original, joined_bytes)) =
        tokio::try_join!(original, foreground)?;
    assert_eq!(dispatches.load(Ordering::Relaxed), 1);
    assert_eq!(serves.load(Ordering::Relaxed), 1);
    assert_eq!(received.as_ref(), bytes);
    assert!(Arc::ptr_eq(&received, &joined_bytes));
    assert_eq!(joined_original.id()?, foreground_id);
    assert!(VerifiedUsefulDelivery::accept(
        &selection,
        &joined_original,
        &response,
        &joined_bytes,
        &recipient,
        AT - 1,
    )
    .is_err());

    let first = sample(1, 0)?;
    let last = sample(2, 1000)?;
    let approved = ApprovedUsefulDelivery::issue(
        &fixture.scope,
        accepted,
        &first,
        &last,
        Interval {
            sequence: 1,
            start_ms: AT - 1000,
            end_ms: AT,
        },
        &fixture.issuer,
        AT,
    )?;
    let earned = import(&fixture, &owner, first, last, approved, AT)?;
    assert_eq!(
        earned
            .meter
            .receipt
            .contribution
            .as_ref()
            .unwrap()
            .resources
            .served_bytes,
        1024
    );
    assert!(matches!(
        owner.accept_verified_delivery_earning(&earned, AT)?,
        AcceptOutcome::Credited { amount: 1, .. }
    ));
    let selected = owner.selection()?;
    assert_eq!(selected.head.entries, 1);
    drop(owner);

    let account = fixture.root.join("account");
    let witness = fixture.root.join("witness");
    let mut owner = SharedAccountOwner::open(
        &account,
        &PRIVATE,
        &fixture.scope,
        &witness,
        PASSWORD,
        &selected,
    )?;
    let retained = (image(&account)?, image(&witness)?);
    assert!(matches!(
        owner.accept_verified_delivery_earning(&earned, AT)?,
        AcceptOutcome::Duplicate { .. }
    ));
    assert_eq!((image(&account)?, image(&witness)?), retained);
    assert_eq!(owner.selection()?.head.entries, 1);
    let view = owner.view(AT)?;
    let chronos = view.chronos.unwrap();
    assert_eq!(
        (
            view.balance,
            chronos.last_sequence,
            chronos.carry_resource_time
        ),
        (1, 1, 24)
    );
    Ok(())
}

#[test]
fn coalesced_fetch_refuses_incompatible_repeated_and_out_of_bounds_waiters() -> Result<()> {
    let fixture = configured()?;
    let bytes = [42; 32];
    let original_selection = selection(&fixture, "selected edition", &bytes)?;
    let other_edition = selection(&fixture, "different edition", &bytes)?;
    let mut other_fixture = configured()?;
    other_fixture.scope.room = "other-room".into();
    let other_scope = selection(&other_fixture, "selected edition", &bytes)?;
    let original = request(&original_selection, "foreground")?;
    let repeated = SignedDeliveryRequest::issue(
        &original_selection,
        digest("foreground"),
        AT - 999,
        AT + 999,
        &key(73),
    )?;
    assert_ne!(original.id()?, repeated.id()?);
    let max_joined = (1..MAX_COALESCED_DELIVERY_WAITERS)
        .map(|index| request(&original_selection, &format!("waiter {index}")))
        .collect::<Result<Vec<_>>>()?;
    let mut excessive = max_joined.clone();
    excessive.push(request(&original_selection, "extra waiter")?);
    let never_dispatch = |_| -> std::future::Ready<Result<(SignedDeliveryResponse, Vec<u8>)>> {
        panic!("Unpolled or refused batch dispatched a fetch")
    };
    let (_, joined) = coalesce_delivery_fetch(
        &original_selection,
        original.clone(),
        max_joined,
        AT,
        never_dispatch,
    )?;
    assert_eq!(joined.len() + 1, MAX_COALESCED_DELIVERY_WAITERS);
    for refused in [
        vec![],
        vec![repeated],
        vec![request(&other_edition, "incompatible edition")?],
        vec![request(&other_scope, "incompatible scope")?],
        excessive,
    ] {
        assert!(coalesce_delivery_fetch(
            &original_selection,
            original.clone(),
            refused,
            AT,
            never_dispatch
        )
        .is_err());
    }
    Ok(())
}

#[tokio::test]
async fn waiter_expiry_is_checked_when_shared_bytes_arrive() -> Result<()> {
    let fixture = configured()?;
    let bytes = [73; 64];
    let selection = selection(&fixture, "same selected edition", &bytes)?;
    let original = request(&selection, "foreground")?;
    let stale = SignedDeliveryRequest::issue(
        &selection,
        digest("short-lived waiter"),
        AT - 1000,
        AT,
        &key(73),
    )?;
    let response = SignedDeliveryResponse::issue(&selection, &original, &bytes, &key(72), AT - 1)?;
    let (original, joined) =
        coalesce_delivery_fetch(&selection, original, vec![stale], AT - 1, |_| async {
            Ok((response, bytes.to_vec()))
        })?;
    let recipient = key(73);
    let (_, received) = original.accept(&recipient, || AT).await?;
    assert_eq!(received.as_ref(), bytes);
    let joined = joined.into_iter().next().unwrap();
    assert!(joined.receive(|| AT).await.is_err());
    Ok(())
}
