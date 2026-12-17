//! Real requested-byte verification and guarded accounts with synthetic roles.
//! Loopback verifies this fixture's bytes, not a general production network route.
use super::*;
use kairos_rails::{
    peer_contribution::{
        DeliverySelection, SignedDeliveryRequest, SignedDeliveryResponse, VerifiedUsefulDelivery,
        MAX_USEFUL_DELIVERY_BYTES,
    },
    peer_contribution_meter::{
        ApprovedUsefulDelivery, VerifiedDeliveryEarningImport, MAX_VERIFIED_DELIVERY_EARNING_BYTES,
    },
};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};

#[path = "useful_delivery/coalesced.rs"]
mod coalesced;

pub(super) fn configured() -> Result<Fixture> {
    let mut f = Fixture::new()?;
    let rates = f.scope.policy.earning.as_mut().unwrap();
    rates.weights = ResourceTime {
        served_bytes: 1,
        ..Default::default()
    };
    rates.max_resources.served_bytes = MAX_USEFUL_DELIVERY_BYTES as u64;
    Ok(f)
}
pub(super) fn received_over_loopback(bytes: &[u8]) -> Result<Vec<u8>> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let sent = bytes.to_vec();
    let provider = std::thread::spawn(move || -> Result<()> {
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        stream.write_all(&sent)?;
        stream.shutdown(std::net::Shutdown::Write)?;
        Ok(())
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    let received = (|| -> Result<Vec<u8>> {
        let mut stream = loop {
            ensure!(
                Instant::now() < deadline,
                "Bounded test recipient accept expired"
            );
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(e) => return Err(e.into()),
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut received = Vec::new();
        (&mut stream)
            .take(MAX_USEFUL_DELIVERY_BYTES as u64 + 1)
            .read_to_end(&mut received)?;
        ensure!(
            received.len() <= MAX_USEFUL_DELIVERY_BYTES && Instant::now() < deadline,
            "Bounded test recipient read expired or overflowed"
        );
        Ok(received)
    })();
    provider
        .join()
        .map_err(|_| anyhow::anyhow!("Synthetic provider panicked"))??;
    received
}
fn verified(f: &Fixture, nonce: &str, bytes: &[u8], at: u64) -> Result<VerifiedUsefulDelivery> {
    let recipient = key(73);
    let selection = DeliverySelection::new(
        f.scope.clone(),
        PublicKey::from_signing_key(&recipient),
        digest("selected delivery release metadata"),
        sample(1, 0)?.torrent,
        Digest::hash(bytes),
        bytes.len() as u64,
    )?;
    let request =
        SignedDeliveryRequest::issue(&selection, digest(nonce), at - 1000, at + 1000, &recipient)?;
    let response = SignedDeliveryResponse::issue(&selection, &request, bytes, &key(72), at - 1)?;
    VerifiedUsefulDelivery::accept(&selection, &request, &response, bytes, &recipient, at - 1)
}
pub(super) fn approved(
    f: &Fixture,
    nonce: &str,
    bytes: &[u8],
    first: &LocalSample,
    last: &LocalSample,
    sequence: u64,
    end: u64,
) -> Result<ApprovedUsefulDelivery> {
    ApprovedUsefulDelivery::issue(
        &f.scope,
        verified(f, nonce, bytes, end)?,
        first,
        last,
        Interval {
            sequence,
            start_ms: end - (last.elapsed_ms - first.elapsed_ms),
            end_ms: end,
        },
        &f.issuer,
        end,
    )
}
pub(super) fn import(
    f: &Fixture,
    owner: &SharedAccountOwner,
    first: LocalSample,
    last: LocalSample,
    approved: ApprovedUsefulDelivery,
    at: u64,
) -> Result<VerifiedDeliveryEarningImport> {
    let quote = owner.prepare_verified_delivery_quote(&first, &last, &approved, at)?;
    let receipt = f.receipt(quote)?;
    let meter = MeterEarningImport {
        version: 1,
        first,
        last,
        eligibility: approved.eligibility().clone(),
        receipt,
    };
    Ok(VerifiedDeliveryEarningImport {
        version: 1,
        approved,
        meter,
    })
}
fn initial(f: &Fixture, owner: &SharedAccountOwner) -> Result<VerifiedDeliveryEarningImport> {
    let first = sample(1, 0)?;
    let last = sample(2, 1000)?;
    import(
        f,
        owner,
        first.clone(),
        last.clone(),
        approved(f, "event one", &[9; 1024], &first, &last, 1, AT)?,
        AT,
    )
}

#[test]
fn actual_recipient_bytes_approval_and_witnessed_earning_survive_reopen_and_exact_duplicate(
) -> Result<()> {
    let mut f = configured()?;
    let mut owner = witnessed(&mut f)?;
    // The recipient fixes requested bytes, hash and nonce before any transfer.
    let expected = [9; 1024];
    let recipient = key(73);
    let selection = DeliverySelection::new(
        f.scope.clone(),
        PublicKey::from_signing_key(&recipient),
        digest("selected delivery release metadata"),
        sample(1, 0)?.torrent,
        Digest::hash(expected),
        expected.len() as u64,
    )?;
    let request = SignedDeliveryRequest::issue(
        &selection,
        digest("real fixture delivery event"),
        AT - 1000,
        AT + 1000,
        &recipient,
    )?;
    let response =
        SignedDeliveryResponse::issue(&selection, &request, &expected, &key(72), AT - 1)?;
    let bytes = received_over_loopback(&expected)?;
    let fulfilled = VerifiedUsefulDelivery::accept(
        &selection,
        &request,
        &response,
        &bytes,
        &recipient,
        AT - 1,
    )?;
    let first = sample(1, 0)?;
    let last = sample(2, 1000)?;
    let accepted = ApprovedUsefulDelivery::issue(
        &f.scope,
        fulfilled,
        &first,
        &last,
        Interval {
            sequence: 1,
            start_ms: AT - (last.elapsed_ms - first.elapsed_ms),
            end_ms: AT,
        },
        &f.issuer,
        AT,
    )?;
    let before = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    let full = import(&f, &owner, first, last, accepted, AT)?;
    assert_eq!(
        before,
        (
            image(&f.root.join("account"))?,
            image(&f.root.join("witness"))?
        )
    );
    assert_eq!(
        full.meter
            .receipt
            .contribution
            .as_ref()
            .unwrap()
            .resources
            .served_bytes,
        1024
    );
    assert!(matches!(
        owner.accept_verified_delivery_earning(&full, AT)?,
        AcceptOutcome::Credited { amount: 1, .. }
    ));
    let selected = owner.selection()?;
    drop(owner);
    let mut owner = SharedAccountOwner::open(
        &f.root.join("account"),
        &PRIVATE,
        &f.scope,
        &f.root.join("witness"),
        PASSWORD,
        &selected,
    )?;
    let retained = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    assert!(matches!(
        owner.accept_verified_delivery_earning(&full, AT)?,
        AcceptOutcome::Duplicate { .. }
    ));
    assert_eq!(
        retained,
        (
            image(&f.root.join("account"))?,
            image(&f.root.join("witness"))?
        )
    );
    Ok(())
}

#[test]
fn selected_roles_exact_requested_content_nonce_and_window_are_required_before_approval(
) -> Result<()> {
    let f = configured()?;
    let bytes = [9; 1024];
    let recipient = key(73);
    for same in [f.scope.member.clone(), f.scope.issuer.clone()] {
        assert!(DeliverySelection::new(
            f.scope.clone(),
            same,
            digest("release"),
            sample(1, 0)?.torrent,
            Digest::hash(bytes),
            1024
        )
        .is_err());
    }
    let selection = DeliverySelection::new(
        f.scope.clone(),
        PublicKey::from_signing_key(&recipient),
        digest("release"),
        sample(1, 0)?.torrent,
        Digest::hash(bytes),
        1024,
    )?;
    let request = SignedDeliveryRequest::issue(
        &selection,
        digest("selected nonce"),
        AT - 1000,
        AT + 1000,
        &recipient,
    )?;
    assert!(SignedDeliveryResponse::issue(&selection, &request, &bytes, &key(74), AT).is_err());
    assert!(SignedDeliveryResponse::issue(&selection, &request, &[8; 1024], &key(72), AT).is_err());
    let response = SignedDeliveryResponse::issue(&selection, &request, &bytes, &key(72), AT)?;
    for wrong in [&[8; 1024][..], &bytes[..1023], &[9; 1025][..]] {
        assert!(VerifiedUsefulDelivery::accept(
            &selection, &request, &response, wrong, &recipient, AT
        )
        .is_err());
    }
    assert!(
        VerifiedUsefulDelivery::accept(&selection, &request, &response, &bytes, &key(74), AT)
            .is_err()
    );
    assert!(VerifiedUsefulDelivery::accept(
        &selection,
        &request,
        &response,
        &bytes,
        &recipient,
        AT + 1000
    )
    .is_err());
    let other = SignedDeliveryRequest::issue(
        &selection,
        digest("other nonce"),
        AT - 1000,
        AT + 1000,
        &recipient,
    )?;
    assert!(
        VerifiedUsefulDelivery::accept(&selection, &other, &response, &bytes, &recipient, AT)
            .is_err()
    );
    Ok(())
}

#[test]
fn actual_proof_and_issuer_approval_are_required_and_refusal_preserves_account_bytes() -> Result<()>
{
    let mut f = configured()?;
    let mut owner = witnessed(&mut f)?;
    let full = initial(&f, &owner)?;
    let before = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    for path in [0, 1, 2, 3, 4] {
        let mut raw = serde_json::to_value(&full)?;
        match path {
            0 => raw["approved"]["proof"]["received_bytes"] = serde_json::json!("CA".repeat(512)),
            1 => {
                raw["approved"]["proof"]["request"]["claims"]["nonce"] =
                    serde_json::json!(digest("relabeled nonce"))
            }
            2 => {
                raw["approved"]["approval"]["proof"] = serde_json::json!(digest("other full proof"))
            }
            3 => {
                raw["meter"]["eligibility"]["claims"]["eligible_served_bytes"] =
                    serde_json::json!(1025)
            }
            _ => {
                raw["meter"]["receipt"]["approved_release"] =
                    serde_json::json!(digest("other release"))
            }
        }
        let changed: VerifiedDeliveryEarningImport = serde_json::from_value(raw)?;
        assert!(owner
            .accept_verified_delivery_earning(&changed, AT)
            .is_err());
        assert_eq!(
            before,
            (
                image(&f.root.join("account"))?,
                image(&f.root.join("witness"))?
            )
        );
    }
    assert!(matches!(
        owner.accept_verified_delivery_earning(&full, AT)?,
        AcceptOutcome::Credited { .. }
    ));
    Ok(())
}

#[test]
fn stable_delivery_event_cannot_be_reminted_with_new_time_samples_or_signatures() -> Result<()> {
    let mut f = configured()?;
    let mut owner = witnessed(&mut f)?;
    let full = initial(&f, &owner)?;
    owner.accept_verified_delivery_earning(&full, AT)?;
    let selected = owner.selection()?;
    drop(owner);
    let owner = SharedAccountOwner::open(
        &f.root.join("account"),
        &PRIVATE,
        &f.scope,
        &f.root.join("witness"),
        PASSWORD,
        &selected,
    )?;
    let first = sample(2, 1000)?;
    let last = sample(3, 2000)?;
    let another = approved(&f, "event one", &[9; 1024], &first, &last, 2, AT + 1000)?;
    assert_eq!(
        full.meter.eligibility.claims.useful_evidence,
        another.eligibility().claims.useful_evidence
    );
    assert!(owner
        .prepare_verified_delivery_quote(&first, &last, &another, AT + 1000)
        .is_err());
    Ok(())
}

#[test]
fn legacy_ordinary_receipt_cannot_be_retrofitted_with_verified_proof() -> Result<()> {
    let mut f = configured()?;
    let mut owner = witnessed(&mut f)?;
    let full = initial(&f, &owner)?;
    owner.accept(&full.meter.receipt, AT)?;
    let before = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    assert!(owner.accept_verified_delivery_earning(&full, AT).is_err());
    assert_eq!(
        before,
        (
            image(&f.root.join("account"))?,
            image(&f.root.join("witness"))?
        )
    );
    Ok(())
}

#[test]
fn served_only_earnings_require_full_proof_instead_of_legacy_eligibility_or_meter_import(
) -> Result<()> {
    let mut f = configured()?;
    let mut owner = witnessed(&mut f)?;
    let full = initial(&f, &owner)?;
    let first = &full.meter.first;
    let last = &full.meter.last;
    let eligibility = &full.meter.eligibility;
    let release = &full.meter.receipt.approved_release;
    let accepted = EligibilitySequence::start(MeterSelection::from_scope(&f.scope)?).accept(
        eligibility,
        &LocalDelta::between(first, last)?,
        AT,
    )?;
    let before = (
        image(&f.root.join("account"))?,
        image(&f.root.join("witness"))?,
    );
    assert!(accepted
        .contribution(f.scope.policy.earning.as_ref().unwrap(), 0)
        .is_err());
    assert!(owner
        .prepare_accepted_meter_sharing_quote(&accepted, release, AT)
        .is_err());
    assert!(owner
        .prepare_meter_earning_quote(first, last, eligibility, release, AT)
        .is_err());
    assert!(owner.accept_meter_earning(&full.meter, AT).is_err());
    assert_eq!(
        before,
        (
            image(&f.root.join("account"))?,
            image(&f.root.join("witness"))?
        )
    );
    let quote = owner.prepare_verified_delivery_quote(first, last, &full.approved, AT)?;
    assert_eq!(
        quote.evidence_source,
        "recipient_verified_requested_content_and_selected_issuer_approval"
    );
    assert!(!quote.release_approval_verified);
    assert!(quote.unsigned);
    assert!(
        !quote.rewards_issued
            && !quote.durable_meter_floors
            && !quote.execution_permission
            && !quote.global_consensus
    );
    assert!(matches!(
        owner.accept_verified_delivery_earning(&full, AT)?,
        AcceptOutcome::Credited { amount: 1, .. }
    ));
    Ok(())
}

#[test]
fn usage_reports_and_cpu_ram_storage_or_time_weights_cannot_create_delivery_earnings() -> Result<()>
{
    for resource in 0..4 {
        let mut f = configured()?;
        let weights = &mut f.scope.policy.earning.as_mut().unwrap().weights;
        match resource {
            0 => weights.cpu_ms = 1,
            1 => weights.ram_mib_ms = 1,
            2 => weights.storage_mib_ms = 1,
            _ => weights.sharing_ms = 1,
        };
        // Selected actual bytes may fulfill a request, but cannot become these
        // unsupported resource measurements merely because a valid role signs.
        let actual = verified(&f, "incompatible measured resource", &[9; 1024], AT)?;
        assert!(ApprovedUsefulDelivery::issue(
            &f.scope,
            actual,
            &sample(1, 0)?,
            &sample(2, 1000)?,
            Interval {
                sequence: 1,
                start_ms: AT - 1000,
                end_ms: AT
            },
            &f.issuer,
            AT
        )
        .is_err());
    }
    let f = configured()?;
    let actual = verified(&f, "counter upper bound", &[9; 1024], AT)?;
    let mut last = sample(2, 1000)?;
    last.uploaded_bytes = 1023;
    assert!(ApprovedUsefulDelivery::issue(
        &f.scope,
        actual,
        &sample(1, 0)?,
        &last,
        Interval {
            sequence: 1,
            start_ms: AT - 1000,
            end_ms: AT
        },
        &f.issuer,
        AT
    )
    .is_err());
    Ok(())
}

#[test]
fn complete_private_wire_is_bounded_canonical_and_refuses_missing_or_duplicate_proof() -> Result<()>
{
    let mut f = configured()?;
    let owner = witnessed(&mut f)?;
    let full = initial(&f, &owner)?;
    let bytes = full.canonical_bytes()?;
    assert!(bytes.len() < MAX_VERIFIED_DELIVERY_EARNING_BYTES);
    assert_eq!(
        VerifiedDeliveryEarningImport::parse_canonical(&bytes)?.canonical_bytes()?,
        bytes
    );
    assert!(VerifiedDeliveryEarningImport::parse_canonical(&vec![
        b'{';
        MAX_VERIFIED_DELIVERY_EARNING_BYTES
            + 1
    ])
    .is_err());
    let mut padded = bytes.clone();
    padded.push(b' ');
    assert!(VerifiedDeliveryEarningImport::parse_canonical(&padded).is_err());
    let duplicate =
        String::from_utf8(bytes)?.replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
    assert!(VerifiedDeliveryEarningImport::parse_canonical(duplicate.as_bytes()).is_err());
    let mut raw = serde_json::to_value(&full)?;
    raw["approved"]["proof"] = serde_json::json!([]);
    assert!(serde_json::from_value::<VerifiedDeliveryEarningImport>(raw).is_err());
    Ok(())
}

#[test]
fn two_guarded_subturn_deliveries_cross_threshold_after_cold_reopen() -> Result<()> {
    let mut fixture = configured()?;
    let mut owner = witnessed(&mut fixture)?;
    let account = fixture.root.join("account");
    let witness = fixture.root.join("witness");
    let recipient = key(73);
    let first_end = AT;
    let second_end = AT + 1000;
    let first_sample = sample(1, 0)?;
    let boundary_sample = sample(2, 1000)?;
    let final_sample = sample(3, 2000)?;

    // The synthetic provider commits to each independently selected payload
    // before the actual loopback recipient reads it.
    let receive = |expected: &[u8],
                   nonce: &str,
                   start,
                   end,
                   sequence,
                   first: &LocalSample,
                   last: &LocalSample| {
        let selection = DeliverySelection::new(
            fixture.scope.clone(),
            PublicKey::from_signing_key(&recipient),
            digest("fractional verified delivery release"),
            first.torrent.clone(),
            Digest::hash(expected),
            u64::try_from(expected.len())?,
        )?;
        let request =
            SignedDeliveryRequest::issue(&selection, digest(nonce), start, end + 1000, &recipient)?;
        let response =
            SignedDeliveryResponse::issue(&selection, &request, expected, &key(72), end - 1)?;
        let actual = received_over_loopback(expected)?;
        assert_eq!(actual, expected);
        let verified = VerifiedUsefulDelivery::accept(
            &selection,
            &request,
            &response,
            &actual,
            &recipient,
            end - 1,
        )?;
        ApprovedUsefulDelivery::issue(
            &fixture.scope,
            verified,
            first,
            last,
            Interval {
                sequence,
                start_ms: start,
                end_ms: end,
            },
            &fixture.issuer,
            end,
        )
    };

    let first = receive(
        &[0x49; 480],
        "fractional delivery one",
        first_end - 1000,
        first_end,
        1,
        &first_sample,
        &boundary_sample,
    )?;
    let first = import(
        &fixture,
        &owner,
        first_sample.clone(),
        boundary_sample.clone(),
        first,
        first_end,
    )?;
    let first_claim = first.meter.receipt.contribution.as_ref().unwrap();
    assert_eq!(
        (first_claim.resources.served_bytes, first_claim.carry_in),
        (480, 0)
    );
    assert!(matches!(
        owner.accept_verified_delivery_earning(&first, first_end)?,
        AcceptOutcome::Credited { amount: 0, .. }
    ));
    let selected = owner.selection()?;
    assert_eq!(selected.head.entries, 1);
    drop(owner);

    let mut owner = SharedAccountOwner::open(
        &account,
        &PRIVATE,
        &fixture.scope,
        &witness,
        PASSWORD,
        &selected,
    )?;
    let view = owner.view(first_end)?;
    let chronos = view.chronos.unwrap();
    assert_eq!(
        (
            view.balance,
            chronos.last_sequence,
            chronos.carry_resource_time
        ),
        (0, 1, 480)
    );
    let before_duplicate = (image(&account)?, image(&witness)?);
    assert!(matches!(
        owner.accept_verified_delivery_earning(&first, first_end)?,
        AcceptOutcome::Duplicate { .. }
    ));
    assert_eq!((image(&account)?, image(&witness)?), before_duplicate);
    let second = receive(
        &[0x67; 535],
        "fractional delivery two",
        first_end,
        second_end,
        2,
        &boundary_sample,
        &final_sample,
    )?;
    let second = import(
        &fixture,
        &owner,
        boundary_sample,
        final_sample,
        second,
        second_end,
    )?;
    let second_claim = second.meter.receipt.contribution.as_ref().unwrap();
    assert_eq!(
        (second_claim.resources.served_bytes, second_claim.carry_in),
        (535, 480)
    );
    assert!(matches!(
        owner.accept_verified_delivery_earning(&second, second_end)?,
        AcceptOutcome::Credited { amount: 1, .. }
    ));
    let selected = owner.selection()?;
    assert_eq!(selected.head.entries, 2);
    drop(owner);

    let mut owner = SharedAccountOwner::open(
        &account,
        &PRIVATE,
        &fixture.scope,
        &witness,
        PASSWORD,
        &selected,
    )?;
    let view = owner.view(second_end)?;
    let chronos = view.chronos.unwrap();
    assert_eq!(
        (
            view.balance,
            chronos.last_sequence,
            chronos.carry_resource_time
        ),
        (1, 2, 15)
    );
    let before_duplicate = (image(&account)?, image(&witness)?);
    assert!(matches!(
        owner.accept_verified_delivery_earning(&second, second_end)?,
        AcceptOutcome::Duplicate { .. }
    ));
    assert_eq!((image(&account)?, image(&witness)?), before_duplicate);
    Ok(())
}

#[path = "useful_delivery/provider_change.rs"]
mod provider_change;
