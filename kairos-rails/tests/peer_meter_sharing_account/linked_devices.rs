//! One hosted fixture with two separately bound device keys and one member ledger.
use super::*;
use crate::device_binding_fixture::{Fixture as BindingFixture, NOW, ROOM};
use anyhow::Context;
use kairos_rails::{
    peer_admission::Permission,
    peer_contribution::{
        DeliverySelection, SignedDeliveryRequest, SignedDeliveryResponse, VerifiedUsefulDelivery,
    },
    peer_contribution_meter::{ApprovedUsefulDelivery, VerifiedDeliveryEarningImport},
    peer_device_binding::{
        answer_device_binding, begin_device_binding, verify_device_binding,
        DeviceDeliveryPrivateKey,
    },
    peer_governance_state::GovernanceJournal,
    peer_remote_work::WorkScope,
    peer_service_job::{
        JobBinding, ServiceConsent, ServiceContext, ServiceInterval, ServiceOutcome,
        ServiceProposal, SettlementClaims, SignedSettlement, TerminalContext,
    },
    peer_turns::{
        AccountServiceConsentClaims, NormalSettlementAudit, ReserveOutcome, SettleOutcome,
        SignedAccountServiceConsent,
    },
};

const DELIVERY_MS: u64 = 1_000;

struct DeliveryInput<'a> {
    sequence: u64,
    clock_ms: u64,
    device: &'a DeviceDeliveryPrivateKey,
    recipient: &'a SigningKey,
    payload: &'a [u8],
}

fn earn(
    f: &Fixture,
    owner: &mut SharedAccountOwner,
    bindings: &BindingFixture,
    journal: &GovernanceJournal,
    input: DeliveryInput<'_>,
) -> Result<VerifiedDeliveryEarningImport> {
    let DeliveryInput {
        sequence,
        clock_ms,
        device,
        recipient,
        payload,
    } = input;
    let grant = bindings.grant_for(
        &bindings.checkpoint,
        1,
        NOW + 300_000 + sequence,
        vec![Permission::Chat, Permission::Offer],
    )?;
    let pins = bindings.pins(&grant, device)?;
    let mut clock = || Ok(clock_ms);
    let (challenge, pending) = begin_device_binding(journal, &pins, &grant, &f.issuer, &mut clock)?;
    let response = answer_device_binding(
        journal,
        &pins,
        &challenge,
        device,
        &bindings.chat,
        &mut clock,
    )?;
    let binding = verify_device_binding(journal, &pins, pending, &response, &mut clock)?;
    let participant = binding.scope();
    let start_ms = clock_ms + 1;
    let at = start_ms + DELIVERY_MS;
    ensure!(
        pins.room == f.scope.room
            && participant.issuer() == &f.scope.issuer
            && participant.chat_key() == &f.scope.member
            && participant.delivery_key() == device.public_key()
            && participant.grant_id() == &grant.id()?
            && binding.verified_at_ms() < start_ms
            && at < binding.expires_at_ms(),
        "Selected live device binding differs from the earning account"
    );
    // The fixture issuer assigns the verified binding its own telemetry stream.
    // The account retains the approved delta and recipient proof. The delivery
    // protocol authenticates the provider through the shared member signing key.
    let stream = participant.id()?;
    let first = LocalSample {
        stream: stream.clone(),
        ..sample(1, 0)?
    };
    let last = LocalSample {
        stream,
        ..sample(2, DELIVERY_MS)?
    };
    let selection = DeliverySelection::new(
        f.scope.clone(),
        PublicKey::from_signing_key(recipient),
        digest("linked-device fixture release metadata"),
        first.torrent.clone(),
        Digest::hash(payload),
        payload.len() as u64,
    )?;
    let request = SignedDeliveryRequest::issue(
        &selection,
        binding.challenge_id().clone(),
        clock_ms,
        at + 2_000,
        recipient,
    )?;
    let response =
        SignedDeliveryResponse::issue(&selection, &request, payload, &bindings.chat, at - 1)?;
    let bytes = useful_delivery::received_over_loopback(payload)?;
    let accepted =
        VerifiedUsefulDelivery::accept(&selection, &request, &response, &bytes, recipient, at - 1)?;
    let approved = ApprovedUsefulDelivery::issue(
        &f.scope,
        accepted,
        &first,
        &last,
        Interval {
            sequence,
            start_ms,
            end_ms: at,
        },
        &f.issuer,
        at,
    )?;
    let earned = useful_delivery::import(f, owner, first, last, approved, at)?;
    assert_eq!(
        owner.accept_verified_delivery_earning(&earned, at)?,
        AcceptOutcome::Credited {
            receipt: earned.meter.receipt.id()?,
            amount: 1,
        }
    );
    Ok(earned)
}

fn spend(
    f: &Fixture,
    owner: &mut SharedAccountOwner,
    bindings: &BindingFixture,
    at: u64,
) -> Result<(Digest, NormalSettlementAudit)> {
    let job = digest("one linked-device account service");
    let proposal = ServiceProposal {
        job: JobBinding {
            job: job.clone(),
            input: digest("generated service input"),
            kind: ServiceKind::CitedSearch,
            genesis: bindings.parent.id().clone(),
            checkpoint: bindings.checkpoint.id().clone(),
            epoch: bindings.checkpoint.epoch(),
            approved_release: digest("linked-device fixture service release metadata"),
            requester_work: WorkScope::new(digest("generated requester"), 1)?,
            executor: PublicKey::from_signing_key(&key(74)),
            executor_work: WorkScope::new(digest("generated executor"), 1)?,
            request: Some(digest("generated bounded request")),
        },
        maximum_resources: service_resources(2_000),
        expires_at_ms: at + 100,
    };
    let quote = owner.quote_service_reservation(&proposal, at)?;
    assert_eq!(quote.claims.maximum_turns, 2);
    let selected = owner.selection()?;
    let consent = SignedAccountServiceConsent::issue(
        AccountServiceConsentClaims {
            version: 1,
            account_scope: f.scope.id()?,
            member: f.scope.member.clone(),
            selected: selected.clone(),
            job: job.clone(),
            consent: ServiceConsent {
                quote_id: quote.quote_id.clone(),
                maximum_turns: 2,
            },
            issued_at_ms: at,
            expires_at_ms: at + 100,
        },
        &f.scope,
        &selected,
        &quote,
        &bindings.chat,
    )?;
    let ReserveOutcome::Reserved { reservation } =
        owner.reserve_member_service(&quote, &consent, at)?
    else {
        anyhow::bail!("Expected one fresh member-authorized reservation");
    };
    let policy = service(&f.scope, &f.issuer)?;
    let context = ServiceContext::new(&f.scope, &policy)?;
    let checked = quote.check(&context, &quote.quote_id, at)?;
    let terminal = TerminalContext::new(&context, &checked, &reservation)?;
    let statement = SignedSettlement::issue(
        SettlementClaims {
            version: 1,
            account_scope: f.scope.id()?,
            service_policy: policy.id().clone(),
            reservation: reservation.clone(),
            job_binding: proposal.job.id()?,
            original_window_start_ms: quote.claims.window_start_ms,
            outcome: ServiceOutcome::Completed,
            resources: proposal.maximum_resources,
            interval: Some(ServiceInterval {
                started_at_ms: at,
                elapsed_micros: 2_000,
            }),
            output: Some(digest("generated service output declaration")),
            issued_at_ms: at + 2,
            issuer: f.scope.issuer.clone(),
        },
        &terminal,
        &f.issuer,
    )?;
    let SettleOutcome::Settled { audit } = owner.settle_service(&statement, at + 2)? else {
        anyhow::bail!("Expected one fresh settlement");
    };
    assert_eq!((audit.charged_turns, audit.refunded_turns), (2, 0));
    Ok((job, audit))
}

#[test]
fn two_linked_devices_earn_and_spend_once_in_one_witnessed_account() -> Result<()> {
    let bindings = BindingFixture::new()?;
    let mut f = useful_delivery::configured()?;
    f.scope.room = ROOM.into();
    f.scope.member = PublicKey::from_signing_key(&bindings.chat);
    f.issuer = bindings.signing[1].clone();
    f.scope.issuer = PublicKey::from_signing_key(&f.issuer);
    let journal = bindings.journal(&f.root.join("journal"))?;
    let mut owner =
        witnessed(&mut f).context("Create the empty account and its private witness")?;
    let first_device = DeviceDeliveryPrivateKey::generate()?;
    let second_device = DeviceDeliveryPrivateKey::generate()?;
    assert_ne!(first_device.public_key(), second_device.public_key());
    let first_clock = NOW + 2_000;
    let second_clock = first_clock + DELIVERY_MS + 2;
    let empty = owner.view(first_clock).context("Read the empty account")?;
    assert_eq!(empty.balance, 0);
    let first = earn(
        &f,
        &mut owner,
        &bindings,
        &journal,
        DeliveryInput {
            sequence: 1,
            clock_ms: first_clock,
            device: &first_device,
            recipient: &key(73),
            payload: &[9; 1200],
        },
    )
    .context("First linked device earning")?;
    let first_balance = owner.view(second_clock)?.balance;
    assert_eq!(first_balance, 1);
    let second = earn(
        &f,
        &mut owner,
        &bindings,
        &journal,
        DeliveryInput {
            sequence: 2,
            clock_ms: second_clock,
            device: &second_device,
            recipient: &key(75),
            payload: &[7; 1300],
        },
    )
    .context("Second linked device earning")?;
    assert_ne!(first.meter.first.stream, second.meter.first.stream);
    assert_ne!(first.meter.receipt.id()?, second.meter.receipt.id()?);
    assert_ne!(
        first.meter.eligibility.claims.useful_evidence,
        second.meter.eligibility.claims.useful_evidence
    );
    let spend_at = second_clock + DELIVERY_MS + 2;
    let combined_balance = owner.view(spend_at)?.balance;
    assert_eq!(combined_balance, 2);
    let (job, audit) = spend(&f, &mut owner, &bindings, spend_at).context("One combined spend")?;
    let reopened_at = spend_at + 10;
    let view = owner.view(reopened_at)?;
    assert_eq!((view.balance, view.receipts), (0, 2));
    let chronos = view
        .chronos
        .as_ref()
        .context("Retained earning sequence missing")?;
    assert_eq!(
        (chronos.last_sequence, chronos.carry_resource_time),
        (2, 500)
    );
    let selected = owner.selection()?;
    assert_eq!(selected.head.entries, 4);
    let account = f.root.join("account");
    let witness = f.root.join("witness");
    drop((owner, journal, bindings, first_device, second_device));
    let mut owner =
        SharedAccountOwner::open(&account, &PRIVATE, &f.scope, &witness, PASSWORD, &selected)
            .context("Cold-open the account and witness at the retained head")?;
    let reopened = owner.view(reopened_at)?;
    assert_eq!(reopened, view);
    assert_eq!(
        owner.service_status(&job, reopened_at)?.terminal.as_ref(),
        Some(&audit)
    );
    let retained = (image(&account)?, image(&witness)?);
    let verified_earnings = [first, second];
    let verified_devices = verified_earnings.len();
    let mut duplicates = 0;
    for earned in verified_earnings {
        let earned = VerifiedDeliveryEarningImport::parse_canonical(&earned.canonical_bytes()?)?;
        assert_eq!(
            owner
                .accept_verified_delivery_earning(&earned, reopened_at)
                .context("Submit the retained delivery receipt after reopening")?,
            AcceptOutcome::Duplicate {
                receipt: earned.meter.receipt.id()?,
            }
        );
        duplicates += 1;
    }
    assert_eq!((image(&account)?, image(&witness)?), retained);
    assert_eq!(owner.selection()?, selected);
    assert_eq!(owner.view(reopened_at)?, view);
    println!(
        "linked-device-earning verified_devices={verified_devices} receipts={} after_first={first_balance} before_spend={combined_balance} spent={} reopened_balance={} carry={} retained_entries={} duplicates={duplicates}",
        reopened.receipts,
        audit.charged_turns,
        reopened.balance,
        chronos.carry_resource_time,
        selected.head.entries,
    );
    Ok(())
}
