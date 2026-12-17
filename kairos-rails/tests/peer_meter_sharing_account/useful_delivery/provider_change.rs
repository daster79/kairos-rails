use super::*;
use anyhow::Context;
use std::os::unix::fs::OpenOptionsExt;

const FILE_LEN: usize = 1_024;
const CUT: usize = 480;
const ACCEPTED_AT: u64 = AT - 1;

struct Supplier {
    name: &'static str,
    signer: SigningKey,
    fixture: Fixture,
    selection: DeliverySelection,
    request: SignedDeliveryRequest,
}

impl Supplier {
    fn opt_in(
        name: &'static str,
        signer: SigningKey,
        recipient: &SigningKey,
        bytes: &[u8],
    ) -> Result<(Self, SharedAccountOwner)> {
        let mut fixture = configured()?;
        fixture.scope.member = PublicKey::from_signing_key(&signer);
        let owner = witnessed(&mut fixture)?;
        let selection = DeliverySelection::new(
            fixture.scope.clone(),
            PublicKey::from_signing_key(recipient),
            digest("generated file release for supplier change"),
            sample(1, 0)?.torrent,
            Digest::hash(bytes),
            bytes.len() as u64,
        )?;
        // Both selections deliberately model the same recipient intent. Event IDs remain
        // local to each supplier’s account.
        let request = SignedDeliveryRequest::issue(
            &selection,
            digest("Runa's generated file request"),
            AT - 1000,
            AT + 1000,
            recipient,
        )?;
        Ok((
            Self {
                name,
                signer,
                fixture,
                selection,
                request,
            },
            owner,
        ))
    }

    fn stage_loopback(&self, sent: &[u8]) -> Result<PathBuf> {
        let received = received_over_loopback(sent)?;
        assert_eq!(received, sent);
        let path = self.fixture.root.join("received.generated");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?
            .write_all(&received)?;
        Ok(path)
    }

    fn response(&self, bytes: &[u8]) -> Result<SignedDeliveryResponse> {
        SignedDeliveryResponse::issue(
            &self.selection,
            &self.request,
            bytes,
            &self.signer,
            ACCEPTED_AT,
        )
    }

    fn approve(
        &self,
        owner: &SharedAccountOwner,
        fulfilled: VerifiedUsefulDelivery,
    ) -> Result<VerifiedDeliveryEarningImport> {
        let first = LocalSample {
            stream: Digest::hash(format!("{} fixture meter", self.name)),
            ..sample(1, 0)?
        };
        let last = LocalSample {
            stream: first.stream.clone(),
            uploaded_bytes: FILE_LEN as u64,
            ..sample(2, 1000)?
        };
        let approved = ApprovedUsefulDelivery::issue(
            &self.fixture.scope,
            fulfilled,
            &first,
            &last,
            Interval {
                sequence: 1,
                start_ms: AT - 1000,
                end_ms: AT,
            },
            &self.fixture.issuer,
            AT,
        )?;
        let earning = import(&self.fixture, owner, first, last, approved, AT)?;
        let contribution = earning.meter.receipt.contribution.as_ref().unwrap();
        let rates = self.fixture.scope.policy.earning.as_ref().unwrap();
        assert_eq!(contribution.rates, rates.id()?);
        assert_eq!(
            (contribution.resources.served_bytes, contribution.carry_in),
            (FILE_LEN as u64, 0)
        );
        assert_eq!(earning.meter.receipt.amount, 1);
        println!(
            "{} issuer={} earning_rates={}",
            self.name,
            self.fixture.scope.issuer.as_str(),
            rates.id()?.as_str()
        );
        Ok(earning)
    }

    fn reopen(&self, owner: SharedAccountOwner) -> Result<SharedAccountOwner> {
        let selected = owner.selection()?;
        drop(owner);
        SharedAccountOwner::open(
            &self.fixture.root.join("account"),
            &PRIVATE,
            &self.fixture.scope,
            &self.fixture.root.join("witness"),
            PASSWORD,
            &selected,
        )
    }

    fn retained(&self) -> Result<(Image, Image)> {
        Ok((
            image(&self.fixture.root.join("account"))?,
            image(&self.fixture.root.join("witness"))?,
        ))
    }

    fn assert_earning(
        &self,
        owner: &SharedAccountOwner,
        expected: (u64, u64, u64, u64),
    ) -> Result<()> {
        let view = owner.view(AT)?;
        let (sequence, carry) = view
            .chronos
            .map_or((0, 0), |v| (v.last_sequence, v.carry_resource_time));
        let actual = (
            owner.selection()?.head.entries,
            view.balance,
            sequence,
            carry,
        );
        assert_eq!(actual, expected, "{}", self.name);
        println!(
            "{} entries={} balance={} sequence={} carry={}",
            self.name, actual.0, actual.1, actual.2, actual.3
        );
        Ok(())
    }

    fn accept(
        &self,
        response: &SignedDeliveryResponse,
        file: &Path,
        recipient: &SigningKey,
    ) -> Result<VerifiedUsefulDelivery> {
        VerifiedUsefulDelivery::accept_from_private_file(
            &self.selection,
            &self.request,
            response,
            file,
            recipient,
            ACCEPTED_AT,
        )
    }
}

fn generated_file() -> Vec<u8> {
    (0..FILE_LEN).map(|index| (index % 251) as u8).collect()
}

#[test]
fn partial_supplier_earns_zero_replacement_earns_once_after_cold_reopen() -> Result<()> {
    let bytes = generated_file();
    let runa = key(73);
    let (ada, ada_owner) = Supplier::opt_in("Ada", key(72), &runa, &bytes)?;
    let ada_before = ada.retained()?;
    let ada_response = ada.response(&bytes)?;
    let partial = ada.stage_loopback(&bytes[..CUT])?;
    let refusal = ada
        .accept(&ada_response, &partial, &runa)
        .err()
        .context("Short file accepted")?;
    assert!(refusal
        .to_string()
        .contains("Actual received bytes do not fulfill exact selected request"));

    let (bo, mut bo_owner) = Supplier::opt_in("Bo", key(74), &runa, &bytes)?;
    assert_ne!(ada.request.id()?, bo.request.id()?);
    assert!(SignedDeliveryResponse::issue(
        &ada.selection,
        &ada.request,
        &bytes,
        &bo.signer,
        ACCEPTED_AT,
    )
    .is_err());
    let replacement = bo.stage_loopback(&bytes)?;
    assert!(bo.accept(&ada_response, &replacement, &runa).is_err());
    let fulfilled = bo.accept(&bo.response(&bytes)?, &replacement, &runa)?;
    let approval = bo.approve(&bo_owner, fulfilled)?;
    assert!(matches!(
        bo_owner.accept_verified_delivery_earning(&approval, AT)?,
        AcceptOutcome::Credited { amount: 1, .. }
    ));
    let mut ada_owner = ada.reopen(ada_owner)?;
    let mut bo_owner = bo.reopen(bo_owner)?;
    let bo_before_replay = bo.retained()?;
    assert!(ada_owner
        .accept_verified_delivery_earning(&approval, AT)
        .is_err());
    assert!(matches!(
        bo_owner.accept_verified_delivery_earning(&approval, AT)?,
        AcceptOutcome::Duplicate { .. }
    ));
    assert_eq!(ada.retained()?, ada_before);
    assert_eq!(bo.retained()?, bo_before_replay);
    ada.assert_earning(&ada_owner, (0, 0, 0, 0))?;
    bo.assert_earning(&bo_owner, (1, 1, 1, 24))?;
    Ok(())
}

#[test]
fn separately_approved_complete_deliveries_keep_distinct_supplier_events() -> Result<()> {
    let bytes = generated_file();
    let runa = key(73);
    let (ada, ada_owner) = Supplier::opt_in("Ada", key(72), &runa, &bytes)?;
    let (bo, bo_owner) = Supplier::opt_in("Bo", key(74), &runa, &bytes)?;
    let first = ada.approve(
        &ada_owner,
        ada.accept(&ada.response(&bytes)?, &ada.stage_loopback(&bytes)?, &runa)?,
    )?;
    let second = bo.approve(
        &bo_owner,
        bo.accept(&bo.response(&bytes)?, &bo.stage_loopback(&bytes)?, &runa)?,
    )?;
    assert_ne!(
        first.approved.eligibility().claims.useful_evidence,
        second.approved.eligibility().claims.useful_evidence
    );
    for (supplier, mut owner, approval) in [(&ada, ada_owner, first), (&bo, bo_owner, second)] {
        assert!(matches!(
            owner.accept_verified_delivery_earning(&approval, AT)?,
            AcceptOutcome::Credited { amount: 1, .. }
        ));
        let mut owner = supplier.reopen(owner)?;
        let before = supplier.retained()?;
        assert!(matches!(
            owner.accept_verified_delivery_earning(&approval, AT)?,
            AcceptOutcome::Duplicate { .. }
        ));
        assert_eq!(supplier.retained()?, before);
        supplier.assert_earning(&owner, (1, 1, 1, 24))?;
    }
    Ok(())
}
