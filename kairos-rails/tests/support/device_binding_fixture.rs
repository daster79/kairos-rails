use crate::{
    peer_admission::{BindingGrant, GrantInput, Permission},
    peer_device_binding::{DeviceBindingPins, DeviceDeliveryPrivateKey},
    peer_epoch_secret::{DeliveryBinding, DeliveryPrivateKey, PreparedEpochSecret},
    peer_governance::{
        Candidate, Certificate, Checkpoint, Genesis, Member, PinnedGenesis, Policy, PublicKey,
        Quorums, Role,
    },
    peer_governance_state::{CheckpointFloor, GovernanceJournal},
};
use anyhow::{Context, Result};
use p256::ecdsa::SigningKey;
use std::path::Path;

pub const ROOM: &str = "ordinary-device-participation-fixture";
pub const NOW: u64 = 1_000;
pub const JOURNAL_ROOT: [u8; 32] = [0x68; 32];

pub struct Fixture {
    pub signing: Vec<SigningKey>,
    pub chat: SigningKey,
    pub genesis: PinnedGenesis,
    pub parent: Checkpoint,
    pub certificate: Certificate,
    pub checkpoint: Checkpoint,
    delivery: Vec<(PublicKey, DeliveryPrivateKey)>,
}
impl Fixture {
    pub fn new() -> Result<Self> {
        let signing = (1..=4)
            .map(|index| Ok(SigningKey::from_slice(&[index; 32])?))
            .collect::<Result<Vec<_>>>()?;
        let policy = Policy::new(
            signing
                .iter()
                .enumerate()
                .map(|(index, key)| Member {
                    key: PublicKey::from_signing_key(key),
                    roles: if index == 0 {
                        vec![Role::Member, Role::Governor, Role::Owner]
                    } else {
                        vec![Role::Member, Role::Governor]
                    },
                })
                .collect(),
            1,
            quorums(3),
        )?;
        let genesis = Genesis::new(ROOM, policy, None)?;
        let proofs = signing
            .iter()
            .map(|key| genesis.sign_possession(key))
            .collect::<Result<Vec<_>>>()?;
        let genesis = PinnedGenesis::new(genesis, proofs)?;
        let parent = genesis.verify(&genesis.genesis.id()?)?;
        let delivery = parent
            .policy()
            .members
            .iter()
            .map(|member| Ok((member.key.clone(), DeliveryPrivateKey::generate()?)))
            .collect::<Result<Vec<_>>>()?;
        let (certificate, checkpoint) = make_epoch(
            &signing,
            &genesis,
            &parent,
            parent.policy().clone(),
            &delivery,
        )?;
        Ok(Self {
            signing,
            chat: SigningKey::from_slice(&[11; 32])?,
            genesis,
            parent,
            certificate,
            checkpoint,
            delivery,
        })
    }
    pub fn grant(&self) -> Result<BindingGrant> {
        self.grant_for(
            &self.checkpoint,
            1,
            NOW + 300_000,
            vec![Permission::Chat, Permission::Offer, Permission::Proposal],
        )
    }
    pub fn grant_for(
        &self,
        checkpoint: &Checkpoint,
        issuer: usize,
        expires: u64,
        permissions: Vec<Permission>,
    ) -> Result<BindingGrant> {
        BindingGrant::issue(
            || Ok(checkpoint.clone()),
            NOW,
            &self.signing[issuer],
            GrantInput {
                chat_key: PublicKey::from_signing_key(&self.chat),
                permissions,
                expires_at_ms: expires,
            },
        )
    }
    pub fn pins(
        &self,
        grant: &BindingGrant,
        device: &DeviceDeliveryPrivateKey,
    ) -> Result<DeviceBindingPins> {
        Ok(DeviceBindingPins {
            genesis: self.parent.id().clone(),
            room: ROOM.into(),
            checkpoint: self.checkpoint.id().clone(),
            epoch: self.checkpoint.epoch(),
            epoch_secret: self
                .checkpoint
                .epoch_secret()
                .context("Fixture descriptor missing")?
                .clone(),
            grant_id: grant.id()?,
            issuer: grant.claims.policy_key.clone(),
            chat_key: grant.claims.chat_key.clone(),
            delivery_key: device.public_key().clone(),
        })
    }
    pub fn journal(&self, path: &Path) -> Result<GovernanceJournal> {
        GovernanceJournal::create(
            path,
            &JOURNAL_ROOT,
            &self.genesis,
            self.parent.id(),
            &CheckpointFloor::from_checkpoint(&self.checkpoint),
            std::slice::from_ref(&self.certificate),
        )
    }
    pub fn sibling(&self) -> Result<Certificate> {
        Ok(make_epoch(
            &self.signing,
            &self.genesis,
            &self.parent,
            self.parent.policy().clone(),
            &self.delivery,
        )?
        .0)
    }
    pub fn next(&self) -> Result<(Certificate, Checkpoint)> {
        let removed = PublicKey::from_signing_key(&self.signing[0]);
        let policy = Policy::new(
            self.checkpoint
                .policy()
                .members
                .iter()
                .filter(|member| member.key != removed)
                .cloned()
                .collect(),
            0,
            quorums(2),
        )?;
        make_epoch(
            &self.signing,
            &self.genesis,
            &self.checkpoint,
            policy,
            &self.delivery,
        )
    }
}
fn quorums(q: u8) -> Quorums {
    Quorums {
        admission: q,
        roles: q,
        owner: q,
        policy: q,
        release: q,
    }
}
fn make_epoch(
    signing: &[SigningKey],
    genesis: &PinnedGenesis,
    parent: &Checkpoint,
    policy: Policy,
    delivery: &[(PublicKey, DeliveryPrivateKey)],
) -> Result<(Certificate, Checkpoint)> {
    let bindings = policy
        .members
        .iter()
        .map(|member| {
            let key = &delivery
                .iter()
                .find(|(recipient, _)| recipient == &member.key)
                .context("Fixture delivery missing")?
                .1;
            let signer = signing
                .iter()
                .find(|key| PublicKey::from_signing_key(key) == member.key)
                .context("Fixture policy signer missing")?;
            DeliveryBinding::issue(parent, &policy, key.public_key().clone(), signer)
        })
        .collect::<Result<Vec<_>>>()?;
    let prepared = PreparedEpochSecret::prepare(parent, &policy, bindings)?;
    let candidate =
        Candidate::new_with_epoch_secret(parent, policy, None, prepared.descriptor().clone())?;
    let approvals = signing[1..]
        .iter()
        .map(|key| candidate.sign_approval(parent, key))
        .collect::<Result<Vec<_>>>()?;
    let certificate = Certificate::new(candidate, approvals, vec![])?;
    let checkpoint = certificate.verify(&genesis.genesis, parent)?;
    Ok((certificate, checkpoint))
}
