use anyhow::Result;
use kairos_rails::peer_governance::{
    Approval, Candidate, Certificate, Checkpoint, Digest, Genesis, KeyPossession, Member,
    verify_owner_removal_reviews, OwnerRemovalReview, Policy, PublicKey, Quorums, ReleaseRef, Role, TorrentHash,
};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};

const ROOM: &str = "peer-governance-authority-fixture";

fn keys(count: usize) -> Result<Vec<SigningKey>> {
    (1..=count)
        .map(|index| Ok(SigningKey::from_slice(&[index as u8; 32])?))
        .collect()
}

fn quorum(value: u8) -> Quorums {
    Quorums {
        admission: value,
        roles: value,
        owner: value,
        policy: value,
        release: value,
    }
}

fn policy(keys: &[SigningKey], owner: Option<usize>, f: u8, q: u8) -> Result<Policy> {
    let members = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let mut roles = vec![Role::Member, Role::Governor];
            if owner == Some(index) {
                roles.push(Role::Owner);
                roles.push(Role::Publisher);
            }
            Member {
                key: PublicKey::from_signing_key(key),
                roles,
            }
        })
        .collect();
    Policy::new(members, f, quorum(q))
}

fn bootstrap() -> Result<(Vec<SigningKey>, Genesis, Checkpoint)> {
    let keys = keys(5)?;
    let genesis = Genesis::new(ROOM, policy(&keys[..4], Some(0), 1, 3)?, None)?;
    let proofs = keys[..4]
        .iter()
        .map(|key| genesis.sign_possession(key))
        .collect::<Result<Vec<_>>>()?;
    let checkpoint = genesis.checkpoint(&genesis.id()?, &proofs)?;
    Ok((keys, genesis, checkpoint))
}

fn approvals(
    candidate: &Candidate,
    parent: &Checkpoint,
    keys: &[SigningKey],
    indices: &[usize],
) -> Result<Vec<Approval>> {
    indices
        .iter()
        .map(|index| candidate.sign_approval(parent, &keys[*index]))
        .collect()
}

fn certificate(
    candidate: Candidate,
    mut approvals: Vec<Approval>,
    mut enrollment_proofs: Vec<KeyPossession>,
) -> Certificate {
    approvals.sort_by(|a, b| a.governor.cmp(&b.governor));
    enrollment_proofs.sort_by(|a, b| a.subject.cmp(&b.subject));
    Certificate {
        candidate,
        approvals,
        enrollment_proofs,
    }
}

fn role_candidate(parent: &Checkpoint, key: &SigningKey) -> Result<Candidate> {
    let mut members = parent.policy().members.clone();
    let subject = PublicKey::from_signing_key(key);
    members
        .iter_mut()
        .find(|member| member.key == subject)
        .expect("Fixture member must exist")
        .roles
        .push(Role::Publisher);
    let next = Policy::new(members, 1, quorum(3))?;
    Candidate::new(parent, next, None)
}

#[test]
fn owner_removal_review_checks_signed_references_and_preserves_pending_inputs() -> Result<()> {
    let (keys, _, parent) = bootstrap()?;
    let candidate = Candidate::new(&parent, policy(&keys[..4], None, 1, 3)?, None)?;
    let first = OwnerRemovalReview::sign_reference(
        &candidate,
        &parent,
        Digest::hash(b"generated review A"),
        &keys[1],
    )?;
    let second = OwnerRemovalReview::sign_reference(
        &candidate,
        &parent,
        Digest::hash(b"generated review B"),
        &keys[2],
    )?;
    let reviews = [first, second];
    let before = serde_json::to_vec(&reviews)?;
    assert_eq!(verify_owner_removal_reviews(&candidate, &parent, &reviews)?, candidate.id()?);
    assert_eq!(serde_json::to_vec(&reviews)?, before);
    Ok(())
}

#[test]
fn owner_removal_review_rejects_reuse_or_unverified_references() -> Result<()> {
    let (keys, _, parent) = bootstrap()?;
    let candidate = Candidate::new(&parent, policy(&keys[..4], None, 1, 3)?, None)?;
    let sibling = Candidate::new(&parent, policy(&keys[..4], Some(3), 1, 3)?, None)?;
    let non_removal = role_candidate(&parent, &keys[1])?;
    assert!(OwnerRemovalReview::sign_reference(
        &candidate,
        &parent,
        Digest::hash("owner"),
        &keys[0]
    )
    .is_err());
    assert!(OwnerRemovalReview::sign_reference(
        &candidate,
        &parent,
        Digest::hash("outsider"),
        &keys[4]
    )
    .is_err());
    let first = OwnerRemovalReview::sign_reference(
        &candidate,
        &parent,
        Digest::hash(b"generated review A"),
        &keys[1],
    )?;
    let second = OwnerRemovalReview::sign_reference(
        &candidate,
        &parent,
        Digest::hash(b"generated review B"),
        &keys[2],
    )?;
    let mut tampered = second.clone();
    tampered.reference = Digest::hash(b"changed reference");
    let mut vote = second.clone();
    vote.signature = candidate.sign_approval(&parent, &keys[2])?.signature;
    let mut owner = second.clone();
    owner.reviewer = PublicKey::from_signing_key(&keys[0]);
    let mut outsider = second.clone();
    outsider.reviewer = PublicKey::from_signing_key(&keys[4]);
    for bad in [first.clone(), tampered, vote, owner, outsider] {
        assert!(verify_owner_removal_reviews(&candidate, &parent, &[first.clone(), bad]).is_err());
    }
    let reviews = [first, second];
    assert!(verify_owner_removal_reviews(&candidate, &parent, &reviews[..1]).is_err());
    assert!(verify_owner_removal_reviews(&sibling, &parent, &reviews).is_err());
    assert!(verify_owner_removal_reviews(&non_removal, &parent, &reviews).is_err());
    Ok(())
}

#[test]
fn owner_removal_review_stays_unverified_with_certificate_alone() -> Result<()> {
    let (keys, genesis, parent) = bootstrap()?;
    let candidate = Candidate::new(&parent, policy(&keys[..4], None, 1, 3)?, None)?;
    let votes = approvals(&candidate, &parent, &keys, &[1, 2, 3])?;
    let certificate = certificate(candidate.clone(), votes, vec![]);
    let checkpoint = certificate.verify(&genesis, &parent)?;
    assert_eq!(checkpoint.epoch(), 1);
    assert!(verify_owner_removal_reviews(&candidate, &parent, &[]).is_err());
    assert!(OwnerRemovalReview::sign_reference(
        &candidate, &checkpoint, Digest::hash(b"already certified"), &keys[1],
    ).is_err());
    Ok(())
}

#[test]
fn pinned_bootstrap_requires_the_exact_genesis_and_every_governor_possession_proof() -> Result<()> {
    let (keys, genesis, parent) = bootstrap()?;
    let proofs = keys[..4]
        .iter()
        .map(|key| genesis.sign_possession(key))
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(parent.epoch(), 0);
    assert_eq!(parent.room(), ROOM);
    assert!(genesis
        .checkpoint(&Digest::hash(b"Untrusted replacement genesis"), &proofs)
        .is_err());
    assert!(genesis.checkpoint(&genesis.id()?, &proofs[..3]).is_err());
    let mut wrong_proofs = proofs.clone();
    let other = Genesis::new("other-governance-room", genesis.policy.clone(), None)?;
    wrong_proofs[0] = other.sign_possession(&keys[0])?;
    assert!(genesis.checkpoint(&genesis.id()?, &wrong_proofs).is_err());
    assert!(genesis.sign_possession(&keys[4]).is_err());
    Ok(())
}

#[test]
fn constructors_canonicalize_semantic_order_and_reject_duplicate_keys_or_roles() -> Result<()> {
    let (keys, genesis, parent) = bootstrap()?;
    let mut shuffled = genesis.policy.members.clone();
    shuffled.reverse();
    for member in &mut shuffled {
        member.roles.reverse();
    }
    let canonical = Policy::new(shuffled, 1, quorum(3))?;
    assert_eq!(canonical, genesis.policy);
    let equivalent = Genesis::new(ROOM, canonical, None)?;
    assert_eq!(equivalent.id()?, genesis.id()?);

    let mut repeated_member = genesis.policy.members.clone();
    repeated_member.push(repeated_member[0].clone());
    assert!(Policy::new(repeated_member, 1, quorum(3)).is_err());
    let mut repeated_role = genesis.policy.members.clone();
    let role = repeated_role[0].roles[0];
    repeated_role[0].roles.push(role);
    assert!(Policy::new(repeated_role, 1, quorum(3)).is_err());

    let candidate = role_candidate(&parent, &keys[1])?;
    let mut reordered = candidate.policy.members.clone();
    reordered.reverse();
    let equivalent = Candidate::new(&parent, Policy::new(reordered, 1, quorum(3))?, None)?;
    assert_eq!(candidate.id()?, equivalent.id()?);
    Ok(())
}

#[test]
fn policy_rules_reject_majority_without_honest_overlap_and_owner_signature_veto() -> Result<()> {
    let keys = keys(5)?;
    assert!(policy(&keys, None, 1, 3).is_err());
    assert!(policy(&keys[..3], None, 1, 2).is_err());
    assert!(policy(&keys[..4], None, 1, 4).is_err());
    assert!(policy(&keys[..1], Some(0), 0, 1).is_err());
    assert!(policy(&keys[..4], Some(0), 0, 4).is_err());
    policy(&keys[..4], Some(0), 1, 3)?;
    policy(&keys, None, 1, 4)?;
    Ok(())
}

#[test]
fn three_remaining_governors_remove_owner_using_old_quorum_not_the_new_lower_threshold(
) -> Result<()> {
    let (keys, genesis, parent) = bootstrap()?;
    let next_policy = policy(&keys[1..4], None, 0, 2)?;
    let candidate = Candidate::new(&parent, next_policy.clone(), None)?;
    candidate.evaluate(&parent)?;
    assert!(candidate.sign_approval(&parent, &keys[4]).is_err());
    let two_votes = approvals(&candidate, &parent, &keys, &[1, 2])?;
    assert!(certificate(candidate.clone(), two_votes, vec![])
        .verify(&genesis, &parent)
        .is_err());
    let checkpoint = certificate(
        candidate.clone(),
        approvals(&candidate, &parent, &keys, &[1, 2, 3])?,
        vec![],
    )
    .verify(&genesis, &parent)?;
    assert_eq!(checkpoint.epoch(), 1);
    assert_eq!(checkpoint.policy(), &next_policy);
    assert!(checkpoint
        .policy()
        .members
        .iter()
        .all(|member| member.key != PublicKey::from_signing_key(&keys[0])));
    let mut later_members = checkpoint.policy().members.clone();
    later_members[0].roles.push(Role::Publisher);
    let later = Candidate::new(&checkpoint, Policy::new(later_members, 0, quorum(2))?, None)?;
    assert!(later.sign_approval(&checkpoint, &keys[0]).is_err());
    Ok(())
}

#[test]
fn newly_added_governor_cannot_self_authorize_and_needs_candidate_bound_possession() -> Result<()> {
    let (keys, genesis, parent) = bootstrap()?;
    let next_policy = policy(&keys[1..5], None, 1, 3)?;
    let candidate = Candidate::new(&parent, next_policy, None)?;
    assert!(candidate.sign_approval(&parent, &keys[4]).is_err());
    let votes = approvals(&candidate, &parent, &keys, &[1, 2, 3])?;
    assert!(certificate(candidate.clone(), votes.clone(), vec![])
        .verify(&genesis, &parent)
        .is_err());

    let mut other_members = candidate.policy.members.clone();
    other_members[0].roles.push(Role::Publisher);
    let other = Candidate::new(&parent, Policy::new(other_members, 1, quorum(3))?, None)?;
    let wrong_proof = other.sign_possession(&parent, &keys[4])?;
    assert!(
        certificate(candidate.clone(), votes.clone(), vec![wrong_proof])
            .verify(&genesis, &parent)
            .is_err()
    );
    let proof = candidate.sign_possession(&parent, &keys[4])?;
    let checkpoint = certificate(candidate, votes, vec![proof]).verify(&genesis, &parent)?;
    let later = role_candidate(&checkpoint, &keys[1])?;
    later.sign_approval(&checkpoint, &keys[4])?;
    assert!(later.sign_approval(&checkpoint, &keys[0]).is_err());
    Ok(())
}

#[test]
fn candidate_scope_binds_parent_policy_epoch_room_and_genesis() -> Result<()> {
    let (keys, genesis, parent) = bootstrap()?;
    let candidate = role_candidate(&parent, &keys[1])?;
    for field in ["genesis", "parent", "parent_policy"] {
        let mut value = serde_json::to_value(&candidate)?;
        value[field] = serde_json::to_value(Digest::hash(field.as_bytes()))?;
        let tampered: Candidate = serde_json::from_value(value)?;
        assert!(tampered.evaluate(&parent).is_err(), "{field}");
        assert!(
            tampered.sign_approval(&parent, &keys[1]).is_err(),
            "{field}"
        );
    }
    let mut value = serde_json::to_value(&candidate)?;
    value["epoch"] = json!(2);
    assert!(serde_json::from_value::<Candidate>(value)?
        .evaluate(&parent)
        .is_err());
    let mut value = serde_json::to_value(&candidate)?;
    value["room"] = json!("another-valid-room");
    assert!(serde_json::from_value::<Candidate>(value)?
        .evaluate(&parent)
        .is_err());

    let other_genesis = Genesis::new("other-room", genesis.policy.clone(), None)?;
    let cert = certificate(
        candidate.clone(),
        approvals(&candidate, &parent, &keys, &[0, 1, 2])?,
        vec![],
    );
    assert!(cert.verify(&other_genesis, &parent).is_err());
    let checkpoint = cert.verify(&genesis, &parent)?;
    assert!(cert.verify(&genesis, &checkpoint).is_err());
    Ok(())
}

#[test]
fn repeated_governor_votes_do_not_meet_quorum_and_tampering_invalidates_approval() -> Result<()> {
    let (keys, genesis, parent) = bootstrap()?;
    let candidate = role_candidate(&parent, &keys[1])?;
    let votes = approvals(&candidate, &parent, &keys, &[0, 1, 2])?;
    assert!(certificate(
        candidate.clone(),
        vec![votes[0].clone(), votes[0].clone(), votes[1].clone()],
        vec![],
    )
    .verify(&genesis, &parent)
    .is_err());

    for field in ["genesis", "parent", "candidate"] {
        let mut value = serde_json::to_value(&votes[0])?;
        value[field] = serde_json::to_value(Digest::hash(field.as_bytes()))?;
        let mut changed = votes.clone();
        changed[0] = serde_json::from_value(value)?;
        assert!(
            certificate(candidate.clone(), changed, vec![])
                .verify(&genesis, &parent)
                .is_err(),
            "{field}"
        );
    }
    let mut changed = votes.clone();
    changed[0].signature = votes[1].signature.clone();
    assert!(certificate(candidate, changed, vec![])
        .verify(&genesis, &parent)
        .is_err());
    Ok(())
}

#[test]
fn different_qualifying_signer_subsets_share_one_checkpoint_identity() -> Result<()> {
    let (keys, genesis, parent) = bootstrap()?;
    let candidate = role_candidate(&parent, &keys[1])?;
    let first = certificate(
        candidate.clone(),
        approvals(&candidate, &parent, &keys, &[0, 1, 2])?,
        vec![],
    )
    .verify(&genesis, &parent)?;
    let second = Certificate::new(
        candidate.clone(),
        approvals(&candidate, &parent, &keys, &[3, 2, 1])?,
        vec![],
    )?
    .verify(&genesis, &parent)?;
    assert_eq!(first.id(), second.id());
    assert_eq!(first.policy(), second.policy());
    assert_eq!(first.genesis_id(), second.genesis_id());
    assert_eq!(first.release(), second.release());
    Ok(())
}

#[test]
fn approved_release_binds_exact_artifacts_and_parent_while_none_preserves_current_release(
) -> Result<()> {
    let (keys, genesis, parent) = bootstrap()?;
    let proposal_a = Digest::hash(b"Approved proposal version A");
    let proposal_b = Digest::hash(b"Approved proposal version B");
    let release = ReleaseRef::new(
        Digest::hash(b"Exact encrypted manifest bytes"),
        TorrentHash::parse("ab".repeat(20))?,
        None,
        Digest::hash(b"Exact approved document/version manifest"),
        vec![proposal_b.clone(), proposal_a.clone()],
    )?;
    let canonical = ReleaseRef::new(
        release.manifest_sha256.clone(),
        release.torrent_infohash.clone(),
        None,
        release.approved_documents.clone(),
        vec![proposal_a.clone(), proposal_b],
    )?;
    assert_eq!(release.id()?, canonical.id()?);
    let mut duplicates = release.clone();
    duplicates.proposal_refs = vec![proposal_a.clone(), proposal_a];
    assert!(duplicates.validate().is_err());

    let candidate = Candidate::new(&parent, parent.policy().clone(), Some(release.clone()))?;
    let cert = certificate(
        candidate.clone(),
        approvals(&candidate, &parent, &keys, &[0, 1, 2])?,
        vec![],
    );
    let checkpoint = cert.verify(&genesis, &parent)?;
    assert_eq!(checkpoint.release(), Some(&release));
    for field in ["manifest_sha256", "approved_documents"] {
        let mut value = serde_json::to_value(&cert)?;
        value["candidate"]["release"][field] =
            serde_json::to_value(Digest::hash(field.as_bytes()))?;
        assert!(
            serde_json::from_value::<Certificate>(value)?
                .verify(&genesis, &parent)
                .is_err(),
            "{field}"
        );
    }
    let mut changed = cert.clone();
    changed.candidate.release.as_mut().unwrap().torrent_infohash =
        TorrentHash::parse("cd".repeat(20))?;
    assert!(changed.verify(&genesis, &parent).is_err());
    let mut changed = cert;
    changed.candidate.release.as_mut().unwrap().proposal_refs =
        vec![Digest::hash(b"Unapproved proposal version")];
    assert!(changed.verify(&genesis, &parent).is_err());

    let mut successor_release = release.clone();
    successor_release.manifest_sha256 = Digest::hash(b"Successor encrypted manifest bytes");
    assert!(Candidate::new(
        &checkpoint,
        checkpoint.policy().clone(),
        Some(successor_release.clone()),
    )
    .is_err());
    successor_release.parent_release = Some(release.id()?);
    Candidate::new(
        &checkpoint,
        checkpoint.policy().clone(),
        Some(successor_release),
    )?;
    let preserve = role_candidate(&checkpoint, &keys[1])?;
    let preserved = certificate(
        preserve.clone(),
        approvals(&preserve, &checkpoint, &keys, &[0, 1, 2])?,
        vec![],
    )
    .verify(&genesis, &checkpoint)?;
    assert_eq!(preserved.release(), Some(&release));
    assert!(Candidate::new(&checkpoint, checkpoint.policy().clone(), None).is_err());
    Ok(())
}

#[test]
fn public_artifacts_reject_unknown_fields_and_noncanonical_primitive_aliases() -> Result<()> {
    let (keys, genesis, parent) = bootstrap()?;
    let candidate = role_candidate(&parent, &keys[1])?;
    let votes = approvals(&candidate, &parent, &keys, &[0, 1, 2])?;
    let cert = certificate(candidate.clone(), votes.clone(), vec![]);
    let mut value = serde_json::to_value(&genesis)?;
    value["unknown"] = json!(true);
    assert!(serde_json::from_value::<Genesis>(value).is_err());
    let mut value = serde_json::to_value(&candidate)?;
    value["unknown"] = json!(true);
    assert!(serde_json::from_value::<Candidate>(value).is_err());
    let mut value = serde_json::to_value(&votes[0])?;
    value["unknown"] = json!(true);
    assert!(serde_json::from_value::<Approval>(value).is_err());
    let mut value = serde_json::to_value(&cert)?;
    value["unknown"] = json!(true);
    assert!(serde_json::from_value::<Certificate>(value).is_err());
    let mut value = serde_json::to_value(parent.policy())?;
    value["members"][0]["unexpected_role"] = json!(true);
    assert!(serde_json::from_value::<Policy>(value).is_err());

    let digest = "abcdef0123456789".repeat(4);
    Digest::parse(&digest)?;
    assert!(Digest::parse(digest.to_uppercase()).is_err());
    assert!(Digest::parse(format!(" {digest}")).is_err());
    let uncompressed = keys[0].verifying_key().to_sec1_point(false);
    let alias = Value::String(hex::encode(uncompressed.as_bytes()));
    assert!(serde_json::from_value::<PublicKey>(alias).is_err());
    Ok(())
}
