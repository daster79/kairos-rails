use super::{sign, verify, Candidate, Checkpoint, Digest, PublicKey, Signature, MAX_GOVERNORS};
use anyhow::{ensure, Context, Result};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const DOMAIN: &str = "kairos-axios-owner-removal-review-v1";

/// A detached signature over a public review digest and the exact candidate ID.
/// It establishes which key signed the reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerRemovalReview {
    pub candidate: Digest,
    pub reviewer: PublicKey,
    pub reference: Digest,
    pub signature: Signature,
}

impl OwnerRemovalReview {
    pub fn sign_reference(
        candidate: &Candidate,
        parent: &Checkpoint,
        reference: Digest,
        key: &SigningKey,
    ) -> Result<Self> {
        let (candidate, owner) = removal_scope(candidate, parent)?;
        let reviewer = PublicKey::from_signing_key(key);
        verify_reviewer(&reviewer, owner, parent)?;
        let signature = sign(DOMAIN, &(&candidate, &reviewer, &reference), key)?;
        Ok(Self {
            candidate,
            reviewer,
            reference,
            signature,
        })
    }
}

/// Checks references from distinct old-policy governor keys other than the removed owner's.
/// This verifies key distinction and signature scope.
pub fn verify_owner_removal_reviews(
    candidate: &Candidate,
    parent: &Checkpoint,
    reviews: &[OwnerRemovalReview],
) -> Result<Digest> {
    ensure!(
        (2..=MAX_GOVERNORS).contains(&reviews.len()),
        "Expected between two and {MAX_GOVERNORS} owner-removal review references"
    );
    let (candidate_id, owner) = removal_scope(candidate, parent)?;
    let mut reviewers = BTreeSet::new();
    for review in reviews {
        ensure!(
            review.candidate == candidate_id,
            "Review binds a different candidate"
        );
        verify_reviewer(&review.reviewer, owner, parent)?;
        ensure!(
            reviewers.insert(&review.reviewer),
            "Duplicate review governor"
        );
        verify(
            DOMAIN,
            &(&review.candidate, &review.reviewer, &review.reference),
            &review.reviewer,
            &review.signature,
        )?;
    }
    Ok(candidate_id)
}

fn removal_scope<'a>(
    candidate: &Candidate,
    parent: &'a Checkpoint,
) -> Result<(Digest, &'a PublicKey)> {
    let evaluated = candidate.evaluate(parent)?;
    let owner = parent
        .policy()
        .owner()
        .context("Parent policy has no owner")?;
    ensure!(
        evaluated.policy.owner() != Some(owner),
        "Candidate does not remove the parent owner"
    );
    Ok((evaluated.candidate_id, owner))
}

fn verify_reviewer(reviewer: &PublicKey, owner: &PublicKey, parent: &Checkpoint) -> Result<()> {
    ensure!(
        reviewer != owner && parent.policy().governors().contains(&reviewer),
        "Reviewer must be an old-policy governor other than the removed owner"
    );
    Ok(())
}
