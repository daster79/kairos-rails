//! Explicit expected vectors for every signed pool order through actual private
//! account/witness writes and reopen. Rates, role keys, clock mapping and service
//! output/CPU declarations remain synthetic; no actual compute is rewarded.
use super::*;

struct Case {
    order: [Pool; 3],
    held: PoolAmounts,
    charged: PoolAmounts,
    refunded: PoolAmounts,
    available: PoolAmounts,
}
fn amounts(rested: u64, charis: u64, earned: u64) -> PoolAmounts {
    PoolAmounts {
        rested,
        charis,
        earned,
    }
}
fn cases() -> [Case; 6] {
    // Original sources: Rested=4, Charis=3, Earned=2. A hold of eight
    // leaves one outside the hold; a charge of five returns three. These
    // expectations are explicit policy examples, not the implementation's
    // allocation algorithm used again as a test oracle.
    [
        Case {
            order: [Pool::Rested, Pool::Charis, Pool::Earned],
            held: amounts(4, 3, 1),
            charged: amounts(4, 1, 0),
            refunded: amounts(0, 2, 1),
            available: amounts(0, 2, 2),
        },
        Case {
            order: [Pool::Rested, Pool::Earned, Pool::Charis],
            held: amounts(4, 2, 2),
            charged: amounts(4, 0, 1),
            refunded: amounts(0, 2, 1),
            available: amounts(0, 3, 1),
        },
        Case {
            order: [Pool::Charis, Pool::Rested, Pool::Earned],
            held: amounts(4, 3, 1),
            charged: amounts(2, 3, 0),
            refunded: amounts(2, 0, 1),
            available: amounts(2, 0, 2),
        },
        Case {
            order: [Pool::Charis, Pool::Earned, Pool::Rested],
            held: amounts(3, 3, 2),
            charged: amounts(0, 3, 2),
            refunded: amounts(3, 0, 0),
            available: amounts(4, 0, 0),
        },
        Case {
            order: [Pool::Earned, Pool::Rested, Pool::Charis],
            held: amounts(4, 2, 2),
            charged: amounts(3, 0, 2),
            refunded: amounts(1, 2, 0),
            available: amounts(1, 3, 0),
        },
        Case {
            order: [Pool::Earned, Pool::Charis, Pool::Rested],
            held: amounts(3, 3, 2),
            charged: amounts(0, 3, 2),
            refunded: amounts(3, 0, 0),
            available: amounts(4, 0, 0),
        },
    ]
}

#[test]
fn every_selected_pool_order_preserves_partial_charge_refund_and_duplicate_across_reopen(
) -> Result<()> {
    for case in cases() {
        let m = MixedFixture::with_spend_order(ChargeBasis::ReservationCeiling, case.order)?;
        let mut owner = m.create()?;
        m.fund(&mut owner)?;
        let (proposal, quote, reservation) = m.reserve(&mut owner, AT + 1, 8)?;
        assert_eq!(owner.mixed_status(AT + 1)?.held, case.held);
        let mut owner = m.reopen(owner)?;
        assert_eq!(owner.mixed_status(AT + 1)?.held, case.held);
        let context = ServiceContext::new(&m.f.scope, &m.service)?;
        let checked = quote.check(&context, &quote.quote_id, AT + 1)?;
        let terminal = TerminalContext::new(&context, &checked, &reservation)?;
        let statement = SignedSettlement::issue(
            SettlementClaims {
                version: 1,
                account_scope: m.f.scope.id()?,
                service_policy: m.service.id().clone(),
                reservation,
                job_binding: proposal.job.id()?,
                original_window_start_ms: quote.claims.window_start_ms,
                outcome: ServiceOutcome::Completed,
                resources: service_resources(5000),
                interval: Some(kairos_rails::peer_service_job::ServiceInterval {
                    started_at_ms: AT + 1,
                    elapsed_micros: 5000,
                }),
                output: Some(digest("explicit synthetic five-turn service decision")),
                issued_at_ms: AT + 6,
                issuer: m.f.scope.issuer.clone(),
            },
            &terminal,
            &m.f.issuer,
        )?;
        owner.settle_service(&statement, AT + 6)?;
        let expected = owner.mixed_reservation_audit(&proposal.job.job)?.unwrap();
        assert_eq!(expected.held, case.held);
        assert_eq!(expected.charged, case.charged);
        assert_eq!(expected.refunded, case.refunded);
        assert_eq!(expected.expired, PoolAmounts::default());
        assert!(expected.settled);
        assert!(!expected.execution_permission);
        assert!(!expected.execution_unresolved);
        assert_eq!(owner.mixed_status(AT + 6)?.available, case.available);
        assert_eq!(owner.mixed_status(AT + 6)?.held, PoolAmounts::default());
        let mut owner = m.reopen(owner)?;
        assert_eq!(
            owner.mixed_reservation_audit(&proposal.job.job)?.unwrap(),
            expected
        );
        assert_eq!(owner.mixed_status(AT + 7)?.available, case.available);
        let selected = owner.selection()?;
        let before = (
            image(&m.f.root.join("account"))?,
            image(&m.f.root.join("witness"))?,
        );
        owner.settle_service(&statement, AT + 7)?;
        assert_eq!(owner.selection()?, selected);
        assert_eq!(owner.mixed_status(AT + 7)?.available, case.available);
        assert_eq!(
            owner.mixed_reservation_audit(&proposal.job.job)?.unwrap(),
            expected
        );
        assert_eq!(
            before,
            (
                image(&m.f.root.join("account"))?,
                image(&m.f.root.join("witness"))?
            )
        );
    }
    Ok(())
}

#[test]
fn every_selected_pool_order_expires_original_unused_sources_without_new_window_refunds(
) -> Result<()> {
    for case in cases() {
        let m = MixedFixture::with_spend_order(ChargeBasis::ReservationCeiling, case.order)?;
        let mut owner = m.create()?;
        m.fund(&mut owner)?;
        let end = m.f.scope.policy.window_end(AT)?;
        let (proposal, quote, reservation) = m.reserve(&mut owner, end - 1500, 8)?;
        assert_eq!(owner.mixed_status(end - 1500)?.held, case.held);
        let mut owner = m.reopen(owner)?;
        let statement = m.terminal(
            &proposal,
            &quote,
            &reservation,
            ServiceOutcome::NotStarted,
            end + 1,
        )?;
        owner.settle_service(&statement, end + 1)?;
        let expected = owner.mixed_reservation_audit(&proposal.job.job)?.unwrap();
        assert_eq!(expected.held, case.held);
        assert_eq!(expected.expired, case.held);
        assert_eq!(expected.charged, PoolAmounts::default());
        assert_eq!(expected.refunded, PoolAmounts::default());
        assert_eq!(
            owner.mixed_status(end + 1)?.available,
            PoolAmounts::default()
        );
        assert_eq!(owner.mixed_status(end + 1)?.held, PoolAmounts::default());
        assert_eq!(
            owner.mixed_status(end + 1)?.earned_fractional_resource_time,
            0
        );
        let mut owner = m.reopen(owner)?;
        assert_eq!(
            owner.mixed_reservation_audit(&proposal.job.job)?.unwrap(),
            expected
        );
        assert_eq!(
            owner.mixed_status(end + 2)?.available,
            PoolAmounts::default()
        );
        assert!(owner.view(end + 2)?.charis_claimed);
        let selected = owner.selection()?;
        let before = (
            image(&m.f.root.join("account"))?,
            image(&m.f.root.join("witness"))?,
        );
        owner.settle_service(&statement, end + 2)?;
        assert_eq!(owner.selection()?, selected);
        assert_eq!(
            before,
            (
                image(&m.f.root.join("account"))?,
                image(&m.f.root.join("witness"))?
            )
        );
        assert_eq!(m.recharge(&mut owner, end + 100)?, 1);
        assert_eq!(owner.mixed_status(end + 100)?.available, amounts(1, 0, 0));
        assert_eq!(
            owner.mixed_reservation_audit(&proposal.job.job)?.unwrap(),
            expected
        );
    }
    Ok(())
}
