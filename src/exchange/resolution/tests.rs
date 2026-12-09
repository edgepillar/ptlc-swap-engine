use super::*;
use crate::view::AccountHeader;

fn momentum(number: u8) -> MomentumId {
    MomentumId {
        height: u64::from(number),
        hash: [number; 32],
    }
}

fn block(number: u8) -> AccountHeader {
    AccountHeader {
        address: [number; 20],
        height: u64::from(number),
        hash: [number; 32],
    }
}

fn payout(number: u8) -> payout::ConfirmedPayout {
    payout::ConfirmedPayout {
        parent: block(number),
        child: block(number - 1),
        included_at: momentum(number),
    }
}

fn claim(observation: payout::Observation) -> Progress {
    Progress::Payout {
        unlock_hash: [7; 32],
        unlock_included_at: Some(momentum(2)),
        observation,
    }
}

fn refund(observation: payout::Observation) -> Option<reclaim::Progress> {
    Some(reclaim::Progress::InView {
        send_included_at: momentum(5),
        refund: observation,
    })
}

#[test]
fn conflicting_successful_paths_return_both_confirmations() {
    let first = claim(payout::Observation::PayoutInView(payout(3)));
    let second = refund(payout::Observation::PayoutInView(payout(6)));
    assert!(
        matches!(resolve_paths(first, second), Err(Cause::ConflictingConsumption { claim, refund })
        if claim == momentum(3) && refund == momentum(6))
    );
}

#[test]
fn a_failed_claim_does_not_consume_the_entry_and_funder_credit_needs_inclusion() {
    let failed = claim(payout::Observation::MethodErrorInView {
        parent: block(3),
        included_at: momentum(3),
    });
    let paid = payout(6);
    let receipt = block(8);
    let absent = refund(payout::Observation::RecipientOutsideView {
        payout: paid,
        receipt,
    });
    assert_eq!(
        resolve_paths(failed, absent).unwrap(),
        Resolution::Reclaimed(Transfer {
            payout: paid,
            credit: None
        })
    );
    let credited = refund(payout::Observation::RecipientInView {
        payout: paid,
        receipt,
        included_at: momentum(8),
    });
    assert_eq!(
        resolve_paths(failed, credited).unwrap(),
        Resolution::Reclaimed(Transfer {
            payout: paid,
            credit: Some((receipt, momentum(8))),
        })
    );
    assert_eq!(
        resolve_paths(failed, refund(payout::Observation::AwaitingContractReceive)).unwrap(),
        Resolution::Unresolved
    );
    let reported = |reclaim| {
        LegResolution {
            unlock: LegObservation {
                funding: funding::Observation::AwaitingReceive {
                    send_included_at: momentum(1),
                },
                unlock: failed,
            },
            reclaim,
            resolution: resolve_paths(failed, reclaim).unwrap(),
        }
        .credit_evidence()
    };
    assert_eq!(
        reported(refund(payout::Observation::PayoutInView(paid))),
        Some(payout::CreditEvidence::ReceiveNotSupplied)
    );
    assert_eq!(
        reported(absent),
        Some(payout::CreditEvidence::SignedReceiveOutsideView { receipt })
    );
    assert_eq!(
        reported(credited),
        Some(payout::CreditEvidence::ReceiveInView {
            receipt,
            included_at: momentum(8)
        })
    );
    assert_eq!(
        reported(refund(payout::Observation::AwaitingContractReceive)),
        None
    );
}

#[test]
fn an_earlier_signed_receive_can_be_tracked_without_resolving_current_credit() {
    use crate::view::AccountMembership;

    let paid = payout(3);
    let receipt = block(8);
    let awaiting = payout::Observation::RecipientOutsideView {
        payout: paid,
        receipt,
    };
    let leg = |unlock, reclaim| LegResolution {
        unlock: LegObservation {
            funding: funding::Observation::AwaitingReceive {
                send_included_at: momentum(1),
            },
            unlock,
        },
        reclaim,
        resolution: resolve_paths(unlock, reclaim).unwrap(),
    };
    let short = leg(claim(awaiting), None);
    let long = leg(Progress::AwaitingFundingAcceptance, refund(awaiting));
    let missing = view::fixture_model_window(69, momentum(3), &[(momentum(4), 104, vec![])]);
    let later = view::fixture_model_window(
        69,
        momentum(3),
        &[
            (momentum(4), 104, vec![]),
            (momentum(5), 105, vec![receipt]),
        ],
    );
    let replaced = AccountHeader {
        hash: [9; 32],
        ..receipt
    };
    let fork = MomentumId {
        hash: [40; 32],
        ..momentum(5)
    };
    let forked = view::fixture_model_window(
        69,
        momentum(3),
        &[(momentum(4), 104, vec![]), (fork, 105, vec![replaced])],
    );
    let ambiguous = view::fixture_model_window(
        69,
        momentum(3),
        &[
            (momentum(4), 104, vec![receipt]),
            (momentum(5), 105, vec![replaced]),
        ],
    );
    for leg in [short, long] {
        assert_eq!(
            leg.signed_receive_placement(&missing).unwrap(),
            Some(SignedReceivePlacement {
                receipt,
                membership: AccountMembership::Unobserved
            })
        );
        assert_eq!(
            leg.signed_receive_placement(&later).unwrap(),
            Some(SignedReceivePlacement {
                receipt,
                membership: AccountMembership::Included {
                    momentum: momentum(5)
                }
            })
        );
        assert_eq!(
            leg.signed_receive_placement(&forked).unwrap(),
            Some(SignedReceivePlacement {
                receipt,
                membership: AccountMembership::DifferentBlock {
                    momentum: fork,
                    block_hash: replaced.hash
                }
            })
        );
        assert!(matches!(
            leg.signed_receive_placement(&ambiguous),
            Err(view::Error::AmbiguousMembership)
        ));
        let transfer = Transfer {
            payout: paid,
            credit: None,
        };
        assert!(
            leg.resolution == Resolution::Claimed(transfer)
                || leg.resolution == Resolution::Reclaimed(transfer)
        );
    }
    assert_eq!(
        leg(claim(payout::Observation::PayoutInView(paid)), None)
            .signed_receive_placement(&later)
            .unwrap(),
        None
    );
}

#[test]
fn funding_sequence_requires_the_exact_acknowledgment_in_the_same_view() {
    let view = view::fixture_model_window(
        69,
        momentum(1),
        &[
            (momentum(2), 102, vec![]),
            (momentum(3), 103, vec![block(7)]),
            (momentum(4), 104, vec![]),
        ],
    );
    let accepted = funding::Observation::AcceptedInView {
        send_included_at: momentum(2),
        receive: block(7),
        receive_included_at: momentum(3),
    };
    for (acknowledgment, relation) in [
        (momentum(2), FundingSequenceRelation::EarlierAcknowledgment),
        (
            momentum(3),
            FundingSequenceRelation::AcknowledgmentCoversLongReceive,
        ),
        (
            momentum(4),
            FundingSequenceRelation::AcknowledgmentCoversLongReceive,
        ),
        (
            MomentumId {
                hash: [9; 32],
                ..momentum(3)
            },
            FundingSequenceRelation::AcknowledgmentOutsideView,
        ),
        (
            momentum(5),
            FundingSequenceRelation::AcknowledgmentOutsideView,
        ),
    ] {
        assert_eq!(
            funding_sequence(&view, Some(acknowledgment), Some(accepted)),
            Some(FundingSequence {
                short_acknowledgment: acknowledgment,
                long_receive_included_at: momentum(3),
                relation,
            })
        );
    }
    assert_eq!(funding_sequence(&view, None, Some(accepted)), None);
    assert_eq!(funding_sequence(&view, Some(momentum(3)), None), None);
}
