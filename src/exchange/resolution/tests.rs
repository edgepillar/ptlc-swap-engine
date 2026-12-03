use super::*;
use crate::view::AccountHeader;

fn momentum(number: u8) -> MomentumId {
    MomentumId { height: u64::from(number), hash: [number; 32] }
}

fn block(number: u8) -> AccountHeader {
    AccountHeader { address: [number; 20], height: u64::from(number), hash: [number; 32] }
}

fn payout(number: u8) -> payout::ConfirmedPayout {
    payout::ConfirmedPayout { parent: block(number), child: block(number - 1), included_at: momentum(number) }
}

fn claim(observation: payout::Observation) -> Progress {
    Progress::Payout { unlock_included_at: Some(momentum(2)), observation }
}

fn refund(observation: payout::Observation) -> Option<reclaim::Progress> {
    Some(reclaim::Progress::InView { send_included_at: momentum(5), refund: observation })
}

#[test]
fn conflicting_successful_paths_return_both_confirmations() {
    let first = claim(payout::Observation::PayoutInView(payout(3)));
    let second = refund(payout::Observation::PayoutInView(payout(6)));
    assert!(matches!(resolve_paths(first, second), Err(Cause::ConflictingConsumption { claim, refund })
        if claim == momentum(3) && refund == momentum(6)));
}

#[test]
fn a_failed_claim_does_not_consume_the_entry_and_funder_credit_needs_inclusion() {
    let failed = claim(payout::Observation::MethodErrorInView { parent: block(3), included_at: momentum(3) });
    let paid = payout(6);
    let receipt = block(8);
    let absent = refund(payout::Observation::RecipientOutsideView { payout: paid, receipt });
    assert_eq!(resolve_paths(failed, absent).unwrap(), Resolution::Reclaimed(Transfer { payout: paid, credit: None }));
    let credited = refund(payout::Observation::RecipientInView { payout: paid, receipt, included_at: momentum(8) });
    assert_eq!(resolve_paths(failed, credited).unwrap(), Resolution::Reclaimed(Transfer {
        payout: paid, credit: Some((receipt, momentum(8))),
    }));
    assert_eq!(resolve_paths(failed, refund(payout::Observation::AwaitingContractReceive)).unwrap(), Resolution::Unresolved);
}
