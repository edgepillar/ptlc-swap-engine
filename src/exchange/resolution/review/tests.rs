use super::*;
use crate::{exchange::{LegObservation, Progress, resolution::Transfer}, view::{AccountHeader, fixture_model_window}};

fn momentum(height: u8) -> MomentumId {
    MomentumId { height: u64::from(height), hash: [height; 32] }
}

fn header(height: u8) -> AccountHeader {
    AccountHeader { height: u64::from(height), hash: [height; 32], address: [3; 20] }
}

#[test]
fn the_payout_and_credit_have_independent_successor_depths() {
    let view = fixture_model_window(69, momentum(20), &[(momentum(21), 101, vec![]),
        (momentum(22), 102, vec![]), (momentum(23), 103, vec![])]);
    let payout = payout::ConfirmedPayout { parent: header(5), child: header(4), included_at: momentum(21) };
    let sampled = LegResolution {
        unlock: LegObservation { funding: funding::Observation::AwaitingReceive { send_included_at: momentum(21) },
            unlock: Progress::AwaitingFundingAcceptance },
        reclaim: None,
        resolution: Resolution::Claimed(Transfer { payout, credit: Some((header(9), momentum(22))) }),
    };
    let depths = leg_depth(&view, sampled, 2).unwrap();
    assert_eq!(depths.payout, Depth::Reached { included_at: momentum(21), successors: 2 });
    assert_eq!(depths.credit, Depth::Below { included_at: momentum(22), successors: 1 });
    let head = depth(&view, Some(momentum(23)), 0).unwrap();
    assert_eq!(head, Depth::Reached { included_at: momentum(23), successors: 0 });
}

#[test]
fn depth_refuses_an_equal_height_momentum_from_another_branch() {
    let view = fixture_model_window(69, momentum(20), &[(momentum(21), 101, vec![])]);
    let alternative = MomentumId { hash: [4; 32], ..momentum(21) };
    assert!(matches!(depth(&view, Some(alternative), 0), Err(Error::ConfirmationOutsideView(id)) if id == alternative));
    assert_eq!(depth(&view, None, 0).unwrap(), Depth::Unobserved);
}
