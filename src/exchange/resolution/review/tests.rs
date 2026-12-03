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

fn short_resolution(resolution: Resolution) -> LegResolution {
    LegResolution {
        unlock: LegObservation {
            funding: funding::Observation::AwaitingReceive { send_included_at: momentum(21) },
            unlock: Progress::AwaitingFundingAcceptance,
        },
        reclaim: None,
        resolution,
    }
}

fn short_transfer(included_at: MomentumId) -> Transfer {
    Transfer {
        payout: payout::ConfirmedPayout { parent: header(5), child: header(4), included_at },
        credit: None,
    }
}

#[test]
fn post_claim_confirmation_uses_checked_reference_time_and_a_strict_expiry() {
    let view = fixture_model_window(69, momentum(20), &[
        (momentum(21), 101, vec![]), (momentum(22), 103, vec![]),
    ]);
    let observed = short_resolution(Resolution::Claimed(short_transfer(momentum(21))));
    let claim = short_claim(&view, Some(observed), 104, 110).unwrap().unwrap();
    let within = claim.assess(NonZeroU64::new(5).unwrap()).unwrap();
    assert_eq!(within.short_receive_hash, header(5).hash);
    assert_eq!(within.short_included_at, momentum(21));
    assert_eq!(within.short_timestamp, 101);
    assert_eq!(within.long_confirmation, funding::ConfirmationWindow { bound: 109, expires_at: 110 });
    assert!(within.long_confirmation.fits());

    let cutoff = claim.assess(NonZeroU64::new(6).unwrap()).unwrap();
    assert_eq!(cutoff.long_confirmation.bound, 110);
    assert!(!cutoff.long_confirmation.fits());
    assert_eq!(claim.assess(NonZeroU64::MAX), Err(funding::TimingError::Overflow));
}

#[test]
fn post_claim_confirmation_requires_a_claim_in_the_exact_selected_view() {
    let view = fixture_model_window(69, momentum(20), &[(momentum(21), 110, vec![])]);
    let same_height = MomentumId { hash: [99; 32], ..momentum(21) };
    let replaced = short_resolution(Resolution::Claimed(short_transfer(same_height)));
    assert!(matches!(short_claim(&view, Some(replaced), 111, 110),
        Err(Error::ConfirmationOutsideView(id)) if id == same_height));
    let refund = short_resolution(Resolution::Reclaimed(short_transfer(momentum(21))));
    assert_eq!(short_claim(&view, Some(refund), 111, 110).unwrap(), None);
    assert_eq!(short_claim(&view, None, 111, 110).unwrap(), None);
    let claim = short_resolution(Resolution::Claimed(short_transfer(momentum(21))));
    let at_expiry = short_claim(&view, Some(claim), 111, 110).unwrap().unwrap()
        .assess(NonZeroU64::MIN).unwrap();
    assert_eq!(at_expiry.short_timestamp, at_expiry.long_confirmation.expires_at);
    assert!(!at_expiry.long_confirmation.fits());
}
