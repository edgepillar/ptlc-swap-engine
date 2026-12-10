use sha2::{Digest, Sha256};

use super::super::{ConfirmationError, check_resolution, unlock};
use super::*;
use crate::{
    payout,
    tests::{fixed_hex, fixture},
    view::fixture_model_window,
};

#[test]
fn type_two_reclaim_requires_pinned_bytes_and_the_creators_account_signature() {
    let vector = fixture(
        include_bytes!("../../../../fixtures/nom_reclaim_v1.json"),
        "09f931fff72cb7fe0c119936fa70f7cc9e9569be78065e899c02a9f66813cadd",
    );
    let raw = serde_json::to_vec(&vector["send"]).unwrap();
    let hash = fixed_hex(&vector["send"]["hash"]);
    let capture = || Capture {
        bytes: &raw,
        expected_sha256: Sha256::digest(&raw).into(),
    };
    let terms = Terms {
        chain_id: 69,
        entry_id: fixed_hex(&vector["entry_id"]),
        recipient: [8; 20],
        deposit: funding::Deposit {
            funder: fixed_hex(&vector["creator"]),
            expires_at: 1000,
        },
        asset: payout::Asset {
            token: fixed_hex(&vector["token"]),
            amount: [9; 32],
        },
    };
    let anchor = MomentumId {
        height: 100,
        hash: [10; 32],
    };
    let view = fixture_model_window(69, anchor, &[]);
    let funding = funding::Observation::AwaitingReceive {
        send_included_at: anchor,
    };
    let evidence = |send, contract_receive, funder_receive| Evidence {
        send,
        block_hash: hash,
        contract_receive,
        funder_receive,
    };
    assert!(matches!(
        review_selected(&view, terms, funding, evidence(capture(), None, None)),
        Err(Error::Reclaim(ordinary::Error::Authorization))
    ));
    let wrong_entry = Terms {
        entry_id: [11; 32],
        ..terms
    };
    assert!(matches!(
        review_selected(&view, wrong_entry, funding, evidence(capture(), None, None)),
        Err(Error::Reclaim(ordinary::Error::Arguments))
    ));
    let wrong_funder = Terms {
        deposit: funding::Deposit {
            funder: [12; 20],
            ..terms.deposit
        },
        ..terms
    };
    assert!(matches!(
        review_selected(
            &view,
            wrong_funder,
            funding,
            evidence(capture(), None, None)
        ),
        Err(Error::Reclaim(ordinary::Error::SendFields))
    ));
    let wrong_digest = || Capture {
        bytes: &raw,
        expected_sha256: [13; 32],
    };
    assert!(matches!(
        review_selected(&view, terms, funding, evidence(wrong_digest(), None, None)),
        Err(Error::Capture)
    ));
    assert!(matches!(
        review_selected(
            &view,
            terms,
            funding,
            evidence(capture(), Some(wrong_digest()), None)
        ),
        Err(Error::Capture)
    ));
    assert!(matches!(
        review_selected(
            &view,
            terms,
            funding,
            evidence(capture(), None, Some(capture()))
        ),
        Err(Error::MissingContractReceive)
    ));
}

#[test]
fn a_selected_type_two_entry_cannot_report_both_unlock_and_reclaim_payouts() {
    let included_at = MomentumId {
        height: 4,
        hash: [4; 32],
    };
    let parent = AccountHeader {
        address: [9; 20],
        height: 3,
        hash: [11; 32],
    };
    let child = AccountHeader {
        address: [9; 20],
        height: 2,
        hash: [10; 32],
    };
    let payout = payout::Observation::PayoutInView(payout::ConfirmedPayout {
        parent,
        child,
        included_at,
    });
    let unlock = unlock::Progress::InView {
        included_at,
        confirming_timestamp: 900,
        before_expiry: true,
        payout,
    };
    let refunded = ordinary::Progress::InView {
        send_included_at: included_at,
        refund: payout,
    };
    assert!(matches!(
        check_resolution(Some(unlock), Some(refunded)),
        Err(ConfirmationError::ConflictingPayouts)
    ));

    let rejected = ordinary::Progress::InView {
        send_included_at: included_at,
        refund: payout::Observation::MethodErrorInView {
            parent,
            included_at,
        },
    };
    assert!(check_resolution(Some(unlock), Some(rejected)).is_ok());
    assert!(check_resolution(None, Some(refunded)).is_ok());
}
