use bitcoin::{BlockHash, hex::FromHex};
use ptlc_swap_engine::bitcoin::{
    RefundLocktime,
    refund_context::{
        self, Anchor, Error, FundingOrder, RefundClock, RefundPlacement, SpendPlacement,
        SpendResolution, SpendWindow, TimingAssumptions,
    },
};
use serde_json::Value;

struct Vector {
    headers: Vec<u8>,
    anchor: Anchor,
    tip: BlockHash,
    expected: Value,
}

impl Vector {
    fn load() -> Self {
        // The linked headers and digests were assembled separately using Python struct and hashlib.
        let expected: Value =
            serde_json::from_slice(include_bytes!("../fixtures/bitcoin_refund_context_v1.json"))
                .unwrap();
        let headers = expected["headers_hex"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|v| Vec::from_hex(v.as_str().unwrap()).unwrap())
            .collect();
        let anchor = Anchor {
            height: expected["anchor_height"]
                .as_u64()
                .unwrap()
                .try_into()
                .unwrap(),
            block_hash: expected["anchor_hash"].as_str().unwrap().parse().unwrap(),
        };
        let tip = expected["tip_hash"].as_str().unwrap().parse().unwrap();
        Self {
            headers,
            anchor,
            tip,
            expected,
        }
    }
}

#[test]
fn bitcoin_refund_context_checks_strict_height_and_median_time_boundaries() {
    let vector = Vector::load();
    let window = refund_context::review(
        &vector.headers,
        vector.anchor,
        vector.tip,
        vector.anchor.block_hash,
    )
    .unwrap();
    let number = |name: &str| u32::try_from(vector.expected[name].as_u64().unwrap()).unwrap();
    assert_eq!(window.funding_height, number("funding_height"));
    assert_eq!(window.tip.height, number("tip_height"));
    assert_eq!(window.next_block_height, number("next_block_height"));
    assert_eq!(window.tip_median_time_past, number("median_time_past"));
    assert_eq!(
        window.header_bytes_sha256,
        <[u8; 32]>::from_hex(vector.expected["headers_sha256"].as_str().unwrap()).unwrap()
    );
    let clocks = [
        (
            window.next_block_height,
            RefundLocktime::BlockHeight as fn(u32) -> RefundLocktime,
        ),
        (window.tip_median_time_past, RefundLocktime::UnixTime),
    ];
    for (value, locktime) in clocks {
        assert_eq!(window.refund_clock(locktime(value)).next_block_clock, value);
        assert!(!window.refund_clock(locktime(value + 1)).passed());
        assert!(!window.refund_clock(locktime(value)).passed());
        assert!(window.refund_clock(locktime(value - 1)).passed());
    }
}

#[test]
fn bitcoin_refund_context_requires_selected_ancestry_and_funding_membership() {
    let vector = Vector::load();
    let fund = vector.anchor.block_hash;
    let unknown = "11".repeat(32).parse().unwrap();
    let wrong_anchor = Anchor {
        block_hash: unknown,
        ..vector.anchor
    };
    assert_eq!(
        refund_context::review(&vector.headers, wrong_anchor, vector.tip, fund),
        Err(Error::Anchor)
    );
    assert_eq!(
        refund_context::review(&vector.headers, vector.anchor, unknown, fund),
        Err(Error::Tip)
    );
    assert_eq!(
        refund_context::review(&vector.headers, vector.anchor, vector.tip, unknown),
        Err(Error::FundingBlock)
    );
    let later_fund =
        refund_context::review(&vector.headers, vector.anchor, vector.tip, vector.tip).unwrap();
    assert_eq!(later_fund.funding_height, later_fund.tip.height);
    let height_overflow = Anchor {
        height: u32::MAX - 11,
        ..vector.anchor
    };
    assert_eq!(
        refund_context::review(&vector.headers, height_overflow, vector.tip, fund),
        Err(Error::Height)
    );

    let mut broken = vector.headers.clone();
    broken[80 + 4] ^= 1;
    let review = |bytes| refund_context::review(bytes, vector.anchor, vector.tip, fund);
    assert_eq!(review(&broken), Err(Error::Parent));
    assert_eq!(review(&vector.headers[..10 * 80]), Err(Error::WindowSize));
    assert_eq!(
        review(&vector.headers[..vector.headers.len() - 1]),
        Err(Error::HeaderEncoding)
    );
    assert_eq!(
        review(&vec![0; refund_context::MAX_HEADER_WINDOW_BYTES + 1]),
        Err(Error::WindowSize)
    );
}

#[test]
fn bitcoin_spend_resolution_distinguishes_missing_clock_and_conflicting_spends() {
    let vector = Vector::load();
    let window = refund_context::review(
        &vector.headers,
        vector.anchor,
        vector.tip,
        vector.anchor.block_hash,
    )
    .unwrap();
    let position = SpendPlacement {
        height: window.tip.height,
        order: FundingOrder::LaterBlock,
    };
    let mut checked = SpendWindow {
        window,
        claim: None,
        refund: Some(RefundPlacement {
            position,
            clock: None,
        }),
    };
    assert_eq!(
        checked.resolution(),
        SpendResolution::RefundClockUnestablished
    );
    checked.claim = Some(position);
    assert_eq!(checked.resolution(), SpendResolution::ConflictingSpends);
}

#[test]
fn bitcoin_refund_context_preserves_both_conditional_margin_inequalities() {
    let refund = RefundClock {
        locktime: RefundLocktime::BlockHeight(144),
        next_block_clock: 144,
    };
    let model = TimingAssumptions {
        nom_disclosure_time: 100,
        nom_earliest_expiry: 110,
        nom_latest_expiry: 120,
        bitcoin_earliest_refund: 140,
        nom_resolution_seconds: 2,
        bitcoin_resolution_seconds: 10,
        safety_margin_seconds: 2,
    };
    let compared = model.compare(refund).unwrap();
    assert_eq!(compared.nom_resolution_bound, 104);
    assert_eq!(compared.bitcoin_resolution_bound, 132);
    assert!(
        compared.nom_margin_fits && compared.bitcoin_margin_fits && !compared.refund_clock_passed
    );
    let at_boundary = TimingAssumptions {
        nom_disclosure_time: 106,
        bitcoin_earliest_refund: 132,
        ..model
    }
    .compare(refund)
    .unwrap();
    assert!(!at_boundary.nom_margin_fits && !at_boundary.bitcoin_margin_fits);
    let expired = RefundClock {
        next_block_clock: 145,
        ..refund
    };
    assert!(model.compare(expired).unwrap().refund_clock_passed);
    let reversed = TimingAssumptions {
        nom_latest_expiry: 109,
        ..model
    };
    assert_eq!(reversed.compare(refund), Err(Error::TimingBounds));
    let no_margin = TimingAssumptions {
        safety_margin_seconds: 0,
        ..model
    };
    assert_eq!(no_margin.compare(refund), Err(Error::TimingBounds));
    let overflow = TimingAssumptions {
        nom_latest_expiry: u64::MAX,
        ..model
    };
    assert_eq!(overflow.compare(refund), Err(Error::TimingOverflow));
}
