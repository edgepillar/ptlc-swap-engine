use std::collections::VecDeque;

use serde_json::json;

use super::*;
use crate::view::patch::{self, KeyChange, Patch};
use crate::{
    scan::{MAX_REPLY_BYTES, ObservationSource, Receipt, validate_read},
    view::{self, AccountHeader, MomentumId, Relation, Transcript},
};

const FIRST_ID: u64 = 10;
const SOURCE: Hash = [7; 32];

fn vectors() -> Value {
    fixture(
        include_bytes!("../../fixtures/nom_momentum_view_v1.json"),
        "5402cb361ce54cdfb9d24096386c733cb657f9c33bdddaf15f24e49d84c74717",
    )
}

fn selection(anchor: &Value) -> view::Selection {
    view::Selection {
        source_id: SOURCE,
        chain_id: 69,
        first_request_id: FIRST_ID,
        anchor: MomentumId {
            height: anchor["height"].as_str().unwrap().parse().unwrap(),
            hash: fixed_hex(&anchor["hash_hex"]),
        },
    }
}

fn blocks(data: &Value, name: &str) -> Vec<Value> {
    data["views"][name]
        .as_array()
        .unwrap()
        .iter()
        .map(|digest| data["records"][digest.as_str().unwrap()].clone())
        .collect()
}

fn reply(id: u64, result: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"jsonrpc":"2.0","id": id,"result": result})).unwrap()
}

fn transcript(blocks: &[Value]) -> Transcript {
    let tip = blocks.last().unwrap();
    Transcript {
        frontier_before: reply(FIRST_ID, tip),
        momentums: Some(reply(
            FIRST_ID + 1,
            &json!({"count":tip["height"],"list":blocks}),
        )),
        frontier_after: reply(FIRST_ID + 2, tip),
    }
}

fn window(data: &Value, name: &str) -> view::View {
    view::fixture_hash_window(selection(&data["anchor"]), &transcript(&blocks(data, name))).unwrap()
}

fn signed_patch_bytes() -> [Vec<u8>; 2] {
    let data = fixture(
        include_bytes!("../../fixtures/nom_momentum_patch_v1.json"),
        "baee8cf033644a8623e97a8d9d6b69aa910827377a7bb4930d92bce8a669f8c2",
    );
    let records = data.as_object().unwrap();
    signed_view_producers().map(|pin| {
        let (_, bytes) = records
            .iter()
            .find(|(id, _)| rpc::as_hex(id).ok() == Some(pin.momentum.hash))
            .unwrap();
        hex(bytes)
    })
}

#[test]
fn archived_extension_checks_the_original_producers_through_the_reviewed_tip() {
    let data = vectors();
    let selection = selection(&data["signed_anchor"]);
    let [first, second] = signed_view_producers();
    let archive_pins = view::ProducerPins::new(selection, &[first, second]).unwrap();
    let rows = blocks(&data, "signed_extension");
    let wire = reply(
        FIRST_ID,
        &json!({"count":second.momentum.height,"list":rows}),
    );
    let archive =
        view::verify_pinned_archive(selection, second.momentum, &wire, &archive_pins).unwrap();

    let original = view::ProducerPins::new(selection, &[first]).unwrap();
    assert!(
        archive
            .check_producer_prefix(first.momentum, &original)
            .is_ok()
    );
    assert!(
        matches!(archive.check_producer_prefix(second.momentum, &original),
        Err(view::Error::MissingProducerPin(id)) if id == second.momentum)
    );

    let other = ed25519_dalek::SigningKey::from_bytes(&[0x37; 32])
        .verifying_key()
        .to_bytes();
    let wrong = view::ProducerPins::new(
        selection,
        &[view::ProducerPin {
            public_key: other,
            ..first
        }],
    )
    .unwrap();
    assert!(
        matches!(archive.check_producer_prefix(first.momentum, &wrong),
        Err(view::Error::ProducerKey(id)) if id == first.momentum)
    );
}

#[test]
fn replays_confirmed_storage_operations_from_the_preserved_signed_window() {
    let data = vectors();
    let selected = selection(&data["signed_anchor"]);
    let [first, second] = signed_view_producers();
    let pins = view::ProducerPins::new(selected, &[first, second]).unwrap();
    let view = view::verify_pinned_transcript(
        selected,
        &transcript(&blocks(&data, "signed_extension")),
        &pins,
    )
    .unwrap();
    let [first_bytes, second_bytes] = signed_patch_bytes();
    let patches = [
        Patch {
            momentum: first.momentum,
            bytes: &first_bytes,
        },
        Patch {
            momentum: second.momentum,
            bytes: &second_bytes,
        },
    ];
    assert!(second_bytes.is_empty());

    let confirmation = hex(&Value::from(
        "05628769756a336587f2730ff2cf2bff664d3b6ea6b75b85cf418c4fd2476259ea",
    ));
    assert_eq!(
        patch::replay_key(&view, &patches, &confirmation),
        Ok(KeyChange::Written {
            momentum: first.momentum,
            value: &first.momentum.height.to_be_bytes()
        })
    );
    let removed = hex(&Value::from(
        "0401b3b6e5adcb4c15ff06318c6318c6318c6318c605fc57744bcfa266b413a0d51817e05d0d10da8f365e283b1c8d6b484efbc4ac24",
    ));
    assert_eq!(
        patch::replay_key(&view, &patches, &removed),
        Ok(KeyChange::Deleted {
            momentum: first.momentum
        })
    );
    assert_eq!(
        patch::replay_key(&view, &patches, &removed[..removed.len() - 1]),
        Ok(KeyChange::Unobserved)
    );
}

#[test]
fn locates_the_ptlc_entry_delete_in_an_exact_signed_patch() {
    use crate::{
        funding::{self, entry::state},
        payout,
    };

    let data = vectors();
    let selected = selection(&data["signed_anchor"]);
    let [first, second] = signed_view_producers();
    let pins = view::ProducerPins::new(selected, &[first, second]).unwrap();
    let view = view::verify_pinned_transcript(
        selected,
        &transcript(&blocks(&data, "signed_extension")),
        &pins,
    )
    .unwrap();
    let [first_bytes, second_bytes] = signed_patch_bytes();
    let patches = [
        Patch {
            momentum: first.momentum,
            bytes: &first_bytes,
        },
        Patch {
            momentum: second.momentum,
            bytes: &second_bytes,
        },
    ];

    let mut funder = [1; 20];
    funder[0] = 0;
    let funding = funding::Opening {
        context_root: [1; 32],
        short: funding::Deposit {
            funder,
            expires_at: 900,
        },
        long: funding::Deposit {
            funder,
            expires_at: 1200,
        },
        minimum_gap_seconds: 150,
    };
    let asset = payout::Asset {
        token: [2; 10],
        amount: [3; 32],
    };
    let assets = payout::Opening {
        context_digest: funding.context_digest(),
        short: asset,
        long: asset,
    };
    let mut terms = fixtures().terms;
    terms.chain_id = selected.chain_id;
    terms.agreement_digest = assets.agreement_digest();
    terms.long.entry_id = fixed_hex(&Value::from(
        "95939f089d8545099800c61b55f11018636aadd594bd5ed5ee26951b2c33c99f",
    ));
    let replay = |terms: &crate::Terms| {
        state::replay_long(
            &view,
            &patches,
            &PreparedTerms::new(terms).unwrap(),
            &funding,
            &assets,
        )
    };
    assert_eq!(
        replay(&terms),
        Ok(state::Observation::Deleted {
            deleted_at: first.momentum
        })
    );

    terms.long.entry_id[31] ^= 1;
    assert_eq!(replay(&terms), Ok(state::Observation::Unobserved));
    terms.chain_id += 1;
    assert_eq!(replay(&terms), Err(state::Error::Agreement));
    terms.chain_id = selected.chain_id;
    terms.agreement_digest[0] ^= 1;
    assert_eq!(replay(&terms), Err(state::Error::Agreement));
}

#[test]
fn replays_preserved_anchor_ptlc_entries_to_the_signed_tip() {
    use crate::{
        funding::{self, entry::state},
        payout,
        view::patch::snapshot,
    };

    let data = vectors();
    let selected = selection(&data["signed_anchor"]);
    let [first, second] = signed_view_producers();
    let rows = blocks(&data, "signed_extension");
    let pins = view::ProducerPins::new(selected, &[first, second]).unwrap();
    let view = view::verify_pinned_transcript(selected, &transcript(&rows), &pins).unwrap();
    let [first_bytes, second_bytes] = signed_patch_bytes();
    let patches = [
        Patch {
            momentum: first.momentum,
            bytes: &first_bytes,
        },
        Patch {
            momentum: second.momentum,
            bytes: &second_bytes,
        },
    ];
    let dumps = fixture(
        include_bytes!("../../fixtures/nom_momentum_snapshot_v1.json"),
        "efb1f308b760cd06d81fe80e61a7d729805212ba6d9873cfea406511b3da428f",
    );
    let before = hex(&dumps[data["signed_anchor"]["hash_hex"].as_str().unwrap()]);
    let after = hex(&dumps[rows[0]["hash"].as_str().unwrap()]);
    let digest = |value: &str| fixed_hex(&Value::from(value));
    let baseline = || snapshot::Snapshot {
        bytes: &before,
        selection_digest: digest(
            "c3d3a27708893cf9d705361c0a78a74c656e88ef2cacd993348b4eea0115b189",
        ),
    };

    let mut terms = fixtures().terms;
    let mut funding = funding::Opening {
        context_root: [9; 32],
        short: funding::Deposit {
            funder: terms.long.recipient,
            expires_at: 1000,
        },
        long: funding::Deposit {
            funder: terms.short.recipient,
            expires_at: 2000,
        },
        minimum_gap_seconds: 150,
    };
    let asset = |token, amount| {
        let mut word = [0; 32];
        word[31] = amount;
        payout::Asset {
            token: [token; 10],
            amount: word,
        }
    };
    let mut assets = payout::Opening {
        context_digest: funding.context_digest(),
        short: asset(2, 200),
        long: asset(1, 100),
    };
    terms.agreement_digest = assets.agreement_digest();
    let prepared = PreparedTerms::new(&terms).unwrap();
    let check =
        state::replay_long_from_snapshot(&view, &patches, baseline(), &prepared, &funding, &assets)
            .unwrap();
    assert_eq!(check.anchor, selected.anchor);
    assert_eq!(
        check.snapshot_sha256,
        digest("1327fe5c64f86eaf0745bbdac1cae4430ad36415c07bbe29e23f5d75d9787a93")
    );
    assert_eq!(check.anchor_state, state::AnchorState::MatchedTerms);
    assert_eq!(check.last_change, state::Observation::Unobserved);
    assert_eq!(
        check.reclaim_lock,
        state::ReclaimLockObservation::Anchor {
            momentum: selected.anchor,
            state: state::ReclaimLockState::Absent,
        }
    );
    let patch_only =
        state::replay_long_with_reclaim_lock(&view, &patches, &prepared, &funding, &assets)
            .unwrap();
    assert_eq!(
        patch_only.reclaim_lock,
        state::ReclaimLockObservation::Unobserved
    );
    assert_eq!(
        state::replay_long_from_snapshot(
            &view,
            &patches[..1],
            baseline(),
            &prepared,
            &funding,
            &assets
        ),
        Err(state::Error::Patch(patch::Error::WindowMismatch))
    );

    let wrong_frontier = snapshot::Snapshot {
        bytes: &after,
        selection_digest: digest(
            "ca748bd80fa745b682c89786df322c573ed85244fd06e7420a633eadcf3d2ab9",
        ),
    };
    assert_eq!(
        state::replay_long_from_snapshot(
            &view,
            &patches,
            wrong_frontier,
            &prepared,
            &funding,
            &assets
        ),
        Err(state::Error::Snapshot(snapshot::Error::Frontier))
    );
    let unpinned = view::verify_transcript(selected, &transcript(&rows)).unwrap();
    assert_eq!(
        state::replay_long_from_snapshot(
            &unpinned,
            &patches,
            baseline(),
            &prepared,
            &funding,
            &assets
        ),
        Err(state::Error::Snapshot(snapshot::Error::UnpinnedView))
    );
    let other = view::Selection {
        source_id: [1; 32],
        ..selected
    };
    let other_pins = view::ProducerPins::new(other, &[first, second]).unwrap();
    let other_view =
        view::verify_pinned_transcript(other, &transcript(&rows), &other_pins).unwrap();
    assert_eq!(
        state::replay_long_from_snapshot(
            &other_view,
            &patches,
            baseline(),
            &prepared,
            &funding,
            &assets
        ),
        Err(state::Error::Snapshot(snapshot::Error::Digest))
    );

    let at_first = view::Selection {
        anchor: first.momentum,
        ..selected
    };
    let at_first_pins = view::ProducerPins::new(at_first, &[first]).unwrap();
    let at_first_wire = Transcript {
        frontier_before: reply(FIRST_ID, &rows[0]),
        momentums: None,
        frontier_after: reply(FIRST_ID + 1, &rows[0]),
    };
    let at_first =
        view::verify_pinned_transcript(at_first, &at_first_wire, &at_first_pins).unwrap();
    let at_first_snapshot = snapshot::Snapshot {
        bytes: &after,
        selection_digest: digest(
            "3431d9eb7164bc529ad9a6bfa6ccdd746e0b4e3368367aedda60e4775b6fc52f",
        ),
    };
    let check = state::replay_long_from_snapshot(
        &at_first,
        &[],
        at_first_snapshot,
        &prepared,
        &funding,
        &assets,
    )
    .unwrap();
    assert_eq!(check.anchor, first.momentum);
    assert_eq!(check.anchor_state, state::AnchorState::MatchedTerms);
    assert_eq!(check.last_change, state::Observation::Unobserved);

    std::mem::swap(&mut terms.short, &mut terms.long);
    std::mem::swap(&mut funding.short, &mut funding.long);
    funding.short.expires_at = 800;
    std::mem::swap(&mut assets.short, &mut assets.long);
    assets.context_digest = funding.context_digest();
    terms.agreement_digest = assets.agreement_digest();
    let prepared = PreparedTerms::new(&terms).unwrap();
    let check =
        state::replay_long_from_snapshot(&view, &patches, baseline(), &prepared, &funding, &assets)
            .unwrap();
    assert_eq!(check.anchor_state, state::AnchorState::MatchedTerms);
    assert_eq!(
        check.last_change,
        state::Observation::Deleted {
            deleted_at: first.momentum
        }
    );
    assert_eq!(
        check.reclaim_lock,
        state::ReclaimLockObservation::Anchor {
            momentum: selected.anchor,
            state: state::ReclaimLockState::Absent,
        }
    );

    assets.long.amount[31] ^= 1;
    terms.agreement_digest = assets.agreement_digest();
    let prepared = PreparedTerms::new(&terms).unwrap();
    assert_eq!(
        state::replay_long_from_snapshot(&view, &patches, baseline(), &prepared, &funding, &assets),
        Err(state::Error::SnapshotTermsMismatch)
    );
}

#[test]
fn refuses_unpinned_incomplete_reordered_and_changed_patch_evidence() {
    let data = vectors();
    let selected = selection(&data["signed_anchor"]);
    let [first, second] = signed_view_producers();
    let pins = view::ProducerPins::new(selected, &[first, second]).unwrap();
    let transcript = transcript(&blocks(&data, "signed_extension"));
    let view = view::verify_pinned_transcript(selected, &transcript, &pins).unwrap();
    let unpinned = view::verify_transcript(selected, &transcript).unwrap();
    let [mut first_bytes, second_bytes] = signed_patch_bytes();
    let patches = [
        Patch {
            momentum: first.momentum,
            bytes: &first_bytes,
        },
        Patch {
            momentum: second.momentum,
            bytes: &second_bytes,
        },
    ];
    assert_eq!(
        patch::replay_key(&unpinned, &patches, b"key"),
        Err(patch::Error::UnpinnedView)
    );
    assert_eq!(
        patch::replay_key(&view, &patches[..1], b"key"),
        Err(patch::Error::WindowMismatch)
    );
    let [first_patch, second_patch] = patches;
    assert_eq!(
        patch::replay_key(&view, &[second_patch, first_patch], b"key"),
        Err(patch::Error::WindowMismatch)
    );

    first_bytes[4] ^= 1;
    let changed = [
        Patch {
            momentum: first.momentum,
            bytes: &first_bytes,
        },
        Patch {
            momentum: second.momentum,
            bytes: &second_bytes,
        },
    ];
    assert_eq!(
        patch::replay_key(&view, &changed, b"key"),
        Err(patch::Error::Commitment(first.momentum))
    );
    let oversized = vec![0; patch::MAX_PATCH_BYTES + 1];
    let oversized = [
        Patch {
            momentum: first.momentum,
            bytes: &oversized,
        },
        Patch {
            momentum: second.momentum,
            bytes: &second_bytes,
        },
    ];
    assert_eq!(
        patch::replay_key(&view, &oversized, b"key"),
        Err(patch::Error::PatchSize(first.momentum))
    );
}

#[test]
fn checks_hash_bound_branch_relations_and_refuses_placeholder_signatures() {
    let fixture = vectors();
    let baseline = window(&fixture, "baseline");
    let cases = [
        ("baseline", Relation::Same),
        ("extension", Relation::Extension),
        ("shorter", Relation::ShorterPrefix),
        ("fork", Relation::Fork),
    ];
    let original = fixture["required_inclusions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "original")
        .unwrap();
    let header = &original["header"];
    let header = AccountHeader {
        address: fixed_hex(&header["address_hex"]),
        hash: fixed_hex(&header["hash_hex"]),
        height: header["height"].as_str().unwrap().parse().unwrap(),
    };
    let before = baseline.membership(&header).unwrap().unwrap();
    assert_eq!(
        before.hash,
        fixed_hex(&original["confirmation"]["hash_hex"])
    );
    for (name, relation) in cases {
        let candidate = window(&fixture, name);
        assert_eq!(candidate.relation_to(&baseline).unwrap(), relation);
        assert_eq!(
            candidate.membership(&header).unwrap(),
            if relation == Relation::Fork {
                None
            } else {
                Some(before)
            }
        );
    }
    let unrelated = transcript(&blocks(&fixture, "unrelated"));
    assert!(matches!(
        view::fixture_hash_window(selection(&fixture["anchor"]), &unrelated),
        Err(view::Error::Parent)
    ));
    assert!(matches!(
        view::verify_transcript(
            selection(&fixture["anchor"]),
            &transcript(&blocks(&fixture, "fork"))
        ),
        Err(view::Error::MomentumSignature)
    ));
}

#[test]
fn refuses_changed_frontier_and_partial_source_windows() {
    let fixture = vectors();
    let rows = blocks(&fixture, "signed_first");
    let extension = blocks(&fixture, "signed_extension");
    let selected = selection(&fixture["signed_anchor"]);
    let mut moving = transcript(&rows);
    moving.frontier_after = reply(FIRST_ID + 2, extension.last().unwrap());
    assert!(matches!(
        view::verify_transcript(selected, &moving),
        Err(view::Error::ChangedFrontier)
    ));
    let mut missing = transcript(&rows);
    missing.momentums = Some(reply(
        FIRST_ID + 1,
        &json!({"count":rows[0]["height"],"list":[]}),
    ));
    assert!(matches!(
        view::verify_transcript(selected, &missing),
        Err(view::Error::UnavailableWindow)
    ));
}

#[test]
fn verifies_dynamic_price_fields_and_refuses_modified_signed_material() {
    let fixture = vectors();
    let dynamic = blocks(&fixture, "dynamic");
    let selected = selection(&fixture["anchor"]);
    let verified = view::fixture_hash_window(selected, &transcript(&dynamic)).unwrap();
    assert_eq!(
        verified.tip().hash,
        fixed_hex(&dynamic.last().unwrap()["hash"])
    );

    let mut changed = dynamic.clone();
    changed[1]["nextFusionPrice"] = Value::from(1001);
    assert!(matches!(
        view::fixture_hash_window(selected, &transcript(&changed)),
        Err(view::Error::MomentumHash)
    ));
    let mut tampered = blocks(&fixture, "signed_extension");
    tampered.last_mut().unwrap()["signature"] = Value::from("A".repeat(86) + "==");
    assert!(matches!(
        view::verify_transcript(selection(&fixture["signed_anchor"]), &transcript(&tampered)),
        Err(view::Error::MomentumSignature)
    ));
}

struct ViewSource {
    replies: VecDeque<(Value, Vec<u8>)>,
}

impl ObservationSource for ViewSource {
    fn source_id(&self) -> Hash {
        SOURCE
    }

    fn read(&mut self, request: &[u8], limit: usize) -> io::Result<Vec<u8>> {
        validate_read(request)?;
        assert_eq!(limit, MAX_REPLY_BYTES);
        let (expected, reply) = self.replies.pop_front().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(request).unwrap(), expected);
        Ok(reply)
    }

    fn retain_match(&mut self, _: &Receipt, _: &[u8], _: &[u8]) -> io::Result<()> {
        panic!("view reads do not charge recovery")
    }
}

#[test]
fn observes_the_selected_read_only_methods_and_replays_exact_replies() {
    let fixture = vectors();
    let rows = blocks(&fixture, "signed_extension");
    let selected = selection(&fixture["signed_anchor"]);
    let wire = transcript(&rows);
    let mut source = ViewSource { replies: vec![
        (json!({"jsonrpc":"2.0","id":FIRST_ID,"method":"ledger.getFrontierMomentum","params":[]}), wire.frontier_before.clone()),
        (json!({"jsonrpc":"2.0","id":FIRST_ID+1,"method":"ledger.getMomentumsByHeight","params":[selected.anchor.height+1,2]}), wire.momentums.clone().unwrap()),
        (json!({"jsonrpc":"2.0","id":FIRST_ID+2,"method":"ledger.getFrontierMomentum","params":[]}), wire.frontier_after.clone()),
    ].into() };
    let (view, retained) = view::observe(&mut source, selected).unwrap();
    assert_eq!(retained.frontier_before, wire.frontier_before);
    assert_eq!(retained.momentums, wire.momentums);
    assert_eq!(retained.frontier_after, wire.frontier_after);
    assert_eq!(
        view.relation_to(&view::verify_transcript(selected, &retained).unwrap())
            .unwrap(),
        Relation::Same
    );
    let prior =
        view::verify_transcript(selected, &transcript(&blocks(&fixture, "signed_first"))).unwrap();
    assert_eq!(view.relation_to(&prior).unwrap(), Relation::Extension);
    let row = &rows[0]["content"][0];
    let header = AccountHeader {
        address: bech32::decode(row["address"].as_str().unwrap())
            .unwrap()
            .1
            .try_into()
            .unwrap(),
        height: row["height"].as_u64().unwrap(),
        hash: fixed_hex(&row["hash"]),
    };
    assert_eq!(view.membership(&header).unwrap(), Some(prior.tip()));
    assert!(source.replies.is_empty());
}

#[test]
fn producer_pins_require_the_selected_key_for_every_signed_momentum() {
    let fixture = vectors();
    let selected = selection(&fixture["signed_anchor"]);
    let wire = transcript(&blocks(&fixture, "signed_extension"));
    let pins = signed_view_producers();
    let complete = view::ProducerPins::new(selected, &pins).unwrap();
    let view = view::verify_pinned_transcript(selected, &wire, &complete).unwrap();
    assert_eq!(view.tip(), pins[1].momentum);
    assert_eq!(view.producer_selection_digest(), Some(complete.digest()));
    assert_eq!(
        view::verify_transcript(selected, &wire)
            .unwrap()
            .producer_selection_digest(),
        None
    );

    let missing_predecessor = view::ProducerPins::new(selected, &pins[1..]).unwrap();
    assert!(
        matches!(view::verify_pinned_transcript(selected, &wire, &missing_predecessor),
        Err(view::Error::MissingProducerPin(id)) if id == pins[0].momentum)
    );
    let account: Value = serde_json::from_slice(SHORT_RPC).unwrap();
    let other = rpc::fixed64(account["publicKey"].as_str().unwrap()).unwrap();
    let wrong = view::ProducerPins::new(
        selected,
        &[
            pins[0],
            view::ProducerPin {
                public_key: other,
                ..pins[1]
            },
        ],
    )
    .unwrap();
    assert!(
        matches!(view::verify_pinned_transcript(selected, &wire, &wrong),
        Err(view::Error::ProducerKey(id)) if id == pins[1].momentum)
    );
}

#[test]
fn signed_archive_checks_membership_through_an_exact_historical_end() {
    use view::AccountMembership::{DifferentBlock, Included, Unobserved};

    let fixture = vectors();
    let selected = selection(&fixture["signed_anchor"]);
    let rows = blocks(&fixture, "signed_extension");
    let pins = signed_view_producers();
    let producers = view::ProducerPins::new(selected, &pins).unwrap();
    let first = pins[0].momentum;
    let last = pins[1].momentum;
    let page = |id| reply(id, &json!({ "count": last.height + 8, "list": rows }));
    let archive = view::verify_pinned_archive(selected, last, &page(FIRST_ID), &producers).unwrap();

    let row = &rows[0]["content"][0];
    let included = AccountHeader {
        address: rpc::as_bech32(row["address"].as_str().unwrap(), "z").unwrap(),
        height: row["height"].as_u64().unwrap(),
        hash: fixed_hex(&row["hash"]),
    };
    let mut different = included;
    different.hash[0] ^= 1;
    assert_eq!(
        archive
            .membership_through(selected.anchor, &included)
            .unwrap(),
        Unobserved
    );
    assert_eq!(
        archive.membership_through(first, &included).unwrap(),
        Included { momentum: first }
    );
    assert_eq!(
        archive.membership_through(last, &included).unwrap(),
        Included { momentum: first }
    );
    assert_eq!(
        archive.membership_through(first, &different).unwrap(),
        DifferentBlock {
            momentum: first,
            block_hash: included.hash
        }
    );
    assert!(matches!(
        archive.membership_through(
            MomentumId {
                hash: [9; 32],
                ..first
            },
            &included
        ),
        Err(view::Error::UnavailableWindow)
    ));

    let mut observed = transcript(&rows);
    observed.momentums = Some(page(FIRST_ID + 1));
    assert!(matches!(
        view::verify_pinned_transcript(selected, &observed, &producers),
        Err(view::Error::UnavailableWindow)
    ));
}

#[test]
fn signed_archive_refuses_incomplete_pages_and_unselected_records() {
    let fixture = vectors();
    let selected = selection(&fixture["signed_anchor"]);
    let rows = blocks(&fixture, "signed_extension");
    let pins = signed_view_producers();
    let end = pins[1].momentum;
    let producers = view::ProducerPins::new(selected, &pins).unwrap();
    let page = |id, count, rows: &[Value]| reply(id, &json!({ "count": count, "list": rows }));
    let verify = |wire: &[u8]| view::verify_pinned_archive(selected, end, wire, &producers);
    assert!(matches!(
        verify(&page(FIRST_ID, end.height, &rows[..1])),
        Err(view::Error::UnavailableWindow)
    ));
    assert!(matches!(
        verify(&page(FIRST_ID, end.height - 1, &rows)),
        Err(view::Error::UnavailableWindow)
    ));
    assert!(matches!(
        verify(&page(FIRST_ID + 1, end.height, &rows)),
        Err(view::Error::Rpc(_))
    ));

    let reversed: Vec<_> = rows.iter().rev().cloned().collect();
    assert!(matches!(
        verify(&page(FIRST_ID, end.height, &reversed)),
        Err(view::Error::Parent)
    ));
    let missing = view::ProducerPins::new(selected, &pins[..1]).unwrap();
    let original = page(FIRST_ID, end.height, &rows);
    assert!(
        matches!(view::verify_pinned_archive(selected, end, &original, &missing),
        Err(view::Error::MissingProducerPin(id)) if id == end)
    );
    let wrong_end = MomentumId {
        hash: [9; 32],
        ..end
    };
    assert!(matches!(
        view::verify_pinned_archive(selected, wrong_end, &original, &producers),
        Err(view::Error::Parent)
    ));
    let mut tampered = rows;
    tampered[0]["signature"] = Value::from("A".repeat(86) + "==");
    assert!(matches!(
        verify(&page(FIRST_ID, end.height, &tampered)),
        Err(view::Error::MomentumSignature)
    ));
}

#[test]
fn producer_pin_sets_are_bound_to_their_source_and_require_distinct_ids() {
    let fixture = vectors();
    let selected = selection(&fixture["signed_anchor"]);
    let wire = transcript(&blocks(&fixture, "signed_extension"));
    let pins = signed_view_producers();
    let complete = view::ProducerPins::new(selected, &pins).unwrap();
    let reordered = view::ProducerPins::new(
        view::Selection {
            first_request_id: 80,
            ..selected
        },
        &[pins[1], pins[0]],
    )
    .unwrap();
    assert_eq!(complete.digest(), reordered.digest());
    assert!(matches!(
        view::ProducerPins::new(selected, &[pins[0], pins[0]]),
        Err(view::Error::ProducerPins)
    ));
    assert!(matches!(
        view::ProducerPins::new(
            selected,
            &[view::ProducerPin {
                public_key: [0; 32],
                ..pins[0]
            }]
        ),
        Err(view::Error::ProducerPins)
    ));
    let wrong_source = view::Selection {
        source_id: [8; 32],
        ..selected
    };
    assert!(matches!(
        view::verify_pinned_transcript(wrong_source, &wire, &complete),
        Err(view::Error::ProducerPins)
    ));
}

#[test]
fn pinned_observation_refuses_an_unselected_frontier_before_the_page_query() {
    let fixture = vectors();
    let selected = selection(&fixture["signed_anchor"]);
    let wire = transcript(&blocks(&fixture, "signed_extension"));
    let pins = signed_view_producers();
    let only_first = view::ProducerPins::new(selected, &pins[..1]).unwrap();
    let mut source = ViewSource { replies: vec![
        (json!({"jsonrpc":"2.0","id":FIRST_ID,"method":"ledger.getFrontierMomentum","params":[]}), wire.frontier_before),
    ].into() };
    assert!(
        matches!(view::observe_pinned(&mut source, selected, &only_first),
        Err(view::Error::MissingProducerPin(id)) if id == pins[1].momentum)
    );
    assert!(source.replies.is_empty());
}

#[test]
fn a_pinned_anchor_only_window_retains_the_verified_frontier_timestamp() {
    let fixture = vectors();
    let rows = blocks(&fixture, "signed_first");
    let row = &rows[0];
    let producers = signed_view_producers();
    let selected = view::Selection {
        anchor: producers[0].momentum,
        ..selection(&fixture["signed_anchor"])
    };
    let pins = view::ProducerPins::new(selected, &producers[..1]).unwrap();
    let transcript = Transcript {
        frontier_before: reply(FIRST_ID, row),
        momentums: None,
        frontier_after: reply(FIRST_ID + 1, row),
    };
    let verified = view::verify_pinned_transcript(selected, &transcript, &pins).unwrap();
    assert_eq!(verified.tip(), selected.anchor);
    assert_eq!(verified.tip_timestamp(), Some(701));
    assert_eq!(verified.producer_selection_digest(), Some(pins.digest()));
    assert_eq!(
        patch::replay_key(&verified, &[], b"key"),
        Err(patch::Error::EmptyWindow)
    );
}

#[test]
fn rechecks_retained_sends_without_reversing_durable_disclosure() {
    let fixture = vectors();
    let baseline = window(&fixture, "baseline");
    let fork = window(&fixture, "fork");
    let data = fixtures();
    let terms = PreparedTerms::new(&data.terms).unwrap();
    let path = directory();
    let mut journal = RecoveryJournal::create(&path, &terms).unwrap();
    assert!(matches!(
        fork.reconcile_send(&baseline, &journal, view::Leg::Short),
        Err(view::Error::MissingSend)
    ));
    journal
        .recover_from_rpc(rpc_observation(SHORT_RPC, data.short.block_hash))
        .unwrap();
    journal.retain_long(super::selection(&data.long)).unwrap();
    let handoff = journal.prepare_handoff().unwrap();
    drop(journal);
    let mut journal = RecoveryJournal::open(&path, &terms).unwrap();
    for leg in [view::Leg::Short, view::Leg::Long] {
        let change = fork.reconcile_send(&baseline, &journal, leg).unwrap();
        assert_eq!(
            change,
            view::SendChange {
                relation: Relation::Fork,
                before: None,
                after: None
            }
        );
    }
    assert_eq!(
        journal.retained_completion().unwrap(),
        Some(data.completion)
    );
    assert_eq!(journal.status().unwrap(), Status::HandoffOutcomeUnknown);
    assert_eq!(journal.prepare_handoff().unwrap(), handoff);
}
