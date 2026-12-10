use base64::{Engine as _, engine::general_purpose::STANDARD};
use ptlc_crypto_core::{
    AdaptorPoint, VerificationKey, musig2_compat::import_legacy, nom_unlock::FixedUnlock,
};
use serde_json::{Value, json};

use super::*;
use crate::{
    LegTerms, PreparedTerms, Selection, ShortObservation, Status, StoredOriginal, Terms,
    rpc::{self, RpcBlock},
    tests::{directory, fixed_hex, fixture},
    view::AccountHeader,
};

mod capture;
mod collection;

#[path = "../../tests/support/fixed_recipient_proxy.rs"]
mod fixed_recipient_proxy;

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn wire(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn rpc_header(value: &Value) -> AccountHeader {
    AccountHeader {
        address: rpc::as_bech32(text(&value["address"]), "z").unwrap(),
        height: value["height"].as_u64().unwrap(),
        hash: fixed_hex(&value["hash"]),
    }
}

fn ack(value: &Value) -> MomentumId {
    MomentumId {
        height: value["height"].as_u64().unwrap(),
        hash: fixed_hex(&value["hash"]),
    }
}

fn rehash(
    value: &mut Value,
    execution: MomentumId,
    previous: AccountHeader,
    children: &[[u8; 32]],
) -> AccountHeader {
    value["momentumAcknowledged"] =
        json!({"height": execution.height, "hash": hex(&execution.hash)});
    value["previousHash"] = Value::from(hex(&previous.hash));
    value["height"] = Value::from(previous.height + 1);
    let rpc = RpcBlock::parse(&wire(value)).unwrap();
    let data = rpc.data().unwrap();
    value["hash"] = Value::from(hex(&rpc.fields(&data, children).unwrap().computed_hash()));
    rpc_header(value)
}

pub(super) struct FixtureLeg {
    create: Vec<u8>,
    create_receive: Vec<u8>,
    unlock: StoredOriginal,
    pub(super) unlock_receive: Value,
}

impl FixtureLeg {
    fn new(row: &Value, create_receive: Vec<u8>, unlock_receive: Value) -> Self {
        Self {
            create: wire(&row["create"]),
            create_receive,
            unlock_receive,
            unlock: StoredOriginal {
                original: STANDARD.decode(text(&row["unlock_original"])).unwrap(),
                original_digest: fixed_hex(&row["unlock_digest"]),
                block_hash: fixed_hex(&row["unlock_hash"]),
            },
        }
    }

    pub(super) fn proof<'a>(&'a self, unlock_receive: &'a [u8]) -> LegEvidence<'a> {
        LegEvidence {
            create: &self.create,
            create_receive: Some(&self.create_receive),
            unlock_receive: Some(unlock_receive),
            recipient_receive: None,
        }
    }

    fn selection(&self) -> Selection<'_> {
        Selection {
            original: &self.unlock.original,
            original_digest: self.unlock.original_digest,
            block_hash: self.unlock.block_hash,
        }
    }
}

pub(super) struct Scenario {
    pub(super) anchor: MomentumId,
    pub(super) windows: [(MomentumId, u64, Vec<AccountHeader>); 4],
    pub(super) funding: funding::Opening,
    pub(super) assets: payout::Opening,
    pub(super) terms: PreparedTerms,
    pub(super) short: FixtureLeg,
    pub(super) long: FixtureLeg,
    expected_long: [u8; 64],
}

pub(super) fn scenario() -> Scenario {
    let vector = fixture(
        include_bytes!("../../fixtures/nom_exchange_v1.json"),
        "c251564d2959bd207cf600e66e235a4a6e4554b4f23049d49c7954519432b750",
    );
    let chain = vector["chain_id"].as_u64().unwrap();
    let short = &vector["short"];
    let long = &vector["long"];
    let deposit = |row: &Value| funding::Deposit {
        funder: fixed_hex(&row["funder"]),
        expires_at: row["expires_at"].as_u64().unwrap(),
    };
    let asset = |row: &Value| {
        let mut amount = [0; 32];
        amount[16..].copy_from_slice(&text(&row["amount"]).parse::<u128>().unwrap().to_be_bytes());
        payout::Asset {
            amount,
            token: fixed_hex(&row["token"]),
        }
    };
    let funding = funding::Opening {
        context_root: [3; 32],
        short: deposit(short),
        long: deposit(long),
        minimum_gap_seconds: 900,
    };
    let assets = payout::Opening {
        context_digest: funding.context_digest(),
        short: asset(short),
        long: asset(long),
    };
    let adaptor = fixed_hex(&vector["adaptor"]);
    let leg = |row: &Value| {
        let entry_id = fixed_hex(&row["entry_id"]);
        let entry_key = fixed_hex(&row["entry_key"]);
        let recipient = fixed_hex(&row["recipient"]);
        let unlock = FixedUnlock::new(chain, entry_id, recipient).unwrap();
        let legacy: [u8; 65] = fixed_hex(&row["presignature"]);
        let pre_signature = import_legacy(
            &legacy,
            &VerificationKey::from_bytes(entry_key).unwrap(),
            &AdaptorPoint::from_bytes(adaptor).unwrap(),
            unlock.message(),
        )
        .unwrap()
        .to_bytes();
        LegTerms {
            entry_id,
            recipient,
            entry_key,
            pre_signature,
        }
    };
    let terms = PreparedTerms::new(&Terms {
        agreement_digest: assets.agreement_digest(),
        chain_id: chain,
        adaptor,
        short: leg(short),
        long: leg(long),
    })
    .unwrap();

    let anchor = ack(&short["create"]["momentumAcknowledged"]);
    assert_eq!(anchor, ack(&long["create"]["momentumAcknowledged"]));
    let m1 = ack(&short["unlock_position"]["acknowledged"]);
    let m2 = ack(&long["unlock_position"]["acknowledged"]);
    let m3 = MomentumId {
        height: m2.height + 1,
        hash: [3; 32],
    };
    let m4 = MomentumId {
        height: m3.height + 1,
        hash: [4; 32],
    };
    let unlock_header = |row: &Value| AccountHeader {
        address: fixed_hex(&row["unlock_position"]["address"]),
        height: row["unlock_position"]["height"].as_u64().unwrap(),
        hash: fixed_hex(&row["unlock_hash"]),
    };

    // The retained VM fixture used synthetic execution positions. Recompute
    // only the unsigned contract blocks at the modeled confirmation positions.
    let mut long_create = long["create_receive"].clone();
    let initial = AccountHeader {
        address: rpc_header(&long_create).address,
        height: 0,
        hash: [0; 32],
    };
    let long_funded = rehash(&mut long_create, m1, initial, &[]);
    let mut short_create = short["create_receive"].clone();
    let short_funded = rehash(&mut short_create, m1, long_funded, &[]);
    let mut short_payout = short["unlock_receive"].clone();
    let short_child = rehash(
        &mut short_payout["descendantBlocks"][0],
        m2,
        short_funded,
        &[],
    );
    let short_paid = rehash(&mut short_payout, m2, short_child, &[short_child.hash]);
    let mut long_payout = long["unlock_receive"].clone();
    let long_child = rehash(&mut long_payout["descendantBlocks"][0], m3, short_paid, &[]);
    let long_paid = rehash(&mut long_payout, m3, long_child, &[long_child.hash]);
    let windows = [
        (
            m1,
            900,
            vec![rpc_header(&long["create"]), rpc_header(&short["create"])],
        ),
        (
            m2,
            910,
            vec![long_funded, short_funded, unlock_header(short)],
        ),
        (m3, 920, vec![short_paid, unlock_header(long)]),
        (m4, 930, vec![long_paid]),
    ];
    Scenario {
        anchor,
        windows,
        funding,
        assets,
        terms,
        short: FixtureLeg::new(short, wire(&short_create), short_payout),
        long: FixtureLeg::new(long, wire(&long_create), long_payout),
        expected_long: fixed_hex(&vector["expected_long_completion"]),
    }
}

impl Scenario {
    pub(super) fn short_method_error(&self) -> (AccountHeader, Vec<u8>) {
        let mut failure = self.short.unlock_receive.clone();
        failure["data"] = Value::from(STANDARD.encode(2u64.to_be_bytes()));
        failure["descendantBlocks"] = json!([]);
        let header = rehash(&mut failure, self.windows[1].0, self.windows[1].2[1], &[]);
        (header, wire(&failure))
    }

    pub(super) fn long_method_error(&self) -> (AccountHeader, Vec<u8>) {
        let mut failure = self.long.unlock_receive.clone();
        failure["data"] = Value::from(STANDARD.encode(2u64.to_be_bytes()));
        failure["descendantBlocks"] = json!([]);
        let header = rehash(&mut failure, self.windows[2].0, self.windows[2].2[0], &[]);
        (header, wire(&failure))
    }

    pub(super) fn journal(&self) -> RecoveryJournal<'_> {
        self.journal_at(&directory())
    }

    pub(super) fn journal_at(&self, path: &std::path::Path) -> RecoveryJournal<'_> {
        let mut journal = RecoveryJournal::create(path, &self.terms).unwrap();
        assert_eq!(
            journal
                .recover(ShortObservation {
                    selection: self.short.selection(),
                    receipt_digest: [8; 32]
                })
                .unwrap(),
            self.expected_long
        );
        journal.retain_long(self.long.selection()).unwrap();
        journal
    }

    fn view(&self) -> View {
        view::fixture_model_window(self.terms.chain_id, self.anchor, &self.windows)
    }

    fn observe(&self, journal: &RecoveryJournal<'_>) -> Result<Observation, Error> {
        observed_exchange(
            journal,
            &self.view(),
            &self.funding,
            &self.assets,
            Some(self.short.proof(&wire(&self.short.unlock_receive))),
            Some(self.long.proof(&wire(&self.long.unlock_receive))),
        )
    }
}

#[test]
fn signed_archive_checks_early_handoff_across_a_long_receive_gap() {
    use std::num::NonZeroU64;

    use ed25519_dalek::{Signer, SigningKey};
    use sha2::Sha256;
    use sha3::{Digest, Sha3_256};

    use super::resolution::{
        self,
        review::{self, CaptureTimingPolicy, EarlyLongWindow},
    };
    use crate::{
        RpcObservation,
        tests::momentum::{id, momentum_at},
        view::{ProducerPin, ProducerPins, Selection as ArchiveSelection},
    };

    let test = scenario();
    // Deterministic keys used only by this synthetic archive and account capture.
    let producer =
        SigningKey::from_bytes(&Sha256::digest(b"synthetic NoM handoff momentum producer").into());
    let submitter =
        SigningKey::from_bytes(&Sha256::digest(b"synthetic NoM handoff proxy submitter").into());
    let public = submitter.verifying_key().to_bytes();
    let mut sender = [0; 20];
    sender[1..].copy_from_slice(&Sha3_256::digest(public)[..19]);
    let short_end = test.funding.short.expires_at;
    let long_end = test.funding.long.expires_at;
    let sign_momentum = |previous, headers: &[AccountHeader], timestamp| {
        let mut row = momentum_at(previous, headers, timestamp);
        let selected = id(&row);
        row["publicKey"] = json!(STANDARD.encode(producer.verifying_key().to_bytes()));
        row["signature"] = json!(STANDARD.encode(producer.sign(&selected.hash).to_bytes()));
        row
    };

    let create = serde_json::from_slice(&test.short.create).unwrap();
    let first = sign_momentum(test.anchor, &[rpc_header(&create)], short_end - 2);
    let mut created = serde_json::from_slice(&test.short.create_receive).unwrap();
    let contract_start = AccountHeader {
        address: rpc_header(&created).address,
        height: 0,
        hash: [0; 32],
    };
    let funded = rehash(&mut created, id(&first), contract_start, &[]);

    // Reuse the public completion from the retained synthetic direct Unlock.
    // Only its outer account authorization and call wrapper change.
    let proxy_data = fixed_recipient_proxy::fixed_recipient_proxy_data(
        &test.short.unlock.original,
        &test.terms.short.entry_id,
        &test.terms.short.recipient,
    );

    let mut proxy = create.clone();
    proxy["address"] =
        json!(bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("z").unwrap(), &sender).unwrap());
    proxy["amount"] = json!("0");
    proxy["tokenStandard"] = created["tokenStandard"].clone();
    proxy["data"] = json!(STANDARD.encode(proxy_data));
    proxy["publicKey"] = json!(STANDARD.encode(public));
    let proxy_header = rehash(
        &mut proxy,
        id(&first),
        AccountHeader {
            address: sender,
            height: 0,
            hash: [0; 32],
        },
        &[],
    );
    proxy["signature"] = json!(STANDARD.encode(submitter.sign(&proxy_header.hash).to_bytes()));
    let proxy_bytes = wire(&proxy);
    let directory = directory();
    let mut journal = RecoveryJournal::create(&directory, &test.terms).unwrap();
    assert_eq!(
        journal
            .recover_from_rpc(RpcObservation {
                block_json: &proxy_bytes,
                capture_digest: Sha256::digest(&proxy_bytes).into(),
                block_hash: proxy_header.hash,
                receipt_digest: [9; 32],
            })
            .unwrap(),
        test.expected_long
    );
    let checkpoint = journal.checkpoint().unwrap();
    drop(journal);
    let reader =
        RecoveryJournal::open_for_review_with_checkpoint(&directory, &test.terms, Some(checkpoint))
            .unwrap();

    let second = sign_momentum(id(&first), &[funded, proxy_header], short_end - 1);
    let mut success = test.short.unlock_receive.clone();
    success["fromBlockHash"] = json!(hex(&proxy_header.hash));
    let child = rehash(
        &mut success["descendantBlocks"][0],
        id(&second),
        funded,
        &[],
    );
    let paid = rehash(&mut success, id(&second), child, &[child.hash]);
    let mut rejected = success.clone();
    rejected["data"] = json!(STANDARD.encode(2u64.to_be_bytes()));
    rejected["descendantBlocks"] = json!([]);
    let rejected_header = rehash(&mut rejected, id(&second), funded, &[]);
    let late_timestamp = long_end + 4;
    let selection = ArchiveSelection {
        source_id: [7; 32],
        chain_id: test.terms.chain_id,
        anchor: test.anchor,
        first_request_id: 17,
    };
    let verify_page = |selected: ArchiveSelection, rows: &[Value]| {
        let end = id(rows.last().unwrap());
        let pins: Vec<_> = rows
            .iter()
            .map(|row| ProducerPin {
                momentum: id(row),
                public_key: producer.verifying_key().to_bytes(),
            })
            .collect();
        let producers = ProducerPins::new(selected, &pins).unwrap();
        let request = wire(
            &json!({"jsonrpc":"2.0", "id":selected.first_request_id, "method":"ledger.getMomentumsByHeight",
            "params":[selected.anchor.height + 1, rows.len()]}),
        );
        let reply = wire(&json!({"jsonrpc":"2.0", "id":selected.first_request_id,
            "result":{"count":end.height, "list":rows}}));
        view::verify_pinned_archive_exchange(selected, end, &request, &reply, &producers).unwrap()
    };
    let earlier_policy = CaptureTimingPolicy {
        reference_time: NonZeroU64::new(short_end - 1).unwrap(),
        maximum_age_seconds: 0,
        long_confirmation_seconds: NonZeroU64::new(5).unwrap(),
    };

    let mut interval = vec![first.clone(), second.clone()];
    for timestamp in (short_end + 9..late_timestamp).step_by(10) {
        interval.push(sign_momentum(id(interval.last().unwrap()), &[], timestamp));
    }
    assert_eq!(interval.len() + 1, 103);
    let (first_page, pending_rows) = interval.split_at(view::MAX_WINDOW as usize);
    let page_tip = first_page.last().unwrap();
    let next = ArchiveSelection {
        anchor: id(page_tip),
        first_request_id: 18,
        ..selection
    };
    let create_receive = wire(&created);

    for (receive, header, execution) in [
        (success, paid, payout::ContractExecution::Success),
        (
            rejected,
            rejected_header,
            payout::ContractExecution::MethodError,
        ),
    ] {
        let last = sign_momentum(id(interval.last().unwrap()), &[header], late_timestamp);
        let end = id(&last);
        assert_eq!(end.height - id(&second).height, 101);
        let mut archive = verify_page(selection, first_page);
        let repeated_timestamp = sign_momentum(
            next.anchor,
            &[header],
            page_tip["timestamp"].as_u64().unwrap(),
        );
        assert!(matches!(
            archive.append_page(verify_page(next, &[repeated_timestamp])),
            Err(view::Error::Parent)
        ));
        let other_source = ArchiveSelection {
            source_id: [8; 32],
            ..next
        };
        let mut later_rows = pending_rows.to_vec();
        later_rows.push(last);
        assert!(matches!(
            archive.append_page(verify_page(other_source, &later_rows)),
            Err(view::Error::SourceMismatch)
        ));
        archive.append_page(verify_page(next, &later_rows)).unwrap();
        let receive_bytes = wire(&receive);
        let evidence = resolution::Evidence {
            unlock: LegEvidence {
                create: &test.short.create,
                create_receive: Some(&create_receive),
                unlock_receive: Some(&receive_bytes),
                recipient_receive: None,
            },
            reclaim: None,
        };
        let early = review::archived_short_handoff(
            &archive,
            id(&second),
            &reader,
            &test.funding,
            &test.assets,
            evidence,
            earlier_policy,
        )
        .unwrap();
        assert!(early.receive.is_none());
        assert_eq!(early.confirmation.unwrap().block_hash, proxy_header.hash);
        assert!(
            matches!(early.timing.window, Some(EarlyLongWindow::Confirmed { short_send_timestamp, long_confirmation, .. })
            if short_send_timestamp == short_end - 1 && long_confirmation.fits())
        );
        let late_policy = CaptureTimingPolicy {
            reference_time: NonZeroU64::new(late_timestamp).unwrap(),
            ..earlier_policy
        };
        let late = review::archived_short_handoff(
            &archive,
            end,
            &reader,
            &test.funding,
            &test.assets,
            evidence,
            late_policy,
        )
        .unwrap();
        assert_eq!(
            late.receive,
            Some(review::ArchivedShortReceive {
                header,
                included_at: end,
                timestamp: late_timestamp,
                execution
            })
        );
        assert_eq!(late.confirmation, early.confirmation);
        let transition = early.receive_after_early_window(&late, &archive).unwrap();
        assert_eq!(transition.confirmation, early.confirmation.unwrap());
        assert_eq!(transition.early_long_window.bound, short_end + 4);
        assert_eq!(transition.early_long_window.expires_at, long_end);
        assert_eq!(transition.receive, late.receive.unwrap());
        assert!(late.receive_after_early_window(&late, &archive).is_none());
        assert!(
            early
                .receive_after_early_window(&late, &verify_page(selection, first_page))
                .is_none()
        );
        let exact_expiry = CaptureTimingPolicy {
            long_confirmation_seconds: NonZeroU64::new(long_end - (short_end - 1)).unwrap(),
            ..earlier_policy
        };
        let no_margin = review::archived_short_handoff(
            &archive,
            id(&second),
            &reader,
            &test.funding,
            &test.assets,
            evidence,
            exact_expiry,
        )
        .unwrap();
        assert!(
            no_margin
                .receive_after_early_window(&late, &archive)
                .is_none()
        );
        match execution {
            payout::ContractExecution::Success => {
                assert!(
                    matches!(late.timing.window, Some(EarlyLongWindow::Confirmed { long_confirmation, .. })
                    if !long_confirmation.fits())
                );
            }
            payout::ContractExecution::MethodError => {
                assert_eq!(
                    late.timing.window,
                    Some(EarlyLongWindow::ShortReceiveRejected)
                );
            }
        }
    }
    let expired_send = sign_momentum(id(&first), &[funded, proxy_header], short_end);
    let expired_tip = id(&expired_send);
    let expired_archive = verify_page(selection, &[first, expired_send]);
    let expired_evidence = resolution::Evidence {
        unlock: LegEvidence {
            create: &test.short.create,
            create_receive: Some(&create_receive),
            unlock_receive: None,
            recipient_receive: None,
        },
        reclaim: None,
    };
    let at_expiry = review::archived_short_handoff(
        &expired_archive,
        expired_tip,
        &reader,
        &test.funding,
        &test.assets,
        expired_evidence,
        CaptureTimingPolicy {
            reference_time: NonZeroU64::new(short_end).unwrap(),
            ..earlier_policy
        },
    )
    .unwrap();
    assert_eq!(at_expiry.confirmation.unwrap().timestamp, short_end);
    assert_eq!(
        at_expiry.timing.window,
        Some(EarlyLongWindow::ShortSendExpired)
    );
    assert_eq!(reader.checkpoint().unwrap(), checkpoint);
    drop(reader);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn long_account_context_checks_exact_predecessor_and_acknowledgment_across_a_fork() {
    use crate::view::{AccountMembership, MembershipChange};

    let test = scenario();
    let journal = test.journal();
    let previous = rpc_header(&serde_json::from_slice(&test.short.create).unwrap());
    assert_eq!(previous.address, test.funding.short.funder);
    assert_ne!(previous.address, test.funding.long.funder);
    let before = test.view();
    let mut fork = test.windows[..2].to_vec();
    fork[0].0.hash = [0x41; 32];
    fork[1].0.hash = [0x42; 32];
    let replacement = fork[0]
        .2
        .iter_mut()
        .find(|header| **header == previous)
        .unwrap();
    replacement.hash = [0x43; 32];
    let after = view::fixture_model_window(test.terms.chain_id, test.anchor, &fork);
    let retained = view::retained_send(&journal, Leg::Long).unwrap();
    let context = after.reconcile_long_context(&before, retained).unwrap();

    assert_eq!(
        context.send,
        MembershipChange {
            relation: Relation::Fork,
            before: AccountMembership::Included {
                momentum: test.windows[2].0
            },
            after: AccountMembership::Unobserved
        }
    );
    assert_eq!(
        context.predecessor,
        Some((
            previous,
            MembershipChange {
                relation: Relation::Fork,
                before: AccountMembership::Included {
                    momentum: test.windows[0].0
                },
                after: AccountMembership::DifferentBlock {
                    momentum: fork[0].0,
                    block_hash: [0x43; 32]
                },
            }
        ))
    );
    assert_eq!(context.acknowledgment, test.windows[1].0);
    assert!(context.acknowledgment_before && !context.acknowledgment_after);
}

#[test]
fn retained_short_admission_survives_view_loss_and_replacement() {
    use crate::{JournalEvidence, State, view::AccountMembership};
    use resolution::review::{ShortAdmissionKind, compare_short_admission};

    let test = scenario();
    let journal = test.journal();
    let checked = journal.evidence();
    let initial_checkpoint = journal.log.checkpoints().unwrap()[0];
    let initial = State::replay(
        journal.log.records_at(&initial_checkpoint).unwrap(),
        &journal.recovery,
    )
    .unwrap();
    let earlier = JournalEvidence {
        state: &initial,
        ..checked
    };
    let before = test.view();
    let shorter = view::fixture_model_window(test.terms.chain_id, test.anchor, &test.windows[..1]);
    assert!(
        compare_short_admission(earlier, earlier, &before, &shorter)
            .unwrap()
            .is_none()
    );
    let lost = compare_short_admission(earlier, checked, &before, &shorter)
        .unwrap()
        .unwrap();
    assert_eq!(lost.recorded_receipt, [8; 32]);
    assert_eq!(lost.kind, ShortAdmissionKind::Original);
    assert!(!lost.previously_admitted);
    assert_eq!(
        lost.previous_placement,
        AccountMembership::Included {
            momentum: test.windows[1].0
        }
    );
    assert_eq!(lost.current_placement, AccountMembership::Unobserved);
    assert_eq!(lost.acknowledgment, test.windows[0].0);
    assert!(lost.acknowledgment_in_previous && lost.acknowledgment_in_current);

    let mut fork = test.windows[..2].to_vec();
    fork[0].0.hash = [41; 32];
    fork[1].0.hash = [42; 32];
    let replacement = fork[1]
        .2
        .iter_mut()
        .find(|header| header.hash == lost.block_hash)
        .unwrap();
    replacement.hash = [43; 32];
    let after = view::fixture_model_window(test.terms.chain_id, test.anchor, &fork);
    let replaced = compare_short_admission(checked, checked, &before, &after)
        .unwrap()
        .unwrap();
    assert!(replaced.previously_admitted);
    assert_eq!(
        replaced.current_placement,
        AccountMembership::DifferentBlock {
            momentum: fork[1].0,
            block_hash: [43; 32]
        }
    );
    assert!(replaced.acknowledgment_in_previous && !replaced.acknowledgment_in_current);
    assert_eq!(replaced.recorded_receipt, lost.recorded_receipt);
    assert_eq!(replaced.block_hash, lost.block_hash);
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
}

#[test]
fn funding_sequence_uses_the_signed_short_create_and_loses_an_unobserved_long_receive() {
    use resolution::{Evidence, FundingSequence, FundingSequenceRelation};

    fn evidence(leg: &FixtureLeg) -> Evidence<'_> {
        Evidence {
            unlock: LegEvidence {
                create: &leg.create,
                create_receive: Some(&leg.create_receive),
                unlock_receive: None,
                recipient_receive: None,
            },
            reclaim: None,
        }
    }

    let test = scenario();
    let journal = RecoveryJournal::create(&directory(), &test.terms).unwrap();
    let short = evidence(&test.short);
    let long = evidence(&test.long);
    let check = |rows| {
        let selected = view::fixture_model_window(test.terms.chain_id, test.anchor, rows);
        resolution::observe(
            &journal,
            &selected,
            &test.funding,
            &test.assets,
            Some(short),
            Some(long),
        )
        .unwrap()
        .funding_sequence
    };
    assert_eq!(
        check(&test.windows[..2]),
        Some(FundingSequence {
            short_acknowledgment: test.anchor,
            long_receive_included_at: test.windows[1].0,
            relation: FundingSequenceRelation::EarlierAcknowledgment,
        })
    );
    assert_eq!(check(&test.windows[..1]), None);
}

#[test]
fn relates_both_account_signed_legs_to_contract_payouts_in_one_model_view() {
    let test = scenario();
    let journal = test.journal();
    let observed = test.observe(&journal).unwrap();
    assert_eq!(observed.tip, test.windows[3].0);
    for (result, index) in [(observed.short.unwrap(), 1), (observed.long.unwrap(), 2)] {
        assert!(matches!(
            result.funding,
            funding::Observation::AcceptedInView { .. }
        ));
        assert!(
            matches!(result.unlock, Progress::Payout { unlock_included_at: Some(unlock),
            observation: payout::Observation::PayoutInView(paid), .. }
            if unlock == test.windows[index].0 && paid.included_at == test.windows[index + 1].0)
        );
    }
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
}

#[test]
fn funding_omitted_by_a_view_prevents_linked_observation_for_that_leg() {
    let mut test = scenario();
    test.windows[1].2.remove(1);
    let journal = test.journal();
    let observed = test.observe(&journal).unwrap();
    assert!(matches!(
        observed.short.unwrap(),
        LegObservation {
            funding: funding::Observation::ReceiveOutsideView { .. },
            unlock: Progress::AwaitingFundingAcceptance
        }
    ));
    assert!(matches!(
        observed.long.unwrap().unlock,
        Progress::Payout {
            observation: payout::Observation::PayoutInView(_),
            ..
        }
    ));
    assert_eq!(
        journal.retained_completion().unwrap(),
        Some(test.expected_long)
    );
}

#[test]
fn refuses_success_when_funding_confirmation_is_after_the_unlock_context() {
    let mut test = scenario();
    let funding = test.windows[1].2.remove(1);
    test.windows[2].2.push(funding);
    assert!(matches!(
        test.observe(&test.journal()),
        Err(Error {
            leg: Leg::Short,
            cause: LegError::FundingAfterUnlock
        })
    ));
}

#[test]
fn refuses_success_at_expiry_but_reports_an_observed_method_error() {
    let mut test = scenario();
    for (index, frame) in test.windows[1..].iter_mut().enumerate() {
        frame.1 = 1000 + index as u64;
    }
    assert!(matches!(
        test.observe(&test.journal()),
        Err(Error {
            leg: Leg::Short,
            cause: LegError::UnlockExpired
        })
    ));
    let (rejection, failure) = test.short_method_error();
    test.windows[2].2[0] = rejection;
    let journal = test.journal();
    let observed = observed_exchange(
        &journal,
        &test.view(),
        &test.funding,
        &test.assets,
        Some(test.short.proof(&failure)),
        None,
    )
    .unwrap();
    assert!(matches!(
        observed.short.unwrap().unlock,
        Progress::Payout {
            observation: payout::Observation::MethodErrorInView { .. },
            ..
        }
    ));
}

#[test]
fn refuses_a_direct_successor_with_a_different_predecessor() {
    let mut test = scenario();
    let mut parent = test.short.unlock_receive.clone();
    let previous = AccountHeader {
        hash: [7; 32],
        ..test.windows[1].2[1]
    };
    let child = rehash(
        &mut parent["descendantBlocks"][0],
        test.windows[1].0,
        previous,
        &[],
    );
    test.windows[2].2[0] = rehash(&mut parent, test.windows[1].0, child, &[child.hash]);
    test.short.unlock_receive = parent;
    assert!(matches!(
        test.observe(&test.journal()),
        Err(Error {
            leg: Leg::Short,
            cause: LegError::ContractOrder
        })
    ));
}

#[test]
fn refuses_another_block_at_the_committed_child_position() {
    let mut test = scenario();
    let child = rpc_header(&test.short.unlock_receive["descendantBlocks"][0]);
    test.windows[2].2.push(AccountHeader {
        hash: [6; 32],
        ..child
    });
    assert!(matches!(
        test.observe(&test.journal()),
        Err(Error {
            leg: Leg::Short,
            cause: LegError::Payout(payout::Error::Confirmation)
        })
    ));
}

#[test]
fn reclaim_waits_for_funding_and_refuses_a_signed_create_as_the_reclaim_send() {
    use crate::reclaim;
    use sha2::{Digest, Sha256};

    let test = scenario();
    let raw = &test.short.create;
    let verify = |create_receive, send| {
        reclaim::observed_reclaim(
            &test.terms,
            &test.view(),
            Leg::Short,
            &test.funding,
            &test.assets,
            reclaim::Evidence {
                create: raw,
                create_receive,
                send,
                contract_receive: None,
                funder_receive: None,
            },
        )
    };
    assert_eq!(
        verify(None, None).unwrap().reclaim,
        reclaim::Progress::AwaitingFundingAcceptance
    );
    let create_receive = Some(test.short.create_receive.as_slice());
    assert_eq!(
        verify(create_receive, None).unwrap().reclaim,
        reclaim::Progress::AwaitingReclaimSend
    );
    let wrong = reclaim::Send {
        block_json: raw,
        capture_digest: Sha256::digest(raw).into(),
        block_hash: rpc_header(&serde_json::from_slice(raw).unwrap()).hash,
    };
    assert!(matches!(
        verify(create_receive, Some(wrong)),
        Err(reclaim::Error::SendFields)
    ));
}

#[test]
fn combined_resolution_keeps_verified_claims_separate_from_account_credit() {
    use super::resolution::{self, Evidence, Resolution};

    let test = scenario();
    let journal = test.journal();
    let view = test.view();
    let short_receive = wire(&test.short.unlock_receive);
    let long_receive = wire(&test.long.unlock_receive);
    let short = Evidence {
        unlock: test.short.proof(&short_receive),
        reclaim: None,
    };
    let long = Evidence {
        unlock: test.long.proof(&long_receive),
        reclaim: None,
    };
    let state = resolution::observe(
        &journal,
        &view,
        &test.funding,
        &test.assets,
        Some(short),
        Some(long),
    )
    .unwrap();
    assert_eq!(state.tip, test.windows[3].0);
    for (leg, index) in [(state.short.unwrap(), 2), (state.long.unwrap(), 3)] {
        assert!(matches!(leg.resolution, Resolution::Claimed(transfer)
            if transfer.payout.included_at == test.windows[index].0 && transfer.credit.is_none()));
    }
    let shorter = view::fixture_model_window(test.terms.chain_id, test.anchor, &test.windows[..3]);
    let result = resolution::observe(
        &journal,
        &shorter,
        &test.funding,
        &test.assets,
        Some(short),
        Some(long),
    )
    .unwrap();
    assert_eq!(
        result.short.unwrap().resolution,
        state.short.unwrap().resolution
    );
    assert_eq!(result.long.unwrap().resolution, Resolution::Unresolved);
    assert_eq!(
        journal.retained_completion().unwrap(),
        Some(test.expected_long)
    );
}

fn unsigned_reclaim_for_short(test: &Scenario) -> Value {
    let mut candidate: Value = serde_json::from_slice(&test.short.create).unwrap();
    let create = rpc_header(&candidate);
    let mut data = vec![0x7e, 0x00, 0x3c, 0x8d];
    data.extend(test.terms.short.entry_id);
    candidate["data"] = Value::from(STANDARD.encode(data));
    candidate["amount"] = Value::from("0");
    candidate["publicKey"] = Value::Null;
    candidate["signature"] = Value::Null;
    rehash(&mut candidate, test.windows[1].0, create, &[]);
    candidate
}

#[test]
fn combined_resolution_rejects_an_unsigned_reclaim_even_with_a_verified_claim() {
    use sha2::{Digest, Sha256};

    let test = scenario();
    let journal = test.journal();
    let candidate = unsigned_reclaim_for_short(&test);
    let header = rpc_header(&candidate);
    let body = wire(&candidate);
    let refund = crate::reclaim::Attempt {
        send: Some(crate::reclaim::Send {
            block_json: &body,
            capture_digest: Sha256::digest(&body).into(),
            block_hash: header.hash,
        }),
        contract_receive: None,
        funder_receive: None,
    };
    let unlock_receive = wire(&test.short.unlock_receive);
    let proof = resolution::Evidence {
        unlock: test.short.proof(&unlock_receive),
        reclaim: Some(refund),
    };
    assert!(matches!(
        resolution::observe(
            &journal,
            &test.view(),
            &test.funding,
            &test.assets,
            Some(proof),
            None
        ),
        Err(resolution::Error {
            leg: Leg::Short,
            cause: resolution::Cause::Reclaim(crate::reclaim::Error::Authorization)
        })
    ));
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
}

#[test]
fn combined_resolution_rechecks_the_retained_baseline_after_restart() {
    use crate::view_history::tests::{FIRST_ID, pin, transcript, vectors};

    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let directory = directory();
    let mut history = ViewHistory::create(&directory, pin).unwrap();
    let longer = history
        .append(FIRST_ID, &transcript(&data, "signed_extension"))
        .unwrap();
    let shorter = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    drop(history);
    let history = ViewHistory::open(&directory, pin, Some(shorter.digest)).unwrap();
    let unlock_receive = wire(&test.short.unlock_receive);
    let proof = resolution::Evidence {
        unlock: test.short.proof(&unlock_receive),
        reclaim: None,
    };
    let replay = resolution::reconcile(
        &journal,
        &history,
        &longer.digest,
        &test.funding,
        &test.assets,
        Some(proof),
        None,
    )
    .unwrap();
    assert_eq!(
        (replay.baseline, replay.head, replay.relation),
        (longer, shorter, Relation::ShorterPrefix)
    );
    assert_eq!(
        replay.previous.short.unwrap().resolution,
        resolution::Resolution::Unresolved
    );
    assert_eq!(
        replay.current.short.unwrap().resolution,
        resolution::Resolution::Unresolved
    );
    assert!(matches!(
        resolution::reconcile(
            &journal,
            &history,
            &longer.snapshot,
            &test.funding,
            &test.assets,
            Some(proof),
            None
        ),
        Err(resolution::ReplayError::History(
            crate::view_history::Error::MissingCheckpoint
        ))
    ));
}

fn compare(
    test: &Scenario,
    before: &View,
    after: &View,
    journal: &RecoveryJournal<'_>,
) -> Result<Transition, ReconcileError> {
    observe_transition(
        journal,
        before,
        after,
        &test.funding,
        &test.assets,
        Some(test.short.proof(&wire(&test.short.unlock_receive))),
        Some(test.long.proof(&wire(&test.long.unlock_receive))),
    )
}

#[test]
fn a_shorter_view_loses_only_the_later_payout_and_retains_the_witness() {
    let test = scenario();
    let journal = test.journal();
    let before = test.view();
    let after = view::fixture_model_window(test.terms.chain_id, test.anchor, &test.windows[..3]);
    let transition = compare(&test, &before, &after, &journal).unwrap();
    assert_eq!(transition.relation, Relation::ShorterPrefix);
    assert_eq!(
        transition.leg_changes(Leg::Short).unwrap().linked_payout,
        ConfirmationChange::Retained(test.windows[2].0)
    );
    assert_eq!(
        transition.leg_changes(Leg::Long).unwrap(),
        LegChanges {
            funding_acceptance: ConfirmationChange::Retained(test.windows[1].0),
            linked_unlock: ConfirmationChange::Retained(test.windows[2].0),
            linked_payout: ConfirmationChange::Lost(test.windows[3].0),
            linked_recipient: ConfirmationChange::Unobserved,
        }
    );
    assert_eq!(
        journal.retained_completion().unwrap(),
        Some(test.expected_long)
    );
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
}

#[test]
fn a_fork_moves_funding_and_unlock_positions_without_promoting_the_old_payout() {
    let test = scenario();
    let journal = test.journal();
    let before = test.view();
    let mut fork = test.windows.clone();
    let short_unlock = fork[1].2.pop().unwrap();
    let old_payout = fork[2].2[0];
    fork[1].0.hash = [21; 32];
    fork[2].0.hash = [22; 32];
    fork[2].2 = vec![short_unlock];
    fork[3].0.hash = [23; 32];
    fork[3].2.clear();
    let after = view::fixture_model_window(test.terms.chain_id, test.anchor, &fork);
    let transition = compare(&test, &before, &after, &journal).unwrap();
    assert_eq!(transition.relation, Relation::Fork);
    assert_eq!(
        transition.leg_changes(Leg::Short).unwrap(),
        LegChanges {
            funding_acceptance: ConfirmationChange::Moved {
                from: test.windows[1].0,
                to: fork[1].0
            },
            linked_unlock: ConfirmationChange::Moved {
                from: test.windows[1].0,
                to: fork[2].0
            },
            linked_payout: ConfirmationChange::Lost(test.windows[2].0),
            linked_recipient: ConfirmationChange::Unobserved,
        }
    );

    // Including the old receive while claiming a new execution context is contradictory.
    fork[3].2.push(old_payout);
    let contradictory = view::fixture_model_window(test.terms.chain_id, test.anchor, &fork);
    assert!(matches!(
        compare(&test, &before, &contradictory, &journal),
        Err(ReconcileError::Current(Error {
            leg: Leg::Short,
            cause: LegError::Payout(payout::Error::Confirmation),
        }))
    ));
}

#[test]
fn a_reconfirmed_create_leaves_its_displaced_receives_outside_the_view() {
    let test = scenario();
    let journal = test.journal();
    let mut fork = test.windows.clone();
    fork[0].0.hash = [31; 32];
    fork[1].0.hash = [32; 32];
    fork[1].2.clear();
    let after = view::fixture_model_window(test.terms.chain_id, test.anchor, &fork[..2]);
    let transition = compare(&test, &test.view(), &after, &journal).unwrap();
    for leg in [Leg::Short, Leg::Long] {
        assert_eq!(
            transition.leg_changes(leg).unwrap().funding_acceptance,
            ConfirmationChange::Lost(test.windows[1].0)
        );
    }
    assert!(
        matches!(transition.current.short.unwrap().funding, funding::Observation::ReceiveOutsideView { send_included_at, .. }
        if send_included_at == fork[0].0)
    );
}

#[test]
fn public_reconciliation_uses_recorded_signed_checkpoints_after_reopen() {
    use crate::view_history::tests::{FIRST_ID, pin, transcript, vectors};

    let test = scenario();
    let journal = test.journal();
    let data = vectors();
    let pin = pin(&data, "signed_anchor");
    let path = directory();
    let mut history = ViewHistory::create(&path, pin).unwrap();
    let first = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    let extension = history
        .append(FIRST_ID, &transcript(&data, "signed_extension"))
        .unwrap();
    let head = history
        .append(FIRST_ID, &transcript(&data, "signed_first"))
        .unwrap();
    drop(history);
    let history = ViewHistory::open(&path, pin, Some(head.digest)).unwrap();
    let check = |digest| {
        reconcile_exchange(
            &journal,
            &history,
            digest,
            &test.funding,
            &test.assets,
            Some(test.short.proof(&wire(&test.short.unlock_receive))),
            None,
        )
    };
    let replay = check(&extension.digest).unwrap();
    assert_eq!(replay.previous, extension);
    assert_eq!(replay.head, head);
    assert_eq!(replay.transition.relation, Relation::ShorterPrefix);
    assert_eq!(
        check(&first.digest).unwrap().transition.relation,
        Relation::Same
    );
    assert!(matches!(
        check(&first.snapshot),
        Err(ReconcileError::History(
            view_history::Error::MissingCheckpoint
        ))
    ));
    assert!(matches!(
        replay.transition.current.short.unwrap().funding,
        funding::Observation::SendOutsideView(_)
    ));
    assert_eq!(journal.status().unwrap(), Status::LongOriginalRetained);
}
