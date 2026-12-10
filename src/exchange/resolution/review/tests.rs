use super::*;
use crate::{
    exchange::{LegObservation, Progress, resolution::Transfer},
    view::{AccountHeader, fixture_model_window},
};

fn momentum(height: u8) -> MomentumId {
    MomentumId {
        height: u64::from(height),
        hash: [height; 32],
    }
}

fn header(height: u8) -> AccountHeader {
    AccountHeader {
        height: u64::from(height),
        hash: [height; 32],
        address: [3; 20],
    }
}

#[test]
fn the_payout_and_credit_have_independent_successor_depths() {
    let view = fixture_model_window(
        69,
        momentum(20),
        &[
            (momentum(21), 101, vec![]),
            (momentum(22), 102, vec![]),
            (momentum(23), 103, vec![]),
        ],
    );
    let payout = payout::ConfirmedPayout {
        parent: header(5),
        child: header(4),
        included_at: momentum(21),
    };
    let sampled = LegResolution {
        unlock: LegObservation {
            funding: funding::Observation::AwaitingReceive {
                send_included_at: momentum(21),
            },
            unlock: Progress::AwaitingFundingAcceptance,
        },
        reclaim: None,
        resolution: Resolution::Claimed(Transfer {
            payout,
            credit: Some((header(9), momentum(22))),
        }),
    };
    let depths = leg_depth(&view, sampled, 2).unwrap();
    assert_eq!(
        depths.payout,
        Depth::Reached {
            included_at: momentum(21),
            successors: 2
        }
    );
    assert_eq!(
        depths.credit,
        Depth::Below {
            included_at: momentum(22),
            successors: 1
        }
    );
    let head = depth(&view, Some(momentum(23)), 0).unwrap();
    assert_eq!(
        head,
        Depth::Reached {
            included_at: momentum(23),
            successors: 0
        }
    );

    let fork = MomentumId {
        hash: [99; 32],
        ..momentum(22)
    };
    let replacement = AccountHeader {
        hash: [98; 32],
        ..header(9)
    };
    let later = fixture_model_window(
        69,
        momentum(20),
        &[
            (momentum(21), 101, vec![payout.parent, payout.child]),
            (fork, 103, vec![replacement]),
        ],
    );
    let placement = prior_transfer_placement(Some(sampled), &later)
        .unwrap()
        .unwrap();
    assert_eq!(
        placement.payout_parent,
        AccountMembership::Included {
            momentum: momentum(21)
        }
    );
    assert_eq!(
        placement.payout_child,
        AccountMembership::Included {
            momentum: momentum(21)
        }
    );
    assert_eq!(
        placement.credit,
        Some(AccountMembership::DifferentBlock {
            momentum: fork,
            block_hash: replacement.hash
        })
    );
    let shortened = fixture_model_window(
        69,
        momentum(20),
        &[(momentum(21), 101, vec![payout.parent, payout.child])],
    );
    let placement = prior_transfer_placement(Some(sampled), &shortened)
        .unwrap()
        .unwrap();
    assert_eq!(placement.credit, Some(AccountMembership::Unobserved));
}

#[test]
fn previous_unlock_receive_placement_handles_payout_and_method_error() {
    let prior_parent = header(5);
    let payout = payout::ConfirmedPayout {
        parent: prior_parent,
        child: header(4),
        included_at: momentum(22),
    };
    let sample = |observation| LegResolution {
        unlock: LegObservation {
            funding: funding::Observation::AwaitingReceive {
                send_included_at: momentum(21),
            },
            unlock: Progress::Payout {
                unlock_hash: [93; 32],
                unlock_included_at: Some(momentum(21)),
                observation,
            },
        },
        reclaim: None,
        resolution: Resolution::Unresolved,
    };
    let paid = sample(payout::Observation::PayoutInView(payout));
    let rejected = sample(payout::Observation::MethodErrorInView {
        parent: prior_parent,
        included_at: momentum(22),
    });
    let pending = sample(payout::Observation::AwaitingContractReceive);
    let included = fixture_model_window(
        69,
        momentum(20),
        &[
            (momentum(21), 101, vec![]),
            (momentum(22), 102, vec![prior_parent]),
        ],
    );
    let shortened = fixture_model_window(69, momentum(20), &[(momentum(21), 101, vec![])]);
    let fork = MomentumId {
        hash: [99; 32],
        ..momentum(22)
    };
    let replacement = AccountHeader {
        hash: [98; 32],
        ..prior_parent
    };
    let replaced = fixture_model_window(
        69,
        momentum(20),
        &[(momentum(21), 101, vec![]), (fork, 102, vec![replacement])],
    );
    for previous in [paid, rejected] {
        assert_eq!(
            previous.unlock_receive_placement(&included).unwrap(),
            Some((
                prior_parent,
                AccountMembership::Included {
                    momentum: momentum(22)
                }
            ))
        );
        assert_eq!(
            previous.unlock_receive_placement(&shortened).unwrap(),
            Some((prior_parent, AccountMembership::Unobserved))
        );
        assert_eq!(
            previous.unlock_receive_placement(&replaced).unwrap(),
            Some((
                prior_parent,
                AccountMembership::DifferentBlock {
                    momentum: fork,
                    block_hash: replacement.hash
                }
            ))
        );
    }
    assert_eq!(pending.unlock_receive_placement(&included).unwrap(), None);
}

#[test]
fn retained_long_outcome_is_projected_across_repeated_receive_omissions() {
    use crate::{HandoffSelection, exchange::tests::scenario};

    let test = scenario();
    let mut journal = test.journal();
    let send = test.windows[2].2[1];
    let original_digest = journal.state.long.as_ref().unwrap().original_digest;
    let reviewed_checkpoint = journal.checkpoint().unwrap();
    journal
        .prepare_selected_handoff(HandoffSelection {
            reviewed_checkpoint,
            original_digest,
            block_hash: send.hash,
            review_receipt_digest: [7; 32],
        })
        .unwrap();
    let tail = journal.checkpoint().unwrap();
    let model = |rows: &[_]| fixture_model_window(test.terms.chain_id, test.anchor, rows);
    let observe = |view: &View, receive| {
        let long = Evidence {
            unlock: crate::exchange::LegEvidence {
                unlock_receive: receive,
                ..test.long.proof(&[])
            },
            reclaim: None,
        };
        super::super::observe(
            &journal,
            view,
            &test.funding,
            &test.assets,
            None,
            Some(long),
        )
        .unwrap()
    };
    let retained = |view: &View, receive| RetainedResolution {
        digest: [8; 32],
        capture_journal_checkpoint: Some(tail),
        checkpoint: Checkpoint {
            digest: [9; 32],
            snapshot: [10; 32],
            tip: view.tip(),
            relation_to_previous: None,
        },
        observation: observe(view, receive),
    };
    let full = model(&test.windows);
    let shortened = model(&test.windows[..3]);
    for view in [&full, &shortened] {
        assert!(matches!(
            observe(view, None).long.unwrap().unlock.unlock,
            Progress::Payout {
                observation: payout::Observation::AwaitingContractReceive,
                ..
            }
        ));
    }
    let payout_bytes = serde_json::to_vec(&test.long.unlock_receive).unwrap();
    let payout = retained_handoff_outcome(
        retained(&full, Some(&payout_bytes)),
        send,
        &full,
        &shortened,
    )
    .unwrap();
    assert_eq!(payout.send_included_at, test.windows[2].0);
    assert_eq!(payout.previous.send, payout.current.send);
    assert_eq!(
        payout.previous.contract_receive,
        AccountMembership::Included {
            momentum: test.windows[3].0
        }
    );
    assert_eq!(
        payout.current.contract_receive,
        AccountMembership::Unobserved
    );
    assert_eq!(
        payout.current.payout_child,
        Some(AccountMembership::Unobserved)
    );
    assert_eq!(
        payout
            .reconcile(payout.previous, observe(&full, None).long)
            .unwrap()
            .relation,
        HandoffOutcomeRelation::RetainedContextOnly
    );
    assert_eq!(
        payout
            .reconcile(payout.current, observe(&shortened, None).long)
            .unwrap()
            .relation,
        HandoffOutcomeRelation::NotEstablished
    );
    assert_eq!(
        payout
            .reconcile(payout.previous, observe(&full, Some(&payout_bytes)).long)
            .unwrap()
            .relation,
        HandoffOutcomeRelation::SameUnlockOutcome
    );

    let (failure, failure_bytes) = test.long_method_error();
    let mut rows = test.windows.clone();
    rows[3].2 = vec![failure];
    let failed = model(&rows);
    let mut fork = rows.clone();
    fork[3].0.hash = [96; 32];
    fork[3].2[0].hash = [97; 32];
    let replaced = model(&fork);
    let outcome = retained_handoff_outcome(
        retained(&failed, Some(&failure_bytes)),
        send,
        &failed,
        &replaced,
    )
    .unwrap();
    assert_eq!(
        outcome.previous.contract_receive,
        AccountMembership::Included {
            momentum: rows[3].0
        }
    );
    assert_eq!(
        outcome.current.contract_receive,
        AccountMembership::DifferentBlock {
            momentum: fork[3].0,
            block_hash: [97; 32]
        }
    );
    assert_eq!(outcome.previous.payout_child, None);
    let old_payout =
        retained_handoff_outcome(retained(&full, Some(&payout_bytes)), send, &full, &failed)
            .unwrap();
    let fresh_failure = observe(&failed, Some(&failure_bytes)).long;
    assert_eq!(
        old_payout
            .reconcile(old_payout.current, fresh_failure)
            .unwrap()
            .relation,
        HandoffOutcomeRelation::CapturedOutcomeOnly
    );
    assert_eq!(
        outcome
            .reconcile(outcome.previous, fresh_failure)
            .unwrap()
            .relation,
        HandoffOutcomeRelation::SameUnlockOutcome
    );
    assert!(matches!(
        retained_handoff_outcome(retained(&full, None), send, &full, &shortened),
        Err(Error::RetainedHandoffOutcome)
    ));
    let different = AccountHeader {
        hash: [98; 32],
        ..send
    };
    assert!(matches!(
        retained_handoff_outcome(
            retained(&full, Some(&payout_bytes)),
            different,
            &full,
            &shortened
        ),
        Err(Error::RetainedHandoffOutcome)
    ));
    assert_eq!(journal.checkpoint().unwrap(), tail);
}

#[test]
fn retained_handoff_reconciliation_checks_execution_context_and_conflicting_reclaim() {
    let send_at = momentum(21);
    let receive_at = momentum(22);
    let receive = header(5);
    let child = header(4);
    let block = AccountHeader {
        address: [4; 20],
        ..header(6)
    };
    let paid = payout::ConfirmedPayout {
        parent: receive,
        child,
        included_at: receive_at,
    };
    let transfer = Transfer {
        payout: paid,
        credit: None,
    };
    let leg = |outcome, resolution| LegResolution {
        unlock: LegObservation {
            funding: funding::Observation::AwaitingReceive {
                send_included_at: send_at,
            },
            unlock: Progress::Payout {
                unlock_hash: block.hash,
                unlock_included_at: Some(send_at),
                observation: outcome,
            },
        },
        reclaim: None,
        resolution,
    };
    let prior = leg(
        payout::Observation::PayoutInView(paid),
        Resolution::Claimed(transfer),
    );
    let view = fixture_model_window(
        69,
        momentum(20),
        &[
            (send_at, 101, vec![block]),
            (receive_at, 102, vec![receive]),
        ],
    );
    let retained = RetainedResolution {
        digest: [9; 32],
        capture_journal_checkpoint: Some([10; 32]),
        checkpoint: Checkpoint {
            digest: [11; 32],
            snapshot: [12; 32],
            tip: receive_at,
            relation_to_previous: None,
        },
        observation: super::super::Observation {
            tip: receive_at,
            short: None,
            long: Some(prior),
            funding_sequence: None,
        },
    };
    let outcome = retained_handoff_outcome(retained, block, &view, &view).unwrap();
    let placed = outcome.current;
    assert_eq!(placed.payout_child, Some(AccountMembership::Unobserved));
    let reappeared_at = momentum(23);
    let reappeared = payout::ConfirmedPayout {
        included_at: reappeared_at,
        ..paid
    };
    let credited = leg(
        payout::Observation::RecipientInView {
            payout: reappeared,
            receipt: header(12),
            included_at: momentum(24),
        },
        Resolution::Claimed(Transfer {
            payout: reappeared,
            credit: Some((header(12), momentum(24))),
        }),
    );
    let reappeared_placement = HandoffOutcomePlacement {
        contract_receive: AccountMembership::Included {
            momentum: reappeared_at,
        },
        ..placed
    };
    assert_eq!(
        outcome
            .reconcile(reappeared_placement, Some(credited))
            .unwrap()
            .relation,
        HandoffOutcomeRelation::SameUnlockOutcome
    );
    assert!(matches!(
        outcome.reconcile(placed, Some(credited)),
        Err(Error::RetainedHandoffOutcome)
    ));
    let alternative = leg(
        payout::Observation::MethodErrorInView {
            parent: header(7),
            included_at: receive_at,
        },
        Resolution::Unresolved,
    );
    assert_eq!(
        outcome
            .reconcile(placed, Some(alternative))
            .unwrap()
            .relation,
        HandoffOutcomeRelation::ConflictingOutcomes
    );
    let refund = payout::ConfirmedPayout {
        parent: header(9),
        child: header(8),
        included_at: momentum(25),
    };
    let reclaim = LegResolution {
        reclaim: Some(crate::reclaim::Progress::InView {
            send_included_at: momentum(24),
            refund: payout::Observation::PayoutInView(refund),
        }),
        ..leg(
            payout::Observation::AwaitingContractReceive,
            Resolution::Reclaimed(Transfer {
                payout: refund,
                credit: None,
            }),
        )
    };
    let conflict = outcome.reconcile(placed, Some(reclaim)).unwrap();
    assert_eq!(
        conflict.relation,
        HandoffOutcomeRelation::ConflictingOutcomes
    );
    assert!(
        conflict.retained_context_supported
            && conflict.captured_reclaim
            && !conflict.captured_unlock_outcome
    );

    let wrong_child = HandoffOutcomePlacement {
        payout_child: Some(AccountMembership::DifferentBlock {
            momentum: receive_at,
            block_hash: [88; 32],
        }),
        ..placed
    };
    let misplaced_child = HandoffOutcomePlacement {
        payout_child: Some(AccountMembership::Included {
            momentum: momentum(23),
        }),
        ..placed
    };
    let same_height_fork = HandoffOutcomePlacement {
        send: AccountMembership::Included {
            momentum: MomentumId {
                hash: [89; 32],
                ..send_at
            },
        },
        ..placed
    };
    let premature = HandoffOutcomePlacement {
        contract_receive: AccountMembership::Included { momentum: send_at },
        ..placed
    };
    for placement in [wrong_child, misplaced_child, same_height_fork, premature] {
        assert_eq!(
            outcome.reconcile(placement, None).unwrap().relation,
            HandoffOutcomeRelation::NotEstablished
        );
    }
    assert!(matches!(
        outcome.reconcile(same_height_fork, Some(prior)),
        Err(Error::RetainedHandoffOutcome)
    ));
}

#[test]
fn depth_refuses_an_equal_height_momentum_from_another_branch() {
    let view = fixture_model_window(69, momentum(20), &[(momentum(21), 101, vec![])]);
    let alternative = MomentumId {
        hash: [4; 32],
        ..momentum(21)
    };
    assert!(
        matches!(depth(&view, Some(alternative), 0), Err(Error::ConfirmationOutsideView(id)) if id == alternative)
    );
    assert_eq!(depth(&view, None, 0).unwrap(), Depth::Unobserved);
}

fn short_resolution(resolution: Resolution) -> LegResolution {
    LegResolution {
        unlock: LegObservation {
            funding: funding::Observation::AwaitingReceive {
                send_included_at: momentum(21),
            },
            unlock: Progress::AwaitingFundingAcceptance,
        },
        reclaim: None,
        resolution,
    }
}

fn short_transfer(included_at: MomentumId) -> Transfer {
    Transfer {
        payout: payout::ConfirmedPayout {
            parent: header(5),
            child: header(4),
            included_at,
        },
        credit: None,
    }
}

#[test]
fn post_claim_confirmation_uses_checked_reference_time_and_a_strict_expiry() {
    let view = fixture_model_window(
        69,
        momentum(20),
        &[(momentum(21), 101, vec![]), (momentum(22), 103, vec![])],
    );
    let observed = short_resolution(Resolution::Claimed(short_transfer(momentum(21))));
    let claim = short_claim(&view, Some(observed), 104, 110)
        .unwrap()
        .unwrap();
    let within = claim.assess(NonZeroU64::new(5).unwrap()).unwrap();
    assert_eq!(within.short_receive_hash, header(5).hash);
    assert_eq!(within.short_included_at, momentum(21));
    assert_eq!(within.short_timestamp, 101);
    assert_eq!(
        within.long_confirmation,
        funding::ConfirmationWindow {
            bound: 109,
            expires_at: 110
        }
    );
    assert!(within.long_confirmation.fits());

    let cutoff = claim.assess(NonZeroU64::new(6).unwrap()).unwrap();
    assert_eq!(cutoff.long_confirmation.bound, 110);
    assert!(!cutoff.long_confirmation.fits());
    assert_eq!(
        claim.assess(NonZeroU64::MAX),
        Err(funding::TimingError::Overflow)
    );
}

#[test]
fn post_claim_confirmation_requires_a_claim_in_the_exact_selected_view() {
    let view = fixture_model_window(69, momentum(20), &[(momentum(21), 110, vec![])]);
    let same_height = MomentumId {
        hash: [99; 32],
        ..momentum(21)
    };
    let replaced = short_resolution(Resolution::Claimed(short_transfer(same_height)));
    assert!(matches!(short_claim(&view, Some(replaced), 111, 110),
        Err(Error::ConfirmationOutsideView(id)) if id == same_height));
    let refund = short_resolution(Resolution::Reclaimed(short_transfer(momentum(21))));
    assert_eq!(short_claim(&view, Some(refund), 111, 110).unwrap(), None);
    assert_eq!(short_claim(&view, None, 111, 110).unwrap(), None);
    let claim = short_resolution(Resolution::Claimed(short_transfer(momentum(21))));
    let at_expiry = short_claim(&view, Some(claim), 111, 110)
        .unwrap()
        .unwrap()
        .assess(NonZeroU64::MIN)
        .unwrap();
    assert_eq!(
        at_expiry.short_timestamp,
        at_expiry.long_confirmation.expires_at
    );
    assert!(!at_expiry.long_confirmation.fits());
}

#[test]
fn archived_short_handoff_keeps_send_timing_separate_from_receive_and_freshness() {
    use crate::{
        exchange::{LegEvidence, tests::scenario},
        tests::directory,
        view::fixture_model_archive,
    };

    let test = scenario();
    let directory = directory();
    let writer = test.journal_at(&directory);
    let checkpoint = writer.checkpoint().unwrap();
    drop(writer);
    let journal =
        RecoveryJournal::open_for_review_with_checkpoint(&directory, &test.terms, Some(checkpoint))
            .unwrap();
    let before = &test.windows[..2];
    let (short_momentum, short_timestamp, headers) = &before[1];
    let short_hash = headers.last().unwrap().hash;
    let long_expiry = test.funding.long.expires_at;
    let reference = long_expiry - 6;
    let policy = CaptureTimingPolicy {
        reference_time: NonZeroU64::new(reference).unwrap(),
        maximum_age_seconds: reference - short_timestamp,
        long_confirmation_seconds: NonZeroU64::new(5).unwrap(),
    };
    let no_receive = Evidence {
        unlock: LegEvidence {
            unlock_receive: None,
            ..test.short.proof(&[])
        },
        reclaim: None,
    };
    let archive = fixture_model_archive(test.terms.chain_id, test.anchor, before);
    let selected = archived_short_handoff(
        &archive,
        *short_momentum,
        &journal,
        &test.funding,
        &test.assets,
        no_receive,
        policy,
    )
    .unwrap();
    assert_eq!(
        selected.observation.short.unwrap().resolution,
        Resolution::Unresolved
    );
    assert_eq!(selected.confirmation.unwrap().block_hash, short_hash);
    assert_eq!(selected.receive, None);
    assert_eq!(
        selected.timing.window,
        Some(EarlyLongWindow::Confirmed {
            short_block_hash: short_hash,
            short_included_at: *short_momentum,
            short_send_timestamp: *short_timestamp,
            long_confirmation: funding::ConfirmationWindow {
                bound: long_expiry - 1,
                expires_at: long_expiry
            },
        })
    );

    let stale = archived_short_handoff(
        &archive,
        *short_momentum,
        &journal,
        &test.funding,
        &test.assets,
        no_receive,
        CaptureTimingPolicy {
            maximum_age_seconds: 0,
            ..policy
        },
    )
    .unwrap();
    assert_eq!(stale.confirmation, selected.confirmation);
    assert!(stale.timing.window.is_none());
    let wrong = MomentumId {
        hash: [0xbb; 32],
        ..*short_momentum
    };
    assert!(matches!(
        archived_short_handoff(
            &archive,
            wrong,
            &journal,
            &test.funding,
            &test.assets,
            no_receive,
            policy
        ),
        Err(ArchivedShortHandoffError::Archive(
            view::Error::UnavailableWindow
        ))
    ));

    let mut delayed_rows = test.windows[..3].to_vec();
    let late_timestamp = long_expiry + 4;
    delayed_rows[2].1 = late_timestamp;
    let late_tip = delayed_rows[2].0;
    let delayed = fixture_model_archive(test.terms.chain_id, test.anchor, &delayed_rows);
    let receive_bytes = serde_json::to_vec(&test.short.unlock_receive).unwrap();
    let same_evidence = Evidence {
        unlock: test.short.proof(&receive_bytes),
        reclaim: None,
    };
    let before_receive = archived_short_handoff(
        &delayed,
        *short_momentum,
        &journal,
        &test.funding,
        &test.assets,
        same_evidence,
        policy,
    )
    .unwrap();
    assert_eq!(before_receive.receive, None);
    assert_eq!(before_receive.timing.window, selected.timing.window);
    let late_policy = CaptureTimingPolicy {
        reference_time: NonZeroU64::new(late_timestamp).unwrap(),
        ..policy
    };
    let after_receive = archived_short_handoff(
        &delayed,
        late_tip,
        &journal,
        &test.funding,
        &test.assets,
        same_evidence,
        late_policy,
    )
    .unwrap();
    assert_eq!(after_receive.confirmation, before_receive.confirmation);
    assert!(matches!(
        after_receive.observation.short.unwrap().resolution,
        Resolution::Claimed(_)
    ));
    assert!(matches!(after_receive.receive, Some(ArchivedShortReceive {
        included_at, timestamp, execution: payout::ContractExecution::Success, ..
    }) if included_at == late_tip && timestamp == late_timestamp));
    assert!(
        matches!(after_receive.timing.window, Some(EarlyLongWindow::Confirmed { long_confirmation, .. })
        if !long_confirmation.fits())
    );

    let (rejected_header, rejected_capture) = test.short_method_error();
    let next = test.windows[2].0;
    let rejected = fixture_model_archive(
        test.terms.chain_id,
        test.anchor,
        &[
            before[0].clone(),
            before[1].clone(),
            (next, short_timestamp + 1, vec![rejected_header]),
        ],
    );
    let rejected = archived_short_handoff(
        &rejected,
        next,
        &journal,
        &test.funding,
        &test.assets,
        Evidence {
            unlock: test.short.proof(&rejected_capture),
            reclaim: None,
        },
        policy,
    )
    .unwrap();
    assert_eq!(
        rejected.timing.window,
        Some(EarlyLongWindow::ShortReceiveRejected)
    );
    assert_eq!(
        rejected.receive,
        Some(ArchivedShortReceive {
            header: rejected_header,
            included_at: next,
            timestamp: short_timestamp + 1,
            execution: payout::ContractExecution::MethodError
        })
    );
    assert_eq!(journal.checkpoint().unwrap(), checkpoint);
    drop(journal);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn delayed_short_receive_and_rollback_preserve_the_retained_long_original() {
    use crate::{
        JournalEvidence, State, Status,
        exchange::{LegEvidence, resolution::observe_in, tests::scenario},
        tests::fixed_hex,
        view::Relation,
        view_history::{Checkpoint, ViewPair},
    };

    let test = scenario();
    let mut journal = test.journal();
    let original = journal.prepare_handoff().unwrap();
    let checkpoint = journal.checkpoint().unwrap();
    let mut rows = test.windows[..3].to_vec();
    let short_confirmation_time = rows[1].1;
    let short_block = *rows[1].2.last().unwrap();
    let long_expiry = test.funding.long.expires_at;
    assert!(short_confirmation_time < test.funding.short.expires_at);
    rows[2].1 = long_expiry;
    let observed = fixture_model_window(test.terms.chain_id, test.anchor, &rows);
    let rolled_back = fixture_model_window(test.terms.chain_id, test.anchor, &rows[..2]);
    let short_receive = serde_json::to_vec(&test.short.unlock_receive).unwrap();
    let short = Evidence {
        unlock: test.short.proof(&short_receive),
        reclaim: None,
    };
    let long = Evidence {
        unlock: LegEvidence {
            unlock_receive: None,
            ..test.long.proof(&[])
        },
        reclaim: None,
    };
    let baseline = Checkpoint {
        digest: [1; 32],
        snapshot: [2; 32],
        tip: observed.tip(),
        relation_to_previous: None,
    };
    let reference_time = long_expiry + 1;
    let policy = Policy {
        expected_head: baseline.digest,
        producer_selection: [3; 32],
        reference_time,
        maximum_age_seconds: reference_time - short_confirmation_time,
        minimum_successors: 1,
    };
    let assess = |pair: &ViewPair, policy: Policy| {
        let view = pair.after.as_ref().unwrap_or(&pair.before);
        let replay = reconcile_pair(
            &journal,
            pair,
            &test.funding,
            &test.assets,
            Some(short),
            Some(long),
        )
        .unwrap();
        let tip_timestamp = view.tip_timestamp().unwrap();
        summarize(
            view,
            policy,
            tip_timestamp,
            policy.reference_time - tip_timestamp,
            replay,
            &test.funding,
        )
        .unwrap()
    };
    let budget = NonZeroU64::new(5).unwrap();
    let pending_view = fixture_model_window(test.terms.chain_id, test.anchor, &rows[..2]);
    let pending_head = Checkpoint {
        tip: pending_view.tip(),
        ..baseline
    };
    let pending = ViewPair {
        previous: pending_head,
        head: pending_head,
        before: pending_view,
        after: None,
    };
    let early_time = long_expiry - 6;
    let early_policy = Policy {
        reference_time: early_time,
        ..policy
    };
    let pending_payout = observe_in(
        journal.evidence(),
        &pending.before,
        &test.funding,
        &test.assets,
        Some(short),
        Some(long),
    )
    .unwrap();
    assert!(matches!(
        pending_payout.short.unwrap().resolution,
        Resolution::Unresolved
    ));
    let pending_replay = reconcile_pair(
        &journal,
        &pending,
        &test.funding,
        &test.assets,
        Some(short),
        Some(long),
    )
    .unwrap();
    let pending_review = summarize(
        &pending.before,
        early_policy,
        short_confirmation_time,
        early_time - short_confirmation_time,
        pending_replay,
        &test.funding,
    )
    .unwrap();
    assert_eq!(pending_review.after_short_claim(budget).unwrap(), None);
    assert_eq!(
        pending_review.early_long_window(budget).unwrap(),
        EarlyLongWindow::Confirmed {
            short_block_hash: short_block.hash,
            short_included_at: rows[1].0,
            short_send_timestamp: short_confirmation_time,
            long_confirmation: funding::ConfirmationWindow {
                bound: long_expiry - 1,
                expires_at: long_expiry
            },
        }
    );
    assert_eq!(
        pending_review.short_send_confirmation(),
        Some(ShortSendConfirmation {
            block_hash: short_block.hash,
            included_at: rows[1].0,
            timestamp: short_confirmation_time,
            expires_at: test.funding.short.expires_at,
        })
    );
    assert_eq!(
        pending_review.short_send_depth(0),
        Depth::Reached {
            included_at: rows[1].0,
            successors: 0
        }
    );
    assert_eq!(
        pending_review.short_send_depth(1),
        Depth::Below {
            included_at: rows[1].0,
            successors: 0
        }
    );
    assert_eq!(
        pending_review
            .early_long_window(NonZeroU64::new(6).unwrap())
            .unwrap(),
        EarlyLongWindow::Confirmed {
            short_block_hash: short_block.hash,
            short_included_at: rows[1].0,
            short_send_timestamp: short_confirmation_time,
            long_confirmation: funding::ConfirmationWindow {
                bound: long_expiry,
                expires_at: long_expiry
            },
        }
    );

    let successor = MomentumId {
        hash: [15; 32],
        ..rows[2].0
    };
    let extended = fixture_model_window(
        test.terms.chain_id,
        test.anchor,
        &[
            rows[0].clone(),
            rows[1].clone(),
            (successor, short_confirmation_time + 1, vec![]),
        ],
    );
    let extended_head = Checkpoint {
        digest: [16; 32],
        tip: successor,
        relation_to_previous: Some(Relation::Extension),
        ..pending_head
    };
    let extended_pair = ViewPair {
        previous: pending_head,
        head: extended_head,
        before: fixture_model_window(test.terms.chain_id, test.anchor, &rows[..2]),
        after: Some(extended),
    };
    let extended_review = assess(
        &extended_pair,
        Policy {
            expected_head: extended_head.digest,
            ..early_policy
        },
    );
    assert_eq!(extended_review.after_short_claim(budget).unwrap(), None);
    assert_eq!(
        extended_review.short_send_depth(1),
        Depth::Reached {
            included_at: rows[1].0,
            successors: 1
        }
    );
    assert_eq!(
        extended_review.early_long_window(budget).unwrap(),
        pending_review.early_long_window(budget).unwrap()
    );

    let expiry_view = fixture_model_window(
        test.terms.chain_id,
        test.anchor,
        &[
            rows[0].clone(),
            (rows[1].0, test.funding.short.expires_at, rows[1].2.clone()),
        ],
    );
    let expiry_observation = observe_in(
        journal.evidence(),
        &expiry_view,
        &test.funding,
        &test.assets,
        Some(short),
        Some(long),
    )
    .unwrap();
    assert_eq!(
        short_send(
            &expiry_view,
            expiry_observation.short,
            test.funding.short.expires_at
        )
        .unwrap()
        .assess(early_time, budget, long_expiry)
        .unwrap(),
        EarlyLongWindow::ShortSendExpired
    );

    let before = ViewPair {
        previous: baseline,
        head: baseline,
        before: fixture_model_window(test.terms.chain_id, test.anchor, &rows),
        after: None,
    };
    let review = assess(&before, policy);
    let late = review.after_short_claim(budget).unwrap().unwrap();
    assert_eq!(
        late.short_receive_hash,
        fixed_hex(&test.short.unlock_receive["hash"])
    );
    assert_eq!(late.short_included_at, rows[2].0);
    assert_eq!(late.short_timestamp, long_expiry);
    assert_eq!(late.long_confirmation.bound, reference_time + budget.get());
    assert!(!late.long_confirmation.fits());
    assert_eq!(
        review.short_send_depth(1),
        Depth::Reached {
            included_at: rows[1].0,
            successors: 1
        }
    );
    assert_eq!(
        review.short.unwrap().payout,
        Depth::Below {
            included_at: rows[2].0,
            successors: 0
        }
    );
    assert_eq!(review.short.unwrap().credit, Depth::Unobserved);
    let initial = journal.log.checkpoints().unwrap()[0];
    let empty_state =
        State::replay(journal.log.records_at(&initial).unwrap(), &journal.recovery).unwrap();
    let earlier = JournalEvidence {
        state: &empty_state,
        ..journal.evidence()
    };
    let earlier_observation = observe_in(
        earlier,
        &before.before,
        &test.funding,
        &test.assets,
        Some(short),
        Some(long),
    )
    .unwrap();
    let earlier_short = earlier_observation.short.unwrap();
    assert!(matches!(
        earlier_short.unlock.unlock,
        Progress::AwaitingRetainedUnlock
    ));
    assert_eq!(earlier_short.resolution, Resolution::Unresolved);

    let head = Checkpoint {
        digest: [4; 32],
        snapshot: [5; 32],
        tip: rolled_back.tip(),
        relation_to_previous: Some(Relation::ShorterPrefix),
    };
    let after = ViewPair {
        previous: baseline,
        head,
        before: observed,
        after: Some(rolled_back),
    };
    let review = assess(
        &after,
        Policy {
            expected_head: head.digest,
            ..policy
        },
    );
    assert_eq!(review.reconciliation.relation, Relation::ShorterPrefix);
    assert!(matches!(
        review.reconciliation.previous.short.unwrap().resolution,
        Resolution::Claimed(_)
    ));
    assert_eq!(
        review.reconciliation.current.short.unwrap().resolution,
        Resolution::Unresolved
    );
    assert_eq!(review.after_short_claim(budget).unwrap(), None);
    assert!(matches!(review.early_long_window(budget).unwrap(),
        EarlyLongWindow::Confirmed { short_block_hash, .. } if short_block_hash == short_block.hash));

    let mut fork_rows = rows[..2].to_vec();
    fork_rows[1].0.hash = [7; 32];
    let replacement = fork_rows[1].2.last_mut().unwrap();
    assert_eq!(*replacement, short_block);
    replacement.hash = [8; 32];
    let fork = fixture_model_window(test.terms.chain_id, test.anchor, &fork_rows);
    let fork_head = Checkpoint {
        digest: [9; 32],
        snapshot: [10; 32],
        tip: fork.tip(),
        relation_to_previous: Some(Relation::Fork),
    };
    let fork_pair = ViewPair {
        previous: baseline,
        head: fork_head,
        before: after.before,
        after: Some(fork),
    };
    let fork_review = assess(
        &fork_pair,
        Policy {
            expected_head: fork_head.digest,
            ..policy
        },
    );
    assert_eq!(fork_review.reconciliation.relation, Relation::Fork);
    assert_eq!(
        fork_review.early_long_window(budget).unwrap(),
        EarlyLongWindow::AwaitingShortSend
    );
    assert_eq!(fork_review.short_send_confirmation(), None);
    assert_eq!(fork_review.short_send_depth(0), Depth::Unobserved);

    let short_expiry = test.funding.short.expires_at;
    let later_momentum = MomentumId {
        hash: [12; 32],
        ..rows[1].0
    };
    let later_view = fixture_model_window(
        test.terms.chain_id,
        test.anchor,
        &[
            rows[0].clone(),
            (later_momentum, short_expiry, rows[1].2.clone()),
        ],
    );
    let later_head = Checkpoint {
        digest: [13; 32],
        snapshot: [14; 32],
        tip: later_view.tip(),
        relation_to_previous: Some(Relation::Fork),
    };
    let later_pair = ViewPair {
        previous: pending_head,
        head: later_head,
        before: fixture_model_window(test.terms.chain_id, test.anchor, &rows[..2]),
        after: Some(later_view),
    };
    let later_review = assess(
        &later_pair,
        Policy {
            expected_head: later_head.digest,
            ..early_policy
        },
    );
    assert_eq!(later_review.reconciliation.relation, Relation::Fork);
    assert_eq!(
        later_review.short_send_confirmation(),
        Some(ShortSendConfirmation {
            block_hash: short_block.hash,
            included_at: later_momentum,
            timestamp: short_expiry,
            expires_at: short_expiry,
        })
    );
    assert_eq!(
        later_review.early_long_window(budget).unwrap(),
        EarlyLongWindow::ShortSendExpired
    );
    assert_eq!(
        later_review.short_send_depth(0),
        Depth::Reached {
            included_at: later_momentum,
            successors: 0
        }
    );
    let comparison_policy = CaptureTimingPolicy {
        reference_time: NonZeroU64::new(early_time).unwrap(),
        maximum_age_seconds: early_time - short_confirmation_time,
        long_confirmation_seconds: budget,
    };
    let pending_timing = capture_handoff_timing(
        &pending.before,
        &pending_payout,
        &test.funding,
        comparison_policy,
        None,
    )
    .unwrap();
    assert_eq!(
        pending_timing.age_seconds,
        comparison_policy.maximum_age_seconds
    );
    assert_eq!(
        pending_timing.window,
        Some(pending_review.early_long_window(budget).unwrap())
    );
    let fork_timing = capture_handoff_timing(
        fork_pair.after.as_ref().unwrap(),
        &fork_review.reconciliation.current,
        &test.funding,
        comparison_policy,
        None,
    )
    .unwrap();
    assert_eq!(fork_timing.tip_timestamp, pending_timing.tip_timestamp);
    assert_eq!(fork_timing.window, Some(EarlyLongWindow::AwaitingShortSend));
    let stale_policy = CaptureTimingPolicy {
        maximum_age_seconds: pending_timing.age_seconds - 1,
        ..comparison_policy
    };
    let stale = capture_handoff_timing(
        &pending.before,
        &pending_payout,
        &test.funding,
        stale_policy,
        None,
    )
    .unwrap();
    assert_eq!(
        stale,
        CaptureHandoffTiming {
            window: None,
            ..pending_timing
        }
    );
    assert_eq!(journal.status().unwrap(), Status::HandoffOutcomeUnknown);
    assert_eq!(journal.prepare_handoff().unwrap(), original);
    assert_eq!(journal.checkpoint().unwrap(), checkpoint);
}

#[test]
fn omitted_short_rejection_stays_in_effect_only_in_the_same_execution_context() {
    use crate::exchange::tests::scenario;

    let test = scenario();
    let journal = test.journal();
    let checkpoint = journal.checkpoint().unwrap();
    let (receive, failure) = test.short_method_error();
    let mut rows = test.windows[..3].to_vec();
    rows[2].2[0] = receive;
    let selected = |rows: &[_]| fixture_model_window(test.terms.chain_id, test.anchor, rows);
    let observe = |view: &View, failure: Option<&[u8]>| {
        super::super::observe(
            &journal,
            view,
            &test.funding,
            &test.assets,
            Some(Evidence {
                unlock: crate::exchange::LegEvidence {
                    unlock_receive: failure,
                    ..test.short.proof(&[])
                },
                reclaim: None,
            }),
            None,
        )
        .unwrap()
    };
    let before = selected(&rows);
    let previous = observe(&before, Some(&failure));
    assert!(matches!(previous.short.unwrap().unlock.unlock,
        Progress::Payout { observation: payout::Observation::MethodErrorInView { parent, included_at }, .. }
            if parent == receive && included_at == rows[2].0));
    let policy = CaptureTimingPolicy {
        reference_time: NonZeroU64::new(rows[2].1).unwrap(),
        maximum_age_seconds: 10,
        long_confirmation_seconds: NonZeroU64::MIN,
    };
    let compare = |current_view: &View| {
        let current = observe(current_view, None);
        let prior = prior_short_rejection(&previous, &current, current_view)
            .unwrap()
            .unwrap();
        let timing =
            capture_handoff_timing(current_view, &current, &test.funding, policy, Some(prior))
                .unwrap();
        (prior, timing.window)
    };

    let (retained, timing) = compare(&before);
    assert!(retained.applies_to_current_send());
    assert_eq!(
        retained.current_placement,
        AccountMembership::Included {
            momentum: rows[2].0
        }
    );
    assert_eq!(timing, Some(EarlyLongWindow::ShortReceiveRejected));

    let (rolled_back, timing) = compare(&selected(&rows[..2]));
    assert!(rolled_back.same_send_context && !rolled_back.applies_to_current_send());
    assert_eq!(rolled_back.current_placement, AccountMembership::Unobserved);
    assert!(
        matches!(timing, Some(EarlyLongWindow::Confirmed { long_confirmation, .. }) if long_confirmation.fits())
    );

    let mut fork = rows.clone();
    fork[2].0.hash = [95; 32];
    fork[2].2[0].hash = [96; 32];
    let (replaced, timing) = compare(&selected(&fork));
    assert_eq!(
        replaced.current_placement,
        AccountMembership::DifferentBlock {
            momentum: fork[2].0,
            block_hash: [96; 32]
        }
    );
    assert!(!replaced.applies_to_current_send());
    assert!(matches!(timing, Some(EarlyLongWindow::Confirmed { .. })));

    rows[1].0.hash = [97; 32];
    rows[2].0.hash = [98; 32];
    let (different_context, timing) = compare(&selected(&rows));
    assert_eq!(
        different_context.current_placement,
        AccountMembership::Included {
            momentum: rows[2].0
        }
    );
    assert!(!different_context.same_send_context && !different_context.applies_to_current_send());
    assert!(
        matches!(timing, Some(EarlyLongWindow::Confirmed { short_included_at, .. }) if short_included_at == rows[1].0)
    );
    assert_eq!(journal.checkpoint().unwrap(), checkpoint);
}

#[test]
fn selected_earlier_rejection_survives_repeated_receive_omissions() {
    use crate::{exchange::tests::scenario, view_history::Checkpoint};

    let test = scenario();
    let journal = test.journal();
    let journal_checkpoint = journal.checkpoint().unwrap();
    let (receive, failure) = test.short_method_error();
    let mut rows = test.windows[..3].to_vec();
    rows[2].2[0] = receive;
    let selected = fixture_model_window(test.terms.chain_id, test.anchor, &rows);
    let rolled_back = fixture_model_window(test.terms.chain_id, test.anchor, &rows[..2]);
    let retain = |id, view: &View, failure: Option<&[u8]>| {
        let evidence = Evidence {
            unlock: crate::exchange::LegEvidence {
                unlock_receive: failure,
                ..test.short.proof(&[])
            },
            reclaim: None,
        };
        let observation = super::super::observe(
            &journal,
            view,
            &test.funding,
            &test.assets,
            Some(evidence),
            None,
        )
        .unwrap();
        RetainedResolution {
            digest: [id; 32],
            capture_journal_checkpoint: Some(journal_checkpoint),
            observation,
            checkpoint: Checkpoint {
                digest: [id + 1; 32],
                snapshot: [id + 2; 32],
                tip: view.tip(),
                relation_to_previous: None,
            },
        }
    };
    let rejection = retain(3, &selected, Some(&failure));
    let previous = retain(6, &selected, None);
    let current = retain(9, &selected, None);
    assert!(
        prior_short_rejection(&previous.observation, &current.observation, &selected)
            .unwrap()
            .is_none()
    );

    let projected =
        retained_short_rejection(&rejection, &previous, &selected, &current, &selected).unwrap();
    assert_eq!(projected.capture_manifest, rejection.digest);
    assert_eq!(projected.checkpoint, rejection.checkpoint);
    assert_eq!(projected.journal_checkpoint, journal_checkpoint);
    let policy = CaptureTimingPolicy {
        reference_time: NonZeroU64::new(rows[2].1).unwrap(),
        maximum_age_seconds: 10,
        long_confirmation_seconds: NonZeroU64::MIN,
    };
    for (capture, placement) in [
        (&previous, projected.previous),
        (&current, projected.current),
    ] {
        assert_eq!(placement.receive, receive);
        let timing = capture_handoff_timing(
            &selected,
            &capture.observation,
            &test.funding,
            policy,
            Some(placement),
        )
        .unwrap();
        assert_eq!(timing.window, Some(EarlyLongWindow::ShortReceiveRejected));
    }

    let head_review = |view: &View, current: &RetainedResolution, relation| {
        let tip_time = view.tip_timestamp().unwrap();
        let policy = Policy {
            expected_head: current.checkpoint.digest,
            producer_selection: [19; 32],
            reference_time: policy.reference_time.get(),
            maximum_age_seconds: policy.maximum_age_seconds,
            minimum_successors: 1,
        };
        let reconciliation = Reconciliation {
            baseline: previous.checkpoint,
            head: current.checkpoint,
            relation,
            previous: previous.observation,
            current: current.observation,
        };
        summarize(
            view,
            policy,
            tip_time,
            policy.reference_time - tip_time,
            reconciliation,
            &test.funding,
        )
        .unwrap()
    };
    let mut review = head_review(&selected, &current, view::Relation::Same);
    assert!(matches!(
        review
            .early_long_window(policy.long_confirmation_seconds)
            .unwrap(),
        EarlyLongWindow::Confirmed { .. }
    ));
    review
        .apply_retained_rejection(&rejection, &selected)
        .unwrap();
    assert_eq!(
        review
            .early_long_window(policy.long_confirmation_seconds)
            .unwrap(),
        EarlyLongWindow::ShortReceiveRejected
    );
    assert_eq!(review.short_send_depth(0), Depth::Unobserved);
    assert_eq!(
        review.retained_short_rejection.unwrap().placement,
        projected.current
    );

    let current = retain(12, &rolled_back, None);
    let projected =
        retained_short_rejection(&rejection, &previous, &selected, &current, &rolled_back).unwrap();
    assert!(projected.previous.applies_to_current_send());
    assert!(!projected.current.applies_to_current_send());
    let timing = capture_handoff_timing(
        &rolled_back,
        &current.observation,
        &test.funding,
        policy,
        Some(projected.current),
    )
    .unwrap();
    assert!(
        matches!(timing.window, Some(EarlyLongWindow::Confirmed { long_confirmation, .. }) if long_confirmation.fits())
    );
    let mut review = head_review(&rolled_back, &current, view::Relation::ShorterPrefix);
    review
        .apply_retained_rejection(&rejection, &rolled_back)
        .unwrap();
    assert_eq!(
        review
            .early_long_window(policy.long_confirmation_seconds)
            .unwrap(),
        timing.window.unwrap()
    );
    assert_eq!(
        review.retained_short_rejection.unwrap().placement,
        projected.current
    );
    assert!(matches!(
        retained_short_rejection(&previous, &previous, &selected, &current, &rolled_back),
        Err(Error::RetainedShortRejection)
    ));
    assert_eq!(journal.checkpoint().unwrap(), journal_checkpoint);
}

#[test]
fn explicit_short_receive_rejection_is_distinct_from_a_pending_receive() {
    let view = fixture_model_window(69, momentum(20), &[(momentum(21), 101, vec![])]);
    let mut leg = short_resolution(Resolution::Unresolved);
    leg.unlock.funding = funding::Observation::AcceptedInView {
        send_included_at: momentum(21),
        receive: header(4),
        receive_included_at: momentum(21),
    };
    leg.unlock.unlock = Progress::Payout {
        unlock_hash: [11; 32],
        unlock_included_at: Some(momentum(21)),
        observation: payout::Observation::AwaitingContractReceive,
    };
    assert_eq!(
        short_send(&view, Some(leg), 102).unwrap(),
        ShortSend::Confirmed {
            confirmation: ShortSendConfirmation {
                block_hash: [11; 32],
                included_at: momentum(21),
                timestamp: 101,
                expires_at: 102,
            },
            successors: 0,
        }
    );
    leg.unlock.unlock = Progress::Payout {
        unlock_hash: [11; 32],
        unlock_included_at: Some(momentum(21)),
        observation: payout::Observation::MethodErrorInView {
            parent: header(5),
            included_at: momentum(21),
        },
    };
    assert_eq!(
        short_send(&view, Some(leg), 101).unwrap(),
        ShortSend::ReceiveRejected
    );
    assert_eq!(short_send(&view, None, 102).unwrap(), ShortSend::Unobserved);
}
