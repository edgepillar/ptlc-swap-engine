//! Swaps of tokens for bitcoin (v1b) in the world.

use ::bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime, consensus::serialize, hashes::Hash as _, transaction::Version,
};

use sha2::{Digest, Sha256};

use super::{
    v1a::{
        CALM, CONFIRM, Outcome, SKEW, SPLIT, TROUBLE, lonely, number, some_role, sweep, trouble,
    },
    *,
};
use crate::{
    bitcoin::{
        claim_template, claim_witness, claim_witness::Capture, funding_proof, refund_witness,
    },
    nom::QSR,
    session::{
        LegEnd,
        agreement::{BitcoinAgreement, BitcoinLeg, BitcoinTiming, NomLeg, Party as Side},
        tests::bitcoin_swap::signet_agreement,
    },
};

const HOUR: i64 = 3_600;

/// Alice's wallet pays the swap's output with a coin of this much more.
pub(super) const FUNDING_FEE: u64 = 30_000;

/// The transaction with that coin.
pub(super) fn coin() -> Txid {
    Txid::from_byte_array([0x99; 32])
}

/// One more coin of hers, of twice that. Her wallet does not take it.
fn other_coin() -> OutPoint {
    OutPoint::new(coin(), 4)
}

/// Another funding of the same output. It spends the same coin and one more,
/// and pays more, so it can take the place of the first.
pub(super) fn other_funding(agreement: &BitcoinAgreement) -> Transaction {
    let mut other = funding(agreement);
    let coin = TxIn {
        previous_output: other_coin(),
        ..other.input[0].clone()
    };
    other.input.push(coin);
    other
}

pub(super) fn funding(agreement: &BitcoinAgreement) -> Transaction {
    let script = agreement.contract().commitment().script_pubkey();
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(coin(), 3),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[[0x01; 64]]),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(agreement.bitcoin.amount_sat),
            script_pubkey: ScriptBuf::from_bytes(script.to_vec()),
        }],
    }
}

/// The output that Alice funds.
pub(super) fn contract_output(agreement: &BitcoinAgreement) -> OutPoint {
    OutPoint::new(funding(agreement).compute_txid(), 0)
}

/// Whether a node takes `spend` of the contract's output: the engine's own
/// review of a finished claim or refund, which says so for each signature.
pub(super) fn is_valid(agreement: &BitcoinAgreement, spend: &Transaction) -> bool {
    let (contract, leg) = (agreement.contract(), &agreement.bitcoin);
    let funding = serialize(&funding(agreement));
    let output = contract_output(agreement);
    let funded = funding_proof::match_output(&contract, output, &funding, None).unwrap();
    let bytes = serialize(spend);
    let capture = Capture {
        bytes: &bytes,
        sha256: Sha256::digest(&bytes).into(),
    };
    if spend.input[0].witness.len() == 3 {
        let terms = refund_witness::Terms {
            recipient_output_key: leg.alice_output_key,
            fee_sat: leg.fee_sat,
        };
        return refund_witness::review(&funded, terms, capture, None).is_ok();
    }
    let mut template = spend.clone();
    template.input[0].witness = Witness::new();
    let terms = claim_template::Terms {
        recipient_output_key: leg.bob_output_key,
        fee_sat: leg.fee_sat,
    };
    let template = serialize(&template);
    let claim = claim_template::match_template(&funded, terms, &template);
    claim.is_ok_and(|claim| claim_witness::review(&claim, capture, None).is_ok())
}

/// The Bitcoin network of a v1b plan. Alice's wallet has a coin to fund with.
pub(super) fn network(plan: &Plan, now: i64, rng: Rng) -> Option<Bitcoin> {
    let (Terms::V1b(agreement), Some(bitcoin)) = (&plan.terms, &plan.bitcoin) else {
        return None;
    };
    let mut network = Bitcoin::new(agreement, bitcoin.spacing, now, rng);
    network.prices = bitcoin.prices;
    network.branches = bitcoin.branches;
    network.longest_branch = i64::from(bitcoin.depth) - 1;
    if network.longest_branch == 0 {
        (network.branches, network.longest_branch) = (NEVER, 1);
    }
    let funding = funding(agreement);
    let coin = agreement.bitcoin.amount_sat + FUNDING_FEE;
    for (node, old) in network.nodes.iter_mut().zip(bitcoin.old) {
        node.version = [320_100, MIN_VERSION][usize::from(old)];
        // The defaults of the two.
        node.floor = [100, 1_000][usize::from(old)];
        node.incremental = node.floor;
        node.coins.insert(funding.input[0].previous_output, coin);
        node.coins.insert(other_coin(), 2 * FUNDING_FEE);
    }
    network.nodes[Role::Alice as usize].wallet_funding = Some(serialize(&funding));
    Some(network)
}

fn agreement(rng: &mut Rng, keys: [&Keystore; 2]) -> BitcoinAgreement {
    let [alice, bob] = keys.map(Keystore::card);
    let side = |card: &crate::runtime::keystore::Card| Side {
        identity: card.identity,
        account: card.account,
    };
    let confirmations = rng.range(1, 3);
    let alice_window = CONFIRM + SKEW + rng.range(60, 1_800);
    let btc_confirm = 1_200 * confirmations + rng.range(0, HOUR);
    let btc_window = rng.range(3 * HOUR, 4 * HOUR);
    let expiry = START + rng.range(300, 1_200) + btc_confirm + CONFIRM + alice_window;
    let fixture = signet_agreement();
    BitcoinAgreement {
        version: BitcoinAgreement::VERSION,
        session: [0x5e; 32],
        chain_id: nom::CHAIN,
        genesis: GENESIS,
        confirmations: rng.range(2, 8) as u64,
        alice: side(&alice),
        bob: side(&bob),
        adaptor: alice.adaptor.unwrap(),
        nom: NomLeg {
            token: QSR,
            amount: 70,
            expiry,
        },
        bitcoin: BitcoinLeg {
            alice_key: alice.bitcoin_key,
            bob_key: bob.bitcoin_key,
            amount_sat: 200_000,
            locktime: (expiry + CONFIRM + btc_window + 2 * HOUR) as u32,
            alice_output_key: alice.bitcoin_output_key.unwrap(),
            bob_output_key: bob.bitcoin_output_key.unwrap(),
            confirmations: confirmations as u32,
            ..fixture.bitcoin
        },
        timing: BitcoinTiming {
            confirm: CONFIRM as u64,
            skew: SKEW as u64,
            alice_window: alice_window as u64,
            btc_confirm: btc_confirm as u64,
            btc_window: btc_window as u64,
        },
    }
}

/// As in v1a, and sometimes the Bitcoin node of a party fails, for longer.
fn troubles(rng: &mut Rng, confirmations: i64) -> Vec<Trouble> {
    let mut one = |_| {
        let mut trouble = trouble(rng, confirmations);
        if rng.one_in(3) {
            let role = some_role(rng);
            let fault = match rng.one_in(2) {
                true => Fault::BitcoinStops(role),
                false => Fault::BitcoinCutOff(role),
            };
            let lasts = 1_000 * [TROUBLE, HOUR / 2][usize::from(rng.one_in(4))];
            trouble.faults.push((0, rng.range(1_000, lasts), fault));
        }
        trouble
    };
    (0..300).map(&mut one).collect()
}

pub(super) fn terms(rng: &mut Rng, keys: [&Keystore; 2]) -> Terms {
    Terms::V1b(agreement(rng, keys))
}

fn plan(rng: &mut Rng, keys: [&Keystore; 2]) -> Plan {
    let terms = terms(rng, keys);
    plan_for(rng, &terms, &terms)
}

/// A plan for a swap with these `terms`, where the chains are as `asked`
/// expects.
pub(super) fn plan_for(rng: &mut Rng, terms: &Terms, asked: &Terms) -> Plan {
    let (Terms::V1b(agreement), Terms::V1b(asked)) = (terms, asked) else {
        unreachable!("a v1b swap")
    };
    let (expiry, locktime) = (agreement.nom.expiry, i64::from(agreement.bitcoin.locktime));
    let end = locktime + 24 * HOUR;
    let deadline = agreement.alice_unlock_deadline();
    let mut careless = [false; 2];
    let away = PARTIES.map(|role| {
        let leaves = match rng.range(0, 3) {
            0 => return None,
            1 => When::Later(1_000 * rng.range(0, expiry - START)),
            _ => When::Publishes {
                role,
                skip: 0,
                after: 1_000 * rng.range(0, 150),
            },
        };
        let last = match role {
            // While her Unlock is out, she stays. She can come back for her
            // refund whenever she likes.
            Role::Alice => deadline,
            // Her Unlock may come until it expires. His claim then has to get
            // into a block, which takes ten minutes on average.
            Role::Bob => expiry + CONFIRM,
        };
        let back = match rng.range(0, 9) {
            0 => {
                careless[role as usize] = true;
                rng.range(START, end)
            }
            1..=5 => last - rng.range(0, 60),
            6 if role == Role::Alice => rng.range(last, locktime + HOUR),
            _ => rng.range(START, last),
        };
        Some((leaves, 1_000 * back))
    });
    let quick = expiry - CONFIRM - SKEW - SPLIT;
    let pillars = rng.range(2, 4) as usize;
    let lonely = lonely(rng, asked.confirmations as i64, expiry, end, away[0]);
    let dearest = [5, 60, 150][rng.range(0, 2) as usize];
    // The agreed fee pays six sat/vB for a claim or a refund. Where a block can
    // cost more, a party needs a bump. Some allow just what the dearest block
    // asks for a spend and its child, so that nothing follows that offer.
    let bumps = PARTIES.map(|_| {
        let enough = 300 * dearest as u64;
        let wanted = dearest > 5 || rng.one_in(2);
        wanted.then(|| Bump {
            after: rng.range(60, 600),
            feerate: rng.range(2, 20) as u64,
            max_fee_sat: [99_000, enough][rng.range(0, 1) as usize],
        })
    });
    let confirmations = asked.confirmations as i64;
    Plan {
        terms: terms.clone(),
        depth: asked.confirmations,
        bitcoin: Some(BitcoinPlan {
            depth: asked.bitcoin.confirmations,
            spacing: 600,
            prices: (1, dearest),
            branches: [NEVER, 6][rng.range(0, 1) as usize],
            bumps,
            old: [0; 3].map(|_| rng.one_in(3)),
        }),
        pillars,
        near: [0, 1].map(|_| rng.range(1, pillars as i64) as usize),
        neighbors: rng.one_in(2),
        further: [0, 1].map(|_| rng.one_in(3)),
        lonely,
        no_trials: number("PTLC_WORLD_NO_TRIALS", 0) == 1,
        missed: [NEVER, 30, 8][rng.range(0, 2) as usize],
        fused: [0, 1].map(|_| [0, 100, 2_000, 2_000][rng.range(0, 3) as usize]),
        hashes: [0, 1].map(|_| rng.range(20_000, 60_000) as u64),
        ahead: [0, 1].map(|_| rng.range(-SKEW, SKEW)),
        clocks: Vec::new(),
        poll: [0, 1].map(|_| rng.range(5, 60)),
        troubles: troubles(rng, confirmations),
        patience: 3_600_000,
        careful: vec![(1_000 * quick, 1_000 * (expiry + SKEW))],
        calm: 1_000 * CALM,
        away,
        stranger: rng.one_in(8).then(|| rng.range(1, 60)),
        careless,
        renewed: false,
        end,
    }
}

/// How the legs of a v1b swap ended on both chains.
#[derive(Debug, Eq, PartialEq)]
struct Legs {
    bitcoin: LegEnd,
    nom: LegEnd,
}

impl Run {
    fn ends(&self) -> Legs {
        let mut world = self.world.borrow_mut();
        let Terms::V1b(agreement) = world.plan.terms.clone() else {
            unreachable!("a v1b swap")
        };
        let bob = world.party(Role::Bob).account;
        let contract = &world.nom.longest().ledger.contract;
        let own = contract
            .ended
            .values()
            .filter(|(entry, _)| entry.creator == bob);
        let nom = match own.map(|(_, end)| *end).collect::<Vec<_>>()[..] {
            [End::Unlocked] => LegEnd::Redeemed,
            [End::Reclaimed] => LegEnd::Reclaimed,
            [] if contract.entries.is_empty() => LegEnd::NotFunded,
            [] => LegEnd::Open,
            _ => panic!("Bob locked funds twice"),
        };
        let network = world.bitcoin.as_ref().unwrap();
        let funding = funding(&agreement).compute_txid();
        let to_bob = |tx: &Transaction| {
            let script = tx.output[0].script_pubkey.as_bytes();
            script.ends_with(&agreement.bitcoin.bob_output_key)
        };
        let spend = network.spender(contract_output(&agreement));
        assert!(spend.is_none_or(|spend| is_valid(&agreement, spend)));
        let bitcoin = match spend {
            Some(tx) if to_bob(tx) => LegEnd::Redeemed,
            Some(_) => LegEnd::Reclaimed,
            None if network.mined(&funding) => LegEnd::Open,
            None => LegEnd::NotFunded,
        };
        Legs { bitcoin, nom }
    }
}

/// Whether the claim or refund of `role` and its child paid far more in all than
/// a block ever asked, or the child more than the party allows. Each step doubles what has failed, so less than twice that is
/// enough, or the first step. Each block that passed the spend over for no such
/// reason, `for_nothing`, makes it twice as much. Where branches lose, the miner
/// forgets some transactions, and a step then doubles for no reason. A Bob who
/// comes back shortly before the refund offers more at once: he is careless.
/// To take the place of a spend that pays `against` in all, more than that is due.
pub(super) fn too_dear(world: &World, role: Role, for_nothing: u32, against: u64) -> bool {
    let (Terms::V1b(agreement), Some(plan)) = (&world.plan.terms, &world.plan.bitcoin) else {
        unreachable!("a v1b swap")
    };
    let network = world.bitcoin.as_ref().unwrap();
    let Some(spend) = network.spender(contract_output(agreement)) else {
        return false;
    };
    let Some(child) = network.spender(OutPoint::new(spend.compute_txid(), 0)) else {
        return false;
    };
    let left = spend.output[0].value - child.output[0].value;
    let most = plan.bumps[role as usize].map_or(0, |bump| bump.max_fee_sat);
    if left.to_sat() > most {
        return true;
    }
    let paid = left.to_sat() + agreement.bitcoin.fee_sat;
    let firsts = plan.bumps.iter().flatten().map(|bump| bump.feerate);
    let asked = firsts.max().unwrap_or(0).max(plan.prices.1 as u64);
    let fair = 4 * asked * (spend.vsize() + child.vsize()) as u64;
    let fair = fair.saturating_mul(1 << for_nothing.min(32));
    plan.branches == NEVER && paid > fair + 2 * against
}

/// What is wrong with how the run ended for a party, if anything is. One that
/// was away when it should not have been may have paid for nothing.
pub(super) fn wrong(run: &Run, role: Role) -> Option<String> {
    let careless = run.world.borrow().plan.careless[role as usize];
    if run.world.borrow().excused(role) {
        return None;
    }
    let ends = run.ends();
    let account = run.world.borrow_mut().party(role).account;
    let waiting = run
        .world
        .borrow()
        .nom
        .longest()
        .ledger
        .waiting_for(&account);
    let (own, peer) = match role {
        Role::Alice => (ends.bitcoin, ends.nom),
        Role::Bob => (ends.nom, ends.bitcoin),
    };
    let summary = run.processes[role as usize].finished;
    let legs = run.legs(Role::Bob);
    let change = run.world.borrow().nom.change(&account, QSR);
    let least = if ends.nom == LegEnd::Redeemed { 70 } else { 0 };
    let what = if run.noted(role, unseen::NOTE) {
        "reads of an Unlock that it did not miss"
    } else if run.processes[role as usize].lost
        != (own == LegEnd::Redeemed && peer != LegEnd::Redeemed)
    {
        "is wrong about a loss"
    } else if own == LegEnd::Redeemed && peer != LegEnd::Redeemed && !careless {
        "paid and got nothing"
    } else if legs.unlocked + legs.reclaimed + legs.open > 1 {
        "locked funds twice"
    } else if own == LegEnd::Open {
        "left its funds"
    } else if summary.is_none() {
        "is not done"
    } else if waiting > 0 {
        "left a payout"
    } else if summary.is_some_and(|summary| {
        let (ours, theirs) = match role {
            Role::Alice => (summary.long, summary.short),
            Role::Bob => (summary.short, summary.long),
        };
        ours != own || (theirs == LegEnd::Redeemed) != (peer == LegEnd::Redeemed)
    }) {
        "tells it wrong"
    } else if change != if role == Role::Alice { least } else { -least } {
        "has other tokens than it should"
    } else if let Some(what) = run.processes[role as usize].not_final {
        what
    } else if run.world.borrow().late_unlock(role) > 0 && !careless {
        "had its Unlock confirmed late"
    } else if role == Role::Alice && run.world.borrow().shown_late {
        "showed `t` too late"
    } else if (own != LegEnd::Redeemed && role == Role::Alice
        || peer == LegEnd::Redeemed && role == Role::Bob)
        && !careless
        && too_dear(&run.world.borrow(), role, 0, 0)
    {
        "paid far too much for its spend"
    } else {
        return None;
    };
    Some(format!("{what}: {ends:?}, {summary:?}, {waiting} waiting"))
}

/// Run the swap of `seed`.
fn swap(seed: u64, story: bool) -> Outcome {
    swap_with(seed, story, |plan| plan)
}

/// The same with nodes of both kinds, or with go-zenon-v1 alone.
fn renewed_swap(seed: u64, story: bool) -> Outcome {
    swap_with(seed, story, |plan| Plan {
        renewed: true,
        ..plan
    })
}

/// The same with another plan.
pub(super) fn swap_with(seed: u64, story: bool, change: fn(Plan) -> Plan) -> Outcome {
    let mut run = Run::new(seed, story, |rng, keys| change(plan(rng, keys)));
    let confirmations = run.world.borrow().plan.terms.confirmations();
    run.go();
    let wrong = PARTIES
        .into_iter()
        .find_map(|role| wrong(&run, role).map(|wrong| format!("seed {seed}: {role:?} {wrong}")));
    let settled = Legs {
        bitcoin: LegEnd::Redeemed,
        nom: LegEnd::Redeemed,
    };
    let settled = run.ends() == settled;
    let deepest = run.world.borrow().nom.deepest as u64;
    assert!(
        deepest < confirmations,
        "seed {seed}: {deepest} momentums were given up"
    );
    run.outcome(settled, wrong)
}

/// Two real engines swap tokens for bitcoin, through all that goes wrong.
/// `PTLC_WORLD_BITCOIN_RUNS` says how many times.
#[test]
fn whole_bitcoin_swaps_keep_to_the_rules() {
    sweep(swap, "PTLC_WORLD_BITCOIN_RUNS", 12);
}

/// Their NoM nodes and the pillars are go-zenon-v1, or some of them are.
#[test]
fn whole_bitcoin_swaps_on_new_nodes_keep_to_the_rules() {
    sweep(renewed_swap, "PTLC_WORLD_NEW_RUNS", 6);
}

/// The story of one run: `PTLC_WORLD_SEED=n`, and `PTLC_WORLD_RENEWED=1` for one
/// on new nodes.
#[test]
#[ignore = "prints one run"]
fn tell_one_bitcoin_swap() {
    let swap = [swap, renewed_swap][number("PTLC_WORLD_RENEWED", 0) as usize];
    let outcome = swap(number("PTLC_WORLD_SEED", 0), true);
    println!("{}\n{:?}", outcome.story.join("\n"), outcome.wrong);
}

/// A swap in which nothing goes wrong. A place in a block costs so many sat/vB,
/// which is more than the agreed fee pays from seven on.
pub(super) fn quiet(price: i64) -> Run {
    quiet_with(price, 2)
}

/// The same, with so many confirmations for a send on NoM.
pub(super) fn quiet_with(price: i64, confirmations: u64) -> Run {
    Run::new(1, false, |rng, keys| {
        let mut agreement = agreement(rng, keys);
        agreement.confirmations = confirmations;
        let bump = Bump {
            after: 60,
            feerate: 2,
            max_fee_sat: 99_000,
        };
        Plan {
            end: i64::from(agreement.bitcoin.locktime) + 24 * HOUR,
            depth: confirmations,
            bitcoin: Some(BitcoinPlan {
                depth: agreement.bitcoin.confirmations,
                spacing: 600,
                prices: (price, price),
                branches: NEVER,
                bumps: [Some(bump); 2],
                old: [false; 3],
            }),
            terms: Terms::V1b(agreement),
            pillars: 3,
            near: [3, 3],
            neighbors: false,
            further: [false; 2],
            lonely: None,
            no_trials: false,
            missed: NEVER,
            fused: [2_000, 2_000],
            hashes: [20_000, 20_000],
            ahead: [0, 0],
            clocks: Vec::new(),
            poll: [10, 10],
            troubles: Vec::new(),
            patience: 0,
            careful: Vec::new(),
            calm: 0,
            away: [None, None],
            stranger: None,
            careless: [false; 2],
            renewed: false,
        }
    })
}

/// A claim or a refund that a block has goes out no more. Once its child has
/// spent it there, the node would say that its input is missing, and the note
/// of that would come right when the party has its bitcoin.
#[test]
fn a_spend_in_a_block_is_not_sent_again() {
    for settles in [true, false] {
        let mut run = quiet(12);
        if !settles {
            assert!(run.until(|run| run.noted(Role::Alice, "sent BtcFunded")));
            // Bob does not come back.
            let end = run.world.borrow().plan.end * 1_000;
            run.processes[Role::Bob as usize].next = end + 1;
        }
        run.go();
        assert_eq!(wrong(&run, Role::Alice), None);
        let ends = run.ends();
        assert_eq!(ends.bitcoin == LegEnd::Redeemed, settles, "{ends:?}");
        let (who, bumped) = match settles {
            true => (Role::Bob, "bumped the claim"),
            false => (Role::Alice, "bumped the refund"),
        };
        assert!(run.noted(who, bumped));
        let missing = "broadcast refused: Bitcoin RPC error -25";
        assert!(!run.noted(who, missing), "{who:?}");
    }
}

/// A party's Bitcoin node has no peer while it takes the child that lifts a
/// claim or a refund. The party allows no more than that child pays, so no
/// other one follows. The peers that come later hear of the child all the same,
/// since it goes out again with the spend, whether the party still bumps or
/// not. A Core node hands over neither by itself.
#[test]
fn a_child_goes_out_again_with_its_spend() {
    for (role, name, intent, bumps) in [
        (Role::Bob, "claim", "ClaimBitcoin", true),
        (Role::Bob, "claim", "ClaimBitcoin", false),
        (Role::Alice, "refund", "RefundBitcoin", true),
    ] {
        let mut run = quiet(12);
        {
            let mut world = run.world.borrow_mut();
            let plan = world.plan.bitcoin.as_mut().unwrap();
            plan.bumps[role as usize] = Some(Bump {
                after: 60,
                feerate: 50,
                max_fee_sat: 4_400,
            });
        }
        if role == Role::Alice {
            assert!(run.until(|run| run.noted(Role::Alice, "sent BtcFunded")));
            // Bob does not come back.
            let end = run.world.borrow().plan.end * 1_000;
            run.processes[Role::Bob as usize].next = end + 1;
        }
        assert!(run.until(|run| run.noted(role, &format!("prepared {intent}"))));
        run.world.borrow_mut().set_bitcoin(role, true, false);
        let bumped = format!("bumped the {name}");
        assert!(run.until(|run| run.noted(role, &bumped)));
        if !bumps {
            run.processes[role as usize].runtime.as_mut().unwrap().bump = None;
        }
        run.world.borrow_mut().set_bitcoin(role, true, true);
        run.go();
        assert_eq!(wrong(&run, role), None, "{role:?}");
        let ends = run.ends().bitcoin;
        assert_eq!(ends == LegEnd::Redeemed, role == Role::Bob, "{ends:?}");
        let notes = run.processes[role as usize].notes.iter();
        assert_eq!(notes.filter(|note| note.starts_with(&bumped)).count(), 1);
    }
}
