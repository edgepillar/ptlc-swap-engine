//! What a party can take back by hand that has lost its journal.

use super::{
    older::{from_now_on, swap},
    trial::{MINUTE, SETTLED, blocks, ended, lose_the_pillars, place},
    *,
};
use crate::{
    nom::{
        PTLC_CONTRACT, QSR, ZNN,
        abi::{self, PointType},
        amount_from_u128,
        block::Template,
    },
    runtime::reclaim::{ReclaimError, Step, reclaim_by_hand},
};

/// A party that has nothing left but its keys, at its own node.
struct ByHand {
    run: Run,
    keys: Keystore,
    node: NomClient,
    entry: Hash,
    account: Address,
}

impl ByHand {
    /// The party has made its entry. From now on neither of them does anything.
    fn new(v1b: bool, role: Role) -> Self {
        let mut run = swap(v1b);
        assert!(run.until(|run| {
            let mut notes = run.processes[role as usize].notes.iter();
            notes.any(|note| note.starts_with("Create") && note.ends_with("confirmed"))
        }));
        let runtime = run.processes[role as usize].runtime.as_ref().unwrap();
        let entry = runtime.session().own_entry().unwrap();
        let keys = Keystore::open(&run.world.borrow_mut().party(role).folder).unwrap();
        let node = format!("http://{role:?}-nom{DOMAIN}").to_lowercase();
        let (_, account) = place(&run, role);
        Self {
            run,
            keys,
            node: NomClient::new(&node, Limits::default()).unwrap(),
            entry,
            account,
        }
    }

    fn step(&self) -> Result<Step, ReclaimError> {
        reclaim_by_hand(None, &self.keys, &self.node, &self.entry)
    }

    /// Let so many seconds pass on the chain.
    fn pass(&self, seconds: i64) {
        self.run.world.borrow_mut().pass(1_000 * seconds);
    }

    fn pass_the_expiry(&self) {
        let entry = self.node.ptlc_entry(&self.entry).unwrap().unwrap();
        let now = self.run.world.borrow().now() / 1_000;
        self.pass(entry.expiration_time - now + 20);
    }

    /// What each step came to until the account has the tokens, ten seconds
    /// apart. A node that does not answer is asked again.
    fn to_the_end(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        for _ in 0..60 {
            match self.step() {
                Ok(Step::Done) => return steps,
                Ok(step) => steps.push(step),
                Err(ReclaimError::Runtime(error)) if error.fails_one_action() => (),
                Err(error) => panic!("{error} after {steps:?}"),
            }
            self.pass(10);
        }
        panic!("{steps:?}");
    }

    /// Other software sends this from the account.
    fn other(&self, to: Address, amount: u128, data: Vec<u8>) -> Hash {
        let head = self.node.frontier_momentum().unwrap();
        let position = self.node.next_position(head.chain_id, &self.account);
        let block = Template::send(position.unwrap(), to, amount_from_u128(amount), ZNN, data);
        let block = self.keys.account().sign(block.with_fused_plasma(200));
        let block = block.unwrap();
        self.node.publish(&block).unwrap();
        block.hash()
    }

    /// How much the account has more than at the start, in both tokens.
    fn change(&self) -> [i128; 2] {
        let world = self.run.world.borrow();
        [ZNN, QSR].map(|token| world.nom.change(&self.account, token))
    }
}

fn sent(steps: &[Step]) -> (usize, usize) {
    let count = |is: fn(&&Step) -> bool| steps.iter().filter(is).count();
    (
        count(|step| matches!(step, Step::Reclaims(_))),
        count(|step| matches!(step, Step::Receives(_))),
    )
}

const NOM_LOCKS: [(Role, bool); 3] = [(Role::Alice, false), (Role::Bob, false), (Role::Bob, true)];

/// The keys and the entry's id are enough to have the tokens back.
#[test]
fn an_entry_is_taken_back_by_hand() {
    for (role, v1b) in NOM_LOCKS {
        let party = ByHand::new(v1b, role);
        assert_ne!(party.change(), [0, 0]);
        assert!(matches!(party.step(), Err(ReclaimError::TooEarly(..))));
        party.pass_the_expiry();
        let steps = party.to_the_end();
        assert_eq!(sent(&steps), (1, 1), "{role:?} {v1b} {steps:?}");
        assert_eq!(party.change(), [0, 0]);
        // Once more changes nothing.
        let had = blocks(&party.run, role);
        assert_eq!(party.step().unwrap(), Step::Done);
        assert_eq!(blocks(&party.run, role), had);
    }
}

/// The contract refuses a Reclaim from before the expiry, of other software.
/// Another one goes out once it is time.
#[test]
fn a_reclaim_that_came_too_early_is_sent_again() {
    let party = ByHand::new(false, Role::Bob);
    party.other(PTLC_CONTRACT, 0, abi::reclaim(&party.entry));
    party.pass(60);
    assert!(matches!(party.step(), Err(ReclaimError::TooEarly(..))));
    party.pass_the_expiry();
    let steps = party.to_the_end();
    assert_eq!(sent(&steps), (1, 1), "{steps:?}");
    assert_eq!(party.change(), [0, 0]);
}

/// Somebody else reclaims the entry too: a `run` of the newest directory, or
/// other software, maybe with a call of another contract. The contract pays
/// the first and refuses the others, whichever that is. By hand the party gets
/// what was paid.
#[test]
fn a_reclaim_of_somebody_else_is_as_good() {
    let mut elsewhere = PTLC_CONTRACT;
    elsewhere[19] ^= 1;
    let (one, other) = (PTLC_CONTRACT, elsewhere);
    for to in [&[one][..], &[one, one], &[one, one, one], &[one, other]] {
        let party = ByHand::new(false, Role::Bob);
        party.pass_the_expiry();
        for to in to {
            party.other(*to, 0, abi::reclaim(&party.entry));
        }
        let steps = party.to_the_end();
        assert_eq!(sent(&steps), (0, 1), "{to:?} {steps:?}");
        assert_eq!(party.change(), [0, 0]);
    }
    // A call of another contract alone is none.
    let party = ByHand::new(false, Role::Bob);
    party.pass_the_expiry();
    party.other(elsewhere, 0, abi::reclaim(&party.entry));
    assert_eq!(sent(&party.to_the_end()), (1, 1));
}

/// No pillar is a peer of its node, which restarts without its pool right after
/// it took a block. The block goes out again.
#[test]
fn a_reclaim_by_hand_survives_a_node_that_forgets() {
    for receives in [false, true] {
        let party = ByHand::new(false, Role::Bob);
        party.pass_the_expiry();
        let is_lost = |step: &Step| match receives {
            true => matches!(step, Step::Receives(_)),
            false => matches!(step, Step::Reclaims(_)),
        };
        let mut steps = Vec::new();
        for _ in 0..30 {
            // The Reclaim gets through first.
            if !receives || party.node.ptlc_entry(&party.entry).unwrap().is_none() {
                lose_the_pillars(&party.run, Role::Bob, MINUTE);
            }
            steps.push(party.step().unwrap());
            if is_lost(steps.last().unwrap()) {
                break;
            }
            party.pass(10);
        }
        assert!(is_lost(steps.last().unwrap()), "{receives} {steps:?}");
        {
            let mut world = party.run.world.borrow_mut();
            let now = world.now();
            let fault = Fault::NodeStops(Role::Bob);
            world.faults.push((now, now + 20_000, fault, false));
            world.catch_up();
        }
        steps.extend(party.to_the_end());
        let expected = if receives { (1, 2) } else { (2, 1) };
        assert_eq!(sent(&steps), expected, "{steps:?}");
        assert_eq!(party.change(), [0, 0]);
    }
}

/// A step takes a while, and the chain goes on meanwhile. Whatever comes
/// between two of its calls, it does not take the entry for gone.
#[test]
fn what_comes_during_a_step_does_not_read_as_gone() {
    let node = |name: &str| {
        let url = format!("http://{name}-nom{DOMAIN}");
        NomClient::new(&url, Limits::default()).unwrap()
    };
    let after = |party: &ByHand, wait: i64, calls_take: (i64, i64)| {
        let mut world = party.run.world.borrow_mut();
        world.pass(wait);
        world.party(Role::Bob).calls_take = calls_take;
    };
    for start in 0..60 {
        // A `run` at another node reclaims the entry. This one hears of that
        // only once a momentum has it, and the entry is gone by then.
        let mut party = ByHand::new(false, Role::Bob);
        party.pass_the_expiry();
        party.node = node("alice");
        party.other(PTLC_CONTRACT, 0, abi::reclaim(&party.entry));
        party.node = node("bob");
        after(&party, 300 * start, (900, 1_100));
        let step = party.step();
        assert!(step.is_ok(), "{start} {step:?}");

        // The contract makes the entry. That takes two momentums to be seen.
        let party = ByHand::new(false, Role::Bob);
        party.run.world.borrow_mut().pass(300 * start);
        let expiry = party.run.world.borrow().now() / 1_000 + 600;
        let (kind, point) = (PointType::Bip340, party.keys.lock().verification_key());
        let call = abi::create(expiry, kind, &point.to_bytes(), &party.account).unwrap();
        let entry = party.other(PTLC_CONTRACT, 5, call);
        after(&party, 0, (1_800, 2_200));
        let step = reclaim_by_hand(None, &party.keys, &party.node, &entry);
        let is_there = matches!(step, Ok(Step::Waits) | Err(ReclaimError::TooEarly(..)));
        assert!(is_there, "{start} {step:?}");
    }
}

/// The receive has to be six momentums deep, or as deep as the agreement says.
#[test]
fn the_tokens_are_back_once_no_branch_can_take_them() {
    let deep = |known: Option<u64>| {
        let party = ByHand::new(false, Role::Bob);
        let mut terms = party.run.world.borrow().plan.terms.clone();
        if let (Terms::V1a(agreement), Some(depth)) = (&mut terms, known) {
            agreement.confirmations = depth;
        }
        let known = known.map(|_| (&terms, None));
        party.pass_the_expiry();
        for _ in 0..60 {
            let step = reclaim_by_hand(known, &party.keys, &party.node, &party.entry);
            if step.unwrap() == Step::Done {
                let top = party.node.frontier_account_block(&party.account);
                return top.unwrap().unwrap().confirmation.unwrap().confirmations;
            }
            party.pass(5);
        }
        panic!("never done");
    };
    assert_eq!(deep(None), 6);
    assert_eq!(deep(Some(2)), 6);
    assert_eq!(deep(Some(9)), 9);
}

/// Without fused plasma, both blocks pay with proof of work. A slow machine
/// needs a few steps for each.
#[test]
fn an_account_without_plasma_gets_its_tokens_back() {
    for rate in [20_000, 2_000] {
        let party = ByHand::new(false, Role::Bob);
        party.run.world.borrow_mut().nom.fused.clear();
        simulated::hash_rate(rate);
        party.pass_the_expiry();
        let steps = party.to_the_end();
        assert_eq!(sent(&steps), (1, 1), "{rate} {steps:?}");
        assert_eq!(party.change(), [0, 0]);
    }
}

/// The contract refuses a Create that comes after its expiry, and pays it back.
/// `run` can name one too that no momentum has yet.
#[test]
fn a_create_that_came_too_late_is_collected() {
    let party = ByHand::new(true, Role::Bob);
    let had = party.change();
    let expiry = party.run.world.borrow().now() / 1_000 + 1;
    let Terms::V1b(agreement) = party.run.world.borrow().plan.terms.clone() else {
        panic!("another profile");
    };
    let (point, to) = (agreement.adaptor, party.account);
    let call = abi::create(expiry, PointType::Secp256k1Point, &point, &to).unwrap();
    let late = party.other(PTLC_CONTRACT, 5, call);
    let step = || reclaim_by_hand(None, &party.keys, &party.node, &late);
    assert!(matches!(step(), Ok(Step::Waits)));
    let mut steps = Vec::new();
    while steps.last() != Some(&Step::Done) {
        assert!(steps.len() < 60, "{steps:?}");
        party.pass(10);
        steps.push(step().unwrap());
    }
    assert_eq!(sent(&steps), (0, 1), "{steps:?}");
    assert_eq!(party.change(), had);
}

/// A node that is behind has not heard of the Create. That does not mean that
/// there is nothing to take back.
#[test]
fn a_node_that_is_behind_does_not_say_that_the_entry_is_gone() {
    let party = ByHand::new(false, Role::Bob);
    party.pass_the_expiry();
    let (node, _) = place(&party.run, Role::Bob);
    from_now_on(&party.run, Fault::NodeCutOff(Role::Bob));
    party.run.world.borrow_mut().nom.falls_back(node, 2);
    assert!(matches!(party.step(), Err(ReclaimError::Unknown)));
}

/// go-zenon has entries with a lock of their own on taking them back. The
/// engine makes none. One Reclaim shows it, and no other follows.
#[test]
fn an_entry_that_the_contract_keeps_is_left_alone() {
    let party = ByHand::new(false, Role::Bob);
    let expiry = party.run.world.borrow().now() / 1_000 + 60;
    let (kind, secret) = (1, [7; 32]);
    let lock = contract::Key { kind, secret }.lock();
    let call = contract::Call::Create {
        expiry,
        lock: lock.clone(),
        destination: party.account,
        reclaim: Some(lock),
    };
    let entry = party.other(PTLC_CONTRACT, 5, call.data());
    party.pass(120);
    let step = || reclaim_by_hand(None, &party.keys, &party.node, &entry);
    assert!(matches!(step(), Ok(Step::Reclaims(_))));
    party.pass(60);
    assert!(matches!(step(), Err(ReclaimError::Refused)));
}

/// There is nothing to take back of an entry that the peer has taken, that
/// another account made, or that the journal knows.
#[test]
fn nothing_is_taken_back_by_hand_that_is_not_there() {
    let party = ByHand::new(true, Role::Bob);
    let world = Rc::clone(&party.run.world);
    let folder = world.borrow_mut().party(Role::Alice).folder.clone();
    let alice = Keystore::open(&folder).unwrap();
    party.pass_the_expiry();
    let of = |known, keys, id: &Hash| reclaim_by_hand(known, keys, &party.node, id);
    let not_hers = of(None, &alice, &party.entry);
    assert!(matches!(not_hers, Err(ReclaimError::NotOurs)));
    let never = of(None, &party.keys, &[9; 32]);
    assert!(matches!(never, Err(ReclaimError::Unknown)));
    let terms = world.borrow().plan.terms.clone();
    let known = of(Some((&terms, Some(party.entry))), &party.keys, &party.entry);
    assert!(matches!(known, Err(ReclaimError::Known)));
    let mut other = terms.clone();
    if let Terms::V1b(agreement) = &mut other {
        agreement.genesis = [7; 32];
    }
    let elsewhere = of(Some((&other, None)), &party.keys, &party.entry);
    let network = ReclaimError::Runtime(RuntimeError::Network);
    assert_eq!(elsewhere.unwrap_err().to_string(), network.to_string());
    // A journal that knows of no entry is no hindrance.
    let step = of(Some((&terms, None)), &party.keys, &party.entry);
    assert!(matches!(step, Ok(Step::Reclaims(_))));

    // Alice has taken his entry.
    let mut party = ByHand::new(false, Role::Bob);
    party.run.go();
    assert_eq!(ended(&party.run, Role::Alice), SETTLED);
    assert!(matches!(party.step(), Err(ReclaimError::Gone)));
}
