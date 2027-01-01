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
        client::NomError,
    },
    runtime::{
        create_call,
        holdings::{Lag, left_behind, unreceived},
        reclaim::{Open, ReclaimError, Step, open_entries, receive_by_hand, reclaim_by_hand},
        sender,
    },
    session::{LegId, agreement::Agreement},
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
        self.step_of(&self.entry)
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

    /// What the contract has paid the account, by hand at this node.
    fn receives(&self) -> Result<Step, ReclaimError> {
        let now = self.run.world.borrow().now() / 1_000;
        receive_by_hand(None, &self.keys, &self.node, now, &mut Vec::new())
    }

    /// The time of the chain.
    fn time(&self) -> i64 {
        self.node.frontier_momentum().unwrap().timestamp as i64
    }

    /// Let the chain get to this time, which is that of a momentum.
    fn get_to(&self, time: i64) {
        while self.time() < time {
            self.pass(1);
        }
        assert_eq!(self.time(), time);
    }

    /// Lock some of the account's tokens until `expiry` with a point whose scalar
    /// it knows, for `to`. The contract can `keep` the entry from the account too.
    fn locks(&self, expiry: i64, to: Address, keep: bool) -> Hash {
        let call = contract::Call::Create {
            expiry,
            lock: POINT.lock(),
            destination: to,
            reclaim: keep.then(|| contract::Key { kind: 1, ..POINT }.lock()),
        };
        self.other(PTLC_CONTRACT, 5, call.data())
    }

    fn step_of(&self, id: &Hash) -> Result<Step, ReclaimError> {
        reclaim_by_hand(None, &self.keys, &self.node, id)
    }

    /// The entries that the account finds without an id.
    fn open(&self) -> Vec<Hash> {
        let open = open_entries(&self.keys, &self.node, None).unwrap();
        open.iter().map(|entry| entry.id).collect()
    }

    /// What each step came to until the account has the tokens, ten seconds
    /// apart. A node that does not answer is asked again. It refuses nothing.
    fn to_the_end(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        for _ in 0..60 {
            match self.step() {
                Ok(Step::Done) => return steps,
                Ok(step) => steps.push(step),
                Err(ReclaimError::Runtime(RuntimeError::Chain(NomError::Http(_)))) => (),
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

const POINT: contract::Key = contract::Key {
    kind: 2,
    secret: [7; 32],
};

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

/// The party's node goes on with a branch of its own, where the contract gives the
/// tokens back. They are not back until the chain that the others make has that.
#[test]
fn an_entry_taken_back_on_a_branch_of_its_own_is_not_back() {
    for (role, v1b) in NOM_LOCKS {
        let party = ByHand::new(v1b, role);
        party.pass_the_expiry();
        {
            let mut world = party.run.world.borrow_mut();
            let (now, fault) = (world.now(), Fault::OwnBranch(role, 5));
            world.faults.push((now, now + 30 * MINUTE, fault, false));
            world.catch_up();
        }
        let mut steps = Vec::new();
        for _ in 0..25 * 6 {
            steps.push(party.step().unwrap());
            party.pass(10);
        }
        assert_eq!(sent(&steps), (1, 1), "{role:?} {v1b} {steps:?}");
        assert!(!steps.contains(&Step::Done));
        assert_ne!(party.change(), [0, 0]);

        party.pass(6 * 60);
        let steps = party.to_the_end();
        assert_eq!(sent(&steps), (1, 1), "{role:?} {v1b} {steps:?}");
        assert_eq!(party.change(), [0, 0]);
    }
}

/// This party has just unlocked the peer's entry and has nothing left but its keys.
fn has_unlocked(v1b: bool, role: Role) -> ByHand {
    let mut run = swap(v1b);
    let unlock = match role {
        Role::Alice => "prepared UnlockShort",
        Role::Bob => "prepared UnlockLong",
    };
    assert!(run.until(|run| run.noted(role, unlock)));
    has_only_keys(run, role)
}

/// From now on, neither party does anything but this one, by hand.
fn has_only_keys(run: Run, role: Role) -> ByHand {
    let keys = Keystore::open(&run.world.borrow_mut().party(role).folder).unwrap();
    let (_, account) = place(&run, role);
    let node = format!("http://{role:?}-nom{DOMAIN}").to_lowercase();
    let node = NomClient::new(&node, Limits::default());
    ByHand {
        run,
        keys,
        node: node.unwrap(),
        entry: [0; 32],
        account,
    }
}

/// What the contract pays an Unlock comes to the account, once, and the party stays
/// until no branch can take it away. It hears no sooner that it has it all: the
/// contract may not have come to the Unlock yet. What somebody else has sent it is
/// left alone. In v1a, a Bob who has answered needs this as much as Alice.
#[test]
fn what_an_unlock_has_paid_is_received_by_hand() {
    for (v1b, role) in [
        (false, Role::Alice),
        (true, Role::Alice),
        (false, Role::Bob),
    ] {
        let mut party = has_unlocked(v1b, role);
        let peer = {
            let keys = Keystore::open(&party.run.world.borrow_mut().party(role.peer()).folder);
            (keys.unwrap(), place(&party.run, role.peer()).1)
        };
        let before = party.change();
        // The peer sends something that has nothing to do with it.
        let own = std::mem::replace(&mut party.keys, peer.0);
        let account = std::mem::replace(&mut party.account, peer.1);
        party.other(account, 5, vec![]);
        (party.keys, party.account) = (own, account);
        // The lock is gone, so that is all that `reclaim` finds.
        if role == Role::Bob {
            assert!(party.open().is_empty());
        }

        let (mut receives, mut waited) = (0, [0, 0]);
        for _ in 0..600 {
            match party.receives().unwrap() {
                Step::Done => break,
                Step::Receives(_) => receives += 1,
                Step::Waits => waited[receives] += 1,
                step => panic!("{step:?}"),
            }
            party.pass(1);
        }
        assert_eq!(receives, 1);
        assert!(waited[0] > 0 && waited[1] > 40, "{waited:?}");
        let paid = match (&party.run.world.borrow().plan.terms, role) {
            (Terms::V1a(agreement), Role::Alice) => [0, agreement.short.amount],
            (Terms::V1a(agreement), Role::Bob) => [agreement.long.amount, 0],
            (Terms::V1b(agreement), _) => [0, agreement.nom.amount],
        };
        let [znn, qsr] = party.change();
        assert_eq!(
            [znn - before[0], qsr - before[1]],
            paid.map(|amount| amount as i128)
        );
        // Once more does nothing.
        let had = blocks(&party.run, role);
        assert_eq!(party.receives().unwrap(), Step::Done);
        // An agreement can ask for more momentums on it.
        let mut terms = party.run.world.borrow().plan.terms.clone();
        match &mut terms {
            Terms::V1a(agreement) => agreement.confirmations = 40,
            Terms::V1b(agreement) => agreement.confirmations = 40,
        }
        let now = party.run.world.borrow().now() / 1_000;
        let more = receive_by_hand(Some(&terms), &party.keys, &party.node, now, &mut Vec::new());
        assert_eq!(more.unwrap(), Step::Waits);
        assert_eq!(blocks(&party.run, role), had);
    }
}

/// A node that is behind has not heard of the payment. It says so, and not that
/// there is none. So does one of another chain, if there is a journal to tell.
#[test]
fn a_node_that_is_behind_does_not_say_that_all_is_received() {
    let mut party = has_unlocked(false, Role::Alice);
    party.pass(60);
    let (node, _) = place(&party.run, Role::Alice);
    from_now_on(&party.run, Fault::NodeCutOff(Role::Alice));
    party.run.world.borrow_mut().nom.falls_back(node, 6);
    let mut terms = party.run.world.borrow().plan.terms.clone();
    let mut change = |change: &dyn Fn(&mut Agreement)| {
        let Terms::V1a(agreement) = &mut terms else {
            panic!("another profile");
        };
        change(agreement);
        terms.clone()
    };
    let terms = change(&|agreement| (agreement.timing.confirm, agreement.timing.skew) = (90, 30));
    let elsewhere = change(&|agreement| agreement.genesis = [7; 32]);
    let now = |party: &ByHand| party.run.world.borrow().now() / 1_000;
    // Each call takes the node a moment, so the time is read once.
    let says_at = |party: &ByHand, terms: Option<&Terms>, at: i64| {
        let step = receive_by_hand(terms, &party.keys, &party.node, at, &mut Vec::new());
        step.map_err(|error| error.to_string())
    };
    let says = |party: &ByHand, terms: Option<&Terms>| says_at(party, terms, now(party));
    let behind = RuntimeError::NomBehind.to_string();
    let time = party.time();
    // The agreement says how long a momentum may take. Without one, it is six minutes.
    for (known, longest) in [(Some(&terms), 120), (None, 360)] {
        party.pass(longest - (now(&party) - time));
        let at = now(&party);
        assert_eq!(left_behind(known, &party.node, at).unwrap(), None);
        assert_ne!(says_at(&party, known, at), Err(behind.clone()));
        party.pass(1);
        let since = left_behind(known, &party.node, now(&party)).unwrap();
        assert_eq!(since, Some(Lag::Since(time)));
        assert_eq!(says(&party, known), Err(behind.clone()));
    }

    party.node = NomClient::new(&format!("http://bob-nom{DOMAIN}"), Limits::default()).unwrap();
    assert_eq!(left_behind(None, &party.node, now(&party)).unwrap(), None);
    let network = RuntimeError::Network.to_string();
    assert_eq!(says(&party, Some(&elsewhere)), Err(network));
    // At a clock that is ahead, every node looks behind. What it shows is received all
    // the same, and only then it says that there may be more.
    let ahead = |party: &ByHand| {
        let now = now(party) + 10_000;
        receive_by_hand(Some(&terms), &party.keys, &party.node, now, &mut Vec::new())
    };
    assert!(matches!(ahead(&party), Ok(Step::Receives(_))));
    for settled in [Step::Waits, Step::Done] {
        assert_eq!(ahead(&party).unwrap_err().to_string(), behind);
        assert_eq!(says(&party, Some(&terms)), Ok(settled));
        party.pass(90);
    }
}

/// The contract has paid Bob's answer in a branch that then loses. If he has given it to
/// that one alone, it goes with the branch, and so do the payment and his receive of it.
/// Nothing is left to be seen then, and he is not told that he has it all. If the other
/// branch takes his answer too, the contract pays it again, and all is well.
#[test]
fn a_payment_that_a_reorganization_drops_is_not_received() {
    for has_both in [false, true] {
        let (mut dropped, mut paid_twice) = (0, 0);
        for start in 0..20 {
            let mut run = v1a::quiet(6, 2_000);
            assert!(run.until(|run| run.noted(Role::Alice, "prepared UnlockShort")));
            run.processes[1].runtime = None;
            run.world.borrow_mut().pass(15_000 + 1_000 * start);
            let splits = |run: &Run| {
                let mut world = run.world.borrow_mut();
                let (now, alice, bob) = (world.now(), false, true);
                let split = Fault::Split { alice, bob };
                world.faults.push((now, now + 110_000, split, false));
                world.catch_up();
            };
            if !has_both {
                splits(&run);
                run.world.borrow_mut().pass(12_000);
            }
            run.processes[1].next = run.world.borrow().now();
            if !run.until(|run| run.noted(Role::Bob, "prepared UnlockLong")) {
                continue;
            }
            if has_both {
                splits(&run);
            }
            let party = has_only_keys(run, Role::Bob);
            let had = party.change();
            let (mut taken, mut steps) = (Vec::new(), 0);
            let is_done = loop {
                assert!(steps < 100, "{start} {taken:?}");
                steps += 1;
                let now = party.run.world.borrow().now() / 1_000;
                match receive_by_hand(None, &party.keys, &party.node, now, &mut taken) {
                    Ok(Step::Done) => break true,
                    Err(ReclaimError::Dropped) => break false,
                    Ok(_) | Err(ReclaimError::Runtime(_)) => party.pass(5),
                    Err(error) => panic!("{error}"),
                }
            };
            if !taken.is_empty() {
                // If his branch had no momentum, the other one has taken his answer
                // after all.
                let world = party.run.world.borrow();
                let answered = world.nom.called_at(&party.account, &abi::UNLOCK);
                assert_eq!(is_done, answered.is_some(), "{start} {taken:?}");
                assert!(is_done || !has_both, "{start} {taken:?}");
                drop(world);
                assert_eq!(party.change() != had, is_done, "{start} {taken:?}");
            }
            dropped += i32::from(!is_done);
            paid_twice += i32::from(taken.len() == 2);
        }
        match has_both {
            false => assert!(dropped > 5, "{dropped}"),
            true => assert!(paid_twice > 5, "{paid_twice}"),
        }
    }
}

/// Without any copy, the seed of the account is enough: with new keys beside it, a
/// party gets what an Unlock has paid, and what it has locked itself.
#[test]
fn the_seed_of_the_account_alone_is_enough() {
    let with_new_keys = |party: &mut ByHand, role: Role| {
        let folder = party.run.world.borrow_mut().party(role).folder.clone();
        let file = std::fs::read(folder.join("keys-v1.json")).unwrap();
        let file: serde_json::Value = serde_json::from_slice(&file).unwrap();
        let seed = crate::rpc::as_hex(file["account_seed"].as_str().unwrap()).unwrap();
        party.keys = Keystore::generate(&directory(), role, &seed, None).unwrap();
        assert_eq!(party.keys.account().address(), party.account);
    };
    let mut alice = has_unlocked(false, Role::Alice);
    with_new_keys(&mut alice, Role::Alice);
    alice.pass(60);
    assert!(matches!(alice.receives(), Ok(Step::Receives(_))));

    let mut bob = ByHand::new(false, Role::Bob);
    with_new_keys(&mut bob, Role::Bob);
    bob.pass_the_expiry();
    assert_eq!(bob.open(), [bob.entry]);
    assert_eq!(sent(&bob.to_the_end()), (1, 1));
    assert_eq!(bob.change(), [0, 0]);
}

/// Nobody has to know the id. The account shows what it has locked, for as long
/// as something of it can be had, and nothing else that it has done.
#[test]
fn an_account_shows_what_it_can_take_back() {
    for (role, v1b) in NOM_LOCKS {
        let party = ByHand::new(v1b, role);
        let context = format!("{role:?} {v1b}");
        let terms = party.run.world.borrow().plan.terms.clone();
        let leg = match role {
            Role::Alice => LegId::Long,
            Role::Bob => LegId::Short,
        };
        let (_, token, _) = create_call(&terms, leg).unwrap();
        let [znn, qsr] = party.change();
        let open = open_entries(&party.keys, &party.node, None).unwrap();
        let [
            Open {
                id, amount, made, ..
            },
        ] = open[..]
        else {
            panic!("{context}: {open:?}");
        };
        assert_eq!((id, open[0].token), (party.entry, token), "{context}");
        assert_eq!(-i128::try_from(amount).unwrap(), znn + qsr, "{context}");
        assert!(made.unwrap() <= party.time(), "{context}");
        assert!(!open[0].agreed, "{context}");
        // A second one comes before it, and none of another contract does. It
        // counts from the moment at which the node has it.
        let other = party.locks(party.time() + 6_000, party.account, false);
        let mut elsewhere = PTLC_CONTRACT;
        elsewhere[19] ^= 1;
        party.other(elsewhere, 5, abi::reclaim(&party.entry));
        assert_eq!(party.open(), [other, party.entry], "{context}");
        let waits = open_entries(&party.keys, &party.node, Some(&terms)).unwrap();
        assert_eq!(waits[0].made, None, "{context}");
        party.pass(30);
        // The session's own lock is told from any other.
        let open = open_entries(&party.keys, &party.node, Some(&terms)).unwrap();
        let agreed: Vec<_> = open.iter().map(|entry| (entry.id, entry.agreed)).collect();
        let both = [(other, false), (party.entry, true)];
        assert_eq!(agreed, both, "{context}");
        // The entry leaves the contract with the Reclaim. It counts until the
        // account has received what that paid, at every moment. It is back once the
        // payment waits for the account, and not told twice then.
        party.pass_the_expiry();
        let (mut steps, mut passes) = (0, 0);
        loop {
            passes += 1;
            assert!(passes < 600, "{context}: it never ends");
            // The chain goes on between two of these.
            let paid = || {
                let (sends, _) = unreceived(&party.node, &party.account, 1).unwrap();
                sends.iter().any(|send| sender(send) == Some(PTLC_CONTRACT))
            };
            let before = paid();
            let open = open_entries(&party.keys, &party.node, None).unwrap();
            let is_back = open.iter().find(|entry| entry.id == party.entry);
            let is_back = is_back.map(|entry| entry.is_back);
            assert!(!before || is_back != Some(false), "{context}");
            // The node lists it no more once a receive of it waits for a momentum.
            let is_listed = steps == 2 || paid();
            assert!(is_back != Some(true) || is_listed, "{context}");
            assert_eq!(open[0].id, other, "{context}");
            let step = party.step().unwrap();
            match step {
                Step::Done => break assert_eq!(is_back, None, "{context}"),
                Step::Reclaims(_) => assert_eq!(is_back, Some(false), "{context}"),
                Step::Receives(_) => assert!(is_back.is_some(), "{context}"),
                Step::Waits if steps < 2 => assert!(is_back.is_some(), "{context}"),
                Step::Waits => {}
                Step::Works => panic!("{context}: it has plasma"),
            }
            steps += usize::from(step != Step::Waits);
            party.pass(1);
        }
        assert_eq!(steps, 2, "{context}");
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
/// needs a few steps for each, and says that it searches: no block waits then.
#[test]
fn an_account_without_plasma_gets_its_tokens_back() {
    // How many of the two take more than one step.
    for (rate, slow) in [(20_000, 0), (2_000, 1), (100, 2)] {
        let party = ByHand::new(false, Role::Bob);
        party.run.world.borrow_mut().nom.fused.clear();
        simulated::hash_rate(rate);
        party.pass_the_expiry();
        let steps = party.to_the_end();
        assert_eq!(sent(&steps), (1, 1), "{rate} {steps:?}");
        assert_eq!(party.change(), [0, 0]);
        let searches = steps.windows(2).filter(|pair| {
            let goes_out = matches!(pair[1], Step::Reclaims(_) | Step::Receives(_));
            goes_out && pair[0] == Step::Works
        });
        assert_eq!(searches.count(), slow, "{rate} {steps:?}");
    }
}

/// The same for what an Unlock has paid.
#[test]
fn an_account_without_plasma_receives_by_hand() {
    let party = has_unlocked(false, Role::Alice);
    party.pass(60);
    party.run.world.borrow_mut().nom.fused.clear();
    simulated::hash_rate(100);
    let had = blocks(&party.run, Role::Alice);
    let mut steps = Vec::new();
    while !matches!(steps.last(), Some(Step::Receives(_))) {
        assert!(steps.len() < 60, "{steps:?}");
        steps.push(party.receives().unwrap());
        party.pass(5);
    }
    assert!(steps.len() > 1);
    let searches = steps.iter().filter(|step| **step == Step::Works);
    assert_eq!(searches.count(), steps.len() - 1, "{steps:?}");
    assert_eq!(blocks(&party.run, Role::Alice), had + 1);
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
    assert_eq!(party.open(), [late, party.entry]);
    let mut steps = Vec::new();
    while steps.last() != Some(&Step::Done) {
        assert!(steps.len() < 60, "{steps:?}");
        party.pass(10);
        // It is there to be had until the account receives it.
        let open = party.open();
        steps.push(step().unwrap());
        if matches!(steps.last(), Some(Step::Receives(_))) {
            assert_eq!(open, [late, party.entry], "{steps:?}");
        }
    }
    assert_eq!(sent(&steps), (0, 1), "{steps:?}");
    assert_eq!(party.change(), had);
    assert_eq!(party.open(), [party.entry]);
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
    let entry = party.locks(party.time() + 60, party.account, true);
    party.pass(120);
    assert!(matches!(party.step_of(&entry), Ok(Step::Reclaims(_))));
    party.pass(60);
    assert!(matches!(party.step_of(&entry), Err(ReclaimError::Refused)));
}

/// The contract pays a Reclaim in the momentum whose time is the expiry. So one
/// goes out from then on, and one that came then was not too early.
#[test]
fn an_entry_can_be_taken_back_from_its_very_expiry_on() {
    let party = ByHand::new(false, Role::Bob);
    let expiry = party.time() + 60;
    let entry = party.locks(expiry, party.account, false);
    party.get_to(expiry - 10);
    let early = party.step_of(&entry);
    assert!(matches!(early, Err(ReclaimError::TooEarly(..))));
    party.get_to(expiry);
    assert!(matches!(party.step_of(&entry), Ok(Step::Reclaims(_))));

    let party = ByHand::new(false, Role::Bob);
    let expiry = party.time() + 60;
    let entry = party.locks(expiry, party.account, true);
    party.get_to(expiry - 10);
    let reclaim = party.other(PTLC_CONTRACT, 0, abi::reclaim(&entry));
    party.get_to(expiry + 20);
    let taken = party.node.account_block(&reclaim).unwrap().unwrap();
    assert_eq!(taken.confirmation.unwrap().momentum_timestamp, expiry);
    assert!(matches!(party.step_of(&entry), Err(ReclaimError::Refused)));
}

/// The account has two entries, and has taken one back. That says nothing about
/// the other.
#[test]
fn each_entry_is_taken_back_for_itself() {
    let party = ByHand::new(false, Role::Bob);
    let had = party.change();
    let entry = party.locks(party.time() + 60, party.account, false);
    party.pass_the_expiry();
    for (id, left) in [(entry, had), (party.entry, [0, 0])] {
        let mut steps = Vec::new();
        while steps.last() != Some(&Step::Done) {
            assert!(steps.len() < 60, "{steps:?}");
            steps.push(party.step_of(&id).unwrap());
            party.pass(10);
        }
        assert_eq!(sent(&steps), (1, 1), "{steps:?}");
        assert_eq!(party.change(), left);
    }
}

/// The id is that of the account's own ProxyUnlock, which paid somebody else. The
/// account does not get those tokens, and does not hear that it has.
#[test]
fn what_the_contract_paid_somebody_else_is_not_collected() {
    let party = ByHand::new(false, Role::Bob);
    let (_, alice) = place(&party.run, Role::Alice);
    let entry = party.locks(party.time() + 600, alice, false);
    party.pass(30);
    let kind = PointType::Secp256k1Point;
    let call = abi::proxy_unlock(&entry, &alice, kind, &POINT.secret).unwrap();
    let unlock = party.other(PTLC_CONTRACT, 0, call);
    party.pass(30);
    assert!(party.node.ptlc_entry(&entry).unwrap().is_none());
    let step = party.step_of(&unlock);
    assert!(matches!(step, Err(ReclaimError::Gone)), "{step:?}");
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
