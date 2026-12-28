//! A party that goes on from an older copy of its session directory.

use std::fs;

use super::{
    trial::{MINUTE, SETTLED, blocks, ended, lose_the_pillars, place},
    *,
};
use crate::{
    nom::{
        PTLC_CONTRACT, QSR, ZNN, abi,
        block::{Template, USER_SEND},
    },
    runtime::reclaim::{ReclaimError, Step, reclaim_by_hand},
};

/// What `run` ends with.
const REFUSED: &str = "this directory is an older copy";

/// The four locks: whose it is, the profile, a note from before it, and one from
/// after it.
const LOCKS: [(Role, bool, &str, &str); 4] = [
    (Role::Alice, false, "sent Offer", "sent LongFunded"),
    (Role::Bob, false, "sent Accept", "sent ShortFunded"),
    (Role::Alice, true, "sent Offer", "sent BtcFunded"),
    (Role::Bob, true, "sent Accept", "sent NomFunded"),
];

/// A fault that stays.
fn from_now_on(run: &Run, fault: Fault) {
    let mut world = run.world.borrow_mut();
    let (now, end) = (world.now(), world.plan.end * 1_000);
    world.faults.push((now, end, fault, false));
    world.catch_up();
}

fn both_away_until(run: &mut Run, time: i64) {
    for process in &mut run.processes {
        process.next = time;
    }
}

/// The journal of a party, to put back later.
fn copy(run: &Run, role: Role) -> (PathBuf, Vec<u8>) {
    let journal = run.world.borrow_mut().party(role).folder.clone();
    let journal = journal.join("session-v1.journal");
    let bytes = fs::read(&journal).unwrap();
    (journal, bytes)
}

/// Stop the party's process, and go on from `copy`.
fn go_on_from(run: &mut Run, role: Role, (journal, bytes): &(PathBuf, Vec<u8>)) {
    let process = &mut run.processes[role as usize];
    (process.runtime, process.finished) = (None, None);
    fs::write(journal, bytes).unwrap();
}

fn refused(run: &Run, role: Role) -> bool {
    run.processes[role as usize].last.contains(REFUSED)
}

fn swap(v1b: bool) -> Run {
    match v1b {
        true => v1b::quiet(1),
        false => v1a::quiet(2, 2_000),
    }
}

/// How often a party has prepared its lock, in all of its processes.
fn locks(run: &Run, role: Role) -> usize {
    let notes = run.processes[role as usize].notes.iter();
    let lock = ["prepared Create", "prepared FundBitcoin"];
    notes
        .filter(|note| lock.iter().any(|lock| note.starts_with(lock)))
        .count()
}

/// The copy is from before the lock. The party would lock its funds again and
/// follow the second lock alone, while the peer takes the first. It locks
/// nothing, however often it is started, and the newest copy ends the swap.
#[test]
fn an_older_copy_locks_nothing_again() {
    for (role, v1b, first, lock) in LOCKS {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(role, first)));
        let older = copy(&run, role);
        assert!(run.until(|run| run.noted(role, lock)));
        let newest = copy(&run, role);
        go_on_from(&mut run, role, &older);
        assert!(run.until(|run| refused(run, role)), "{role:?} {v1b}");
        let world = Rc::clone(&run.world);
        let start = world.borrow().now();
        let had = blocks(&run, role);
        assert!(run.until(|run| refused(run, role) && world.borrow().now() > start + MINUTE));
        let context = format!("{role:?} {v1b}: {:#?}", run.processes[role as usize].notes);
        assert_eq!(
            (locks(&run, role), blocks(&run, role)),
            (1, had),
            "{context}"
        );
        go_on_from(&mut run, role, &newest);
        run.go();
        assert_eq!(ended(&run, Role::Alice), SETTLED, "{context}");
        assert_eq!(locks(&run, role), 1, "{context}");
    }
}

/// Past the deadline, the party would lock nothing more, and end as if it had
/// never locked anything. A node that is behind shows its lock all the same. If
/// another process locked after this one had looked, it reads of it at the end.
#[test]
fn an_older_copy_does_not_end_as_if_nothing_were_locked() {
    for (role, v1b, first, lock) in LOCKS {
        for (is_behind, has_looked) in [(false, false), (true, false), (false, true)] {
            let mut run = swap(v1b);
            assert!(run.until(|run| run.noted(role, first)));
            let older = copy(&run, role);
            assert!(run.until(|run| run.noted(role, lock)));
            let end = run.world.borrow().plan.end * 1_000;
            if is_behind {
                from_now_on(&run, Fault::NodeCutOff(role));
            }
            both_away_until(&mut run, end - 10 * MINUTE);
            go_on_from(&mut run, role, &older);
            if has_looked {
                let started = |run: &Run| run.processes[role as usize].runtime.is_some();
                assert!(run.until(started));
                let runtime = &mut run.processes[role as usize].runtime;
                runtime.as_mut().unwrap().look.done = true;
            }
            let context = format!("{role:?} {v1b} {is_behind} {has_looked}");
            assert!(run.until(|run| refused(run, role)), "{context}");
            run.go();
            let process = &run.processes[role as usize];
            assert_eq!(process.finished, None, "{context}");
        }
    }
}

/// Alice's Bitcoin node has lost her wallet with her disk, so nobody can tell
/// whether she has funded. She reads that before `run` ends, which waits for
/// ten minutes for the wallet.
#[test]
fn an_end_that_nobody_could_check_says_so() {
    let mut run = swap(true);
    assert!(run.until(|run| run.noted(Role::Alice, "sent Offer")));
    let older = copy(&run, Role::Alice);
    assert!(run.until(|run| run.noted(Role::Alice, "sent BtcFunded")));
    let end = run.world.borrow().plan.end * 1_000;
    let start = end - 60 * MINUTE;
    {
        let mut world = run.world.borrow_mut();
        let core = &mut world.bitcoin.as_mut().unwrap().nodes[0];
        (core.loaded, core.wallet_file) = (false, false);
    }
    both_away_until(&mut run, start);
    go_on_from(&mut run, Role::Alice, &older);
    let world = Rc::clone(&run.world);
    assert!(run.until(|_| world.borrow().now() > start + 9 * MINUTE));
    let alice = &run.processes[0];
    assert_eq!(alice.finished, None);
    assert!(alice.last.contains("Wallet file"), "{}", alice.last);
    run.go();
    assert!(run.noted(Role::Alice, "nobody could see whether the keys"));
    let took = run.processes[0].finished_at - start;
    assert!((10 * MINUTE..12 * MINUTE).contains(&took), "{took}");
}

/// The keys were in a swap that is over, and Alice's `t` is out, whichever
/// profile either swap has. Her first call of the contract says so: in v1a her
/// Create, which names her lock key, and in v1b her Unlock, which shows `t`.
#[test]
fn keys_that_were_in_a_swap_lock_nothing_in_another() {
    for (first, then) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        // Its nodes serve both profiles.
        let mut run = swap(true);
        let folders = PARTIES.map(|role| run.world.borrow_mut().party(role).folder.clone());
        let terms = {
            let keys = folders
                .each_ref()
                .map(|folder| Keystore::open(folder).unwrap());
            let mut tokens = v1a::agreement(&mut Rng::new(7), [&keys[0], &keys[1]]);
            tokens.confirmations = 2;
            [Terms::V1a(tokens), run.world.borrow().plan.terms.clone()]
        };
        let begin = |role: Role, terms: &Terms| {
            let folder = &folders[role as usize];
            fs::remove_file(folder.join("session-v1.journal")).unwrap();
            let _ = fs::remove_file(folder.join("chain-watch-v1.json"));
            SessionJournal::begin(folder, role, terms.clone()).unwrap();
        };
        for role in PARTIES {
            begin(role, &terms[first]);
        }
        run.go();
        assert_eq!(ended(&run, Role::Alice), SETTLED);
        let process = &mut run.processes[0];
        (process.runtime, process.finished) = (None, None);
        begin(Role::Alice, &terms[then]);
        // It starts, and has its first round.
        for _ in 0..2 {
            run.turn(Role::Alice);
        }
        let last = &run.processes[0].last;
        let (_, account) = place(&run, Role::Alice);
        let world = run.world.borrow();
        let mut chain = world.nom.longest().ledger.chain(&account).iter();
        let call = chain.find(|block| block.to == PTLC_CONTRACT).unwrap();
        let call = format!("block {} ", encode::hex(&call.hash));
        let is_refused = last.starts_with(&call) && last.contains(REFUSED);
        assert!(is_refused, "{first} {then}: {last}");
    }
}

/// The copy knows of the Create, and not of the block that took its place. The
/// party would wait for its Create, and sign a third one from the expiry on,
/// while the second holds its funds. It reads of that when it starts, also
/// between its deadline and the expiry, when it could still look for the newest
/// copy. If the other block came later, it reads of it before it signs.
#[test]
fn an_older_copy_does_not_replace_a_create_that_was_replaced() {
    for (role, v1b, before) in [
        (Role::Alice, false, "sent Offer"),
        (Role::Bob, false, "sent LongFunded"),
        (Role::Bob, true, "sent BtcFunded"),
    ] {
        // When it goes on, in minutes from the expiry of Bob's entry.
        let times = [None, Some(-3), Some(1)];
        for (has_looked, after) in [false, true]
            .into_iter()
            .flat_map(|has| times.map(|at| (has, at)))
        {
            let mut run = swap(v1b);
            assert!(run.until(|run| run.noted(Role::Alice, before)));
            lose_the_pillars(&run, role, 3 * MINUTE);
            assert!(run.until(|run| run.noted(role, "prepared Create")));
            let older = copy(&run, role);
            let replaced = |run: &Run| {
                let mut notes = run.processes[role as usize].notes.iter();
                notes.any(|note| note.starts_with("replaced") && note.contains("Create"))
            };
            assert!(run.until(replaced));
            let newest = copy(&run, role);
            let had = blocks(&run, role);
            if let Some(minutes) = after {
                let expiry = trial::expiry(&run.world.borrow());
                both_away_until(&mut run, 1_000 * expiry + minutes * MINUTE);
            }
            go_on_from(&mut run, role, &older);
            if has_looked {
                let started = |run: &Run| run.processes[role as usize].runtime.is_some();
                assert!(run.until(started));
                let runtime = &mut run.processes[role as usize].runtime;
                runtime.as_mut().unwrap().look.done = true;
            }
            let context = format!("{role:?} {v1b} {has_looked} {after:?}");
            let started = |run: &Run| run.processes[role as usize].runtime.is_some();
            assert!(has_looked || run.until(started), "{context}");
            let start = run.world.borrow().now();
            assert!(run.until(|run| refused(run, role)), "{context}");
            let took = run.world.borrow().now() - start;
            assert!(has_looked || took < MINUTE / 2, "{context} {took}");
            assert_eq!(blocks(&run, role), had, "{context}");
            go_on_from(&mut run, role, &newest);
            run.go();
            let lost = run.processes.iter().any(|process| process.lost);
            assert!(!lost, "{context}");
            if after.is_none() {
                assert_eq!(ended(&run, Role::Alice), SETTLED, "{context}");
            }
        }
    }
}

/// The copy is from between the lock and the message that names it, which the
/// party builds again. The peer keeps the first. In v1a, Bob takes `t` from
/// the pre-signature that Alice completes, and from no other for his entry.
#[test]
fn a_message_that_is_built_again_is_the_same() {
    let messages = |run: &Run, role: Role| match &run.processes[role as usize].runtime {
        Some(runtime) => runtime.journal.sent().to_vec(),
        None => Vec::new(),
    };
    for (role, v1b, lock, sent) in [
        (Role::Alice, false, "prepared CreateLong", "sent LongFunded"),
        (Role::Bob, false, "prepared CreateShort", "sent ShortFunded"),
        (Role::Alice, true, "prepared FundBitcoin", "sent BtcFunded"),
        (Role::Bob, true, "CreateShort confirmed", "sent NomFunded"),
    ] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(role, lock)));
        let older = copy(&run, role);
        assert!(run.until(|run| run.noted(role, sent)));
        let first = messages(&run, role);
        go_on_from(&mut run, role, &older);
        assert!(run.until(|run| messages(run, role).len() == first.len()));
        assert_eq!(messages(&run, role), first, "{role:?} {v1b}");
        run.go();
        for party in [Role::Alice, Role::Bob] {
            assert_eq!(ended(&run, party), SETTLED, "{role:?} {v1b}");
        }
    }
}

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

/// Other software sent a Reclaim before the expiry, which the contract refused.
/// Another one goes out once it is time.
#[test]
fn a_reclaim_that_came_too_early_is_sent_again() {
    let party = ByHand::new(false, Role::Bob);
    let head = party.node.frontier_momentum().unwrap();
    let position = party.node.next_position(head.chain_id, &party.account);
    let call = abi::reclaim(&party.entry);
    let early = Template::send(position.unwrap(), PTLC_CONTRACT, [0; 32], ZNN, call);
    let quote = party
        .node
        .plasma_quote(&party.account, USER_SEND, &PTLC_CONTRACT, &early.data)
        .unwrap();
    let early = early.with_fused_plasma(quote.fused_with_margin().unwrap());
    let early = party.keys.account().sign(early).unwrap();
    party.node.publish(&early).unwrap();
    party.pass(60);
    assert!(matches!(party.step(), Err(ReclaimError::TooEarly(..))));
    party.pass_the_expiry();
    let steps = party.to_the_end();
    assert_eq!(sent(&steps), (1, 1), "{steps:?}");
    assert_eq!(party.change(), [0, 0]);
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
    assert!(matches!(never, Err(ReclaimError::Gone)));
    let terms = world.borrow().plan.terms.clone();
    let known = of(Some((&terms, Some(party.entry))), &party.keys, &party.entry);
    assert!(matches!(known, Err(ReclaimError::Known)));
    let mut other = terms.clone();
    if let Terms::V1b(agreement) = &mut other {
        agreement.genesis = [7; 32];
    }
    let elsewhere = of(Some((&other, None)), &party.keys, &party.entry);
    assert!(matches!(
        elsewhere,
        Err(ReclaimError::Runtime(RuntimeError::Network))
    ));
    // A journal that knows of no entry is no hindrance.
    let step = of(Some((&terms, None)), &party.keys, &party.entry);
    assert!(matches!(step, Ok(Step::Reclaims(_))));

    // Alice has taken his entry.
    let mut party = ByHand::new(false, Role::Bob);
    party.run.go();
    assert_eq!(ended(&party.run, Role::Alice), SETTLED);
    assert!(matches!(party.step(), Err(ReclaimError::Gone)));
}
