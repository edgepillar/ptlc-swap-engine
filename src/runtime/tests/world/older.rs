//! A party that goes on from an older copy of its session directory.

use std::fs;

use super::{
    trial::{MINUTE, SETTLED, blocks, ended, lose_the_pillars, place},
    *,
};
use crate::nom::PTLC_CONTRACT;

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
pub(super) fn from_now_on(run: &Run, fault: Fault) {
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

pub(super) fn swap(v1b: bool) -> Run {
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

/// The end of a party's journal is damaged, and it goes on from what is left. If
/// that lacks its lock, it ends and names it. Otherwise the swap settles, also
/// for a Bob who has to answer: with a journal that nobody could open, he would
/// lose his leg.
#[test]
fn a_repaired_journal_goes_on_with_the_swap() {
    let mut without = 0;
    for (role, v1b, moment) in [
        (Role::Alice, false, "prepared CreateLong"),
        (Role::Alice, false, "sent LongFunded"),
        (Role::Alice, false, "prepared UnlockShort"),
        (Role::Bob, false, "prepared CreateShort"),
        (Role::Bob, false, "sent ShortFunded"),
        (Role::Bob, false, "prepared UnlockLong"),
        (Role::Alice, true, "prepared FundBitcoin"),
        (Role::Alice, true, "sent BtcFunded"),
        (Role::Alice, true, "prepared UnlockShort"),
        (Role::Bob, true, "sent NomFunded"),
        (Role::Bob, true, "prepared ClaimBitcoin"),
    ] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(role, moment)));
        let (journal, mut bytes) = copy(&run, role);
        let damaged = bytes.len() - 40;
        bytes[damaged] ^= 1;
        go_on_from(&mut run, role, &(journal.clone(), bytes));
        let folder = journal.parent().unwrap();
        assert!(SessionJournal::open(folder).is_err());
        assert!(SessionJournal::repair(folder).unwrap().is_some());
        // The lock can be the last event, or there is another one after it.
        let left = SessionJournal::open(folder).unwrap();
        let lacks_the_lock = left.prepared_sends().is_empty();
        drop(left);
        without += usize::from(lacks_the_lock);
        let context = format!("{role:?} {v1b} {moment}");
        if lacks_the_lock {
            assert!(run.until(|run| refused(run, role)), "{context}");
            assert_eq!(locks(&run, role), 1, "{context}");
            continue;
        }
        run.go();
        for party in PARTIES {
            assert_eq!(ended(&run, party), SETTLED, "{context}");
        }
        assert_eq!(locks(&run, role), 1, "{context}");
    }
    assert_eq!(without, 2);
}

/// Bob told Alice of his entry, and she took it. The copy that he goes on from is
/// older than that message, and has never seen the entry. He builds the message
/// again, which is the same, and reads `t` from her Unlock. Before, he waited for
/// an entry that was gone, and lost his leg without a word.
#[test]
fn a_bob_whose_copy_never_saw_his_entry_still_answers() {
    for moment in ["prepared CreateShort", "CreateShort confirmed"] {
        for minutes in [0, 3, 8] {
            let mut run = swap(false);
            assert!(run.until(|run| run.noted(Role::Bob, moment)));
            let older = copy(&run, Role::Bob);
            assert!(run.until(|run| run.noted(Role::Bob, "sent ShortFunded")));
            // He is away from here on.
            run.processes[1].runtime = None;
            run.processes[1].next = i64::MAX;
            assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
            let back = run.world.borrow().now() + minutes * MINUTE;
            go_on_from(&mut run, Role::Bob, &older);
            run.processes[1].next = back;
            run.go();
            for party in PARTIES {
                assert_eq!(ended(&run, party), SETTLED, "{moment} {minutes}");
            }
            assert_eq!(locks(&run, Role::Bob), 1);
        }
    }
}
