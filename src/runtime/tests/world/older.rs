//! A party that goes on from an older copy of its session directory.

use std::fs;

use super::{
    trial::{MINUTE, SETTLED, blocks, ended, lose_the_pillars, place},
    *,
};
use crate::nom::PTLC_CONTRACT;

/// What `run` ends with.
const REFUSED: &str = "this directory is an older copy";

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
    for (role, v1b, first, lock) in [
        (Role::Alice, false, "sent Offer", "sent LongFunded"),
        (Role::Bob, false, "sent Accept", "sent ShortFunded"),
        (Role::Alice, true, "sent Offer", "sent BtcFunded"),
        (Role::Bob, true, "sent Accept", "sent NomFunded"),
    ] {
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
/// never locked anything.
#[test]
fn an_older_copy_does_not_end_as_if_nothing_were_locked() {
    for (role, v1b, first, lock) in [
        (Role::Bob, false, "sent Accept", "prepared CreateShort"),
        (Role::Alice, true, "sent Offer", "prepared FundBitcoin"),
    ] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(role, first)));
        let older = copy(&run, role);
        assert!(run.until(|run| run.noted(role, lock)));
        // Neither of them does anything until both locks have expired.
        let end = run.world.borrow().plan.end * 1_000;
        for process in &mut run.processes {
            process.next = end - 10 * MINUTE;
        }
        go_on_from(&mut run, role, &older);
        assert!(run.until(|run| refused(run, role)), "{role:?} {v1b}");
        run.go();
        let process = &run.processes[role as usize];
        assert_eq!(process.finished, None, "{:#?}", process.notes);
    }
}

/// The keys were in a swap that is over, and Alice's `t` is out. Her first
/// call of the contract says so: in v1a her Create, which names her lock key,
/// and in v1b her Unlock, which shows `t`.
#[test]
fn keys_that_were_in_a_swap_lock_nothing_in_another() {
    for v1b in [false, true] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(Role::Alice, "sent Offer")));
        let older = copy(&run, Role::Alice);
        run.go();
        assert_eq!(ended(&run, Role::Alice), SETTLED);
        go_on_from(&mut run, Role::Alice, &older);
        // It starts, and has its first round.
        for _ in 0..2 {
            run.turn(Role::Alice);
        }
        let last = &run.processes[0].last;
        assert!(refused(&run, Role::Alice), "{v1b}: {last}");
        let (_, account) = place(&run, Role::Alice);
        let world = run.world.borrow();
        let mut chain = world.nom.longest().ledger.chain(&account).iter();
        let call = chain.find(|block| block.to == PTLC_CONTRACT).unwrap();
        let call = format!("block {} ", encode::hex(&call.hash));
        assert!(last.starts_with(&call), "{v1b}: {last}");
    }
}

/// The copy knows of the Create, and not of the block that took its place. A
/// third one would lock the funds again.
#[test]
fn an_older_copy_does_not_replace_a_create_that_was_replaced() {
    let mut run = swap(false);
    lose_the_pillars(&run, Role::Alice, 3 * MINUTE);
    assert!(run.until(|run| run.noted(Role::Alice, "prepared CreateLong")));
    let older = copy(&run, Role::Alice);
    let replaced = |run: &Run| {
        let mut notes = run.processes[0].notes.iter();
        notes.any(|note| note.starts_with("replaced") && note.contains("CreateLong"))
    };
    assert!(run.until(replaced));
    let newest = copy(&run, Role::Alice);
    let had = blocks(&run, Role::Alice);
    go_on_from(&mut run, Role::Alice, &older);
    assert!(run.until(|run| refused(run, Role::Alice)));
    assert_eq!(blocks(&run, Role::Alice), had);
    go_on_from(&mut run, Role::Alice, &newest);
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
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
