//! A Bob whose node does not show him the Unlock of his entry, in the world.

use super::{
    trial::{SETTLED, ended},
    *,
};
use crate::{nom::PTLC_CONTRACT, session::LegEnd};

pub(super) const NOTE: &str = "someone took our entry, and the NoM node shows no Unlock of it.";

/// Where he looks for an Unlock: in Alice's account, and in the contract's.
fn places(run: &Run) -> [Address; 2] {
    let alice = run.world.borrow_mut().party(Role::Alice).account;
    [alice, PTLC_CONTRACT]
}

/// A quiet swap up to where Bob's entry is there. From then on his node does not
/// list the blocks of these.
fn without(v1b: bool, which: &[usize]) -> Run {
    let mut run = match v1b {
        true => v1b::quiet(1),
        false => v1a::quiet(2, 2_000),
    };
    assert!(run.until(|run| run.noted(Role::Bob, "CreateShort confirmed")));
    let accounts = which.iter().map(|index| places(&run)[*index]).collect();
    run.world.borrow_mut().hides = Some((Role::Bob, accounts));
    run
}

fn hidden(v1b: bool) -> Run {
    without(v1b, &[0, 1])
}

/// Either place is enough.
#[test]
fn bob_finds_an_unlock_in_the_place_that_is_left() {
    for v1b in [false, true] {
        for which in [0, 1] {
            let mut run = without(v1b, &[which]);
            run.go();
            assert_eq!(ended(&run, Role::Bob), SETTLED, "{v1b} {which}");
            let failed = "one of two searches for the Unlock failed: NoM RPC error";
            assert!(run.noted(Role::Bob, failed), "{v1b} {which}");
            assert!(!run.noted(Role::Bob, NOTE), "{v1b} {which}");
        }
    }
}

/// Alice has both legs in the end. He reads of it while he can still answer,
/// and again when it is over.
#[test]
fn bob_reads_that_he_misses_an_unlock() {
    for v1b in [false, true] {
        let mut run = hidden(v1b);
        assert!(run.until(|run| run.noted(Role::Bob, NOTE)));
        let bob = run.processes[1].runtime.as_ref().unwrap();
        let until = bob.session().unlock_unseen_until(false).unwrap();
        let now = run.world.borrow().now() / 1_000;
        assert!(now + 60 < until, "{now} {until}");
        let told = format!("before {}", crate::session::status::utc(until));
        assert!(run.processes[1].notes.last().unwrap().ends_with(&told));
        run.go();
        // In v1b he sees that the bitcoin went back to her.
        let hers = [LegEnd::LeftOpen, LegEnd::Reclaimed][usize::from(v1b)];
        assert_eq!(ended(&run, Role::Bob), (hers, LegEnd::Redeemed));
        let summary = |role: Role| run.processes[role as usize].finished.unwrap();
        assert!(summary(Role::Bob).is_loss(Role::Bob));
        assert!(!summary(Role::Alice).is_loss(Role::Alice));
        // `status` says it too.
        let says_loss = |role: Role| {
            let folder = run.world.borrow_mut().party(role).folder.clone();
            let view = SessionJournal::view(&folder).unwrap();
            let now = run.world.borrow().now() / 1_000;
            crate::session::status::report(&view, now).contains("\n  loss: the peer took")
        };
        assert!(says_loss(Role::Bob) && !says_loss(Role::Alice));
    }
}

/// With another node he finds it, and gets his leg.
#[test]
fn another_node_shows_bob_the_unlock() {
    for v1b in [false, true] {
        let mut run = hidden(v1b);
        assert!(run.until(|run| run.noted(Role::Bob, NOTE)));
        run.world.borrow_mut().hides = None;
        run.processes[1].runtime = None;
        run.go();
        assert_eq!(ended(&run, Role::Bob), SETTLED);
        assert_eq!(ended(&run, Role::Alice), SETTLED);
        assert!(!run.processes[1].finished.unwrap().is_loss(Role::Bob));
    }
}

/// An entry that he took back himself is no loss, and he reads of none.
#[test]
fn an_entry_that_bob_took_back_is_no_loss() {
    for v1b in [false, true] {
        let mut run = hidden(v1b);
        let alice = run.processes[0].runtime.as_mut().unwrap();
        alice.withhold(Intent::UnlockShort);
        run.go();
        let summary = run.processes[1].finished.unwrap();
        assert_eq!(summary.short, LegEnd::Reclaimed);
        assert!(!summary.is_loss(Role::Bob));
        assert!(!run.noted(Role::Bob, NOTE));
    }
}

/// In v1b, Alice knows `t` from the start, and can take his entry before he has
/// seen it live. He reads of that too, and `run` ends once her refund is final.
#[test]
fn bob_reads_of_an_entry_that_he_never_saw() {
    for shows in [false, true] {
        let mut run = v1b::quiet_with(1, 6);
        assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort")));
        let alice = run.processes[0].runtime.as_mut().unwrap();
        alice.withhold(Intent::UnlockShort);
        let hides = Some((Role::Bob, places(&run).to_vec()));
        let (keys, to) = {
            let mut world = run.world.borrow_mut();
            world.hides = hides;
            let alice = world.party(Role::Alice);
            (Keystore::open(&alice.folder).unwrap(), alice.account)
        };
        let world = Rc::clone(&run.world);
        let bob = world.borrow_mut().party(Role::Bob).account;
        assert!(run.until(|_| world.borrow().nom.entry_of(&bob).is_some()));
        let id = world.borrow().nom.entry_of(&bob).unwrap();
        let scalar = *keys.adaptor_scalar().unwrap();
        let data = abi::proxy_unlock(&id, &to, PointType::Secp256k1Point, &scalar);
        world.borrow_mut().nom.stranger_calls(data.unwrap());
        assert!(run.until(|run| run.noted(Role::Bob, NOTE)));
        assert!(!run.noted(Role::Bob, "sent NomFunded"));
        if shows {
            world.borrow_mut().hides = None;
        }
        run.go();
        let hers = [LegEnd::Reclaimed, LegEnd::Redeemed][usize::from(shows)];
        assert_eq!(ended(&run, Role::Bob), (hers, LegEnd::Redeemed));
        let summary = run.processes[1].finished.unwrap();
        assert_eq!(summary.is_loss(Role::Bob), !shows);
    }
}
