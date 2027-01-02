//! A Bob whose node does not show him the Unlock of his entry, in the world.

use base64::{Engine as _, engine::general_purpose::STANDARD};

use super::{
    super::super::seek::Sought,
    trial::{MINUTE, SETTLED, ended, lose_the_pillars},
    *,
};
use crate::{
    nom::PTLC_CONTRACT,
    session::{LegEnd, LegId, status::utc},
};

pub(super) const NOTE: &str = "someone took our entry, and the NoM node shows no Unlock of it.";
const BEHIND: &str = "the peer's Unlock may be out, and we would not see it";
const SHOWN: &str = "further NoM node 1 has shown the peer's Unlock";

/// Where he looks for an Unlock: in Alice's account, and in the contract's.
fn places(run: &Run) -> [Address; 2] {
    let alice = run.world.borrow_mut().party(Role::Alice).account;
    [alice, PTLC_CONTRACT]
}

fn quiet(v1b: bool) -> Run {
    match v1b {
        true => v1b::quiet(1),
        false => v1a::quiet(2, 2_000),
    }
}

/// A quiet swap up to where Bob's entry is there. From then on his node does not
/// list the blocks of these.
fn without(mut run: Run, which: &[usize]) -> Run {
    assert!(run.until(|run| run.noted(Role::Bob, "CreateShort confirmed")));
    let accounts = which.iter().map(|index| places(&run)[*index]).collect();
    run.world.borrow_mut().hides = Some((Role::Bob, accounts));
    run
}

fn hidden(v1b: bool) -> Run {
    without(quiet(v1b), &[0, 1])
}

/// The seconds until which he can answer: in v1a until the long leg expires, and
/// in v1b until Alice can take the bitcoin back.
fn deadline(run: &Run) -> i64 {
    match &run.world.borrow().plan.terms {
        Terms::V1a(agreement) => agreement.long.expiry,
        Terms::V1b(agreement) => agreement.earliest_refund(),
    }
}

/// Run until so many seconds, or until both are done.
fn wait(run: &mut Run, until: i64) {
    let world = Rc::clone(&run.world);
    run.until(|_| world.borrow().now() / 1_000 >= until);
}

/// A new process for Bob, with a node that shows everything.
fn with_another_node(run: &mut Run) {
    run.world.borrow_mut().hides = None;
    run.processes[1].runtime = None;
}

fn lost(run: &Run, role: Role) -> bool {
    run.processes[role as usize].lost
}

/// Either place is enough, also for a process that starts only once her Unlock
/// is confirmed.
#[test]
fn bob_finds_an_unlock_in_the_place_that_is_left() {
    for v1b in [false, true] {
        for which in [0, 1] {
            for restarts in [false, true] {
                let context = format!("{v1b} {which} {restarts}");
                let mut run = without(quiet(v1b), &[which]);
                if restarts {
                    let told = ["sent ShortFunded", "sent NomFunded"][usize::from(v1b)];
                    assert!(run.until(|run| run.noted(Role::Bob, told)), "{context}");
                    run.processes[1].runtime = None;
                    run.processes[1].next = i64::MAX;
                    let confirmed = |run: &Run| run.noted(Role::Alice, "UnlockShort confirmed");
                    assert!(run.until(confirmed), "{context}");
                    run.processes[1].next = run.world.borrow().now() + MINUTE;
                }
                run.go();
                assert_eq!(ended(&run, Role::Bob), SETTLED, "{context}");
                assert!(!lost(&run, Role::Bob), "{context}");
            }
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
        let until = deadline(&run);
        assert!(run.world.borrow().now() / 1_000 + 60 < until);
        let time = utc(until);
        let told = match v1b {
            true => format!("The peer can take the bitcoin back from {time} on"),
            false => format!("Our own Unlock has to be confirmed before {time}"),
        };
        assert!(run.processes[1].notes.last().unwrap().ends_with(&told));
        run.go();
        // In v1b he sees that the bitcoin went back to her.
        let hers = [LegEnd::LeftOpen, LegEnd::Reclaimed][usize::from(v1b)];
        assert_eq!(ended(&run, Role::Bob), (hers, LegEnd::Redeemed));
        assert!(lost(&run, Role::Bob) && !lost(&run, Role::Alice));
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

/// With another node he finds it, and gets his leg: in v1a as long as his own
/// Unlock can still be confirmed in time.
#[test]
fn another_node_shows_bob_the_unlock() {
    for (v1b, before) in [(false, 3_600), (false, 60), (true, 3_600), (true, 60)] {
        let mut run = hidden(v1b);
        assert!(run.until(|run| run.noted(Role::Bob, NOTE)));
        let until = deadline(&run);
        wait(&mut run, until - before);
        with_another_node(&mut run);
        run.go();
        assert_eq!(ended(&run, Role::Bob), SETTLED, "{v1b} {before}");
        assert_eq!(ended(&run, Role::Alice), SETTLED, "{v1b} {before}");
        assert!(!lost(&run, Role::Bob));
    }
}

/// In v1b he can win the bitcoin for as long as Alice has not taken it back, and
/// reads that. In v1a it is over once the long leg has expired, and he reads no
/// more of it.
#[test]
fn what_bob_reads_after_the_deadline_is_true() {
    for v1b in [false, true] {
        let mut run = hidden(v1b);
        assert!(run.until(|run| run.noted(Role::Bob, NOTE)));
        let until = deadline(&run);
        // She takes her time.
        run.processes[0].next = (until + 30 * 3_600) * 1_000;
        wait(&mut run, until + 4);
        run.processes[1].notes.clear();
        wait(&mut run, until + 50);
        assert_eq!(run.noted(Role::Bob, NOTE), v1b);
        if v1b {
            let since = format!("The peer can take the bitcoin back since {}", utc(until));
            let mut notes = run.processes[1].notes.iter();
            assert!(notes.any(|note| note.contains(&since)));
            with_another_node(&mut run);
            run.go();
            assert_eq!(ended(&run, Role::Bob), SETTLED);
        }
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
        assert!(!lost(&run, Role::Bob));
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
        assert_eq!(lost(&run, Role::Bob), !shows);
    }
}

/// His node hides her Unlock, is cut off from the others, is down, or goes on with
/// a branch of its own, as one of 5 pillars or of 30. A further node shows it to
/// him, and he answers by himself.
#[test]
fn a_further_node_shows_bob_the_unlock() {
    for v1b in [false, true] {
        for trouble in 0..5 {
            let context = format!("{v1b} {trouble}");
            let run = quiet(v1b);
            run.world.borrow_mut().plan.further[1] = true;
            let mut run = without(run, &[]);
            let told = ["sent ShortFunded", "sent NomFunded"][usize::from(v1b)];
            assert!(run.until(|run| run.noted(Role::Bob, told)), "{context}");
            let hides = Some((Role::Bob, places(&run).to_vec()));
            // It comes back in time for his answer, and no earlier. In v1a, he has
            // taken his entry back on a branch of its own by then.
            let back = (deadline(&run) - 600) * 1_000;
            {
                let mut world = run.world.borrow_mut();
                let now = world.now();
                let fault = match trouble {
                    0 => None,
                    1 => Some(Fault::NodeCutOff(Role::Bob)),
                    2 => Some(Fault::NodeStops(Role::Bob)),
                    3 => Some(Fault::OwnBranch(Role::Bob, 5)),
                    _ => Some(Fault::OwnBranch(Role::Bob, 30)),
                };
                match fault {
                    None => world.hides = hides,
                    Some(fault) => world.faults.push((now, back, fault, false)),
                }
                world.catch_up();
            }
            assert!(run.until(|run| run.noted(Role::Bob, SHOWN)), "{context}");
            assert!(!run.noted(Role::Bob, NOTE), "{context}");
            run.go();
            assert_eq!(ended(&run, Role::Bob), SETTLED, "{context}");
            assert_eq!(ended(&run, Role::Alice), SETTLED, "{context}");
        }
    }
}

/// His node stops, and he asks the further one right before Alice unlocks. Once his own
/// shows that the entry is gone, and no Unlock of it, he does not wait for the minute to
/// pass, and reads of nothing that he misses.
#[test]
fn he_asks_again_at_once_when_his_entry_is_gone() {
    for v1b in [false, true] {
        let run = quiet(v1b);
        run.world.borrow_mut().plan.further[1] = true;
        let mut run = without(run, &[]);
        let told = ["sent ShortFunded", "sent NomFunded"][usize::from(v1b)];
        assert!(run.until(|run| run.noted(Role::Bob, told)), "{v1b}");
        let hides = Some((Role::Bob, places(&run).to_vec()));
        let now = run.world.borrow().now();
        // He asks after three rounds without his node, and a minute later.
        let poll = run.world.borrow().plan.poll[1] * 1_000;
        let asks = now + 3 * poll + MINUTE;
        run.processes[0].runtime = None;
        run.processes[0].next = asks;
        {
            let mut world = run.world.borrow_mut();
            world.hides = hides;
            let stops = (now, asks + 2 * poll, Fault::NodeStops(Role::Bob), false);
            world.faults.push(stops);
            world.catch_up();
        }
        run.go();
        assert!(run.noted(Role::Bob, SHOWN), "{v1b}");
        assert!(!run.noted(Role::Bob, NOTE), "{v1b}");
        assert_eq!(ended(&run, Role::Bob), SETTLED, "{v1b}");
    }
}

/// Without a further node, one that is cut off for long is no reason to wait and
/// see. He reads of it after a minute, and not of a short stop.
#[test]
fn bob_reads_that_his_node_may_hide_an_unlock() {
    for v1b in [false, true] {
        for (lasts, is_noted) in [(30_000, false), (80 * 60 * MINUTE, true)] {
            let mut run = quiet(v1b);
            let told = ["sent ShortFunded", "sent NomFunded"][usize::from(v1b)];
            assert!(run.until(|run| run.noted(Role::Bob, told)));
            {
                let mut world = run.world.borrow_mut();
                let now = world.now();
                let fault = Fault::NodeStops(Role::Bob);
                world.faults.push((now, now + lasts, fault, false));
                world.catch_up();
            }
            let now = run.world.borrow().now() / 1_000;
            wait(&mut run, now + 300);
            assert_eq!(run.noted(Role::Bob, BEHIND), is_noted, "{v1b} {lasts}");
        }
    }
}

/// Bob comes back after Alice has taken his entry. His node shows him that, and
/// stops before it shows her Unlock. It does once it is back, so he reads of
/// nothing that it would hide.
#[test]
fn a_short_stop_after_the_entry_is_gone_hides_nothing() {
    for v1b in [false, true] {
        let mut run = quiet(v1b);
        let told = ["sent ShortFunded", "sent NomFunded"][usize::from(v1b)];
        assert!(run.until(|run| run.noted(Role::Bob, told)));
        let accounts = places(&run).to_vec();
        {
            let mut world = run.world.borrow_mut();
            world.hides = Some((Role::Bob, accounts));
            run.processes[1].next = world.now() + 3 * MINUTE;
        }
        let missing = |run: &Run| {
            let bob = run.processes[1].runtime.as_ref();
            bob.is_some_and(|bob| bob.search.missing)
        };
        assert!(run.until(missing));
        {
            let mut world = run.world.borrow_mut();
            let now = world.now();
            world.hides = None;
            let fault = Fault::NodeStops(Role::Bob);
            world.faults.push((now, now + 40_000, fault, false));
            world.catch_up();
        }
        run.go();
        assert_eq!(ended(&run, Role::Bob), SETTLED, "{v1b}");
        for note in [NOTE, BEHIND] {
            assert!(!run.noted(Role::Bob, note), "{v1b} {note}");
        }
    }
}

/// Someone copies Alice's Unlock while hers waits, and theirs gets in first. Her
/// session takes the entry for reclaimed, and she has its tokens all the same. She
/// sees that also from a node that shows no send with its receive.
#[test]
fn a_leg_that_someone_else_took_for_her_is_no_loss() {
    for (v1b, is_unpaired) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut run = quiet(v1b);
        run.world.borrow_mut().unpaired = is_unpaired.then_some(Role::Alice);
        let told = ["sent ShortFunded", "sent NomFunded"][usize::from(v1b)];
        assert!(run.until(|run| run.noted(Role::Bob, told)));
        lose_the_pillars(&run, Role::Alice, 5 * MINUTE);
        assert!(run.until(|run| run.noted(Role::Alice, "prepared UnlockShort")));
        let copy = run.witness().unwrap();
        run.world.borrow_mut().nom.stranger_calls(copy);
        run.go();
        let alice = run.processes[0].finished.unwrap();
        assert_eq!(alice.short, LegEnd::Reclaimed);
        assert!(alice.is_loss(Role::Alice));
        assert!(run.noted(Role::Alice, "receiving payout"));
        assert!(!lost(&run, Role::Alice) && !lost(&run, Role::Bob));
    }
}

/// What a further node makes of an answer that lies.
pub(super) fn twisted(more: More, method: &str, mut answer: Value) -> Value {
    fn pad(block: &mut Value, by: usize) {
        let data = block["data"].as_str().map(|data| STANDARD.decode(data));
        if let Some(Ok(data)) = data
            && abi::decode_unlock(&data).is_some()
        {
            block["data"] = json!(STANDARD.encode([data, vec![0; by]].concat()));
        }
    }
    match (more, method) {
        (More::Pads(by), "ledger.getAccountBlocksByHeight") => {
            for block in answer["list"].as_array_mut().into_iter().flatten() {
                pad(block, by);
                pad(&mut block["pairedAccountBlock"], by);
            }
        }
        (More::Floods(count, id), "ledger.getAccountBlocksByHeight") => {
            let data = abi::unlock(&id, PointType::Secp256k1Point, &[7; 32]).unwrap();
            let send = json!({
                "hash": encode::hex(&[9; 32]),
                "height": 1,
                "blockType": 2,
                "address": encode::address(&[0; 20]),
                "toAddress": encode::address(&PTLC_CONTRACT),
                "amount": "0",
                "data": STANDARD.encode(data),
            });
            let mut receive = send.clone();
            receive["pairedAccountBlock"] = send;
            answer["list"] = json!(vec![receive; count]);
        }
        (More::Floods(..), "ledger.getAccountBlockByHash") if !answer.is_null() => {
            answer["pairedAccountBlock"]["height"] = json!(u64::MAX - 100);
        }
        _ => {}
    }
    answer
}

/// Bob has told Alice of his entry, his node hides both places from now on, and
/// his further node behaves like this.
fn with_a_further_node(v1b: bool, more: impl FnOnce(Hash) -> More) -> Run {
    let run = quiet(v1b);
    run.world.borrow_mut().plan.further[1] = true;
    let mut run = without(run, &[]);
    let told = ["sent ShortFunded", "sent NomFunded"][usize::from(v1b)];
    assert!(run.until(|run| run.noted(Role::Bob, told)));
    let hides = Some((Role::Bob, places(&run).to_vec()));
    let mut world = run.world.borrow_mut();
    let bob = world.party(Role::Bob).account;
    let id = world.nom.entry_of(&bob).unwrap();
    (world.hides, world.more) = (hides, more(id));
    drop(world);
    run
}

/// A further node can add what it likes to an Unlock that shows the true `t`. A
/// call that long would not fit into the journal, and end `run`. So Bob is not
/// shown it, and goes on.
#[test]
fn a_further_node_cannot_stop_bob_with_a_long_unlock() {
    for v1b in [false, true] {
        for by in [32, 40_000] {
            let mut run = with_a_further_node(v1b, |_| More::Pads(by));
            assert!(run.until(|run| run.noted(Role::Bob, NOTE)), "{v1b} {by}");
            assert!(run.processes[1].runtime.is_some());
            assert!(!run.noted(Role::Bob, SHOWN));
            // Once it shows the Unlock as it is, he takes it.
            run.world.borrow_mut().more = More::Fine;
            run.go();
            assert_eq!(ended(&run, Role::Bob), SETTLED, "{v1b} {by}");
        }
    }
}

/// However long its lists are and wherever they begin, one question has an end,
/// and leaves little behind.
#[test]
fn a_further_node_cannot_hold_bob_up_with_long_lists() {
    for count in [64, 5_000] {
        let run = with_a_further_node(true, |id| More::Floods(count, id));
        let (id, terms) = {
            let mut world = run.world.borrow_mut();
            let bob = world.party(Role::Bob).account;
            (world.nom.entry_of(&bob).unwrap(), world.plan.terms.clone())
        };
        let url = format!("http://bob-more{DOMAIN}");
        let node = NomClient::new(&url, spread::LIMITS).unwrap();
        let mut further = spread::Further::new(node);
        let asked = run.world.borrow().asked;
        let shown = further.unlocks(&terms, LegId::Short, &id).unwrap();
        // Two pages are left up to the greatest height.
        assert_eq!(shown.len(), 2 * 64);
        assert!(run.world.borrow().asked - asked < 10);
    }
}

/// An honest node that takes its time is of use too. It gets each question to an
/// end some day, and Bob's own blocks in between.
#[test]
fn a_slow_further_node_shows_bob_the_unlock() {
    for v1b in [false, true] {
        for takes in [950, 1_100, 1_900] {
            let context = format!("{v1b} {takes}");
            let mut run = with_a_further_node(v1b, |_| More::Slow(takes));
            // Only the contract's receives show this one.
            let alice = run.processes[0].runtime.as_mut().unwrap();
            alice.withhold(Intent::UnlockShort);
            assert!(run.until(|run| run.witness().is_some()), "{context}");
            let data = run.witness().unwrap();
            run.world.borrow_mut().nom.stranger_calls(data);
            let start = run.world.borrow().now();
            assert!(run.until(|run| run.noted(Role::Bob, SHOWN)), "{context}");
            let took = run.world.borrow().now() - start;
            assert!(took < 4 * MINUTE, "{context}: {took}");
            let bob = run.processes[1].runtime.as_ref().unwrap();
            assert!(!bob.further[0].is_left_alone(), "{context}");
            run.go();
            assert_eq!(ended(&run, Role::Bob), SETTLED, "{context}");
        }
    }
}

/// A list that fails takes no other with it: not the Unlock that the one before
/// has shown, and not the one that the next would show.
#[test]
fn a_list_that_fails_hides_no_other() {
    for is_first in [true, false] {
        let mut run = with_a_further_node(true, |_| More::Fine);
        let world = Rc::clone(&run.world);
        let id = {
            let mut world = world.borrow_mut();
            let bob = world.party(Role::Bob).account;
            world.nom.entry_of(&bob).unwrap()
        };
        let node = NomClient::new(&format!("http://bob-more{DOMAIN}"), spread::LIMITS).unwrap();
        let made = node.account_block(&id).unwrap().unwrap().paired().unwrap();
        // The lists that fail are those beside the one with the Unlock.
        world.borrow_mut().more = match is_first {
            true => More::Fails(made.height + 64, u64::MAX),
            false => More::Fails(made.height, made.height + 64),
        };
        let alice = run.processes[0].runtime.as_mut().unwrap();
        alice.withhold(Intent::UnlockShort);
        assert!(run.until(|run| run.witness().is_some()));
        let unlock = run.witness().unwrap();
        let others = (0..100)
            .map(|other| abi::unlock(&[other; 32], PointType::Secp256k1Point, &[7; 32]).unwrap());
        let mut calls: Vec<_> = others.collect();
        let at = if is_first { 0 } else { calls.len() };
        calls.insert(at, unlock);
        for data in calls {
            world.borrow_mut().nom.stranger_calls(data);
        }
        assert!(run.until(|run| run.noted(Role::Bob, SHOWN)), "{is_first}");
        run.go();
        assert_eq!(ended(&run, Role::Bob), SETTLED, "{is_first}");
    }
}

/// A branch that loses can have made his entry higher up in the contract's chain
/// than the one that wins. Each question looks where the entry begins now.
#[test]
fn a_further_node_is_asked_again_where_the_entry_begins() {
    let mut run = with_a_further_node(true, |_| More::Fine);
    let (id, terms, contract) = {
        let mut world = run.world.borrow_mut();
        let bob = world.party(Role::Bob).account;
        let id = world.nom.entry_of(&bob).unwrap();
        (id, world.plan.terms.clone(), PTLC_CONTRACT)
    };
    let node = NomClient::new(&format!("http://bob-more{DOMAIN}"), spread::LIMITS).unwrap();
    let made = |node: &NomClient| {
        let create = node.account_block(&id).unwrap().unwrap();
        create.paired().unwrap().height
    };
    let height = made(&node);
    let mut further = spread::Further::new(node);
    assert_eq!(further.unlocks(&terms, LegId::Short, &id).unwrap(), []);
    // It keeps no height once it was at the end.
    assert_eq!(further.sought, None);
    assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
    let world = Rc::clone(&run.world);
    assert!(
        run.until(|_| world.borrow().nom.longest().ledger.chain(&contract).len() as u64 > height)
    );
    assert_eq!(further.unlocks(&terms, LegId::Short, &id).unwrap().len(), 1);
    // One that ran out of time goes on, and then begins again.
    further.sought = Some(Sought {
        entry: id,
        next: height + 60,
        failed: false,
    });
    assert_eq!(further.unlocks(&terms, LegId::Short, &id).unwrap(), []);
    assert_eq!(further.unlocks(&terms, LegId::Short, &id).unwrap().len(), 1);
}

/// In v1b, Alice needs nothing from Bob to unlock his entry. If his node stops
/// right after a momentum has his Create, he does not know that it is confirmed,
/// and asks all the same. His claim needs no NoM node.
#[test]
fn bob_asks_from_his_create_on() {
    let mut run = v1b::quiet_with(1, 6);
    run.world.borrow_mut().plan.further[1] = true;
    assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort")));
    let alice = run.processes[0].runtime.as_mut().unwrap();
    alice.withhold(Intent::UnlockShort);
    let world = Rc::clone(&run.world);
    let bob = world.borrow_mut().party(Role::Bob).account;
    assert!(run.until(|_| world.borrow().nom.entry_of(&bob).is_some()));
    assert!(!run.noted(Role::Bob, "CreateShort confirmed"));
    let id = world.borrow().nom.entry_of(&bob).unwrap();
    let (keys, to) = {
        let mut world = world.borrow_mut();
        let alice = world.party(Role::Alice);
        (Keystore::open(&alice.folder).unwrap(), alice.account)
    };
    let scalar = *keys.adaptor_scalar().unwrap();
    let data = abi::proxy_unlock(&id, &to, PointType::Secp256k1Point, &scalar);
    let refund = deadline(&run);
    {
        let mut world = world.borrow_mut();
        world.nom.stranger_calls(data.unwrap());
        let now = world.now();
        let back = (refund + 3_600) * 1_000;
        let fault = Fault::NodeStops(Role::Bob);
        world.faults.push((now, back, fault, false));
        world.catch_up();
    }
    assert!(run.until(|run| run.noted(Role::Bob, SHOWN)));
    assert!(world.borrow().now() / 1_000 < refund);
    run.go();
    assert_eq!(ended(&run, Role::Bob), SETTLED);
}

/// It shows an Unlock that someone else sent, too, among the contract's receives.
#[test]
fn a_further_node_shows_bob_someone_else_s_unlock() {
    for v1b in [false, true] {
        let run = quiet(v1b);
        run.world.borrow_mut().plan.further[1] = true;
        let mut run = without(run, &[0, 1]);
        let alice = run.processes[0].runtime.as_mut().unwrap();
        alice.withhold(Intent::UnlockShort);
        assert!(run.until(|run| run.witness().is_some()));
        let data = run.witness().unwrap();
        run.world.borrow_mut().nom.stranger_calls(data);
        assert!(run.until(|run| run.noted(Role::Bob, SHOWN)));
        run.go();
        assert_eq!(ended(&run, Role::Bob), SETTLED);
        assert!(!lost(&run, Role::Alice) && !lost(&run, Role::Bob));
    }
}
