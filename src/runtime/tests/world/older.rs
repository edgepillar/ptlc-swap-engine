//! A party that goes on from an older copy of its session directory.

use std::fs;

use super::{
    trial::{MINUTE, SETTLED, blocks, ended, lose_the_pillars, place},
    *,
};
use crate::{
    nom::{PTLC_CONTRACT, QSR, ZNN, abi, amount_from_u128, block::Template},
    runtime::{
        ContractCall,
        adopt::{AdoptError, adopt, find},
        create_call,
    },
    session::{LegId, agreement::Agreement},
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
pub(super) fn copy(run: &Run, role: Role) -> (PathBuf, Vec<u8>) {
    let journal = run.world.borrow_mut().party(role).folder.clone();
    let journal = journal.join("session-v1.journal");
    let bytes = fs::read(&journal).unwrap();
    (journal, bytes)
}

/// Stop the party's process, and go on from `copy`.
pub(super) fn go_on_from(run: &mut Run, role: Role, (journal, bytes): &(PathBuf, Vec<u8>)) {
    let process = &mut run.processes[role as usize];
    (process.runtime, process.finished) = (None, None);
    fs::write(journal, bytes).unwrap();
}

pub(super) fn refused(run: &Run, role: Role) -> bool {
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

/// The party's node has lost its peers and the newest part of its chain, so it does
/// not show the lock. It does not show either that there is none. The party ends
/// only after ten minutes, and reads that nobody could tell.
#[test]
fn a_node_that_is_behind_does_not_show_that_nothing_is_locked() {
    for (role, v1b, first, lock) in LOCKS {
        if (role, v1b) == (Role::Alice, true) {
            // Her Bitcoin node shows the funding.
            continue;
        }
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(role, first)));
        let older = copy(&run, role);
        assert!(run.until(|run| run.noted(role, lock)));
        let start = run.world.borrow().plan.end * 1_000 - 60 * MINUTE;
        from_now_on(&run, Fault::NodeCutOff(role));
        let (node, _) = place(&run, role);
        run.world.borrow_mut().nom.falls_back(node, 1);
        both_away_until(&mut run, start);
        go_on_from(&mut run, role, &older);
        run.go();
        let process = &run.processes[role as usize];
        let context = format!("{role:?} {v1b}: {}", process.last);
        assert!(process.finished.is_some(), "{context}");
        let says = "nobody could see whether the keys";
        assert!(run.noted(role, says), "{context}");
        let took = process.finished_at - start;
        assert!((10 * MINUTE..12 * MINUTE).contains(&took), "{took}");
    }
}

/// The node catches up just when the party would end without it, between the two
/// looks of its last round. The second one finds the lock, and the party reads of
/// it, and not that nobody could tell.
#[test]
fn a_lock_that_shows_at_the_last_moment_is_not_passed_over() {
    // Whether the party reads of its lock, and when that or its end is, if its node
    // gets its peers back then.
    let ends = |back: Option<i64>| {
        let mut run = swap(false);
        assert!(run.until(|run| run.noted(Role::Bob, "sent Accept")));
        let older = copy(&run, Role::Bob);
        assert!(run.until(|run| run.noted(Role::Bob, "sent ShortFunded")));
        let (node, _) = place(&run, Role::Bob);
        let end = {
            let mut world = run.world.borrow_mut();
            let (now, end) = (world.now(), world.plan.end * 1_000);
            let fault = Fault::NodeCutOff(Role::Bob);
            let until = back.unwrap_or(end);
            world.faults.push((now, until, fault, false));
            world.catch_up();
            world.nom.falls_back(node, 1);
            end
        };
        both_away_until(&mut run, end - 60 * MINUTE);
        go_on_from(&mut run, Role::Bob, &older);
        let shown = run.until(|run| refused(run, Role::Bob));
        let mut notes = run.processes[1].notes.iter();
        let nobody = notes.find(|note| note.starts_with("nobody could see whether"));
        assert_eq!(nobody.is_none(), shown);
        assert!(nobody.is_none_or(|note| !note.contains("was made with the keys")));
        let at = match shown {
            true => run.world.borrow().now(),
            false => run.processes[1].finished_at,
        };
        (shown, at)
    };
    let (shown, last) = ends(None);
    assert!(!shown);
    let mut in_time = (0..30).map(|early| ends(Some(last - 10 * early)));
    // It would have ended with this very round.
    assert!(in_time.any(|(shown, at)| shown && at == last));
}

/// A momentum takes the first Create of the two after all, while the party's
/// process is down. The journal has that one too, as a block that was replaced. So
/// it is no lock of another copy, and the swap goes on.
#[test]
fn a_replaced_create_that_comes_back_is_no_other_lock() {
    for (role, v1b, before) in [
        (Role::Alice, false, "sent Offer"),
        (Role::Bob, false, "sent LongFunded"),
        (Role::Bob, true, "sent BtcFunded"),
    ] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(Role::Alice, before)));
        let (_, account) = place(&run, role);
        {
            // One pillar makes the momentums, and takes only what was replaced.
            let nom = &mut run.world.borrow_mut().nom;
            (nom.shuns, nom.hoards) = (Some(account), true);
            nom.turns = vec![0; 200];
        }
        let context = format!("{role:?} {v1b}");
        assert!(
            run.until(|run| {
                let mut notes = run.processes[role as usize].notes.iter();
                notes.any(|note| note.starts_with("replaced") && note.contains("Create"))
            }),
            "{context}"
        );
        let process = &mut run.processes[role as usize];
        process.runtime = None;
        process.next = run.world.borrow().now() + MINUTE / 2;
        assert!(run.until(|run| run.processes[role as usize].runtime.is_some()));
        {
            let nom = &mut run.world.borrow_mut().nom;
            assert!(nom.old_ones > 0, "{context}");
            (nom.shuns, nom.hoards) = (None, false);
            nom.turns.clear();
        }
        run.go();
        assert!(run.noted(role, "the node holds the replaced Create"));
        for party in PARTIES {
            assert_eq!(ended(&run, party), SETTLED, "{context}");
        }
    }
}

/// The keys were in a swap that is over, and Alice's `t` is out. In v1b her
/// Unlock says so, which shows `t`. In v1a her Create does, if it is one of the
/// first version, which names her lock key. A later one names nothing that she
/// could know again.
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
            let first = Agreement {
                version: 1,
                ..tokens.clone()
            };
            [first, tokens].map(Terms::V1a)
        };
        let v1b = run.world.borrow().plan.terms.clone();
        let terms = match first {
            0 => [terms[0].clone(), v1b],
            _ => [terms[1].clone(), v1b],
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
            // It ends, and says so once.
            assert!(run.processes[role as usize].runtime.is_none(), "{context}");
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

/// His node has shown Alice's Unlock, and is cut off since. He comes back with a copy
/// that has not made his message yet, while the node is too far behind for him to tell
/// anyone of his entry. But she has it, so he makes the message all the same: without it
/// he could not read `t`. His answer goes to the pillars through a further node.
#[test]
fn a_bob_with_an_older_copy_answers_although_his_node_is_cut_off() {
    let mut run = swap(false);
    run.world.borrow_mut().plan.further[Role::Bob as usize] = true;
    assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort")));
    let older = copy(&run, Role::Bob);
    assert!(run.until(|run| run.noted(Role::Bob, "sent ShortFunded")));
    bob_is_away(&mut run);
    assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
    from_now_on(&run, Fault::NodeCutOff(Role::Bob));
    go_on_from(&mut run, Role::Bob, &older);
    run.processes[1].next = run.world.borrow().now() + 8 * MINUTE;
    run.go();
    assert!(run.noted(Role::Bob, "prepared UnlockLong"));
    let legs = run.legs(Role::Alice);
    assert_eq!((legs.unlocked, legs.reclaimed, legs.open), (1, 0, 0));
}

/// Take the Create that `run` has named for the party's own, by hand.
pub(super) fn adopts(run: &mut Run, role: Role) -> Result<(), AdoptError> {
    let last = &run.processes[role as usize].last;
    let id = last.strip_prefix("block ").and_then(|rest| rest.get(..64));
    let id = crate::rpc::as_hex(id.unwrap_or_else(|| panic!("{last}"))).unwrap();
    adopts_this(run, role, &id)
}

fn adopts_this(run: &mut Run, role: Role, id: &Hash) -> Result<(), AdoptError> {
    let folder = run.world.borrow_mut().party(role).folder.clone();
    run.processes[role as usize].runtime = None;
    adopts_in(run, role, [&folder, &folder], id)
}

/// The client of the party's node.
fn node(role: Role) -> NomClient {
    let url = format!("http://{role:?}-nom{DOMAIN}").to_lowercase();
    NomClient::new(&url, Limits::default()).unwrap()
}

/// The same with the journal of one folder and the keys of another.
fn adopts_in(run: &Run, role: Role, at: [&PathBuf; 2], id: &Hash) -> Result<(), AdoptError> {
    run.world.borrow_mut().acts = role;
    let mut journal = SessionJournal::open(at[0]).unwrap();
    let keys = Keystore::open(at[1]).unwrap();
    let now = run.world.borrow().now() / 1_000 + run.world.borrow().plan.ahead[role as usize];
    adopt(&mut journal, &keys, &node(role), id, now)
}

/// Other software sends this call of the contract from Bob's account.
fn sends(run: &Run, call: ContractCall) -> Hash {
    sends_to(run, [Role::Bob; 2], PTLC_CONTRACT, call)
}

/// Other software sends this from the account of `whose`, to the node of `at`.
pub(super) fn sends_to(run: &Run, [whose, at]: [Role; 2], to: Address, call: ContractCall) -> Hash {
    let (amount, token, data) = call;
    let folder = {
        let mut world = run.world.borrow_mut();
        world.acts = at;
        world.party(whose).folder.clone()
    };
    let keys = Keystore::open(&folder).unwrap();
    let node = node(at);
    let own = keys.account().address();
    let chain_id = node.frontier_momentum().unwrap().chain_id;
    let position = node.next_position(chain_id, &own).unwrap();
    let block = Template::send(position, to, amount, token, data);
    let quote = node.plasma_quote(&own, block.block_type, &block.to_address, &block.data);
    let block = block.with_fused_plasma(quote.unwrap().base);
    let block = keys.account().sign(block).unwrap();
    node.publish(&block).unwrap();
    block.hash()
}

/// Bob's disk is gone after he has told Alice of his entry, and his only copy is
/// from before his Create, or from before he knew anything of hers. She unlocks
/// his entry, as she may. Without a way to go on, he loses his leg to an honest
/// peer. Once he has taken his Create from the chain for his own, he answers.
#[test]
fn a_bob_with_a_copy_from_before_his_lock_can_still_answer() {
    for (v1b, hers) in [(false, "sent LongFunded"), (true, "sent BtcFunded")] {
        let told = if v1b {
            "sent NomFunded"
        } else {
            "sent ShortFunded"
        };
        for (whose, moment) in [(Role::Bob, "sent Accept"), (Role::Alice, hers)] {
            for (minutes, adopted) in [(0, false), (0, true), (3, true), (8, true)] {
                let mut run = swap(v1b);
                assert!(run.until(|run| run.noted(whose, moment)));
                let older = copy(&run, Role::Bob);
                assert!(run.until(|run| run.noted(Role::Bob, told)));
                run.processes[1].runtime = None;
                run.processes[1].next = i64::MAX;
                assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
                let back = run.world.borrow().now() + minutes * MINUTE;
                go_on_from(&mut run, Role::Bob, &older);
                run.processes[1].next = back;
                assert!(run.until(|run| refused(run, Role::Bob)));
                let context = format!("{v1b} {moment} {minutes} {adopted}");
                if adopted {
                    adopts(&mut run, Role::Bob).unwrap();
                }
                run.go();
                let alice = ended(&run, Role::Alice);
                if adopted {
                    assert_eq!(alice, SETTLED, "{context}");
                    assert_eq!(ended(&run, Role::Bob), SETTLED, "{context}");
                } else {
                    // She has both legs.
                    assert_eq!(alice.0, crate::session::LegEnd::Reclaimed, "{context}");
                    assert_eq!(alice.1, crate::session::LegEnd::Redeemed, "{context}");
                }
                assert_eq!(locks(&run, Role::Bob), 1, "{context}");
            }
        }
    }
}

/// All that Bob has left are his keys. He takes Alice's Offer again, which makes a
/// new journal, also once his own time to fund is over. His account shows his
/// lock, so he need not know its id, and he answers her.
#[test]
fn a_bob_with_his_keys_alone_can_still_answer() {
    for v1b in [false, true] {
        for late in [false, true] {
            let mut run = swap(v1b);
            assert!(run.until(|run| run.noted(Role::Bob, TOLD[usize::from(v1b)])));
            bob_is_away(&mut run);
            assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
            let terms = run.world.borrow().plan.terms.clone();
            let over = 1_000 * (terms.bob_fund_deadline() + 30);
            let left = over - run.world.borrow().now();
            assert!(left > 0);
            run.world.borrow_mut().pass(if late { left } else { 0 });
            let now = run.world.borrow().now();
            let folder = run.world.borrow_mut().party(Role::Bob).folder.clone();
            for file in fs::read_dir(&folder).unwrap() {
                let file = file.unwrap();
                // His Bitcoin node's cookie is here in this world.
                let name = file.file_name().into_string().unwrap();
                if name != "keys-v1.json" && !name.contains("cookie") {
                    fs::remove_file(file.path()).unwrap();
                }
            }
            drop(SessionJournal::begin(&folder, Role::Bob, terms.clone()).unwrap());
            let lock = finds(&run, &terms).unwrap();
            adopts_this(&mut run, Role::Bob, &lock).unwrap();
            run.processes[1].finished = None;
            run.processes[1].next = now;
            run.go();
            for party in PARTIES {
                assert_eq!(ended(&run, party), SETTLED, "{v1b} {late}");
            }
            assert_eq!(locks(&run, Role::Bob), 1, "{v1b} {late}");
        }
    }
}

/// What Bob's account shows as his lock under `terms`.
fn finds(run: &Run, terms: &Terms) -> Option<Hash> {
    finds_at(run, terms, 0).unwrap()
}

/// The same with a clock that is so many seconds ahead.
fn finds_at(run: &Run, terms: &Terms, ahead: i64) -> Result<Option<Hash>, AdoptError> {
    run.world.borrow_mut().acts = Role::Bob;
    let folder = run.world.borrow_mut().party(Role::Bob).folder.clone();
    let keys = Keystore::open(&folder).unwrap();
    let now = run.world.borrow().now() / 1_000 + ahead;
    find(terms, &keys, &node(Role::Bob), now)
}

/// His account shows a lock under the very agreement, and before he has made one,
/// none. In v1a, the lock says which agreement it is for. In v1b it does not, but
/// it has the sum and the expiry.
#[test]
fn a_lock_is_found_under_its_own_agreement() {
    for v1b in [false, true] {
        let mut run = swap(v1b);
        let terms = run.world.borrow().plan.terms.clone();
        assert!(run.until(|run| run.noted(Role::Bob, "sent Accept")));
        assert_eq!(finds(&run, &terms), None);
        // A node that is behind cannot say that there is none.
        let behind = finds_at(&run, &terms, terms.momentum_lag() + 60);
        let behind = behind.unwrap_err();
        assert!(
            matches!(behind, AdoptError::Runtime(RuntimeError::NomBehind)),
            "{behind}"
        );
        assert!(run.until(|run| run.noted(Role::Bob, TOLD[usize::from(v1b)])));
        let runtime = run.processes[1].runtime.as_ref().unwrap();
        let lock = runtime.session().own_entry();
        assert!(lock.is_some());
        for ahead in [0, terms.momentum_lag() + 60] {
            assert_eq!(finds_at(&run, &terms, ahead).unwrap(), lock);
        }
        let (mut session, mut sum, mut expiry) = (terms.clone(), terms.clone(), terms.clone());
        match (&mut session, &mut sum, &mut expiry) {
            (Terms::V1a(session), Terms::V1a(sum), Terms::V1a(expiry)) => {
                session.session[0] ^= 1;
                sum.short.amount -= 1;
                expiry.short.expiry -= 1;
            }
            (Terms::V1b(session), Terms::V1b(sum), Terms::V1b(expiry)) => {
                session.session[0] ^= 1;
                sum.nom.amount -= 1;
                expiry.nom.expiry -= 1;
            }
            _ => unreachable!(),
        }
        assert_eq!(finds(&run, &session), lock.filter(|_| v1b));
        assert_eq!(finds(&run, &sum), None);
        assert_eq!(finds(&run, &expiry), None);
        run.go();
        assert_eq!(ended(&run, Role::Bob), SETTLED);
    }
}

/// Bob has lost his newest swap, and takes the copy of an earlier one, with the
/// same sums. His account has locked again since, which that copy cannot be of. So
/// its lock is not found, but named, with the later one and its time. A call that
/// locks nothing, before or after, says nothing about it.
#[test]
fn the_copy_of_an_earlier_swap_is_told_from_the_newest() {
    for v1b in [false, true] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(Role::Bob, "sent Accept")));
        bob_is_away(&mut run);
        let earlier = run.world.borrow().plan.terms.clone();
        let mut newest = earlier.clone();
        match &mut newest {
            Terms::V1a(agreement) => agreement.short.expiry += 1,
            Terms::V1b(agreement) => agreement.nom.expiry += 1,
        }
        let lock = |terms| create_call(terms, LegId::Short).unwrap();
        let first = sends(&run, lock(&earlier));
        sends(&run, (amount_from_u128(0), ZNN, abi::reclaim(&first)));
        run.world.borrow_mut().pass(MINUTE);
        assert_eq!(finds(&run, &earlier), Some(first));

        let second = sends(&run, lock(&newest));
        for waits in [true, false] {
            let found = finds_at(&run, &earlier, 0);
            let Err(error @ AdoptError::Earlier(this, later, at)) = found else {
                panic!("{found:?}");
            };
            assert_eq!((this, later, at.is_none()), (first, second, waits));
            let said = error.to_string();
            assert!(said.contains(&encode::hex(&second)), "{said}");
            assert!(
                said.ends_with(&format!("--entry {}", encode::hex(&first))),
                "{said}"
            );
            assert_eq!(finds(&run, &newest), Some(second));
            run.world.borrow_mut().pass(MINUTE);
        }
        // Named, it is taken all the same.
        assert!(!matches!(
            adopts_this(&mut run, Role::Bob, &first),
            Err(AdoptError::Earlier(..))
        ));
    }
}

/// Only the Create that this session would have made is taken, once it is as deep
/// as agreed and before it came too late.
#[test]
fn no_other_block_is_adopted() {
    for v1b in [false, true] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(Role::Bob, "sent Accept")));
        let older = copy(&run, Role::Bob);
        assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort")));
        let (_, account) = place(&run, Role::Bob);
        let id = |run: &Run| {
            let runtime = run.processes[1].runtime.as_ref().unwrap();
            runtime.session().own_entry().unwrap()
        };
        let entry = id(&run);
        let newest = copy(&run, Role::Bob);
        // The newest copy knows it.
        let known = adopts_this(&mut run, Role::Bob, &entry);
        assert!(matches!(known, Err(AdoptError::Known)), "{known:?}");
        go_on_from(&mut run, Role::Bob, &older);
        // A momentum has to hold it, as deep as agreed.
        let world = Rc::clone(&run.world);
        let depth = || {
            let block = node(Role::Bob).account_block(&entry).unwrap();
            let taken = block.and_then(|block| block.confirmation);
            taken.map_or(0, |taken| taken.confirmations)
        };
        let agreed = world.borrow().plan.terms.confirmations();
        let (mut fresh, mut taken) = (0, false);
        for _ in 0..200 {
            // A momentum can come meanwhile.
            let before = depth();
            let adopted = adopts_this(&mut run, Role::Bob, &entry);
            let depths = before..=depth();
            match adopted {
                Err(AdoptError::Unknown) => assert_eq!(before, 0),
                Err(AdoptError::TooFresh(has, needs)) => {
                    assert!(has < needs && depths.contains(&has));
                    assert_eq!(needs, agreed);
                    fresh += 1;
                }
                done => {
                    done.unwrap();
                    assert!(depths.contains(&agreed), "{depths:?}");
                    taken = true;
                    break;
                }
            }
            world.borrow_mut().pass(1_000);
        }
        assert!(taken && fresh > 0, "{fresh}");
        go_on_from(&mut run, Role::Bob, &older);
        let unknown = adopts_this(&mut run, Role::Bob, &[9; 32]);
        assert!(matches!(unknown, Err(AdoptError::Unknown)), "{unknown:?}");
        // His other blocks, and those of Alice, are not it.
        let others = {
            let world = world.borrow();
            let ledger = &world.nom.longest().ledger;
            let alice = world.parties[0].account;
            let blocks = ledger.chain(&account).iter().chain(ledger.chain(&alice));
            let blocks = blocks.map(|block| block.hash).filter(|hash| *hash != entry);
            blocks.collect::<Vec<_>>()
        };
        assert!(!others.is_empty());
        for other in others {
            let refused = adopts_this(&mut run, Role::Bob, &other);
            assert!(
                matches!(refused, Err(AdoptError::AnotherOne)),
                "{refused:?}"
            );
        }
        let alice = adopts_this(&mut run, Role::Alice, &entry);
        assert!(matches!(alice, Err(AdoptError::NotBob)), "{alice:?}");
        go_on_from(&mut run, Role::Bob, &newest);
        run.go();
        assert_eq!(ended(&run, Role::Bob), SETTLED);
    }
}

/// A call that is like his Create in all but one thing is not his lock, and nor is
/// the very same call from Alice's account. The session would follow an entry that
/// is not there, or not what was agreed.
#[test]
fn a_create_that_differs_in_one_thing_is_not_adopted() {
    for v1b in [false, true] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(Role::Bob, "sent Accept")));
        bob_is_away(&mut run);
        let terms = run.world.borrow().plan.terms.clone();
        let mut later = terms.clone();
        match &mut later {
            Terms::V1a(agreement) => agreement.short.expiry += 1,
            Terms::V1b(agreement) => agreement.nom.expiry += 1,
        }
        let call = || create_call(&terms, LegId::Short).unwrap();
        let (mut more, mut other_token) = (call(), call());
        more.0[31] ^= 1;
        other_token.1 = if other_token.1 == ZNN { QSR } else { ZNN };
        let mut elsewhere = PTLC_CONTRACT;
        elsewhere[19] ^= 1;
        let others = [
            ("amount", sends(&run, more)),
            ("token", sends(&run, other_token)),
            (
                "expiry",
                sends(&run, create_call(&later, LegId::Short).unwrap()),
            ),
            ("address", sends_to(&run, [Role::Bob; 2], elsewhere, call())),
            (
                "account",
                sends_to(&run, [Role::Alice; 2], PTLC_CONTRACT, call()),
            ),
        ];
        let his = sends(&run, call());
        run.world.borrow_mut().pass(2 * MINUTE);
        for (what, other) in others {
            let refused = adopts_this(&mut run, Role::Bob, &other);
            assert!(
                matches!(refused, Err(AdoptError::AnotherOne)),
                "{v1b} {what}: {refused:?}"
            );
        }
        adopts_this(&mut run, Role::Bob, &his).unwrap();
    }
}

/// Bob names a directory whose keys are from another swap, with the same account,
/// or a node of another chain. He could not answer with such keys, and `run` would
/// refuse the journal afterwards.
#[test]
fn nothing_is_adopted_with_other_keys_or_on_another_chain() {
    for v1b in [false, true] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(Role::Bob, "sent Accept")));
        let older = copy(&run, Role::Bob);
        assert!(run.until(|run| run.noted(Role::Bob, "CreateShort confirmed")));
        let entry = {
            let runtime = run.processes[1].runtime.as_ref().unwrap();
            runtime.session().own_entry().unwrap()
        };
        go_on_from(&mut run, Role::Bob, &older);
        let own = run.world.borrow_mut().party(Role::Bob).folder.clone();
        let [other, elsewhere] = [directory(), directory()];
        {
            let document = fs::read(own.join("keys-v1.json")).unwrap();
            let document: serde_json::Value = serde_json::from_slice(&document).unwrap();
            let seed = document["account_seed"].as_str().unwrap();
            let seed = crate::rpc::as_hex(seed).unwrap();
            let output = Keystore::open(&own).unwrap().bitcoin_output();
            Keystore::generate(&other, Role::Bob, &seed, output).unwrap();
        }
        let mut terms = run.world.borrow().plan.terms.clone();
        match &mut terms {
            Terms::V1a(agreement) => agreement.genesis = [7; 32],
            Terms::V1b(agreement) => agreement.genesis = [7; 32],
        }
        drop(SessionJournal::begin(&elsewhere, Role::Bob, terms).unwrap());
        for (at, why) in [
            ([&own, &other], RuntimeError::Keys),
            ([&elsewhere, &own], RuntimeError::Network),
        ] {
            let refused = adopts_in(&run, Role::Bob, at, &entry).unwrap_err();
            assert_eq!(refused.to_string(), why.to_string(), "{v1b}");
        }
        adopts_this(&mut run, Role::Bob, &entry).unwrap();
        for folder in [other, elsewhere] {
            fs::remove_dir_all(folder).unwrap();
        }
    }
}

/// Bob goes on from a copy of before his Create, `minutes` after `then`.
fn goes_on_from_before_his_lock(v1b: bool, then: impl Fn(&mut Run), minutes: i64) -> Run {
    let mut run = swap(v1b);
    assert!(run.until(|run| run.noted(Role::Bob, "sent Accept")));
    let older = copy(&run, Role::Bob);
    then(&mut run);
    go_on_from(&mut run, Role::Bob, &older);
    let process = &mut run.processes[1];
    process.notes.clear();
    process.next = run.world.borrow().now() + minutes * MINUTE;
    run
}

pub(super) fn bob_is_away(run: &mut Run) {
    run.processes[1].runtime = None;
    run.processes[1].next = i64::MAX;
}

const TOLD: [&str; 2] = ["sent ShortFunded", "sent NomFunded"];

/// The disk died before he told Alice of his entry. She does not send her message
/// again, and waits for his: with it she could take his leg, and he could not
/// answer. He does not send it, and takes his entry back.
#[test]
fn he_invites_nobody_whom_he_cannot_answer() {
    let created = |run: &mut Run| {
        assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort")));
        assert!(!run.noted(Role::Bob, TOLD[0]));
    };
    let mut run = goes_on_from_before_his_lock(false, created, 2);
    let silent = |run: &Run| {
        let mut world = run.world.borrow_mut();
        world.mail.retain(|_, (to, _)| *to != Role::Bob);
    };
    assert!(run.until(|run| {
        silent(run);
        refused(run, Role::Bob)
    }));
    adopts(&mut run, Role::Bob).unwrap();
    run.until(|run| {
        silent(run);
        false
    });
    assert!(!run.noted(Role::Bob, TOLD[0]));
    assert!(run.noted(Role::Bob, "waiting for Alice's message"));
    // Not any more once he has his tokens back, and it says until when it helps.
    let notes = &run.processes[1].notes;
    let last = |text: &str| notes.iter().rposition(|note| note.contains(text)).unwrap();
    assert!(last("waiting for Alice's message") < last("executed ReclaimShort"));
    assert!(notes[last("waiting for Alice's message")].contains("has to be confirmed before"));
    let (_, short) = ended(&run, Role::Bob);
    assert_eq!(short, crate::session::LegEnd::Reclaimed);
}

/// The new computer's clock is hours ahead until he has set it. By then, `run` has
/// named his entry with it.
#[test]
fn a_wrong_clock_before_the_adoption_closes_nothing() {
    for v1b in [false, true] {
        let taken = |run: &mut Run| {
            assert!(run.until(|run| run.noted(Role::Bob, TOLD[usize::from(v1b)])));
            bob_is_away(run);
            assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
        };
        for still_wrong in [false, true] {
            let mut run = goes_on_from_before_his_lock(v1b, taken, 1);
            run.world.borrow_mut().plan.ahead[1] = 6 * 3_600;
            assert!(run.until(|run| refused(run, Role::Bob)));
            if !still_wrong {
                run.world.borrow_mut().plan.ahead[1] = 0;
            }
            adopts(&mut run, Role::Bob).unwrap();
            run.world.borrow_mut().plan.ahead[1] = 0;
            run.go();
            let context = format!("{v1b} {still_wrong}");
            assert_eq!(ended(&run, Role::Bob), SETTLED, "{context}");
        }
    }
}

/// The lost copy had taken the entry back, and not received what the contract
/// paid. That is for `reclaim`, and not for an adoption.
#[test]
fn an_entry_that_was_taken_back_is_not_adopted() {
    use crate::runtime::reclaim::{Step, reclaim_by_hand};
    for v1b in [false, true] {
        let reclaimed = |run: &mut Run| {
            assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort")));
            // Alice does not unlock it.
            let expiry = trial::expiry(&run.world.borrow());
            run.processes[0].next = 1_000 * expiry + 20 * MINUTE;
            assert!(run.until(|run| run.noted(Role::Bob, "prepared ReclaimShort")));
            assert!(!run.noted(Role::Bob, "receiving payout"));
        };
        for minutes in [0, 2] {
            let mut run = goes_on_from_before_his_lock(v1b, reclaimed, minutes);
            assert!(run.until(|run| refused(run, Role::Bob)));
            let refused = adopts(&mut run, Role::Bob);
            assert!(matches!(refused, Err(AdoptError::TakenBack)), "{refused:?}");
            let last = run.processes[1].last.clone();
            let id: Hash = crate::rpc::as_hex(&last[6..70]).unwrap();
            let folder = run.world.borrow_mut().party(Role::Bob).folder.clone();
            let (keys, node) = (Keystore::open(&folder).unwrap(), node(Role::Bob));
            let done = (0..40).any(|_| {
                run.world.borrow_mut().pass(10_000);
                matches!(reclaim_by_hand(None, &keys, &node, &id), Ok(Step::Done))
            });
            assert!(done, "{v1b} {minutes}");
        }
    }
}

/// Alice is done, so her messages do not come any more. He reads what he lacks,
/// and not that his node hides something. After a while he ends all the same.
#[test]
fn an_adoption_that_comes_too_late_ends() {
    for v1b in [false, true] {
        for answered in [false, true] {
            let over = |run: &mut Run| {
                if answered {
                    run.go();
                    return;
                }
                assert!(run.until(|run| run.noted(Role::Bob, TOLD[usize::from(v1b)])));
                bob_is_away(run);
                assert!(run.until(|run| run.processes[0].finished.is_some()));
            };
            let mut run = goes_on_from_before_his_lock(v1b, over, 1);
            {
                let mut world = run.world.borrow_mut();
                world.mail.clear();
                let now = world.now() / 1_000;
                world.plan.end = now + 24 * 3_600;
                // A slower poll, to get through a day.
                world.plan.poll[1] = 300;
            }
            assert!(run.until(|run| refused(run, Role::Bob)));
            adopts(&mut run, Role::Bob).unwrap();
            run.go();
            let context = format!("{v1b} {answered}: {:#?}", run.processes[1].notes);
            assert!(run.processes[1].finished.is_some(), "{context}");
            let mut notes = run.processes[1].notes.iter();
            assert!(!notes.any(|note| note.contains(unseen::NOTE)), "{context}");
        }
    }
}

/// Alice's Bitcoin node is down since her Unlock, so nobody has taken the bitcoin
/// back, and her message goes out each minute. Bob gets it however late he comes:
/// also if his clock is set right after `run` has started, if he starts it long
/// after the adoption while his node does not answer yet, and if an earlier `run`
/// of his has stopped, or given up, while she was away.
#[test]
fn her_message_is_read_however_late_he_comes() {
    let taken = |run: &mut Run| {
        assert!(run.until(|run| run.noted(Role::Bob, TOLD[1])));
        bob_is_away(run);
        assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
        from_now_on(run, Fault::BitcoinStops(Role::Alice));
    };
    // He starts `run` after so many minutes, and what he sent for is lost before.
    let starts = |run: &mut Run, minutes: i64| {
        let process = &mut run.processes[1];
        (process.runtime, process.finished) = (None, None);
        process.next = run.world.borrow().now() + minutes * MINUTE;
        let nothing_waits = |run: &Run| {
            let mut world = run.world.borrow_mut();
            world.mail.retain(|_, (to, _)| *to != Role::Bob);
        };
        assert!(run.until(|run| {
            nothing_waits(run);
            run.processes[1].runtime.is_some()
        }));
    };
    let pass = |run: &mut Run, time: i64| {
        let until = run.world.borrow().now() + time;
        assert!(run.until(|run| run.world.borrow().now() > until));
    };
    for case in ["at once", "clock", "node", "stopped", "gave up"] {
        let mut run = goes_on_from_before_his_lock(true, taken, 1);
        let locktime = match &run.world.borrow().plan.terms {
            Terms::V1b(agreement) => i64::from(agreement.bitcoin.locktime),
            Terms::V1a(_) => unreachable!(),
        };
        run.world.borrow_mut().plan.end = locktime + 40 * 3_600;
        run.processes[1].next = 1_000 * (locktime + 4 * 3_600);
        assert!(run.until(|run| refused(run, Role::Bob)));
        adopts(&mut run, Role::Bob).unwrap();
        let now = run.world.borrow().now();
        match case {
            "clock" => {
                run.world.borrow_mut().plan.ahead[1] = -24 * 3_600;
                starts(&mut run, 1);
                pass(&mut run, MINUTE / 4);
                run.world.borrow_mut().plan.ahead[1] = 0;
            }
            "node" => {
                let start = now + 90 * MINUTE;
                let stops = (start - MINUTE, start + MINUTE / 4);
                let fault = (stops.0, stops.1, Fault::NodeStops(Role::Bob), false);
                run.world.borrow_mut().faults.push(fault);
                starts(&mut run, 90);
            }
            "stopped" | "gave up" => {
                run.processes[0].runtime = None;
                run.processes[0].next = now + 150 * MINUTE;
                starts(&mut run, 1);
                if case == "stopped" {
                    pass(&mut run, 5 * MINUTE);
                } else {
                    assert!(run.until(|run| run.processes[1].finished.is_some()));
                    assert!(run.processes[1].lost);
                    assert!(run.noted(Role::Bob, "Alice's message about her leg has not come"));
                    let took = run.world.borrow().now() - now;
                    assert!((60 * MINUTE..70 * MINUTE).contains(&took), "{took}");
                }
                run.processes[1].runtime = None;
                let away = now + 160 * MINUTE - run.world.borrow().now();
                starts(&mut run, away / MINUTE);
            }
            _ => starts(&mut run, 1),
        }
        assert!(run.until(|run| run.processes[1].finished.is_some()));
        assert_eq!(ended(&run, Role::Bob), SETTLED, "{case}");
    }
}

/// Alice has unlocked the entry, and a Reclaim that the lost copy sent too late
/// waits for a momentum, or the contract has refused it. It has taken nothing, and
/// does not keep him from answering.
#[test]
fn a_reclaim_that_came_after_her_unlock_stops_no_adoption() {
    let taken = |run: &mut Run| {
        assert!(run.until(|run| run.noted(Role::Bob, TOLD[0])));
        bob_is_away(run);
        assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
    };
    for waits in [true, false] {
        let mut run = goes_on_from_before_his_lock(false, taken, 1);
        assert!(run.until(|run| refused(run, Role::Bob)));
        let last = run.processes[1].last.clone();
        let id: Hash = crate::rpc::as_hex(&last[6..70]).unwrap();
        if waits {
            from_now_on(&run, Fault::Full(600));
            run.world.borrow_mut().pass(MINUTE);
        }
        let reclaim = sends(&run, ([0; 32], ZNN, abi::reclaim(&id)));
        if !waits {
            run.world.borrow_mut().pass(MINUTE);
        }
        let shown = node(Role::Bob).account_block(&reclaim).unwrap();
        let is_judged = shown.is_some_and(|block| block.paired().is_some());
        assert_eq!(is_judged, !waits);
        adopts(&mut run, Role::Bob).unwrap();
        run.go();
        assert_eq!(ended(&run, Role::Bob), SETTLED, "{waits}");
    }
}

/// Two more of the very same call are not it either: one that came after its
/// expiry, which has locked nothing, and one next to a Create that he knows.
#[test]
fn a_create_too_late_or_too_many_is_not_adopted() {
    for v1b in [false, true] {
        for late in [true, false] {
            let mut run = swap(v1b);
            let moment = match late {
                true => "sent Accept",
                false => "CreateShort confirmed",
            };
            assert!(run.until(|run| run.noted(Role::Bob, moment)));
            bob_is_away(&mut run);
            if late {
                let expiry = 1_000 * trial::expiry(&run.world.borrow());
                assert!(run.until(|run| run.world.borrow().now() > expiry));
            }
            let call = create_call(&run.world.borrow().plan.terms, LegId::Short).unwrap();
            let id = sends(&run, call);
            run.world.borrow_mut().pass(5 * MINUTE);
            let refused = adopts_this(&mut run, Role::Bob, &id);
            match late {
                true => assert!(matches!(refused, Err(AdoptError::PaidBack)), "{refused:?}"),
                false => assert!(matches!(refused, Err(AdoptError::HasOne)), "{refused:?}"),
            }
        }
    }
}

/// The contract pays a Create back that comes in the momentum whose time is the
/// expiry, and makes no entry of it.
#[test]
fn a_create_right_at_its_expiry_is_not_adopted() {
    for v1b in [false, true] {
        let mut run = swap(v1b);
        assert!(run.until(|run| run.noted(Role::Bob, "sent Accept")));
        bob_is_away(&mut run);
        let time = || node(Role::Bob).frontier_momentum().unwrap().timestamp as i64;
        let start = time();
        while time() == start {
            run.world.borrow_mut().pass(500);
        }
        let expiry = start + 20;
        let mut terms = run.world.borrow().plan.terms.clone();
        match &mut terms {
            Terms::V1a(agreement) => agreement.short.expiry = expiry,
            Terms::V1b(agreement) => agreement.nom.expiry = expiry,
        }
        let id = sends(&run, create_call(&terms, LegId::Short).unwrap());
        run.world.borrow_mut().pass(MINUTE);
        let taken = node(Role::Bob).account_block(&id).unwrap().unwrap();
        assert_eq!(taken.confirmation.unwrap().momentum_timestamp, expiry);
        assert!(node(Role::Bob).ptlc_entry(&id).unwrap().is_none());
        let own = run.world.borrow_mut().party(Role::Bob).folder.clone();
        let folder = directory();
        drop(SessionJournal::begin(&folder, Role::Bob, terms).unwrap());
        let refused = adopts_in(&run, Role::Bob, [&folder, &own], &id);
        assert!(matches!(refused, Err(AdoptError::PaidBack)), "{refused:?}");
        fs::remove_dir_all(folder).unwrap();
    }
}

fn locktime(run: &Run) -> i64 {
    match &run.world.borrow().plan.terms {
        Terms::V1b(agreement) => i64::from(agreement.bitcoin.locktime),
        Terms::V1a(_) => panic!("another profile"),
    }
}

/// He comes at the locktime, and Alice more than two hours later. From the
/// locktime on she can have her refund at any time, and has not had it: her
/// Bitcoin node is down. So her message still helps him.
#[test]
fn he_goes_on_listening_after_the_locktime() {
    let taken = |run: &mut Run| {
        assert!(run.until(|run| run.noted(Role::Bob, TOLD[1])));
        bob_is_away(run);
        assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
        from_now_on(run, Fault::BitcoinStops(Role::Alice));
        let locktime = 1_000 * locktime(run);
        run.processes[0].runtime = None;
        run.processes[0].next = locktime + 150 * MINUTE;
        run.world.borrow_mut().mail.clear();
    };
    let mut run = goes_on_from_before_his_lock(true, taken, 0);
    run.processes[1].next = 1_000 * locktime(&run);
    assert!(run.until(|run| refused(run, Role::Bob)));
    adopts(&mut run, Role::Bob).unwrap();
    assert!(run.until(|run| run.processes[1].finished.is_some()));
    assert_eq!(ended(&run, Role::Bob), SETTLED);
}

/// Alice never took his entry, and is away for good. His node is down for longer
/// than a `run` of his listens at least, so he has not taken it back yet. He does
/// not end before he has.
#[test]
fn he_listens_for_nothing_else_only_once_his_tokens_are_back() {
    let created = |run: &mut Run| {
        assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort")));
        run.processes[0].runtime = None;
        run.processes[0].next = i64::MAX;
        run.world.borrow_mut().mail.clear();
        // The Create gets into the chain.
        run.world.borrow_mut().pass(MINUTE);
    };
    let mut run = goes_on_from_before_his_lock(true, created, 0);
    run.processes[1].next = 1_000 * (locktime(&run) + 4 * 3_600);
    assert!(run.until(|run| refused(run, Role::Bob)));
    adopts(&mut run, Role::Bob).unwrap();
    {
        let mut world = run.world.borrow_mut();
        let now = world.now();
        let fault = Fault::NodeStops(Role::Bob);
        world.faults.push((now, now + 90 * MINUTE, fault, false));
        world.catch_up();
    }
    assert!(run.until(|run| run.noted(Role::Bob, "waiting for Alice's message")));
    assert!(!run.noted(Role::Bob, "prepared ReclaimShort"));
    run.go();
    let (_, short) = ended(&run, Role::Bob);
    assert_eq!(short, crate::session::LegEnd::Reclaimed);
}

/// Alice is away for longer than a `run` of his listens at least. She has not had
/// her refund yet, so he goes on listening.
#[test]
fn he_listens_until_she_can_have_had_her_refund() {
    let away = 100 * MINUTE;
    let taken = |run: &mut Run| {
        assert!(run.until(|run| run.noted(Role::Bob, TOLD[1])));
        bob_is_away(run);
        assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
        run.processes[0].runtime = None;
        let mut world = run.world.borrow_mut();
        run.processes[0].next = world.now() + away;
        world.mail.clear();
    };
    let mut run = goes_on_from_before_his_lock(true, taken, 1);
    assert!(run.until(|run| refused(run, Role::Bob)));
    adopts(&mut run, Role::Bob).unwrap();
    run.go();
    assert_eq!(ended(&run, Role::Bob), SETTLED);
}

/// The copy is from before his very first message, as one is that he made right
/// after `accept`. What he sends has the same numbers as what the lost copy sent.
#[test]
fn he_numbers_his_messages_as_the_lost_copy_did() {
    let sent = |run: &Run| {
        let runtime = run.processes[1].runtime.as_ref().unwrap();
        runtime.journal.sent().to_vec()
    };
    for v1b in [false, true] {
        let mut run = swap(v1b);
        let older = copy(&run, Role::Bob);
        assert!(run.until(|run| run.noted(Role::Bob, TOLD[usize::from(v1b)])));
        let lost = sent(&run);
        assert_eq!(lost.len(), 2);
        bob_is_away(&mut run);
        go_on_from(&mut run, Role::Bob, &older);
        run.processes[1].notes.clear();
        run.processes[1].next = run.world.borrow().now() + MINUTE;
        assert!(run.until(|run| refused(run, Role::Bob)));
        adopts(&mut run, Role::Bob).unwrap();
        let told = |run: &Run| run.noted(Role::Bob, TOLD[usize::from(v1b)]);
        assert!(run.until(|run| told(run) || run.noted(Role::Bob, "prepared ClaimBitcoin")));
        let now = sent(&run);
        assert_eq!(now, lost[..now.len()]);
        run.go();
        assert_eq!(ended(&run, Role::Bob), SETTLED);
    }
}
