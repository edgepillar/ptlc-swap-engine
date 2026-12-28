//! A party that goes on from an older copy of its session directory.

use std::fs;

use super::{
    trial::{MINUTE, SETTLED, blocks, ended, lose_the_pillars, place},
    *,
};
use crate::{
    nom::{PTLC_CONTRACT, ZNN, abi, block::Template},
    runtime::{
        ContractCall,
        adopt::{AdoptError, adopt},
        create_call,
    },
    session::LegId,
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

/// Take the Create that `run` has named for the party's own, by hand.
fn adopts(run: &mut Run, role: Role) -> Result<(), AdoptError> {
    let last = &run.processes[role as usize].last;
    let id = last.strip_prefix("block ").and_then(|rest| rest.get(..64));
    let id = crate::rpc::as_hex(id.unwrap_or_else(|| panic!("{last}"))).unwrap();
    adopts_this(run, role, &id)
}

fn adopts_this(run: &mut Run, role: Role, id: &Hash) -> Result<(), AdoptError> {
    let folder = {
        let mut world = run.world.borrow_mut();
        world.acts = role;
        world.party(role).folder.clone()
    };
    run.processes[role as usize].runtime = None;
    let mut journal = SessionJournal::open(&folder).unwrap();
    let keys = Keystore::open(&folder).unwrap();
    let url = format!("http://{role:?}-nom{DOMAIN}").to_lowercase();
    let node = NomClient::new(&url, Limits::default()).unwrap();
    let now = run.world.borrow().now() / 1_000 + run.world.borrow().plan.ahead[role as usize];
    adopt(&mut journal, &keys, &node, id, now)
}

/// Other software sends this call of the contract from Bob's account.
fn sends(run: &Run, (amount, token, data): ContractCall) -> Hash {
    let folder = {
        let mut world = run.world.borrow_mut();
        world.acts = Role::Bob;
        world.party(Role::Bob).folder.clone()
    };
    let keys = Keystore::open(&folder).unwrap();
    let node = NomClient::new(&format!("http://bob-nom{DOMAIN}"), Limits::default()).unwrap();
    let own = keys.account().address();
    let chain_id = node.frontier_momentum().unwrap().chain_id;
    let position = node.next_position(chain_id, &own).unwrap();
    let block = Template::send(position, PTLC_CONTRACT, amount, token, data);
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
        let (mut fresh, mut taken) = (0, false);
        for _ in 0..200 {
            match adopts_this(&mut run, Role::Bob, &entry) {
                Err(AdoptError::Unknown | AdoptError::TooFresh(..)) => fresh += 1,
                done => {
                    done.unwrap();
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

fn bob_is_away(run: &mut Run) {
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
            let keys = Keystore::open(&folder).unwrap();
            let url = format!("http://bob-nom{DOMAIN}");
            let node = NomClient::new(&url, Limits::default()).unwrap();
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
/// waits for a momentum. It has taken nothing, and does not keep him from
/// answering.
#[test]
fn a_reclaim_that_waits_after_her_unlock_stops_no_adoption() {
    let taken = |run: &mut Run| {
        assert!(run.until(|run| run.noted(Role::Bob, TOLD[0])));
        bob_is_away(run);
        assert!(run.until(|run| run.noted(Role::Alice, "UnlockShort confirmed")));
    };
    let mut run = goes_on_from_before_his_lock(false, taken, 1);
    assert!(run.until(|run| refused(run, Role::Bob)));
    let last = run.processes[1].last.clone();
    let id: Hash = crate::rpc::as_hex(&last[6..70]).unwrap();
    from_now_on(&run, Fault::Full(600));
    run.world.borrow_mut().pass(MINUTE);
    sends(&run, ([0; 32], ZNN, abi::reclaim(&id)));
    adopts(&mut run, Role::Bob).unwrap();
    run.go();
    assert_eq!(ended(&run, Role::Bob), SETTLED);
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
