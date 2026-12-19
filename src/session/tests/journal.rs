//! The session journal: replay of every prefix, interrupted writes, damage,
//! privacy and exclusivity.

use std::{
    fs::{self, OpenOptions, Permissions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use super::*;
use crate::session::{
    Event, Fault, Intent, Session,
    journal::{JournalError, SessionJournal, replay},
    message::Body,
};

const NAME: &str = "session-v1.journal";
const HEADER: usize = 21 + 1 + 32;
const T0: i64 = 40_000;

fn alice_events() -> Vec<Event> {
    let funded = |leg: LegId, entry_id: Hash| {
        let pre_signature = pre_signature(leg, &entry_id);
        match leg {
            LegId::Long => Body::LongFunded {
                entry_id,
                pre_signature,
            },
            LegId::Short => Body::ShortFunded {
                entry_id,
                pre_signature,
            },
        }
    };
    vec![
        Event::Sent {
            body: Body::Offer {
                agreement: Box::new(terms()),
            },
        },
        Event::Received { body: Body::Accept },
        Event::Prepared {
            intent: Intent::CreateLong,
            hash: LONG_ID,
            signed: b"signed create".to_vec(),
        },
        Event::Confirmed {
            intent: Intent::CreateLong,
            momentum_timestamp: T0,
        },
        Event::Entry {
            leg: LegId::Long,
            id: LONG_ID,
            entry: Some(entry(LegId::Long, LONG_ID)),
        },
        Event::Sent {
            body: funded(LegId::Long, LONG_ID),
        },
        Event::Received {
            body: funded(LegId::Short, SHORT_ID),
        },
        Event::Entry {
            leg: LegId::Short,
            id: SHORT_ID,
            entry: Some(entry(LegId::Short, SHORT_ID)),
        },
        Event::Prepared {
            intent: Intent::UnlockShort,
            hash: [0x61; 32],
            signed: b"signed unlock".to_vec(),
        },
    ]
}

struct Journaled {
    directory: PathBuf,
    /// The session after each prefix of journaled events, from none.
    states: Vec<Session>,
    /// The file length after each prefix.
    lengths: Vec<usize>,
}

fn file(directory: &Path) -> PathBuf {
    directory.join(NAME)
}

fn journaled() -> Journaled {
    let directory = directory();
    let mut journal = SessionJournal::create(&directory, Role::Alice, terms()).unwrap();
    let mut states = vec![journal.session().clone()];
    let mut lengths = vec![fs::metadata(file(&directory)).unwrap().len() as usize];
    for event in alice_events() {
        assert!(journal.record(&event, T0).unwrap(), "{event:?}");
        states.push(journal.session().clone());
        lengths.push(fs::metadata(file(&directory)).unwrap().len() as usize);
    }
    Journaled {
        directory,
        states,
        lengths,
    }
}

fn copy(bytes: &[u8]) -> PathBuf {
    let directory = directory();
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file(&directory))
        .unwrap()
        .write_all(bytes)
        .unwrap();
    directory
}

fn invalid(result: Result<SessionJournal, JournalError>) -> bool {
    matches!(result, Err(JournalError::Invalid))
}

fn link(previous: &Hash, payload: &[u8]) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"Zenon/PTLC/swap/session-journal/v1\0");
    hash.update(previous);
    hash.update((payload.len() as u32).to_be_bytes());
    hash.update(payload);
    hash.finalize().into()
}

#[test]
fn every_prefix_replays_to_the_state_it_recorded() {
    let journaled = journaled();
    let bytes = fs::read(file(&journaled.directory)).unwrap();
    for (count, length) in journaled.lengths.iter().enumerate() {
        let journal = SessionJournal::open(&copy(&bytes[..*length])).unwrap();
        assert_eq!(journal.discarded_bytes(), 0);
        assert_eq!(
            journal.session(),
            &journaled.states[count],
            "prefix {count}"
        );
    }

    let journal = SessionJournal::open(&journaled.directory).unwrap();
    assert_eq!(journal.session(), journaled.states.last().unwrap());
    assert_eq!(journal.sent().len(), 2);
    assert!(matches!(journal.sent()[0], Body::Offer { .. }));
    assert!(matches!(journal.sent()[1], Body::LongFunded { .. }));
    assert_eq!(
        journal.prepared(Intent::CreateLong),
        Some(&b"signed create"[..])
    );
    assert_eq!(
        journal.prepared(Intent::UnlockShort),
        Some(&b"signed unlock"[..])
    );
    assert_eq!(journal.prepared(Intent::ReclaimLong), None);
}

#[test]
fn opening_removes_an_interrupted_write() {
    let journaled = journaled();
    let bytes = fs::read(file(&journaled.directory)).unwrap();
    for frame in 1..journaled.lengths.len() {
        let start = journaled.lengths[frame - 1];
        let end = journaled.lengths[frame];
        let mut cuts = vec![start + 1, start + 3, start + 4, (start + end) / 2, end - 1];
        cuts.dedup();
        for cut in cuts {
            let directory = copy(&bytes[..cut]);
            let mut journal = SessionJournal::open(&directory).unwrap();
            assert_eq!(
                journal.discarded_bytes(),
                cut - start,
                "frame {frame} cut {cut}"
            );
            assert_eq!(journal.session(), &journaled.states[frame - 1]);
            assert_eq!(
                fs::metadata(file(&directory)).unwrap().len() as usize,
                start
            );
            // The journal continues from the last complete frame.
            let event = &alice_events()[frame - 1];
            assert!(journal.record(event, T0).unwrap());
            drop(journal);
            let reopened = SessionJournal::open(&directory).unwrap();
            assert_eq!(reopened.discarded_bytes(), 0);
            assert_eq!(reopened.session(), &journaled.states[frame]);
        }
    }

    let mut zeroed = bytes.clone();
    zeroed.extend([0; 100]);
    let journal = SessionJournal::open(&copy(&zeroed)).unwrap();
    assert_eq!(journal.discarded_bytes(), 100);
    assert_eq!(journal.session(), journaled.states.last().unwrap());

    // A power loss can keep a write's length but not its later pages, which
    // read as zeros. That last frame was never synced, so nothing acted on
    // it: it is dropped as an interrupted write.
    let mut paged = bytes.clone();
    let size = 3 * 4096;
    paged.extend((size as u32).to_be_bytes());
    paged.extend(vec![b'x'; size]);
    paged.extend([0x5a; 32]);
    let boundary = (bytes.len() + 1).next_multiple_of(4096);
    paged[boundary..].fill(0);
    let journal = SessionJournal::open(&copy(&paged)).unwrap();
    assert_eq!(journal.discarded_bytes(), paged.len() - bytes.len());
    assert_eq!(journal.session(), journaled.states.last().unwrap());
    // Without the zeroed pages, the same frame is damage, and refused.
    let mut damaged = paged.clone();
    let end = damaged.len();
    damaged[end - 1] = 1;
    assert!(invalid(SessionJournal::open(&copy(&damaged))));
    // A frame whose first two pages reached the disk loses only the rest.
    let mut two = bytes.clone();
    two.extend((size as u32).to_be_bytes());
    two.extend(vec![b'x'; size]);
    two.extend([0x5a; 32]);
    let second = (bytes.len() + 1).next_multiple_of(4096) + 4096;
    two[second..].fill(0);
    let journal = SessionJournal::open(&copy(&two)).unwrap();
    assert_eq!(journal.discarded_bytes(), two.len() - bytes.len());
    // A frame written whole, then damaged, stays refused even when zeros
    // that another write left follow it past a page boundary: dropping it
    // could lose a decision already acted on.
    let mut short = bytes.clone();
    let last = short.len() - 1;
    short[last] ^= 0x01;
    let past = (short.len() + 1).next_multiple_of(4096) + 64;
    short.resize(past, 0);
    assert!(invalid(SessionJournal::open(&copy(&short))));

    // Without the agreement frame there is no session to restore.
    let first = journaled.lengths[0];
    for cut in [0, HEADER - 1, HEADER, HEADER + 10, first - 1] {
        assert!(
            invalid(SessionJournal::open(&copy(&bytes[..cut]))),
            "cut {cut}"
        );
    }
}

#[test]
fn damaged_journals_are_refused() {
    let journaled = journaled();
    let bytes = fs::read(file(&journaled.directory)).unwrap();
    let mut positions = vec![0, HEADER - 33, HEADER - 1];
    let frames = journaled.lengths.len();
    for frame in 1..frames {
        let start = journaled.lengths[frame - 1];
        let end = journaled.lengths[frame];
        // A lengthened size field, here at `start + 3`, is refused too, even
        // in the last frame.
        positions.extend([start, start + 3, start + 4, (start + end) / 2, end - 1]);
    }
    for position in positions {
        let mut damaged = bytes.clone();
        damaged[position] ^= 0x01;
        assert!(
            invalid(SessionJournal::open(&copy(&damaged))),
            "byte {position}"
        );
    }

    // The header names the role: Bob cannot replay Alice's events.
    let mut bob = bytes.clone();
    bob[HEADER - 33] = 2;
    assert!(invalid(SessionJournal::open(&copy(&bob))));

    // A correctly linked frame whose event changes nothing was never
    // journaled by the engine.
    let mut tail: Hash = Sha256::digest(&bytes[..HEADER]).into();
    let mut position = HEADER;
    while position < bytes.len() {
        let size = u32::from_be_bytes(bytes[position..position + 4].try_into().unwrap()) as usize;
        tail = link(&tail, &bytes[position + 4..position + 4 + size]);
        position += 4 + size + 32;
    }
    let payload =
        serde_json::to_vec(&serde_json::json!({"now": T0, "event": {"event": "tick"}})).unwrap();
    let mut extended = bytes.clone();
    extended.extend((payload.len() as u32).to_be_bytes());
    extended.extend(&payload);
    extended.extend(link(&tail, &payload));
    assert!(invalid(SessionJournal::open(&copy(&extended))));
}

#[test]
fn the_journal_is_private_and_exclusive() {
    let journaled = journaled();
    let open = SessionJournal::open(&journaled.directory).unwrap();
    assert!(matches!(
        SessionJournal::open(&journaled.directory),
        Err(JournalError::Busy)
    ));
    drop(open);
    assert!(matches!(
        SessionJournal::create(&journaled.directory, Role::Alice, terms()),
        Err(JournalError::Storage(_))
    ));

    let shared = directory();
    fs::set_permissions(&shared, Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        SessionJournal::create(&shared, Role::Alice, terms()),
        Err(JournalError::Invalid)
    ));

    let readable = journaled.directory.clone();
    fs::set_permissions(file(&readable), Permissions::from_mode(0o640)).unwrap();
    assert!(invalid(SessionJournal::open(&readable)));
    fs::set_permissions(file(&readable), Permissions::from_mode(0o600)).unwrap();
    SessionJournal::open(&readable).unwrap();

    let linked = directory();
    symlink(file(&readable), file(&linked)).unwrap();
    assert!(SessionJournal::open(&linked).is_err());

    let mut bad = agreement();
    bad.timing.confirm = 0;
    assert!(matches!(
        SessionJournal::create(&directory(), Role::Bob, Terms::V1a(bad)),
        Err(JournalError::Agreement(_))
    ));
}

#[test]
fn refused_and_unchanged_events_write_nothing() {
    let journaled = journaled();
    let mut journal = SessionJournal::open(&journaled.directory).unwrap();
    let length = || fs::metadata(file(&journaled.directory)).unwrap().len() as usize;
    let before = length();
    assert!(!journal.record(&Event::Tick, T0).unwrap());
    assert!(matches!(
        journal.record(
            &Event::Prepared {
                intent: Intent::ReclaimLong,
                hash: [0x63; 32],
                signed: Vec::new(),
            },
            T0,
        ),
        Err(JournalError::Fault(Fault::Unrequested))
    ));
    assert_eq!(length(), before);
    // A deadline that passes is a change, and is journaled.
    let deadline = agreement().alice_unlock_deadline();
    assert!(journal.record(&Event::Tick, deadline).unwrap());
    assert!(length() > before);
    drop(journal);
    let reopened = SessionJournal::open(&journaled.directory).unwrap();
    assert!(
        !reopened
            .session()
            .actions()
            .iter()
            .any(|action| matches!(action, crate::session::Action::Publish(_)))
    );
}

#[test]
fn a_replaced_send_keeps_only_its_new_bytes() {
    let journaled = journaled();
    let mut journal = SessionJournal::open(&journaled.directory).unwrap();
    let event = Event::Replaced {
        intent: Intent::UnlockShort,
        old: [0x61; 32],
        hash: [0x62; 32],
        signed: b"replacement".to_vec(),
    };
    assert!(journal.record(&event, T0).unwrap());
    drop(journal);
    let reopened = SessionJournal::open(&journaled.directory).unwrap();
    assert_eq!(
        reopened.prepared(Intent::UnlockShort),
        Some(&b"replacement"[..])
    );
    let unlocks: Vec<_> = reopened
        .prepared_sends()
        .iter()
        .filter(|send| send.intent == Intent::UnlockShort)
        .collect();
    assert_eq!(unlocks.len(), 1);
    assert_eq!(unlocks[0].hash, [0x62; 32]);
}

/// Replay, without the file system, every truncation of the journal and
/// every flip of the lowest and highest bit of every byte. A replay must
/// never reach a state that was not recorded.
#[test]
fn every_cut_and_bit_flip_replays_only_to_a_recorded_state() {
    let journaled = journaled();
    let bytes = fs::read(file(&journaled.directory)).unwrap();
    let lengths = &journaled.lengths;

    // A cut keeps exactly the complete frames before it. Without the
    // agreement frame there is no session.
    for cut in 0..=bytes.len() {
        let result = replay(&bytes[..cut]);
        match lengths.iter().rposition(|length| *length <= cut) {
            None => assert!(matches!(result, Err(JournalError::Invalid)), "cut {cut}"),
            Some(frames) => {
                let replayed = result.unwrap_or_else(|error| panic!("cut {cut}: {error:?}"));
                assert_eq!(replayed.length, lengths[frames], "cut {cut}");
                assert_eq!(replayed.session, journaled.states[frames], "cut {cut}");
            }
        }
    }

    // Every flipped bit is refused. A lengthened size field must not make
    // complete frames read as an interrupted write and be discarded.
    for position in 0..bytes.len() {
        for mask in [0x01, 0x80] {
            let mut damaged = bytes.clone();
            damaged[position] ^= mask;
            match replay(&damaged) {
                Err(JournalError::Invalid) => {}
                Err(error) => panic!("byte {position} mask {mask:#04x}: {error:?}"),
                Ok(replayed) => panic!(
                    "byte {position} mask {mask:#04x} replayed {} of {} bytes",
                    replayed.length,
                    bytes.len()
                ),
            }
        }
    }
}
