//! The session journal: replay of every prefix, interrupted writes, damage,
//! privacy and exclusivity.

use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use super::*;
use crate::{
    files::LockedFile,
    session::{
        Event, Fault, Intent, Session,
        journal::{JournalError, PreparedSend, SessionJournal, lock_with, replay},
        message::Body,
    },
};

const NAME: &str = "session-v1.journal";
const HEADER: usize = 21 + 1 + 32;
const MAX_RECORD: usize = 64 * 1024;
const MAX_JOURNAL: usize = 4 * 1024 * 1024;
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
        Event::Received {
            body: Body::Accept {},
        },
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

fn damaged_at(bytes: &[u8], position: usize) -> Vec<u8> {
    let mut damaged = bytes.to_vec();
    damaged[position] ^= 0x01;
    damaged
}

fn invalid(result: Result<SessionJournal, JournalError>) -> bool {
    matches!(result, Err(JournalError::Invalid))
}

fn not_private(result: Result<SessionJournal, JournalError>) -> bool {
    matches!(result, Err(JournalError::NotPrivate))
}

/// Whether a journal of these bytes is refused, and so is a view of it.
fn refused(bytes: &[u8]) -> bool {
    let directory = copy(bytes);
    let view = SessionJournal::view(&directory);
    matches!(view, Err(JournalError::Invalid)) && invalid(SessionJournal::open(&directory))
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
    assert!(refused(&damaged));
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
    assert!(refused(&short));

    // Without the agreement frame there is no session to restore.
    let first = journaled.lengths[0];
    for cut in [0, HEADER - 1, HEADER, HEADER + 10, first - 1] {
        assert!(refused(&bytes[..cut]), "cut {cut}");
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
        assert!(refused(&damaged), "byte {position}");
    }

    // The header names the role: Bob cannot replay Alice's events.
    let mut bob = bytes.clone();
    bob[HEADER - 33] = 2;
    assert!(refused(&bob));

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
    assert!(matches!(
        SessionJournal::open(&copy(&extended)),
        Err(JournalError::OtherVersion)
    ));

    // A header that names another agreement is refused, even with every
    // frame linked from it.
    let mut relinked = bytes[..HEADER].to_vec();
    relinked[HEADER - 1] ^= 0x01;
    let mut tail: Hash = Sha256::digest(&relinked).into();
    let mut position = HEADER;
    while position < bytes.len() {
        let size = u32::from_be_bytes(bytes[position..position + 4].try_into().unwrap()) as usize;
        let payload = &bytes[position + 4..position + 4 + size];
        tail = link(&tail, payload);
        relinked.extend(&bytes[position..position + 4 + size]);
        relinked.extend(tail);
        position += 4 + size + 32;
    }
    assert!(refused(&relinked));

    // No write is larger than the largest record, so a last frame whose
    // size field says more is damage, not an interrupted write.
    let mut oversized = bytes.clone();
    oversized.extend((MAX_RECORD as u32 + 1).to_be_bytes());
    oversized.extend(b"{\"now\"");
    assert!(refused(&oversized));

    // Nor is a journal larger than its limit, whatever follows its frames.
    let mut overlong = bytes.clone();
    overlong.resize(MAX_JOURNAL + 1, 0);
    assert!(refused(&overlong));
}

/// Whatever comes after the agreement may be damaged: the beginning still says
/// what was agreed, and what happened up to the damage. Without the agreement
/// there is nothing.
#[test]
fn the_beginning_of_a_damaged_journal_can_be_read() {
    let journaled = journaled();
    let bytes = fs::read(file(&journaled.directory)).unwrap();
    let lengths = &journaled.lengths;
    for (frame, state) in journaled.states.iter().enumerate() {
        // The byte is in the frame after this state, or in the agreement.
        let Some(end) = lengths.get(frame + 1) else {
            break;
        };
        let mut damaged = bytes.clone();
        damaged[(lengths[frame] + end) / 2] ^= 0x01;
        let folder = copy(&damaged);
        assert!(matches!(
            SessionJournal::open(&folder),
            Err(JournalError::Invalid)
        ));
        assert_eq!(&SessionJournal::beginning(&folder).unwrap(), state);
        assert_eq!(fs::read(file(&folder)).unwrap(), damaged);
    }
    for position in [0, HEADER - 33, HEADER - 1, HEADER + 10, lengths[0] - 1] {
        let mut damaged = bytes.clone();
        damaged[position] ^= 0x03;
        let folder = copy(&damaged);
        assert!(SessionJournal::beginning(&folder).is_err(), "{position}");
    }
    // A whole one, and one whose last write was interrupted, read as they open.
    let last = journaled.states.last().unwrap();
    assert_eq!(&SessionJournal::beginning(&copy(&bytes)).unwrap(), last);
    let torn = copy(&bytes[..bytes.len() - 5]);
    let state = &journaled.states[journaled.states.len() - 2];
    assert_eq!(&SessionJournal::beginning(&torn).unwrap(), state);
}

/// Whatever is damaged, the events before it are left, and the damaged journal is
/// kept as it was. One that is whole stays as it is, and so does one of which
/// nothing can be read.
#[test]
fn a_repair_leaves_the_events_before_the_damage() {
    let journaled = journaled();
    let bytes = fs::read(file(&journaled.directory)).unwrap();
    let lengths = &journaled.lengths;
    for frame in 0..lengths.len() - 1 {
        let mut damaged = bytes.clone();
        damaged[(lengths[frame] + lengths[frame + 1]) / 2] ^= 0x01;
        let folder = copy(&damaged);
        let repaired = SessionJournal::repair(&folder).unwrap().unwrap();
        assert_eq!(repaired.left_out, bytes.len() - lengths[frame]);
        assert_eq!(repaired.last, if frame == 0 { 0 } else { T0 });
        assert_eq!(fs::read(&repaired.aside).unwrap(), damaged);
        assert_eq!(fs::read(file(&folder)).unwrap(), bytes[..lengths[frame]]);
        let journal = SessionJournal::open(&folder).unwrap();
        assert_eq!(journal.session(), &journaled.states[frame]);
        drop(journal);
        assert!(SessionJournal::repair(&folder).unwrap().is_none());
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 2);
    }
    // One that is whole, and one whose last write was interrupted.
    for whole in [&bytes[..], &bytes[..bytes.len() - 5]] {
        let folder = copy(whole);
        assert!(SessionJournal::repair(&folder).unwrap().is_none());
        assert_eq!(fs::read(file(&folder)).unwrap(), whole);
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
    }
    let mut nothing = bytes.clone();
    nothing[HEADER + 10] ^= 0x01;
    let folder = copy(&nothing);
    assert!(matches!(
        SessionJournal::repair(&folder),
        Err(JournalError::Invalid)
    ));
    assert_eq!(fs::read(file(&folder)).unwrap(), nothing);
    // Another version has written an event that is whole and unknown here. That
    // is no damage, and nothing is cut.
    let mut newer = bytes.clone();
    let payload = br#"{"now":40000,"event":{"event":"later"}}"#;
    let start: Hash = Sha256::digest(&bytes[..HEADER]).into();
    let (mut tail, mut position) = (start, HEADER);
    while position < bytes.len() {
        let size = u32::from_be_bytes(bytes[position..position + 4].try_into().unwrap()) as usize;
        tail = link(&tail, &bytes[position + 4..position + 4 + size]);
        position += 4 + size + 32;
    }
    newer.extend((payload.len() as u32).to_be_bytes());
    newer.extend(payload);
    newer.extend(link(&tail, payload));
    let folder = copy(&newer);
    for refused in [
        SessionJournal::open(&folder).err(),
        SessionJournal::repair(&folder).err(),
    ] {
        assert!(matches!(refused, Some(JournalError::OtherVersion)));
    }
    assert_eq!(fs::read(file(&folder)).unwrap(), newer);
    // All of one that is too long is kept beside it.
    let mut long = bytes.clone();
    long.resize(MAX_JOURNAL + 5_000, 7);
    let folder = copy(&long);
    let repaired = SessionJournal::repair(&folder).unwrap().unwrap();
    assert_eq!(fs::read(&repaired.aside).unwrap(), long);
    let last = journaled.states.last().unwrap();
    assert_eq!(SessionJournal::open(&folder).unwrap().session(), last);
    // One that others may read is whole. It only has to be private again.
    let folder = copy(&bytes);
    fs::set_permissions(file(&folder), Permissions::from_mode(0o644)).unwrap();
    for refused in [
        SessionJournal::open(&folder).err(),
        SessionJournal::repair(&folder).err(),
    ] {
        assert!(matches!(refused, Some(JournalError::NotPrivate)));
    }
    // Nobody repairs one that a process holds.
    let folder = copy(&bytes);
    let held = SessionJournal::open(&folder).unwrap();
    assert!(matches!(
        SessionJournal::repair(&folder),
        Err(JournalError::Busy)
    ));
    drop(held);
    // A repair that was stopped has left what it was writing.
    let folder = copy(&damaged_at(&bytes, lengths[0] + 5));
    let begun = file(&folder).with_extension("journal.repaired");
    fs::write(&begun, b"half").unwrap();
    assert!(SessionJournal::repair(&folder).unwrap().is_some());
    assert!(SessionJournal::open(&folder).is_ok() && !begun.exists());
}

/// Two repairs begin at once. The second has opened the damaged journal and waits
/// for the first, which puts a whole one in its place. That one stays: the damaged
/// one holds nothing any more that the second could go by.
#[test]
fn a_repair_leaves_the_journal_of_another_repair() {
    let journaled = journaled();
    let bytes = fs::read(file(&journaled.directory)).unwrap();
    let end = journaled.lengths[2];
    // The second can come too late to find the damaged one.
    let waited = (0..200).any(|_| {
        let folder = copy(&damaged_at(&bytes, end + 5));
        let first = File::open(file(&folder)).unwrap();
        let first = LockedFile::try_acquire(first, false).unwrap();
        let second = std::thread::scope(|scope| {
            let second = scope.spawn(|| SessionJournal::repair(&folder));
            std::thread::sleep(std::time::Duration::from_millis(15));
            let whole = file(&copy(&bytes[..end]));
            fs::rename(whole, file(&folder)).unwrap();
            drop(first);
            second.join().unwrap()
        });
        assert_eq!(fs::read(file(&folder)).unwrap(), bytes[..end]);
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        match second {
            Ok(None) => false,
            other => {
                assert!(matches!(other, Err(JournalError::Busy)), "{other:?}");
                true
            }
        }
    });
    assert!(waited);
}

/// A view reads what opening would, also while a process holds the session.
/// It leaves an interrupted write out, and in its place.
#[test]
fn a_view_reads_a_held_journal_and_changes_nothing() {
    let journaled = journaled();
    let bytes = fs::read(file(&journaled.directory)).unwrap();
    let sends = |sends: &[PreparedSend]| -> Vec<_> {
        sends
            .iter()
            .map(|send| (send.intent, send.hash, send.confirmed))
            .collect()
    };
    for (count, length) in journaled.lengths.iter().enumerate() {
        let next = journaled.lengths.get(count + 1).unwrap_or(length);
        for cut in [*length, (length + next) / 2] {
            let directory = copy(&bytes[..cut]);
            let view = SessionJournal::view(&directory).unwrap();
            assert!(!view.held);
            assert_eq!(view.session, journaled.states[count], "cut {cut}");
            assert_eq!(fs::read(file(&directory)).unwrap(), bytes[..cut]);

            let journal = SessionJournal::open(&directory).unwrap();
            let held = SessionJournal::view(&directory).unwrap();
            assert!(held.held);
            assert_eq!(held.session, view.session);
            for view in [&view, &held] {
                assert_eq!(sends(&view.prepared_sends), sends(journal.prepared_sends()));
            }
        }
    }
}

/// A view takes the lock for an instant. A writer that finds it taken asks
/// again, and only a lock that stays makes the journal busy.
#[test]
fn a_writer_waits_for_a_lock_that_is_soon_given_back() {
    let directory = journaled().directory;
    let open = || File::open(file(&directory)).unwrap();
    let mut view = Some(LockedFile::try_acquire(open(), true).unwrap());
    // Nor does one view take another for a writer.
    assert!(!SessionJournal::view(&directory).unwrap().held);
    let mut pauses = 0;
    let writer = lock_with(open(), || {
        pauses += 1;
        view = None;
    });
    assert!(writer.is_ok());
    assert_eq!(pauses, 1);
    assert!(matches!(
        lock_with(open(), || pauses += 1),
        Err(JournalError::Busy)
    ));
    assert!(pauses > 2);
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
        Err(JournalError::NotPrivate)
    ));
    fs::copy(file(&journaled.directory), file(&shared)).unwrap();
    let hidden = |directory: &Path| {
        let view = SessionJournal::view(directory);
        matches!(view, Err(JournalError::NotPrivate))
    };
    assert!(hidden(&shared));

    let readable = journaled.directory.clone();
    fs::set_permissions(file(&readable), Permissions::from_mode(0o640)).unwrap();
    assert!(hidden(&readable));
    assert!(not_private(SessionJournal::open(&readable)));
    // It is refused before anything is read or changed: an interrupted
    // write at its end stays.
    let interrupted = fs::metadata(file(&readable)).unwrap().len() + 3;
    OpenOptions::new()
        .append(true)
        .open(file(&readable))
        .unwrap()
        .write_all(&[0, 0, 1])
        .unwrap();
    assert!(not_private(SessionJournal::open(&readable)));
    assert_eq!(fs::metadata(file(&readable)).unwrap().len(), interrupted);
    fs::set_permissions(file(&readable), Permissions::from_mode(0o600)).unwrap();
    SessionJournal::open(&readable).unwrap();
    fs::set_permissions(file(&readable), Permissions::from_mode(0o600)).unwrap();
    SessionJournal::open(&readable).unwrap();

    let linked = directory();
    symlink(file(&readable), file(&linked)).unwrap();
    assert!(SessionJournal::open(&linked).is_err());
    assert!(SessionJournal::view(&linked).is_err());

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

/// A replaced send has its new bytes, and keeps the earlier ones: another
/// node can still have that block, which then becomes the send again.
#[test]
fn a_replaced_send_keeps_the_blocks_before_it() {
    let journaled = journaled();
    let first = ([0x61; 32], b"signed unlock".to_vec());
    let second = ([0x62; 32], b"replacement".to_vec());
    let third = ([0x63; 32], b"another".to_vec());
    let replaced = |old: &(Hash, Vec<u8>), new: &(Hash, Vec<u8>)| Event::Replaced {
        intent: Intent::UnlockShort,
        old: old.0,
        hash: new.0,
        signed: new.1.clone(),
    };
    let restored = Event::Restored {
        intent: Intent::UnlockShort,
        hash: first.0,
    };
    for (event, current, earlier) in [
        (replaced(&first, &second), &second, vec![&first]),
        (replaced(&second, &third), &third, vec![&first, &second]),
        (restored, &first, vec![&third, &second]),
    ] {
        let mut journal = SessionJournal::open(&journaled.directory).unwrap();
        assert!(journal.record(&event, T0).unwrap());
        drop(journal);
        let reopened = SessionJournal::open(&journaled.directory).unwrap();
        assert_eq!(reopened.prepared(Intent::UnlockShort), Some(&current.1[..]));
        let sends = reopened.prepared_sends();
        let unlocks: Vec<_> = sends
            .iter()
            .filter(|send| send.intent == Intent::UnlockShort)
            .collect();
        assert_eq!(unlocks.len(), 1);
        assert_eq!(unlocks[0].hash, current.0);
        assert_eq!(unlocks[0].earlier.iter().collect::<Vec<_>>(), earlier);
        // The other sends keep theirs.
        assert!(
            sends
                .iter()
                .all(|send| send.intent == Intent::UnlockShort || send.earlier.is_empty())
        );
    }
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

/// A replacement of Alice's short-leg Unlock with `size` signed bytes.
fn replaced(old: Hash, hash: Hash, size: usize) -> Event {
    Event::Replaced {
        intent: Intent::UnlockShort,
        old,
        hash,
        signed: vec![0x5a; size],
    }
}

fn numbered(index: u64) -> Hash {
    let mut hash = [0x70; 32];
    hash[..8].copy_from_slice(&index.to_be_bytes());
    hash
}

/// A record over the size limit, or one that would take the journal past
/// its own, is refused before anything is written, and the journal stays
/// usable.
#[test]
fn records_and_journals_stay_within_their_limits() {
    let journaled = journaled();
    let path = file(&journaled.directory);
    let mut journal = SessionJournal::open(&journaled.directory).unwrap();
    let before = fs::metadata(&path).unwrap().len();
    // Signed bytes are journaled as hex: twice their size.
    let large = replaced([0x61; 32], numbered(0), MAX_RECORD / 2);
    assert!(matches!(
        journal.record(&large, T0),
        Err(JournalError::Full)
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), before);

    let mut old = [0x61; 32];
    let mut full = false;
    for index in 1..100 {
        let event = replaced(old, numbered(index), 30_000);
        match journal.record(&event, T0) {
            Ok(true) => old = numbered(index),
            Err(JournalError::Full) => {
                full = true;
                break;
            }
            other => panic!("record {index}: {other:?}"),
        }
    }
    assert!(full);
    assert!(fs::metadata(&path).unwrap().len() <= MAX_JOURNAL as u64);
    drop(journal);
    let is_whole = || {
        let reopened = SessionJournal::open(&journaled.directory).unwrap();
        let last = reopened.prepared(Intent::UnlockShort);
        assert_eq!(last, Some(&[0x5a; 30_000][..]));
    };
    is_whole();
    // One more frame goes over the limit. Up to there it looks as if a write had
    // been interrupted, but nothing opens it before it is repaired.
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(&60_500_u32.to_be_bytes()).unwrap();
    file.write_all(&[0x5a; 62_000]).unwrap();
    assert!(invalid(SessionJournal::open(&journaled.directory)));
    let repaired = SessionJournal::repair(&journaled.directory).unwrap();
    assert_eq!(repaired.unwrap().left_out, 62_004);
    is_whole();
}

/// After a write whose outcome is unknown, the journal takes no more
/// records: the session in memory may no longer match the file.
#[test]
fn a_write_of_unknown_outcome_stops_the_journal() {
    let journaled = journaled();
    let path = file(&journaled.directory);
    let mut journal = SessionJournal::open(&journaled.directory).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(
        journal.record(&replaced([0x61; 32], numbered(1), 8), T0),
        Err(JournalError::NotPrivate)
    ));
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        journal.record(&replaced([0x61; 32], numbered(1), 8), T0),
        Err(JournalError::WriteOutcomeUnknown)
    ));
}

/// A full disk takes none of a frame, a part of it, or all of it without a
/// sync. The event has not happened, and nothing of it stays: not for this
/// process, which goes on once there is room, nor for the next one.
#[test]
fn a_full_disk_leaves_nothing_in_the_journal() {
    let journaled = journaled();
    let path = file(&journaled.directory);
    let mut journal = SessionJournal::open(&journaled.directory).unwrap();
    let hash = |journal: &SessionJournal| {
        let mut sends = journal.prepared_sends().iter();
        let unlock = sends.find(|send| send.intent == Intent::UnlockShort);
        unlock.unwrap().hash
    };
    let (before, old) = (fs::read(&path).unwrap(), hash(&journal));
    // How much of a frame is written depends on the frame.
    for number in 0..40 {
        crate::simulated::fill_the_disk(true);
        assert!(matches!(
            journal.record(&replaced(old, numbered(number), 8), T0),
            Err(JournalError::Storage(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(hash(&journal), old);
    }
    crate::simulated::fill_the_disk(false);
    assert!(journal.record(&replaced(old, numbered(7), 8), T0).unwrap());
    drop(journal);
    let reopened = SessionJournal::open(&journaled.directory).unwrap();
    assert_eq!(reopened.discarded_bytes(), 0);
    assert_eq!(hash(&reopened), numbered(7));
}

/// The disk does not even let go of what it has taken. That goes before the next
/// event, once it can. If somebody else has written to the journal by then, it
/// stays as it is, and takes no more events.
#[test]
fn what_a_failed_write_left_goes_before_the_next_event() {
    for from_elsewhere in [false, true] {
        let journaled = journaled();
        let path = file(&journaled.directory);
        let mut journal = SessionJournal::open(&journaled.directory).unwrap();
        let before = fs::read(&path).unwrap();
        // How much of a frame is written depends on the frame.
        let mut numbers = (0..40).map(numbered);
        crate::simulated::fill_the_disk(true);
        crate::simulated::hold_what_is_written(true);
        let left = numbers.any(|hash| {
            let failed = journal.record(&replaced([0x61; 32], hash, 8), T0);
            assert!(matches!(failed, Err(JournalError::Storage(_))));
            fs::read(&path).unwrap() != before
        });
        assert!(left);
        crate::simulated::fill_the_disk(false);
        crate::simulated::hold_what_is_written(false);
        if from_elsewhere {
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(&[7; 5_000]).unwrap();
        }
        let found = fs::read(&path).unwrap();
        let next = replaced([0x61; 32], numbered(50), 8);
        if from_elsewhere {
            for end in [JournalError::Invalid, JournalError::WriteOutcomeUnknown] {
                let refused = journal.record(&next, T0).unwrap_err();
                assert_eq!(refused.to_string(), end.to_string());
            }
            assert_eq!(fs::read(&path).unwrap(), found);
            continue;
        }
        assert!(journal.record(&next, T0).unwrap());
        assert_eq!(fs::read(&path).unwrap()[..before.len()], before);
        drop(journal);
        let reopened = SessionJournal::open(&journaled.directory).unwrap();
        assert_eq!(reopened.discarded_bytes(), 0);
        let mut sends = reopened.prepared_sends().iter();
        assert!(sends.any(|send| send.hash == numbered(50)));
    }
}

/// Bytes another writer appended are found before the next record is
/// written after them.
#[test]
fn bytes_appended_by_another_writer_stop_the_next_record() {
    let journaled = journaled();
    let path = file(&journaled.directory);
    let mut journal = SessionJournal::open(&journaled.directory).unwrap();
    OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"foreign")
        .unwrap();
    let length = fs::metadata(&path).unwrap().len();
    assert!(matches!(
        journal.record(&replaced([0x61; 32], numbered(1), 8), T0),
        Err(JournalError::Invalid)
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), length);
}

/// Journals that the engine of commit 946b04a wrote in its simulated world, with
/// synthetic keys, and how each swap ended. They are the ones of 5,983 that
/// differ most in their events, and in when these came.
const OLDER: [(&str, &str); 16] = [
    ("01-v1b-alice", "long reclaimed, short not funded"),
    ("02-v1b-bob", "long redeemed, short redeemed"),
    ("03-v1a-alice", "long reclaimed, short not funded"),
    ("04-v1a-bob", "long redeemed, short redeemed"),
    ("05-v1b-bob", "long redeemed, short reclaimed"),
    ("06-v1b-alice", "long redeemed, short redeemed"),
    ("07-v1a-bob", "long left open, short reclaimed"),
    ("08-v1a-alice", "long redeemed, short redeemed"),
    ("09-v1b-bob", "long left open, short reclaimed"),
    ("10-v1a-bob", "long redeemed, short reclaimed"),
    ("11-v1a-bob", "long not funded, short not funded"),
    ("12-v1a-bob", "long redeemed, short redeemed"),
    ("13-v1b-bob", "long left open, short not funded"),
    ("14-v1b-bob", "long redeemed, short redeemed"),
    ("15-v1a-alice", "long redeemed, short redeemed"),
    ("16-v1b-bob", "long redeemed, short redeemed"),
];

/// Whoever changes to a newer engine in the middle of a swap goes on from the
/// journal of the older one. The newer one replays it by its own rules, and
/// refuses it if one of these would not have let an event happen, or not have
/// changed anything by it: a deadline that comes a minute sooner or later is
/// enough. The party's funds would stay locked. So a change that fails here
/// needs a way to read what was written before it.
#[test]
fn a_journal_of_an_older_engine_still_opens() {
    let journals = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/journals");
    for (name, end) in OLDER {
        let bytes = fs::read(journals.join(format!("{name}.journal"))).unwrap();
        let opened = SessionJournal::open(&copy(&bytes));
        let journal = opened.unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(journal.discarded_bytes(), 0, "{name}");
        let summary = journal.session().summary().to_string();
        assert_eq!(summary, format!("{end}, done"), "{name}");
    }
    assert_eq!(fs::read_dir(journals).unwrap().count(), OLDER.len());
}
