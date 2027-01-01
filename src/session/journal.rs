//! Write-ahead journal of one session.
//!
//! The journal file `session-v1.journal` sits in the session directory, which
//! must be private to its owner. It holds a header that binds the role and
//! the agreement digest, then hash-chained frames: the agreement first, then
//! every event that changed the session, each with the time it was applied
//! at. Opening the journal replays those events, so it rebuilds exactly the
//! state that existed after the last journaled event.
//!
//! [`SessionJournal::record`] writes and syncs an event before the session
//! applies it, so the runtime acts only on journaled state. A frame that a
//! crash left incomplete was never applied; opening the journal removes it.
//! Any other damage refuses the journal.
//!
//! After a restart the runtime delivers every journaled message again and
//! republishes the journaled bytes of each send the session still requests.
//! Peers and nodes treat repeats as no-ops.

use std::{
    fmt,
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Read, Write},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    thread::sleep,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    Event, Fault, Intent, Publish, Role, Session,
    agreement::{AgreementError, Terms},
    message::Body,
};
use crate::{
    files::{LockedFile, open_directory, private_file_options, private_regular, same_inode},
    nom::Hash,
};

const MAGIC: &[u8] = b"PTLC-SWAP-SESSION-v1\0";
const HEADER: usize = MAGIC.len() + 1 + 32;
const FRAME_OVERHEAD: usize = 4 + 32;
const MAX_RECORD: usize = 64 * 1024;
const MAX_JOURNAL: usize = 4 * 1024 * 1024;

/// How often a writer asks for the lock before the journal counts as busy,
/// and how long it waits in between: [`SessionJournal::view`] takes the lock
/// for an instant too.
const LOCK_TRIES: usize = 5;
const LOCK_PAUSE: Duration = Duration::from_millis(10);

#[derive(Debug)]
pub enum JournalError {
    /// Another process holds the session.
    Busy,
    /// The journal is damaged.
    Invalid,
    /// An event in it is whole, and this engine does not know it or would not
    /// have let it happen: another version wrote it.
    OtherVersion,
    /// The directory or the file is a link, or not private.
    NotPrivate,
    /// The journal is full.
    Full,
    /// The file was not as this process had left it when it last wrote to it.
    /// Reopen the journal to learn what it has.
    WriteOutcomeUnknown,
    Agreement(AgreementError),
    /// The session refused the event; nothing was written.
    Fault(Fault),
    Storage(io::Error),
}

impl fmt::Display for JournalError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => out.write_str("another process holds this session"),
            Self::Invalid => out.write_str("it is damaged"),
            Self::OtherVersion => out.write_str(
                "it is whole, and it has an event that this version of the engine does not know, \
                 or would not have let happen. Use the version that wrote it, or a newer one",
            ),
            Self::NotPrivate => out.write_str(
                "it or its directory is a link, has a second name, or can be read by others. Name \
                 the directory itself, with `chmod 700` and `chmod 600` for its files, or make a \
                 copy of it, which has no other names",
            ),
            Self::Full => out.write_str("it is full"),
            Self::WriteOutcomeUnknown => {
                out.write_str("a write may not have reached it: start again to find out")
            }
            Self::Agreement(error) => write!(out, "agreement: {error}"),
            Self::Fault(fault) => write!(out, "the session refused an event ({fault:?})"),
            Self::Storage(error) => write!(out, "{error}"),
        }
    }
}

impl From<io::Error> for JournalError {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    now: i64,
    event: Event,
}

fn link(previous: &Hash, length: &[u8; 4], payload: &[u8]) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"Zenon/PTLC/swap/session-journal/v1\0");
    hash.update(previous);
    hash.update(length);
    hash.update(payload);
    hash.finalize().into()
}

/// Whether bytes that read as an interrupted write in fact hold a complete
/// frame whose size field was damaged. Such a frame has a shorter payload
/// that ends a JSON object, as every journaled payload does, followed by its
/// digest linked to `tail`. An interrupted write cannot hold one, because
/// the digest is written last. Without this check, a single damaged size
/// field would read as an interrupted write, and opening would discard every
/// complete frame after it.
fn holds_a_complete_frame(bytes: &[u8], tail: &Hash) -> bool {
    let Some(rest) = bytes.get(4..) else {
        return false;
    };
    let most = rest.len().saturating_sub(32).min(MAX_RECORD);
    (1..=most)
        .filter(|size| rest[size - 1] == b'}')
        .any(|size| {
            let Ok(length) = u32::try_from(size) else {
                return false;
            };
            rest[size..size + 32] == link(tail, &length.to_be_bytes(), &rest[..size])
        })
}

fn header(role: Role, digest: &Hash) -> Vec<u8> {
    let mut header = Vec::with_capacity(HEADER);
    header.extend(MAGIC);
    header.push(role.code());
    header.extend(digest);
    header
}

/// One parsed frame, or the reason the bytes hold none.
enum Frame<'a> {
    Complete {
        payload: &'a [u8],
        digest: &'a [u8],
        rest: &'a [u8],
    },
    /// The bytes end inside the frame: a write that a crash interrupted.
    Torn,
}

fn read_frame(bytes: &[u8]) -> Result<Frame<'_>, JournalError> {
    let Some((length, rest)) = bytes.split_at_checked(4) else {
        return Ok(Frame::Torn);
    };
    let size = u32::from_be_bytes(length.try_into().map_err(|_| JournalError::Invalid)?) as usize;
    // A file system may expose a zero-filled tail after a crash.
    if size == 0 && bytes.iter().all(|byte| *byte == 0) {
        return Ok(Frame::Torn);
    }
    if size == 0 || size > MAX_RECORD {
        return Err(JournalError::Invalid);
    }
    let Some((payload, rest)) = rest.split_at_checked(size) else {
        return Ok(Frame::Torn);
    };
    let Some((digest, rest)) = rest.split_at_checked(32) else {
        return Ok(Frame::Torn);
    };
    Ok(Frame::Complete {
        payload,
        digest,
        rest,
    })
}

/// The size of a page a file system writes whole.
const PAGE: usize = 4096;

/// Whether the frame from `start` to `end` lost its later pages: `bytes`
/// are zero from a page boundary inside the frame to their end, and that
/// boundary comes no later than the frame's digest. A frame that was
/// written whole ends in its digest, which is never all zeros, so damage
/// to such a frame is still refused, and so is a shorter frame followed by
/// zeros that another write left.
fn zeroed_from_a_page(bytes: &[u8], start: usize, end: usize) -> bool {
    let written = bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |last| last + 1);
    let boundary = written.next_multiple_of(PAGE);
    start < boundary && boundary + 32 <= end && end <= bytes.len()
}

/// What the bytes of a journal replay to.
pub(in crate::session) struct Replayed {
    pub(in crate::session) session: Session,
    effects: Effects,
    tail: Hash,
    /// The bytes up to the end of the last complete frame. Any bytes after
    /// it are an interrupted write.
    pub(in crate::session) length: usize,
}

/// Replay a journal's bytes without touching the file system. A torn last
/// frame ends the replay. Any other damage, including a damaged size field
/// that makes complete frames read as torn, is refused, as are a frame that
/// changes nothing and a header that does not match the agreement.
pub(in crate::session) fn replay(bytes: &[u8]) -> Result<Replayed, JournalError> {
    match read_on(bytes)? {
        (replayed, None) => Ok(replayed),
        (_, Some(damage)) => Err(damage),
    }
}

/// The same up to the first damage, which is returned with what comes before it.
/// Without the agreement at the beginning, there is nothing.
fn read_on(bytes: &[u8]) -> Result<(Replayed, Option<JournalError>), JournalError> {
    let (head, first) = bytes
        .split_at_checked(HEADER)
        .ok_or(JournalError::Invalid)?;
    let role = match head.strip_prefix(MAGIC) {
        Some([1, ..]) => Role::Alice,
        Some([2, ..]) => Role::Bob,
        _ => return Err(JournalError::Invalid),
    };
    let start: Hash = Sha256::digest(head).into();
    let (payload, tail, rest) = next_frame(bytes, first, &start)?.ok_or(JournalError::Invalid)?;
    let terms: Terms = serde_json::from_slice(payload).map_err(|_| JournalError::OtherVersion)?;
    let session = Session::new(role, terms).map_err(JournalError::Agreement)?;
    if head != header(role, &session.digest()) {
        return Err(JournalError::Invalid);
    }
    let mut replayed = Replayed {
        session,
        effects: Effects::default(),
        tail,
        length: bytes.len() - rest.len(),
    };
    let damage = loop {
        let unread = &bytes[replayed.length..];
        if unread.is_empty() {
            break None;
        }
        match next_frame(bytes, unread, &replayed.tail) {
            Ok(None) => break None,
            Err(damage) => break Some(damage),
            Ok(Some((payload, tail, rest))) => {
                let mut session = replayed.session.clone();
                let record = serde_json::from_slice::<Record>(payload).ok();
                // Only events that changed the session were journaled.
                let changed =
                    |record: &Record| session.apply(&record.event, record.now) == Ok(true);
                let Some(record) = record.filter(changed) else {
                    break Some(JournalError::OtherVersion);
                };
                replayed.session = session;
                replayed.effects.note(&record.event, record.now);
                (replayed.tail, replayed.length) = (tail, bytes.len() - rest.len());
            }
        }
    };
    Ok((replayed, damage))
}

/// The payload of the first frame in `unread`, the end of `bytes`, if it follows
/// `tail`: with the digest that links it, and what comes after it. `None` for an
/// interrupted write.
#[allow(clippy::type_complexity)]
fn next_frame<'a>(
    bytes: &[u8],
    unread: &'a [u8],
    tail: &Hash,
) -> Result<Option<(&'a [u8], Hash, &'a [u8])>, JournalError> {
    let (payload, digest, rest) = match read_frame(unread)? {
        Frame::Complete {
            payload,
            digest,
            rest,
        } => (payload, digest, rest),
        Frame::Torn if holds_a_complete_frame(unread, tail) => return Err(JournalError::Invalid),
        Frame::Torn => return Ok(None),
    };
    let length = (payload.len() as u32).to_be_bytes();
    let expected = link(tail, &length, payload);
    if digest == expected {
        return Ok(Some((payload, expected, rest)));
    }
    // A power loss can keep a write's length but not all of its pages, which
    // then read as zeros. Such a last frame was never synced, so nothing acted
    // on it: it is an interrupted write.
    let start = bytes.len() - unread.len();
    let end = bytes.len() - rest.len();
    match zeroed_from_a_page(bytes, start, end) {
        true => Ok(None),
        false => Err(JournalError::Invalid),
    }
}

/// The journal of one session, open for writing, and the replayed session.
pub struct SessionJournal {
    path: PathBuf,
    directory: File,
    file: LockedFile,
    length: usize,
    tail: Hash,
    session: Session,
    effects: Effects,
    end: End,
    discarded: usize,
}

/// What follows the last event in the file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum End {
    Clean,
    /// At most so many bytes of a frame that could not be written.
    Torn(usize),
    /// What this process did not write, or cannot name.
    Unknown,
}

/// Messages and signed sends that journaled events carry.
#[derive(Default)]
struct Effects {
    /// The time of the last event.
    last: i64,
    sent: Vec<Body>,
    prepared: Vec<PreparedSend>,
}

/// A journaled chain send of this role.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedSend {
    pub intent: Intent,
    pub hash: Hash,
    pub signed: Vec<u8>,
    /// Whether a confirmation of it was journaled.
    pub confirmed: bool,
    /// When it was first prepared, as journaled.
    pub prepared_at: i64,
    /// The blocks it replaced, with their bytes. Another node may still have
    /// one, and get it confirmed in place of this one.
    pub earlier: Vec<(Hash, Vec<u8>)>,
}

impl Effects {
    fn note(&mut self, event: &Event, now: i64) {
        self.last = now;
        match event {
            Event::Sent { body } => self.sent.push(body.clone()),
            Event::Prepared {
                intent,
                hash,
                signed,
            } => self.prepared.push(PreparedSend {
                intent: *intent,
                hash: *hash,
                signed: signed.clone(),
                confirmed: false,
                prepared_at: now,
                earlier: Vec::new(),
            }),
            Event::Replaced {
                intent,
                old,
                hash,
                signed,
            } => {
                for send in &mut self.prepared {
                    if send.intent == *intent && send.hash == *old {
                        let bytes = std::mem::replace(&mut send.signed, signed.clone());
                        send.hash = *hash;
                        send.earlier.push((*old, bytes));
                    }
                }
            }
            Event::Adopted {
                intent,
                hash,
                signed,
            } => {
                // Bob locks only once he has accepted. A message's number is its
                // place among those that were sent, and a mailbox takes no other
                // one with a number that it has seen.
                if self.sent.is_empty() {
                    self.sent.push(Body::Accept {});
                }
                match self.prepared.iter_mut().find(|send| send.intent == *intent) {
                    Some(send) => {
                        let bytes = std::mem::replace(&mut send.signed, signed.clone());
                        let old = std::mem::replace(&mut send.hash, *hash);
                        send.earlier.push((old, bytes));
                    }
                    None => self.prepared.push(PreparedSend {
                        intent: *intent,
                        hash: *hash,
                        signed: signed.clone(),
                        confirmed: false,
                        prepared_at: now,
                        earlier: Vec::new(),
                    }),
                }
            }
            Event::Restored { intent, hash } => {
                // The later Create can have counted in a branch that is gone, and the
                // party can have sent a Reclaim of its entry.
                let reclaim = match intent {
                    Intent::CreateLong => Some(Intent::ReclaimLong),
                    Intent::CreateShort => Some(Intent::ReclaimShort),
                    _ => None,
                };
                self.prepared.retain(|send| Some(send.intent) != reclaim);
                for send in &mut self.prepared {
                    if send.intent == *intent
                        && let Some((earlier, bytes)) =
                            send.earlier.iter_mut().find(|(earlier, _)| earlier == hash)
                    {
                        std::mem::swap(&mut send.hash, earlier);
                        std::mem::swap(&mut send.signed, bytes);
                        send.confirmed = false;
                    }
                }
            }
            Event::Confirmed { intent, .. } => {
                for send in &mut self.prepared {
                    send.confirmed |= send.intent == *intent;
                }
            }
            // Of its own leg, a party learns that the chain never took the Create.
            Event::Lapsed { leg, .. } => {
                let create = Publish::Create { leg: *leg }.intent();
                for send in &mut self.prepared {
                    send.confirmed &= send.intent != create;
                }
            }
            _ => {}
        }
    }
}

fn private_directory(path: &Path) -> Result<(PathBuf, File), JournalError> {
    let path: PathBuf = path.components().collect();
    let info = fs::symlink_metadata(&path)?;
    if !info.is_dir() || info.mode() & 0o077 != 0 {
        return Err(JournalError::NotPrivate);
    }
    let directory = open_directory(&path)?;
    if !same_inode(&info, &directory.metadata()?) {
        return Err(JournalError::Invalid);
    }
    Ok((path, directory))
}

fn lock(file: File) -> Result<LockedFile, JournalError> {
    lock_with(file, || sleep(LOCK_PAUSE))
}

/// Lock the journal for its one writer, with a `pause` after each refusal.
pub(in crate::session) fn lock_with(
    file: File,
    mut pause: impl FnMut(),
) -> Result<LockedFile, JournalError> {
    for _ in 0..LOCK_TRIES {
        match LockedFile::try_acquire(file.try_clone()?, false) {
            Ok(file) => return Ok(file),
            Err(TryLockError::WouldBlock) => pause(),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
    }
    Err(JournalError::Busy)
}

/// Open the journal in `directory`, if both are private to their owner.
/// Returns its path, the directory and the file.
fn existing(
    directory: &Path,
    options: &OpenOptions,
) -> Result<(PathBuf, File, File), JournalError> {
    let (directory_path, directory) = private_directory(directory)?;
    let path = directory_path.join(SessionJournal::NAME);
    if !private_regular(&fs::symlink_metadata(&path)?) {
        return Err(JournalError::NotPrivate);
    }
    let file = options.open(&path)?;
    if !same_inode(&fs::symlink_metadata(&path)?, &file.metadata()?) {
        return Err(JournalError::Invalid);
    }
    Ok((path, directory, file))
}

/// Write a private file that is not there yet, or leave none.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), JournalError> {
    let mut file = private_file_options()
        .write(true)
        .create_new(true)
        .open(path)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if written.is_err() {
        let _ = fs::remove_file(path);
    }
    Ok(written?)
}

/// A journal's bytes, if they are no more than it may hold.
fn read(file: &File) -> Result<Vec<u8>, JournalError> {
    let mut bytes = Vec::new();
    file.take(MAX_JOURNAL as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_JOURNAL {
        return Err(JournalError::Invalid);
    }
    Ok(bytes)
}

/// What [`SessionJournal::repair`] did.
#[derive(Debug)]
pub struct Repaired {
    /// Where the damaged journal is now.
    pub aside: PathBuf,
    /// How many bytes at its end are left out.
    pub left_out: usize,
    /// When the last event that is left was journaled, or 0 if none is.
    pub last: i64,
}

/// What a session's journal says, read by a process that does not hold it.
pub struct SessionView {
    pub session: Session,
    /// Every chain send this role journaled, in order.
    pub prepared_sends: Vec<PreparedSend>,
    /// Whether another process holds the session, as its runtime does.
    pub held: bool,
}

impl SessionJournal {
    /// The journal's file in the session directory.
    pub const NAME: &str = "session-v1.journal";

    /// Start a session and its journal in an empty private directory, if the
    /// terms keep the rules for new ones.
    pub fn create(directory: &Path, role: Role, terms: Terms) -> Result<Self, JournalError> {
        terms.validate_new().map_err(JournalError::Agreement)?;
        Self::begin(directory, role, terms)
    }

    /// [`create`](Self::create), on terms that an older engine would have
    /// taken too.
    pub(crate) fn begin(directory: &Path, role: Role, terms: Terms) -> Result<Self, JournalError> {
        let session = Session::new(role, terms).map_err(JournalError::Agreement)?;
        let (directory_path, directory) = private_directory(directory)?;
        let path = directory_path.join(SessionJournal::NAME);
        let file = private_file_options()
            .append(true)
            .create_new(true)
            .open(&path)?;
        let file = lock(file)?;
        let header = header(role, &session.digest());
        let mut journal = Self {
            path,
            directory,
            file,
            length: 0,
            tail: Sha256::digest(&header).into(),
            session,
            effects: Effects::default(),
            end: End::Unknown,
            discarded: 0,
        };
        journal.file.write_all(&header)?;
        journal.length = header.len();
        let agreement =
            serde_json::to_vec(&journal.session.terms()).map_err(|_| JournalError::Invalid)?;
        journal.append(&agreement)?;
        journal.directory.sync_all()?;
        journal.end = End::Clean;
        Ok(journal)
    }

    /// Open an existing journal and replay it.
    pub fn open(directory: &Path) -> Result<Self, JournalError> {
        let (path, directory, file) = existing(directory, private_file_options().append(true))?;
        let file = lock(file)?;
        let bytes = read(&file)?;
        let Replayed {
            session,
            effects,
            tail,
            length,
        } = replay(&bytes)?;
        let discarded = bytes.len() - length;
        if discarded > 0 {
            file.set_len(length as u64)?;
        }
        // A process killed after a write but before its sync leaves the
        // frame in the page cache. Replaying it here may lead to acting on
        // it, so it must reach the disk first: a power loss could otherwise
        // lose a decision that was already published.
        file.sync_all()?;
        let journal = Self {
            path,
            directory,
            file,
            length,
            tail,
            session,
            effects,
            end: End::Clean,
            discarded,
        };
        journal.check_length(length)?;
        Ok(journal)
    }

    /// Read an existing journal without holding the session, so also while
    /// its runtime does. Nothing is changed: an interrupted write is left
    /// out, and stays for [`SessionJournal::open`] to remove. An event that
    /// the runtime is writing may be missing, or be there before it is
    /// synced, so nothing may act on a view.
    pub fn view(directory: &Path) -> Result<SessionView, JournalError> {
        let (_, _, file) = existing(directory, &private_file_options())?;
        let Replayed {
            session, effects, ..
        } = replay(&read(&file)?)?;
        // The lock is only tried, and given back at once.
        let held = match LockedFile::try_acquire(file, true) {
            Ok(_) => false,
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Error(error)) => return Err(error.into()),
        };
        Ok(SessionView {
            session,
            prepared_sends: effects.prepared,
            held,
        })
    }

    /// The session as the undamaged beginning of a damaged journal has it. What
    /// came later is unknown, so nothing may go on from it: it says what was
    /// agreed, for a step by hand that can do no harm. An error if not even
    /// that is there, or if the file is not private.
    pub fn beginning(directory: &Path) -> Result<Session, JournalError> {
        let (_, _, file) = existing(directory, &private_file_options())?;
        let mut bytes = Vec::new();
        file.take(MAX_JOURNAL as u64).read_to_end(&mut bytes)?;
        read_on(&bytes).map(|(replayed, _)| replayed.session)
    }

    /// Take everything from the first damage on off the journal in `directory`,
    /// so that it opens again, and keep the damaged one beside it. `None` if it
    /// is not damaged. One that another version wrote is not, and is an error.
    ///
    /// What is left is an older copy of the session. The runtime can go on from
    /// one, and sees to it that it locks nothing twice (`runtime::older`).
    pub fn repair(directory: &Path) -> Result<Option<Repaired>, JournalError> {
        let (path, folder, file) = existing(directory, private_file_options().append(true))?;
        // Nobody goes on from it meanwhile.
        let file = lock(file)?;
        // Another repair may have put one in its place just before.
        if !same_inode(&fs::symlink_metadata(&path)?, &file.metadata()?) {
            return Err(JournalError::Busy);
        }
        let mut bytes = Vec::new();
        (&*file).read_to_end(&mut bytes)?;
        let (replayed, damage) = read_on(&bytes[..bytes.len().min(MAX_JOURNAL)])?;
        match damage {
            None if bytes.len() <= MAX_JOURNAL => return Ok(None),
            Some(JournalError::OtherVersion) => return Err(JournalError::OtherVersion),
            _ => {}
        }
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let aside = path.with_extension(format!("journal.damaged-{seconds}"));
        write_new(&aside, &bytes)?;
        let whole = path.with_extension("journal.repaired");
        let _ = fs::remove_file(&whole);
        write_new(&whole, &bytes[..replayed.length])?;
        // Until here, the damaged one is in its place.
        fs::rename(&whole, &path)?;
        folder.sync_all()?;
        Ok(Some(Repaired {
            aside,
            left_out: bytes.len() - replayed.length,
            last: replayed.effects.last,
        }))
    }

    /// The session directory that holds this journal.
    pub fn directory(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("."))
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    /// When the last event was journaled, or 0 if there is none.
    pub(crate) fn last_time(&self) -> i64 {
        self.effects.last
    }

    /// Every message this role journaled as sent, in order.
    pub fn sent(&self) -> &[Body] {
        &self.effects.sent
    }

    /// The journaled signed bytes of this send, if it was prepared.
    pub fn prepared(&self, intent: Intent) -> Option<&[u8]> {
        self.effects
            .prepared
            .iter()
            .find(|send| send.intent == intent)
            .map(|send| send.signed.as_slice())
    }

    /// Every chain send this role journaled, in order.
    pub fn prepared_sends(&self) -> &[PreparedSend] {
        &self.effects.prepared
    }

    /// Bytes of an interrupted write that opening the journal removed.
    pub fn discarded_bytes(&self) -> usize {
        self.discarded
    }

    /// Journal an event that changes the session, then apply it. An event
    /// that changes nothing is applied without a write. Returns whether the
    /// session changed.
    ///
    /// On a disk that is full, or fails, the event has not happened: what has
    /// reached the file is taken back, now or before the next event, and the
    /// caller may try again.
    pub fn record(&mut self, event: &Event, now: i64) -> Result<bool, JournalError> {
        if self.end == End::Unknown {
            return Err(JournalError::WriteOutcomeUnknown);
        }
        let mut next = self.session.clone();
        if !next.apply(event, now).map_err(JournalError::Fault)? {
            return Ok(false);
        }
        let payload = serde_json::to_vec(&Record {
            now,
            event: event.clone(),
        })
        .map_err(|_| JournalError::Invalid)?;
        if payload.len() > MAX_RECORD {
            return Err(JournalError::Full);
        }
        if self.length + FRAME_OVERHEAD + payload.len() > MAX_JOURNAL {
            return Err(JournalError::Full);
        }
        self.take_back()?;
        self.end = End::Unknown;
        if let Err(error) = self.append(&payload) {
            if matches!(error, JournalError::Storage(_)) {
                self.end = End::Torn(FRAME_OVERHEAD + payload.len());
                let _ = self.take_back();
            }
            return Err(error);
        }
        self.end = End::Clean;
        self.session = next;
        self.effects.note(event, now);
        Ok(true)
    }

    /// Remove what a failed write has left. Nothing has followed from it: an
    /// event counts only once it is synced. A later process must not find it
    /// either, since a failed sync leaves bytes that can be read, and that a
    /// second sync takes for written.
    fn take_back(&mut self) -> Result<(), JournalError> {
        let End::Torn(most) = self.end else {
            return Ok(());
        };
        let length = self.file.metadata()?.len();
        if !(self.length..=self.length + most).contains(&(length as usize)) {
            self.end = End::Unknown;
            return Err(JournalError::Invalid);
        }
        #[cfg(test)]
        if crate::simulated::holds_what_is_written() {
            return Err(io::Error::from(io::ErrorKind::StorageFull).into());
        }
        self.file.set_len(self.length as u64)?;
        self.file.sync_all()?;
        self.end = End::Clean;
        Ok(())
    }

    /// Write a frame, and move on only once the file is seen to have it.
    fn append(&mut self, payload: &[u8]) -> Result<(), JournalError> {
        self.check_length(self.length)?;
        let length = (payload.len() as u32).to_be_bytes();
        let digest = link(&self.tail, &length, payload);
        let mut frame = Vec::with_capacity(FRAME_OVERHEAD + payload.len());
        frame.extend(length);
        frame.extend(payload);
        frame.extend(digest);
        #[cfg(test)]
        let part = crate::simulated::written_of(&frame);
        #[cfg(test)]
        if let Some(part) = part.filter(|part| part.len() < frame.len()) {
            self.file.write_all(part)?;
            return Err(io::Error::from(io::ErrorKind::StorageFull).into());
        }
        self.file.write_all(&frame)?;
        self.file.sync_all()?;
        let mut written = vec![0; frame.len()];
        self.file.read_exact_at(&mut written, self.length as u64)?;
        if written != frame {
            return Err(JournalError::Invalid);
        }
        self.check_length(self.length + frame.len())?;
        #[cfg(test)]
        if part.is_some() {
            return Err(io::Error::from(io::ErrorKind::StorageFull).into());
        }
        self.length += frame.len();
        self.tail = digest;
        Ok(())
    }

    /// Whether the file is still ours, and as long as this.
    fn check_length(&self, length: usize) -> Result<(), JournalError> {
        let path = fs::symlink_metadata(&self.path)?;
        let file = self.file.metadata()?;
        if !private_regular(&path) {
            return Err(JournalError::NotPrivate);
        }
        if !same_inode(&path, &file) || file.len() != length as u64 {
            return Err(JournalError::Invalid);
        }
        Ok(())
    }
}
