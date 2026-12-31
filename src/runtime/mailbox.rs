//! A directory mailbox for two parties on one host.
//!
//! The mailbox root holds `to-alice` and `to-bob`. A sender writes each
//! envelope to the peer's directory under a name made of the session prefix
//! and its sequence number, through a temporary file and a rename, so a
//! reader never sees a partial message. Messages stay in place: a receiver
//! remembers which names it has read, and the session ignores repeats after a
//! restart.

use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use crate::{
    peer::envelope::{Envelope, EnvelopeError, MAX_ENVELOPE},
    session::{Role, wire::hex},
};

/// Whether an envelope is one that this party waits for, or why not.
pub type Check = Box<dyn Fn(&Envelope) -> Result<(), EnvelopeError>>;

/// Moves envelopes between the two parties.
pub trait Transport {
    fn send(&mut self, envelope: &Envelope) -> io::Result<()>;
    /// Envelopes that arrived since the last call. A malformed message is
    /// skipped.
    fn receive(&mut self) -> io::Result<Vec<Envelope>>;
    /// From now on this party waits only for envelopes that pass `check`. A
    /// transport that others can reach has to leave out the rest before it
    /// counts what it takes in a call, so that they cannot use that up. The
    /// receiver checks each envelope all the same.
    fn only(&mut self, _check: Check) {}
    /// What went wrong since the last call that did not fail a call, such
    /// as a peer that could not be reached while a message waits for it.
    fn take_problems(&mut self) -> Vec<String> {
        Vec::new()
    }
    /// Hand over what waits for the peer, and take what it sends, in a round in
    /// which the party may wait for no message. What comes is kept for the next
    /// `receive`.
    fn exchange(&mut self) -> io::Result<()> {
        Ok(())
    }
    /// The sequence numbers of the messages that wait here, since the peer may
    /// not have them yet.
    fn undelivered(&self) -> Vec<u64> {
        Vec::new()
    }
    /// Hand this message over only once it has been sent again.
    fn take_back(&mut self, _sequence: u64) {}
    /// The party is done: give the peer a moment to take what waits.
    fn finish(&mut self) {}
}

pub struct Mailbox {
    root: PathBuf,
    role: Role,
    read: BTreeSet<String>,
}

fn inbox(role: Role) -> &'static str {
    match role {
        Role::Alice => "to-alice",
        Role::Bob => "to-bob",
    }
}

impl Mailbox {
    /// Open the mailbox at `root` for `role`, creating its directories.
    pub fn open(root: &Path, role: Role) -> io::Result<Self> {
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(0o700);
        for role in [Role::Alice, Role::Bob] {
            builder.create(root.join(inbox(role)))?;
        }
        Ok(Self {
            root: root.to_owned(),
            role,
            read: BTreeSet::new(),
        })
    }

    fn name(envelope: &Envelope) -> String {
        format!(
            "{}-{:08}.json",
            hex::encode(&envelope.session[..8]),
            envelope.sequence
        )
    }
}

impl Transport for Mailbox {
    fn send(&mut self, envelope: &Envelope) -> io::Result<()> {
        let bytes = envelope
            .to_json()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}")))?;
        let directory = self.root.join(inbox(self.role.peer()));
        let name = Self::name(envelope);
        let path = directory.join(&name);
        match fs::read(&path) {
            Ok(existing) if existing == bytes => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a different message has this sequence number",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let temporary = directory.join(format!(".{name}.tmp"));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, &path)
    }

    fn receive(&mut self) -> io::Result<Vec<Envelope>> {
        let directory = self.root.join(inbox(self.role));
        let mut names: Vec<String> = fs::read_dir(&directory)?
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| name.ends_with(".json") && !name.starts_with('.'))
            .filter(|name| !self.read.contains(name))
            .collect();
        names.sort();
        let mut envelopes = Vec::new();
        for name in names {
            // One entry that is not a regular file, such as a FIFO, a link
            // or a directory, is skipped: it must neither block the round
            // nor fail every receive.
            let read = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(directory.join(&name))
                .and_then(|file| {
                    if !file.metadata()?.is_file() {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    let mut bytes = Vec::new();
                    file.take(MAX_ENVELOPE as u64 + 1).read_to_end(&mut bytes)?;
                    Ok(bytes)
                });
            match read {
                Ok(bytes) => {
                    self.read.insert(name);
                    if let Ok(envelope) = Envelope::from_json(&bytes) {
                        envelopes.push(envelope);
                    }
                }
                // Never a message: skipped from now on.
                Err(error)
                    if error.kind() == io::ErrorKind::InvalidInput
                        || error.raw_os_error() == Some(libc::ELOOP) =>
                {
                    self.read.insert(name);
                }
                // A passing error, such as too many open files: read it
                // again next time.
                Err(_) => {}
            }
        }
        Ok(envelopes)
    }
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn send(&mut self, envelope: &Envelope) -> io::Result<()> {
        (**self).send(envelope)
    }

    fn receive(&mut self) -> io::Result<Vec<Envelope>> {
        (**self).receive()
    }

    fn only(&mut self, check: Check) {
        (**self).only(check);
    }

    fn take_problems(&mut self) -> Vec<String> {
        (**self).take_problems()
    }

    fn exchange(&mut self) -> io::Result<()> {
        (**self).exchange()
    }

    fn undelivered(&self) -> Vec<u64> {
        (**self).undelivered()
    }

    fn take_back(&mut self, sequence: u64) {
        (**self).take_back(sequence);
    }

    fn finish(&mut self) {
        (**self).finish();
    }
}
