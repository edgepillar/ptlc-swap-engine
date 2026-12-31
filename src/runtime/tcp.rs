//! Newline-delimited JSON envelopes over TCP, for parties on different hosts
//! or containers.
//!
//! One party listens, and the other has its address, or both do both. A party
//! that has the peer's address calls it ([`Call`]): it connects, writes its queued
//! envelopes and then its call, and leaves the connection open. A party that
//! listens answers in its next round with what waits for the caller, and with
//! [`ANSWERED`] as the last line. The caller then calls again, so there is always
//! a call for the other party to answer. Neither waits for the other within a
//! round. A message leaves the outbox only once the other side has said that it
//! has it: the caller's with the answer, and the answers' with the next call.
//!
//! Envelopes that cannot be delivered yet stay queued and go out on a later
//! call, so a peer that starts late or restarts loses nothing; the runtime also
//! delivers every journaled message again after its own restart. Delivery is at
//! least once, and the session ignores repeats. Envelopes are signed, so the
//! transport adds no authentication of its own to them.
//!
//! Anyone who reaches the listening port can connect, and the session's
//! deadlines guard funds. So no connection may stall the runtime's round:
//! - the connections from one address are read for at most
//!   [`CONNECTION_BUDGET`] in total within one `receive` call, however slowly
//!   their bytes arrive. Once an address has used that up, each further
//!   connection from it gives only what it has already sent, without
//!   waiting. A genuine call has written its lines by the time it is
//!   accepted. IPv6 addresses count by their /64 network;
//! - one `receive` call accepts at most [`MAX_CONNECTIONS`] connections
//!   within [`RECEIVE_BUDGET`], and takes at most [`MAX_ENVELOPES`]
//!   envelopes; later connections wait in the backlog. An envelope that is
//!   not from the peer, or not for this swap, does not count
//!   ([`Transport::only`]), and neither does a copy of one that has come, so
//!   nobody else can use these up;
//! - only the peer's own call is answered, within the same budgets;
//! - one call, from looking up the peer to its last byte, takes at
//!   most [`TIMEOUT`]. Its connection attempts share that time, so an
//!   address that never answers leaves some for the next. After a failed
//!   one, the next waits [`RETRY_AFTER`], so an unreachable peer costs
//!   a round at most one attempt.
//!
//! So connections from one address cannot keep a genuine delivery queued
//! behind them for more than a round, unless they are more than one call
//! accepts. A flood from many addresses
//! can still delay peer messages, and one cut short is delivered again by
//! the runtime. It cannot delay the round's chain actions, and the actions
//! that settle or refund a funded leg need no peer message.
//!
//! With [`TcpTransport::accept_only`], a connection from any other address
//! is closed unread, so a flood from other addresses costs a round almost
//! nothing.

use std::{
    collections::VecDeque,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv6Addr, TcpListener, TcpStream},
    time::{Duration, Instant},
};

use super::mailbox::{Check, Transport};
use crate::{
    dial,
    peer::{
        call::{Call, Line},
        envelope::{Envelope, EnvelopeError, MAX_ENVELOPE},
    },
};

/// Lines read from one connection, each an envelope or not. A session has
/// fewer than ten messages; this keeps one connection's input near one MiB.
pub const MAX_LINES: usize = 16;
/// The last line of an answer. Without it, the caller cannot tell an answer from
/// a connection that a tunnel closes since nobody listens at its other end.
pub const ANSWERED: &[u8] = b"{\"answered\":1}\n";
/// Connections accepted in one `receive` call.
pub const MAX_CONNECTIONS: usize = 256;
/// The longest the connections from one address are read in one `receive`
/// call.
pub const CONNECTION_BUDGET: Duration = Duration::from_secs(1);
/// The deadline for reading what a further connection has already sent,
/// once its address has used up [`CONNECTION_BUDGET`]. Such a read does not
/// wait for more.
pub const REPEAT_BUDGET: Duration = Duration::from_millis(10);
/// The longest one `receive` call reads.
pub const RECEIVE_BUDGET: Duration = Duration::from_secs(2);
/// The longest it takes to make a call, from looking up the peer to its last
/// byte.
pub const TIMEOUT: Duration = Duration::from_secs(2);
/// How long a caller waits after a call that it could not make.
pub const RETRY_AFTER: Duration = Duration::from_secs(15);
/// How long a caller waits for its answer before it calls anew. A connection
/// can be gone without a word, and a round of the other party can take longer
/// than this: it reads the call all the same, and answers the next one.
pub const CALL_FOR: Duration = Duration::from_secs(20);
/// How long messages wait for the peer's call before the party is told.
pub const QUIET_AFTER: Duration = Duration::from_secs(30);
/// How long a party that is done goes on, if the peer has not yet taken all of
/// its messages. That is longer than the peer waits before it calls again.
pub const FINISH_FOR: Duration = Duration::from_secs(30);
/// Envelopes taken in one `receive` call, of those that the party waits for.
/// A session has fewer than ten messages.
pub const MAX_ENVELOPES: usize = 64;

/// A stream whose reads and writes all end by `deadline`. A plain socket
/// timeout bounds each call, not their sum, so a peer that sends or accepts
/// one byte at a time could otherwise hold a connection open indefinitely.
struct Bounded {
    stream: TcpStream,
    deadline: Instant,
}

impl Bounded {
    fn left(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left)
    }
}

impl Read for Bounded {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buffer)
    }
}

impl Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.stream.set_write_timeout(Some(left))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// An envelope on its way.
pub(crate) struct Message {
    sequence: u64,
    pub(crate) line: Vec<u8>,
}

/// A call that has no answer yet.
pub(crate) struct Calling {
    stream: TcpStream,
    /// What has come of the answer.
    read: Vec<u8>,
    /// The messages that went with the call, and those that it said it had.
    gave: Vec<u64>,
    took: Vec<u64>,
    pub(crate) since: Instant,
}

impl Calling {
    /// Read what has come, without waiting. `None` while the answer is not
    /// whole, and an error once it cannot come any more.
    fn read_on(&mut self) -> Option<io::Result<()>> {
        let mut bytes = [0; 4096];
        loop {
            if self.read.ends_with(ANSWERED) {
                return Some(Ok(()));
            }
            if self.read.len() > MAX_LINES * (MAX_ENVELOPE + 1) {
                return Some(Err(io::ErrorKind::InvalidData.into()));
            }
            match self.stream.read(&mut bytes) {
                Ok(0) => return Some(Err(io::ErrorKind::UnexpectedEof.into())),
                Ok(count) => self.read.extend(&bytes[..count]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return None,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Some(Err(error)),
            }
        }
    }
}

pub struct TcpTransport {
    /// Where the peer connects to, if this party can be reached.
    listener: Option<TcpListener>,
    /// Where the peer listens, if it can be reached.
    peer: Option<String>,
    line: Line,
    pub(crate) outbox: VecDeque<Message>,
    /// The open call of a party that has the peer's address.
    pub(crate) calling: Option<Calling>,
    /// The messages that came with answers, until the peer knows that.
    pub(crate) took: Vec<u64>,
    /// What has come and was not received yet.
    arrived: Vec<Envelope>,
    /// Since when messages wait for the peer to call.
    pub(crate) quiet_since: Option<Instant>,
    /// When set, the only addresses whose connections are read.
    allowed: Option<Vec<IpAddr>>,
    /// No call is tried before this, after a failed one.
    pub(crate) retry_at: Option<Instant>,
    /// How long the next call waits after a failed one; [`RETRY_AFTER`] unless
    /// a test shortens it.
    retry_after: Duration,
    /// What went wrong, for the runtime's notes.
    problems: Vec<String>,
    /// Connections closed unread in the last `receive` call because their
    /// address is not allowed.
    refused: usize,
    /// Which envelopes the party waits for.
    check: Option<Check>,
    /// How many others came in the last `receive` call, and what is wrong
    /// with the first.
    ignored: Option<(usize, EnvelopeError)>,
}

/// What one connection has given.
struct Given {
    envelopes: Vec<Envelope>,
    /// The call that it ended with, and the connection for the answer.
    call: Option<(Call, TcpStream)>,
}

impl TcpTransport {
    /// Listen with `listener`, and call `peer`, a `host:port`. Either is enough,
    /// if the peer has the other.
    pub fn new(listener: Option<TcpListener>, peer: Option<&str>, line: Line) -> io::Result<Self> {
        if listener.is_none() && peer.is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if let Some(listener) = &listener {
            listener.set_nonblocking(true)?;
        }
        Ok(Self {
            listener,
            peer: peer.map(str::to_owned),
            line,
            outbox: VecDeque::new(),
            calling: None,
            took: Vec::new(),
            arrived: Vec::new(),
            quiet_since: None,
            allowed: None,
            retry_at: None,
            retry_after: RETRY_AFTER,
            problems: Vec::new(),
            refused: 0,
            check: None,
            ignored: None,
        })
    }

    /// Wait `pause` instead of [`RETRY_AFTER`] after a failed call.
    #[cfg(test)]
    pub(crate) fn retry_after(mut self, pause: Duration) -> Self {
        self.retry_after = pause;
        self
    }

    /// Read connections only from `addresses`, and close any other unread.
    /// An IPv4 address also matches its IPv4-mapped IPv6 form.
    pub fn accept_only(mut self, addresses: Vec<IpAddr>) -> Self {
        self.allowed = Some(addresses.iter().map(IpAddr::to_canonical).collect());
        self
    }

    fn is_pausing(&self) -> bool {
        self.retry_at
            .is_some_and(|retry_at| Instant::now() < retry_at)
    }

    /// Connect to `peer`, trying each of its addresses, and write `lines`, all
    /// within [`TIMEOUT`].
    fn give<'a>(peer: &str, lines: impl Iterator<Item = &'a Vec<u8>>) -> io::Result<TcpStream> {
        let deadline = Instant::now() + TIMEOUT;
        let stream = dial::connect_to(peer, deadline)?;
        let mut stream = Bounded { stream, deadline };
        for line in lines {
            stream.write_all(line)?;
        }
        stream.flush()?;
        Ok(stream.stream)
    }

    /// Note that `peer` could not be reached, and wait [`RETRY_AFTER`] before
    /// the next try. Every message stays.
    fn failed(&mut self, peer: &str, error: &io::Error) {
        self.retry_at = Some(Instant::now() + self.retry_after);
        let waiting = match self.outbox.len() {
            0 => String::new(),
            count => format!(" {count} message(s) wait,"),
        };
        self.problems.push(format!(
            "could not reach the peer at {peer}: {error};{waiting} next try in {} s",
            self.retry_after.as_secs()
        ));
    }

    /// Take the answer to the open call if it is there, and call again, if there
    /// is an address to call. A call stays open while it waits, unless there is a
    /// message that did not go with it.
    fn call(&mut self) {
        let Some(peer) = self.peer.clone() else {
            return;
        };
        if let Some(mut calling) = self.calling.take() {
            match calling.read_on() {
                Some(Ok(())) => self.take_answer(&calling),
                Some(Err(error)) => self.problems.push(format!(
                    "the connection to {peer} ended without an answer ({error}). The peer's \
                     command may have stopped, or something else listens there, such as a tunnel"
                )),
                None if calling.since.elapsed() >= CALL_FOR => self.problems.push(format!(
                    "no answer from {peer} for {} s, calling again",
                    CALL_FOR.as_secs()
                )),
                None => {
                    let mut goes = self.outbox.iter().take(MAX_LINES - 1);
                    if goes.all(|message| calling.gave.contains(&message.sequence)) {
                        self.calling = Some(calling);
                        return;
                    }
                }
            }
        }
        if self.is_pausing() {
            return;
        }
        let goes = || self.outbox.iter().take(MAX_LINES - 1);
        let mut call = serde_json::to_vec(&Call::sign(&self.line, self.took.clone()))
            .expect("a call has nothing that JSON cannot hold");
        call.push(b'\n');
        let lines = goes().map(|message| &message.line).chain([&call]);
        let called = Self::give(&peer, lines).and_then(|stream| {
            stream.set_nonblocking(true)?;
            Ok(stream)
        });
        match called {
            Ok(stream) => {
                self.calling = Some(Calling {
                    stream,
                    read: Vec::new(),
                    gave: goes().map(|message| message.sequence).collect(),
                    took: self.took.clone(),
                    since: Instant::now(),
                });
                self.retry_at = None;
            }
            Err(error) => self.failed(&peer, &error),
        }
    }

    /// The other party has read `calling` to its end, and this is what waited
    /// for the caller.
    fn take_answer(&mut self, calling: &Calling) {
        self.outbox
            .retain(|message| !calling.gave.contains(&message.sequence));
        self.took
            .retain(|sequence| !calling.took.contains(sequence));
        let lines = calling.read.split(|byte| *byte == b'\n');
        let envelopes: Vec<Envelope> = lines
            .take(MAX_LINES - 1)
            .filter_map(|line| Envelope::from_json(line).ok())
            .collect();
        self.take(envelopes.clone());
        // Also a copy of one that this party has not asked for yet.
        for envelope in envelopes {
            if self.arrived.contains(&envelope) && !self.took.contains(&envelope.sequence) {
                self.took.push(envelope.sequence);
            }
        }
    }

    /// Keep one of each of `envelopes` that this party waits for. Whether there
    /// was room for them all.
    fn take(&mut self, mut envelopes: Vec<Envelope>) -> bool {
        if let Some(check) = &self.check {
            envelopes.retain(|envelope| {
                let checked = check(envelope);
                if let Err(why) = checked {
                    self.ignored.get_or_insert((0, why)).0 += 1;
                }
                checked.is_ok()
            });
        }
        for envelope in envelopes {
            if self.arrived.contains(&envelope) {
                continue;
            }
            if self.arrived.len() >= MAX_ENVELOPES {
                return false;
            }
            self.arrived.push(envelope);
        }
        true
    }

    /// What one connection sends by `deadline`, up to its call. With `waiting`
    /// false, only what it has already sent is read, and none of it waits.
    fn read_connection(stream: TcpStream, deadline: Instant, waiting: bool) -> Given {
        let mut given = Given {
            envelopes: Vec::new(),
            call: None,
        };
        if stream.set_nonblocking(!waiting).is_err() {
            return given;
        }
        let limit = (MAX_LINES * (MAX_ENVELOPE + 1)) as u64;
        let mut reader = BufReader::new(Bounded { stream, deadline }.take(limit));
        let mut line = Vec::new();
        for _ in 0..MAX_LINES {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let text = line.strip_suffix(b"\n").unwrap_or(&line);
            if let Ok(envelope) = Envelope::from_json(text) {
                given.envelopes.push(envelope);
            } else if let Ok(call) = serde_json::from_slice(text) {
                given.call = Some((call, reader.into_inner().into_inner().stream));
                break;
            }
        }
        given
    }

    /// Answer the peer's `call` by `deadline` with every message that it does
    /// not have. If that fails, it calls again.
    fn answer(&mut self, call: &Call, stream: TcpStream, deadline: Instant) {
        let took = match call.open(&self.line) {
            Ok(took) => took,
            Err(why) => {
                self.ignored.get_or_insert((0, why)).0 += 1;
                return;
            }
        };
        self.outbox
            .retain(|message| !took.contains(&message.sequence));
        self.quiet_since = None;
        let _ = (|| {
            stream.set_nonblocking(false)?;
            let mut stream = Bounded { stream, deadline };
            for message in self.outbox.iter().take(MAX_LINES - 1) {
                stream.write_all(&message.line)?;
            }
            stream.write_all(ANSWERED)
        })();
    }

    /// Read the connections that wait, and answer the peer's calls.
    fn take_connections(&mut self) -> io::Result<()> {
        let budget = Instant::now() + RECEIVE_BUDGET;
        // Time spent on each budget key in this call.
        let mut spent: Vec<(IpAddr, Duration)> = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let now = Instant::now();
            if now >= budget || self.arrived.len() >= MAX_ENVELOPES {
                break;
            }
            let Some(listener) = &self.listener else {
                break;
            };
            match listener.accept() {
                Ok((stream, peer)) => {
                    if let Some(allowed) = &self.allowed
                        && !allowed.contains(&peer.ip().to_canonical())
                    {
                        self.refused += 1;
                        drop(stream);
                        continue;
                    }
                    let key = budget_key(peer.ip());
                    let used = spent
                        .iter()
                        .find(|(address, _)| *address == key)
                        .map_or(Duration::ZERO, |(_, used)| *used);
                    let left = CONNECTION_BUDGET.saturating_sub(used);
                    // Over budget, the socket does not block, so the
                    // deadline only has to lie ahead for the buffered bytes.
                    let given = Self::read_connection(
                        stream,
                        budget.min(now + left.max(REPEAT_BUDGET)),
                        !left.is_zero(),
                    );
                    // An answer says that all of them have been taken.
                    if self.take(given.envelopes)
                        && let Some((call, stream)) = given.call
                    {
                        self.answer(&call, stream, budget.min(now + CONNECTION_BUDGET));
                    }
                    let elapsed = now.elapsed();
                    match spent.iter_mut().find(|(address, _)| *address == key) {
                        Some((_, used)) => *used += elapsed,
                        None => spent.push((key, elapsed)),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Say it once messages have waited for a call of the peer for long.
    fn note_the_quiet(&mut self) {
        if self.peer.is_some() || self.outbox.is_empty() {
            self.quiet_since = None;
            return;
        }
        let since = *self.quiet_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= QUIET_AFTER {
            self.problems.push(format!(
                "{} message(s) wait until the peer connects to this address",
                self.outbox.len()
            ));
        }
    }

    /// Hand over what waits, and take what comes.
    fn pass(&mut self) -> io::Result<()> {
        self.call();
        let taken = self.take_connections();
        self.note_the_quiet();
        if self.refused > 0 {
            self.problems.push(format!(
                "closed {} connection(s) from addresses outside --accept-from",
                self.refused
            ));
            self.refused = 0;
        }
        if let Some((count, first)) = self.ignored.take() {
            self.problems
                .push(format!("ignored {count} message(s), the first: {first}"));
        }
        taken
    }
}

/// The key one address's connections share a read budget under: the
/// address itself, and an IPv6 address's /64 network, which one host
/// usually holds whole.
pub(crate) fn budget_key(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        v4 => v4,
    }
}

impl Transport for TcpTransport {
    fn send(&mut self, envelope: &Envelope) -> io::Result<()> {
        let mut line = envelope
            .to_json()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}")))?;
        line.push(b'\n');
        // The runtime delivers its messages again at an interval. While the
        // peer cannot be reached, keep one copy of each.
        if !self.outbox.iter().any(|message| message.line == line) {
            self.outbox.push_back(Message {
                sequence: envelope.sequence,
                line,
            });
        }
        // One call takes all that a round has sent.
        Ok(())
    }

    fn receive(&mut self) -> io::Result<Vec<Envelope>> {
        let passed = self.pass();
        // Keep what was read; the error shows again next call if it lasts.
        if self.arrived.is_empty() {
            passed?;
        }
        Ok(std::mem::take(&mut self.arrived))
    }

    fn only(&mut self, check: Check) {
        self.check = Some(check);
    }

    fn take_problems(&mut self) -> Vec<String> {
        std::mem::take(&mut self.problems)
    }

    fn exchange(&mut self) -> io::Result<()> {
        self.pass()
    }

    fn undelivered(&self) -> Vec<u64> {
        self.outbox.iter().map(|message| message.sequence).collect()
    }

    fn take_back(&mut self, sequence: u64) {
        self.outbox.retain(|message| message.sequence != sequence);
    }

    fn finish(&mut self) {
        let until = Instant::now() + FINISH_FOR;
        // Now a pause would only lose time.
        self.retry_at = None;
        self.retry_after = self.retry_after.min(Duration::from_secs(1));
        while !self.outbox.is_empty() && Instant::now() < until {
            let _ = self.pass();
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
