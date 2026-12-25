//! Newline-delimited JSON envelopes over TCP, for parties on different hosts
//! or containers.
//!
//! Each party listens on its own address and connects to the peer's address
//! to deliver. A delivery opens one connection, writes every queued envelope
//! as one JSON line, and closes it. Envelopes that cannot be delivered yet
//! stay queued and go out on a later call, so a peer that starts late or
//! restarts loses nothing; the runtime also delivers every journaled message
//! again after its own restart. Delivery is at least once, and the session
//! ignores repeats. Envelopes are signed, so the transport adds no
//! authentication of its own.
//!
//! Anyone who reaches the listening port can connect, and the session's
//! deadlines guard funds. So no connection may stall the runtime's round:
//! - the connections from one address are read for at most
//!   [`CONNECTION_BUDGET`] in total within one `receive` call, however slowly
//!   their bytes arrive. Once an address has used that up, each further
//!   connection from it gives only what it has already sent, without
//!   waiting. A genuine delivery has written its line by the time it is
//!   accepted. IPv6 addresses count by their /64 network;
//! - one `receive` call accepts at most [`MAX_CONNECTIONS`] connections
//!   within [`RECEIVE_BUDGET`], and takes at most [`MAX_ENVELOPES`]
//!   envelopes; later connections wait in the backlog. An envelope that is
//!   not from the peer, or not for this swap, does not count
//!   ([`Transport::only`]), so nobody else can use these up;
//! - one delivery, from looking up the peer to its last byte, takes at
//!   most [`TIMEOUT`]. Its connection attempts share that time, so an
//!   address that never answers leaves some for the next. After a failed
//!   delivery, the next waits [`RETRY_AFTER`], so an unreachable peer costs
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
    net::{IpAddr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    time::{Duration, Instant},
};

use super::mailbox::{Check, Transport};
use crate::{
    dial,
    peer::envelope::{Envelope, EnvelopeError, MAX_ENVELOPE},
};

/// Lines read from one connection, each an envelope or not. A session has
/// fewer than ten messages; this keeps one connection's input near one MiB.
pub const MAX_LINES: usize = 16;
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
/// The longest one delivery takes, from looking up the peer to its last
/// byte.
pub const TIMEOUT: Duration = Duration::from_secs(2);
/// How long deliveries wait after a failed one.
pub const RETRY_AFTER: Duration = Duration::from_secs(15);
/// Envelopes taken in one `receive` call, of those that the party waits for.
/// A session has fewer than ten messages.
pub const MAX_ENVELOPES: usize = 64;
/// How long a looked-up peer address is used before it is looked up again.
const RESOLVED_FOR: Duration = Duration::from_secs(60);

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

pub struct TcpTransport {
    listener: TcpListener,
    peer: String,
    outbox: VecDeque<Vec<u8>>,
    /// When set, the only addresses whose connections are read.
    allowed: Option<Vec<IpAddr>>,
    /// The peer's addresses, and when they were looked up.
    resolved: Option<(Vec<SocketAddr>, Instant)>,
    /// No delivery is tried before this, after a failed one.
    retry_at: Option<Instant>,
    /// How long deliveries wait after a failed one; [`RETRY_AFTER`] unless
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

impl TcpTransport {
    /// Listen on `listen` and deliver to `peer`, both as `host:port`.
    pub fn bind(listen: &str, peer: &str) -> io::Result<Self> {
        Self::new(TcpListener::bind(listen)?, peer)
    }

    pub fn new(listener: TcpListener, peer: &str) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            peer: peer.to_owned(),
            outbox: VecDeque::new(),
            allowed: None,
            resolved: None,
            retry_at: None,
            retry_after: RETRY_AFTER,
            problems: Vec::new(),
            refused: 0,
            check: None,
            ignored: None,
        })
    }

    /// Wait `pause` instead of [`RETRY_AFTER`] after a failed delivery.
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

    /// The peer's addresses, looked up again after [`RESOLVED_FOR`]. A
    /// literal address needs no lookup.
    fn peer_addresses(&mut self, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
        if let Ok(address) = self.peer.parse::<SocketAddr>() {
            return Ok(vec![address]);
        }
        if let Some((addresses, at)) = &self.resolved
            && at.elapsed() < RESOLVED_FOR
        {
            return Ok(addresses.clone());
        }
        let addresses = dial::look_up(self.peer.clone(), deadline)?;
        self.resolved = Some((addresses.clone(), Instant::now()));
        Ok(addresses)
    }

    /// Try to deliver every queued envelope, trying each of the peer's
    /// addresses, within [`TIMEOUT`]. Keep them all on any failure, note it,
    /// and wait [`RETRY_AFTER`] before the next try.
    fn flush(&mut self) {
        if self.outbox.is_empty()
            || self
                .retry_at
                .is_some_and(|retry_at| Instant::now() < retry_at)
        {
            return;
        }
        let deadline = Instant::now() + TIMEOUT;
        let delivered = (|| -> io::Result<()> {
            let stream = dial::connect(&self.peer_addresses(deadline)?, deadline)?;
            let mut stream = Bounded { stream, deadline };
            for line in &self.outbox {
                stream.write_all(line)?;
            }
            stream.flush()?;
            stream.stream.shutdown(Shutdown::Write)
        })();
        match delivered {
            Ok(()) => {
                self.outbox.clear();
                self.retry_at = None;
            }
            Err(error) => {
                self.retry_at = Some(Instant::now() + self.retry_after);
                self.problems.push(format!(
                    "could not reach the peer at {}: {error}; {} message(s) wait, next try in {} s",
                    self.peer,
                    self.outbox.len(),
                    self.retry_after.as_secs()
                ));
            }
        }
    }

    /// The envelopes one connection sends by `deadline`. With `waiting`
    /// false, only what it has already sent is read, and none of it waits.
    fn read_connection(stream: TcpStream, deadline: Instant, waiting: bool) -> Vec<Envelope> {
        if stream.set_nonblocking(!waiting).is_err() {
            return Vec::new();
        }
        let limit = (MAX_LINES * (MAX_ENVELOPE + 1)) as u64;
        let mut reader = BufReader::new(Bounded { stream, deadline }.take(limit));
        let mut envelopes = Vec::new();
        let mut line = Vec::new();
        for _ in 0..MAX_LINES {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let text = line.strip_suffix(b"\n").unwrap_or(&line);
            if let Ok(envelope) = Envelope::from_json(text) {
                envelopes.push(envelope);
            }
        }
        envelopes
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
        if !self.outbox.contains(&line) {
            self.outbox.push_back(line);
        }
        self.flush();
        Ok(())
    }

    fn receive(&mut self) -> io::Result<Vec<Envelope>> {
        self.flush();
        let budget = Instant::now() + RECEIVE_BUDGET;
        let mut envelopes = Vec::new();
        // Time spent reading each budget key in this call.
        let mut spent: Vec<(IpAddr, Duration)> = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let now = Instant::now();
            if now >= budget || envelopes.len() >= MAX_ENVELOPES {
                break;
            }
            match self.listener.accept() {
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
                    let read = Self::read_connection(
                        stream,
                        budget.min(now + left.max(REPEAT_BUDGET)),
                        !left.is_zero(),
                    );
                    let mut awaited = read;
                    if let Some(check) = &self.check {
                        awaited.retain(|envelope| {
                            let checked = check(envelope);
                            if let Err(why) = checked {
                                self.ignored.get_or_insert((0, why)).0 += 1;
                            }
                            checked.is_ok()
                        });
                    }
                    let room = MAX_ENVELOPES - envelopes.len();
                    envelopes.extend(awaited.into_iter().take(room));
                    let elapsed = now.elapsed();
                    match spent.iter_mut().find(|(address, _)| *address == key) {
                        Some((_, used)) => *used += elapsed,
                        None => spent.push((key, elapsed)),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                // Keep what was read; the error shows again next call if it
                // lasts.
                Err(error) if envelopes.is_empty() => return Err(error),
                Err(_) => break,
            }
        }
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
        Ok(envelopes)
    }

    fn only(&mut self, check: Check) {
        self.check = Some(check);
    }

    fn take_problems(&mut self) -> Vec<String> {
        std::mem::take(&mut self.problems)
    }
}
