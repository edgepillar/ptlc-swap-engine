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
//!   connection from it is read for only [`REPEAT_BUDGET`]. A genuine
//!   delivery has written its line by the time it is accepted;
//! - one `receive` call accepts at most [`MAX_CONNECTIONS`] connections
//!   within [`RECEIVE_BUDGET`], and later connections wait in the backlog;
//! - one delivery writes for at most [`TIMEOUT`] in total.
//!
//! So idle connections from one address cannot keep a genuine delivery
//! queued behind them for more than a round. A flood from many addresses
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
    net::{IpAddr, Shutdown, TcpListener, TcpStream, ToSocketAddrs},
    time::{Duration, Instant},
};

use super::mailbox::Transport;
use crate::peer::envelope::{Envelope, MAX_ENVELOPE};

/// Envelopes accepted from one connection. A session has fewer than ten
/// messages; this keeps one connection's input near one MiB.
const MAX_LINES: usize = 16;
/// Connections accepted in one `receive` call.
pub const MAX_CONNECTIONS: usize = 256;
/// The longest the connections from one address are read in one `receive`
/// call.
pub const CONNECTION_BUDGET: Duration = Duration::from_secs(1);
/// How long a further connection is read once its address has used up
/// [`CONNECTION_BUDGET`].
pub const REPEAT_BUDGET: Duration = Duration::from_millis(10);
/// The longest one `receive` call reads.
pub const RECEIVE_BUDGET: Duration = Duration::from_secs(2);
/// The connect timeout, and the longest one delivery writes.
pub const TIMEOUT: Duration = Duration::from_secs(2);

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
        })
    }

    /// Read connections only from `addresses`, and close any other unread.
    /// An IPv4 address also matches its IPv4-mapped IPv6 form.
    pub fn accept_only(mut self, addresses: Vec<IpAddr>) -> Self {
        self.allowed = Some(addresses.iter().map(IpAddr::to_canonical).collect());
        self
    }

    /// Try to deliver every queued envelope; keep them all on any failure.
    fn flush(&mut self) {
        if self.outbox.is_empty() {
            return;
        }
        let delivered = (|| -> io::Result<()> {
            let address = self
                .peer
                .to_socket_addrs()?
                .next()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "peer address"))?;
            let stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
            let mut stream = Bounded {
                stream,
                deadline: Instant::now() + TIMEOUT,
            };
            for line in &self.outbox {
                stream.write_all(line)?;
            }
            stream.flush()?;
            stream.stream.shutdown(Shutdown::Write)
        })();
        if delivered.is_ok() {
            self.outbox.clear();
        }
    }

    /// The envelopes one connection sends by `deadline`.
    fn read_connection(stream: TcpStream, deadline: Instant) -> Vec<Envelope> {
        if stream.set_nonblocking(false).is_err() {
            return Vec::new();
        }
        let limit = (MAX_LINES * (MAX_ENVELOPE + 1)) as u64;
        let mut reader = BufReader::new(Bounded { stream, deadline }.take(limit));
        let mut envelopes = Vec::new();
        let mut line = Vec::new();
        while envelopes.len() < MAX_LINES {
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
        // Time spent reading each address in this call.
        let mut spent: Vec<(IpAddr, Duration)> = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let now = Instant::now();
            if now >= budget {
                break;
            }
            match self.listener.accept() {
                Ok((stream, peer)) => {
                    if let Some(allowed) = &self.allowed
                        && !allowed.contains(&peer.ip().to_canonical())
                    {
                        drop(stream);
                        continue;
                    }
                    let used = spent
                        .iter()
                        .find(|(address, _)| *address == peer.ip())
                        .map_or(Duration::ZERO, |(_, used)| *used);
                    let allowance = CONNECTION_BUDGET.saturating_sub(used).max(REPEAT_BUDGET);
                    envelopes.extend(Self::read_connection(stream, budget.min(now + allowance)));
                    let elapsed = now.elapsed();
                    match spent.iter_mut().find(|(address, _)| *address == peer.ip()) {
                        Some((_, used)) => *used += elapsed,
                        None => spent.push((peer.ip(), elapsed)),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        Ok(envelopes)
    }
}
