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

use std::{
    collections::VecDeque,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs},
    time::Duration,
};

use super::mailbox::Transport;
use crate::peer::envelope::{Envelope, MAX_ENVELOPE};

/// Envelopes accepted from one connection.
const MAX_LINES: usize = 64;
const TIMEOUT: Duration = Duration::from_secs(2);

pub struct TcpTransport {
    listener: TcpListener,
    peer: String,
    outbox: VecDeque<Vec<u8>>,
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
        })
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
            let mut stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
            stream.set_write_timeout(Some(TIMEOUT))?;
            for line in &self.outbox {
                stream.write_all(line)?;
            }
            stream.flush()?;
            stream.shutdown(Shutdown::Write)
        })();
        if delivered.is_ok() {
            self.outbox.clear();
        }
    }

    fn read_connection(stream: TcpStream) -> Vec<Envelope> {
        if stream.set_nonblocking(false).is_err() || stream.set_read_timeout(Some(TIMEOUT)).is_err()
        {
            return Vec::new();
        }
        let limit = (MAX_LINES * (MAX_ENVELOPE + 1)) as u64;
        let mut reader = BufReader::new(stream.take(limit));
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
        self.outbox.push_back(line);
        self.flush();
        Ok(())
    }

    fn receive(&mut self) -> io::Result<Vec<Envelope>> {
        self.flush();
        let mut envelopes = Vec::new();
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => envelopes.extend(Self::read_connection(stream)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        Ok(envelopes)
    }
}
