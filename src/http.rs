//! Minimal blocking HTTP/1.1 client for JSON-RPC.
//!
//! Each request opens one connection, sends a single `POST` with
//! `Connection: close` and reads a bounded response. Bodies framed by
//! `Content-Length`, by chunked transfer coding or by connection close are
//! accepted. Redirects, proxies and content codings are out of scope.
//!
//! An `http://` endpoint is plain TCP, for nodes on trusted local networks.
//! With the `tls` feature, an `https://` endpoint speaks TLS 1.3 to a remote
//! node and trusts exactly one server certificate, named by the SHA-256
//! digest of its DER encoding (see [`Endpoint::pinned`]). No certificate
//! authority, host name or validity period is consulted: the pin replaces
//! them, much as a known host key does for SSH.

use std::{
    fmt,
    io::{self, Read, Write},
    net::{IpAddr, TcpStream},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

use crate::dial;

const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 1024;

#[derive(Debug)]
pub enum HttpError {
    /// The URL is not an `http://host[:port][/path]` endpoint.
    Url,
    /// A request header name or value is not a single safe line.
    Header,
    Connect(io::Error),
    Io(io::Error),
    /// The response violates the HTTP/1.1 framing this client accepts.
    Malformed,
    /// The response body exceeds the configured limit.
    TooLarge,
    /// An `https://` endpoint has no pinned certificate, or an `http://`
    /// endpoint was given one.
    Pin,
    /// The TLS handshake failed, for instance because the server's
    /// certificate is not the pinned one.
    Tls(io::Error),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Url => f.write_str("unsupported HTTP endpoint"),
            Self::Header => f.write_str("invalid request header"),
            Self::Connect(error) => write!(f, "connection failed: {error}"),
            Self::Io(error) => write!(f, "transfer failed: {error}"),
            Self::Malformed => f.write_str("malformed HTTP response"),
            Self::TooLarge => f.write_str("HTTP response exceeds the limit"),
            Self::Pin => f.write_str(
                "an https endpoint needs a pinned certificate, and an http endpoint takes none",
            ),
            Self::Tls(error) => write!(f, "TLS handshake failed: {error}"),
        }
    }
}

impl std::error::Error for HttpError {}

/// A parsed `http://` or `https://` endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    host: String,
    port: u16,
    path: String,
    tls: bool,
    /// The SHA-256 digest of the one server certificate an `https://`
    /// endpoint trusts.
    pin: Option<[u8; 32]>,
}

impl Endpoint {
    /// Parse `http://host[:port][/path]`, or `https://host[:port][/path]`
    /// with the `tls` feature. IPv6 hosts use brackets. User information,
    /// fragments and non-ASCII paths are refused. An `https://` endpoint
    /// needs [`Endpoint::pinned`] before a request.
    pub fn parse(url: &str) -> Result<Self, HttpError> {
        let (rest, tls, default_port) = if let Some(rest) = url.strip_prefix("http://") {
            (rest, false, 80)
        } else if cfg!(feature = "tls")
            && let Some(rest) = url.strip_prefix("https://")
        {
            (rest, true, 443)
        } else {
            return Err(HttpError::Url);
        };
        let (authority, path) = match rest.find('/') {
            Some(index) => rest.split_at(index),
            None => (rest, "/"),
        };
        if path
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || byte == b'#')
        {
            return Err(HttpError::Url);
        }
        let (host, port) = match authority.strip_prefix('[') {
            Some(bracketed) => {
                let (host, tail) = bracketed.split_once(']').ok_or(HttpError::Url)?;
                if !host.contains(':') {
                    return Err(HttpError::Url);
                }
                (host, port_after(tail, default_port)?)
            }
            None => match authority.split_once(':') {
                Some((host, port)) => (host, port.parse().map_err(|_| HttpError::Url)?),
                None => (authority, default_port),
            },
        };
        let valid_host = !host.is_empty()
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'));
        if !valid_host || port == 0 {
            return Err(HttpError::Url);
        }
        // Refuse a host the TLS handshake could not name before connecting.
        #[cfg(feature = "tls")]
        if tls {
            tls::server_name(host)?;
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            path: path.to_owned(),
            tls,
            pin: None,
        })
    }

    /// Trust only the server certificate whose DER encoding has this
    /// SHA-256 digest. Only an `https://` endpoint takes a pin.
    pub fn pinned(mut self, sha256: [u8; 32]) -> Result<Self, HttpError> {
        if !self.tls {
            return Err(HttpError::Pin);
        }
        self.pin = Some(sha256);
        Ok(self)
    }

    /// Whether requests to this endpoint go over TLS.
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn port_after(tail: &str, default_port: u16) -> Result<u16, HttpError> {
    match tail {
        "" => Ok(default_port),
        _ => tail
            .strip_prefix(':')
            .and_then(|port| port.parse().ok())
            .ok_or(HttpError::Url),
    }
}

/// Timeouts and the largest accepted response body.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The longest looking up the host and connecting to one of its
    /// addresses may take together.
    pub connect_timeout: Duration,
    /// The longest one read or write may wait.
    pub io_timeout: Duration,
    /// The longest one request may take after connecting, however slowly
    /// its bytes arrive. The runtime's round waits for it, and the round
    /// drives actions that have deadlines.
    pub request_timeout: Duration,
    pub max_body: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(30),
            request_timeout: Duration::from_secs(60),
            max_body: 8 << 20,
        }
    }
}

/// Whether a node hangs: it takes every call and answers none.
///
/// A node that is down refuses a call at once. For each call to one that hangs,
/// a party would wait the whole [`Limits`], and a round of the runtime makes many
/// calls, also to the node of the other chain. So once a call has run out of time
/// and the node does not answer a simple question either, the others fail at once
/// until [`Hang::ask_again`]. A node that only takes too long for one question
/// answers the simple one, and is asked all the others.
///
/// A node that hangs may still carry out what it was sent, once it is back.
#[derive(Debug)]
pub(crate) struct Hang {
    is_watched: bool,
    hangs: AtomicBool,
    /// It has answered the simple question. A slow node is not asked that again
    /// for every other one.
    answers: AtomicBool,
    /// How many seconds the node gets for the simple question. It gets twice as
    /// many each time that it was not enough: one that needs some seconds for
    /// every answer would otherwise count as one that hangs, round after round.
    patience: AtomicU64,
}

/// The first and the most seconds of [`Hang::patience`].
const PATIENCE: (u64, u64) = (2, 16);

impl Default for Hang {
    fn default() -> Self {
        Self {
            is_watched: false,
            hangs: AtomicBool::new(false),
            answers: AtomicBool::new(false),
            patience: AtomicU64::new(PATIENCE.0),
        }
    }
}

impl Hang {
    /// From now on, look whether the node hangs. Whoever does has to say when to
    /// ask it again.
    pub(crate) fn watch(&mut self) {
        self.is_watched = true;
    }

    pub(crate) fn ask_again(&self) {
        self.hangs.store(false, Ordering::Relaxed);
        self.answers.store(false, Ordering::Relaxed);
    }

    /// The answer to a `question`, or an error at once from a node that hangs.
    pub(crate) fn guard(
        &self,
        limits: &Limits,
        question: impl FnOnce(&Limits) -> Result<Response, HttpError>,
        simple: impl FnOnce(&Limits) -> Result<Response, HttpError>,
    ) -> Result<Response, HttpError> {
        if self.hangs.load(Ordering::Relaxed) {
            let again = "it did not answer a moment ago, and is asked again in the next round";
            let error = io::Error::new(io::ErrorKind::TimedOut, again);
            return Err(HttpError::Io(error));
        }
        let answer = question(limits);
        let is_unknown = self.is_watched && !self.answers.load(Ordering::Relaxed);
        if is_unknown && ran_out_of_time(&answer) {
            let seconds = self.patience.load(Ordering::Relaxed);
            let patience = Duration::from_secs(seconds);
            let simple = simple(&Limits {
                connect_timeout: patience.min(limits.connect_timeout),
                io_timeout: patience.min(limits.io_timeout),
                request_timeout: patience.min(limits.request_timeout),
                ..*limits
            });
            let hangs = ran_out_of_time(&simple);
            self.hangs.store(hangs, Ordering::Relaxed);
            self.answers.store(!hangs, Ordering::Relaxed);
            if hangs {
                let next = (2 * seconds).min(PATIENCE.1);
                self.patience.store(next, Ordering::Relaxed);
            }
        }
        answer
    }
}

/// A read that runs out of time is `WouldBlock` on some systems.
fn ran_out_of_time(answer: &Result<Response, HttpError>) -> bool {
    let Err(HttpError::Io(error) | HttpError::Connect(error) | HttpError::Tls(error)) = answer
    else {
        return false;
    };
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

/// A stream whose calls each wait at most `io_timeout`, and whose calls
/// together end by `deadline`. A per-call timeout alone would let a server
/// that sends one byte at a time hold a request open indefinitely.
struct Deadline {
    stream: TcpStream,
    io_timeout: Duration,
    deadline: Instant,
}

impl Deadline {
    fn timeout(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left.min(self.io_timeout))
    }
}

impl Read for Deadline {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let timeout = self.timeout()?;
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.read(buffer)
    }
}

impl Write for Deadline {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let timeout = self.timeout()?;
        self.stream.set_write_timeout(Some(timeout))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Status code and body of one response.
#[derive(Debug, Eq, PartialEq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Send one JSON `POST` and read the complete response.
pub fn post_json(
    endpoint: &Endpoint,
    headers: &[(&str, &str)],
    body: &[u8],
    limits: &Limits,
) -> Result<Response, HttpError> {
    let mut request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n",
        endpoint.path,
        endpoint.authority(),
        body.len()
    );
    for (name, value) in headers {
        let name_ok = !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        let value_ok = value
            .bytes()
            .all(|byte| byte == b'\t' || (b' '..=b'~').contains(&byte));
        if !name_ok || !value_ok {
            return Err(HttpError::Header);
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    if endpoint.tls != endpoint.pin.is_some() {
        return Err(HttpError::Pin);
    }
    #[cfg(test)]
    if let Some(answer) = crate::simulated::answer(&endpoint.host, body, limits) {
        return answer;
    }
    #[cfg(test)]
    if let Some(bytes) = crate::simulated::served(&endpoint.host, body) {
        return read_response(&mut &bytes?[..], limits.max_body);
    }
    let mut stream = Deadline {
        stream: connect(endpoint, limits)?,
        io_timeout: limits.io_timeout,
        deadline: Instant::now() + limits.request_timeout,
    };
    // Plain text only for a plain endpoint without a pin, whatever the
    // check above becomes.
    match (endpoint.tls, endpoint.pin) {
        (false, None) => {
            send(&mut stream, request.as_bytes(), body)?;
            read_response(&mut stream, limits.max_body)
        }
        #[cfg(feature = "tls")]
        (true, Some(pin)) => {
            let mut stream = tls::open(&endpoint.host, pin, stream)?;
            send(&mut stream, request.as_bytes(), body)?;
            read_response(&mut stream, limits.max_body)
        }
        _ => Err(HttpError::Pin),
    }
}

fn send(stream: &mut impl Write, request: &[u8], body: &[u8]) -> Result<(), HttpError> {
    stream
        .write_all(request)
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(HttpError::Io)
}

/// Connect to the endpoint's host. A literal address needs no lookup.
fn connect(endpoint: &Endpoint, limits: &Limits) -> Result<TcpStream, HttpError> {
    let deadline = Instant::now() + limits.connect_timeout;
    let addresses = match endpoint.host.parse::<IpAddr>() {
        Ok(address) => vec![(address, endpoint.port).into()],
        Err(_) => dial::look_up((endpoint.host.clone(), endpoint.port), deadline)
            .map_err(HttpError::Connect)?,
    };
    dial::connect(&addresses, deadline).map_err(HttpError::Connect)
}

enum Framing {
    Empty,
    Length(usize),
    Chunked,
    Close,
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn fill(reader: &mut impl Read, buffer: &mut [u8]) -> Result<usize, HttpError> {
    loop {
        match reader.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result.map_err(HttpError::Io),
        }
    }
}

/// Read one response from `reader`. Bytes after a framed body are ignored.
pub(crate) fn read_response(
    reader: &mut impl Read,
    max_body: usize,
) -> Result<Response, HttpError> {
    let mut buffer = Vec::new();
    let mut scratch = [0; 8192];
    let mut searched = 0;
    // Bytes of interim (1xx) heads skipped, bounded like one head.
    let mut interim = 0;
    let (status, framing, head_end) = loop {
        let head_end = loop {
            // Rescan only the bytes a terminator ending in the new data can use.
            if let Some(index) = find(&buffer[searched..], b"\r\n\r\n") {
                break searched + index;
            }
            searched = buffer.len().saturating_sub(3);
            if buffer.len() > MAX_HEAD_BYTES {
                return Err(HttpError::Malformed);
            }
            let read = fill(reader, &mut scratch)?;
            if read == 0 {
                return Err(HttpError::Malformed);
            }
            buffer.extend_from_slice(&scratch[..read]);
        };
        if head_end > MAX_HEAD_BYTES {
            return Err(HttpError::Malformed);
        }
        let head = std::str::from_utf8(&buffer[..head_end]).map_err(|_| HttpError::Malformed)?;
        let (status, framing) = parse_head(head)?;
        // An interim response, such as 100 Continue, precedes the final one.
        // 101 Switching Protocols ends HTTP on this connection and counts as
        // final.
        if (100..200).contains(&status) && status != 101 {
            interim += head_end + 4;
            if interim > MAX_HEAD_BYTES {
                return Err(HttpError::Malformed);
            }
            buffer.drain(..head_end + 4);
            searched = 0;
            continue;
        }
        break (status, framing, head_end);
    };
    let rest = &buffer[head_end + 4..];
    let body = match framing {
        Framing::Empty => Vec::new(),
        Framing::Length(length) => {
            if length > max_body {
                return Err(HttpError::TooLarge);
            }
            let mut body = rest[..rest.len().min(length)].to_vec();
            while body.len() < length {
                let read = fill(reader, &mut scratch)?;
                if read == 0 {
                    return Err(HttpError::Malformed);
                }
                let take = read.min(length - body.len());
                body.extend_from_slice(&scratch[..take]);
            }
            body
        }
        Framing::Chunked => {
            let mut decoder = Dechunker::default();
            decoder.feed(rest, max_body)?;
            while !decoder.done() {
                let read = fill(reader, &mut scratch)?;
                if read == 0 {
                    return Err(HttpError::Malformed);
                }
                decoder.feed(&scratch[..read], max_body)?;
            }
            decoder.body
        }
        Framing::Close => {
            if rest.len() > max_body {
                return Err(HttpError::TooLarge);
            }
            let mut body = rest.to_vec();
            loop {
                let read = fill(reader, &mut scratch)?;
                if read == 0 {
                    break body;
                }
                if read > max_body - body.len() {
                    return Err(HttpError::TooLarge);
                }
                body.extend_from_slice(&scratch[..read]);
            }
        }
    };
    Ok(Response { status, body })
}

fn parse_head(head: &str) -> Result<(u16, Framing), HttpError> {
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(HttpError::Malformed)?;
    let code = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .and_then(|rest| rest.get(..3))
        .filter(|code| code.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or(HttpError::Malformed)?;
    if status_line.len() > 12 && status_line.as_bytes()[12] != b' ' {
        return Err(HttpError::Malformed);
    }
    let status: u16 = code.parse().map_err(|_| HttpError::Malformed)?;
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(HttpError::Malformed)?;
        if name.is_empty() || name.bytes().any(|byte| !byte.is_ascii_graphic()) {
            return Err(HttpError::Malformed);
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(HttpError::Malformed);
            }
            let parsed: usize = value.parse().map_err(|_| HttpError::TooLarge)?;
            if length.is_some_and(|previous| previous != parsed) {
                return Err(HttpError::Malformed);
            }
            length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") || chunked {
                return Err(HttpError::Malformed);
            }
            chunked = true;
        }
    }
    let framing = match (status, length, chunked) {
        (100..=199 | 204 | 304, _, _) => Framing::Empty,
        (_, Some(_), true) => return Err(HttpError::Malformed),
        (_, Some(length), false) => Framing::Length(length),
        (_, None, true) => Framing::Chunked,
        (_, None, false) => Framing::Close,
    };
    Ok((status, framing))
}

#[derive(Default)]
enum ChunkState {
    #[default]
    Size,
    Data(usize),
    DataCr,
    DataLf,
    Trailer,
    Done,
}

/// Incremental decoder for the chunked transfer coding.
#[derive(Default)]
struct Dechunker {
    state: ChunkState,
    line: Vec<u8>,
    body: Vec<u8>,
    /// Trailer bytes read so far, bounded like a response head.
    trailer: usize,
}

impl Dechunker {
    fn done(&self) -> bool {
        matches!(self.state, ChunkState::Done)
    }

    fn feed(&mut self, mut input: &[u8], max_body: usize) -> Result<(), HttpError> {
        while let Some((&byte, tail)) = input.split_first() {
            match self.state {
                ChunkState::Done => return Ok(()),
                ChunkState::Data(remaining) => {
                    let take = remaining.min(input.len());
                    self.body.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    self.state = match remaining - take {
                        0 => ChunkState::DataCr,
                        left => ChunkState::Data(left),
                    };
                    continue;
                }
                ChunkState::DataCr | ChunkState::DataLf => {
                    let expected = if matches!(self.state, ChunkState::DataCr) {
                        b'\r'
                    } else {
                        b'\n'
                    };
                    if byte != expected {
                        return Err(HttpError::Malformed);
                    }
                    self.state = match self.state {
                        ChunkState::DataCr => ChunkState::DataLf,
                        _ => ChunkState::Size,
                    };
                }
                ChunkState::Size | ChunkState::Trailer => {
                    if matches!(self.state, ChunkState::Trailer) {
                        self.trailer += 1;
                        if self.trailer > MAX_HEAD_BYTES {
                            return Err(HttpError::Malformed);
                        }
                    }
                    if byte != b'\n' {
                        if self.line.len() >= MAX_CHUNK_LINE_BYTES {
                            return Err(HttpError::Malformed);
                        }
                        self.line.push(byte);
                    } else {
                        let line = self.line.strip_suffix(b"\r").ok_or(HttpError::Malformed)?;
                        self.state = if matches!(self.state, ChunkState::Trailer) {
                            if line.is_empty() {
                                ChunkState::Done
                            } else {
                                ChunkState::Trailer
                            }
                        } else {
                            match chunk_size(line)? {
                                0 => ChunkState::Trailer,
                                size if size > max_body - self.body.len() => {
                                    return Err(HttpError::TooLarge);
                                }
                                size => ChunkState::Data(size),
                            }
                        };
                        self.line.clear();
                    }
                }
            }
            input = tail;
        }
        Ok(())
    }
}

fn chunk_size(line: &[u8]) -> Result<usize, HttpError> {
    let digits = line.split(|byte| *byte == b';').next().unwrap_or_default();
    if digits.is_empty() || digits.len() > 8 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(HttpError::Malformed);
    }
    let text = std::str::from_utf8(digits).map_err(|_| HttpError::Malformed)?;
    usize::from_str_radix(text, 16).map_err(|_| HttpError::Malformed)
}

#[cfg(feature = "tls")]
mod tls;

#[cfg(test)]
mod tests;
