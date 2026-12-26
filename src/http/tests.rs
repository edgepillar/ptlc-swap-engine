use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
};

use super::*;
use crate::session::tests::Rng;

/// Yields its input in small pieces to exercise incremental parsing.
struct Trickle<'a>(&'a [u8], usize);

impl Read for Trickle<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let take = self.0.len().min(buffer.len()).min(self.1);
        buffer[..take].copy_from_slice(&self.0[..take]);
        self.0 = &self.0[take..];
        Ok(take)
    }
}

fn parse(raw: &[u8], max_body: usize) -> Result<Response, HttpError> {
    let whole = read_response(&mut Trickle(raw, usize::MAX), max_body);
    for step in [1, 2, 7] {
        let pieces = read_response(&mut Trickle(raw, step), max_body);
        assert_eq!(
            format!("{pieces:?}"),
            format!("{whole:?}"),
            "piece size {step}"
        );
    }
    whole
}

fn ok(status: u16, body: &[u8]) -> Response {
    Response {
        status,
        body: body.to_vec(),
    }
}

fn parse_ok(raw: &[u8], max_body: usize) -> Response {
    parse(raw, max_body).unwrap()
}

/// An interim response such as 100 Continue is skipped for the final one,
/// within the bound on a head; 101 Switching Protocols is final.
#[test]
fn interim_responses_precede_the_final_one() {
    assert_eq!(
        parse_ok(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n\
              HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            64
        ),
        ok(200, b"ok")
    );
    assert_eq!(
        parse_ok(b"HTTP/1.1 101 Switching Protocols\r\n\r\nok", 64),
        ok(101, b"")
    );
    let mut flood = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(1_000);
    flood.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    assert!(matches!(parse(&flood, 64), Err(HttpError::Malformed)));
}

#[test]
fn endpoints_accept_only_http_authorities() {
    let parsed = Endpoint::parse("http://127.0.0.1:35997").unwrap();
    assert_eq!(
        (parsed.host.as_str(), parsed.port, parsed.path.as_str()),
        ("127.0.0.1", 35997, "/")
    );
    let parsed = Endpoint::parse("http://[::1]:18443/wallet/alice").unwrap();
    assert_eq!(
        (parsed.authority().as_str(), parsed.path.as_str()),
        ("[::1]:18443", "/wallet/alice")
    );
    assert_eq!(Endpoint::parse("http://node-1.devnet").unwrap().port, 80);
    // Without the tls feature, https is refused like any other scheme.
    assert_eq!(
        Endpoint::parse("https://127.0.0.1:35997").is_ok(),
        cfg!(feature = "tls")
    );
    for url in [
        "ftp://127.0.0.1:35997",
        "HTTP://127.0.0.1:35997",
        "http://user:pass@127.0.0.1:1",
        "https://user:pass@127.0.0.1:1",
        "https://127.0.0.1:0",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://:35997",
        "http://::1:35997",
        "http://[127.0.0.1]:1",
        "http://host:1/a b",
        "http://host:1/a#b",
        "http://host:1/\u{e9}",
        "http://ho_st:1",
    ] {
        assert!(matches!(Endpoint::parse(url), Err(HttpError::Url)), "{url}");
    }
}

#[test]
fn reads_length_chunked_and_close_delimited_bodies() {
    assert_eq!(
        parse_ok(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 64),
        ok(200, b"hello")
    );
    assert_eq!(
        parse_ok(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhiEXTRA", 64),
        ok(200, b"hi"),
        "bytes after a framed body are ignored"
    );
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                    5;name=value\r\nhello\r\n1\r\n \r\nA\r\n0123456789\r\n0\r\nX-Trailer: 1\r\n\r\n";
    assert_eq!(parse_ok(chunked, 64), ok(200, b"hello 0123456789"));
    assert_eq!(
        parse_ok(b"HTTP/1.0 500 Internal\r\nServer: x\r\n\r\nclosed body", 64),
        ok(500, b"closed body")
    );
    assert_eq!(
        parse_ok(b"HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n", 64),
        ok(204, b"")
    );
    assert_eq!(
        parse_ok(b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n", 64),
        ok(200, b"")
    );
}

#[test]
fn refuses_malformed_framing() {
    for raw in [
        &b"HTTP/2 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
        b"HTTP/1.1 2x0 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd",
        b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length : 3\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nbroken header\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXY0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n000000002\r\nab\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\nab\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\nab\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n",
    ] {
        assert!(
            matches!(parse(raw, 64), Err(HttpError::Malformed)),
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
    let mut huge_head = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
    huge_head.extend(std::iter::repeat_n(b'a', MAX_HEAD_BYTES));
    huge_head.extend_from_slice(b"\r\n\r\n");
    assert!(matches!(parse(&huge_head, 64), Err(HttpError::Malformed)));
    // A head that never ends is refused once it passes the bound, not read
    // for as long as the server sends.
    struct Endless(usize);
    impl Read for Endless {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::other("read past the bound on a head"));
            }
            let take = buffer.len().min(self.0);
            buffer[..take].fill(b'a');
            self.0 -= take;
            Ok(take)
        }
    }
    assert!(matches!(
        read_response(&mut Endless(1 << 20), 64),
        Err(HttpError::Malformed)
    ));
    // A chunk line with a long extension.
    let mut extension = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;".to_vec();
    extension.extend(std::iter::repeat_n(b'x', MAX_CHUNK_LINE_BYTES));
    extension.extend_from_slice(b"\r\nab\r\n0\r\n\r\n");
    assert!(matches!(parse(&extension, 64), Err(HttpError::Malformed)));
    // Endless trailer lines, each short enough on its own.
    let mut trailers = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
    for _ in 0..(MAX_HEAD_BYTES / 6 + 1) {
        trailers.extend_from_slice(b"X: y\r\n");
    }
    trailers.extend_from_slice(b"\r\n");
    assert!(matches!(parse(&trailers, 64), Err(HttpError::Malformed)));
    let short = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: y\r\n\r\n";
    assert_eq!(parse_ok(short, 64), ok(200, b""));
}

#[test]
fn enforces_the_body_limit_in_every_framing() {
    for raw in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\nhello",
    ] {
        assert!(
            matches!(parse(raw, 4), Err(HttpError::TooLarge)),
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
    assert_eq!(
        parse_ok(b"HTTP/1.1 200 OK\r\n\r\nhell", 4),
        ok(200, b"hell")
    );
}

fn late(kind: io::ErrorKind) -> Result<Response, HttpError> {
    Err(HttpError::Io(kind.into()))
}

/// What a watched node was asked for a question that comes to `answer`, and how
/// many seconds it had for the simple one, which comes to `simple`.
fn asked(
    hang: &Hang,
    answer: Result<Response, HttpError>,
    simple: Result<Response, HttpError>,
) -> (bool, Option<u64>) {
    let (mut was_asked, mut had) = (false, None);
    let limits = Limits::default();
    let _ = hang.guard(
        &limits,
        |given| {
            assert_eq!(given.io_timeout, limits.io_timeout);
            was_asked = true;
            answer
        },
        |given| {
            assert_eq!(given.io_timeout, given.request_timeout);
            had = Some(given.io_timeout.as_secs());
            simple
        },
    );
    (was_asked, had)
}

/// Once a node has answered neither a question nor a simple one in time, it is
/// asked nothing more until somebody says so.
#[test]
fn a_node_that_hangs_is_asked_once() {
    use io::ErrorKind::{ConnectionRefused, TimedOut, WouldBlock};

    let mut hang = Hang::default();
    // Nobody would say when to ask again.
    assert_eq!(asked(&hang, late(TimedOut), late(TimedOut)), (true, None));
    hang.watch();
    assert_eq!(asked(&hang, Ok(ok(200, b"")), late(TimedOut)), (true, None));
    let refused = late(ConnectionRefused);
    assert_eq!(asked(&hang, refused, late(TimedOut)), (true, None));
    // One question can take too long by itself.
    let found = asked(&hang, late(WouldBlock), Ok(ok(500, b"")));
    assert_eq!(found, (true, Some(2)));
    // It has answered the simple one, and is asked that no more in this round.
    let again = asked(&hang, late(TimedOut), late(TimedOut));
    assert_eq!(again, (true, None));
    hang.ask_again();
    let found = asked(&hang, late(TimedOut), late(ConnectionRefused));
    assert_eq!(found, (true, Some(2)));
    hang.ask_again();
    // A host that is off lets a connection run out of time.
    let off = Err(HttpError::Connect(TimedOut.into()));
    assert_eq!(asked(&hang, off, Ok(ok(200, b""))), (true, Some(2)));
    hang.ask_again();
    // A slow node gets more time for the simple question each time.
    for seconds in [2, 4, 8, 16, 16] {
        let found = asked(&hang, late(WouldBlock), late(WouldBlock));
        assert_eq!(found, (true, Some(seconds)));
        let found = asked(&hang, Ok(ok(200, b"")), Ok(ok(200, b"")));
        assert_eq!(found, (false, None));
        hang.ask_again();
    }
    assert_eq!(asked(&hang, Ok(ok(200, b"")), late(TimedOut)), (true, None));
    let found = asked(&hang, late(TimedOut), Ok(ok(200, b"")));
    assert_eq!(found, (true, Some(16)));
    assert_eq!(asked(&hang, Ok(ok(200, b"")), late(TimedOut)), (true, None));
}

/// The same with a real one, whose silence the system reports in its own way.
#[test]
fn a_real_node_that_hangs_is_asked_once() {
    use crate::nom::client::{NomClient, NomError};
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    // It keeps every connection open and says nothing.
    let taken = Arc::new(Mutex::new(Vec::new()));
    let takes = Arc::clone(&taken);
    thread::spawn(move || {
        for stream in listener.incoming() {
            takes.lock().unwrap().push(stream);
        }
    });
    let wait = Duration::from_millis(200);
    for (io_timeout, request_timeout) in [(wait, 5 * wait), (5 * wait, wait)] {
        let limits = Limits {
            io_timeout,
            request_timeout,
            ..Limits::default()
        };
        let mut client = NomClient::new(&url, limits).unwrap();
        client.hang.watch();
        taken.lock().unwrap().clear();
        for _ in 0..5 {
            let answer = client.frontier_momentum();
            assert!(matches!(answer, Err(NomError::Http(HttpError::Io(_)))));
        }
        assert_eq!(taken.lock().unwrap().len(), 2);
        client.hang.ask_again();
        assert!(client.frontier_momentum().is_err());
        assert_eq!(taken.lock().unwrap().len(), 4);
    }
}

/// A node that is trusted with nothing (`--also-rpc`) can answer with any
/// bytes. They give a response within the limit or an error, the same in one
/// piece as in many ([`parse`]), and never stop the program.
#[test]
fn any_bytes_give_a_response_or_an_error() {
    const LIMIT: usize = 64;
    let lines: &[&[u8]] = &[
        b"HTTP/1.1 200 OK",
        b"HTTP/1.1 200",
        b"HTTP/1.0 500 ",
        b"HTTP/1.1 100 Continue",
        b"HTTP/1.1 204 No Content",
        b"HTTP/1.1 2000",
        b"Content-Length: 5",
        b"content-length:\t64 ",
        b"Content-Length: 65",
        b"Content-Length: 99999999999999999999",
        b"Content-Length: 18446744073709551615",
        b"Content-Length: +5",
        b"Transfer-Encoding: chunked",
        b"transfer-encoding: CHUNKED",
        b"Transfer-Encoding: gzip",
        b"A: b",
        b": b",
        b"no colon",
        b"5",
        b"5;a=b",
        b"40",
        b"41",
        b"0",
        b"00000000",
        b"ffffffff",
        b"fffffffff",
        b"hello",
        b"\xff\xfe",
        b"",
        b"",
    ];
    let whole: [&[u8]; 4] = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nhello",
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
    ];
    let breaks: &[&[u8]] = &[
        b"\r\n", b"\r\n", b"\r\n", b"\r\n", b"\r\n", b"\n", b"\r", b"",
    ];
    let (mut read, mut refused) = (0, 0);
    for seed in 1..=20_000 {
        let mut rng = Rng::new(seed);
        let mut pick = |of: usize| (rng.next() % of as u64) as usize;
        // A sound response half of the time, before one of its bytes changes.
        let mut raw = match pick(8) {
            0 => Vec::new(),
            1..4 => [lines[pick(5)], b"\r\n"].concat(),
            other => whole[other - 4].to_vec(),
        };
        if pick(2) == 0 {
            for _ in 0..pick(9) {
                raw.extend(lines[pick(lines.len())]);
                raw.extend(breaks[pick(breaks.len())]);
            }
        }
        if pick(2) == 0 && !raw.is_empty() {
            let at = pick(raw.len());
            raw[at] = pick(256) as u8;
        }
        match parse(&raw, LIMIT) {
            Ok(response) => {
                assert!(response.body.len() <= LIMIT, "seed {seed}");
                assert!((0..1_000).contains(&response.status), "seed {seed}");
                read += 1;
            }
            Err(_) => refused += 1,
        }
    }
    assert!(read > 1_000 && refused > 1_000, "{read} {refused}");
}

#[test]
fn posts_one_request_per_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let mut head = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
            head.push(line.trim_end().to_owned());
        }
        let length: usize = head
            .iter()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        reader
            .get_mut()
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npong\r\n0\r\n\r\n",
            )
            .unwrap();
        (head, body)
    });
    let endpoint = Endpoint::parse(&format!("http://127.0.0.1:{port}/rpc")).unwrap();
    let response = post_json(
        &endpoint,
        &[("Authorization", "Basic dGVzdA==")],
        b"{\"ping\":1}",
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(
        response,
        Response {
            status: 200,
            body: b"pong".to_vec()
        }
    );
    let (head, body) = server.join().unwrap();
    assert_eq!(head[0], "POST /rpc HTTP/1.1");
    for expected in [
        format!("Host: 127.0.0.1:{port}"),
        "Content-Type: application/json".to_owned(),
        "Connection: close".to_owned(),
        "Authorization: Basic dGVzdA==".to_owned(),
    ] {
        assert!(head.contains(&expected), "{expected}");
    }
    assert_eq!(body, b"{\"ping\":1}");
}

/// A pin goes only with https, and an https endpoint is never used without
/// one: the request fails before any connection.
#[test]
fn an_endpoint_takes_a_pin_only_over_https() {
    let plain = Endpoint::parse("http://127.0.0.1:9").unwrap();
    assert!(!plain.is_tls());
    assert!(matches!(plain.pinned([1; 32]), Err(HttpError::Pin)));
    if cfg!(feature = "tls") {
        let parsed = Endpoint::parse("https://node.example/rpc").unwrap();
        assert!(parsed.is_tls());
        assert_eq!((parsed.port, parsed.path.as_str()), (443, "/rpc"));
        // A name the handshake could not send is refused before any
        // connection.
        assert!(matches!(
            Endpoint::parse("https://-node.lan:8443"),
            Err(HttpError::Url)
        ));
        let parsed = Endpoint::parse("https://[::1]").unwrap();
        assert_eq!(
            (parsed.authority().as_str(), parsed.port),
            ("[::1]:443", 443)
        );
        // Port 9 is unused: reaching it would be a connection error.
        let unpinned = Endpoint::parse("https://127.0.0.1:9").unwrap();
        assert!(matches!(
            post_json(&unpinned, &[], b"{}", &Limits::default()),
            Err(HttpError::Pin)
        ));
        assert_eq!(unpinned.pinned([1; 32]).unwrap().pin, Some([1; 32]));
    }
}

#[test]
fn refuses_unsafe_headers_before_connecting() {
    let endpoint = Endpoint::parse("http://127.0.0.1:9").unwrap();
    for header in [
        ("X-Bad", "a\r\nInjected: 1"),
        ("", "value"),
        ("Bad Name", "value"),
        ("X", "\u{7f}"),
    ] {
        assert!(matches!(
            post_json(&endpoint, &[header], b"{}", &Limits::default()),
            Err(HttpError::Header)
        ));
    }
}

/// A server that sends one byte at a time, each well within the per-call
/// timeout, cannot hold a request past its total budget.
#[test]
fn a_trickling_server_cannot_hold_a_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = Endpoint::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        while reader.read_line(&mut line).is_ok_and(|read| read > 2) {
            line.clear();
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
        for _ in 0..100 {
            if stream.write_all(b"x").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }
    });
    let limits = Limits {
        io_timeout: Duration::from_secs(1),
        request_timeout: Duration::from_millis(1_500),
        ..Limits::default()
    };
    let started = Instant::now();
    let result = post_json(&endpoint, &[], b"{}", &limits);
    let took = started.elapsed();
    assert!(matches!(result, Err(HttpError::Io(_))), "{result:?}");
    assert!(took < Duration::from_secs(3), "the request took {took:?}");
    drop(server);
}

/// A local TLS 1.3 server with a throwaway self-signed certificate.
#[cfg(feature = "tls")]
mod tls {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::Arc,
        thread::{self, JoinHandle},
    };

    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
    };
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer},
        server::{ClientHello, ResolvesServerCert},
        sign::CertifiedKey,
    };
    use sha2::{Digest, Sha256};

    use super::super::*;

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let length = content.len();
        match length {
            0..0x80 => out.push(length as u8),
            0x80..0x100 => out.extend([0x81, length as u8]),
            _ => out.extend([0x82, (length >> 8) as u8, length as u8]),
        }
        out.extend_from_slice(content);
        out
    }

    fn sequence(parts: &[&[u8]]) -> Vec<u8> {
        der(0x30, &parts.concat())
    }

    /// A self-signed X.509 v3 certificate for a fresh ECDSA P-256 key, and
    /// the key in PKCS #8.
    fn certificate() -> (Vec<u8>, Vec<u8>) {
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random)
                .unwrap();
        // ecdsa-with-SHA256, id-ecPublicKey, prime256v1 and commonName.
        let ecdsa_sha256 = sequence(&[&der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2])]);
        let ec_public_key = der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]);
        let p256 = der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]);
        let common_name = der(0x06, &[0x55, 4, 3]);
        let name = sequence(&[&der(
            0x31,
            &sequence(&[&common_name, &der(0x0c, b"ptlc test node")]),
        )]);
        let validity = sequence(&[&der(0x17, b"250101000000Z"), &der(0x17, b"491231235959Z")]);
        let point = [&[0][..], key.public_key().as_ref()].concat();
        let public_key = sequence(&[&sequence(&[&ec_public_key, &p256]), &der(0x03, &point)]);
        let version = der(0xa0, &der(0x02, &[2]));
        let serial = der(0x02, &[1]);
        let to_sign = sequence(&[
            &version,
            &serial,
            &ecdsa_sha256,
            &name,
            &validity,
            &name,
            &public_key,
        ]);
        let signature = key.sign(&random, &to_sign).unwrap();
        let signature = der(0x03, &[&[0][..], signature.as_ref()].concat());
        let certificate = sequence(&[&to_sign, &ecdsa_sha256, &signature]);
        (certificate, pkcs8.as_ref().to_vec())
    }

    /// Presents one certificate with whatever key it was given, even one
    /// that does not match.
    #[derive(Debug)]
    struct Fixed(Arc<CertifiedKey>);

    impl ResolvesServerCert for Fixed {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    /// Serve one request with `reply`, then end with a close_notify alert
    /// or, when `close_notify` is false, by dropping the connection. With
    /// `own_key` false, the server presents its certificate but signs the
    /// handshake with another key. Returns the port, the certificate's
    /// digest and the request the server read, or `None` when the
    /// handshake did not complete.
    fn serve(
        reply: &'static [u8],
        close_notify: bool,
        own_key: bool,
    ) -> (u16, [u8; 32], JoinHandle<Option<Vec<u8>>>) {
        let (certificate, key) = self::certificate();
        let digest = Sha256::digest(&certificate).into();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth();
        let certificates = vec![CertificateDer::from(certificate)];
        let config = if own_key {
            // This also checks that the certificate carries the key.
            builder
                .with_single_cert(certificates, PrivateKeyDer::Pkcs8(key.into()))
                .unwrap()
        } else {
            let other = provider
                .key_provider
                .load_private_key(PrivateKeyDer::Pkcs8(self::certificate().1.into()))
                .unwrap();
            builder.with_cert_resolver(Arc::new(Fixed(Arc::new(CertifiedKey::new(
                certificates,
                other,
            )))))
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, socket);
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            // The client posts the two bytes `{}`.
            while !request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .is_some_and(|end| request.len() >= end + 6)
            {
                let read = stream.read(&mut buffer).ok()?;
                if read == 0 {
                    return None;
                }
                request.extend_from_slice(&buffer[..read]);
            }
            stream.write_all(reply).unwrap();
            if close_notify {
                stream.conn.send_close_notify();
            }
            stream.flush().unwrap();
            Some(request)
        });
        (port, digest, server)
    }

    fn post(port: u16, pin: [u8; 32]) -> Result<Response, HttpError> {
        let endpoint = Endpoint::parse(&format!("https://127.0.0.1:{port}/rpc"))
            .unwrap()
            .pinned(pin)
            .unwrap();
        post_json(&endpoint, &[], b"{}", &Limits::default())
    }

    /// The server with the pinned certificate is used, and any other
    /// refused before a byte of the request is sent.
    #[test]
    fn https_trusts_only_the_pinned_certificate() {
        let (port, digest, server) = serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong",
            true,
            true,
        );
        assert_eq!(
            post(port, digest).unwrap(),
            Response {
                status: 200,
                body: b"pong".to_vec()
            }
        );
        let request = server.join().unwrap().unwrap();
        assert!(request.starts_with(b"POST /rpc HTTP/1.1\r\n"));
        assert!(request.ends_with(b"\r\n\r\n{}"));

        let (port, digest, server) = serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong",
            true,
            true,
        );
        let mut other = digest;
        other[0] ^= 1;
        assert!(matches!(post(port, other), Err(HttpError::Tls(_))));
        assert_eq!(server.join().unwrap(), None);
    }

    /// A server that presents the pinned certificate but does not hold its
    /// key fails the handshake signature check.
    #[test]
    fn https_refuses_the_pinned_certificate_without_its_key() {
        let (port, digest, server) = serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong",
            true,
            false,
        );
        assert!(matches!(post(port, digest), Err(HttpError::Tls(_))));
        assert_eq!(server.join().unwrap(), None);
    }

    /// A body framed by the end of the connection counts only when the
    /// server ends it with close_notify; a bare close may be a truncation.
    #[test]
    fn https_refuses_a_body_cut_short_without_close_notify() {
        let reply = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npong";
        let (port, digest, server) = serve(reply, true, true);
        assert_eq!(post(port, digest).unwrap().body, b"pong");
        server.join().unwrap().unwrap();

        let (port, digest, server) = serve(reply, false, true);
        assert!(matches!(
            post(port, digest),
            Err(HttpError::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        server.join().unwrap().unwrap();
    }

    /// A server that accepts the connection but never answers the
    /// handshake is cut off by the request's deadline.
    #[test]
    fn a_silent_server_cannot_hold_the_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let (_socket, _) = listener.accept().unwrap();
            let _ = wait.recv();
        });
        let endpoint = Endpoint::parse(&format!("https://127.0.0.1:{port}"))
            .unwrap()
            .pinned([1; 32])
            .unwrap();
        let limits = Limits {
            io_timeout: std::time::Duration::from_millis(200),
            request_timeout: std::time::Duration::from_millis(500),
            ..Limits::default()
        };
        let started = std::time::Instant::now();
        assert!(matches!(
            post_json(&endpoint, &[], b"{}", &limits),
            Err(HttpError::Io(_))
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        done.send(()).unwrap();
        server.join().unwrap();
    }

    /// A plain HTTP server cannot answer an https endpoint.
    #[test]
    fn https_does_not_fall_back_to_plain_http() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buffer = [0; 512];
            let _ = socket.read(&mut buffer);
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong");
        });
        assert!(matches!(post(port, [1; 32]), Err(HttpError::Tls(_))));
        server.join().unwrap();
    }
}
