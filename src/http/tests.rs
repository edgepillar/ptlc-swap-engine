use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
};

use super::*;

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

#[test]
fn endpoints_accept_only_plain_http_authorities() {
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
    for url in [
        "https://127.0.0.1:35997",
        "http://user:pass@127.0.0.1:1",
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
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd",
        b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nbroken header\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n0\r\n\r\n",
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
