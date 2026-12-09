use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::unix::fs::OpenOptionsExt,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde_json::json;

use super::*;
use crate::{
    account_rpc,
    archive::ExchangeArchive,
    local_http::LoopbackHttpSource,
    scan::{MAX_REPLY_BYTES, ObservationSource, Outcome, Receipt, Window, scan_attempts},
};

const REQUEST_ID: u64 = 42;

pub(crate) fn selected_curl() -> PathBuf {
    if let Some(path) = env::var_os("PTLC_TEST_CURL") {
        return PathBuf::from(path);
    }
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join("curl"))
        .find(|path| path.is_absolute() && path.is_file())
        .expect("select a trusted absolute curl path")
}

fn exact_request() -> Value {
    let block: Value = serde_json::from_slice(SHORT_RPC).unwrap();
    json!({"jsonrpc":"2.0", "id":REQUEST_ID, "method":"ledger.getAccountBlockByHash", "params":[block["hash"]]})
}

fn exact_reply() -> Vec<u8> {
    let block = std::str::from_utf8(SHORT_RPC).unwrap().trim();
    format!(r#"{{"jsonrpc":"2.0","id":{REQUEST_ID},"result":{block}}}"#).into_bytes()
}

pub(crate) fn normal_http(status: &str, extra_header: &str, body: &[u8]) -> Vec<u8> {
    let mut output = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra_header}\r\n",
        body.len()
    )
    .into_bytes();
    output.extend(body);
    output
}

pub(crate) fn scripted_exchanges(
    script: Vec<(Value, Vec<u8>)>,
) -> (SocketAddr, JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let endpoint = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        script
            .into_iter()
            .map(|(expected, response)| {
                let deadline = Instant::now() + Duration::from_secs(6);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            assert!(peer.ip().is_loopback());
                            break stream;
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "expected a local request");
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("local listener failed: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line, "POST / HTTP/1.1\r\n");
                let mut length = None;
                loop {
                    line.clear();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((key, value)) = line.split_once(':') {
                        if key.eq_ignore_ascii_case("content-length") {
                            length = Some(value.trim().parse::<usize>().unwrap());
                        }
                    }
                }
                let mut request = vec![0; length.unwrap()];
                std::io::Read::read_exact(&mut reader, &mut request).unwrap();
                drop(reader);
                assert_eq!(serde_json::from_slice::<Value>(&request).unwrap(), expected);
                let _ = stream.write_all(&response);
                request
            })
            .collect()
    });
    (endpoint, server)
}

fn scripted_server(response: Vec<u8>) -> (SocketAddr, JoinHandle<Vec<Vec<u8>>>) {
    scripted_exchanges(vec![(exact_request(), response)])
}

fn archive_receipt(source: Hash, request: &[u8], reply: &[u8], block_hash: Hash) -> Receipt {
    let block = std::str::from_utf8(SHORT_RPC).unwrap().trim();
    Receipt {
        source_id: source,
        request_digest: Sha256::digest(request).into(),
        reply_digest: Sha256::digest(reply).into(),
        capture_digest: Sha256::digest(block).into(),
        block_hash,
    }
}

#[test]
fn loopback_http_scan_retains_exact_exchange_before_recovery() {
    let fixtures = fixtures();
    let archive_path = directory();
    let journal_path = directory();
    let terms = PreparedTerms::new(&fixtures.terms).unwrap();
    let reply = exact_reply();
    let (endpoint, server) = scripted_server(normal_http(
        "200 OK",
        "Content-Type: application/json\r\n",
        &reply,
    ));
    let archive = ExchangeArchive::open(&archive_path).unwrap();
    let mut source =
        LoopbackHttpSource::new(&selected_curl(), endpoint, [12; 32], archive).unwrap();
    let id = source.source_id();
    let hashes = [fixtures.short.block_hash];
    let mut journal = RecoveryJournal::create(&journal_path, &terms).unwrap();
    let result = scan_attempts(
        &mut journal,
        &mut source,
        Window {
            source_id: id,
            first_request_id: REQUEST_ID,
            known_hashes: &hashes,
            sender: fixtures.terms.short.recipient,
            first_account_height: 2,
        },
    )
    .unwrap();
    let Outcome::Recovered { signature, receipt } = result else {
        panic!("missing recovered completion");
    };
    assert_eq!(signature, fixtures.completion);
    let request = server.join().unwrap().pop().unwrap();
    assert_eq!(receipt, archive_receipt(id, &request, &reply, hashes[0]));
    drop(journal);
    drop(source);

    let journal = RecoveryJournal::open(&journal_path, &terms).unwrap();
    assert_eq!(
        journal.short_receipt_digest().unwrap(),
        Some(receipt.digest())
    );
    let archive = ExchangeArchive::open(&archive_path).unwrap();
    let stored = archive
        .load(&journal.short_receipt_digest().unwrap().unwrap())
        .unwrap();
    assert_eq!(stored.receipt, receipt);
    assert_eq!(stored.request, request);
    assert_eq!(stored.reply, reply);
    archive.retain(&receipt, &request, &reply).unwrap();
    assert_eq!(fs::read_dir(&archive_path).unwrap().count(), 1);
}

#[test]
fn loopback_account_lookup_replays_the_exact_request_and_reply() {
    let archive_path = directory();
    let reply = exact_reply();
    let (endpoint, server) = scripted_server(normal_http(
        "200 OK",
        "Content-Type: application/json\r\n",
        &reply,
    ));
    let archive = ExchangeArchive::open(&archive_path).unwrap();
    let mut source =
        LoopbackHttpSource::new(&selected_curl(), endpoint, [12; 32], archive).unwrap();
    let source_id = source.source_id();
    let block_hash = fixed_hex(&exact_request()["params"][0]);
    let capture = account_rpc::fetch(
        &mut source,
        account_rpc::Selection {
            source_id,
            request_id: REQUEST_ID,
            block_hash,
        },
    )
    .unwrap()
    .unwrap();
    let request = server.join().unwrap().pop().unwrap();
    drop(source);
    let archive = ExchangeArchive::open(&archive_path).unwrap();
    let retained = archive.load(&capture.receipt.digest()).unwrap();
    assert_eq!((retained.request, retained.reply), (request, reply));
    let replay = account_rpc::load(&archive, source_id, &capture.receipt.digest()).unwrap();
    assert_eq!(replay.body, capture.body);
    assert_eq!(replay.receipt, capture.receipt);
}

#[test]
fn caps_chunked_http_replies_before_return() {
    let bytes = vec![b'a'; 4096];
    let mut response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1000\r\n"
            .to_vec();
    response.extend(&bytes);
    response.extend(b"\r\n0\r\n\r\n");
    let (endpoint, server) = scripted_server(response);
    let archive = ExchangeArchive::open(&directory()).unwrap();
    let mut source =
        LoopbackHttpSource::new(&selected_curl(), endpoint, [12; 32], archive).unwrap();
    assert_eq!(
        source
            .read(&serde_json::to_vec(&exact_request()).unwrap(), 128)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    server.join().unwrap();
}

#[test]
fn refuses_http_redirects_and_failed_statuses() {
    let request = serde_json::to_vec(&exact_request()).unwrap();
    for (status, extra) in [
        ("302 Found", "Location: /different\r\n"),
        ("503 Unavailable", ""),
    ] {
        let (endpoint, server) = scripted_server(normal_http(status, extra, &exact_reply()));
        let archive = ExchangeArchive::open(&directory()).unwrap();
        let mut source =
            LoopbackHttpSource::new(&selected_curl(), endpoint, [12; 32], archive).unwrap();
        assert_eq!(
            source.read(&request, MAX_REPLY_BYTES).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        server.join().unwrap();
    }
}

#[test]
fn refuses_non_loopback_and_mutating_methods_before_transport() {
    let archive = ExchangeArchive::open(&directory()).unwrap();
    assert!(
        matches!(LoopbackHttpSource::new(&selected_curl(), (Ipv4Addr::UNSPECIFIED, 1).into(), [12; 32], archive),
        Err(error) if error.kind()==io::ErrorKind::InvalidInput)
    );
    let archive = ExchangeArchive::open(&directory()).unwrap();
    let mut source = LoopbackHttpSource::new(
        &selected_curl(),
        (Ipv4Addr::LOCALHOST, 1).into(),
        [12; 32],
        archive,
    )
    .unwrap();
    let mut mutate = exact_request();
    mutate["method"] = Value::from("ledger.publishRawTransaction");
    assert_eq!(
        source
            .read(&serde_json::to_vec(&mutate).unwrap(), MAX_REPLY_BYTES)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn preserves_incomplete_archives_and_refuses_wrong_capture_binding() {
    let fixtures = fixtures();
    let path = directory();
    let archive = ExchangeArchive::open(&path).unwrap();
    let request = serde_json::to_vec(&exact_request()).unwrap();
    let reply = exact_reply();
    let receipt = archive_receipt([12; 32], &request, &reply, fixtures.short.block_hash);
    let mut wrong_capture = receipt;
    wrong_capture.capture_digest[0] ^= 1;
    assert_eq!(
        archive
            .retain(&wrong_capture, &request, &reply)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read_dir(&path).unwrap().count(), 0);

    let name: String = receipt
        .digest()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let partial = path.join(name + ".nrpc");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)
        .unwrap();
    file.write_all(b"interrupted exchange").unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(
        matches!(archive.load(&receipt.digest()), Err(error) if error.kind()==io::ErrorKind::InvalidData)
    );
    assert_eq!(
        archive
            .retain(&receipt, &request, &reply)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read(partial).unwrap(), b"interrupted exchange");
}
