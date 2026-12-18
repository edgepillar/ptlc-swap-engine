//! Live check of the `tls` feature: the NoM and Bitcoin clients reach the
//! devnet and regtest nodes through a local TLS 1.3 front whose certificate
//! they pin, and get the same answers as over plain HTTP.
//!
//! Built only with `--features tls`, and ignored by default. With a devnet
//! and `bitcoind -regtest` that has a wallet named `alice` (see
//! `devnet_bitcoin.rs`), run:
//!
//! ```text
//! PTLC_DEVNET_RPC=http://127.0.0.1:35997 \
//! PTLC_BITCOIN_RPC=http://127.0.0.1:18443 PTLC_BITCOIN_COOKIE=<path to .cookie> \
//! cargo test --features tls --test devnet_tls -- --ignored --nocapture
//! ```
#![cfg(feature = "tls")]

use std::{
    env,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::Arc,
    thread,
    time::Duration,
};

use ptlc_swap_engine::{
    btc::{BitcoinClient, BitcoinRpcError},
    http::{HttpError, Limits},
    nom::client::{NomClient, NomError},
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use sha2::{Digest, Sha256};

fn variable(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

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

/// A self-signed X.509 v3 certificate for a fresh ECDSA P-256 key, and the
/// key in PKCS #8. The same construction as the unit tests in `src/http`.
fn certificate() -> (Vec<u8>, Vec<u8>) {
    let random = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random).unwrap();
    // ecdsa-with-SHA256, id-ecPublicKey, prime256v1 and commonName.
    let ecdsa_sha256 = sequence(&[&der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2])]);
    let ec_public_key = der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]);
    let p256 = der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]);
    let common_name = der(0x06, &[0x55, 4, 3]);
    let name = sequence(&[&der(
        0x31,
        &sequence(&[&common_name, &der(0x0c, b"ptlc devnet front")]),
    )]);
    let validity = sequence(&[&der(0x17, b"250101000000Z"), &der(0x17, b"491231235959Z")]);
    let point = [&[0][..], key.public_key().as_ref()].concat();
    let public_key = sequence(&[&sequence(&[&ec_public_key, &p256]), &der(0x03, &point)]);
    let to_sign = sequence(&[
        &der(0xa0, &der(0x02, &[2])),
        &der(0x02, &[1]),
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

/// A TLS 1.3 front for the plain HTTP node at `url`, with a throwaway
/// certificate. Returns the front's `https://` URL and the certificate's
/// digest. Each connection carries one request, as the engine's client
/// sends them: the front reads it, passes it on with its
/// `Connection: close`, and returns the node's whole answer, ended with
/// close_notify.
fn front(url: &str) -> (String, [u8; 32]) {
    let upstream = url
        .strip_prefix("http://")
        .and_then(|rest| rest.split('/').next())
        .expect("an http:// node URL")
        .to_owned();
    let (certificate, key) = certificate();
    let digest = Sha256::digest(&certificate).into();
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(certificate)],
                PrivateKeyDer::Pkcs8(key.into()),
            )
            .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let config = config.clone();
            let upstream = upstream.clone();
            // A refused handshake ends the relay with an error, as it should.
            thread::spawn(move || relay(socket, config, &upstream));
        }
    });
    (format!("https://127.0.0.1:{port}"), digest)
}

fn relay(socket: TcpStream, config: Arc<ServerConfig>, upstream: &str) -> io::Result<()> {
    let connection = ServerConnection::new(config).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(connection, socket);
    let mut request = Vec::new();
    let mut buffer = [0; 8192];
    let mut length = None;
    while length.is_none_or(|length| request.len() < length) {
        let read = tls.read(&mut buffer)?;
        if read == 0 {
            return Ok(());
        }
        request.extend_from_slice(&buffer[..read]);
        if length.is_none()
            && let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n")
        {
            let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
            let body = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |value| value.trim().parse().unwrap());
            length = Some(end + 4 + body);
        }
    }
    let mut node = TcpStream::connect(upstream)?;
    node.set_read_timeout(Some(Duration::from_secs(60)))?;
    node.write_all(&request)?;
    let mut answer = Vec::new();
    node.read_to_end(&mut answer)?;
    tls.write_all(&answer)?;
    tls.conn.send_close_notify();
    tls.flush()
}

#[test]
#[ignore = "needs a go-zenon devnet"]
fn nom_answers_the_same_over_pinned_tls() {
    let url = variable("PTLC_DEVNET_RPC");
    let plain = NomClient::new(&url, Limits::default()).unwrap();
    let (front, pin) = front(&url);
    let pinned = NomClient::new(&front, Limits::default())
        .unwrap()
        .with_pin(pin)
        .unwrap();
    assert_eq!(
        pinned.genesis_hash().unwrap(),
        plain.genesis_hash().unwrap()
    );
    let before = plain.frontier_momentum().unwrap();
    let frontier = pinned.frontier_momentum().unwrap();
    assert_ne!(frontier.chain_id, 1, "refusing a mainnet chain identifier");
    assert_eq!(frontier.chain_id, before.chain_id);
    assert!(frontier.height >= before.height);
    println!("frontier momentum {} over TLS", frontier.height);

    let mut other = pin;
    other[0] ^= 1;
    let refused = NomClient::new(&front, Limits::default())
        .unwrap()
        .with_pin(other)
        .unwrap()
        .frontier_momentum();
    assert!(matches!(refused, Err(NomError::Http(HttpError::Tls(_)))));
}

#[test]
#[ignore = "needs bitcoind on regtest"]
fn bitcoin_answers_the_same_over_pinned_tls() {
    let url = variable("PTLC_BITCOIN_RPC");
    let cookie = PathBuf::from(variable("PTLC_BITCOIN_COOKIE"));
    let plain = BitcoinClient::new(&url, &cookie, Some("alice")).unwrap();
    let (front, pin) = front(&url);
    let pinned = BitcoinClient::new(&front, &cookie, Some("alice"))
        .unwrap()
        .with_pin(pin)
        .unwrap();
    assert_eq!(pinned.chain_info().unwrap().chain, "regtest");
    assert_eq!(
        pinned.genesis_hash().unwrap(),
        plain.genesis_hash().unwrap()
    );
    // A whole block, the largest answer the engine reads, arrives intact.
    let best = pinned.best_block_hash().unwrap();
    assert_eq!(pinned.block(&best).unwrap(), plain.block(&best).unwrap());
    // Wallet calls go through the same pin.
    assert!(pinned.change_address().unwrap().starts_with("bcrt1p"));
    println!("block {best} and a wallet call over TLS");

    let mut other = pin;
    other[0] ^= 1;
    let refused = BitcoinClient::new(&front, &cookie, Some("alice"))
        .unwrap()
        .with_pin(other)
        .unwrap()
        .best_block_hash();
    assert!(matches!(
        refused,
        Err(BitcoinRpcError::Http(HttpError::Tls(_)))
    ));
}
