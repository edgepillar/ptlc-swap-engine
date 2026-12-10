//! Loopback-only HTTP transport for bounded, allowlisted ledger reads.

use std::{
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
};

use sha2::{Digest, Sha256};

use crate::{
    Hash,
    archive::{ExchangeArchive, PrivateDirectory},
    scan::{MAX_REPLY_BYTES, ObservationSource, Receipt, validate_read},
};

const STATUS_BYTES: usize = 4;
const CURL_PARTIAL_TRANSFER: i32 = 18;
const COOKIE_USER: &[u8] = b"__cookie__:";
const COOKIE_SIZE: usize = COOKIE_USER.len() + 64;

pub(crate) struct BitcoinCoreCookie(Vec<u8>);

impl BitcoinCoreCookie {
    pub(crate) fn read(path: &Path) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid Bitcoin RPC cookie");
        if !path.is_absolute()
            || path
                .components()
                .any(|component| component == Component::ParentDir)
        {
            return Err(invalid());
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(invalid)?;
        let directory = PrivateDirectory::open(path.parent().ok_or_else(invalid)?)?;
        let path = directory.path(name);
        let file = directory.open_read(&path)?;
        let mut bytes = directory.read_file(&path, &file, COOKIE_SIZE + 2)?;
        let line = bytes
            .strip_suffix(b"\r\n")
            .or_else(|| bytes.strip_suffix(b"\n"))
            .unwrap_or(&bytes);
        let password = line.strip_prefix(COOKIE_USER).ok_or_else(invalid)?;
        if password.len() != 64
            || !password
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(invalid());
        }
        bytes.truncate(COOKIE_SIZE);
        Ok(Self(bytes))
    }
}

/// Client for an operator-controlled local node or local RPC gateway.
/// Loopback limits routing. The operator controls the listener's identity.
pub struct LoopbackHttpSource {
    curl: PathBuf,
    endpoint: SocketAddr,
    id: Hash,
    archive: ExchangeArchive,
}

impl LoopbackHttpSource {
    /// Bind the local endpoint to the operator's selected source identifier.
    pub fn new(
        curl: &Path,
        endpoint: SocketAddr,
        operator_source: Hash,
        archive: ExchangeArchive,
    ) -> io::Result<Self> {
        if !curl.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid local RPC configuration",
            ));
        }
        let id = Self::source_identifier(endpoint, operator_source)?;
        Ok(Self {
            curl: curl.to_owned(),
            endpoint,
            id,
            archive,
        })
    }

    /// Compute the history source pin without opening a connection.
    pub fn source_identifier(endpoint: SocketAddr, operator_source: Hash) -> io::Result<Hash> {
        if !endpoint.ip().is_loopback() || endpoint.port() == 0 || operator_source == [0; 32] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid local RPC configuration",
            ));
        }
        let mut hash = Sha256::new();
        hash.update(b"Zenon/PTLC/NoM/loopback-source/v1\0");
        hash.update(operator_source);
        hash.update(endpoint.to_string().as_bytes());
        Ok(hash.finalize().into())
    }
}

fn stop_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

impl ObservationSource for LoopbackHttpSource {
    fn source_id(&self) -> Hash {
        self.id
    }

    fn read(&mut self, request: &[u8], reply_limit: usize) -> io::Result<Vec<u8>> {
        validate_read(request)?;
        if reply_limit == 0 || reply_limit > MAX_REPLY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid RPC response byte limit",
            ));
        }
        post_json(&self.curl, self.endpoint, request, reply_limit, None)
    }

    fn retain_match(&mut self, receipt: &Receipt, request: &[u8], reply: &[u8]) -> io::Result<()> {
        if receipt.source_id != self.id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RPC receipt has a different source identifier",
            ));
        }
        self.archive.retain(receipt, request, reply)
    }
}

pub(crate) fn post_json(
    curl: &Path,
    endpoint: SocketAddr,
    request: &[u8],
    reply_limit: usize,
    cookie: Option<&BitcoinCoreCookie>,
) -> io::Result<Vec<u8>> {
    if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid local RPC configuration",
        ));
    }
    let cookie_request = cookie
        .map(|cookie| {
            if !request.starts_with(b"{") || !request.iter().all(|byte| matches!(byte, b' '..=b'~'))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid cookie RPC request",
                ));
            }
            let body = std::str::from_utf8(request).map_err(io::Error::other)?;
            Ok((
                cookie,
                serde_json::to_string(body).map_err(io::Error::other)?,
            ))
        })
        .transpose()?;
    let limit = reply_limit + STATUS_BYTES;
    let url = format!("http://{}/", endpoint);
    let mut command = Command::new(curl);
    command
        .env_clear()
        .args([
            "--disable",
            "--silent",
            "--fail",
            "--globoff",
            "--http1.1",
            "--proto",
            "=http",
            "--noproxy",
            "*",
            "--connect-timeout",
            "2",
            "--max-time",
            "5",
            "--header",
            "Content-Type: application/json",
            "--header",
            "Accept: application/json",
            "--header",
            "Connection: close",
            "--write-out",
            "\n%{http_code}",
        ])
        .arg("--max-filesize")
        .arg(reply_limit.to_string())
        .arg("--url")
        .arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if cookie_request.is_some() {
        command.args(["--basic", "--config", "-"]);
    } else {
        command.args(["--data-binary", "@-"]);
    }
    let mut child = command.spawn()?;
    let transfer = (|| -> io::Result<Vec<u8>> {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("RPC request pipe is missing"))?;
        if let Some((cookie, body)) = &cookie_request {
            // The validated cookie and quoted request are passed only through this pipe.
            stdin.write_all(b"user = \"")?;
            stdin.write_all(&cookie.0)?;
            stdin.write_all(b"\"\ndata-binary = ")?;
            stdin.write_all(body.as_bytes())?;
            stdin.write_all(b"\n")?;
        } else {
            stdin.write_all(request)?;
        }
        drop(stdin);
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("RPC reply pipe is missing"))?;
        let mut bytes = Vec::new();
        stdout.take((limit + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RPC reply exceeds the byte limit",
            ));
        }
        Ok(bytes)
    })();
    let mut bytes = match transfer {
        Ok(bytes) => bytes,
        Err(error) => {
            stop_child(&mut child);
            return Err(error);
        }
    };
    let status = child.wait()?;
    if status.code() == Some(CURL_PARTIAL_TRANSFER) {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "local RPC reply was incomplete",
        ));
    }
    if !status.success() || !bytes.ends_with(b"\n200") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "local RPC transfer did not return HTTP 200",
        ));
    }
    bytes.truncate(bytes.len() - STATUS_BYTES);
    Ok(bytes)
}
