//! Loopback-only HTTP transport for bounded, allowlisted ledger reads.

use std::{
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

use sha2::{Digest, Sha256};

use crate::{Hash, archive::ExchangeArchive, scan::{MAX_REPLY_BYTES, ObservationSource, Receipt, validate_read}};

const STATUS_BYTES: usize = 4;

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
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid local RPC configuration"));
        }
        let id = Self::source_identifier(endpoint, operator_source)?;
        Ok(Self { curl: curl.to_owned(), endpoint, id, archive })
    }

    /// Compute the history source pin without opening a connection.
    pub fn source_identifier(endpoint: SocketAddr, operator_source: Hash) -> io::Result<Hash> {
        if !endpoint.ip().is_loopback() || endpoint.port() == 0 || operator_source == [0; 32] {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid local RPC configuration"));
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
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid RPC response byte limit"));
        }
        post_json(&self.curl, self.endpoint, request, reply_limit)
    }

    fn retain_match(&mut self, receipt: &Receipt, request: &[u8], reply: &[u8]) -> io::Result<()> {
        if receipt.source_id != self.id {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "RPC receipt has a different source identifier"));
        }
        self.archive.retain(receipt, request, reply)
    }
}

pub(crate) fn post_json(curl: &Path, endpoint: SocketAddr, request: &[u8], reply_limit: usize) -> io::Result<Vec<u8>> {
    let limit = reply_limit + STATUS_BYTES;
    let url = format!("http://{}/", endpoint);
    let mut child = Command::new(curl)
        .env_clear()
        .args([
            "--disable", "--silent", "--fail", "--globoff", "--http1.1", "--proto", "=http",
            "--noproxy", "*", "--connect-timeout", "2", "--max-time", "5",
            "--header", "Content-Type: application/json", "--header", "Accept: application/json",
            "--header", "Connection: close", "--data-binary", "@-", "--write-out", "\n%{http_code}",
        ])
        .arg("--max-filesize").arg(reply_limit.to_string())
        .arg("--url").arg(url)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn()?;
    let transfer = (|| -> io::Result<Vec<u8>> {
        let mut stdin = child.stdin.take().ok_or_else(|| io::Error::other("RPC request pipe is missing"))?;
        stdin.write_all(request)?;
        drop(stdin);
        let stdout = child.stdout.take().ok_or_else(|| io::Error::other("RPC reply pipe is missing"))?;
        let mut bytes = Vec::new();
        stdout.take((limit + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "RPC reply exceeds the byte limit"));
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
    if !child.wait()?.success() || !bytes.ends_with(b"\n200") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "local RPC transfer did not return HTTP 200"));
    }
    bytes.truncate(bytes.len() - STATUS_BYTES);
    Ok(bytes)
}
