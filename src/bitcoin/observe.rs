//! Read and verify a caller-selected regtest funding archive through loopback RPC.

use std::{
    io,
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};

use bitcoin::{
    BlockHash, Network, OutPoint, block::Header, blockdata::constants::genesis_block,
    consensus::deserialize, hashes::Hash as _, hex::FromHex,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};

use super::{
    Contract, funding_proof, funding_spends,
    refund_context::{self, Anchor, HeaderPolicy, Window},
    spend_capture,
};
use crate::{
    Hash,
    archive::PrivateDirectory,
    local_http::{BitcoinCoreCookie, post_json},
};

const MAX_DURATION: Duration = Duration::from_secs(90);
const STATUS_REPLY_BYTES: usize = 8192;
const ENVELOPE_BYTES: usize = 512;
const MAX_MANIFEST_BYTES: usize = 12 * 1024;
const MANIFEST_SCHEMA: &str = "ptlc-bitcoin-regtest-capture-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Source,
    Selection,
    Credentials,
    Timeout,
    Transfer,
    Reply,
    Network,
    UnexpectedTip,
    ChangedTip,
    Header,
    Funding,
    Window,
    Archive,
    Retention,
    MissingManifest,
    InvalidManifest,
    ManifestPin,
    RetainedObject,
}

pub struct Selection {
    pub endpoint: SocketAddr,
    pub operator_source: Hash,
    pub tip: Anchor,
    pub funding: Anchor,
}

pub struct StoredBlock {
    pub height: u32,
    pub hash: BlockHash,
    pub sha256: Hash,
}

/// Relative content-addressed files and the checked archive derived from them.
pub struct Observation {
    pub source_id: Hash,
    pub selection_id: Hash,
    pub manifest_sha256: Hash,
    pub window: Window,
    pub funding: funding_proof::Review,
    pub archive: funding_spends::Review,
    pub blocks: Vec<StoredBlock>,
    pub proof_sha256: Hash,
}

/// The caller's independently retained identifiers for one capture.
pub struct CapturePin {
    pub selection_id: Hash,
    pub manifest_sha256: Hash,
}

pub struct ReplayedCapture {
    pub observation: Observation,
    pub matched: funding_proof::MatchedOutput,
    pub headers: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    selection: Hash,
    headers: Hash,
    proof: Hash,
    archive: Hash,
    blocks: Vec<Hash>,
}

impl Manifest {
    fn bytes(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = serde_json::to_vec(self).map_err(|_| Error::InvalidManifest)?;
        let checksum = Sha256::digest(&bytes);
        bytes.extend_from_slice(&checksum);
        Ok(bytes)
    }

    fn read(
        directory: &PrivateDirectory,
        selection_id: Hash,
        coverage: usize,
    ) -> Result<(Self, Hash), Error> {
        let path = directory.digest_path(&selection_id, "bobs");
        let file = directory
            .open_read(&path)
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => Error::MissingManifest,
                _ => Error::InvalidManifest,
            })?;
        let bytes = directory
            .read_file(&path, &file, MAX_MANIFEST_BYTES)
            .map_err(|_| Error::InvalidManifest)?;
        let size = bytes.len().checked_sub(32).ok_or(Error::InvalidManifest)?;
        let manifest: Self =
            serde_json::from_slice(&bytes[..size]).map_err(|_| Error::InvalidManifest)?;
        if manifest.schema != MANIFEST_SCHEMA
            || manifest.selection != selection_id
            || manifest.blocks.len() != coverage
            || manifest.bytes()? != bytes
        {
            return Err(Error::InvalidManifest);
        }
        Ok((manifest, Sha256::digest(&bytes).into()))
    }
}

/// Verify the selected contract and complete funding-to-tip archive before retaining it.
/// The endpoint is an operator-selected loopback RPC gateway.
pub fn capture(
    curl: &Path,
    directory: &Path,
    selection: Selection,
    contract: &Contract,
    outpoint: OutPoint,
    raw_funding: &[u8],
) -> Result<Observation, Error> {
    capture_archive(
        curl,
        directory,
        selection,
        contract,
        outpoint,
        raw_funding,
        None,
    )
}

/// Use a private Bitcoin Core RPC cookie with an operator-selected loopback listener.
pub fn capture_with_cookie(
    curl: &Path,
    directory: &Path,
    selection: Selection,
    contract: &Contract,
    outpoint: OutPoint,
    raw_funding: &[u8],
    cookie_path: &Path,
) -> Result<Observation, Error> {
    capture_archive(
        curl,
        directory,
        selection,
        contract,
        outpoint,
        raw_funding,
        Some(cookie_path),
    )
}

fn capture_archive(
    curl: &Path,
    directory: &Path,
    selection: Selection,
    contract: &Contract,
    outpoint: OutPoint,
    raw_funding: &[u8],
    cookie_path: Option<&Path>,
) -> Result<Observation, Error> {
    if !curl.is_absolute() {
        return Err(Error::Source);
    }
    let source_id = source_identifier(&selection, cookie_path.is_some())?;
    let coverage = coverage(&selection)?;
    let original = funding_proof::match_output(contract, outpoint, raw_funding, None)
        .map_err(|_| Error::Funding)?;
    let selection_id = selection_identifier(&selection, source_id, &original.report());
    let directory = PrivateDirectory::open(directory).map_err(|_| Error::Retention)?;
    let cookie = cookie_path
        .map(BitcoinCoreCookie::read)
        .transpose()
        .map_err(|_| Error::Credentials)?;
    let mut client = Client {
        curl,
        endpoint: selection.endpoint,
        cookie,
        next_id: 1,
        start: Instant::now(),
    };
    if client.frontier()? != selection.tip {
        return Err(Error::UnexpectedTip);
    }

    // Walk exact parent hashes so later height-index reads cannot mix branches.
    let count = selection.tip.height as usize + 1;
    let mut headers = vec![0; count * refund_context::HEADER_BYTES];
    let mut hashes = vec![selection.tip.block_hash; count];
    let mut next = selection.tip.block_hash;
    for height in (0..count).rev() {
        let raw = client.hex_reply(
            "getblockheader",
            json!([next.to_string(), false]),
            refund_context::HEADER_BYTES,
        )?;
        let header: Header = deserialize(&raw).map_err(|_| Error::Header)?;
        if header.block_hash() != next {
            return Err(Error::Header);
        }
        hashes[height] = next;
        headers[height * refund_context::HEADER_BYTES..(height + 1) * refund_context::HEADER_BYTES]
            .copy_from_slice(&raw);
        next = header.prev_blockhash;
    }
    let genesis = Anchor {
        height: 0,
        block_hash: genesis_block(Network::Regtest).block_hash(),
    };
    if hashes[0] != genesis.block_hash
        || hashes[selection.funding.height as usize] != selection.funding.block_hash
    {
        return Err(Error::Selection);
    }
    let proof = client.hex_reply(
        "gettxoutproof",
        json!([
            [outpoint.txid.to_string()],
            selection.funding.block_hash.to_string()
        ]),
        funding_proof::MAX_PROOF_BYTES,
    )?;
    let (matched, window) = check_window(
        &selection,
        contract,
        outpoint,
        raw_funding,
        &headers,
        &proof,
    )?;

    let mut remaining = funding_spends::MAX_ARCHIVE_BYTES;
    let mut blocks = Vec::with_capacity(coverage);
    for hash in &hashes[selection.funding.height as usize..] {
        let raw = client.hex_reply(
            "getblock",
            json!([hash.to_string(), 0]),
            remaining.min(spend_capture::MAX_BLOCK_BYTES),
        )?;
        remaining -= raw.len();
        blocks.push(raw);
    }
    let (archive, stored) = check_blocks(&matched, &window, &headers, &blocks)?;
    if client.frontier()? != selection.tip {
        return Err(Error::ChangedTip);
    }

    let funding = matched.report();
    let proof_sha256 = Sha256::digest(&proof).into();
    retain(
        &directory,
        funding.transaction_sha256,
        raw_funding,
        funding_proof::MAX_TRANSACTION_BYTES,
    )?;
    retain(
        &directory,
        proof_sha256,
        &proof,
        funding_proof::MAX_PROOF_BYTES,
    )?;
    retain(
        &directory,
        window.header_bytes_sha256,
        &headers,
        refund_context::MAX_HEADER_WINDOW_BYTES,
    )?;
    for (block, raw) in stored.iter().zip(&blocks) {
        retain(
            &directory,
            block.sha256,
            raw,
            spend_capture::MAX_BLOCK_BYTES,
        )?;
    }
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        selection: selection_id,
        headers: window.header_bytes_sha256,
        proof: proof_sha256,
        archive: archive.archive_sha256,
        blocks: stored.iter().map(|block| block.sha256).collect(),
    };
    let bytes = manifest.bytes()?;
    let path = directory.digest_path(&selection_id, "bobs");
    directory
        .retain(&path, &bytes, MAX_MANIFEST_BYTES)
        .map_err(|_| Error::Retention)?;
    let manifest_sha256 = Sha256::digest(&bytes).into();
    Ok(Observation {
        source_id,
        selection_id,
        manifest_sha256,
        window,
        funding,
        archive,
        blocks: stored,
        proof_sha256,
    })
}

/// Recheck a complete retained capture using the original selection and funding bytes.
/// The authentication mode selects a source domain. Replay uses no transport or cookie.
pub fn replay(
    directory: &Path,
    selection: Selection,
    contract: &Contract,
    outpoint: OutPoint,
    raw_funding: &[u8],
    uses_cookie: bool,
) -> Result<Observation, Error> {
    Ok(replay_capture(
        directory,
        selection,
        contract,
        outpoint,
        raw_funding,
        uses_cookie,
        None,
    )?
    .observation)
}

/// Return the checked captures needed for a proof and its optional spend placements.
pub fn replay_capture(
    directory: &Path,
    selection: Selection,
    contract: &Contract,
    outpoint: OutPoint,
    raw_funding: &[u8],
    uses_cookie: bool,
    pin: Option<CapturePin>,
) -> Result<ReplayedCapture, Error> {
    let source_id = source_identifier(&selection, uses_cookie)?;
    let coverage = coverage(&selection)?;
    let original = funding_proof::match_output(contract, outpoint, raw_funding, None)
        .map_err(|_| Error::Funding)?;
    let selection_id = selection_identifier(&selection, source_id, &original.report());
    if pin
        .as_ref()
        .is_some_and(|pin| pin.selection_id != selection_id)
    {
        return Err(Error::ManifestPin);
    }
    let directory = PrivateDirectory::open(directory).map_err(|_| Error::Retention)?;
    let (manifest, manifest_sha256) = Manifest::read(&directory, selection_id, coverage)?;
    if pin.is_some_and(|pin| pin.manifest_sha256 != manifest_sha256) {
        return Err(Error::ManifestPin);
    }
    let transaction = load(
        &directory,
        original.report().transaction_sha256,
        funding_proof::MAX_TRANSACTION_BYTES,
    )?;
    let headers = load(
        &directory,
        manifest.headers,
        refund_context::MAX_HEADER_WINDOW_BYTES,
    )?;
    let proof = load(&directory, manifest.proof, funding_proof::MAX_PROOF_BYTES)?;
    let (matched, window) = check_window(
        &selection,
        contract,
        outpoint,
        &transaction,
        &headers,
        &proof,
    )?;
    let mut remaining = funding_spends::MAX_ARCHIVE_BYTES;
    let mut blocks = Vec::with_capacity(coverage);
    for digest in manifest.blocks {
        let raw = load(
            &directory,
            digest,
            remaining.min(spend_capture::MAX_BLOCK_BYTES),
        )?;
        remaining -= raw.len();
        blocks.push(raw);
    }
    let (archive, stored) = check_blocks(&matched, &window, &headers, &blocks)?;
    if manifest.archive != archive.archive_sha256 {
        return Err(Error::InvalidManifest);
    }
    Ok(ReplayedCapture {
        observation: Observation {
            source_id,
            selection_id,
            manifest_sha256,
            window,
            funding: matched.report(),
            archive,
            blocks: stored,
            proof_sha256: manifest.proof,
        },
        matched,
        headers,
    })
}

fn coverage(selection: &Selection) -> Result<usize, Error> {
    let max_height =
        (refund_context::MAX_HEADER_WINDOW_BYTES / refund_context::HEADER_BYTES - 1) as u32;
    let distance = selection
        .tip
        .height
        .checked_sub(selection.funding.height)
        .ok_or(Error::Selection)?;
    if selection.tip.height > max_height
        || selection.funding.height == 0
        || distance >= funding_spends::MAX_BLOCKS as u32
    {
        return Err(Error::Selection);
    }
    Ok(distance as usize + 1)
}

fn check_window(
    selection: &Selection,
    contract: &Contract,
    outpoint: OutPoint,
    raw: &[u8],
    headers: &[u8],
    proof: &[u8],
) -> Result<(funding_proof::MatchedOutput, Window), Error> {
    let matched = funding_proof::match_output(
        contract,
        outpoint,
        raw,
        Some(funding_proof::Proof {
            block_hash: selection.funding.block_hash,
            bytes: proof,
        }),
    )
    .map_err(|_| Error::Funding)?;
    let genesis = Anchor {
        height: 0,
        block_hash: genesis_block(Network::Regtest).block_hash(),
    };
    let window = refund_context::review_spends_with_policy(
        headers,
        genesis,
        selection.tip.block_hash,
        &matched,
        None,
        None,
        HeaderPolicy::BitcoinCoreRegtest,
    )
    .map_err(|_| Error::Window)?
    .window;
    if window.tip != selection.tip || window.funding_height != selection.funding.height {
        return Err(Error::Selection);
    }
    Ok((matched, window))
}

fn check_blocks(
    funding: &funding_proof::MatchedOutput,
    window: &Window,
    headers: &[u8],
    blocks: &[Vec<u8>],
) -> Result<(funding_spends::Review, Vec<StoredBlock>), Error> {
    let stored = blocks
        .iter()
        .enumerate()
        .map(|(index, raw)| {
            let height = window.funding_height + index as u32;
            let offset = height as usize * refund_context::HEADER_BYTES;
            let raw_header = headers
                .get(offset..offset + refund_context::HEADER_BYTES)
                .ok_or(Error::Header)?;
            let header: Header = deserialize(raw_header).map_err(|_| Error::Header)?;
            Ok(StoredBlock {
                height,
                hash: header.block_hash(),
                sha256: Sha256::digest(raw).into(),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let archive: Vec<_> = blocks
        .iter()
        .zip(&stored)
        .map(|(raw, block)| funding_spends::BlockPin {
            height: block.height,
            block: spend_capture::BlockCapture {
                hash: block.hash,
                capture: spend_capture::Capture {
                    bytes: raw,
                    sha256: block.sha256,
                },
            },
        })
        .collect();
    let checked =
        funding_spends::review(funding, window, headers, &archive).map_err(|_| Error::Archive)?;
    Ok((checked, stored))
}

fn load(directory: &PrivateDirectory, digest: Hash, limit: usize) -> Result<Vec<u8>, Error> {
    let path = directory.digest_path(&digest, "bitcoin");
    let file = directory
        .open_read(&path)
        .map_err(|_| Error::RetainedObject)?;
    let bytes = directory
        .read_file(&path, &file, limit)
        .map_err(|_| Error::RetainedObject)?;
    if <Hash>::from(Sha256::digest(&bytes)) != digest {
        return Err(Error::RetainedObject);
    }
    Ok(bytes)
}

fn retain(
    directory: &PrivateDirectory,
    digest: Hash,
    bytes: &[u8],
    limit: usize,
) -> Result<(), Error> {
    directory
        .retain(&directory.digest_path(&digest, "bitcoin"), bytes, limit)
        .map_err(|_| Error::Retention)
}

fn source_identifier(selection: &Selection, uses_cookie: bool) -> Result<Hash, Error> {
    if !selection.endpoint.ip().is_loopback()
        || selection.endpoint.port() == 0
        || selection.operator_source == [0; 32]
    {
        return Err(Error::Source);
    }
    let mut digest = Sha256::new();
    let domain: &[u8] = if uses_cookie {
        b"Zenon/PTLC/Bitcoin/regtest-cookie-source/v1\0"
    } else {
        b"Zenon/PTLC/Bitcoin/regtest-loopback-source/v1\0"
    };
    digest.update(domain);
    digest.update(selection.operator_source);
    digest.update(selection.endpoint.to_string().as_bytes());
    Ok(digest.finalize().into())
}

fn selection_identifier(
    selection: &Selection,
    source_id: Hash,
    funding: &funding_proof::Review,
) -> Hash {
    let mut digest = Sha256::new();
    digest.update(b"Zenon/PTLC/Bitcoin/regtest-capture-selection/v1\0");
    digest.update(source_id);
    for anchor in [selection.funding, selection.tip] {
        digest.update(anchor.height.to_be_bytes());
        digest.update(anchor.block_hash.to_byte_array());
    }
    digest.update(funding.outpoint.txid.to_byte_array());
    digest.update(funding.outpoint.vout.to_be_bytes());
    digest.update(funding.transaction_sha256);
    digest.update(funding.output_sha256);
    digest.finalize().into()
}

struct Client<'a> {
    curl: &'a Path,
    endpoint: SocketAddr,
    cookie: Option<BitcoinCoreCookie>,
    next_id: u64,
    start: Instant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply<'a> {
    jsonrpc: &'a str,
    id: u64,
    #[serde(borrow)]
    result: Option<&'a RawValue>,
    #[serde(borrow)]
    error: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct ChainInfo {
    chain: String,
    blocks: u32,
    bestblockhash: String,
}

impl Client<'_> {
    fn request<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
        limit: usize,
    ) -> Result<T, Error> {
        if self.start.elapsed() >= MAX_DURATION {
            return Err(Error::Timeout);
        }
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string();
        let raw = post_json(
            self.curl,
            self.endpoint,
            request.as_bytes(),
            limit,
            self.cookie.as_ref(),
        )
        .map_err(|_| Error::Transfer)?;
        if self.start.elapsed() >= MAX_DURATION {
            return Err(Error::Timeout);
        }
        let reply: Reply<'_> = serde_json::from_slice(&raw).map_err(|_| Error::Reply)?;
        if reply.jsonrpc != "2.0" || reply.id != id || reply.error.is_some() {
            return Err(Error::Reply);
        }
        serde_json::from_str(reply.result.ok_or(Error::Reply)?.get()).map_err(|_| Error::Reply)
    }

    fn frontier(&mut self) -> Result<Anchor, Error> {
        let info: ChainInfo = self.request("getblockchaininfo", json!([]), STATUS_REPLY_BYTES)?;
        if info.chain != "regtest" {
            return Err(Error::Network);
        }
        Ok(Anchor {
            height: info.blocks,
            block_hash: info.bestblockhash.parse().map_err(|_| Error::Reply)?,
        })
    }

    fn hex_reply(&mut self, method: &str, params: Value, limit: usize) -> Result<Vec<u8>, Error> {
        let value: String = self.request(method, params, limit * 2 + ENVELOPE_BYTES)?;
        if value.is_empty()
            || value.len() > limit * 2
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(Error::Reply);
        }
        Vec::from_hex(&value).map_err(|_| Error::Reply)
    }
}
