//! Read and verify a caller-selected regtest funding archive through loopback RPC.

use std::{net::SocketAddr, path::Path, time::{Duration, Instant}};

use bitcoin::{BlockHash, Network, OutPoint, block::Header, blockdata::constants::genesis_block,
    consensus::deserialize, hex::FromHex};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};

use crate::{Hash, archive::PrivateDirectory, local_http::{BitcoinCoreCookie, post_json}};
use super::{Contract, funding_proof, funding_spends, refund_context::{self, Anchor, HeaderPolicy, Window}, spend_capture};

const MAX_DURATION: Duration = Duration::from_secs(90);
const STATUS_REPLY_BYTES: usize = 8192;
const ENVELOPE_BYTES: usize = 512;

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
    pub window: Window,
    pub funding: funding_proof::Review,
    pub archive: funding_spends::Review,
    pub blocks: Vec<StoredBlock>,
    pub proof_sha256: Hash,
}

/// Verify the selected contract and complete funding-to-tip archive before retaining it.
/// The endpoint is an operator-selected loopback RPC gateway.
pub fn capture(
    curl: &Path, directory: &Path, selection: Selection, contract: &Contract,
    outpoint: OutPoint, raw_funding: &[u8],
) -> Result<Observation, Error> {
    capture_archive(curl, directory, selection, contract, outpoint, raw_funding, None)
}

/// Use a private Bitcoin Core RPC cookie with an operator-selected loopback listener.
pub fn capture_with_cookie(
    curl: &Path, directory: &Path, selection: Selection, contract: &Contract,
    outpoint: OutPoint, raw_funding: &[u8], cookie_path: &Path,
) -> Result<Observation, Error> {
    capture_archive(curl, directory, selection, contract, outpoint, raw_funding, Some(cookie_path))
}

fn capture_archive(
    curl: &Path, directory: &Path, selection: Selection, contract: &Contract,
    outpoint: OutPoint, raw_funding: &[u8], cookie_path: Option<&Path>,
) -> Result<Observation, Error> {
    let source_id = source_identifier(curl, &selection, cookie_path.is_some())?;
    let max_height = (refund_context::MAX_HEADER_WINDOW_BYTES / refund_context::HEADER_BYTES - 1) as u32;
    if selection.tip.height > max_height || selection.funding.height == 0 || selection.funding.height > selection.tip.height
        || selection.tip.height - selection.funding.height >= funding_spends::MAX_BLOCKS as u32
    {
        return Err(Error::Selection);
    }
    funding_proof::match_output(contract, outpoint, raw_funding, None).map_err(|_| Error::Funding)?;
    let directory = PrivateDirectory::open(directory).map_err(|_| Error::Retention)?;
    let cookie = cookie_path.map(BitcoinCoreCookie::read).transpose().map_err(|_| Error::Credentials)?;
    let mut client = Client { curl, endpoint: selection.endpoint, cookie, next_id: 1, start: Instant::now() };
    if client.frontier()? != selection.tip {
        return Err(Error::UnexpectedTip);
    }

    // Walk exact parent hashes so later height-index reads cannot mix branches.
    let count = selection.tip.height as usize + 1;
    let mut headers = vec![0; count * refund_context::HEADER_BYTES];
    let mut hashes = vec![selection.tip.block_hash; count];
    let mut next = selection.tip.block_hash;
    for height in (0..count).rev() {
        let raw = client.hex_reply("getblockheader", json!([next.to_string(), false]), refund_context::HEADER_BYTES)?;
        let header: Header = deserialize(&raw).map_err(|_| Error::Header)?;
        if header.block_hash() != next {
            return Err(Error::Header);
        }
        hashes[height] = next;
        headers[height * refund_context::HEADER_BYTES..(height + 1) * refund_context::HEADER_BYTES].copy_from_slice(&raw);
        next = header.prev_blockhash;
    }
    let genesis = Anchor { height: 0, block_hash: genesis_block(Network::Regtest).block_hash() };
    if hashes[0] != genesis.block_hash || hashes[selection.funding.height as usize] != selection.funding.block_hash {
        return Err(Error::Selection);
    }
    let proof = client.hex_reply("gettxoutproof",
        json!([[outpoint.txid.to_string()], selection.funding.block_hash.to_string()]), funding_proof::MAX_PROOF_BYTES)?;
    let matched = funding_proof::match_output(contract, outpoint, raw_funding,
        Some(funding_proof::Proof { block_hash: selection.funding.block_hash, bytes: &proof }))
        .map_err(|_| Error::Funding)?;
    let window = refund_context::review_spends_with_policy(
        &headers, genesis, selection.tip.block_hash, &matched, None, None, HeaderPolicy::BitcoinCoreRegtest,
    ).map_err(|_| Error::Window)?.window;

    let mut remaining = funding_spends::MAX_ARCHIVE_BYTES;
    let mut blocks = Vec::new();
    for hash in &hashes[selection.funding.height as usize..] {
        let raw = client.hex_reply("getblock", json!([hash.to_string(), 0]), remaining.min(spend_capture::MAX_BLOCK_BYTES))?;
        remaining -= raw.len();
        blocks.push((raw, *hash));
    }
    let stored: Vec<_> = blocks.iter().enumerate().map(|(index, (raw, hash))| StoredBlock {
        height: selection.funding.height + index as u32, hash: *hash, sha256: Sha256::digest(raw).into(),
    }).collect();
    let archive = blocks.iter().zip(&stored).map(|((raw, _), block)| funding_spends::BlockPin {
        height: block.height, block: spend_capture::BlockCapture {
            hash: block.hash, capture: spend_capture::Capture { bytes: raw, sha256: block.sha256 },
        },
    }).collect::<Vec<_>>();
    let archive = funding_spends::review(&matched, &window, &headers, &archive).map_err(|_| Error::Archive)?;
    if client.frontier()? != selection.tip {
        return Err(Error::ChangedTip);
    }

    let funding = matched.report();
    let proof_sha256 = Sha256::digest(&proof).into();
    retain(&directory, funding.transaction_sha256, raw_funding, funding_proof::MAX_TRANSACTION_BYTES)?;
    retain(&directory, proof_sha256, &proof, funding_proof::MAX_PROOF_BYTES)?;
    retain(&directory, window.header_bytes_sha256, &headers, refund_context::MAX_HEADER_WINDOW_BYTES)?;
    for (block, (raw, _)) in stored.iter().zip(&blocks) {
        retain(&directory, block.sha256, raw, spend_capture::MAX_BLOCK_BYTES)?;
    }
    Ok(Observation { source_id, window, funding, archive, blocks: stored, proof_sha256 })
}

fn retain(directory: &PrivateDirectory, digest: Hash, bytes: &[u8], limit: usize) -> Result<(), Error> {
    directory.retain(&directory.digest_path(&digest, "bitcoin"), bytes, limit).map_err(|_| Error::Retention)
}

fn source_identifier(curl: &Path, selection: &Selection, uses_cookie: bool) -> Result<Hash, Error> {
    if !curl.is_absolute() || !selection.endpoint.ip().is_loopback() || selection.endpoint.port() == 0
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
    fn request<T: DeserializeOwned>(&mut self, method: &str, params: Value, limit: usize) -> Result<T, Error> {
        if self.start.elapsed() >= MAX_DURATION {
            return Err(Error::Timeout);
        }
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string();
        let raw = post_json(self.curl, self.endpoint, request.as_bytes(), limit, self.cookie.as_ref())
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
        Ok(Anchor { height: info.blocks, block_hash: info.bestblockhash.parse().map_err(|_| Error::Reply)? })
    }

    fn hex_reply(&mut self, method: &str, params: Value, limit: usize) -> Result<Vec<u8>, Error> {
        let value: String = self.request(method, params, limit * 2 + ENVELOPE_BYTES)?;
        if value.is_empty() || value.len() > limit * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) {
            return Err(Error::Reply);
        }
        Vec::from_hex(&value).map_err(|_| Error::Reply)
    }
}
