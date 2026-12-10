//! Match a retained NoM PTLC entry reply against the selected long terms.

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{Hash, PreparedTerms, rpc, scan};

use super::{AssetOpening, BIP340_POINT_TYPE, Opening};

pub mod state;

pub const MAX_BYTES: usize = 4096;

pub struct Capture<'a> {
    pub request: &'a [u8],
    pub request_sha256: Hash,
    pub reply: &'a [u8],
    pub reply_sha256: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    MatchedTerms,
    Unobserved,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Size,
    Digest,
    Request,
    Reply,
    Agreement,
    TermsMismatch,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    jsonrpc: String,
    id: u64,
    method: String,
    params: [String; 1],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Entry {
    id: String,
    time_locked: String,
    token_standard: String,
    amount: String,
    expiration_time: u64,
    point_type: u8,
    point_lock: String,
    destination: String,
}

/// Check a retained RC3 `embedded.ptlc.getById` exchange and its exact byte pins.
///
/// The match covers the reply's public terms. Source authentication and
/// state binding require evidence outside this exchange.
pub fn match_long(
    capture: Capture<'_>,
    terms: &PreparedTerms,
    funding: &Opening,
    assets: &AssetOpening,
) -> Result<Observation, Error> {
    if [capture.request, capture.reply]
        .iter()
        .any(|data| data.is_empty() || data.len() > MAX_BYTES)
    {
        return Err(Error::Size);
    }
    if Hash::from(Sha256::digest(capture.request)) != capture.request_sha256
        || Hash::from(Sha256::digest(capture.reply)) != capture.reply_sha256
    {
        return Err(Error::Digest);
    }
    if !funding.is_bound_to(terms, assets) {
        return Err(Error::Agreement);
    }
    let leg = &terms.long;
    let request: Request = rpc::decode_object(capture.request).map_err(|_| Error::Request)?;
    if request.jsonrpc != "2.0"
        || request.id == 0
        || request.method != "embedded.ptlc.getById"
        || rpc::as_hex::<32>(&request.params[0]).map_err(|_| Error::Request)? != leg.entry_id
    {
        return Err(Error::Request);
    }
    let body = scan::checked_result(capture.reply, request.id).map_err(|_| Error::Reply)?;
    if body.get() == "null" {
        return Ok(Observation::Unobserved);
    }
    let entry: Entry = rpc::decode_object(body.get().as_bytes()).map_err(|_| Error::Reply)?;
    let decode = |_| Error::Reply;
    if rpc::as_hex::<32>(&entry.id).map_err(decode)? != leg.entry_id
        || rpc::as_bech32::<20>(&entry.time_locked, "z").map_err(decode)? != funding.long.funder
        || rpc::as_bech32::<10>(&entry.token_standard, "zts").map_err(decode)? != assets.long.token
        || rpc::as_amount(&entry.amount).map_err(decode)? != assets.long.amount
        || entry.expiration_time != funding.long.expires_at
        || entry.point_type != BIP340_POINT_TYPE
        || rpc::fixed64::<32>(&entry.point_lock).map_err(decode)? != leg.point_lock
        || rpc::as_bech32::<20>(&entry.destination, "z").map_err(decode)? != leg.recipient
    {
        return Err(Error::TermsMismatch);
    }
    Ok(Observation::MatchedTerms)
}
