//! Check bounded signed momentum views without changing the recovery journal.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use sha3::{Digest, Sha3_256};

use crate::{Error as JournalError, Hash, RecoveryJournal, ShortEvidence, rpc, scan::{MAX_REPLY_BYTES, ObservationSource, ScanError, checked_result}};

const MAX_WINDOW: u64 = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MomentumId {
    pub height: u64,
    pub hash: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountHeader {
    pub address: [u8; 20],
    pub height: u64,
    pub hash: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Leg {
    Short,
    Long,
}

/// The operator selects a trusted common anchor and observed source.
#[derive(Clone, Copy)]
pub struct Selection {
    pub source_id: Hash,
    pub chain_id: u64,
    pub anchor: MomentumId,
    pub first_request_id: u64,
}

/// Exact reply bodies in the order required by the selected view.
pub struct Transcript {
    pub frontier_before: Vec<u8>,
    pub momentums: Option<Vec<u8>>,
    pub frontier_after: Vec<u8>,
}

#[derive(Debug)]
pub enum Error {
    Selection,
    SourceMismatch,
    Rpc(ScanError),
    Encoding,
    UnavailableWindow,
    ChangedFrontier,
    MomentumHash,
    MomentumSignature,
    Parent,
    DifferentAnchor,
    AmbiguousMembership,
    MissingSend,
    Journal(JournalError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Relation {
    Same,
    Extension,
    ShorterPrefix,
    Fork,
}

#[derive(Debug, Eq, PartialEq)]
pub struct SendChange {
    pub relation: Relation,
    pub before: Option<MomentumId>,
    pub after: Option<MomentumId>,
}

#[derive(Deserialize)]
struct WireHeader {
    address: String,
    height: u64,
    hash: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireMomentum {
    version: u64,
    chain_identifier: u64,
    hash: String,
    previous_hash: String,
    height: u64,
    timestamp: u64,
    data: String,
    content: Vec<WireHeader>,
    changes_hash: String,
    public_key: String,
    signature: String,
    next_fusion_price: Option<u64>,
    next_work_price: Option<u64>,
}

struct CheckedMomentum {
    id: MomentumId,
    previous_hash: Hash,
    timestamp: u64,
    content: Vec<AccountHeader>,
}

fn hex_hash(text: &str) -> Result<Hash, Error> {
    rpc::as_hex(text).map_err(|_| Error::Encoding)
}

fn hash_bound_momentum(capture: &RawValue, chain_id: u64) -> Result<(CheckedMomentum, [u8; 32], [u8; 64]), Error> {
    let block: WireMomentum = rpc::decode_object(capture.get().as_bytes()).map_err(|_| Error::Encoding)?;
    if block.chain_identifier != chain_id || block.height == 0 || block.timestamp == 0
        || !matches!(block.version, 1 | 2)
    {
        return Err(Error::Encoding);
    }
    let id = MomentumId { height: block.height, hash: hex_hash(&block.hash)? };
    let previous_hash = hex_hash(&block.previous_hash)?;
    let mut headers = Vec::with_capacity(block.content.len());
    let mut content = Sha3_256::new();
    for row in block.content {
        let header = AccountHeader {
            address: rpc::as_bech32(&row.address, "z").map_err(|_| Error::Encoding)?,
            height: row.height,
            hash: hex_hash(&row.hash)?,
        };
        if header.height == 0 || header.hash == [0; 32] {
            return Err(Error::Encoding);
        }
        content.update(header.address);
        content.update(header.height.to_be_bytes());
        content.update(header.hash);
        headers.push(header);
    }
    let data = rpc::decode64(&block.data).map_err(|_| Error::Encoding)?;
    let mut hash = Sha3_256::new();
    hash.update(block.version.to_be_bytes());
    hash.update(block.chain_identifier.to_be_bytes());
    hash.update(previous_hash);
    hash.update(block.height.to_be_bytes());
    hash.update(block.timestamp.to_be_bytes());
    hash.update(Sha3_256::digest(data));
    hash.update(content.finalize());
    hash.update(hex_hash(&block.changes_hash)?);
    if block.version == 2 {
        hash.update(block.next_fusion_price.ok_or(Error::Encoding)?.to_be_bytes());
        hash.update(block.next_work_price.ok_or(Error::Encoding)?.to_be_bytes());
    }
    if <Hash>::from(hash.finalize()) != id.hash {
        return Err(Error::MomentumHash);
    }
    let key = rpc::fixed64(&block.public_key).map_err(|_| Error::Encoding)?;
    let sig = rpc::fixed64(&block.signature).map_err(|_| Error::Encoding)?;
    Ok((CheckedMomentum { id, previous_hash, timestamp: block.timestamp, content: headers }, key, sig))
}

fn checked_momentum(capture: &RawValue, chain_id: u64) -> Result<CheckedMomentum, Error> {
    let (momentum, key, sig) = hash_bound_momentum(capture, chain_id)?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| Error::MomentumSignature)?;
    key.verify_strict(&momentum.id.hash, &Signature::from_bytes(&sig)).map_err(|_| Error::MomentumSignature)?;
    Ok(momentum)
}

#[derive(Deserialize)]
struct MomentumPage {
    count: u64,
    list: Vec<Box<RawValue>>,
}

/// A bounded source view with recomputed hashes, signatures and predecessor links.
/// Producer eligibility, source authority and finality have external checks.
pub struct View {
    selection: Selection,
    tip: MomentumId,
    momentums: Vec<CheckedMomentum>,
}

fn check_selection(selection: Selection) -> Result<(), Error> {
    if selection.source_id == [0; 32] || selection.chain_id == 0 || selection.anchor.hash == [0; 32]
        || selection.anchor.height == 0 || selection.first_request_id == 0
        || selection.first_request_id > u64::MAX - 2
    {
        return Err(Error::Selection);
    }
    Ok(())
}

fn frontier(
    bytes: &[u8], id: u64, selection: Selection,
    verify: fn(&RawValue, u64) -> Result<CheckedMomentum, Error>,
) -> Result<MomentumId, Error> {
    let raw = checked_result(bytes, id).map_err(Error::Rpc)?;
    Ok(verify(&raw, selection.chain_id)?.id)
}

fn width(selection: Selection, tip: MomentumId) -> Result<u64, Error> {
    let width = tip.height.checked_sub(selection.anchor.height).ok_or(Error::UnavailableWindow)?;
    if width > MAX_WINDOW || (width == 0 && tip != selection.anchor) {
        return Err(Error::UnavailableWindow);
    }
    Ok(width)
}

/// Recheck exact replies captured by the operator for this selection.
pub fn verify_transcript(selection: Selection, transcript: &Transcript) -> Result<View, Error> {
    verify_window(selection, transcript, checked_momentum)
}

#[cfg(test)]
pub(crate) fn fixture_hash_window(selection: Selection, transcript: &Transcript) -> Result<View, Error> {
    verify_window(selection, transcript, |capture, chain| {
        hash_bound_momentum(capture, chain).map(|(momentum, _, _)| momentum)
    })
}

/// Model membership around retained signatures whose momentum IDs are synthetic.
#[cfg(test)]
pub(crate) fn fixture_model_window(
    chain_id: u64, anchor: MomentumId, rows: &[(MomentumId, u64, Vec<AccountHeader>)],
) -> View {
    let selection = Selection { source_id: [1; 32], chain_id, anchor, first_request_id: 1 };
    let mut previous = anchor;
    let mut timestamp = 0;
    let momentums = rows.iter().map(|(id, time, headers)| {
        assert_eq!(id.height, previous.height + 1);
        assert!(*time > timestamp);
        let checked = CheckedMomentum { id: *id, previous_hash: previous.hash, timestamp: *time, content: headers.clone() };
        previous = *id;
        timestamp = *time;
        checked
    }).collect();
    View { selection, tip: previous, momentums }
}

fn verify_window(
    selection: Selection, transcript: &Transcript,
    verify: fn(&RawValue, u64) -> Result<CheckedMomentum, Error>,
) -> Result<View, Error> {
    check_selection(selection)?;
    let tip = frontier(&transcript.frontier_before, selection.first_request_id, selection, verify)?;
    let width = width(selection, tip)?;
    let after_id = selection.first_request_id + if width == 0 { 1 } else { 2 };
    if frontier(&transcript.frontier_after, after_id, selection, verify)? != tip {
        return Err(Error::ChangedFrontier);
    }
    let mut momentums = Vec::new();
    match (width, &transcript.momentums) {
        (0, None) => (),
        (0, Some(_)) | (_, None) => return Err(Error::UnavailableWindow),
        (_, Some(reply)) => {
            let result = checked_result(reply, selection.first_request_id + 1).map_err(Error::Rpc)?;
            let batch: MomentumPage = rpc::decode_object(result.get().as_bytes()).map_err(|_| Error::Encoding)?;
            if batch.count != tip.height || batch.list.len() as u64 != width {
                return Err(Error::UnavailableWindow);
            }
            let mut predecessor = selection.anchor;
            let mut last_timestamp = 0;
            for raw in batch.list {
                let checked = verify(&raw, selection.chain_id)?;
                if checked.id.height != predecessor.height + 1 || checked.previous_hash != predecessor.hash
                    || checked.timestamp <= last_timestamp
                {
                    return Err(Error::Parent);
                }
                predecessor = checked.id;
                last_timestamp = checked.timestamp;
                momentums.push(checked);
            }
            if predecessor != tip {
                return Err(Error::Parent);
            }
        }
    }
    Ok(View { selection, tip, momentums })
}

fn read<S: ObservationSource>(source: &mut S, id: u64, method: &str, params: Value) -> Result<Vec<u8>, Error> {
    let request = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
    let reply = source.read(request.to_string().as_bytes(), MAX_REPLY_BYTES)
        .map_err(|error| Error::Rpc(ScanError::Read(error)))?;
    if reply.len() > MAX_REPLY_BYTES {
        return Err(Error::Rpc(ScanError::ReplySize));
    }
    Ok(reply)
}

/// Read the selected source's frontier, its anchor-to-tip window, and its frontier again.
pub fn observe<S: ObservationSource>(source: &mut S, selection: Selection) -> Result<(View, Transcript), Error> {
    check_selection(selection)?;
    if source.source_id() != selection.source_id {
        return Err(Error::SourceMismatch);
    }
    let id = selection.first_request_id;
    let before = read(source, id, "ledger.getFrontierMomentum", json!([]))?;
    let tip = frontier(&before, id, selection, checked_momentum)?;
    let width = width(selection, tip)?;
    let (momentums, after_id) = if width == 0 {
        (None, id + 1)
    } else {
        let result = read(source, id + 1, "ledger.getMomentumsByHeight", json!([selection.anchor.height + 1, width]))?;
        (Some(result), id + 2)
    };
    let after = read(source, after_id, "ledger.getFrontierMomentum", json!([]))?;
    let transcript = Transcript { frontier_before: before, momentums, frontier_after: after };
    let view = verify_transcript(selection, &transcript)?;
    Ok((view, transcript))
}

impl View {
    pub fn tip(&self) -> MomentumId {
        self.tip
    }

    pub(crate) fn chain_id(&self) -> u64 {
        self.selection.chain_id
    }

    pub(crate) fn contains_momentum(&self, id: MomentumId) -> bool {
        self.selection.anchor == id || self.momentums.iter().any(|momentum| momentum.id == id)
    }

    pub(crate) fn momentum_timestamp(&self, id: MomentumId) -> Option<u64> {
        self.momentums.iter().find(|momentum| momentum.id == id).map(|momentum| momentum.timestamp)
    }

    /// Evaluate an exact account header only within this checked window.
    pub fn membership(&self, header: &AccountHeader) -> Result<Option<MomentumId>, Error> {
        Ok(self.account_position(header)?.and_then(|(id, candidate)| (candidate == header).then_some(id)))
    }

    pub(crate) fn account_position(&self, header: &AccountHeader) -> Result<Option<(MomentumId, &AccountHeader)>, Error> {
        let mut matches = self.momentums.iter().flat_map(|momentum| {
            momentum.content.iter().filter(|candidate| candidate.address == header.address && candidate.height == header.height)
                .map(|candidate| (momentum.id, candidate))
        });
        let found = matches.next();
        if matches.next().is_some() {
            return Err(Error::AmbiguousMembership);
        }
        Ok(found)
    }

    pub fn relation_to(&self, prior: &Self) -> Result<Relation, Error> {
        if self.selection.source_id != prior.selection.source_id {
            return Err(Error::SourceMismatch);
        }
        if self.selection.anchor != prior.selection.anchor || self.selection.chain_id != prior.selection.chain_id {
            return Err(Error::DifferentAnchor);
        }
        if self.momentums.iter().zip(&prior.momentums).any(|(next, old)| next.id != old.id) {
            return Ok(Relation::Fork);
        }
        Ok(match self.momentums.len().cmp(&prior.momentums.len()) {
            std::cmp::Ordering::Equal => Relation::Same,
            std::cmp::Ordering::Greater => Relation::Extension,
            std::cmp::Ordering::Less => Relation::ShorterPrefix,
        })
    }

    /// Compare membership of a retained signed send without changing its disclosure history.
    pub fn reconcile_send(&self, prior: &Self, journal: &RecoveryJournal<'_>, leg: Leg) -> Result<SendChange, Error> {
        let relation = self.relation_to(prior)?;
        if journal.recovery.chain_id() != self.selection.chain_id {
            return Err(Error::Selection);
        }
        let header = retained_header(journal, leg)?;
        Ok(SendChange { relation, before: prior.membership(&header)?, after: self.membership(&header)? })
    }
}

pub(crate) fn retained_header(journal: &RecoveryJournal<'_>, leg: Leg) -> Result<AccountHeader, Error> {
    retained_send(journal, leg).map(|send| send.header)
}

pub(crate) struct RetainedSend {
    pub(crate) header: AccountHeader,
    pub(crate) acknowledged: MomentumId,
    pub(crate) amount: [u8; 32],
}

pub(crate) fn retained_send(journal: &RecoveryJournal<'_>, leg: Leg) -> Result<RetainedSend, Error> {
    journal.log.check().map_err(Error::Journal)?;
    let original = match leg {
        Leg::Long => journal.state.long.as_ref().ok_or(Error::MissingSend)?,
        Leg::Short => match &journal.state.short.as_ref().ok_or(Error::MissingSend)?.1 {
            ShortEvidence::Original(original) => original,
            ShortEvidence::Rpc { block_json, capture_digest, block_hash } => {
                return rpc::with_verified(block_json, capture_digest, block_hash, |send| {
                    let (address, height) = send.account_position();
                    let (hash, ack_height) = send.acknowledgement();
                    Ok(RetainedSend {
                        header: AccountHeader { address, height, hash: *send.block_hash() },
                        acknowledged: MomentumId { height: ack_height, hash },
                        amount: *send.amount(),
                    })
                }).map_err(Error::Journal);
            }
        },
    };
    let send = original.verify().map_err(Error::Journal)?;
    let (address, height) = send.account_position();
    let (hash, ack_height) = send.acknowledgement();
    Ok(RetainedSend {
        header: AccountHeader { address, height, hash: *send.block_hash() },
        acknowledged: MomentumId { height: ack_height, hash },
        amount: *send.amount(),
    })
}
