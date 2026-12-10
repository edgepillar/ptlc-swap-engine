//! Check bounded signed momentum views without changing the recovery journal.

pub mod patch;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};

use crate::{
    Error as JournalError, Hash, JournalEvidence, RecoveryJournal, ShortEvidence, payout, rpc,
    scan::{
        MAX_REPLY_BYTES, ObservationSource, ScanError, check_momentum_page_request,
        checked_by_hash_result, checked_result,
    },
};

/// Maximum number of successors beyond the selected anchor.
pub const MAX_WINDOW: u64 = 64;
pub const MAX_ARCHIVE_PAGES: usize = 16;
const MAX_PRODUCER_PINS: usize = 2 * MAX_WINDOW as usize + 1;
pub const MAX_GENESIS_BYTES: usize = 256 * 1024;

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

/// One independently supplied momentum identifier and expected producer key.
#[derive(Clone, Copy)]
pub struct ProducerPin {
    pub momentum: MomentumId,
    pub public_key: [u8; 32],
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GenesisProducerAddress {
    block_producing_address: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GenesisPillars {
    pillars: Vec<GenesisProducerAddress>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GenesisProducerFile {
    chain_identifier: u64,
    pillar_config: GenesisPillars,
}

pub struct GenesisProducerReview {
    pub declared_producers: usize,
    pub selected_producers: usize,
    pub momentum_pins: usize,
}

/// A bounded producer-key selection for one source, chain and anchor.
#[derive(Clone)]
pub struct ProducerPins {
    selection: Selection,
    producers: Vec<ProducerPin>,
    digest: Hash,
}

impl ProducerPins {
    pub fn new(selection: Selection, producers: &[ProducerPin]) -> Result<Self, Error> {
        check_selection(selection)?;
        if producers.is_empty() || producers.len() > MAX_PRODUCER_PINS {
            return Err(Error::ProducerPins);
        }
        let mut producers = producers.to_vec();
        producers.sort_by_key(|pin| (pin.momentum.height, pin.momentum.hash));
        if producers
            .windows(2)
            .any(|pair| pair[0].momentum == pair[1].momentum)
        {
            return Err(Error::ProducerPins);
        }
        let mut digest = Sha256::new();
        digest.update(b"Zenon/PTLC/NoM/producer-selection/v1\0");
        digest.update(selection.source_id);
        digest.update(selection.chain_id.to_be_bytes());
        digest.update(selection.anchor.height.to_be_bytes());
        digest.update(selection.anchor.hash);
        digest.update((producers.len() as u64).to_be_bytes());
        for pin in &producers {
            let momentum = pin.momentum;
            let distance = momentum
                .height
                .checked_sub(selection.anchor.height)
                .ok_or(Error::ProducerPins)?;
            let key = VerifyingKey::from_bytes(&pin.public_key).map_err(|_| Error::ProducerPins)?;
            if distance > MAX_WINDOW
                || momentum.hash == [0; 32]
                || (distance == 0 && momentum != selection.anchor)
                || key.is_weak()
            {
                return Err(Error::ProducerPins);
            }
            digest.update(momentum.height.to_be_bytes());
            digest.update(momentum.hash);
            digest.update(pin.public_key);
        }
        Ok(Self {
            selection,
            producers,
            digest: digest.finalize().into(),
        })
    }

    pub fn digest(&self) -> Hash {
        self.digest
    }

    /// Bind the selected keys to producing addresses declared by a pinned genesis.
    /// This check leaves producer scheduling to the caller's consensus evidence.
    pub fn verify_genesis_producers(
        &self,
        raw: &[u8],
        expected_digest: Hash,
    ) -> Result<GenesisProducerReview, Error> {
        if raw.is_empty() || raw.len() > MAX_GENESIS_BYTES {
            return Err(Error::GenesisProducerProfile);
        }
        if <Hash>::from(Sha256::digest(raw)) != expected_digest {
            return Err(Error::GenesisProducerDigest);
        }
        let genesis: GenesisProducerFile =
            rpc::decode_object(raw).map_err(|_| Error::GenesisProducerProfile)?;
        if genesis.chain_identifier != self.selection.chain_id
            || genesis.pillar_config.pillars.is_empty()
        {
            return Err(Error::GenesisProducerProfile);
        }
        let mut addresses = std::collections::BTreeSet::new();
        for pillar in genesis.pillar_config.pillars {
            let address: [u8; 20] = rpc::as_bech32(&pillar.block_producing_address, "z")
                .map_err(|_| Error::GenesisProducerProfile)?;
            if address[0] != 0 || address == [0; 20] || !addresses.insert(address) {
                return Err(Error::GenesisProducerProfile);
            }
        }
        let mut selected = std::collections::BTreeSet::new();
        for pin in &self.producers {
            let hash = Sha3_256::digest(pin.public_key);
            let mut address = [0; 20];
            address[1..].copy_from_slice(&hash[..19]);
            if !addresses.contains(&address) {
                return Err(Error::GenesisProducerIdentity);
            }
            selected.insert(address);
        }
        Ok(GenesisProducerReview {
            declared_producers: addresses.len(),
            selected_producers: selected.len(),
            momentum_pins: self.producers.len(),
        })
    }

    pub(crate) fn check_selection(&self, selected: Selection) -> Result<(), Error> {
        if self.selection.source_id != selected.source_id
            || self.selection.chain_id != selected.chain_id
            || self.selection.anchor != selected.anchor
        {
            return Err(Error::ProducerPins);
        }
        Ok(())
    }

    fn check_momentum(&self, raw: &RawValue, chain: u64) -> Result<CheckedMomentum, Error> {
        let momentum = checked_momentum(raw, chain)?;
        self.check_producer(momentum.id, momentum.producer)?;
        Ok(momentum)
    }

    fn check_producer(&self, id: MomentumId, public_key: [u8; 32]) -> Result<(), Error> {
        let key = (id.height, id.hash);
        let index = self
            .producers
            .binary_search_by_key(&key, |pin| (pin.momentum.height, pin.momentum.hash))
            .map_err(|_| Error::MissingProducerPin(id))?;
        if self.producers[index].public_key != public_key {
            return Err(Error::ProducerKey(id));
        }
        Ok(())
    }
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
    SameSource,
    Rpc(ScanError),
    Encoding,
    UnavailableWindow,
    ChangedFrontier,
    MomentumHash,
    MomentumSignature,
    ProducerPins,
    MissingProducerPin(MomentumId),
    ProducerKey(MomentumId),
    GenesisProducerDigest,
    GenesisProducerProfile,
    GenesisProducerIdentity,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BranchComparison {
    pub relation: Relation,
    pub common_tip: MomentumId,
}

/// The ordered momentum IDs retained from a producer-pinned checked view.
#[derive(Clone)]
pub struct PinnedBranch {
    selection: Selection,
    producer_selection: Hash,
    successors: Vec<MomentumId>,
}

impl PinnedBranch {
    /// Describe the left branch relative to the right under one selected source and key set.
    pub fn compare(&self, other: &Self) -> Result<BranchComparison, Error> {
        if self.selection.chain_id != other.selection.chain_id
            || self.selection.anchor != other.selection.anchor
        {
            return Err(Error::DifferentAnchor);
        }
        if self.selection.source_id != other.selection.source_id {
            return Err(Error::SourceMismatch);
        }
        if self.producer_selection != other.producer_selection {
            return Err(Error::ProducerPins);
        }
        Ok(compare_momentum_sequences(
            self.selection.anchor,
            self.successors.iter().copied(),
            other.successors.iter().copied(),
        ))
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct SendChange {
    pub relation: Relation,
    pub before: Option<MomentumId>,
    pub after: Option<MomentumId>,
}

/// Evidence about one account position inside a checked momentum window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountMembership {
    Unobserved,
    Included {
        momentum: MomentumId,
    },
    DifferentBlock {
        momentum: MomentumId,
        block_hash: Hash,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MembershipChange {
    pub relation: Relation,
    pub before: AccountMembership,
    pub after: AccountMembership,
}

/// Account link evidence for a retained long original in two checked views.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LongSendContext {
    pub send: MembershipChange,
    pub predecessor: Option<(AccountHeader, MembershipChange)>,
    pub acknowledgment: MomentumId,
    pub acknowledgment_before: bool,
    pub acknowledgment_after: bool,
}

/// What the selected window shows about the retained sender's account position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SenderProgress {
    pub membership: AccountMembership,
    pub highest_observed: Option<(MomentumId, AccountHeader)>,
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

#[derive(Clone)]
struct CheckedMomentum {
    id: MomentumId,
    previous_hash: Hash,
    timestamp: u64,
    changes_hash: Hash,
    producer: [u8; 32],
    content: Vec<AccountHeader>,
}

fn hex_hash(text: &str) -> Result<Hash, Error> {
    rpc::as_hex(text).map_err(|_| Error::Encoding)
}

fn hash_bound_momentum(
    capture: &RawValue,
    chain_id: u64,
) -> Result<(CheckedMomentum, [u8; 64]), Error> {
    let block: WireMomentum =
        rpc::decode_object(capture.get().as_bytes()).map_err(|_| Error::Encoding)?;
    if block.chain_identifier != chain_id
        || block.height == 0
        || block.timestamp == 0
        || !matches!(block.version, 1 | 2)
    {
        return Err(Error::Encoding);
    }
    let id = MomentumId {
        height: block.height,
        hash: hex_hash(&block.hash)?,
    };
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
    let changes_hash = hex_hash(&block.changes_hash)?;
    hash.update(changes_hash);
    if block.version == 2 {
        hash.update(
            block
                .next_fusion_price
                .ok_or(Error::Encoding)?
                .to_be_bytes(),
        );
        hash.update(block.next_work_price.ok_or(Error::Encoding)?.to_be_bytes());
    }
    if <Hash>::from(hash.finalize()) != id.hash {
        return Err(Error::MomentumHash);
    }
    let producer = rpc::fixed64(&block.public_key).map_err(|_| Error::Encoding)?;
    let sig = rpc::fixed64(&block.signature).map_err(|_| Error::Encoding)?;
    Ok((
        CheckedMomentum {
            id,
            previous_hash,
            timestamp: block.timestamp,
            changes_hash,
            producer,
            content: headers,
        },
        sig,
    ))
}

fn checked_momentum(capture: &RawValue, chain_id: u64) -> Result<CheckedMomentum, Error> {
    let (momentum, sig) = hash_bound_momentum(capture, chain_id)?;
    let verifier =
        VerifyingKey::from_bytes(&momentum.producer).map_err(|_| Error::MomentumSignature)?;
    verifier
        .verify_strict(&momentum.id.hash, &Signature::from_bytes(&sig))
        .map_err(|_| Error::MomentumSignature)?;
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
    tip_timestamp: Option<u64>,
    momentums: Vec<CheckedMomentum>,
    producer_selection: Option<Hash>,
}

fn check_selection(selection: Selection) -> Result<(), Error> {
    if selection.source_id == [0; 32]
        || selection.chain_id == 0
        || selection.anchor.hash == [0; 32]
        || selection.anchor.height == 0
        || selection.first_request_id == 0
        || selection.first_request_id > u64::MAX - 2
    {
        return Err(Error::Selection);
    }
    Ok(())
}

fn frontier(
    bytes: &[u8],
    id: u64,
    selection: Selection,
    verify: &impl Fn(&RawValue, u64) -> Result<CheckedMomentum, Error>,
) -> Result<(MomentumId, u64), Error> {
    let raw = checked_result(bytes, id).map_err(Error::Rpc)?;
    let momentum = verify(&raw, selection.chain_id)?;
    Ok((momentum.id, momentum.timestamp))
}

fn width(selection: Selection, tip: MomentumId) -> Result<u64, Error> {
    let width = tip
        .height
        .checked_sub(selection.anchor.height)
        .ok_or(Error::UnavailableWindow)?;
    if width > MAX_WINDOW || (width == 0 && tip != selection.anchor) {
        return Err(Error::UnavailableWindow);
    }
    Ok(width)
}

/// Recheck exact replies captured by the operator for this selection.
pub fn verify_transcript(selection: Selection, transcript: &Transcript) -> Result<View, Error> {
    verify_window(selection, transcript, checked_momentum)
}

/// Verify a transcript against independently selected keys for every response momentum.
pub fn verify_pinned_transcript(
    selection: Selection,
    transcript: &Transcript,
    producers: &ProducerPins,
) -> Result<View, Error> {
    producers.check_selection(selection)?;
    let mut view = verify_window(selection, transcript, |raw, chain| {
        producers.check_momentum(raw, chain)
    })?;
    view.producer_selection = Some(producers.digest());
    Ok(view)
}

/// Signed historical records checked against a selected anchor and producer keys.
pub struct PinnedArchive {
    selection: Selection,
    successors: Vec<CheckedMomentum>,
}

pub struct AccountBlockExchange<'a> {
    pub block_hash: Hash,
    pub reply_digest: Hash,
    pub request: &'a [u8],
    pub reply: &'a [u8],
}

pub use AccountBlockExchange as AccountSendExchange;

impl AccountBlockExchange<'_> {
    /// Return the original JSON object from a digest-bound by-hash exchange.
    /// The account hash field must match the selection. Signature and membership checks are separate.
    pub fn selected_object(&self) -> Result<Box<RawValue>, ArchivedAccountSendError> {
        #[derive(Deserialize)]
        struct SelectedHash {
            hash: String,
        }

        let result = self.checked_result()?;
        let object: SelectedHash = rpc::decode_object(result.get().as_bytes())
            .map_err(|_| ArchivedAccountSendError::Exchange(ScanError::ReplyShape))?;
        if self.block_hash == [0; 32] || rpc::as_hex(&object.hash).ok() != Some(self.block_hash) {
            return Err(ArchivedAccountSendError::Exchange(ScanError::ReplyBinding));
        }
        Ok(result)
    }

    fn checked_result(&self) -> Result<Box<RawValue>, ArchivedAccountSendError> {
        use ArchivedAccountSendError as Failure;

        if self.reply.len() > MAX_REPLY_BYTES {
            return Err(Failure::Exchange(ScanError::ReplySize));
        }
        if <Hash>::from(Sha256::digest(self.reply)) != self.reply_digest {
            return Err(Failure::ReplyDigest);
        }
        checked_by_hash_result(self.request, self.reply, self.block_hash).map_err(Failure::Exchange)
    }
}

#[derive(Debug)]
pub enum ArchivedAccountSendError {
    ReplyDigest,
    Exchange(ScanError),
    Send(JournalError),
    Chain,
    Archive(Error),
    Acknowledgment,
    ReceiveProfile,
    ReceiveLink,
    ReceiveContext,
    ReceiveMembership,
    ReceiveExecutionStatus,
}

pub struct ArchivedAccountSend {
    pub header: AccountHeader,
    pub acknowledged: MomentumId,
    pub acknowledgment_in_archive: bool,
    pub capture_digest: Hash,
    pub earlier: AccountMembership,
    pub end: AccountMembership,
}

pub struct ArchivedContractReceive {
    pub header: AccountHeader,
    pub execution_context: MomentumId,
    pub execution_context_timestamp: u64,
    pub included_at: MomentumId,
    pub included_at_timestamp: u64,
    pub execution: payout::ContractExecution,
    pub capture_digest: Hash,
}

impl PinnedArchive {
    /// Append another verified page from the same source at the exact archive tip.
    /// Each page retains the existing per-request limit.
    pub fn append_page(&mut self, page: Self) -> Result<(), Error> {
        if self.selection.source_id != page.selection.source_id {
            return Err(Error::SourceMismatch);
        }
        let tip = self.successors.last().ok_or(Error::UnavailableWindow)?;
        let first = page.successors.first().ok_or(Error::UnavailableWindow)?;
        if self.selection.chain_id != page.selection.chain_id || tip.id != page.selection.anchor {
            return Err(Error::DifferentAnchor);
        }
        if first.timestamp <= tip.timestamp {
            return Err(Error::Parent);
        }
        if self.successors.len() + page.successors.len() > MAX_ARCHIVE_PAGES * MAX_WINDOW as usize {
            return Err(Error::UnavailableWindow);
        }
        self.successors.extend(page.successors);
        Ok(())
    }

    /// Compare checked momentum identifiers across sources with the same chain and anchor.
    /// The caller establishes source identity and authority separately.
    pub fn compare_identifiers(&self, other: &Self) -> Result<BranchComparison, Error> {
        if self.selection.chain_id != other.selection.chain_id
            || self.selection.anchor != other.selection.anchor
        {
            return Err(Error::DifferentAnchor);
        }
        Ok(compare_momentum_sequences(
            self.selection.anchor,
            self.successors.iter().map(|momentum| momentum.id),
            other.successors.iter().map(|momentum| momentum.id),
        ))
    }

    /// Check whether an exact identifier is the anchor or a verified archive record.
    pub fn contains_momentum(&self, id: MomentumId) -> bool {
        self.prefix(id).is_ok()
    }

    fn prefix(&self, end: MomentumId) -> Result<&[CheckedMomentum], Error> {
        if end == self.selection.anchor {
            return Ok(&[]);
        }
        let last = self
            .successors
            .iter()
            .position(|momentum| momentum.id == end)
            .ok_or(Error::UnavailableWindow)?;
        Ok(&self.successors[..=last])
    }

    /// Check the original producer pins for every signed successor through a retained prefix.
    pub fn check_producer_prefix(
        &self,
        end: MomentumId,
        producers: &ProducerPins,
    ) -> Result<(), Error> {
        producers.check_selection(self.selection)?;
        for momentum in self.prefix(end)? {
            producers.check_producer(momentum.id, momentum.producer)?;
        }
        Ok(())
    }

    /// Report account membership in the archived prefix after the anchor.
    /// The caller selects the exact prefix end, including its hash.
    pub fn membership_through(
        &self,
        end: MomentumId,
        header: &AccountHeader,
    ) -> Result<AccountMembership, Error> {
        checked_membership(self.prefix(end)?, header)
    }

    /// Verify one signed user send and locate its exact header in two archive prefixes.
    pub fn review_account_send(
        &self,
        earlier: MomentumId,
        end: MomentumId,
        exchange: AccountSendExchange<'_>,
    ) -> Result<ArchivedAccountSend, ArchivedAccountSendError> {
        self.check_account_send(earlier, end, exchange)
            .map(|(send, _)| send)
    }

    fn check_account_send(
        &self,
        earlier: MomentumId,
        end: MomentumId,
        exchange: AccountSendExchange<'_>,
    ) -> Result<(ArchivedAccountSend, [u8; 20]), ArchivedAccountSendError> {
        use ArchivedAccountSendError as Failure;

        let result = exchange.checked_result()?;
        let capture = result.get().as_bytes();
        let capture_digest = Sha256::digest(capture).into();
        let (header, acknowledged, chain_id, destination) = rpc::with_verified_fields(
            capture,
            &capture_digest,
            &exchange.block_hash,
            |send, fields| {
                let (address, height) = send.account_position();
                let (hash, acknowledged_height) = send.acknowledgement();
                Ok((
                    AccountHeader {
                        address,
                        height,
                        hash: *send.block_hash(),
                    },
                    MomentumId {
                        height: acknowledged_height,
                        hash,
                    },
                    fields.chain_id,
                    fields.destination,
                ))
            },
        )
        .map_err(Failure::Send)?;
        if chain_id != self.selection.chain_id {
            return Err(Failure::Chain);
        }
        if earlier.height >= end.height {
            return Err(Failure::Archive(Error::UnavailableWindow));
        }
        let acknowledgment_in_archive = self.contains_momentum(acknowledged);
        let earlier = self
            .membership_through(earlier, &header)
            .map_err(Failure::Archive)?;
        let end = self
            .membership_through(end, &header)
            .map_err(Failure::Archive)?;
        if let AccountMembership::Included { momentum } = end {
            if !acknowledgment_in_archive || acknowledged.height >= momentum.height {
                return Err(Failure::Acknowledgment);
            }
        }
        let send = ArchivedAccountSend {
            header,
            acknowledged,
            acknowledgment_in_archive,
            capture_digest,
            earlier,
            end,
        };
        Ok((send, destination))
    }

    /// Verify the paired contract receive's header, inclusion and execution context.
    /// The receive hash commits to the reported execution status and ordered
    /// descendant identifiers. The reader checks neither descendant payloads
    /// nor the contract state transition.
    pub fn review_account_pair(
        &self,
        earlier: MomentumId,
        end: MomentumId,
        send: AccountSendExchange<'_>,
        receive: AccountBlockExchange<'_>,
    ) -> Result<(ArchivedAccountSend, ArchivedContractReceive), ArchivedAccountSendError> {
        use ArchivedAccountSendError as Failure;

        let (send, destination) = self.check_account_send(earlier, end, send)?;
        let AccountMembership::Included {
            momentum: confirmed_send,
        } = send.end
        else {
            return Err(Failure::ReceiveMembership);
        };
        let result = receive.checked_result()?;
        let capture = result.get().as_bytes();
        let wire = rpc::RpcBlock::parse(capture).map_err(|_| Failure::ReceiveProfile)?;
        payout::empty_authorization(&wire).map_err(|_| Failure::ReceiveProfile)?;
        let data = wire.data().map_err(|_| Failure::ReceiveProfile)?;
        let descendants = wire
            .descendant_blocks
            .iter()
            .map(|child| rpc::RpcBlock::parse(child.get().as_bytes())?.advertised_hash())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Failure::ReceiveProfile)?;
        let fields = wire
            .fields(&data, &descendants)
            .map_err(|_| Failure::ReceiveProfile)?;
        payout::receive_fields(&fields, self.selection.chain_id, payout::CONTRACT_RECEIVE)
            .map_err(|_| Failure::ReceiveProfile)?;
        let header = payout::header(&wire, &fields).map_err(|_| Failure::ReceiveProfile)?;
        if header.hash != receive.block_hash
            || fields.sender[0] != 1
            || fields.sender != destination
            || fields.from_block_hash != send.header.hash
        {
            return Err(Failure::ReceiveLink);
        }
        let execution_context = payout::acknowledgement(&fields);
        if execution_context != confirmed_send {
            return Err(Failure::ReceiveContext);
        }
        let AccountMembership::Included {
            momentum: included_at,
        } = self
            .membership_through(end, &header)
            .map_err(Failure::Archive)?
        else {
            return Err(Failure::ReceiveMembership);
        };
        if included_at.height <= confirmed_send.height {
            return Err(Failure::ReceiveMembership);
        }
        let timestamp = |momentum| {
            self.prefix(momentum)
                .map_err(Failure::Archive)?
                .last()
                .map(|row| row.timestamp)
                .ok_or(Failure::ReceiveMembership)
        };
        let receipt = ArchivedContractReceive {
            header,
            execution_context,
            execution_context_timestamp: timestamp(execution_context)?,
            included_at,
            included_at_timestamp: timestamp(included_at)?,
            execution: payout::ContractExecution::from_data(&data)
                .map_err(|_| Failure::ReceiveExecutionStatus)?,
            capture_digest: Sha256::digest(capture).into(),
        };
        Ok((send, receipt))
    }

    pub(crate) fn historical_prefix(&self, end: MomentumId) -> Result<View, Error> {
        let momentums = self.prefix(end)?.to_vec();
        let tip_timestamp = momentums.last().map(|momentum| momentum.timestamp);
        Ok(View {
            selection: self.selection,
            tip: end,
            tip_timestamp,
            momentums,
            producer_selection: None,
        })
    }
}

/// Check a retained getMomentumsByHeight reply for the selected interval.
/// The reply ID is selection.first_request_id. Its count describes the source
/// frontier when queried and may exceed the end of this historical interval.
pub fn verify_pinned_archive(
    selection: Selection,
    end: MomentumId,
    reply: &[u8],
    producers: &ProducerPins,
) -> Result<PinnedArchive, Error> {
    check_selection(selection)?;
    producers.check_selection(selection)?;
    let width = width(selection, end)?;
    let page = momentum_page(reply, selection.first_request_id)?;
    if width == 0 || page.count < end.height || page.list.len() as u64 != width {
        return Err(Error::UnavailableWindow);
    }
    let successors = checked_successors(selection, end, page.list, &|raw, chain| {
        producers.check_momentum(raw, chain)
    })?;
    Ok(PinnedArchive {
        selection,
        successors,
    })
}

#[cfg(test)]
pub(crate) fn fixture_model_archive(
    chain_id: u64,
    anchor: MomentumId,
    rows: &[(MomentumId, u64, Vec<AccountHeader>)],
) -> PinnedArchive {
    let view = fixture_model_window(chain_id, anchor, rows);
    PinnedArchive {
        selection: view.selection,
        successors: view.momentums,
    }
}

/// Check the original request and reply for the exact selected historical interval.
pub fn verify_pinned_archive_exchange(
    selection: Selection,
    end: MomentumId,
    request: &[u8],
    reply: &[u8],
    producers: &ProducerPins,
) -> Result<PinnedArchive, Error> {
    let count = width(selection, end)?;
    let start = selection
        .anchor
        .height
        .checked_add(1)
        .ok_or(Error::Selection)?;
    check_momentum_page_request(request, selection.first_request_id, start, count)
        .map_err(Error::Rpc)?;
    verify_pinned_archive(selection, end, reply, producers)
}

#[cfg(test)]
pub(crate) fn fixture_hash_window(
    selection: Selection,
    transcript: &Transcript,
) -> Result<View, Error> {
    verify_window(selection, transcript, |capture, chain| {
        hash_bound_momentum(capture, chain).map(|(momentum, _)| momentum)
    })
}

/// Model membership around retained signatures whose momentum IDs are synthetic.
#[cfg(test)]
pub(crate) fn fixture_model_window(
    chain_id: u64,
    anchor: MomentumId,
    rows: &[(MomentumId, u64, Vec<AccountHeader>)],
) -> View {
    let selection = Selection {
        source_id: [1; 32],
        chain_id,
        anchor,
        first_request_id: 1,
    };
    let mut previous = anchor;
    let mut timestamp = 0;
    let momentums: Vec<_> = rows
        .iter()
        .map(|(id, time, headers)| {
            assert_eq!(id.height, previous.height + 1);
            assert!(*time > timestamp);
            let checked = CheckedMomentum {
                id: *id,
                previous_hash: previous.hash,
                timestamp: *time,
                changes_hash: [0; 32],
                producer: [0; 32],
                content: headers.clone(),
            };
            previous = *id;
            timestamp = *time;
            checked
        })
        .collect();
    let tip_timestamp = momentums
        .last()
        .map(|momentum: &CheckedMomentum| momentum.timestamp);
    View {
        selection,
        tip: previous,
        tip_timestamp,
        momentums,
        producer_selection: None,
    }
}

fn momentum_page(reply: &[u8], id: u64) -> Result<MomentumPage, Error> {
    let result = checked_result(reply, id).map_err(Error::Rpc)?;
    rpc::decode_object(result.get().as_bytes()).map_err(|_| Error::Encoding)
}

fn checked_successors(
    selection: Selection,
    end: MomentumId,
    rows: Vec<Box<RawValue>>,
    verify: &impl Fn(&RawValue, u64) -> Result<CheckedMomentum, Error>,
) -> Result<Vec<CheckedMomentum>, Error> {
    let mut successors = Vec::with_capacity(rows.len());
    let mut predecessor = selection.anchor;
    let mut last_timestamp = 0;
    for raw in rows {
        let checked = verify(&raw, selection.chain_id)?;
        if predecessor.height.checked_add(1) != Some(checked.id.height)
            || checked.previous_hash != predecessor.hash
            || checked.timestamp <= last_timestamp
        {
            return Err(Error::Parent);
        }
        predecessor = checked.id;
        last_timestamp = checked.timestamp;
        successors.push(checked);
    }
    if predecessor != end {
        return Err(Error::Parent);
    }
    Ok(successors)
}

fn verify_window(
    selection: Selection,
    transcript: &Transcript,
    verify: impl Fn(&RawValue, u64) -> Result<CheckedMomentum, Error>,
) -> Result<View, Error> {
    check_selection(selection)?;
    let (tip, timestamp) = frontier(
        &transcript.frontier_before,
        selection.first_request_id,
        selection,
        &verify,
    )?;
    let width = width(selection, tip)?;
    let after_id = selection.first_request_id + if width == 0 { 1 } else { 2 };
    if frontier(&transcript.frontier_after, after_id, selection, &verify)? != (tip, timestamp) {
        return Err(Error::ChangedFrontier);
    }
    let momentums = match (width, &transcript.momentums) {
        (0, None) => Vec::new(),
        (0, Some(_)) | (_, None) => return Err(Error::UnavailableWindow),
        (_, Some(reply)) => {
            let batch = momentum_page(reply, selection.first_request_id + 1)?;
            if batch.count != tip.height || batch.list.len() as u64 != width {
                return Err(Error::UnavailableWindow);
            }
            checked_successors(selection, tip, batch.list, &verify)?
        }
    };
    Ok(View {
        selection,
        tip,
        tip_timestamp: Some(timestamp),
        momentums,
        producer_selection: None,
    })
}

fn read<S: ObservationSource>(
    source: &mut S,
    id: u64,
    method: &str,
    params: Value,
) -> Result<Vec<u8>, Error> {
    let request = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
    let reply = source
        .read(request.to_string().as_bytes(), MAX_REPLY_BYTES)
        .map_err(|error| Error::Rpc(ScanError::Read(error)))?;
    if reply.len() > MAX_REPLY_BYTES {
        return Err(Error::Rpc(ScanError::ReplySize));
    }
    Ok(reply)
}

/// Read the selected source's frontier, its anchor-to-tip window, and its frontier again.
pub fn observe<S: ObservationSource>(
    source: &mut S,
    selection: Selection,
) -> Result<(View, Transcript), Error> {
    observe_using(source, selection, checked_momentum)
}

/// Read a view while requiring the selected producer key for each returned momentum.
pub fn observe_pinned<S: ObservationSource>(
    source: &mut S,
    selection: Selection,
    producers: &ProducerPins,
) -> Result<(View, Transcript), Error> {
    let pending = begin_pinned_read(source, selection, producers)?;
    finish_pinned_read(source, pending, producers)
}

pub(crate) struct PendingRead {
    selection: Selection,
    pub(crate) tip: MomentumId,
    before: Vec<u8>,
    momentums: Option<Vec<u8>>,
    after_id: u64,
}

pub(crate) fn begin_pinned_read<S: ObservationSource>(
    source: &mut S,
    selection: Selection,
    producers: &ProducerPins,
) -> Result<PendingRead, Error> {
    producers.check_selection(selection)?;
    begin_read(source, selection, &|raw, chain| {
        producers.check_momentum(raw, chain)
    })
}

pub(crate) fn finish_pinned_read<S: ObservationSource>(
    source: &mut S,
    pending: PendingRead,
    producers: &ProducerPins,
) -> Result<(View, Transcript), Error> {
    producers.check_selection(pending.selection)?;
    let (mut view, transcript) = finish_read(source, pending, |raw, chain| {
        producers.check_momentum(raw, chain)
    })?;
    view.producer_selection = Some(producers.digest());
    Ok((view, transcript))
}

fn observe_using<S: ObservationSource>(
    source: &mut S,
    selection: Selection,
    verify: impl Fn(&RawValue, u64) -> Result<CheckedMomentum, Error>,
) -> Result<(View, Transcript), Error> {
    let pending = begin_read(source, selection, &verify)?;
    finish_read(source, pending, verify)
}

fn begin_read<S: ObservationSource>(
    source: &mut S,
    selection: Selection,
    verify: &impl Fn(&RawValue, u64) -> Result<CheckedMomentum, Error>,
) -> Result<PendingRead, Error> {
    check_selection(selection)?;
    if source.source_id() != selection.source_id {
        return Err(Error::SourceMismatch);
    }
    let id = selection.first_request_id;
    let before = read(source, id, "ledger.getFrontierMomentum", json!([]))?;
    let (tip, _) = frontier(&before, id, selection, verify)?;
    let width = width(selection, tip)?;
    let (momentums, after_id) = if width == 0 {
        (None, id + 1)
    } else {
        let result = read(
            source,
            id + 1,
            "ledger.getMomentumsByHeight",
            json!([selection.anchor.height + 1, width]),
        )?;
        (Some(result), id + 2)
    };
    Ok(PendingRead {
        selection,
        tip,
        before,
        momentums,
        after_id,
    })
}

fn finish_read<S: ObservationSource>(
    source: &mut S,
    pending: PendingRead,
    verify: impl Fn(&RawValue, u64) -> Result<CheckedMomentum, Error>,
) -> Result<(View, Transcript), Error> {
    let PendingRead {
        selection,
        before,
        momentums,
        after_id,
        ..
    } = pending;
    if source.source_id() != selection.source_id {
        return Err(Error::SourceMismatch);
    }
    let after = read(source, after_id, "ledger.getFrontierMomentum", json!([]))?;
    if source.source_id() != selection.source_id {
        return Err(Error::SourceMismatch);
    }
    let transcript = Transcript {
        frontier_before: before,
        momentums,
        frontier_after: after,
    };
    let view = verify_window(selection, &transcript, verify)?;
    Ok((view, transcript))
}

impl View {
    pub fn tip(&self) -> MomentumId {
        self.tip
    }

    /// Number of checked momentums after the anchor.
    pub fn successor_count(&self) -> usize {
        self.momentums.len()
    }

    pub(crate) fn anchor(&self) -> MomentumId {
        self.selection.anchor
    }

    pub fn tip_timestamp(&self) -> Option<u64> {
        self.tip_timestamp
    }

    pub fn producer_selection_digest(&self) -> Option<Hash> {
        self.producer_selection
    }

    pub fn pinned_branch(&self) -> Result<PinnedBranch, Error> {
        let producer_selection = self.producer_selection.ok_or(Error::ProducerPins)?;
        let successors = self.momentums.iter().map(|momentum| momentum.id).collect();
        Ok(PinnedBranch {
            selection: self.selection,
            producer_selection,
            successors,
        })
    }

    pub(crate) fn chain_id(&self) -> u64 {
        self.selection.chain_id
    }

    pub(crate) fn contains_momentum(&self, id: MomentumId) -> bool {
        self.selection.anchor == id || self.momentums.iter().any(|momentum| momentum.id == id)
    }

    pub(crate) fn momentum_timestamp(&self, id: MomentumId) -> Option<u64> {
        self.momentums
            .iter()
            .find(|momentum| momentum.id == id)
            .map(|momentum| momentum.timestamp)
    }

    /// Evaluate an exact account header only within this checked window.
    pub fn membership(&self, header: &AccountHeader) -> Result<Option<MomentumId>, Error> {
        Ok(match self.membership_at(header)? {
            AccountMembership::Included { momentum } => Some(momentum),
            _ => None,
        })
    }

    pub(crate) fn membership_at(&self, header: &AccountHeader) -> Result<AccountMembership, Error> {
        checked_membership(&self.momentums, header)
    }

    pub(crate) fn reconcile_header(
        &self,
        prior: &Self,
        header: &AccountHeader,
    ) -> Result<MembershipChange, Error> {
        Ok(MembershipChange {
            relation: self.relation_to(prior)?,
            before: prior.membership_at(header)?,
            after: self.membership_at(header)?,
        })
    }

    pub(crate) fn reconcile_long_context(
        &self,
        prior: &Self,
        send: RetainedSend,
    ) -> Result<LongSendContext, Error> {
        let predecessor = send
            .predecessor()?
            .map(|header| {
                self.reconcile_header(prior, &header)
                    .map(|change| (header, change))
            })
            .transpose()?;
        Ok(LongSendContext {
            send: self.reconcile_header(prior, &send.header)?,
            predecessor,
            acknowledgment: send.acknowledged,
            acknowledgment_before: prior.contains_momentum(send.acknowledged),
            acknowledgment_after: self.contains_momentum(send.acknowledged),
        })
    }

    pub(crate) fn sender_progress(
        &self,
        retained: &AccountHeader,
    ) -> Result<SenderProgress, Error> {
        let highest = self
            .momentums
            .iter()
            .flat_map(|momentum| &momentum.content)
            .filter(|header| header.address == retained.address)
            .max_by_key(|header| header.height);
        let highest_observed = match highest {
            Some(header) => self
                .account_position(header)?
                .map(|(momentum, header)| (momentum, *header)),
            None => None,
        };
        Ok(SenderProgress {
            membership: self.membership_at(retained)?,
            highest_observed,
        })
    }

    pub(crate) fn account_position(
        &self,
        header: &AccountHeader,
    ) -> Result<Option<(MomentumId, &AccountHeader)>, Error> {
        account_position(&self.momentums, header)
    }

    pub fn relation_to(&self, prior: &Self) -> Result<Relation, Error> {
        if self.selection.source_id != prior.selection.source_id {
            return Err(Error::SourceMismatch);
        }
        Ok(self.compare_branch(prior)?.relation)
    }

    /// Compare producer-pinned views from distinct selected source identifiers.
    /// The result describes their retained momentum sequences.
    pub fn compare_sources(&self, other: &Self) -> Result<BranchComparison, Error> {
        if self.selection.source_id == other.selection.source_id {
            return Err(Error::SameSource);
        }
        if self.producer_selection.is_none() || other.producer_selection.is_none() {
            return Err(Error::ProducerPins);
        }
        self.compare_branch(other)
    }

    fn compare_branch(&self, other: &Self) -> Result<BranchComparison, Error> {
        if self.selection.anchor != other.selection.anchor
            || self.selection.chain_id != other.selection.chain_id
        {
            return Err(Error::DifferentAnchor);
        }
        Ok(compare_momentum_sequences(
            self.selection.anchor,
            self.momentums.iter().map(|momentum| momentum.id),
            other.momentums.iter().map(|momentum| momentum.id),
        ))
    }

    /// Compare membership of a retained signed send without changing its disclosure history.
    pub fn reconcile_send(
        &self,
        prior: &Self,
        journal: &RecoveryJournal<'_>,
        leg: Leg,
    ) -> Result<SendChange, Error> {
        let relation = self.relation_to(prior)?;
        if journal.recovery.chain_id() != self.selection.chain_id {
            return Err(Error::Selection);
        }
        let header = retained_header(journal, leg)?;
        Ok(SendChange {
            relation,
            before: prior.membership(&header)?,
            after: self.membership(&header)?,
        })
    }
}

fn checked_membership(
    momentums: &[CheckedMomentum],
    header: &AccountHeader,
) -> Result<AccountMembership, Error> {
    Ok(match account_position(momentums, header)? {
        None => AccountMembership::Unobserved,
        Some((momentum, candidate)) if candidate == header => {
            AccountMembership::Included { momentum }
        }
        Some((momentum, candidate)) => AccountMembership::DifferentBlock {
            momentum,
            block_hash: candidate.hash,
        },
    })
}

fn account_position<'a>(
    momentums: &'a [CheckedMomentum],
    header: &AccountHeader,
) -> Result<Option<(MomentumId, &'a AccountHeader)>, Error> {
    let mut matches = momentums.iter().flat_map(|momentum| {
        momentum
            .content
            .iter()
            .filter(|candidate| {
                candidate.address == header.address && candidate.height == header.height
            })
            .map(|candidate| (momentum.id, candidate))
    });
    let found = matches.next();
    if matches.next().is_some() {
        return Err(Error::AmbiguousMembership);
    }
    Ok(found)
}

fn compare_momentum_sequences(
    mut common_tip: MomentumId,
    left: impl ExactSizeIterator<Item = MomentumId>,
    right: impl ExactSizeIterator<Item = MomentumId>,
) -> BranchComparison {
    let relation = match left.len().cmp(&right.len()) {
        std::cmp::Ordering::Equal => Relation::Same,
        std::cmp::Ordering::Greater => Relation::Extension,
        std::cmp::Ordering::Less => Relation::ShorterPrefix,
    };
    for (left, right) in left.zip(right) {
        if left != right {
            return BranchComparison {
                relation: Relation::Fork,
                common_tip,
            };
        }
        common_tip = left;
    }
    BranchComparison {
        relation,
        common_tip,
    }
}

pub(crate) fn retained_header(
    journal: &RecoveryJournal<'_>,
    leg: Leg,
) -> Result<AccountHeader, Error> {
    retained_send(journal, leg).map(|send| send.header)
}

pub(crate) struct RetainedSend {
    pub(crate) header: AccountHeader,
    pub(crate) acknowledged: MomentumId,
    pub(crate) amount: [u8; 32],
    pub(crate) previous_hash: Option<Hash>,
}

impl RetainedSend {
    fn predecessor(&self) -> Result<Option<AccountHeader>, Error> {
        let hash = self.previous_hash.ok_or(Error::Selection)?;
        match (self.header.height, hash == [0; 32]) {
            (1, true) => Ok(None),
            (2.., false) => Ok(Some(AccountHeader {
                address: self.header.address,
                height: self.header.height - 1,
                hash,
            })),
            _ => Err(Error::Selection),
        }
    }
}

pub(crate) fn retained_send(
    journal: &RecoveryJournal<'_>,
    leg: Leg,
) -> Result<RetainedSend, Error> {
    retained_send_in(journal.evidence(), leg)
}

pub(crate) fn retained_send_in(
    journal: JournalEvidence<'_>,
    leg: Leg,
) -> Result<RetainedSend, Error> {
    journal.log.check().map_err(Error::Journal)?;
    let original = match leg {
        Leg::Long => journal.state.long.as_ref().ok_or(Error::MissingSend)?,
        Leg::Short => match &journal.state.short.as_ref().ok_or(Error::MissingSend)?.1 {
            ShortEvidence::Original(original) => original,
            ShortEvidence::Rpc {
                block_json,
                capture_digest,
                block_hash,
            } => {
                return rpc::with_verified(block_json, capture_digest, block_hash, |send| {
                    let (address, height) = send.account_position();
                    let (hash, ack_height) = send.acknowledgement();
                    Ok(RetainedSend {
                        header: AccountHeader {
                            address,
                            height,
                            hash: *send.block_hash(),
                        },
                        acknowledged: MomentumId {
                            height: ack_height,
                            hash,
                        },
                        amount: *send.amount(),
                        previous_hash: None,
                    })
                })
                .map_err(Error::Journal);
            }
        },
    };
    let send = original.verify().map_err(Error::Journal)?;
    let (address, height) = send.account_position();
    let (hash, ack_height) = send.acknowledgement();
    Ok(RetainedSend {
        header: AccountHeader {
            address,
            height,
            hash: *send.block_hash(),
        },
        acknowledged: MomentumId {
            height: ack_height,
            hash,
        },
        amount: *send.amount(),
        previous_hash: Some(*send.previous_hash()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_context_predecessor_requires_a_consistent_account_height_and_hash() {
        let mut send = RetainedSend {
            header: AccountHeader {
                address: [2; 20],
                height: 1,
                hash: [3; 32],
            },
            acknowledged: MomentumId {
                height: 4,
                hash: [4; 32],
            },
            amount: [0; 32],
            previous_hash: Some([0; 32]),
        };
        assert_eq!(send.predecessor().unwrap(), None);
        send.previous_hash = Some([1; 32]);
        assert!(matches!(send.predecessor(), Err(Error::Selection)));
        send.header.height = 9;
        assert_eq!(
            send.predecessor().unwrap(),
            Some(AccountHeader {
                address: [2; 20],
                height: 8,
                hash: [1; 32]
            })
        );
        send.previous_hash = Some([0; 32]);
        assert!(matches!(send.predecessor(), Err(Error::Selection)));
        send.header.height = 0;
        assert!(matches!(send.predecessor(), Err(Error::Selection)));
    }

    #[test]
    fn fork_comparison_keeps_only_the_common_momentum_prefix() {
        let anchor = MomentumId {
            height: 100,
            hash: [1; 32],
        };
        let common = MomentumId {
            height: 101,
            hash: [2; 32],
        };
        let left_tip = MomentumId {
            height: 102,
            hash: [3; 32],
        };
        let right_tip = MomentumId {
            height: 102,
            hash: [4; 32],
        };
        let model = |tip| {
            fixture_model_window(69, anchor, &[(common, 1, Vec::new()), (tip, 2, Vec::new())])
        };
        let left = model(left_tip);
        let mut right = model(right_tip);
        right.selection.source_id = [2; 32];
        assert!(matches!(
            left.compare_sources(&right),
            Err(Error::ProducerPins)
        ));
        let expected = BranchComparison {
            relation: Relation::Fork,
            common_tip: common,
        };
        assert_eq!(left.compare_branch(&right).unwrap(), expected);
        assert_eq!(right.compare_branch(&left).unwrap(), expected);
    }

    #[test]
    fn reconciles_an_account_header_through_loss_and_a_different_block() {
        let anchor = MomentumId {
            height: 100,
            hash: [1; 32],
        };
        let first = MomentumId {
            height: 101,
            hash: [2; 32],
        };
        let included = MomentumId {
            height: 102,
            hash: [3; 32],
        };
        let replaced = MomentumId {
            height: 102,
            hash: [4; 32],
        };
        let wanted = AccountHeader {
            address: [5; 20],
            height: 6,
            hash: [7; 32],
        };
        let other = AccountHeader {
            hash: [8; 32],
            ..wanted
        };
        let history = |rows: &[_]| fixture_model_window(69, anchor, rows);
        let full = history(&[(first, 1, Vec::new()), (included, 2, vec![wanted])]);
        let prefix = history(&[(first, 1, Vec::new())]);
        let fork = history(&[(first, 1, Vec::new()), (replaced, 2, vec![other])]);
        let before = AccountMembership::Included { momentum: included };
        assert_eq!(
            prefix.reconcile_header(&full, &wanted).unwrap(),
            MembershipChange {
                relation: Relation::ShorterPrefix,
                before,
                after: AccountMembership::Unobserved,
            }
        );
        assert_eq!(
            fork.reconcile_header(&full, &wanted).unwrap(),
            MembershipChange {
                relation: Relation::Fork,
                before,
                after: AccountMembership::DifferentBlock {
                    momentum: replaced,
                    block_hash: other.hash
                },
            }
        );
        assert_eq!(
            full.reconcile_header(&prefix, &wanted).unwrap(),
            MembershipChange {
                relation: Relation::Extension,
                before: AccountMembership::Unobserved,
                after: before,
            }
        );
    }

    #[test]
    fn sender_progress_keeps_higher_observed_height_separate_from_exact_membership() {
        let anchor = MomentumId {
            height: 100,
            hash: [1; 32],
        };
        let first = MomentumId {
            height: 101,
            hash: [2; 32],
        };
        let second = MomentumId {
            height: 102,
            hash: [3; 32],
        };
        let retained = AccountHeader {
            address: [4; 20],
            height: 6,
            hash: [5; 32],
        };
        let predecessor = AccountHeader {
            height: 5,
            hash: [6; 32],
            ..retained
        };
        let successor = AccountHeader {
            height: 7,
            hash: [7; 32],
            ..retained
        };
        let unrelated = AccountHeader {
            address: [8; 20],
            height: 100,
            hash: [8; 32],
        };
        let prefix = fixture_model_window(69, anchor, &[(first, 1, vec![predecessor, unrelated])]);
        let advanced = fixture_model_window(
            69,
            anchor,
            &[
                (first, 1, vec![predecessor, unrelated]),
                (second, 2, vec![successor]),
            ],
        );
        assert_eq!(
            prefix.sender_progress(&retained).unwrap(),
            SenderProgress {
                membership: AccountMembership::Unobserved,
                highest_observed: Some((first, predecessor)),
            }
        );
        assert_eq!(
            advanced.sender_progress(&retained).unwrap(),
            SenderProgress {
                membership: AccountMembership::Unobserved,
                highest_observed: Some((second, successor)),
            }
        );

        let other = AccountHeader {
            hash: [9; 32],
            ..retained
        };
        let replaced = fixture_model_window(
            69,
            anchor,
            &[(first, 1, vec![other]), (second, 2, vec![successor])],
        );
        assert_eq!(
            replaced.sender_progress(&retained).unwrap(),
            SenderProgress {
                membership: AccountMembership::DifferentBlock {
                    momentum: first,
                    block_hash: other.hash
                },
                highest_observed: Some((second, successor)),
            }
        );

        let ambiguous = fixture_model_window(
            69,
            anchor,
            &[(first, 1, vec![successor]), (second, 2, vec![successor])],
        );
        assert!(matches!(
            ambiguous.sender_progress(&retained),
            Err(Error::AmbiguousMembership)
        ));
    }
}
