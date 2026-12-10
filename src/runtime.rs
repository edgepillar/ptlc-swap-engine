//! The swap runtime: one role's loop over its session, its NoM node and its
//! peer transport.
//!
//! Each round journals a tick, then carries out what the session requests
//! until it requests nothing new:
//!
//! - **Messages.** Drafts are built and signed here, journaled as `Sent`, and
//!   then delivered. After a restart every journaled message is delivered
//!   again.
//! - **Chain sends.** A send is built on the account frontier, paid with
//!   fused plasma, signed, journaled as `Prepared` with its exact wire bytes,
//!   and then published. While the session still requests it, those bytes are
//!   published again; the runtime never signs a second block for one intent.
//!   It prepares a new block only when every requested send it prepared
//!   earlier is known to the node, so blocks keep their heights.
//! - **Observation.** Entries, confirmations, peer messages and the
//!   recipient's Unlock sends are read and fed to the session as events.
//!
//! Each round also receives the PTLC contract's payouts and refunds to the
//! account. The MVP runs on local development networks only: it refuses
//! chain identifier 1, a node on another chain or genesis than the agreement
//! names, and a block that would need proof-of-work plasma.

pub mod keystore;
pub mod mailbox;
pub mod tcp;

use serde_json::Value;

use crate::{
    http::HttpError,
    nom::{
        Address, Hash, PTLC_CONTRACT, ZNN,
        abi::{self, AbiError, PointType},
        amount_from_u128,
        block::{BlockError, SignedBlock, Template, USER_RECEIVE, USER_SEND},
        client::{NomClient, NomError, ObservedBlock},
    },
    peer::envelope::{Envelope, EnvelopeError},
    rpc::{as_amount, as_bech32, decode64},
    session::{
        Action, Draft, EntryView, Event, Fault, Intent, LegId, Publish, Role, Session, Summary,
        Watch, Witness,
        journal::{JournalError, SessionJournal},
        message::Body,
        v1a::{self, SignError},
    },
};
use keystore::Keystore;
use mailbox::Transport;

/// The first four bytes of the PTLC contract's Unlock call data.
const UNLOCK_SELECTOR: [u8; 4] = [0xd3, 0x37, 0x91, 0xd3];
/// Blocks read per request when looking for Unlock sends.
const SCAN_PAGE: u64 = 64;

#[derive(Debug)]
pub enum RuntimeError {
    Journal(JournalError),
    Chain(NomError),
    Transport(std::io::Error),
    Envelope(EnvelopeError),
    Block(BlockError),
    Abi(AbiError),
    Sign(SignError),
    /// The keystore does not hold this session's keys.
    Keys,
    /// The node is on mainnet, or on another chain or genesis than the
    /// agreement names.
    Network,
    /// The block would need proof-of-work plasma, or more fused plasma than
    /// the account has.
    Plasma,
    /// The session refused an event that this runtime produced.
    Fault(Fault),
}

impl From<JournalError> for RuntimeError {
    fn from(error: JournalError) -> Self {
        match error {
            JournalError::Fault(fault) => Self::Fault(fault),
            error => Self::Journal(error),
        }
    }
}

impl From<NomError> for RuntimeError {
    fn from(error: NomError) -> Self {
        Self::Chain(error)
    }
}

impl From<std::io::Error> for RuntimeError {
    fn from(error: std::io::Error) -> Self {
        Self::Transport(error)
    }
}

/// The state after one round.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    pub summary: Summary,
    /// Contract sends to the account that still await a receive block.
    pub payouts_pending: bool,
}

impl Progress {
    /// The session requests nothing and every payout was received.
    pub fn finished(&self) -> bool {
        self.summary.done && !self.payouts_pending
    }
}

pub struct Runtime<T: Transport> {
    journal: SessionJournal,
    keys: Keystore,
    client: NomClient,
    transport: T,
    /// Next height to read in the unlocking account's chain.
    scan_from: u64,
    /// A receive block published this run and not yet confirmed.
    receiving: Option<Hash>,
    notes: Vec<String>,
    /// A crash test aid: abort the process right after this journal write.
    abort_after: Option<AbortAfter>,
    /// Events journaled by this process.
    written: usize,
}

/// When a kill harness wants the process to stop, simulating a crash between
/// a durable journal write and the action that follows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbortAfter {
    /// After the n-th event this process journals, counting from one.
    Records(usize),
    /// After journaling the prepared bytes of this send.
    Prepared(Intent),
}

fn short(hash: &Hash) -> String {
    crate::session::wire::hex::encode(&hash[..6])
}

impl<T: Transport> Runtime<T> {
    /// Bind the journal, keys, node and transport after checking that they
    /// belong together, then deliver every journaled message again.
    pub fn new(
        journal: SessionJournal,
        keys: Keystore,
        client: NomClient,
        transport: T,
    ) -> Result<Self, RuntimeError> {
        let session = journal.session();
        let role = session.role();
        let agreement = session.agreement();
        let party = agreement.party(role);
        let funded = match role {
            Role::Alice => LegId::Long,
            Role::Bob => LegId::Short,
        };
        let adaptor_ok = match role {
            Role::Alice => keys.adaptor() == Some(agreement.adaptor),
            Role::Bob => keys.adaptor().is_none(),
        };
        if keys.role() != role
            || keys.identity().verifying_key().to_bytes() != party.identity
            || keys.account().address() != party.account
            || keys.lock().verification_key().to_bytes() != agreement.leg(funded).lock_key
            || !adaptor_ok
        {
            return Err(RuntimeError::Keys);
        }
        let head = client.frontier_momentum()?;
        if agreement.chain_id == 1
            || head.chain_id != agreement.chain_id
            || client.genesis_hash()? != agreement.genesis
        {
            return Err(RuntimeError::Network);
        }
        let mut runtime = Self {
            journal,
            keys,
            client,
            transport,
            scan_from: 1,
            receiving: None,
            notes: Vec::new(),
            abort_after: None,
            written: 0,
        };
        let sent = runtime.journal.sent().to_vec();
        for (sequence, body) in sent.into_iter().enumerate() {
            runtime.deliver(sequence as u64, body)?;
        }
        Ok(runtime)
    }

    pub fn session(&self) -> &Session {
        self.journal.session()
    }

    /// Notes about what the runtime did since the last call.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    fn role(&self) -> Role {
        self.session().role()
    }

    /// Abort the process at a chosen journal write, as a crash test aid. The
    /// abort skips every destructor and buffered write, like `SIGKILL`.
    pub fn abort_after(&mut self, point: AbortAfter) {
        self.abort_after = Some(point);
    }

    fn record(&mut self, event: Event, now: i64) -> Result<bool, RuntimeError> {
        let changed = self.journal.record(&event, now)?;
        if changed {
            self.written += 1;
            let reached = match self.abort_after {
                Some(AbortAfter::Records(count)) => self.written == count,
                Some(AbortAfter::Prepared(intent)) => {
                    matches!(event, Event::Prepared { intent: prepared, .. } if prepared == intent)
                }
                None => false,
            };
            if reached {
                std::process::abort();
            }
        }
        Ok(changed)
    }

    /// Run one round at time `now`.
    pub fn round(&mut self, now: i64) -> Result<Progress, RuntimeError> {
        self.record(Event::Tick, now)?;
        for _ in 0..32 {
            let mut changed = false;
            for action in self.session().actions() {
                if self.execute(action, now)? {
                    changed = true;
                    break;
                }
            }
            if !changed {
                break;
            }
        }
        let payouts_pending = self.receive_payouts()? | self.payouts_owed()?;
        Ok(Progress {
            summary: self.session().summary(),
            payouts_pending,
        })
    }

    fn execute(&mut self, action: Action, now: i64) -> Result<bool, RuntimeError> {
        match action {
            Action::Send(draft) => {
                let body = self.build(draft)?;
                let changed = self.record(Event::Sent { body: body.clone() }, now)?;
                let sequence = self.journal.sent().len() as u64 - 1;
                self.deliver(sequence, body)?;
                self.notes.push(match draft {
                    Draft::LongFunded { entry_id } => {
                        format!("sent LongFunded {}", short(&entry_id))
                    }
                    Draft::ShortFunded { entry_id } => {
                        format!("sent ShortFunded {}", short(&entry_id))
                    }
                    draft => format!("sent {draft:?}"),
                });
                Ok(changed)
            }
            Action::Publish(publish) => self.publish(publish, now),
            Action::Watch(Watch::Peer) => self.receive_messages(now),
            Action::Watch(Watch::Entry { leg, id }) => {
                let entry = self.client.ptlc_entry(&id)?;
                let entry = entry.as_ref().map(EntryView::from);
                self.record(Event::Entry { leg, id, entry }, now)
            }
            Action::Watch(Watch::Confirmation { intent, hash }) => {
                let required = self.session().agreement().confirmations;
                let confirmation = self
                    .client
                    .account_block(&hash)?
                    .and_then(|block| block.confirmation)
                    .filter(|confirmation| confirmation.confirmations >= required);
                match confirmation {
                    Some(confirmation) => {
                        self.notes.push(format!("{intent:?} confirmed"));
                        self.record(
                            Event::Confirmed {
                                intent,
                                momentum_timestamp: confirmation.momentum_timestamp,
                            },
                            now,
                        )
                    }
                    None => Ok(false),
                }
            }
            Action::Watch(Watch::Unlocks { leg, id }) => self.scan_unlocks(leg, id, now),
        }
    }

    fn build(&self, draft: Draft) -> Result<Body, RuntimeError> {
        let agreement = self.session().agreement();
        let funded = |leg, entry_id: Hash| {
            v1a::pre_sign(
                agreement,
                leg,
                &entry_id,
                self.keys.lock(),
                &keystore::random()?,
            )
            .map_err(RuntimeError::Sign)
        };
        Ok(match draft {
            Draft::Offer => Body::Offer {
                agreement: Box::new(agreement.clone()),
            },
            Draft::Accept => Body::Accept,
            Draft::LongFunded { entry_id } => Body::LongFunded {
                entry_id,
                pre_signature: funded(LegId::Long, entry_id)?,
            },
            Draft::ShortFunded { entry_id } => Body::ShortFunded {
                entry_id,
                pre_signature: funded(LegId::Short, entry_id)?,
            },
            Draft::Abort { reason } => Body::Abort { reason },
        })
    }

    fn deliver(&mut self, sequence: u64, body: Body) -> Result<(), RuntimeError> {
        let envelope = Envelope::seal(
            self.keys.identity(),
            self.session().agreement(),
            self.role(),
            sequence,
            body,
        )
        .map_err(RuntimeError::Envelope)?;
        self.transport.send(&envelope)?;
        Ok(())
    }

    fn receive_messages(&mut self, now: i64) -> Result<bool, RuntimeError> {
        let mut changed = false;
        for envelope in self.transport.receive()? {
            let agreement = self.session().agreement();
            let body = match envelope.open(agreement, self.role().peer()) {
                // The Offer started this session already.
                Ok(Body::Offer { .. }) => continue,
                Ok(body) => body.clone(),
                Err(error) => {
                    self.notes.push(format!("ignored a message: {error:?}"));
                    continue;
                }
            };
            match self.record(Event::Received { body }, now) {
                Ok(applied) => changed |= applied,
                // A message this role never receives changes nothing.
                Err(RuntimeError::Fault(fault)) => {
                    self.notes.push(format!("ignored a message: {fault:?}"));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(changed)
    }

    /// Whether every send the session still requests and this runtime
    /// prepared is known to the node, so a new block can follow it.
    fn ready_to_prepare(&self) -> Result<bool, RuntimeError> {
        if self.receiving.is_some() {
            return Ok(false);
        }
        let requested: Vec<_> = self
            .session()
            .actions()
            .into_iter()
            .filter_map(|action| match action {
                Action::Publish(publish) => Some(publish.intent()),
                _ => None,
            })
            .collect();
        for send in self.journal.prepared_sends() {
            if !send.confirmed
                && requested.contains(&send.intent)
                && self.client.account_block(&send.hash)?.is_none()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Fill and sign a block of this account on its current frontier.
    fn sign(
        &self,
        template: impl FnOnce(crate::nom::block::Position) -> Template,
    ) -> Result<SignedBlock, RuntimeError> {
        let account = self.keys.account();
        let address = account.address();
        let chain_id = self.session().agreement().chain_id;
        let unpaid = template(self.client.next_position(chain_id, &address)?);
        let quote = self.client.plasma_quote(
            &address,
            unpaid.block_type,
            &unpaid.to_address,
            &unpaid.data,
        )?;
        if quote.required_difficulty != 0 || quote.available < quote.required_fused {
            return Err(RuntimeError::Plasma);
        }
        account
            .sign(unpaid.with_fused_plasma(quote.required_fused))
            .map_err(RuntimeError::Block)
    }

    fn publish(&mut self, publish: Publish, now: i64) -> Result<bool, RuntimeError> {
        let intent = publish.intent();
        if let Some(signed) = self.journal.prepared(intent) {
            let signed = signed.to_vec();
            self.republish(&signed);
            return Ok(false);
        }
        if !self.ready_to_prepare()? {
            return Ok(false);
        }
        let agreement = self.session().agreement().clone();
        let (amount, token, data) = match publish {
            Publish::Create { leg } => {
                let terms = agreement.leg(leg);
                let recipient = match leg {
                    LegId::Long => agreement.bob.account,
                    LegId::Short => agreement.alice.account,
                };
                (
                    amount_from_u128(terms.amount),
                    terms.token,
                    abi::create(terms.expiry, PointType::Bip340, &terms.lock_key, &recipient)
                        .map_err(RuntimeError::Abi)?,
                )
            }
            Publish::Unlock {
                leg,
                entry_id,
                witness,
            } => {
                let signature = match witness {
                    Witness::Signature(signature) => signature,
                    Witness::CompleteWithSecret { pre_signature } => {
                        let secret = self.keys.adaptor_secret().ok_or(RuntimeError::Keys)?;
                        v1a::complete(&agreement, leg, &entry_id, &pre_signature, &secret)
                            .map_err(RuntimeError::Sign)?
                    }
                };
                (
                    [0; 32],
                    ZNN,
                    abi::unlock(&entry_id, PointType::Bip340, &signature)
                        .map_err(RuntimeError::Abi)?,
                )
            }
            Publish::Reclaim { entry_id, .. } => ([0; 32], ZNN, abi::reclaim(&entry_id)),
        };
        let block =
            self.sign(|position| Template::send(position, PTLC_CONTRACT, amount, token, data))?;
        let signed = serde_json::to_vec(&block.rpc_json()).map_err(|_| RuntimeError::Network)?;
        let changed = self.record(
            Event::Prepared {
                intent,
                hash: block.hash(),
                signed: signed.clone(),
            },
            now,
        )?;
        self.notes
            .push(format!("prepared {intent:?} {}", short(&block.hash())));
        self.republish(&signed);
        Ok(changed)
    }

    /// Publish journaled bytes. A node that already holds the block, or that
    /// refuses it now, does not stop the round: the session keeps the
    /// request and the next round tries again.
    fn republish(&mut self, signed: &[u8]) {
        if let Err(error) = self.client.publish_raw(signed) {
            let hash = serde_json::from_slice::<Value>(signed)
                .ok()
                .and_then(|block| block["hash"].as_str().map(str::to_owned))
                .unwrap_or_default();
            let known = crate::rpc::as_hex::<32>(&hash)
                .ok()
                .and_then(|hash| self.client.account_block(&hash).ok().flatten())
                .is_some();
            if !known {
                self.notes.push(format!("publish refused: {error:?}"));
            }
        }
    }

    /// Feed every Unlock send for `id` that the leg's recipient published.
    fn scan_unlocks(&mut self, leg: LegId, id: Hash, now: i64) -> Result<bool, RuntimeError> {
        let agreement = self.session().agreement();
        let unlocker = match leg {
            LegId::Long => agreement.bob.account,
            LegId::Short => agreement.alice.account,
        };
        let mut changed = false;
        let mut first_unconfirmed = None;
        let mut next = self.scan_from;
        loop {
            let blocks = self
                .client
                .account_blocks_by_height(&unlocker, next, SCAN_PAGE)?;
            let count = blocks.len() as u64;
            for block in blocks {
                next = next.max(block.height + 1);
                if block.confirmation.is_none() {
                    first_unconfirmed.get_or_insert(block.height);
                }
                if let Some(event) = unlock_event(leg, &id, &unlocker, &block) {
                    changed |= self.record(event, now)?;
                }
            }
            if count < SCAN_PAGE {
                break;
            }
        }
        // Read unconfirmed blocks again until their confirmation is known.
        self.scan_from = first_unconfirmed.unwrap_or(next);
        Ok(changed)
    }

    /// Whether the contract still owes this account a payout or refund for a
    /// confirmed send of ours: it has not received the send yet, or a send it
    /// made in return has no receive block yet. This survives restarts,
    /// because the node links each send to the block that received it.
    fn payouts_owed(&self) -> Result<bool, RuntimeError> {
        let address = crate::nom::encode::address(&self.keys.account().address());
        for send in self.journal.prepared_sends() {
            if !send.confirmed {
                continue;
            }
            let Some(block) = self.client.account_block(&send.hash)? else {
                return Ok(true);
            };
            let Some(sent) = json(&block) else {
                return Ok(true);
            };
            let received = &sent["pairedAccountBlock"];
            if received.is_null() {
                return Ok(true);
            }
            let returned = received["descendantBlocks"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            for payout in returned {
                if payout["toAddress"].as_str() != Some(address.as_str())
                    || payout["amount"].as_str() == Some("0")
                {
                    continue;
                }
                let Some(hash) = payout["hash"]
                    .as_str()
                    .and_then(|hash| crate::rpc::as_hex::<32>(hash).ok())
                else {
                    return Ok(true);
                };
                let paid = self
                    .client
                    .account_block(&hash)?
                    .and_then(|block| json(&block))
                    .is_some_and(|payout| !payout["pairedAccountBlock"].is_null());
                if !paid {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Receive the PTLC contract's sends to this account, one block at a time.
    /// Returns whether any remain.
    fn receive_payouts(&mut self) -> Result<bool, RuntimeError> {
        if let Some(hash) = self.receiving {
            let confirmed = self
                .client
                .account_block(&hash)?
                .is_some_and(|block| block.confirmation.is_some());
            if !confirmed {
                return Ok(true);
            }
            self.receiving = None;
        }
        let address = self.keys.account().address();
        let pending: Vec<ObservedBlock> = self
            .client
            .unreceived_blocks(&address, 0, 16)?
            .into_iter()
            .filter(|block| sender(block) == Some(PTLC_CONTRACT))
            .collect();
        let Some(payout) = pending.first() else {
            return Ok(false);
        };
        if !self.ready_to_prepare()? {
            return Ok(true);
        }
        let from = payout.hash;
        let block = self.sign(|position| Template::receive(position, from))?;
        debug_assert_eq!(block.template().block_type, USER_RECEIVE);
        self.client.publish(&block)?;
        self.receiving = Some(block.hash());
        self.notes
            .push(format!("receiving payout {}", short(&from)));
        Ok(true)
    }
}

fn json(block: &ObservedBlock) -> Option<Value> {
    serde_json::from_str(block.json.get()).ok()
}

fn sender(block: &ObservedBlock) -> Option<Address> {
    as_bech32(json(block)?["address"].as_str()?, "z").ok()
}

/// The event for a user send from `unlocker` to the PTLC contract whose call
/// is an Unlock of `id`.
fn unlock_event(leg: LegId, id: &Hash, unlocker: &Address, block: &ObservedBlock) -> Option<Event> {
    let json = json(block)?;
    if json["blockType"].as_u64()? != USER_SEND
        || as_bech32::<20>(json["address"].as_str()?, "z").ok()? != *unlocker
        || as_bech32::<20>(json["toAddress"].as_str()?, "z").ok()? != PTLC_CONTRACT
    {
        return None;
    }
    let data = match json["data"].as_str() {
        Some(text) => decode64(text).ok()?,
        None => Vec::new(),
    };
    if data.get(..4)? != UNLOCK_SELECTOR || data.get(4..36)? != id {
        return None;
    }
    Some(Event::UnlockSend {
        leg,
        hash: block.hash,
        sender: *unlocker,
        amount: as_amount(json["amount"].as_str()?).ok()?,
        data,
        confirmed_at: block
            .confirmation
            .as_ref()
            .map(|confirmation| confirmation.momentum_timestamp),
    })
}

impl From<HttpError> for RuntimeError {
    fn from(error: HttpError) -> Self {
        Self::Chain(NomError::Http(error))
    }
}

#[cfg(test)]
mod tests;
