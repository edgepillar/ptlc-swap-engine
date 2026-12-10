use std::{
    num::NonZeroU64,
    path::{Path, PathBuf},
};

use ptlc_swap_engine::{
    PreparedTerms, RecoveryJournal,
    bitcoin::nom_point_lock::{Capture, MAX_CAPTURE_BYTES, Terms, unlock::Method},
    exchange::{
        LegEvidence,
        resolution::{
            Evidence,
            review::{
                ArchivedShortHandoff, ArchivedShortHandoffError, ArchivedShortReceive,
                CaptureTimingPolicy, ShortSendConfirmation, archived_short_handoff,
            },
        },
    },
    funding::Deposit,
    payout::{Asset, ContractExecution, archive as credit},
    scan::{MAX_REPLY_BYTES, MAX_REQUEST_BYTES, ScanError},
    view::{
        self, AccountBlockExchange, AccountHeader, ArchivedAccountSendError, MomentumId,
        PinnedArchive, ProducerPin, ProducerPins, Relation, Selection,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    config::{self, Agreement, Hex, History, Momentum, hex},
    observation_report::{membership_status, momentum},
    receipt::{self, NOM_MOMENTUM_ARCHIVE},
    report,
};

mod account_capture_binding;
mod candidate_observation;
mod fixed_recipient_settlement;
use account_capture_binding::AccountCaptureBinding;
use candidate_observation::CandidateObservation;
use fixed_recipient_settlement::FixedRecipientSettlement;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    chain_id: u64,
    history: History,
    producer_selection: Hex<32>,
    producer_genesis_sha256: Option<Hex<32>>,
    request_id: u64,
    request: PathBuf,
    reply: PathBuf,
    exchange_sha256: Option<ExchangeDigests>,
    corroborating_exchange: Option<CorroboratingExchange>,
    required_corroborating_source: Option<Hex<32>>,
    first_page_end: Option<Momentum>,
    #[serde(default)]
    continuation_pages: Vec<CapturePin>,
    earlier: Momentum,
    end: Momentum,
    headers: Vec<Header>,
    genesis_producers: Option<CapturePin>,
    candidate_observation: Option<CandidateObservation>,
    point_lock_credit: Option<PointLockCredit>,
    fixed_recipient_settlement: Option<FixedRecipientSettlement>,
    short_handoff: Option<ShortHandoff>,
    signed_account_send: Option<SignedAccountSend>,
    account_capture_binding: Option<AccountCaptureBinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeDigests {
    request: Hex<32>,
    reply: Hex<32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorroboratingExchange {
    source_id: Hex<32>,
    request_id: u64,
    request: PathBuf,
    reply: PathBuf,
    exchange_sha256: ExchangeDigests,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContinuationPage {
    schema: String,
    chain_id: u64,
    history: History,
    end: Momentum,
    request_id: u64,
    request: PathBuf,
    reply: PathBuf,
    exchange_sha256: ExchangeDigests,
    producer_selection: Hex<32>,
    producer_genesis_sha256: Option<Hex<32>>,
    corroborating_exchange: Option<CorroboratingExchange>,
}

struct ArchiveExchange {
    request: Vec<u8>,
    reply: Vec<u8>,
    request_sha256: [u8; 32],
    reply_sha256: [u8; 32],
}

impl ArchiveExchange {
    fn read(
        request: &Path,
        reply: &Path,
        expected: Option<&ExchangeDigests>,
    ) -> Result<Self, &'static str> {
        let request =
            config::read_bounded(request, MAX_REQUEST_BYTES).map_err(|_| "archive_request_read")?;
        let reply =
            config::read_bounded(reply, MAX_REPLY_BYTES).map_err(|_| "archive_reply_read")?;
        let request_sha256 = Sha256::digest(&request).into();
        let reply_sha256 = Sha256::digest(&reply).into();
        if let Some(expected) = expected {
            if expected.request.0 != request_sha256 || expected.reply.0 != reply_sha256 {
                return Err("archive_exchange_digest");
            }
        }
        Ok(Self {
            request,
            reply,
            request_sha256,
            reply_sha256,
        })
    }

    fn verify(
        &self,
        selection: Selection,
        end: MomentumId,
        producers: &ProducerPins,
    ) -> Result<PinnedArchive, &'static str> {
        view::verify_pinned_archive_exchange(selection, end, &self.request, &self.reply, producers)
            .map_err(|error| match error {
                view::Error::Rpc(ScanError::ReplyBinding) => "archive_exchange_binding",
                _ => "archive_window",
            })
    }
}

impl CorroboratingExchange {
    fn verify(
        &self,
        primary: Selection,
        end: MomentumId,
        pins: &[ProducerPin],
        archive: &PinnedArchive,
    ) -> Result<Value, &'static str> {
        if self.source_id.0 == primary.source_id || self.request_id == primary.first_request_id {
            return Err("corroborating_exchange_selection");
        }
        let selection = Selection {
            source_id: self.source_id.0,
            first_request_id: self.request_id,
            ..primary
        };
        let producers =
            ProducerPins::new(selection, pins).map_err(|_| "corroborating_exchange_selection")?;
        let exchange =
            ArchiveExchange::read(&self.request, &self.reply, Some(&self.exchange_sha256))
                .map_err(|_| "corroborating_exchange_read_or_digest")?;
        let peer = exchange
            .verify(selection, end, &producers)
            .map_err(|_| "corroborating_archive")?;
        let compared = archive
            .compare_identifiers(&peer)
            .map_err(|_| "corroborating_archive")?;
        if compared.relation != Relation::Same || compared.common_tip != end {
            return Err("corroborating_archive");
        }
        Ok(
            json!({"status":"matching_signed_prefix", "source_id":hex(&selection.source_id),
            "source_identity":"operator_selected", "request_id":selection.first_request_id,
            "request_sha256":hex(&exchange.request_sha256), "reply_sha256":hex(&exchange.reply_sha256),
            "producer_selection":hex(&producers.digest()), "common_tip":momentum(compared.common_tip)}),
        )
    }
}

fn verify_corroboration(
    peer: Option<&CorroboratingExchange>,
    required_source: Option<[u8; 32]>,
    selection: Selection,
    end: MomentumId,
    pins: &[ProducerPin],
    archive: &PinnedArchive,
) -> Result<Option<Value>, &'static str> {
    if required_source
        .is_some_and(|source| peer.as_ref().map(|peer| peer.source_id.0) != Some(source))
    {
        return Err("corroborating_exchange_coverage");
    }
    peer.map(|peer| peer.verify(selection, end, pins, archive))
        .transpose()
}

fn genesis_producers(
    producers: &ProducerPins,
    genesis: &[u8],
    digest: [u8; 32],
) -> Result<Value, &'static str> {
    let reviewed = producers
        .verify_genesis_producers(genesis, digest)
        .map_err(|error| match error {
            view::Error::GenesisProducerDigest => "genesis_producer_digest",
            view::Error::GenesisProducerIdentity => "genesis_producer_identity",
            _ => "genesis_producer_profile",
        })?;
    Ok(
        json!({"genesis_sha256":hex(&digest), "declared_producers":reviewed.declared_producers,
        "selected_producers":reviewed.selected_producers, "momentum_pins":reviewed.momentum_pins}),
    )
}

fn check_producer_genesis(
    required: Option<Hex<32>>,
    selected: Option<[u8; 32]>,
) -> Result<(), &'static str> {
    if required.is_some_and(|required| required.0 == [0; 32] || Some(required.0) != selected) {
        return Err("archive_producer_genesis_binding");
    }
    Ok(())
}

fn page_report(
    selection: Selection,
    end: MomentumId,
    exchange: &ArchiveExchange,
    producers: &ProducerPins,
) -> Value {
    json!({"anchor":momentum(selection.anchor), "end":momentum(end), "request_id":selection.first_request_id,
        "request_sha256":hex(&exchange.request_sha256), "reply_sha256":hex(&exchange.reply_sha256),
        "producer_selection":hex(&producers.digest())})
}

fn append_continuation(
    archive: &mut PinnedArchive,
    manifest: &CapturePin,
    primary: Selection,
    boundary: MomentumId,
    final_end: MomentumId,
    genesis: Option<(&[u8], [u8; 32])>,
    required_source: Option<[u8; 32]>,
) -> Result<(MomentumId, Value), &'static str> {
    let bytes =
        config::read_config_bytes(&manifest.path).map_err(|_| "archive_page_manifest_read")?;
    if <[u8; 32]>::from(Sha256::digest(&bytes)) != manifest.sha256.0 {
        return Err("archive_page_manifest_digest");
    }
    let page: ContinuationPage =
        serde_json::from_slice(&bytes).map_err(|_| "archive_page_manifest_format")?;
    if page.schema != "ptlc-nom-momentum-page-v1" {
        return Err("archive_page_manifest_schema");
    }
    check_producer_genesis(
        page.producer_genesis_sha256,
        genesis.map(|(_, digest)| digest),
    )?;
    let (anchor, pins) = page.history.selection(page.chain_id);
    let end: MomentumId = page.end.into();
    if anchor.chain_id != primary.chain_id
        || anchor.source_id != primary.source_id
        || anchor.anchor != boundary
        || end.height > final_end.height
    {
        return Err("archive_page_link");
    }
    let selection = Selection {
        anchor: boundary,
        first_request_id: page.request_id,
        ..primary
    };
    let producers = ProducerPins::new(selection, &pins).map_err(|_| "producer_pins")?;
    if producers.digest() != page.producer_selection.0 {
        return Err("producer_selection");
    }
    let exchange = ArchiveExchange::read(&page.request, &page.reply, Some(&page.exchange_sha256))?;
    let checked = exchange.verify(selection, end, &producers)?;
    let mut report = page_report(selection, end, &exchange, &producers);
    report["manifest_sha256"] = json!(hex(&manifest.sha256.0));
    if let Some((bytes, digest)) = genesis {
        report["genesis_producers"] = genesis_producers(&producers, bytes, digest)?;
    }
    if let Some(peer) = verify_corroboration(
        page.corroborating_exchange.as_ref(),
        required_source,
        selection,
        end,
        &pins,
        &checked,
    )? {
        report["corroborating_exchange"] = peer;
    }
    archive
        .append_page(checked)
        .map_err(|_| "archive_page_link")?;
    Ok((end, report))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    address: Hex<20>,
    height: u64,
    hash: Hex<32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedAccountSend {
    block_hash: Hex<32>,
    reply_sha256: Hex<32>,
    request: PathBuf,
    reply: PathBuf,
    contract_receive: Option<ContractReceive>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractReceive {
    block_hash: Hex<32>,
    reply_sha256: Hex<32>,
    request: PathBuf,
    reply: PathBuf,
}

fn account_review_error(error: ArchivedAccountSendError) -> &'static str {
    match error {
        ArchivedAccountSendError::ReplyDigest => "account_reply_digest",
        ArchivedAccountSendError::Exchange(_) => "account_exchange_binding",
        ArchivedAccountSendError::Send(_) => "account_signature",
        ArchivedAccountSendError::Chain => "account_chain",
        ArchivedAccountSendError::Archive(_) => "archive_membership",
        ArchivedAccountSendError::Acknowledgment => "account_acknowledgment",
        ArchivedAccountSendError::ReceiveProfile => "contract_receive_profile",
        ArchivedAccountSendError::ReceiveLink => "contract_receive_link",
        ArchivedAccountSendError::ReceiveContext => "contract_receive_context",
        ArchivedAccountSendError::ReceiveMembership => "contract_receive_membership",
        ArchivedAccountSendError::ReceiveExecutionStatus => "contract_receive_execution_status",
    }
}

impl SignedAccountSend {
    fn review(
        &self,
        archive: &PinnedArchive,
        earlier: MomentumId,
        end: MomentumId,
    ) -> Result<Value, &'static str> {
        let request = config::read_bounded(&self.request, MAX_REQUEST_BYTES)
            .map_err(|_| "account_request_read")?;
        let reply =
            config::read_bounded(&self.reply, MAX_REPLY_BYTES).map_err(|_| "account_reply_read")?;
        let send = AccountBlockExchange {
            block_hash: self.block_hash.0,
            reply_digest: self.reply_sha256.0,
            request: &request,
            reply: &reply,
        };
        let (reviewed, contract_receive) = if let Some(receive) = &self.contract_receive {
            let request = config::read_bounded(&receive.request, MAX_REQUEST_BYTES)
                .map_err(|_| "contract_receive_request_read")?;
            let reply = config::read_bounded(&receive.reply, MAX_REPLY_BYTES)
                .map_err(|_| "contract_receive_reply_read")?;
            let (reviewed, result) = archive
                .review_account_pair(
                    earlier,
                    end,
                    send,
                    AccountBlockExchange {
                        block_hash: receive.block_hash.0,
                        reply_digest: receive.reply_sha256.0,
                        request: &request,
                        reply: &reply,
                    },
                )
                .map_err(account_review_error)?;
            (
                reviewed,
                Some(json!({
                    "account":{"address":hex(&result.header.address),"height":result.header.height,"hash":hex(&result.header.hash)},
                    "execution_context":momentum(result.execution_context), "execution_context_timestamp":result.execution_context_timestamp,
                    "included_at":momentum(result.included_at), "included_at_timestamp":result.included_at_timestamp,
                    "execution_status":match result.execution {
                        ContractExecution::Success => "success",
                        ContractExecution::MethodError => "method_error",
                    },
                    "request_sha256":hex(&Sha256::digest(&request)), "reply_sha256":hex(&receive.reply_sha256.0),
                    "capture_sha256":hex(&result.capture_digest),
                })),
            )
        } else {
            (
                archive
                    .review_account_send(earlier, end, send)
                    .map_err(account_review_error)?,
                None,
            )
        };
        let mut report = json!({
            "account":{"address":hex(&reviewed.header.address),"height":reviewed.header.height,"hash":hex(&reviewed.header.hash)},
            "acknowledged":momentum(reviewed.acknowledged), "acknowledgment_in_archive":reviewed.acknowledgment_in_archive,
            "request_sha256":hex(&Sha256::digest(&request)), "reply_sha256":hex(&self.reply_sha256.0),
            "capture_sha256":hex(&reviewed.capture_digest),
            "through_earlier":membership_status(reviewed.earlier), "through_end":membership_status(reviewed.end),
            "action_permission":"none",
        });
        if let Some(receive) = contract_receive {
            report["contract_receive"] = receive;
        }
        Ok(report)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PointLockCredit {
    entry_id: Hex<32>,
    recipient: Hex<20>,
    funder: Hex<20>,
    expires_at: u64,
    token: Hex<10>,
    amount: Hex<32>,
    point: Hex<33>,
    unlock_hash: Hex<32>,
    create: CapturePin,
    unlock: CapturePin,
    contract_receive: CapturePin,
    recipient_receive: CapturePin,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CapturePin {
    path: PathBuf,
    sha256: Hex<32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShortHandoff {
    agreement: Agreement,
    journal: PathBuf,
    journal_checkpoint: Hex<32>,
    expected_short_block_hash: Option<Hex<32>>,
    timing_policy: CaptureTimingPolicy,
    earlier_reference_time: Option<NonZeroU64>,
    create: HandoffCapture,
    create_receive: HandoffCapture,
    unlock_receive: Option<HandoffCapture>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum HandoffCapture {
    Object(CapturePin),
    Exchange(HandoffExchange),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoffExchange {
    block_hash: Hex<32>,
    request: CapturePin,
    reply: CapturePin,
}

struct CheckedHandoffCapture {
    bytes: Vec<u8>,
    sha256: [u8; 32],
    exchange: Option<Value>,
}

impl HandoffCapture {
    fn read(&self) -> Result<CheckedHandoffCapture, &'static str> {
        match self {
            Self::Object(pin) => Ok(CheckedHandoffCapture {
                bytes: pin.read_handoff_capture(MAX_CAPTURE_BYTES)?,
                sha256: pin.sha256.0,
                exchange: None,
            }),
            Self::Exchange(input) => {
                let request = input.request.read_handoff_capture(MAX_REQUEST_BYTES)?;
                let reply = config::read_bounded(&input.reply.path, MAX_REPLY_BYTES)
                    .map_err(|_| "short_handoff_capture_read")?;
                let exchange = AccountBlockExchange {
                    block_hash: input.block_hash.0,
                    reply_digest: input.reply.sha256.0,
                    request: &request,
                    reply: &reply,
                };
                let object = exchange.selected_object().map_err(|error| match error {
                    ArchivedAccountSendError::ReplyDigest => "short_handoff_capture_digest",
                    _ => "short_handoff_account_exchange",
                })?;
                let bytes = object.get().as_bytes();
                if bytes.len() > MAX_CAPTURE_BYTES {
                    return Err("short_handoff_capture_read");
                }
                Ok(CheckedHandoffCapture {
                    bytes: bytes.to_vec(),
                    sha256: Sha256::digest(bytes).into(),
                    exchange: Some(json!({"block_hash":hex(&input.block_hash.0),
                        "request_sha256":hex(&input.request.sha256.0), "reply_sha256":hex(&input.reply.sha256.0)})),
                })
            }
        }
    }
}

impl CapturePin {
    fn read(&self) -> Result<Vec<u8>, &'static str> {
        config::read_bounded(&self.path, MAX_CAPTURE_BYTES).map_err(|_| "credit_capture_read")
    }

    fn capture<'a>(&self, bytes: &'a [u8]) -> Capture<'a> {
        Capture {
            bytes,
            expected_sha256: self.sha256.0,
        }
    }

    fn read_handoff_capture(&self, limit: usize) -> Result<Vec<u8>, &'static str> {
        let bytes =
            config::read_bounded(&self.path, limit).map_err(|_| "short_handoff_capture_read")?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != self.sha256.0 {
            return Err("short_handoff_capture_digest");
        }
        Ok(bytes)
    }
}

fn short_receive_report(receive: ArchivedShortReceive) -> Value {
    json!({"block_hash":hex(&receive.header.hash), "included_at":momentum(receive.included_at),
    "timestamp":receive.timestamp, "execution_status":match receive.execution {
        ContractExecution::Success => "success",
        ContractExecution::MethodError => "method_error",
    }})
}

fn short_handoff_prefix(
    tip: MomentumId,
    policy: CaptureTimingPolicy,
    reviewed: &ArchivedShortHandoff,
) -> Value {
    let timing = reviewed.timing;
    json!({
        "tip":momentum(tip), "tip_timestamp":timing.tip_timestamp, "age_seconds":timing.age_seconds,
        "funding":reviewed.observation.short.map(|leg| report::funding_status(leg.unlock.funding)),
        "resolution":reviewed.observation.short.map(report::resolution),
        "short_confirmation":report::short_send_confirmation(reviewed.confirmation),
        "short_receive":reviewed.receive.map(short_receive_report),
        "timing_policy":{"reference_time":policy.reference_time.get(),
            "maximum_age_seconds":policy.maximum_age_seconds,
            "long_confirmation_seconds":policy.long_confirmation_seconds.get()},
        "long_confirmation_after_verified_send":timing.window.map(|window|
            report::after_short_send(policy.long_confirmation_seconds, window)),
        "action_permission":"none",
    })
}

impl ShortHandoff {
    fn review(
        &self,
        archive: &PinnedArchive,
        chain_id: u64,
        earlier: MomentumId,
        end: MomentumId,
    ) -> Result<Value, &'static str> {
        if self
            .earlier_reference_time
            .is_some_and(|time| time > self.timing_policy.reference_time)
        {
            return Err("short_handoff_reference_order");
        }
        let (terms, funding, assets) = self.agreement.terms_and_openings();
        if terms.chain_id != chain_id {
            return Err("short_handoff_chain");
        }
        let prepared = PreparedTerms::new(&terms).map_err(|_| "short_handoff_terms")?;
        let create = self.create.read()?;
        let create_receive = self.create_receive.read()?;
        let unlock_receive = self
            .unlock_receive
            .as_ref()
            .map(HandoffCapture::read)
            .transpose()?;
        let journal = RecoveryJournal::open_for_review_with_checkpoint(
            &self.journal,
            &prepared,
            Some(self.journal_checkpoint.0),
        )
        .map_err(config::journal_error)?;
        if journal.checkpoint().map_err(config::journal_error)? != self.journal_checkpoint.0 {
            return Err("short_handoff_journal_checkpoint");
        }
        if let Some(expected) = self.expected_short_block_hash.as_ref() {
            if journal
                .review_short_block_hash()
                .map_err(config::journal_error)?
                != Some(expected.0)
            {
                return Err("short_handoff_selected_send");
            }
        }
        let evidence = Evidence {
            unlock: LegEvidence {
                create: &create.bytes,
                create_receive: Some(&create_receive.bytes),
                unlock_receive: unlock_receive
                    .as_ref()
                    .map(|capture| capture.bytes.as_slice()),
                recipient_receive: None,
            },
            reclaim: None,
        };
        let review_prefix = |tip, policy: CaptureTimingPolicy| {
            archived_short_handoff(archive, tip, &journal, &funding, &assets, evidence, policy)
                .map_err(|error| match error {
                    ArchivedShortHandoffError::Archive(_) => "short_handoff_archive",
                    ArchivedShortHandoffError::Resolution(_) => "short_handoff_resolution",
                    ArchivedShortHandoffError::Timing(_) => "short_handoff_timing",
                })
        };
        let ending = review_prefix(end, self.timing_policy)?;
        let mut result = short_handoff_prefix(end, self.timing_policy, &ending);
        if let Some(reference_time) = self.earlier_reference_time {
            let policy = CaptureTimingPolicy {
                reference_time,
                ..self.timing_policy
            };
            let previous = review_prefix(earlier, policy)?;
            result["earlier_prefix"] = short_handoff_prefix(earlier, policy, &previous);
            if let Some(transition) = previous.receive_after_early_window(&ending, archive) {
                let long = transition.early_long_window;
                result["short_receive_after_early_window"] = json!({
                    "short_confirmation":report::short_send_confirmation(Some(transition.confirmation)),
                    "earlier_tip":momentum(earlier), "long_confirmation_bound":long.bound,
                    "long_expires_at":long.expires_at, "receive":short_receive_report(transition.receive),
                    "receive_after_long_expiry":transition.receive.timestamp > long.expires_at,
                    "action_permission":"none",
                });
            }
        }
        result["scope"] = json!("historical_fixed_recipient_short_handoff");
        result["journal_checkpoint"] = json!(hex(&self.journal_checkpoint.0));
        result["terms_binding"] = json!(hex(&prepared.binding_digest()));
        if let Some(expected) = self.expected_short_block_hash.as_ref() {
            result["selected_short_block_hash"] = json!(hex(&expected.0));
        }
        result["long_expires_at"] = json!(funding.long.expires_at);
        result["capture_sha256"] = json!({"create":hex(&create.sha256), "create_receive":hex(&create_receive.sha256),
            "unlock_receive":unlock_receive.as_ref().map(|capture| hex(&capture.sha256))});
        let unlock_exchange = unlock_receive.and_then(|capture| capture.exchange);
        if create.exchange.is_some()
            || create_receive.exchange.is_some()
            || unlock_exchange.is_some()
        {
            result["account_rpc_exchanges"] = json!({"create":create.exchange,
                "create_receive":create_receive.exchange, "unlock_receive":unlock_exchange});
        }
        Ok(result)
    }
}

impl PointLockCredit {
    fn review(
        &self,
        archive: &PinnedArchive,
        chain_id: u64,
        earlier: MomentumId,
        end: MomentumId,
    ) -> Result<Value, &'static str> {
        let create = self.create.read()?;
        let unlock = self.unlock.read()?;
        let parent = self.contract_receive.read()?;
        let recipient = self.recipient_receive.read()?;
        let terms = Terms {
            chain_id,
            entry_id: self.entry_id.0,
            recipient: self.recipient.0,
            deposit: Deposit {
                funder: self.funder.0,
                expires_at: self.expires_at,
            },
            asset: Asset {
                token: self.token.0,
                amount: self.amount.0,
            },
        };
        let evidence = credit::Evidence {
            point: self.point.0,
            unlock_hash: self.unlock_hash.0,
            create: self.create.capture(&create),
            unlock: self.unlock.capture(&unlock),
            contract_receive: self.contract_receive.capture(&parent),
            recipient_receive: self.recipient_receive.capture(&recipient),
        };
        let reviewed =
            credit::review_credit(archive, earlier, end, terms, evidence).map_err(|error| {
                match error {
                    credit::Error::Terms => "credit_terms",
                    credit::Error::Capture => "credit_capture_digest",
                    credit::Error::Create(_) => "credit_create",
                    credit::Error::Unlock(_) => "credit_unlock",
                    credit::Error::Archive(_) => "credit_archive",
                    credit::Error::UnlockPlacement => "credit_unlock_placement",
                    credit::Error::Expiry => "credit_unlock_expired",
                    credit::Error::CreatePlacement => "credit_create_placement",
                    credit::Error::Transfer(_) => "credit_transfer",
                    credit::Error::CreditTransition => "credit_transition",
                }
            })?;
        let method = match reviewed.unlock.method {
            Method::Unlock => "unlock",
            Method::ProxyUnlock => "proxy_unlock",
        };
        Ok(json!({
            "scope":"type_two_historical_credit_transition",
            "entry_id":hex(&reviewed.create.hash), "create_placement":membership_status(reviewed.create_placement),
            "unlock":{"block_hash":hex(&reviewed.unlock.account.hash), "method":method,
                "momentum":momentum(reviewed.unlock_included_at), "timestamp":reviewed.unlock_timestamp},
            "payout":{"contract_receive":hex(&reviewed.payout.parent.hash), "child":hex(&reviewed.payout.child.hash),
                "momentum":momentum(reviewed.payout.included_at)},
            "recipient_receive":{"block_hash":hex(&reviewed.recipient_receive.hash),
                "through_earlier":"outside_selected_view", "momentum":momentum(reviewed.recipient_included_at)},
            "capture_sha256":{"create":hex(&self.create.sha256.0), "unlock":hex(&reviewed.unlock.capture_sha256),
                "contract_receive":hex(&self.contract_receive.sha256.0), "recipient_receive":hex(&self.recipient_receive.sha256.0)},
            "funding_execution":"not_established", "action_permission":"none",
        }))
    }
}

fn read_inputs(raw: &[u8]) -> Result<Config, &'static str> {
    let inputs: Config = serde_json::from_slice(raw).map_err(|_| "config_format")?;
    if inputs.schema != "ptlc-nom-momentum-archive-v1" {
        return Err("config_schema");
    }
    Ok(inputs)
}

pub(super) struct VerifiedArchive {
    pub archive: PinnedArchive,
    pub selection: Selection,
    pub end: MomentumId,
}

fn verified_pages(
    inputs: &Config,
    genesis_prefix: bool,
) -> Result<(VerifiedArchive, Value), &'static str> {
    let earlier: MomentumId = inputs.earlier.into();
    let end: MomentumId = inputs.end.into();
    let page_count = inputs.continuation_pages.len() + 1;
    let chained = !inputs.continuation_pages.is_empty();
    let first_end = inputs.first_page_end.map_or(end, MomentumId::from);
    if chained != inputs.first_page_end.is_some()
        || inputs.continuation_pages.len() >= view::MAX_ARCHIVE_PAGES
        || (chained && (first_end.height >= end.height || inputs.exchange_sha256.is_none()))
    {
        return Err("archive_page_selection");
    }
    let (anchor, pins) = inputs.history.selection(inputs.chain_id);
    check_producer_genesis(
        inputs.producer_genesis_sha256,
        inputs.genesis_producers.as_ref().map(|pin| pin.sha256.0),
    )?;
    let required_source = inputs.required_corroborating_source.map(|source| source.0);
    if required_source.is_some_and(|source| source == [0; 32] || source == anchor.source_id) {
        return Err("corroborating_exchange_selection");
    }
    if earlier.height >= end.height
        || (genesis_prefix
            && (anchor.anchor.height != 1
                || earlier != anchor.anchor
                || inputs.genesis_producers.is_none()
                || inputs.exchange_sha256.is_none()))
    {
        return Err("archive_selection");
    }
    let producers = config::computed_producer_pins(anchor, &pins)?;
    if producers.digest() != inputs.producer_selection.0 {
        return Err("producer_selection");
    }
    let selection = Selection {
        source_id: anchor.source_id,
        chain_id: anchor.chain_id,
        anchor: anchor.anchor,
        first_request_id: inputs.request_id,
    };
    if inputs.corroborating_exchange.is_some() && inputs.exchange_sha256.is_none() {
        return Err("corroborating_exchange_selection");
    }
    let exchange = ArchiveExchange::read(
        &inputs.request,
        &inputs.reply,
        inputs.exchange_sha256.as_ref(),
    )?;
    let mut archive = exchange.verify(selection, first_end, &producers)?;
    let mut first = page_report(selection, first_end, &exchange, &producers);
    let genesis = inputs
        .genesis_producers
        .as_ref()
        .map(|pin| {
            config::read_bounded(&pin.path, view::MAX_GENESIS_BYTES)
                .map(|bytes| (bytes, pin.sha256.0))
                .map_err(|_| "genesis_producer_read")
        })
        .transpose()?;
    if let Some((bytes, digest)) = &genesis {
        first["genesis_producers"] = genesis_producers(&producers, bytes, *digest)?;
    }
    if let Some(peer) = verify_corroboration(
        inputs.corroborating_exchange.as_ref(),
        required_source,
        selection,
        first_end,
        &pins,
        &archive,
    )? {
        first["corroborating_exchange"] = peer;
    }
    let mut result = if chained {
        let mut pages = vec![first];
        let mut boundary = first_end;
        for manifest in &inputs.continuation_pages {
            let (next, report) = append_continuation(
                &mut archive,
                manifest,
                selection,
                boundary,
                end,
                genesis
                    .as_ref()
                    .map(|(bytes, digest)| (bytes.as_slice(), *digest)),
                required_source,
            )?;
            boundary = next;
            pages.push(report);
        }
        if boundary != end {
            return Err("archive_page_link");
        }
        json!({"pages":pages})
    } else {
        first
    };
    if let Some(source) = required_source {
        result["corroboration_coverage"] = json!({"source_id":hex(&source), "verified_pages":page_count,
            "verified_successors":end.height - selection.anchor.height});
    }
    Ok((
        VerifiedArchive {
            archive,
            selection,
            end,
        },
        result,
    ))
}

pub(super) fn verify_settlement_archive(
    path: &Path,
    expected_sha256: [u8; 32],
) -> Result<VerifiedArchive, &'static str> {
    let raw = config::read_config_bytes(path)?;
    if <[u8; 32]>::from(Sha256::digest(&raw)) != expected_sha256 {
        return Err("settlement_archive_digest");
    }
    let inputs = read_inputs(&raw)?;
    if inputs.exchange_sha256.is_none()
        || inputs.producer_genesis_sha256.is_none()
        || !inputs.headers.is_empty()
        || inputs.candidate_observation.is_some()
        || inputs.point_lock_credit.is_some()
        || inputs.fixed_recipient_settlement.is_some()
        || inputs.short_handoff.is_some()
        || inputs.signed_account_send.is_some()
        || inputs.account_capture_binding.is_some()
    {
        return Err("settlement_archive_selection");
    }
    verified_pages(&inputs, false).map(|(verified, _)| verified)
}

pub(super) fn check_handoff_inclusion(
    path: &Path,
    reviewed_tip: MomentumId,
    original_producers: &ProducerPins,
    block_hash: [u8; 32],
) -> Result<Value, &'static str> {
    let raw = config::read_config_bytes(path)?;
    let inputs = read_inputs(&raw)?;
    if MomentumId::from(inputs.earlier) != reviewed_tip {
        return Err("handoff_inclusion_reviewed_tip");
    }
    if inputs.exchange_sha256.is_none() {
        return Err("handoff_inclusion_archive_digest_required");
    }
    let account = inputs
        .signed_account_send
        .as_ref()
        .ok_or("handoff_inclusion_account_required")?;
    if account.block_hash.0 != block_hash {
        return Err("handoff_inclusion_block_mismatch");
    }
    let (verified, evidence) = verified_pages(&inputs, false)?;
    verified
        .archive
        .check_producer_prefix(reviewed_tip, original_producers)
        .map_err(|_| "handoff_inclusion_producer_prefix")?;
    let send = account.review(&verified.archive, reviewed_tip, verified.end)?;
    if send["through_earlier"]["status"] != "outside_selected_view" {
        return Err("handoff_inclusion_earlier_conflict");
    }
    Ok(json!({
        "schema":"ptlc-nom-handoff-inclusion-check-v1", "scope":"recorded_handoff_signed_archive",
        "chain_id":verified.selection.chain_id, "source_id":hex(&verified.selection.source_id),
        "reviewed_tip":momentum(reviewed_tip), "end":momentum(verified.end),
        "block_hash":hex(&block_hash), "signed_account_send":send,
        "archive_config_sha256":hex(&Sha256::digest(&raw)), "archive":evidence,
        "canonicality":"not_established", "finality":"not_established", "action_permission":"none",
    }))
}

pub(super) struct RecordedSettlement {
    pub reviewed_tip: MomentumId,
    pub journal_checkpoint: [u8; 32],
    pub terms_binding: [u8; 32],
    pub short: ShortSendConfirmation,
    pub long_block_hash: [u8; 32],
}

pub(super) fn check_handoff_settlement(
    path: &Path,
    original_producers: &ProducerPins,
    recorded: &RecordedSettlement,
) -> Result<Value, &'static str> {
    let raw = config::read_config_bytes(path)?;
    let inputs = read_inputs(&raw)?;
    let earlier: MomentumId = inputs.earlier.into();
    if earlier.height < recorded.reviewed_tip.height {
        return Err("handoff_settlement_reviewed_tip");
    }
    if inputs.exchange_sha256.is_none() {
        return Err("handoff_settlement_archive_digest_required");
    }
    let settlement = inputs
        .fixed_recipient_settlement
        .as_ref()
        .ok_or("handoff_settlement_evidence_required")?;
    let (verified, evidence) = verified_pages(&inputs, false)?;
    verified
        .archive
        .check_producer_prefix(recorded.reviewed_tip, original_producers)
        .map_err(|_| "handoff_settlement_producer_prefix")?;
    let settled = settlement.review_recorded(
        &verified.archive,
        verified.selection.chain_id,
        earlier,
        verified.end,
        recorded,
    )?;
    Ok(json!({
        "schema":"ptlc-nom-handoff-settlement-check-v1", "scope":"recorded_handoff_fixed_recipient_settlement",
        "chain_id":verified.selection.chain_id, "source_id":hex(&verified.selection.source_id),
        "reviewed_tip":momentum(recorded.reviewed_tip), "earlier":momentum(earlier), "end":momentum(verified.end),
        "fixed_recipient_settlement":settled, "archive_config_sha256":hex(&Sha256::digest(&raw)), "archive":evidence,
        "canonicality":"not_established", "finality":"not_established", "action_permission":"none",
    }))
}

pub(super) fn review(path: &Path) -> Result<Value, &'static str> {
    let inputs = read_inputs(&config::read_config_bytes(path)?)?;
    let earlier: MomentumId = inputs.earlier.into();
    let genesis_prefix = inputs.headers.is_empty()
        && inputs.point_lock_credit.is_none()
        && inputs.fixed_recipient_settlement.is_none()
        && inputs.short_handoff.is_none()
        && inputs.signed_account_send.is_none();
    let (
        VerifiedArchive {
            archive,
            selection,
            end,
        },
        mut result,
    ) = verified_pages(&inputs, genesis_prefix)?;
    let membership = inputs.headers.into_iter().map(|item| {
        let header = AccountHeader { address: item.address.0, height: item.height, hash: item.hash.0 };
        let at = |tip| archive.membership_through(tip, &header)
            .map(membership_status).map_err(|_| "archive_membership");
        Ok(json!({"address":hex(&header.address), "height":header.height, "hash":hex(&header.hash),
            "through_earlier":at(earlier)?, "through_end":at(end)?}))
    }).collect::<Result<Vec<_>, &'static str>>()?;
    let scope = if genesis_prefix {
        "signed_genesis_prefix"
    } else {
        "signed_historical_membership"
    };
    result["schema"] = json!("ptlc-nom-momentum-archive-report-v1");
    result["scope"] = json!(scope);
    result["chain_id"] = json!(selection.chain_id);
    result["source_id"] = json!(hex(&selection.source_id));
    result["anchor"] = momentum(selection.anchor);
    result["earlier"] = momentum(earlier);
    result["end"] = momentum(end);
    result["membership"] = json!(membership);
    result["canonicality"] = json!("not_established");
    result["finality"] = json!("not_established");
    result["action_permission"] = json!("none");
    if let Some(observation) = inputs.candidate_observation {
        if inputs.genesis_producers.is_none() || selection.anchor.height != 1 {
            return Err("candidate_observation_genesis");
        }
        result["candidate_observation"] = observation.review(selection, &archive)?;
    }
    if let Some(credit) = inputs.point_lock_credit {
        result["point_lock_credit"] = credit.review(&archive, selection.chain_id, earlier, end)?;
    }
    if let Some(settlement) = inputs.fixed_recipient_settlement {
        result["fixed_recipient_settlement"] =
            settlement.review(&archive, selection.chain_id, earlier, end)?;
    }
    if let Some(handoff) = inputs.short_handoff {
        if !archive.contains_momentum(earlier) {
            return Err("archive_membership");
        }
        result["short_handoff"] = handoff.review(&archive, selection.chain_id, earlier, end)?;
    }
    if let Some(account) = inputs.signed_account_send {
        result["signed_account_send"] = account.review(&archive, earlier, end)?;
    }
    if let Some(binding) = inputs.account_capture_binding {
        result["account_capture_binding"] = binding.review(selection, end, &result)?;
    }
    Ok(result)
}

pub(super) fn issue_receipt(path: &Path) -> Result<Value, &'static str> {
    Ok(review_receipt(path)?.document)
}

pub(super) fn verify_receipt(path: &Path, saved: &Path) -> Result<Value, &'static str> {
    let recorded = NOM_MOMENTUM_ARCHIVE.read(saved)?;
    let mut checked = receipt::verify(&recorded, &review_receipt(path)?)?;
    checked["action_permission"] = json!("none");
    Ok(checked)
}

fn review_receipt(path: &Path) -> Result<receipt::Receipt, &'static str> {
    NOM_MOMENTUM_ARCHIVE.issue_bounded(json!({"report":review(path)?}))
}
