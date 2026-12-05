use std::path::{Path, PathBuf};

use ptlc_swap_engine::{HandoffSelection, account_rpc::{SubmissionError, SubmissionExchange},
    scan::{MAX_REPLY_BYTES, MAX_REQUEST_BYTES}};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{config, hex};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    path: PathBuf,
    sha256: config::Hex<32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: String,
    request: Capture,
    reply: Capture,
}

pub(super) fn check(path: &Path, chain_id: u64, selection: &HandoffSelection, journal_checkpoint: &Value)
    -> Result<Value, &'static str>
{
    let input: Input = serde_json::from_slice(&config::read_config_bytes(path)?)
        .map_err(|_| "handoff_submission_format")?;
    if input.schema != "ptlc-nom-handoff-submission-exchange-v1" {
        return Err("handoff_submission_schema");
    }
    let request = config::read_bounded(&input.request.path, MAX_REQUEST_BYTES)
        .map_err(|_| "handoff_submission_request_read")?;
    let reply = config::read_bounded(&input.reply.path, MAX_REPLY_BYTES)
        .map_err(|_| "handoff_submission_reply_read")?;
    let exchange = SubmissionExchange { request: &request, reply: &reply,
        request_digest: input.request.sha256.0, reply_digest: input.reply.sha256.0 };
    let request_id = exchange.check(chain_id, &selection.block_hash).map_err(|error| match error {
        SubmissionError::RequestSize => "handoff_submission_request_read",
        SubmissionError::RequestDigest => "handoff_submission_request_digest",
        SubmissionError::RequestEnvelope => "handoff_submission_request_envelope",
        SubmissionError::Block => "handoff_submission_signed_block",
        SubmissionError::Chain => "handoff_submission_chain",
        SubmissionError::ReplySize => "handoff_submission_reply_read",
        SubmissionError::ReplyDigest => "handoff_submission_reply_digest",
        SubmissionError::ReplyEnvelope => "handoff_submission_reply_envelope",
        SubmissionError::Outcome => "handoff_submission_reply_outcome",
    })?;
    Ok(json!({
        "schema":"ptlc-nom-handoff-submission-check-v1", "rpc_outcome":"reported_accepted",
        "scope":"selected_handoff_rpc_exchange", "chain_id":chain_id, "request_id":request_id,
        "block_hash":hex(&selection.block_hash), "journal_checkpoint":journal_checkpoint,
        "review_receipt_digest":hex(&selection.review_receipt_digest),
        "request_sha256":hex(&exchange.request_digest), "reply_sha256":hex(&exchange.reply_digest),
        "action_permission":"none",
    }))
}
