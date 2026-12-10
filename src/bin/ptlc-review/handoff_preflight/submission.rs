use std::path::{Path, PathBuf};

use ptlc_swap_engine::{
    HandoffSelection,
    account_rpc::{SubmissionError, SubmissionExchange, SubmissionRequest},
    scan::{MAX_REPLY_BYTES, MAX_REQUEST_BYTES},
};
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
struct ExchangeInput {
    schema: String,
    request: Capture,
    reply: Capture,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestInput {
    schema: String,
    request: Capture,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Input {
    Exchange(ExchangeInput),
    Request(RequestInput),
}

pub(super) fn check(
    path: &Path,
    chain_id: u64,
    selection: &HandoffSelection,
    journal_checkpoint: &Value,
) -> Result<Value, &'static str> {
    let input: Input = serde_json::from_slice(&config::read_config_bytes(path)?)
        .map_err(|_| "handoff_submission_format")?;
    let (capture, reply) = match input {
        Input::Exchange(input) if input.schema == "ptlc-nom-handoff-submission-exchange-v1" => {
            (input.request, Some(input.reply))
        }
        Input::Request(input) if input.schema == "ptlc-nom-handoff-submission-request-v1" => {
            (input.request, None)
        }
        Input::Request(input) if input.schema == "ptlc-nom-handoff-submission-exchange-v1" => {
            return Err("handoff_submission_format");
        }
        _ => return Err("handoff_submission_schema"),
    };
    let request = config::read_bounded(&capture.path, MAX_REQUEST_BYTES)
        .map_err(|_| "handoff_submission_request_read")?;
    let request_digest = capture.sha256.0;
    let mut report = json!({
        "chain_id":chain_id, "block_hash":hex(&selection.block_hash), "journal_checkpoint":journal_checkpoint,
        "review_receipt_digest":hex(&selection.review_receipt_digest),
        "request_sha256":hex(&request_digest), "action_permission":"none",
    });
    if let Some(reply) = reply {
        let bytes = config::read_bounded(&reply.path, MAX_REPLY_BYTES)
            .map_err(|_| "handoff_submission_reply_read")?;
        let exchange = SubmissionExchange {
            request: &request,
            request_digest,
            reply: &bytes,
            reply_digest: reply.sha256.0,
        };
        report["request_id"] = json!(
            exchange
                .check(chain_id, &selection.block_hash)
                .map_err(error_code)?
        );
        report["schema"] = json!("ptlc-nom-handoff-submission-check-v1");
        report["scope"] = json!("selected_handoff_rpc_exchange");
        report["rpc_outcome"] = json!("reported_accepted");
        report["reply_sha256"] = json!(hex(&exchange.reply_digest));
    } else {
        let retained = SubmissionRequest {
            bytes: &request,
            digest: request_digest,
        };
        report["request_id"] = json!(
            retained
                .check(chain_id, &selection.block_hash)
                .map_err(error_code)?
        );
        report["schema"] = json!("ptlc-nom-handoff-submission-request-check-v1");
        report["scope"] = json!("selected_handoff_rpc_request");
        report["rpc_outcome"] = json!("unknown");
        report["outcome_reason"] = json!("reply_not_retained");
        report["transmission"] = json!("not_established");
    }
    Ok(report)
}

fn error_code(error: SubmissionError) -> &'static str {
    match error {
        SubmissionError::RequestSize => "handoff_submission_request_read",
        SubmissionError::RequestDigest => "handoff_submission_request_digest",
        SubmissionError::RequestEnvelope => "handoff_submission_request_envelope",
        SubmissionError::Block => "handoff_submission_signed_block",
        SubmissionError::Chain => "handoff_submission_chain",
        SubmissionError::ReplySize => "handoff_submission_reply_read",
        SubmissionError::ReplyDigest => "handoff_submission_reply_digest",
        SubmissionError::ReplyEnvelope => "handoff_submission_reply_envelope",
        SubmissionError::Outcome => "handoff_submission_reply_outcome",
    }
}
