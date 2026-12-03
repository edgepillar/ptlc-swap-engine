//! Deterministic verification receipts for an offline review.

use std::path::Path;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Evaluation, config::{InputError, read_bounded}, report::hex};

const MAX_RECEIPT_BYTES: usize = 16 * 1024;

pub(super) struct Receipt {
    pub(super) document: Value,
    digest: [u8; 32],
}

pub(super) fn build(evaluation: Evaluation) -> Receipt {
    let payload = json!({"agreement_digest":hex(&evaluation.agreement), "capture_manifest":hex(&evaluation.evidence),
        "chain_id":evaluation.chain_id, "report":evaluation.report});
    let mut digest = Sha256::new();
    digest.update(b"Zenon/PTLC/NoM/review-receipt/v1\0");
    digest.update(payload.to_string().as_bytes());
    let digest: [u8; 32] = digest.finalize().into();
    let document = json!({"schema":"ptlc-nom-resolution-receipt-v1", "digest":hex(&digest), "payload":payload});
    Receipt { document, digest }
}

pub(super) fn read(path: &Path) -> Result<Vec<u8>, &'static str> {
    read_bounded(path, MAX_RECEIPT_BYTES).map_err(|error| match error {
        InputError::Read => "receipt_read",
        InputError::Size => "receipt_size",
    })
}

pub(super) fn verify(recorded: &[u8], replay: &Receipt) -> Result<Value, &'static str> {
    let mut exact = replay.document.to_string().into_bytes();
    exact.push(b'\n');
    if exact != recorded {
        return Err("receipt_mismatch");
    }
    Ok(json!({"schema":"ptlc-nom-resolution-receipt-check-v1", "receipt_digest":hex(&replay.digest), "verified":true}))
}
