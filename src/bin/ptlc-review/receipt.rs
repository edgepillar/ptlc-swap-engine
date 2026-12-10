//! Deterministic verification receipts for an offline review.

use std::path::Path;

use ptlc_swap_engine::bitcoin::evidence_history::MAX_RECEIPT_BYTES;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    Evaluation,
    config::{InputError, hex, read_bounded},
};

#[derive(Clone, Copy)]
pub(super) struct Format {
    schema: &'static str,
    verification_schema: &'static str,
    domain: &'static [u8],
    max_bytes: usize,
}

const NOM: Format = Format {
    schema: "ptlc-nom-resolution-receipt-v1",
    verification_schema: "ptlc-nom-resolution-receipt-check-v1",
    domain: b"Zenon/PTLC/NoM/review-receipt/v1\0",
    max_bytes: 16 * 1024,
};

pub(super) const NOM_CAPTURE_COMPARISON: Format = Format {
    schema: "ptlc-nom-capture-comparison-receipt-v1",
    verification_schema: "ptlc-nom-capture-comparison-receipt-check-v1",
    domain: b"Zenon/PTLC/NoM/capture-comparison-receipt/v1\0",
    max_bytes: 16 * 1024,
};

pub(super) const NOM_MOMENTUM_ARCHIVE: Format = Format {
    schema: "ptlc-nom-momentum-archive-receipt-v1",
    verification_schema: "ptlc-nom-momentum-archive-receipt-check-v1",
    domain: b"Zenon/PTLC/NoM/momentum-archive-receipt/v1\0",
    max_bytes: 128 * 1024,
};

pub(super) const BITCOIN_PROOF: Format = Format {
    schema: "ptlc-bitcoin-funding-proof-receipt-v1",
    verification_schema: "ptlc-bitcoin-funding-proof-receipt-check-v1",
    domain: b"Zenon/PTLC/Bitcoin/funding-proof-receipt/v1\0",
    max_bytes: MAX_RECEIPT_BYTES,
};

pub(super) const BITCOIN_COMPARISON: Format = Format {
    schema: "ptlc-bitcoin-view-comparison-receipt-v1",
    verification_schema: "ptlc-bitcoin-view-comparison-receipt-check-v1",
    domain: b"Zenon/PTLC/Bitcoin/view-comparison-receipt/v1\0",
    max_bytes: MAX_RECEIPT_BYTES,
};

pub(super) const BITCOIN_HISTORY_REPLAY: Format = Format {
    schema: "ptlc-bitcoin-evidence-history-replay-receipt-v1",
    verification_schema: "ptlc-bitcoin-evidence-history-replay-receipt-check-v1",
    domain: b"Zenon/PTLC/Bitcoin/evidence-history-replay-receipt/v1\0",
    max_bytes: MAX_RECEIPT_BYTES,
};

pub(super) struct Receipt {
    pub(super) document: Value,
    pub(super) digest: [u8; 32],
    format: Format,
}

impl Receipt {
    pub(super) fn bytes(&self) -> Vec<u8> {
        let mut raw = self.document.to_string().into_bytes();
        raw.push(b'\n');
        raw
    }
}

pub(super) fn build(evaluation: Evaluation) -> Receipt {
    let payload = json!({"agreement_digest":hex(&evaluation.agreement), "capture_manifest":hex(&evaluation.evidence),
        "chain_id":evaluation.chain_id, "report":evaluation.report});
    NOM.issue(payload)
}

impl Format {
    fn issue(self, payload: Value) -> Receipt {
        let mut digest = Sha256::new();
        digest.update(self.domain);
        digest.update(payload.to_string().as_bytes());
        let digest: [u8; 32] = digest.finalize().into();
        let document = json!({"schema":self.schema,"digest":hex(&digest),"payload":payload});
        Receipt {
            document,
            digest,
            format: self,
        }
    }

    pub(super) fn issue_bounded(self, payload: Value) -> Result<Receipt, &'static str> {
        let receipt = self.issue(payload);
        if receipt.document.to_string().len() >= self.max_bytes {
            return Err("receipt_size");
        }
        Ok(receipt)
    }

    pub(super) fn read(self, path: &Path) -> Result<Vec<u8>, &'static str> {
        read_bounded(path, self.max_bytes).map_err(|error| match error {
            InputError::Read => "receipt_read",
            InputError::Size => "receipt_size",
        })
    }
}

pub(super) fn read(path: &Path) -> Result<Vec<u8>, &'static str> {
    NOM.read(path)
}

pub(super) fn read_canonical_nom(path: &Path) -> Result<Receipt, &'static str> {
    let recorded = read(path)?;
    let mut document: Value = serde_json::from_slice(&recorded).map_err(|_| "receipt_format")?;
    let payload = document
        .as_object_mut()
        .and_then(|document| document.remove("payload"))
        .ok_or("receipt_format")?;
    let receipt = NOM.issue(payload);
    if receipt.bytes() != recorded {
        return Err("receipt_mismatch");
    }
    Ok(receipt)
}

pub(super) fn verify(recorded: &[u8], replay: &Receipt) -> Result<Value, &'static str> {
    if replay.bytes() != recorded {
        return Err("receipt_mismatch");
    }
    Ok(
        json!({"schema":replay.format.verification_schema,"receipt_digest":hex(&replay.digest),"verified":true}),
    )
}
