//! Offline verification of one retained account submission request or exchange.

use serde::Deserialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use crate::{
    Hash, rpc,
    scan::{self, MAX_REPLY_BYTES, MAX_REQUEST_BYTES},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmissionError {
    RequestSize,
    RequestDigest,
    RequestEnvelope,
    Block,
    Chain,
    ReplySize,
    ReplyDigest,
    ReplyEnvelope,
    Outcome,
}

pub struct SubmissionExchange<'a> {
    pub request: &'a [u8],
    pub request_digest: Hash,
    pub reply: &'a [u8],
    pub reply_digest: Hash,
}

pub struct SubmissionRequest<'a> {
    pub bytes: &'a [u8],
    pub digest: Hash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    jsonrpc: String,
    id: u64,
    method: String,
    params: [Box<RawValue>; 1],
}

impl SubmissionRequest<'_> {
    /// Authenticate the request bytes and selected signed user send.
    pub fn check(&self, chain_id: u64, block_hash: &Hash) -> Result<u64, SubmissionError> {
        if self.bytes.len() > MAX_REQUEST_BYTES {
            return Err(SubmissionError::RequestSize);
        }
        if <Hash>::from(Sha256::digest(self.bytes)) != self.digest {
            return Err(SubmissionError::RequestDigest);
        }
        let request: Request =
            rpc::decode_object(self.bytes).map_err(|_| SubmissionError::RequestEnvelope)?;
        if request.jsonrpc != "2.0"
            || request.method != "ledger.publishRawTransaction"
            || request.id == 0
        {
            return Err(SubmissionError::RequestEnvelope);
        }
        let block = request.params[0].get().as_bytes();
        let actual_chain = rpc::with_verified_fields(
            block,
            &Sha256::digest(block).into(),
            block_hash,
            |_, fields| Ok(fields.chain_id),
        )
        .map_err(|_| SubmissionError::Block)?;
        if actual_chain != chain_id {
            return Err(SubmissionError::Chain);
        }
        Ok(request.id)
    }
}

impl SubmissionExchange<'_> {
    /// Verify the selected signed user send and its matching explicit null RPC result.
    pub fn check(&self, chain_id: u64, block_hash: &Hash) -> Result<u64, SubmissionError> {
        let request_id = SubmissionRequest {
            bytes: self.request,
            digest: self.request_digest,
        }
        .check(chain_id, block_hash)?;
        if self.reply.len() > MAX_REPLY_BYTES {
            return Err(SubmissionError::ReplySize);
        }
        if <Hash>::from(Sha256::digest(self.reply)) != self.reply_digest {
            return Err(SubmissionError::ReplyDigest);
        }
        let result = scan::checked_result(self.reply, request_id)
            .map_err(|_| SubmissionError::ReplyEnvelope)?;
        if result.get() != "null" {
            return Err(SubmissionError::Outcome);
        }
        Ok(request_id)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const ACCEPTED: &[u8] = br#"{"jsonrpc":"2.0","id":28,"result":null}"#;

    fn selected() -> (Value, Hash, u64) {
        let block: Value =
            serde_json::from_slice(include_bytes!("../../fixtures/nom_long_rpc_v1.json")).unwrap();
        let hash = rpc::as_hex(block["hash"].as_str().unwrap()).unwrap();
        let chain = block["chainIdentifier"].as_u64().unwrap();
        let request = json!({"jsonrpc":"2.0", "id":28, "method":"ledger.publishRawTransaction", "params":[block]});
        (request, hash, chain)
    }

    fn exchange<'a>(request: &'a [u8], reply: &'a [u8]) -> SubmissionExchange<'a> {
        SubmissionExchange {
            request,
            request_digest: Sha256::digest(request).into(),
            reply,
            reply_digest: Sha256::digest(reply).into(),
        }
    }

    #[test]
    fn checks_the_original_signed_block_and_caller_selected_chain() {
        let (mut request, hash, chain) = selected();
        let captured = request.to_string();
        let verified = exchange(captured.as_bytes(), ACCEPTED);
        assert_eq!(verified.check(chain, &hash), Ok(28));
        assert_eq!(
            verified.check(chain + 1, &hash),
            Err(SubmissionError::Chain)
        );
        assert_eq!(verified.check(chain, &[7; 32]), Err(SubmissionError::Block));

        request["params"][0]["data"] = json!("AQ==");
        let changed = request.to_string();
        assert_eq!(
            exchange(changed.as_bytes(), ACCEPTED).check(chain, &hash),
            Err(SubmissionError::Block)
        );
    }

    #[test]
    fn refuses_unbound_bytes_on_either_side_even_when_the_json_is_unchanged() {
        let (request, hash, chain) = selected();
        let wire = request.to_string();
        let accepted = exchange(wire.as_bytes(), ACCEPTED);
        let reformatted = format!("{wire}\n");
        assert_eq!(
            SubmissionExchange {
                request: reformatted.as_bytes(),
                ..accepted
            }
            .check(chain, &hash),
            Err(SubmissionError::RequestDigest)
        );
        let padded = [ACCEPTED, b"\n"].concat();
        assert_eq!(
            SubmissionExchange {
                reply: &padded,
                ..accepted
            }
            .check(chain, &hash),
            Err(SubmissionError::ReplyDigest)
        );
    }

    #[test]
    fn requires_the_matching_explicit_success_reply_for_a_single_publish() {
        let (mut request, hash, chain) = selected();
        let wire = request.to_string();
        for (reply, error) in [
            (
                br#"{"jsonrpc":"2.0","id":29,"result":null}"#.as_slice(),
                SubmissionError::ReplyEnvelope,
            ),
            (
                br#"{"jsonrpc":"2.0","id":28}"#,
                SubmissionError::ReplyEnvelope,
            ),
            (
                br#"{"jsonrpc":"2.0","id":28,"error":{"code":-32000}}"#,
                SubmissionError::ReplyEnvelope,
            ),
            (
                br#"{"jsonrpc":"2.0","id":28,"result":false}"#,
                SubmissionError::Outcome,
            ),
        ] {
            assert_eq!(
                exchange(wire.as_bytes(), reply).check(chain, &hash),
                Err(error)
            );
        }

        request["method"] = json!("ledger.getAccountBlockByHash");
        let changed = request.to_string();
        assert_eq!(
            exchange(changed.as_bytes(), ACCEPTED).check(chain, &hash),
            Err(SubmissionError::RequestEnvelope)
        );
    }
}
