//! Track checked witness captures across exact proof receipt replay.

use ptlc_swap_engine::bitcoin::funding_spends::{Spend, TransactionIdentity};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    bitcoin_funding::CompletionBinding,
    config::{Hex, hex},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    claim_template_sha256: Hex<32>,
    alice_pre_signature_sha256: Hex<32>,
    adaptor_point: Hex<33>,
}

pub(super) struct Evidence {
    pub binding: CompletionBinding,
    pub bitcoin: Option<BitcoinWitness>,
    pub nom: Option<NomWitness>,
}

#[derive(Clone, Copy)]
pub(super) struct BitcoinWitness {
    pub capture: TransactionIdentity,
    pub capture_sha256: [u8; 32],
    pub archive_position: Option<Spend>,
}

#[derive(Clone, Copy)]
pub(super) struct NomWitness {
    pub chain_id: u64,
    pub entry_id: [u8; 32],
    pub create_sha256: [u8; 32],
    pub unlock_hash: [u8; 32],
    pub capture_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
struct ReplayedInput {
    proof_index: usize,
    proof_receipt_digest: [u8; 32],
}

struct Observations<T> {
    first: Option<(ReplayedInput, T)>,
    head: Option<(ReplayedInput, T)>,
    count: usize,
}

impl<T: Copy> Observations<T> {
    fn empty() -> Self {
        Self {
            first: None,
            head: None,
            count: 0,
        }
    }

    fn record(&mut self, proof: ReplayedInput, witness: Option<T>) {
        self.head = witness.map(|witness| (proof, witness));
        if let Some(checked) = self.head {
            self.first.get_or_insert(checked);
            self.count += 1;
        }
    }

    fn report(&self, describe: impl Fn(T) -> Value) -> Value {
        let describe_input = |(proof, witness): (ReplayedInput, T)| {
            json!({
                "proof_index":proof.proof_index,"proof_receipt_digest":hex(&proof.proof_receipt_digest),
                "capture":describe(witness),
            })
        };
        json!({"first_verified_input":self.first.map(&describe_input),"head_verified_input":self.head.map(describe_input),
            "verified_input_count":self.count})
    }
}

pub(super) struct Trace {
    binding: CompletionBinding,
    matching_proofs: usize,
    bitcoin: Observations<BitcoinWitness>,
    nom: Observations<NomWitness>,
}

impl Trace {
    pub fn new(input: Input) -> Self {
        Self {
            binding: CompletionBinding {
                template_sha256: input.claim_template_sha256.0,
                pre_signature_sha256: input.alice_pre_signature_sha256.0,
                adaptor_point: input.adaptor_point.0,
            },
            matching_proofs: 0,
            bitcoin: Observations::empty(),
            nom: Observations::empty(),
        }
    }

    pub fn record(&mut self, index: usize, digest: [u8; 32], evidence: Option<&Evidence>) {
        let proof = ReplayedInput {
            proof_index: index,
            proof_receipt_digest: digest,
        };
        let selected = evidence.filter(|checked| checked.binding == self.binding);
        self.matching_proofs += usize::from(selected.is_some());
        self.bitcoin
            .record(proof, selected.and_then(|checked| checked.bitcoin));
        self.nom
            .record(proof, selected.and_then(|checked| checked.nom));
    }

    pub fn report(&self) -> Value {
        let status = if self.matching_proofs == 0 {
            "selected_binding_not_established"
        } else if self.bitcoin.count == 0 && self.nom.count == 0 {
            "witness_not_established"
        } else {
            "witness_verified_in_replayed_inputs"
        };
        let binding = self.binding;
        json!({
            "scope":"exactly_replayed_proof_inputs","status":status,
            "binding":{"claim_template_sha256":hex(&binding.template_sha256),
                "alice_pre_signature_sha256":hex(&binding.pre_signature_sha256),"adaptor_point":hex(&binding.adaptor_point)},
            "matching_proofs":self.matching_proofs,
            "bitcoin":self.bitcoin.report(|witness| json!({
                "txid":witness.capture.txid.to_string(),"wtxid":witness.capture.wtxid.to_string(),"sha256":hex(&witness.capture_sha256),
                "archive_position":witness.archive_position.map(|spend| json!({
                    "block_hash":spend.block.to_string(),"height":spend.height,"transaction_index":spend.transaction_index,
                    "input_index":spend.input_index,
                })),
            })),
            "nom":self.nom.report(|witness| json!({"chain_id":witness.chain_id,"entry_id":hex(&witness.entry_id),
                "create_sha256":hex(&witness.create_sha256),"unlock_hash":hex(&witness.unlock_hash),"sha256":hex(&witness.capture_sha256)})),
            "public_disclosure_time":"not_established","public_dissemination":"not_established",
            "canonicality":"not_established","finality":"not_established","action_permission":"none",
        })
    }
}

#[cfg(test)]
mod tests;
