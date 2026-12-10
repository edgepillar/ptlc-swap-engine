use std::path::{Path, PathBuf};

use bitcoin::{OutPoint, Txid, Wtxid};
use ptlc_crypto_core::PRESIGNATURE_BYTES;
use ptlc_swap_engine::{
    bitcoin::{
        Contract, Error, RefundLocktime, claim_template, claim_witness, funding_proof,
        funding_spends, nom_point_lock, observe, refund_context, refund_witness, spend_capture,
    },
    funding::{
        self, Deposit, Observation,
        entry::state::{EntryChange, ReclaimLockObservation, ReclaimLockState},
    },
    payout::{self, Asset},
    reclaim,
    view::{AccountHeader, PinnedBranch},
    view_history::{AnchorPin, Checkpoint, ViewHistory},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    bitcoin_observe, bitcoin_outcome, bitcoin_refund_pair, bitcoin_settlement,
    bitcoin_witness_history::{BitcoinWitness, Evidence as WitnessEvidence, NomWitness},
    config::{self, Hex, InputError, hex, read_bounded, read_config_bytes},
    entry_patch::{self, FilePin, PatchWindow},
    nom_momentum_archive::{VerifiedArchive, verify_settlement_archive},
    observation_report::momentum,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: String,
    alice_xonly: Hex<32>,
    bob_xonly: Hex<32>,
    refund_locktime: u32,
    amount_sat: u64,
    output_hex: Hex<43>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofInput {
    schema: String,
    alice_xonly: Hex<32>,
    bob_xonly: Hex<32>,
    refund_locktime: u32,
    amount_sat: u64,
    txid: Hex<32>,
    vout: u32,
    raw_transaction: Option<PathBuf>,
    inclusion: Option<InclusionInput>,
    header_window: Option<HeaderWindowInput>,
    retained_regtest: Option<RetainedRegtestInput>,
    timing: Option<refund_context::TimingAssumptions>,
    cross_chain_funding: Option<CrossChainFundingInput>,
    cross_chain_settlement: Option<bitcoin_settlement::Policy>,
    cross_chain_refund: Option<bitcoin_settlement::Policy>,
    cross_chain_outcome: Option<bitcoin_outcome::Options>,
    claim_template: Option<ClaimTemplateInput>,
    observed_refund: Option<ObservedRefundInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedRegtestInput {
    observation_config: PathBuf,
    selection_id: Hex<32>,
    manifest_sha256: Hex<32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CrossChainFundingInput {
    minimum_bitcoin_successors: u32,
    minimum_nom_successors: u64,
    #[serde(default)]
    compare_nom_branch: bool,
}

impl CrossChainFundingInput {
    pub fn same_minima(&self, other: &Self) -> bool {
        self.minimum_bitcoin_successors == other.minimum_bitcoin_successors
            && self.minimum_nom_successors == other.minimum_nom_successors
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InclusionInput {
    block_hash: Hex<32>,
    merkle_block: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderWindowInput {
    anchor_height: u32,
    anchor_hash: Hex<32>,
    tip_hash: Hex<32>,
    headers: PathBuf,
    #[serde(default)]
    validation: refund_context::HeaderPolicy,
    block_archive: Option<Vec<ArchiveBlockInput>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveBlockInput {
    height: u32,
    block_hash: Hex<32>,
    raw_block: PathBuf,
    sha256: Hex<32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimTemplateInput {
    raw_transaction: PathBuf,
    recipient_output_key: Hex<32>,
    fee_sat: u64,
    alice_pre_signature: Option<AlicePreSignatureInput>,
    observed_claim: Option<ObservedClaimInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedClaimInput {
    raw_transaction: PathBuf,
    sha256: Hex<32>,
    inclusion: Option<SpendInclusionInput>,
    #[serde(default)]
    verify_adaptor_completion: bool,
    #[serde(default)]
    verify_completion_placement: bool,
    #[serde(default)]
    compare_completion_placement: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedRefundInput {
    recipient_output_key: Hex<32>,
    fee_sat: u64,
    raw_transaction: PathBuf,
    sha256: Hex<32>,
    inclusion: Option<SpendInclusionInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpendInclusionInput {
    block_hash: Hex<32>,
    raw_block: PathBuf,
    sha256: Hex<32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AlicePreSignatureInput {
    expected_adaptor_point: Hex<33>,
    wire_hex: Hex<PRESIGNATURE_BYTES>,
    nom_point_lock: Option<NomPointLockInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NomPointLockInput {
    chain_id: u64,
    entry_id: Hex<32>,
    recipient: Hex<20>,
    funder: Hex<20>,
    expires_at: u64,
    token: Hex<10>,
    amount: Hex<32>,
    create_block: PathBuf,
    create_sha256: Hex<32>,
    confirmation: Option<NomConfirmationInput>,
    archived_confirmation: Option<NomArchiveConfirmationInput>,
    observed_unlock: Option<NomUnlockInput>,
    observed_reclaim: Option<NomReclaimInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NomUnlockInput {
    block: PathBuf,
    block_hash: Hex<32>,
    sha256: Hex<32>,
    confirmation: Option<NomUnlockConfirmationInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NomUnlockConfirmationInput {
    contract_receive: Option<NomReceiveInput>,
    recipient_receive: Option<NomReceiveInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NomReclaimInput {
    block: PathBuf,
    block_hash: Hex<32>,
    sha256: Hex<32>,
    contract_receive: Option<NomReceiveInput>,
    funder_receive: Option<NomReceiveInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NomConfirmationInput {
    view_history: PathBuf,
    history: config::History,
    producer_selection: Hex<32>,
    expected_head: Hex<32>,
    receive: Option<NomReceiveInput>,
    entry_patch_window: Option<Vec<FilePin>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NomArchiveConfirmationInput {
    path: PathBuf,
    sha256: Hex<32>,
    receive: NomReceiveInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NomReceiveInput {
    block: PathBuf,
    sha256: Hex<32>,
}

pub(super) fn review(path: &Path) -> Result<Value, &'static str> {
    let raw = read_config_bytes(path)?;
    let input: Input = serde_json::from_slice(&raw).map_err(|_| "bitcoin_config_format")?;
    if input.schema != "ptlc-bitcoin-funding-review-v1" {
        return Err("bitcoin_config_schema");
    }
    let contract = Contract::new(
        input.alice_xonly.0,
        input.bob_xonly.0,
        input.refund_locktime,
        input.amount_sat,
    )
    .map_err(error)?;
    contract
        .verify_funding_output(&input.output_hex.0)
        .map_err(error)?;
    let locktime = match contract.refund_locktime() {
        RefundLocktime::BlockHeight(height) => json!({"kind":"block_height","value":height}),
        RefundLocktime::UnixTime(time) => json!({"kind":"unix_time","value":time}),
    };
    let commitment = contract.commitment();
    let [claim, refund] = commitment.leaf_hashes();
    Ok(json!({
        "schema":"ptlc-bitcoin-funding-report-v1", "status":"matched_output",
        "output_sha256":hex(&Sha256::digest(input.output_hex.0)),
        "amount_sat":input.amount_sat, "script_pubkey":hex(&commitment.script_pubkey()),
        "refund_locktime":locktime, "claim_leaf":hex(&claim), "refund_leaf":hex(&refund),
        "transaction_inclusion":"not_established", "unspent_status":"not_established", "action_permission":"none",
    }))
}

pub(super) fn review_proof(path: &Path) -> Result<Value, &'static str> {
    Ok(evaluate_proof(path)?.report)
}

pub(super) struct ProofEvaluation {
    pub report: Value,
    pub funding: funding_proof::Review,
    pub view: Option<ProofView>,
    pub cross_chain_funding: Option<CrossChainFundingReview>,
    pub cross_chain_settlement: Option<bitcoin_settlement::Review>,
    pub cross_chain_outcome: Option<bitcoin_outcome::Selection>,
    pub adaptor_completion: Option<CompletionObservation>,
    pub witnesses: Option<WitnessEvidence>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct CompletionBinding {
    pub template_sha256: [u8; 32],
    pub pre_signature_sha256: [u8; 32],
    pub adaptor_point: [u8; 33],
}

pub(super) struct CompletionObservation {
    pub binding: CompletionBinding,
    pub capture: funding_spends::TransactionIdentity,
    pub check: claim_witness::Completion,
    pub placement: CompletionPlacement,
    pub archive_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
struct CompletionRequest {
    check: claim_witness::Completion,
    comparison: Option<CompletionBinding>,
    capture: funding_spends::TransactionIdentity,
}

pub(super) struct CompletionPlacement {
    pub status: &'static str,
    pub spend: Option<funding_spends::Spend>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct CrossChainTerms {
    pub nom_chain_id: u64,
    pub nom_entry_id: [u8; 32],
    pub nom_capture_sha256: [u8; 32],
    pub claim_template_sha256: [u8; 32],
    pub alice_pre_signature_sha256: [u8; 32],
}

impl CrossChainTerms {
    pub(super) fn binding_report(self, point: &[u8; 33]) -> Value {
        json!({"nom_chain_id":self.nom_chain_id,"nom_entry_id":hex(&self.nom_entry_id),
            "nom_create_sha256":hex(&self.nom_capture_sha256),"claim_template_sha256":hex(&self.claim_template_sha256),
            "alice_pre_signature_sha256":hex(&self.alice_pre_signature_sha256),"adaptor_point":hex(point)})
    }
}

pub(super) struct CrossChainFundingReview {
    pub terms: CrossChainTerms,
    pub policy: CrossChainFundingInput,
    pub assumptions: refund_context::TimingAssumptions,
    pub nom_anchor: AnchorPin,
    pub nom_checkpoint: Checkpoint,
    pub nom_producer_selection: [u8; 32],
    pub nom_branch: Option<PinnedBranch>,
    pub conditions: [(&'static str, bool); 7],
}

impl CrossChainFundingReview {
    pub fn conditions_met(&self) -> bool {
        self.conditions.iter().all(|(_, met)| *met)
    }
}

pub(super) struct ProofView {
    pub selected: refund_context::SpendWindow,
    pub headers: Vec<u8>,
    pub archive: Option<funding_spends::Review>,
}

enum WindowSource {
    Files(HeaderWindowInput),
    Retained {
        window: refund_context::Window,
        headers: Vec<u8>,
        archive: funding_spends::Review,
    },
}

impl WindowSource {
    fn review(
        self,
        funding: &funding_proof::MatchedOutput,
        claim: Option<spend_capture::Inclusion>,
        refund: Option<spend_capture::Inclusion>,
    ) -> Result<ProofView, &'static str> {
        match self {
            Self::Files(pin) => review_window(pin, funding, claim, refund),
            Self::Retained {
                window,
                headers,
                archive,
            } => {
                let selected = refund_context::review_spends_with_policy(
                    &headers,
                    window.anchor,
                    window.tip.block_hash,
                    funding,
                    claim,
                    refund,
                    refund_context::HeaderPolicy::BitcoinCoreRegtest,
                )
                .map_err(refund_error)?;
                Ok(ProofView {
                    selected,
                    headers,
                    archive: Some(archive),
                })
            }
        }
    }
}

pub(super) fn evaluate_proof(path: &Path) -> Result<ProofEvaluation, &'static str> {
    let config = read_config_bytes(path)?;
    let input: ProofInput = serde_json::from_slice(&config).map_err(|_| "bitcoin_config_format")?;
    if input.schema != "ptlc-bitcoin-funding-proof-v1" {
        return Err("bitcoin_config_schema");
    }
    let retained = input.retained_regtest.is_some();
    if retained
        && (input.raw_transaction.is_some()
            || input.inclusion.is_some()
            || input.header_window.is_some())
    {
        return Err("bitcoin_retained_regtest_conflicting_inputs");
    }
    if !retained && input.raw_transaction.is_none() {
        return Err("bitcoin_config_format");
    }
    if input.timing.is_some() && input.header_window.is_none() && !retained {
        return Err("bitcoin_timing_requires_header_window");
    }
    if input.cross_chain_funding.is_some()
        && (input.timing.is_none() || input.claim_template.is_none())
    {
        return Err("bitcoin_cross_chain_funding_inputs");
    }
    let checked_archive_required = if input.cross_chain_outcome.is_some() {
        Some((
            "bitcoin_cross_chain_outcome_archive_required",
            "bitcoin_cross_chain_outcome_regtest_required",
        ))
    } else if input.cross_chain_refund.is_some() {
        Some((
            "bitcoin_cross_chain_refund_archive_required",
            "bitcoin_cross_chain_refund_regtest_required",
        ))
    } else {
        None
    };
    if let Some((archive_required, regtest_required)) =
        checked_archive_required.filter(|_| !retained)
    {
        let header = input.header_window.as_ref().ok_or(archive_required)?;
        if header.validation != refund_context::HeaderPolicy::BitcoinCoreRegtest {
            return Err(regtest_required);
        }
        if header.block_archive.is_none() {
            return Err(archive_required);
        }
    }
    if input.header_window.is_some() && input.inclusion.is_none() {
        return Err("bitcoin_header_window_requires_inclusion");
    }
    let contract = Contract::new(
        input.alice_xonly.0,
        input.bob_xonly.0,
        input.refund_locktime,
        input.amount_sat,
    )
    .map_err(error)?;
    let txid = hex(&input.txid.0)
        .parse()
        .map_err(|_| "bitcoin_transaction_id")?;
    let outpoint = OutPoint::new(txid, input.vout);
    let (matched, window_source, observation_binding) = if let Some(pin) = input.retained_regtest {
        let capture = bitcoin_observe::pinned_capture(
            &pin.observation_config,
            &contract,
            outpoint,
            observe::CapturePin {
                selection_id: pin.selection_id.0,
                manifest_sha256: pin.manifest_sha256.0,
            },
        )?;
        let observed = capture.observation;
        let binding = json!({
            "source_id":hex(&observed.source_id),"selection_id":hex(&observed.selection_id),
            "manifest_sha256":hex(&observed.manifest_sha256),"source_authentication":"not_established",
        });
        let window = WindowSource::Retained {
            window: observed.window,
            headers: capture.headers,
            archive: observed.archive,
        };
        (capture.matched, Some(window), Some(binding))
    } else {
        let raw_path = input
            .raw_transaction
            .as_deref()
            .ok_or("bitcoin_config_format")?;
        let matched = read_funding(&contract, outpoint, raw_path, input.inclusion)?;
        (matched, input.header_window.map(WindowSource::Files), None)
    };
    let report = matched.report();
    let inclusion = report.inclusion.map(|checked| {
        json!({
            "block_hash":checked.block_hash.to_string(), "proof_index":checked.proof_index,
            "proof_sha256":hex(&checked.proof_sha256),
        })
    });
    let mut document = json!({
        "schema":"ptlc-bitcoin-funding-proof-report-v1", "status":"matched_outpoint",
        "txid":report.outpoint.txid.to_string(), "vout":report.outpoint.vout,
        "amount_sat":input.amount_sat, "script_pubkey":hex(&contract.commitment().script_pubkey()),
        "raw_transaction_sha256":hex(&report.transaction_sha256), "output_sha256":hex(&report.output_sha256),
        "transaction_inclusion":if inclusion.is_some() { "matched_selected_header" } else { "not_established" },
        "inclusion":inclusion,
        "canonicality":"not_established", "finality":"not_established", "unspent_status":"not_established",
        "witness_validity":"not_established", "action_permission":"none",
    });
    if let Some(binding) = observation_binding {
        document["retained_regtest"] = binding;
    }
    let has_both_spends = input.observed_refund.is_some()
        && input
            .claim_template
            .as_ref()
            .is_some_and(|claim| claim.observed_claim.is_some());
    let mut claim = input
        .claim_template
        .map(|claim| review_claim_template(&matched, claim))
        .transpose()?;
    if input.cross_chain_settlement.is_some()
        && (window_source.is_none()
            || !claim
                .as_ref()
                .is_some_and(|claim| claim.archive_completion.is_some()))
    {
        return Err("bitcoin_cross_chain_settlement_claim_archive_required");
    }
    if window_source.is_none()
        && claim
            .as_ref()
            .is_some_and(|claim| claim.archive_completion.is_some())
    {
        return Err("bitcoin_claim_completion_requires_archive");
    }
    let mut observed_refund = input
        .observed_refund
        .map(|refund| review_refund_witness(&matched, refund))
        .transpose()?;
    let mut resolution = None;
    let mut archive_resolution = None;
    let mut view = None;
    let mut cross_chain_funding = None;
    let mut cross_chain_settlement = None;
    let mut cross_chain_outcome = None;
    let mut adaptor_completion = None;
    if let Some(source) = window_source {
        let claim_spend = claim.as_ref().and_then(|claim| claim.spend);
        let refund_spend = observed_refund.as_ref().map(|(_, spend)| *spend);
        let claim_inclusion = claim_spend.and_then(|spend| spend.inclusion);
        let refund_inclusion = refund_spend.and_then(|spend| spend.inclusion);
        let checked = source.review(&matched, claim_inclusion, refund_inclusion)?;
        let selected = &checked.selected;
        let window = selected.window;
        resolution = Some((selected.resolution(), window));
        let refund = window.refund_clock(contract.refund_locktime());
        let (clock, locktime) = match refund.locktime {
            RefundLocktime::BlockHeight(value) => ("next_block_height", value),
            RefundLocktime::UnixTime(value) => ("tip_median_time_past", value),
        };
        document["header_window"] = json!({
            "scope":"selected_linked_window",
            "anchor":{"hash":window.anchor.block_hash.to_string(),"height":window.anchor.height},
            "tip":{"hash":window.tip.block_hash.to_string(),"height":window.tip.height},
            "headers_sha256":hex(&window.header_bytes_sha256),
            "funding_height":window.funding_height,
            "funding_successors":window.tip.height - window.funding_height,
            "tip_median_time_past":window.tip_median_time_past,
            "next_block_height":window.next_block_height,
            "refund_clock":{"clock":clock,"value":refund.next_block_clock,"locktime":locktime,"passed":refund.passed()},
        });
        if let Some(work) = window.regtest_work {
            document["header_window"]["proof_of_work"] = json!({
                "status":"verified", "policy":"bitcoin_core_regtest",
                "chainwork_hex":hex(&work.to_be_bytes()),
                "headers_checked":window.next_block_height, "median_time_checks":window.tip.height,
                "future_time":"not_established",
            });
        }
        let timing = if let Some(assumptions) = input.timing {
            let compared = assumptions.compare(refund).map_err(refund_error)?;
            let fits = compared.nom_margin_fits
                && compared.bitcoin_margin_fits
                && !compared.refund_clock_passed;
            document["timing"] = json!({
                "scope":"caller_supplied_common_clock",
                "status":if fits { "conditional_fit" } else { "conflict" },
                "assumptions":assumptions,
                "nom_resolution_bound":compared.nom_resolution_bound,
                "bitcoin_resolution_bound":compared.bitcoin_resolution_bound,
                "nom_margin_fits":compared.nom_margin_fits,
                "bitcoin_margin_fits":compared.bitcoin_margin_fits,
                "refund_clock_passed":compared.refund_clock_passed,
                "cross_chain_clock_binding":"not_established",
            });
            Some((assumptions, fits))
        } else {
            None
        };
        if let Some(policy) = input.cross_chain_funding {
            let nom = claim
                .as_ref()
                .and_then(|claim| claim.nom.as_ref())
                .ok_or("bitcoin_cross_chain_funding_nom")?;
            let timing = timing.ok_or("bitcoin_cross_chain_funding_inputs")?;
            let (funding_report, reviewed) =
                review_cross_chain_funding(policy, &checked, nom, timing)?;
            document["cross_chain_funding"] = funding_report;
            cross_chain_funding = Some(reviewed);
        }
        if let (Some(claim), Some(included)) = (&mut claim, claim_inclusion) {
            claim.report["observed_claim"]["selected_window"] =
                placement_report(window, selected.claim, included, SpendKind::Claim);
        }
        if let (Some((document, _)), Some(included)) = (&mut observed_refund, refund_inclusion) {
            document["selected_window"] = placement_report(
                window,
                selected.refund.map(|refund| refund.position),
                included,
                SpendKind::Refund,
            );
            if let Some(clock) = selected.refund.and_then(|refund| refund.clock) {
                document["locktime_at_inclusion"] = json!(if clock.passed() {
                    "satisfied"
                } else {
                    "locked"
                });
                document["inclusion_clock"] = inclusion_clock_report(clock);
            }
        }
        let requested_completion = claim.as_ref().and_then(|claim| claim.archive_completion);
        if requested_completion.is_some() && checked.archive.is_none() {
            return Err("bitcoin_claim_completion_requires_archive");
        }
        if input.cross_chain_settlement.is_some() && window.regtest_work.is_none() {
            return Err("bitcoin_cross_chain_settlement_regtest_required");
        }
        if let Some(archive) = &checked.archive {
            let resolved = resolve_archive(selected, archive, claim_spend, refund_spend);
            let placement = requested_completion
                .map(|completion| completion_placement(archive, resolved, completion.check));
            let refund = match (resolved, archive.spends.as_slice()) {
                (
                    ArchiveResolution::Observed(funding_spends::Resolution::RefundObserved(clock)),
                    [spend],
                ) => Some((*spend, clock)),
                _ => None,
            };
            archive_resolution = Some(archive_resolution_report(
                report.outpoint,
                window,
                archive,
                resolved,
            ));
            document["funding_spend_scan"] = spend_archive_report(
                window,
                archive,
                claim_spend.map(ObservedSpend::identity),
                refund_spend.map(ObservedSpend::identity),
            );
            if let Some(policy) = input.cross_chain_refund {
                let nom = claim
                    .as_ref()
                    .and_then(|claim| claim.nom.as_ref())
                    .and_then(NomFundingContext::refund_evidence)
                    .ok_or("bitcoin_cross_chain_refund_nom_required")?;
                document["cross_chain_refund"] = bitcoin_refund_pair::report(
                    policy,
                    bitcoin_refund_pair::BitcoinEvidence {
                        window,
                        archive_sha256: archive.archive_sha256,
                        status: archive_outcome(resolved).0,
                        refund,
                    },
                    nom,
                );
            }
            if let Some(options) = input.cross_chain_outcome {
                let nom = claim
                    .as_ref()
                    .and_then(|claim| claim.nom.as_ref())
                    .and_then(NomFundingContext::outcome_evidence)
                    .ok_or("bitcoin_cross_chain_outcome_nom_required")?;
                let (outcome, comparison) = bitcoin_outcome::review(
                    options,
                    bitcoin_outcome::BitcoinEvidence {
                        window,
                        archive_sha256: archive.archive_sha256,
                        archive_status: archive_outcome(resolved).0,
                        claim: placement.as_ref(),
                        refund,
                    },
                    nom,
                )?;
                document["cross_chain_outcome"] = outcome;
                cross_chain_outcome = comparison;
            }
            if let (Some(claim), Some(completion), Some(placement)) =
                (&mut claim, requested_completion, placement)
            {
                if let Some(witness) = claim
                    .witnesses
                    .as_mut()
                    .and_then(|evidence| evidence.bitcoin.as_mut())
                {
                    witness.archive_position = placement.spend;
                }
                claim.report["observed_claim"]["adaptor_completion_placement"] =
                    archive_completion_report(window, archive, &placement);
                if let Some(policy) = input.cross_chain_settlement {
                    let nom = claim
                        .nom
                        .as_ref()
                        .ok_or("bitcoin_cross_chain_settlement_nom_required")?;
                    let review = bitcoin_settlement::review(
                        policy,
                        bitcoin_settlement::BitcoinEvidence {
                            window,
                            archive_sha256: archive.archive_sha256,
                            placement: &placement,
                        },
                        nom.settlement_evidence()
                            .ok_or("bitcoin_cross_chain_settlement_nom_required")?,
                    );
                    document["cross_chain_settlement"] = review.report();
                    cross_chain_settlement = Some(review);
                }
                adaptor_completion = completion.comparison.map(|binding| CompletionObservation {
                    binding,
                    capture: completion.capture,
                    check: completion.check,
                    placement,
                    archive_sha256: archive.archive_sha256,
                });
            }
        }
        view = Some(checked);
    }
    let mut witnesses = None;
    if let Some(claim) = claim {
        document["claim_template"] = claim.report;
        witnesses = claim.witnesses;
    }
    if let Some((refund, _)) = observed_refund {
        document["observed_refund"] = refund;
    }
    if let Some(archive) = archive_resolution {
        document["spend_resolution"] = archive;
    } else if has_both_spends {
        document["spend_resolution"] = spend_resolution_report(report.outpoint, resolution);
    }
    Ok(ProofEvaluation {
        report: document,
        funding: report,
        view,
        cross_chain_funding,
        cross_chain_settlement,
        cross_chain_outcome,
        adaptor_completion,
        witnesses,
    })
}

fn read_funding(
    contract: &Contract,
    outpoint: OutPoint,
    path: &Path,
    inclusion: Option<InclusionInput>,
) -> Result<funding_proof::MatchedOutput, &'static str> {
    let transaction = read_bounded(path, funding_proof::MAX_TRANSACTION_BYTES).map_err(
        |failure| match failure {
            InputError::Read => "bitcoin_transaction_read",
            InputError::Size => "bitcoin_transaction_size",
        },
    )?;
    let proof = inclusion
        .map(|pin| -> Result<_, &'static str> {
            let block_hash = hex(&pin.block_hash.0)
                .parse()
                .map_err(|_| "bitcoin_block_hash")?;
            let bytes = read_bounded(&pin.merkle_block, funding_proof::MAX_PROOF_BYTES).map_err(
                |failure| match failure {
                    InputError::Read => "bitcoin_proof_read",
                    InputError::Size => "bitcoin_proof_size",
                },
            )?;
            Ok((block_hash, bytes))
        })
        .transpose()?;
    funding_proof::match_output(
        contract,
        outpoint,
        &transaction,
        proof
            .as_ref()
            .map(|(block_hash, bytes)| funding_proof::Proof {
                block_hash: *block_hash,
                bytes,
            }),
    )
    .map_err(proof_error)
}

fn review_cross_chain_funding(
    policy: CrossChainFundingInput,
    bitcoin: &ProofView,
    nom: &NomFundingContext,
    (assumptions, timing_fits): (refund_context::TimingAssumptions, bool),
) -> Result<(Value, CrossChainFundingReview), &'static str> {
    let window = bitcoin.selected.window;
    let archive = bitcoin
        .archive
        .as_ref()
        .filter(|_| window.regtest_work.is_some())
        .ok_or("bitcoin_cross_chain_funding_bitcoin")?;
    let (anchor, confirmed) = nom
        .confirmed
        .as_ref()
        .ok_or("bitcoin_cross_chain_funding_nom")?;
    let entry = confirmed
        .entry_state
        .as_ref()
        .ok_or("bitcoin_cross_chain_funding_nom")?;
    let nom_successors = match confirmed.observation {
        Observation::AcceptedInView {
            receive_included_at,
            ..
        } => confirmed
            .checkpoint
            .tip
            .height
            .checked_sub(receive_included_at.height),
        _ => None,
    };
    let bitcoin_successors = window.tip.height - window.funding_height;
    let bitcoin_depth_met = bitcoin_successors >= policy.minimum_bitcoin_successors;
    let nom_depth_met = nom_successors.is_some_and(|count| count >= policy.minimum_nom_successors);
    let no_bitcoin_spend = archive.spends.is_empty()
        && bitcoin.selected.claim.is_none()
        && bitcoin.selected.refund.is_none();
    let nom_write_matches = matches!(entry.at_receive, Some(EntryChange::MatchedTerms(_)));
    let nom_tip_matches = matches!(entry.at_tip, EntryChange::MatchedTerms(_));
    let nom_write_remains_current = nom_write_matches && entry.at_receive == Some(entry.at_tip);
    let nom_tip_before_expiry = confirmed
        .tip_timestamp
        .is_some_and(|timestamp| timestamp < nom.expires_at);
    let no_reclaim_conflict = match &entry.reclaim_lock {
        ReclaimLockObservation::Unobserved => true,
        ReclaimLockObservation::Anchor { state, .. }
        | ReclaimLockObservation::SignedPatch { state, .. } => *state == ReclaimLockState::Absent,
    };
    let nom_branch = policy.compare_nom_branch.then(|| confirmed.branch.clone());
    let review = CrossChainFundingReview {
        terms: nom.terms,
        policy,
        assumptions,
        nom_anchor: *anchor,
        nom_checkpoint: confirmed.checkpoint,
        nom_producer_selection: confirmed.producer_selection,
        nom_branch,
        conditions: [
            ("bitcoin_successor_depth", bitcoin_depth_met),
            ("no_bitcoin_spend_in_selected_view", no_bitcoin_spend),
            ("nom_successor_depth_after_receive", nom_depth_met),
            (
                "nom_receive_write_remains_current",
                nom_write_remains_current,
            ),
            ("nom_tip_precedes_expiry", nom_tip_before_expiry),
            (
                "no_nom_companion_reclaim_conflict_at_tip",
                no_reclaim_conflict,
            ),
            ("caller_timing_model_fits", timing_fits),
        ],
    };
    let mut report = json!({
        "scope":"caller_selected_nom_and_bitcoin_regtest_views",
        "status":if review.conditions_met() { "conditions_met_in_selected_views" } else { "conditions_not_met" },
        "bitcoin":{"headers_sha256":hex(&window.header_bytes_sha256),"archive_sha256":hex(&archive.archive_sha256),
            "successors":bitcoin_successors,"minimum_successors":review.policy.minimum_bitcoin_successors,
            "minimum_met":bitcoin_depth_met,"no_spend_observed_in_selected_view":no_bitcoin_spend},
        "nom":{"checkpoint":hex(&confirmed.checkpoint.digest),"successors_after_receive":nom_successors,
            "minimum_successors":review.policy.minimum_nom_successors,"minimum_met":nom_depth_met,
            "receive_momentum_write_matches":nom_write_matches,"tip_entry_matches":nom_tip_matches,
            "receive_write_remains_current":nom_write_remains_current,
            "tip_timestamp":confirmed.tip_timestamp,"expires_at":nom.expires_at,"tip_before_expiry":nom_tip_before_expiry,
            "no_companion_reclaim_conflict_at_tip":no_reclaim_conflict},
        "caller_timing_model_fits":timing_fits,"cross_chain_clock_binding":"not_established",
        "canonicality":"not_established","finality":"not_established","action_permission":"none",
    });
    if review.nom_branch.is_some() {
        report["nom_branch_comparison"] = json!("requested");
    }
    Ok((report, review))
}

pub(super) fn inclusion_clock_report(clock: refund_context::RefundClock) -> Value {
    let (kind, locktime) = match clock.locktime {
        RefundLocktime::BlockHeight(value) => ("including_block_height", value),
        RefundLocktime::UnixTime(value) => ("previous_median_time_past", value),
    };
    json!({"kind":kind, "value":clock.next_block_clock, "locktime":locktime})
}

#[derive(Clone, Copy)]
enum ArchiveResolution {
    Observed(funding_spends::Resolution),
    ConflictingEvidence,
    FundingOrderConflict,
}

fn resolve_archive(
    selected: &refund_context::SpendWindow,
    archive: &funding_spends::Review,
    claim: Option<ObservedSpend>,
    refund: Option<ObservedSpend>,
) -> ArchiveResolution {
    use funding_spends::Resolution;
    use refund_context::SpendResolution;

    let paired = selected.resolution();
    let resolved = if paired == SpendResolution::ConflictingSpends {
        Resolution::ConflictingSpends
    } else {
        archive.resolution(
            claim.map(ObservedSpend::identity),
            refund.map(ObservedSpend::identity),
        )
    };
    let agrees_with_archive =
        |capture: Option<ObservedSpend>, placement: Option<refund_context::SpendPlacement>| {
            let Some((capture, placement)) = capture.zip(placement) else {
                return true;
            };
            let Some(included) = capture.inclusion else {
                return true;
            };
            placement.height < selected.window.funding_height
                || archive.spends.iter().any(|spend| {
                    spend.txid == capture.txid
                        && spend.wtxid == capture.wtxid
                        && spend.block == included.block
                        && spend.height == placement.height
                        && spend.transaction_index == included.index
                })
        };
    match resolved {
        Resolution::ConflictingSpends => ArchiveResolution::Observed(resolved),
        _ if !agrees_with_archive(claim, selected.claim)
            || !agrees_with_archive(refund, selected.refund.map(|refund| refund.position)) =>
        {
            ArchiveResolution::ConflictingEvidence
        }
        Resolution::SpendBeforeFunding => ArchiveResolution::Observed(resolved),
        _ if paired == SpendResolution::FundingOrderConflict => {
            ArchiveResolution::FundingOrderConflict
        }
        _ => ArchiveResolution::Observed(resolved),
    }
}

fn archive_resolution_report(
    outpoint: OutPoint,
    window: refund_context::Window,
    archive: &funding_spends::Review,
    resolved: ArchiveResolution,
) -> Value {
    let (status, clock) = archive_outcome(resolved);
    let mut report = json!({
        "status":status,"source":"complete_funding_block_archive","archive_sha256":hex(&archive.archive_sha256),
        "outpoint":{"txid":outpoint.txid.to_string(),"vout":outpoint.vout},
        "selected_window":{
            "tip_hash":window.tip.block_hash.to_string(),"tip_height":window.tip.height,
            "headers_sha256":hex(&window.header_bytes_sha256),
        },
        "canonicality":"not_established","finality":"not_established","action_permission":"none",
    });
    if let Some(clock) = clock {
        report["refund_inclusion_clock"] = inclusion_clock_report(clock);
    }
    report
}

fn archive_outcome(
    resolved: ArchiveResolution,
) -> (&'static str, Option<refund_context::RefundClock>) {
    use ArchiveResolution::*;
    use funding_spends::Resolution::*;

    match resolved {
        Observed(ConflictingSpends) => ("conflicting_spends_in_selected_window", None),
        ConflictingEvidence => ("conflicting_spend_evidence", None),
        Observed(SpendBeforeFunding) => ("spend_before_funding", None),
        FundingOrderConflict => ("funding_order_conflict", None),
        Observed(NoSpendObserved) => ("no_spend_observed_in_complete_archive", None),
        Observed(ClaimObserved) => ("claim_observed_in_complete_archive", None),
        Observed(RefundObserved(clock)) => ("refund_observed_in_complete_archive", Some(clock)),
        Observed(RefundLocked(clock)) => ("refund_locked_at_inclusion", Some(clock)),
        Observed(RefundClockUnestablished) => ("refund_clock_not_established", None),
        Observed(DifferentWitness) => ("different_witness_for_known_transaction", None),
        Observed(Unclassified) => ("unclassified_spend_observed", None),
    }
}

fn completion_placement(
    archive: &funding_spends::Review,
    resolved: ArchiveResolution,
    completion: claim_witness::Completion,
) -> CompletionPlacement {
    use ArchiveResolution::*;
    use funding_spends::Resolution::*;

    let (status, claim) = match (completion, resolved, archive.spends.as_slice()) {
        (claim_witness::Completion::DifferentNonce, _, _) => ("different_nonce", None),
        (_, Observed(ClaimObserved), [spend]) => ("verified_in_selected_archive", Some(*spend)),
        (_, Observed(NoSpendObserved), _) => ("claim_not_observed_in_archive", None),
        (_, Observed(DifferentWitness), _) => ("different_witness_in_archive", None),
        (
            _,
            Observed(ConflictingSpends | SpendBeforeFunding)
            | ConflictingEvidence
            | FundingOrderConflict,
            _,
        ) => ("conflicting_spend_evidence", None),
        _ => ("claim_not_matched_in_archive", None),
    };
    CompletionPlacement {
        status,
        spend: claim,
    }
}

fn archive_completion_report(
    window: refund_context::Window,
    archive: &funding_spends::Review,
    placement: &CompletionPlacement,
) -> Value {
    let position = placement.spend.map(|spend| json!({
        "block_hash":spend.block.to_string(),"height":spend.height,"transaction_index":spend.transaction_index,
        "input_index":spend.input_index,"txid":spend.txid.to_string(),"wtxid":spend.wtxid.to_string(),
        "funding_order":if spend.height == window.funding_height { "after_funding_in_same_block" } else { "later_block" },
        "successors":window.tip.height - spend.height,
    }));
    let refund_at_inclusion = placement.spend.map(|_| match archive.sole_spend_refund_clock() {
        Some(clock) => json!({"status":if clock.passed() { "satisfied" } else { "locked" },"clock":inclusion_clock_report(clock)}),
        None => json!({"status":"not_established"}),
    });
    json!({
        "status":placement.status,"scope":"complete_funding_block_archive","archive_sha256":hex(&archive.archive_sha256),
        "headers_sha256":hex(&window.header_bytes_sha256),"position":position,"refund_lock_at_inclusion":refund_at_inclusion,
        "canonicality":"not_established","finality":"not_established","action_permission":"none",
    })
}

fn spend_resolution_report(
    outpoint: OutPoint,
    selected: Option<(refund_context::SpendResolution, refund_context::Window)>,
) -> Value {
    use refund_context::SpendResolution;

    let status = match selected.map(|(resolution, _)| resolution) {
        None => "selected_window_required",
        Some(SpendResolution::Unresolved) => "spend_not_established_in_selected_window",
        Some(SpendResolution::ClaimObserved) => "claim_observed_in_selected_window",
        Some(SpendResolution::RefundObserved) => "refund_observed_in_selected_window",
        Some(SpendResolution::FundingOrderConflict) => "funding_order_conflict",
        Some(SpendResolution::RefundLocked) => "refund_locked_at_inclusion",
        Some(SpendResolution::RefundClockUnestablished) => "refund_clock_not_established",
        Some(SpendResolution::ConflictingSpends) => "conflicting_spends_in_selected_window",
    };
    let window = selected.map(|(_, window)| {
        json!({
            "tip_hash":window.tip.block_hash.to_string(), "tip_height":window.tip.height,
            "headers_sha256":hex(&window.header_bytes_sha256),
        })
    });
    json!({
        "status":status, "outpoint":{"txid":outpoint.txid.to_string(),"vout":outpoint.vout},
        "selected_window":window, "canonicality":"not_established", "finality":"not_established",
        "action_permission":"none",
    })
}

struct ClaimReview {
    report: Value,
    spend: Option<ObservedSpend>,
    nom: Option<NomFundingContext>,
    archive_completion: Option<CompletionRequest>,
    witnesses: Option<WitnessEvidence>,
}

struct NomFundingContext {
    expires_at: u64,
    terms: CrossChainTerms,
    adaptor_point: [u8; 33],
    confirmed: Option<(AnchorPin, nom_point_lock::ConfirmationReview)>,
    archived: Option<ArchivedNomResolution>,
    unlock_witness: Option<NomWitness>,
}

struct ArchivedNomResolution {
    anchor: AnchorPin,
    view: bitcoin_settlement::NomView,
    unlock: Option<nom_point_lock::unlock::SelectedReview>,
    reclaim: Option<nom_point_lock::reclaim::SelectedReview>,
}

impl NomFundingContext {
    fn settlement_evidence(&self) -> Option<bitcoin_settlement::NomEvidence<'_>> {
        let evidence = self.outcome_evidence()?;
        Some(bitcoin_settlement::NomEvidence {
            anchor: evidence.anchor,
            view: evidence.view,
            unlock: evidence.unlock?,
            terms: evidence.terms,
            adaptor_point: evidence.adaptor_point,
        })
    }

    fn refund_evidence(&self) -> Option<bitcoin_refund_pair::NomEvidence<'_>> {
        let evidence = self.outcome_evidence()?;
        Some(bitcoin_refund_pair::NomEvidence {
            anchor: evidence.anchor,
            view: evidence.view,
            reclaim: evidence.reclaim,
            terms: evidence.terms,
            adaptor_point: evidence.adaptor_point,
        })
    }

    fn outcome_evidence(&self) -> Option<bitcoin_outcome::NomEvidence<'_>> {
        use bitcoin_settlement::NomView;
        let (anchor, view, unlock, reclaim) = if let Some(archived) = &self.archived {
            (
                archived.anchor,
                archived.view,
                archived.unlock.as_ref(),
                archived.reclaim.as_ref(),
            )
        } else {
            let (anchor, checked) = self.confirmed.as_ref()?;
            let view = NomView::History {
                checkpoint: checked.checkpoint,
                producer_selection: checked.producer_selection,
            };
            (
                *anchor,
                view,
                checked.unlock.as_ref(),
                checked.reclaim.as_ref(),
            )
        };
        Some(bitcoin_outcome::NomEvidence {
            anchor,
            view,
            unlock,
            reclaim,
            terms: self.terms,
            adaptor_point: self.adaptor_point,
        })
    }
}

fn review_claim_template(
    matched: &funding_proof::MatchedOutput,
    input: ClaimTemplateInput,
) -> Result<ClaimReview, &'static str> {
    let bytes = read_bounded(&input.raw_transaction, claim_template::MAX_TEMPLATE_BYTES).map_err(
        |failure| match failure {
            InputError::Read => "bitcoin_claim_read",
            InputError::Size => "bitcoin_claim_size",
        },
    )?;
    let terms = claim_template::Terms {
        recipient_output_key: input.recipient_output_key.0,
        fee_sat: input.fee_sat,
    };
    let template = claim_template::match_template(matched, terms, &bytes).map_err(claim_error)?;
    let claim = template.report();
    let mut document = json!({
        "status":"matched_unsigned_template", "txid":claim.txid.to_string(),
        "raw_template_sha256":hex(&claim.raw_template_sha256),
        "recipient_output_key":hex(&terms.recipient_output_key),
        "recipient_amount_sat":claim.recipient_amount_sat, "fee_sat":terms.fee_sat,
        "claim_leaf":hex(&claim.claim_leaf), "sighash_type":"default",
        "sighash":hex(&claim.sighash),
        "signature_validity":"not_established", "relay_policy":"not_established",
        "action_permission":"none",
    });
    let mut selected_pre_signature = None;
    let mut nom_context = None;
    let mut witnesses = None;
    if let Some(pre) = input.alice_pre_signature {
        let (verified, nom) = if let Some(nom) = pre.nom_point_lock {
            let (verified, document, context) = review_nom_point_lock(
                &template,
                pre.expected_adaptor_point.0,
                &pre.wire_hex.0,
                nom,
            )?;
            nom_context = Some(context);
            (verified, Some(document))
        } else {
            (
                template
                    .verify_alice_pre_signature(pre.expected_adaptor_point.0, &pre.wire_hex.0)
                    .map_err(claim_error)?,
                None,
            )
        };
        selected_pre_signature = Some((verified.adaptor_point, pre.wire_hex.0));
        witnesses = Some(WitnessEvidence {
            binding: CompletionBinding {
                template_sha256: claim.raw_template_sha256,
                pre_signature_sha256: verified.wire_sha256,
                adaptor_point: verified.adaptor_point,
            },
            nom: nom_context
                .as_ref()
                .and_then(|context| context.unlock_witness),
            bitcoin: None,
        });
        let mut pre_report = json!({
            "status":"verified_for_template", "alice_xonly":hex(&verified.alice_xonly),
            "adaptor_point":hex(&verified.adaptor_point), "wire_sha256":hex(&verified.wire_sha256),
        });
        if let Some(nom) = nom {
            pre_report["nom_point_lock"] = nom;
        }
        document["alice_pre_signature"] = pre_report;
    }
    let (spend, archive_completion) = if let Some(observed) = input.observed_claim {
        let pin = selected_pre_signature
            .as_ref()
            .map(|(adaptor_point, wire)| claim_witness::CompletionPin {
                adaptor_point: *adaptor_point,
                wire,
            });
        let checked = review_claim_witness(&template, observed, pin)?;
        document["observed_claim"] = checked.report;
        if let Some(evidence) = &mut witnesses {
            evidence.bitcoin = checked.witness;
        }
        (Some(checked.spend), checked.archive_completion)
    } else {
        (None, None)
    };
    Ok(ClaimReview {
        report: document,
        spend,
        nom: nom_context,
        archive_completion,
        witnesses,
    })
}

#[derive(Clone, Copy)]
struct ObservedSpend {
    txid: Txid,
    wtxid: Wtxid,
    inclusion: Option<spend_capture::Inclusion>,
}

impl ObservedSpend {
    fn identity(self) -> funding_spends::TransactionIdentity {
        funding_spends::TransactionIdentity {
            txid: self.txid,
            wtxid: self.wtxid,
        }
    }
}

struct CheckedClaimWitness {
    report: Value,
    spend: ObservedSpend,
    archive_completion: Option<CompletionRequest>,
    witness: Option<BitcoinWitness>,
}

fn review_claim_witness(
    claim: &claim_template::MatchedClaim<'_>,
    input: ObservedClaimInput,
    pre: Option<claim_witness::CompletionPin<'_>>,
) -> Result<CheckedClaimWitness, &'static str> {
    if input.compare_completion_placement && !input.verify_completion_placement {
        return Err("bitcoin_claim_comparison_requires_completion_placement");
    }
    if input.verify_completion_placement && !input.verify_adaptor_completion {
        return Err("bitcoin_claim_placement_requires_adaptor_completion");
    }
    let completion_pin = if input.verify_adaptor_completion {
        Some(pre.ok_or("bitcoin_claim_adaptor_completion_requires_pre_signature")?)
    } else {
        None
    };
    let bytes = read_bounded(&input.raw_transaction, claim_witness::MAX_CLAIM_BYTES).map_err(
        |failure| match failure {
            InputError::Read => "bitcoin_claim_capture_read",
            InputError::Size => "bitcoin_claim_capture_size",
        },
    )?;
    let capture = claim_witness::Capture {
        bytes: &bytes,
        sha256: input.sha256.0,
    };
    let block = input
        .inclusion
        .map(|input| {
            load_spend_block(
                input,
                "bitcoin_claim_block_hash",
                "bitcoin_claim_block_read",
                "bitcoin_claim_block_size",
            )
        })
        .transpose()?;
    let (checked, completion) = claim_witness::review_with_completion(
        claim,
        capture,
        block.as_ref().map(OwnedBlockCapture::capture),
        completion_pin,
    )
    .map_err(witness_error)?;
    let inclusion = checked.inclusion.map(spend_inclusion);
    let mut report = json!({
        "status":"verified_claim_signatures",
        "txid":checked.txid.to_string(), "wtxid":checked.wtxid.to_string(),
        "raw_transaction_sha256":hex(&checked.transaction_sha256),
        "witness_inclusion":if inclusion.is_some() { "matched_selected_header" } else { "not_established" },
        "inclusion":inclusion, "canonicality":"not_established", "finality":"not_established",
        "relay_policy":"not_established", "action_permission":"none",
    });
    if let Some(pre) = pre {
        report["alice_pre_signature_nonce"] = json!(if checked.alice_nonce_x == pre.wire[1..33] {
            "matched"
        } else {
            "different"
        });
    }
    if let Some(completion) = completion {
        report["alice_adaptor_completion"] = json!(match completion {
            claim_witness::Completion::Matched => "verified_for_selected_point",
            claim_witness::Completion::DifferentNonce => "different_nonce",
        });
    }
    let spend = ObservedSpend {
        txid: checked.txid,
        wtxid: checked.wtxid,
        inclusion: checked.inclusion,
    };
    let comparison = if input.compare_completion_placement {
        let pin =
            completion_pin.ok_or("bitcoin_claim_adaptor_completion_requires_pre_signature")?;
        report["adaptor_completion_comparison"] = json!("requested");
        Some(CompletionBinding {
            template_sha256: claim.report().raw_template_sha256,
            pre_signature_sha256: Sha256::digest(pin.wire).into(),
            adaptor_point: pin.adaptor_point,
        })
    } else {
        None
    };
    let archive_completion = completion
        .filter(|_| input.verify_completion_placement)
        .map(|check| CompletionRequest {
            check,
            comparison,
            capture: spend.identity(),
        });
    let witness =
        (completion == Some(claim_witness::Completion::Matched)).then(|| BitcoinWitness {
            capture: spend.identity(),
            capture_sha256: checked.transaction_sha256,
            archive_position: None,
        });
    Ok(CheckedClaimWitness {
        report,
        spend,
        archive_completion,
        witness,
    })
}

fn review_refund_witness(
    funding: &funding_proof::MatchedOutput,
    input: ObservedRefundInput,
) -> Result<(Value, ObservedSpend), &'static str> {
    let bytes = read_bounded(&input.raw_transaction, refund_witness::MAX_REFUND_BYTES).map_err(
        |failure| match failure {
            InputError::Read => "bitcoin_refund_capture_read",
            InputError::Size => "bitcoin_refund_capture_size",
        },
    )?;
    let block = input
        .inclusion
        .map(|input| {
            load_spend_block(
                input,
                "bitcoin_refund_block_hash",
                "bitcoin_refund_block_read",
                "bitcoin_refund_block_size",
            )
        })
        .transpose()?;
    let checked = refund_witness::review(
        funding,
        refund_witness::Terms {
            recipient_output_key: input.recipient_output_key.0,
            fee_sat: input.fee_sat,
        },
        spend_capture::Capture {
            bytes: &bytes,
            sha256: input.sha256.0,
        },
        block.as_ref().map(OwnedBlockCapture::capture),
    )
    .map_err(refund_witness_error)?;
    let inclusion = checked.inclusion.map(spend_inclusion);
    let (kind, locktime) = match checked.locktime {
        RefundLocktime::BlockHeight(value) => ("block_height", value),
        RefundLocktime::UnixTime(value) => ("unix_time", value),
    };
    let report = json!({
        "status":"verified_refund_signature",
        "txid":checked.txid.to_string(), "wtxid":checked.wtxid.to_string(),
        "raw_transaction_sha256":hex(&checked.transaction_sha256), "sighash":hex(&checked.sighash),
        "recipient_output_key":hex(&input.recipient_output_key.0), "recipient_amount_sat":checked.recipient_amount_sat,
        "fee_sat":input.fee_sat, "locktime":{"kind":kind,"value":locktime},
        "witness_inclusion":if inclusion.is_some() { "matched_selected_header" } else { "not_established" },
        "inclusion":inclusion, "locktime_at_inclusion":"not_established",
        "canonicality":"not_established", "finality":"not_established",
        "relay_policy":"not_established", "action_permission":"none",
    });
    Ok((
        report,
        ObservedSpend {
            txid: checked.txid,
            wtxid: checked.wtxid,
            inclusion: checked.inclusion,
        },
    ))
}

fn spend_inclusion(included: spend_capture::Inclusion) -> Value {
    json!({
        "block_hash":included.block.to_string(), "transaction_index":included.index,
        "raw_block_sha256":hex(&included.block_sha256),
    })
}

struct OwnedBlockCapture {
    hash: bitcoin::BlockHash,
    bytes: Vec<u8>,
    sha256: [u8; 32],
}

impl OwnedBlockCapture {
    fn capture(&self) -> spend_capture::BlockCapture<'_> {
        spend_capture::BlockCapture {
            hash: self.hash,
            capture: spend_capture::Capture {
                bytes: &self.bytes,
                sha256: self.sha256,
            },
        }
    }
}

fn load_spend_block(
    input: SpendInclusionInput,
    hash_error: &'static str,
    read_error: &'static str,
    size_error: &'static str,
) -> Result<OwnedBlockCapture, &'static str> {
    let hash = hex(&input.block_hash.0).parse().map_err(|_| hash_error)?;
    let bytes = read_bounded(&input.raw_block, spend_capture::MAX_BLOCK_BYTES).map_err(
        |error| match error {
            InputError::Read => read_error,
            InputError::Size => size_error,
        },
    )?;
    Ok(OwnedBlockCapture {
        hash,
        bytes,
        sha256: input.sha256.0,
    })
}

enum SpendKind {
    Claim,
    Refund,
}

fn placement_report(
    window: refund_context::Window,
    placement: Option<refund_context::SpendPlacement>,
    inclusion: spend_capture::Inclusion,
    kind: SpendKind,
) -> Value {
    use refund_context::FundingOrder;

    let (outside, before_funding, height, successors, index) = match kind {
        SpendKind::Claim => (
            "claim_outside_selected_window",
            "claim_before_funding",
            "claim_height",
            "claim_successors",
            "funding_index_in_claim_block",
        ),
        SpendKind::Refund => (
            "refund_outside_selected_window",
            "refund_before_funding",
            "refund_height",
            "refund_successors",
            "funding_index_in_refund_block",
        ),
    };
    let mut report = json!({
        "scope":"selected_linked_window",
        "headers_sha256":hex(&window.header_bytes_sha256),
        "funding_height":window.funding_height,
        "status":outside,
    });
    if let Some(placement) = placement {
        let (status, order) = match placement.order {
            FundingOrder::LaterBlock => ("ordered", Some("later_block")),
            FundingOrder::SameBlock => ("ordered", Some("same_block")),
            FundingOrder::BeforeFunding => (before_funding, None),
            FundingOrder::ConflictingFundingPosition => ("conflicting_funding_position", None),
        };
        report["status"] = json!(status);
        report["order"] = json!(order);
        report[height] = json!(placement.height);
        report[successors] = json!(window.tip.height - placement.height);
        report[index] = json!(inclusion.funding_index);
    }
    report
}

fn witness_error(failure: claim_witness::Error) -> &'static str {
    use claim_witness::Error as WitnessError;
    match failure {
        WitnessError::Size => "bitcoin_claim_capture_size",
        WitnessError::Digest => "bitcoin_claim_capture_digest",
        WitnessError::Encoding => "bitcoin_claim_capture_encoding",
        WitnessError::Template => "bitcoin_claim_capture_template",
        WitnessError::WitnessShape => "bitcoin_claim_witness_shape",
        WitnessError::ScriptPath => "bitcoin_claim_witness_path",
        WitnessError::AliceSignature => "bitcoin_claim_alice_signature",
        WitnessError::BobSignature => "bitcoin_claim_bob_signature",
        WitnessError::AdaptorPreSignature => "bitcoin_claim_adaptor_pre_signature",
        WitnessError::AdaptorCompletion => "bitcoin_claim_adaptor_completion",
        WitnessError::BlockSize => "bitcoin_claim_block_size",
        WitnessError::BlockDigest => "bitcoin_claim_block_digest",
        WitnessError::BlockEncoding => "bitcoin_claim_block_encoding",
        WitnessError::BlockHeader => "bitcoin_claim_block_hash",
        WitnessError::TransactionRoot => "bitcoin_claim_block_transaction_root",
        WitnessError::BlockTransactions => "bitcoin_claim_block_transactions",
        WitnessError::BlockWitnessCommitment => "bitcoin_claim_block_witness_commitment",
        WitnessError::TransactionMissing => "bitcoin_claim_block_transaction_missing",
        WitnessError::DifferentWitness => "bitcoin_claim_block_witness_mismatch",
    }
}

fn refund_witness_error(failure: refund_witness::Error) -> &'static str {
    use refund_witness::Error as RefundError;
    use spend_capture::Error as CaptureError;
    match failure {
        RefundError::Capture(error) => match error {
            CaptureError::Size => "bitcoin_refund_capture_size",
            CaptureError::Digest => "bitcoin_refund_capture_digest",
            CaptureError::Encoding => "bitcoin_refund_capture_encoding",
            CaptureError::BlockSize => "bitcoin_refund_block_size",
            CaptureError::BlockDigest => "bitcoin_refund_block_digest",
            CaptureError::BlockEncoding => "bitcoin_refund_block_encoding",
            CaptureError::BlockHeader => "bitcoin_refund_block_hash",
            CaptureError::TransactionRoot => "bitcoin_refund_block_transaction_root",
            CaptureError::BlockTransactions => "bitcoin_refund_block_transactions",
            CaptureError::BlockWitnessCommitment => "bitcoin_refund_block_witness_commitment",
            CaptureError::TransactionMissing => "bitcoin_refund_block_transaction_missing",
            CaptureError::DifferentWitness => "bitcoin_refund_block_witness_mismatch",
        },
        RefundError::Shape => "bitcoin_refund_shape",
        RefundError::Outpoint => "bitcoin_refund_outpoint",
        RefundError::Locktime => "bitcoin_refund_locktime",
        RefundError::Sequence => "bitcoin_refund_sequence",
        RefundError::RecipientKey => "bitcoin_refund_recipient_key",
        RefundError::Recipient => "bitcoin_refund_recipient",
        RefundError::Fee => "bitcoin_refund_fee",
        RefundError::WitnessShape => "bitcoin_refund_witness_shape",
        RefundError::ScriptPath => "bitcoin_refund_witness_path",
        RefundError::Sighash => "bitcoin_refund_sighash",
        RefundError::Signature => "bitcoin_refund_signature",
    }
}

fn review_nom_point_lock(
    template: &claim_template::MatchedClaim,
    point: [u8; 33],
    alice_wire: &[u8],
    input: NomPointLockInput,
) -> Result<(claim_template::PreSignatureReview, Value, NomFundingContext), &'static str> {
    let bytes = read_bounded(&input.create_block, nom_point_lock::MAX_CAPTURE_BYTES).map_err(
        |failure| match failure {
            InputError::Read => "bitcoin_nom_create_read",
            InputError::Size => "bitcoin_nom_create_size",
        },
    )?;
    let terms = nom_point_lock::Terms {
        chain_id: input.chain_id,
        entry_id: input.entry_id.0,
        recipient: input.recipient.0,
        deposit: Deposit {
            funder: input.funder.0,
            expires_at: input.expires_at,
        },
        asset: Asset {
            token: input.token.0,
            amount: input.amount.0,
        },
    };
    let capture = nom_point_lock::Capture {
        bytes: &bytes,
        expected_sha256: input.create_sha256.0,
    };
    let matched = nom_point_lock::match_create(template, point, alice_wire, &terms, capture)
        .map_err(nom_point_lock_error)?;
    let checked = matched.report();
    let mut document = json!({
        "status":"matched_account_signed_create", "point_type":2,
        "chain_id":terms.chain_id, "entry_id":hex(&checked.create.hash),
        "funder":hex(&checked.create.address), "account_height":checked.create.height,
        "recipient":hex(&terms.recipient), "expires_at":terms.deposit.expires_at,
        "token":hex(&terms.asset.token), "amount":hex(&terms.asset.amount),
        "capture_sha256":hex(&checked.capture_sha256),
        "acknowledgement":{"height":checked.acknowledged.height,"hash":hex(&checked.acknowledged.hash)},
        "confirmation":"not_established","receive_execution":"not_established",
    });
    if input.confirmation.is_some() && input.archived_confirmation.is_some() {
        return Err("bitcoin_nom_confirmation_ambiguous");
    }
    if input.confirmation.is_none()
        && input.archived_confirmation.is_none()
        && input
            .observed_unlock
            .as_ref()
            .is_some_and(|unlock| unlock.confirmation.is_some())
    {
        return Err("bitcoin_nom_unlock_requires_pinned_view");
    }
    if input.confirmation.is_none()
        && input.archived_confirmation.is_none()
        && input.observed_reclaim.is_some()
    {
        return Err("bitcoin_nom_reclaim_requires_pinned_view");
    }
    let unlock = input
        .observed_unlock
        .map(|input| read_nom_unlock(&matched, input))
        .transpose()?;
    let reclaim = input
        .observed_reclaim
        .map(LoadedNomReclaim::read)
        .transpose()?;
    if let Some(unlock) = &unlock {
        document["observed_unlock"] = nom_unlock_report(unlock.verified.report());
    }
    let confirmed = if let Some(input) = input.confirmation {
        let resolution = nom_point_lock::ResolutionEvidence {
            unlock: unlock.as_ref().and_then(LoadedNomUnlock::evidence),
            reclaim: reclaim.as_ref().map(LoadedNomReclaim::evidence),
        };
        let (anchor, confirmed, window) =
            review_nom_confirmation(&matched, terms.chain_id, input, resolution)?;
        attach_nom_confirmation(&mut document, anchor, &confirmed, window);
        if let Some(unlock) = &confirmed.unlock {
            attach_unlock_confirmation(
                &mut document["observed_unlock"],
                json!({
                    "checkpoint":hex(&confirmed.checkpoint.digest),"tip":momentum(confirmed.checkpoint.tip),
                }),
                unlock,
            );
        }
        if let Some(reclaim) = &confirmed.reclaim {
            let view = bitcoin_settlement::NomView::History {
                checkpoint: confirmed.checkpoint,
                producer_selection: confirmed.producer_selection,
            };
            document["observed_reclaim"] = nom_reclaim_report(view, reclaim);
        }
        Some((anchor, confirmed))
    } else {
        None
    };
    let archived = input.archived_confirmation.map(|input| -> Result<ArchivedNomResolution, &'static str> {
        let resolution = nom_point_lock::ResolutionEvidence {
            unlock: unlock.as_ref().and_then(LoadedNomUnlock::evidence),
            reclaim: reclaim.as_ref().map(LoadedNomReclaim::evidence),
        };
        if resolution.unlock.is_none() && resolution.reclaim.is_none() {
            return Err("bitcoin_nom_archive_unlock_required");
        }
        let VerifiedArchive { archive, selection, end } = verify_settlement_archive(&input.path, input.sha256.0)?;
        let receive = LoadedNomReceive::read(input.receive)?;
        let checked = matched.review_archived_resolution(&archive, end, receive.capture(), resolution)
            .map_err(nom_confirmation_error)?;
        let anchor = AnchorPin { chain_id: selection.chain_id, source_id: selection.source_id, anchor: selection.anchor };
        let view = bitcoin_settlement::NomView::Archive { tip: end, manifest_sha256: input.sha256.0 };
        attach_create_confirmation(&mut document, checked.funding, json!({
            "source_id":hex(&anchor.source_id),"anchor":momentum(anchor.anchor),"tip":momentum(end),
            "archive_manifest_sha256":hex(&input.sha256.0),
            "receive_capture_sha256":hex(&checked.receive_capture_sha256),
        }));
        if let Some(unlock) = &checked.unlock {
            attach_unlock_confirmation(&mut document["observed_unlock"], json!({
                "archive_manifest_sha256":hex(&input.sha256.0),"tip":momentum(end),
            }), unlock);
        }
        if let Some(reclaim) = &checked.reclaim {
            document["observed_reclaim"] = nom_reclaim_report(view, reclaim);
        }
        Ok(ArchivedNomResolution { anchor, view, unlock: checked.unlock, reclaim: checked.reclaim })
    }).transpose()?;
    let context = NomFundingContext {
        expires_at: terms.deposit.expires_at,
        confirmed,
        archived,
        adaptor_point: checked.bitcoin.adaptor_point,
        terms: CrossChainTerms {
            nom_chain_id: terms.chain_id,
            nom_entry_id: checked.create.hash,
            nom_capture_sha256: checked.capture_sha256,
            claim_template_sha256: template.report().raw_template_sha256,
            alice_pre_signature_sha256: checked.bitcoin.wire_sha256,
        },
        unlock_witness: unlock.as_ref().map(|unlock| {
            let observed = unlock.verified.report();
            NomWitness {
                chain_id: terms.chain_id,
                entry_id: checked.create.hash,
                create_sha256: checked.capture_sha256,
                unlock_hash: observed.account.hash,
                capture_sha256: observed.capture_sha256,
            }
        }),
    };
    Ok((checked.bitcoin, document, context))
}

struct LoadedNomUnlock {
    verified: nom_point_lock::unlock::Verified,
    confirmation: Option<LoadedUnlockReceives>,
}

struct LoadedUnlockReceives {
    contract_receive: Option<LoadedNomReceive>,
    recipient_receive: Option<LoadedNomReceive>,
}

impl LoadedNomUnlock {
    fn evidence(&self) -> Option<nom_point_lock::unlock::Evidence<'_>> {
        let confirmation = self.confirmation.as_ref()?;
        Some(nom_point_lock::unlock::Evidence {
            send: &self.verified,
            contract_receive: confirmation
                .contract_receive
                .as_ref()
                .map(LoadedNomReceive::capture),
            recipient_receive: confirmation
                .recipient_receive
                .as_ref()
                .map(LoadedNomReceive::capture),
        })
    }
}

struct LoadedNomReceive {
    raw: Vec<u8>,
    sha256: [u8; 32],
}

impl LoadedNomReceive {
    fn read(input: NomReceiveInput) -> Result<Self, &'static str> {
        let raw =
            read_bounded(&input.block, nom_point_lock::MAX_CAPTURE_BYTES).map_err(|failure| {
                match failure {
                    InputError::Read => "bitcoin_nom_receive_read",
                    InputError::Size => "bitcoin_nom_receive_size",
                }
            })?;
        Ok(Self {
            raw,
            sha256: input.sha256.0,
        })
    }

    fn capture(&self) -> nom_point_lock::Capture<'_> {
        nom_point_lock::Capture {
            bytes: &self.raw,
            expected_sha256: self.sha256,
        }
    }
}

struct LoadedNomReclaim {
    send: LoadedNomReceive,
    block_hash: [u8; 32],
    contract_receive: Option<LoadedNomReceive>,
    funder_receive: Option<LoadedNomReceive>,
}

impl LoadedNomReclaim {
    fn read(input: NomReclaimInput) -> Result<Self, &'static str> {
        let raw =
            read_bounded(&input.block, nom_point_lock::MAX_CAPTURE_BYTES).map_err(|failure| {
                match failure {
                    InputError::Read => "bitcoin_nom_reclaim_read",
                    InputError::Size => "bitcoin_nom_reclaim_size",
                }
            })?;
        Ok(Self {
            send: LoadedNomReceive {
                raw,
                sha256: input.sha256.0,
            },
            block_hash: input.block_hash.0,
            contract_receive: input
                .contract_receive
                .map(LoadedNomReceive::read)
                .transpose()?,
            funder_receive: input
                .funder_receive
                .map(LoadedNomReceive::read)
                .transpose()?,
        })
    }

    fn evidence(&self) -> nom_point_lock::reclaim::Evidence<'_> {
        nom_point_lock::reclaim::Evidence {
            send: self.send.capture(),
            block_hash: self.block_hash,
            contract_receive: self
                .contract_receive
                .as_ref()
                .map(LoadedNomReceive::capture),
            funder_receive: self.funder_receive.as_ref().map(LoadedNomReceive::capture),
        }
    }
}

fn read_nom_unlock(
    matched: &nom_point_lock::MatchedCreate,
    input: NomUnlockInput,
) -> Result<LoadedNomUnlock, &'static str> {
    use nom_point_lock::unlock::Error;
    let bytes =
        read_bounded(&input.block, nom_point_lock::MAX_CAPTURE_BYTES).map_err(|failure| {
            match failure {
                InputError::Read => "bitcoin_nom_unlock_read",
                InputError::Size => "bitcoin_nom_unlock_size",
            }
        })?;
    let verified = matched
        .verify_unlock(
            input.block_hash.0,
            nom_point_lock::Capture {
                bytes: &bytes,
                expected_sha256: input.sha256.0,
            },
        )
        .map_err(|error| match error {
            Error::CaptureSize => "bitcoin_nom_unlock_size",
            Error::CaptureDigest => "bitcoin_nom_unlock_digest",
            Error::Rpc(_) => "bitcoin_nom_unlock_parse",
            Error::AccountProfile => "bitcoin_nom_unlock_account_profile",
            Error::Authorization | Error::AccountSignature(_) => {
                "bitcoin_nom_unlock_account_authorization"
            }
            Error::CallEncoding => "bitcoin_nom_unlock_encoding",
            Error::Entry => "bitcoin_nom_unlock_entry",
            Error::Recipient => "bitcoin_nom_unlock_recipient",
            Error::PointWitness => "bitcoin_nom_unlock_point_witness",
        })?;
    let confirmation = if let Some(captures) = input.confirmation {
        Some(LoadedUnlockReceives {
            contract_receive: captures
                .contract_receive
                .map(LoadedNomReceive::read)
                .transpose()?,
            recipient_receive: captures
                .recipient_receive
                .map(LoadedNomReceive::read)
                .transpose()?,
        })
    } else {
        None
    };
    Ok(LoadedNomUnlock {
        verified,
        confirmation,
    })
}

fn nom_unlock_report(checked: nom_point_lock::unlock::Report) -> Value {
    use nom_point_lock::unlock::Method;
    let method = match checked.method {
        Method::Unlock => "unlock",
        Method::ProxyUnlock => "proxy_unlock",
    };
    json!({
        "status":"verified_account_signed_unlock","method":method,"sha256":hex(&checked.capture_sha256),
        "account":nom_account(checked.account),
        "acknowledgement":momentum(checked.acknowledged),"point_witness":"matched_selected_point",
        "confirmation":"not_established","receive_execution":"not_established","payout":"not_established",
        "action_permission":"none",
    })
}

fn nom_account(account: AccountHeader) -> Value {
    json!({"address":hex(&account.address),"height":account.height,"hash":hex(&account.hash)})
}

fn attach_unlock_confirmation(
    document: &mut Value,
    mut selected: Value,
    checked: &nom_point_lock::unlock::SelectedReview,
) {
    use nom_point_lock::unlock::Progress;
    use payout::Observation::*;

    selected["canonicality"] = json!("not_established");
    selected["finality"] = json!("not_established");
    selected["action_permission"] = json!("none");
    selected["contract_receive_sha256"] =
        json!(checked.contract_receive_sha256.map(|digest| hex(&digest)));
    selected["recipient_receive_sha256"] =
        json!(checked.recipient_receive_sha256.map(|digest| hex(&digest)));
    let status = match checked.progress {
        Progress::FundingNotEstablished => "funding_not_established",
        Progress::SendOutsideView => {
            document["confirmation"] = json!("send_outside_view");
            "send_outside_view"
        }
        Progress::InView {
            included_at,
            confirming_timestamp,
            before_expiry,
            payout,
        } => {
            document["confirmation"] = json!("send_in_selected_view");
            selected["send_included_at"] = momentum(included_at);
            selected["confirming_timestamp"] = json!(confirming_timestamp);
            selected["before_expiry"] = json!(before_expiry);
            let payout_status = match payout {
                OutsideView(_) => "contract_receive_outside_view",
                AwaitingContractReceive => "awaiting_contract_receive",
                MethodErrorInView {
                    parent,
                    included_at,
                } => {
                    document["receive_execution"] = json!("method_error_in_selected_view");
                    selected["contract_receive"] =
                        json!({"account":nom_account(parent),"included_at":momentum(included_at)});
                    "method_error_in_view"
                }
                PayoutInView(paid)
                | RecipientOutsideView { payout: paid, .. }
                | RecipientInView { payout: paid, .. } => {
                    document["receive_execution"] = json!("success_in_selected_view");
                    document["payout"] = json!("contract_send_in_selected_view");
                    selected["contract_receive"] = json!({"account":nom_account(paid.parent),"included_at":momentum(paid.included_at)});
                    selected["payout_send"] = nom_account(paid.child);
                    match payout {
                        RecipientOutsideView { receipt, .. } => {
                            selected["recipient_receive"] = json!({"account":nom_account(receipt)});
                            "recipient_receive_outside_view"
                        }
                        RecipientInView {
                            receipt,
                            included_at,
                            ..
                        } => {
                            selected["recipient_receive"] = json!({"account":nom_account(receipt),"included_at":momentum(included_at)});
                            "recipient_receive_in_view"
                        }
                        _ => "payout_in_view",
                    }
                }
            };
            payout_status
        }
    };
    selected["status"] = json!(status);
    document["selected_view"] = selected;
}

fn nom_reclaim_report(
    view: bitcoin_settlement::NomView,
    checked: &nom_point_lock::reclaim::SelectedReview,
) -> Value {
    use payout::Observation::*;
    use reclaim::Progress;

    let mut report = json!({
        "sha256":hex(&checked.capture_sha256),"account":nom_account(checked.send),
        "acknowledgement":momentum(checked.acknowledged),"tip":momentum(view.tip()),
        "contract_receive_sha256":checked.contract_receive_sha256.map(|digest| hex(&digest)),
        "funder_receive_sha256":checked.funder_receive_sha256.map(|digest| hex(&digest)),
        "canonicality":"not_established","finality":"not_established","action_permission":"none",
    });
    match view {
        bitcoin_settlement::NomView::History { checkpoint, .. } => {
            report["checkpoint"] = json!(hex(&checkpoint.digest))
        }
        bitcoin_settlement::NomView::Archive {
            manifest_sha256, ..
        } => {
            report["archive_manifest_sha256"] = json!(hex(&manifest_sha256));
        }
    }
    let status = match checked.progress {
        Progress::AwaitingFundingAcceptance => "funding_not_established",
        Progress::AwaitingReclaimSend => "awaiting_reclaim_send",
        Progress::SendOutsideView(_) => "reclaim_outside_view",
        Progress::InView {
            send_included_at,
            refund,
        } => {
            report["send_included_at"] = momentum(send_included_at);
            match refund {
                OutsideView(_) => "contract_receive_outside_view",
                AwaitingContractReceive => "awaiting_contract_receive",
                MethodErrorInView {
                    parent,
                    included_at,
                } => {
                    report["contract_receive"] =
                        json!({"account":nom_account(parent),"included_at":momentum(included_at)});
                    "method_error_in_view"
                }
                PayoutInView(paid)
                | RecipientOutsideView { payout: paid, .. }
                | RecipientInView { payout: paid, .. } => {
                    report["contract_receive"] = json!({"account":nom_account(paid.parent),"included_at":momentum(paid.included_at)});
                    report["refund_send"] = nom_account(paid.child);
                    match refund {
                        RecipientOutsideView { receipt, .. } => {
                            report["funder_receive"] = json!({"account":nom_account(receipt)});
                            "funder_receive_outside_view"
                        }
                        RecipientInView {
                            receipt,
                            included_at,
                            ..
                        } => {
                            report["funder_receive"] = json!({"account":nom_account(receipt),"included_at":momentum(included_at)});
                            "funder_receive_in_view"
                        }
                        _ => "refund_in_view",
                    }
                }
            }
        }
    };
    report["status"] = json!(status);
    report
}

fn review_nom_confirmation(
    matched: &nom_point_lock::MatchedCreate,
    chain_id: u64,
    input: NomConfirmationInput,
    resolution: nom_point_lock::ResolutionEvidence<'_>,
) -> Result<
    (
        AnchorPin,
        nom_point_lock::ConfirmationReview,
        Option<PatchWindowPin>,
    ),
    &'static str,
> {
    let (anchor, pins) = input.history.selection(chain_id);
    let producers =
        config::computed_producer_pins(anchor, &pins).map_err(|_| "bitcoin_nom_producer_pins")?;
    if producers.digest() != input.producer_selection.0 {
        return Err("bitcoin_nom_producer_selection");
    }
    let head = input.expected_head.0;
    let history =
        ViewHistory::open_pinned_for_review(&input.view_history, anchor, producers, Some(head))
            .map_err(|_| "bitcoin_nom_view_history")?;
    let receive = input.receive.map(LoadedNomReceive::read).transpose()?;
    let capture = receive.as_ref().map(LoadedNomReceive::capture);
    let window = input
        .entry_patch_window
        .as_deref()
        .map(PatchWindow::load)
        .transpose()?;
    let patches = window.as_ref().map(PatchWindow::patches);
    let confirmed = matched
        .review_in_history_with_resolution(&history, head, capture, patches.as_deref(), resolution)
        .map_err(nom_confirmation_error)?;
    let pin = window
        .as_ref()
        .zip(patches.as_ref())
        .map(|(window, patches)| PatchWindowPin {
            digest: window.digest,
            count: patches.len(),
        });
    Ok((anchor, confirmed, pin))
}

struct PatchWindowPin {
    digest: [u8; 32],
    count: usize,
}

fn attach_nom_confirmation(
    document: &mut Value,
    anchor: AnchorPin,
    checked: &nom_point_lock::ConfirmationReview,
    window: Option<PatchWindowPin>,
) {
    attach_create_confirmation(
        document,
        checked.observation,
        json!({
            "source_id":hex(&anchor.source_id), "anchor":momentum(anchor.anchor),
            "checkpoint":hex(&checked.checkpoint.digest), "snapshot":hex(&checked.checkpoint.snapshot),
            "tip":momentum(checked.checkpoint.tip), "producer_selection":hex(&checked.producer_selection),
            "receive_capture_sha256":checked.receive_capture_sha256.map(|hash| hex(&hash)),
        }),
    );
    if let (Some(entry), Some(window)) = (&checked.entry_state, window) {
        document["selected_view"]["entry_state"] = json!({
            "scope":"producer_pinned_selected_view",
            "funding_write":entry.at_receive.map(entry_change)
                .unwrap_or_else(|| json!({"status":"receive_not_established"})),
            "at_tip":entry_change(entry.at_tip),
            "reclaim_lock_at_tip":entry_patch::reclaim_lock_report(&entry.reclaim_lock),
            "patch_count":window.count, "window_sha256":hex(&window.digest),
            "canonicality":"not_established", "finality":"not_established", "action_permission":"none",
        });
    }
}

fn attach_create_confirmation(document: &mut Value, observation: Observation, mut selected: Value) {
    let (status, send, receive, executed) = match observation {
        Observation::SendOutsideView(_) => ("send_outside_view", None, None, false),
        Observation::AwaitingReceive { send_included_at } => {
            ("awaiting_receive", Some(send_included_at), None, false)
        }
        Observation::ReceiveOutsideView {
            send_included_at,
            receive,
        } => (
            "receive_outside_view",
            Some(send_included_at),
            Some(json!({"height":receive.height,"hash":hex(&receive.hash)})),
            false,
        ),
        Observation::AcceptedInView {
            send_included_at,
            receive,
            receive_included_at,
        } => (
            "accepted_in_view",
            Some(send_included_at),
            Some(json!({"height":receive.height,"hash":hex(&receive.hash),
                    "included_at":momentum(receive_included_at)})),
            true,
        ),
    };
    document["confirmation"] = json!(if send.is_some() {
        "send_in_selected_view"
    } else {
        "send_outside_view"
    });
    document["receive_execution"] = json!(if executed {
        "success_in_selected_view"
    } else {
        "not_established"
    });
    selected["status"] = json!(status);
    selected["send_included_at"] = json!(send.map(momentum));
    selected["receive"] = json!(receive);
    document["selected_view"] = selected;
}

fn entry_change(change: EntryChange) -> Value {
    let (status, at) = match change {
        EntryChange::MatchedTerms(at) => ("matched_terms", at),
        EntryChange::ConflictingTerms(at) => ("conflicting_terms", at),
        EntryChange::Deleted(at) => ("deleted", at),
        EntryChange::Unobserved => return json!({"status":"unobserved"}),
    };
    json!({"status":status, "momentum":momentum(at)})
}

fn nom_confirmation_error(failure: nom_point_lock::ConfirmationError) -> &'static str {
    use nom_point_lock::ConfirmationError as ConfirmError;
    match failure {
        ConfirmError::History(_) => "bitcoin_nom_view_history",
        ConfirmError::Head => "bitcoin_nom_view_head",
        ConfirmError::Selection => "bitcoin_nom_view_selection",
        ConfirmError::ReceiveCapture => "bitcoin_nom_receive_digest",
        ConfirmError::Funding(funding::Error::ExecutionStatus) => "bitcoin_nom_receive_status",
        ConfirmError::Funding(funding::Error::ExpiredAtConfirmation) => {
            "bitcoin_nom_receive_expiry"
        }
        ConfirmError::Funding(_) => "bitcoin_nom_receive_context",
        ConfirmError::EntryPatch(error) => entry_patch::patch_error(error),
        ConfirmError::Unlock(error) => {
            use nom_point_lock::unlock::ConfirmationError::*;
            match error {
                Entry => "bitcoin_nom_unlock_entry",
                Capture => "bitcoin_nom_unlock_receive_digest",
                MissingContractReceive => "bitcoin_nom_unlock_contract_receive_required",
                View(_) | Acknowledgement => "bitcoin_nom_unlock_confirmation_context",
                FundingOrder => "bitcoin_nom_unlock_funding_order",
                ExpiredPayout => "bitcoin_nom_unlock_expired_payout",
                Payout(_) => "bitcoin_nom_unlock_payout",
            }
        }
        ConfirmError::Reclaim(error) => {
            use nom_point_lock::reclaim::Error::*;
            match error {
                Capture => "bitcoin_nom_reclaim_capture_digest_or_size",
                MissingContractReceive => "bitcoin_nom_reclaim_contract_receive_required",
                Reclaim(reclaim::Error::FundingAfterReclaim | reclaim::Error::ContractOrder) => {
                    "bitcoin_nom_reclaim_funding_order"
                }
                Reclaim(reclaim::Error::ReclaimNotDue) => "bitcoin_nom_reclaim_before_expiry",
                Reclaim(reclaim::Error::Authorization | reclaim::Error::Send(_)) => {
                    "bitcoin_nom_reclaim_account_authorization"
                }
                Reclaim(reclaim::Error::Payout(_)) => "bitcoin_nom_reclaim_payout",
                Reclaim(_) => "bitcoin_nom_reclaim_profile",
            }
        }
        ConfirmError::ConflictingPayouts => "bitcoin_nom_conflicting_resolution_payouts",
    }
}

fn nom_point_lock_error(failure: nom_point_lock::Error) -> &'static str {
    use nom_point_lock::Error as NomError;
    match failure {
        NomError::Bitcoin(error) => claim_error(error),
        NomError::Terms => "bitcoin_nom_create_terms",
        NomError::CaptureSize => "bitcoin_nom_create_size",
        NomError::CaptureDigest => "bitcoin_nom_create_digest",
        NomError::Create(funding::Error::SendProfile) => "bitcoin_nom_create_profile",
        NomError::Create(funding::Error::CreateArguments) => "bitcoin_nom_create_arguments",
        NomError::Create(funding::Error::Authorization | funding::Error::Send(_)) => {
            "bitcoin_nom_create_authorization"
        }
        NomError::Create(_) => "bitcoin_nom_create",
    }
}

fn claim_error(failure: claim_template::Error) -> &'static str {
    use claim_template::Error as ClaimError;
    match failure {
        ClaimError::Size => "bitcoin_claim_size",
        ClaimError::Encoding => "bitcoin_claim_encoding",
        ClaimError::TransactionShape => "bitcoin_claim_transaction_shape",
        ClaimError::Outpoint => "bitcoin_claim_outpoint",
        ClaimError::InputShape => "bitcoin_claim_input_shape",
        ClaimError::RecipientKey => "bitcoin_claim_recipient_key",
        ClaimError::Recipient => "bitcoin_claim_recipient",
        ClaimError::Fee => "bitcoin_claim_fee",
        ClaimError::Sighash => "bitcoin_claim_sighash",
        ClaimError::AdaptorPoint => "bitcoin_claim_adaptor_point",
        ClaimError::PreSignatureEncoding => "bitcoin_claim_presignature_encoding",
        ClaimError::PreSignature => "bitcoin_claim_presignature",
    }
}

fn review_window(
    pin: HeaderWindowInput,
    funding: &funding_proof::MatchedOutput,
    claim: Option<spend_capture::Inclusion>,
    refund: Option<spend_capture::Inclusion>,
) -> Result<ProofView, &'static str> {
    let anchor = refund_context::Anchor {
        height: pin.anchor_height,
        block_hash: hex(&pin.anchor_hash.0)
            .parse()
            .map_err(|_| "bitcoin_header_anchor")?,
    };
    let tip = hex(&pin.tip_hash.0)
        .parse()
        .map_err(|_| "bitcoin_header_tip")?;
    let bytes =
        read_bounded(&pin.headers, refund_context::MAX_HEADER_WINDOW_BYTES).map_err(|failure| {
            match failure {
                InputError::Read => "bitcoin_header_window_read",
                InputError::Size => "bitcoin_header_window_size",
            }
        })?;
    let selected = refund_context::review_spends_with_policy(
        &bytes,
        anchor,
        tip,
        funding,
        claim,
        refund,
        pin.validation,
    )
    .map_err(refund_error)?;
    let archive = pin
        .block_archive
        .map(|pins| review_block_archive(&pins, &bytes, &selected.window, funding))
        .transpose()?;
    Ok(ProofView {
        selected,
        headers: bytes,
        archive,
    })
}

fn review_block_archive(
    pins: &[ArchiveBlockInput],
    headers: &[u8],
    window: &refund_context::Window,
    funding: &funding_proof::MatchedOutput,
) -> Result<funding_spends::Review, &'static str> {
    let coverage = (window.tip.height - window.funding_height) as usize + 1;
    if coverage > funding_spends::MAX_BLOCKS || pins.len() != coverage {
        return Err("bitcoin_spend_archive_coverage");
    }
    let mut remaining = funding_spends::MAX_ARCHIVE_BYTES;
    let mut captures = Vec::with_capacity(pins.len());
    for pin in pins {
        let hash = hex(&pin.block_hash.0)
            .parse()
            .map_err(|_| "bitcoin_spend_archive_block_hash")?;
        let limit = remaining.min(spend_capture::MAX_BLOCK_BYTES);
        let bytes = read_bounded(&pin.raw_block, limit).map_err(|error| match error {
            InputError::Read => "bitcoin_spend_archive_read",
            InputError::Size => "bitcoin_spend_archive_size",
        })?;
        remaining -= bytes.len();
        captures.push((
            pin.height,
            OwnedBlockCapture {
                hash,
                bytes,
                sha256: pin.sha256.0,
            },
        ));
    }
    let blocks: Vec<_> = captures
        .iter()
        .map(|(height, block)| funding_spends::BlockPin {
            height: *height,
            block: block.capture(),
        })
        .collect();
    funding_spends::review(funding, window, headers, &blocks).map_err(spend_archive_error)
}

fn spend_archive_report(
    window: refund_context::Window,
    checked: &funding_spends::Review,
    claim: Option<funding_spends::TransactionIdentity>,
    refund: Option<funding_spends::TransactionIdentity>,
) -> Value {
    use funding_spends::CaptureMatch;

    let status = match checked.spends.as_slice() {
        [] => "no_spend_observed",
        [spend] if spend.before_funding => "spend_before_funding",
        [_] => "spend_observed",
        _ => "conflicting_spends_observed",
    };
    let spends: Vec<_> = checked.spends.iter().map(|spend| {
        let txid = spend.txid;
        let wtxid = spend.wtxid;
        let classification = match spend.classify(claim, refund) {
            CaptureMatch::Claim => "matched_claim_capture",
            CaptureMatch::Refund => "matched_refund_capture",
            CaptureMatch::DifferentWitness => "different_witness_for_known_transaction",
            CaptureMatch::Unclassified => "unclassified",
        };
        json!({
            "txid":txid.to_string(), "wtxid":wtxid.to_string(), "block_hash":spend.block.to_string(),
            "height":spend.height, "transaction_index":spend.transaction_index, "input_index":spend.input_index,
            "before_funding":spend.before_funding, "classification":classification,
        })
    }).collect();
    json!({
        "status":status,"scope":"funding_to_selected_tip","funding_height":window.funding_height,
        "tip":{"hash":window.tip.block_hash.to_string(),"height":window.tip.height},
        "header_window_sha256":hex(&window.header_bytes_sha256), "archive_sha256":hex(&checked.archive_sha256),
        "block_count":checked.block_count, "spends":spends,
        "canonicality":"not_established", "finality":"not_established",
        "utxo_status":"not_established", "action_permission":"none",
    })
}

fn spend_archive_error(error: funding_spends::Error) -> &'static str {
    use funding_spends::Error as ArchiveError;
    use spend_capture::Error as BlockError;
    match error {
        ArchiveError::Window => "bitcoin_spend_archive_window",
        ArchiveError::Coverage => "bitcoin_spend_archive_coverage",
        ArchiveError::Size => "bitcoin_spend_archive_size",
        ArchiveError::BlockPosition(_) => "bitcoin_spend_archive_position",
        ArchiveError::Block {
            error: BlockError::BlockDigest,
            ..
        } => "bitcoin_spend_archive_digest",
        ArchiveError::Block {
            error: BlockError::BlockWitnessCommitment,
            ..
        } => "bitcoin_spend_archive_witness_commitment",
        ArchiveError::Block { .. } => "bitcoin_spend_archive_block",
        ArchiveError::FundingPosition => "bitcoin_spend_archive_funding_position",
        ArchiveError::FundingCapture => "bitcoin_spend_archive_funding_capture",
        ArchiveError::FundingRepeated(_) => "bitcoin_spend_archive_funding_repeated",
        ArchiveError::SpendLimit => "bitcoin_spend_archive_reference_limit",
    }
}

fn refund_error(failure: refund_context::Error) -> &'static str {
    use refund_context::Error as RefundError;
    match failure {
        RefundError::WindowSize => "bitcoin_header_window_size",
        RefundError::HeaderEncoding => "bitcoin_header_encoding",
        RefundError::Anchor => "bitcoin_header_anchor",
        RefundError::Parent => "bitcoin_header_parent",
        RefundError::Tip => "bitcoin_header_tip",
        RefundError::Height => "bitcoin_header_height",
        RefundError::RegtestGenesis => "bitcoin_regtest_genesis",
        RefundError::RegtestTarget(_) => "bitcoin_regtest_target",
        RefundError::RegtestProofOfWork(_) => "bitcoin_regtest_proof_of_work",
        RefundError::RegtestMedianTime(_) => "bitcoin_regtest_median_time",
        RefundError::FundingBlock => "bitcoin_funding_block_outside_window",
        RefundError::FundingInclusion => "bitcoin_header_window_requires_inclusion",
        RefundError::ClaimOutpoint => "bitcoin_claim_window_outpoint",
        RefundError::RefundOutpoint => "bitcoin_refund_window_outpoint",
        RefundError::TimingBounds => "bitcoin_timing_bounds",
        RefundError::TimingOverflow => "bitcoin_timing_overflow",
    }
}

fn proof_error(failure: funding_proof::Error) -> &'static str {
    use funding_proof::Error as ProofError;

    match failure {
        ProofError::TransactionSize => "bitcoin_transaction_size",
        ProofError::TransactionEncoding => "bitcoin_transaction_encoding",
        ProofError::TransactionId => "bitcoin_transaction_id",
        ProofError::OutputIndex => "bitcoin_output_index",
        ProofError::Output(failure) => error(failure),
        ProofError::ProofSize => "bitcoin_proof_size",
        ProofError::ProofEncoding => "bitcoin_proof_encoding",
        ProofError::BlockHash => "bitcoin_block_hash",
        ProofError::MerkleTree => "bitcoin_merkle_tree",
        ProofError::TransactionMatch => "bitcoin_merkle_transaction_match",
    }
}

fn error(error: Error) -> &'static str {
    match error {
        Error::Key => "bitcoin_key",
        Error::DuplicateKeys => "bitcoin_duplicate_keys",
        Error::RefundLocktime => "bitcoin_refund_locktime",
        Error::FundingAmount => "bitcoin_funding_amount",
        Error::Commitment => "bitcoin_commitment",
        Error::OutputEncoding => "bitcoin_output_encoding",
        Error::OutputAmount => "bitcoin_output_amount",
        Error::OutputScript => "bitcoin_output_script",
        Error::ScriptPath => "bitcoin_script_path",
    }
}
