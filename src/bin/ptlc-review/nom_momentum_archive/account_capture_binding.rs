use ptlc_swap_engine::{
    scan::MAX_REQUEST_BYTES,
    view::{MomentumId, Selection},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    CapturePin, ExchangeDigests,
    config::{self, Hex, Momentum, hex},
    momentum,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccountCaptureBinding {
    plan: CapturePin,
    send: CapturePin,
    contract_receive: Option<CapturePin>,
    short_funding: Option<FundingReceipts>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FundingReceipts {
    create: CapturePin,
    receive: CapturePin,
}

#[derive(Deserialize)]
struct PlanContext {
    schema: String,
    scope: String,
    action_permission: String,
    chain_id: u64,
    source_id: Hex<32>,
    anchor: Momentum,
    end: Momentum,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountCaptureReceipt {
    schema: String,
    action_permission: String,
    archive_plan_sha256: Hex<32>,
    source_id: Hex<32>,
    archive_end: Momentum,
    exchange_sha256: ExchangeDigests,
}

fn read<T: DeserializeOwned>(pin: &CapturePin, limit: usize) -> Result<T, &'static str> {
    let bytes =
        config::read_bounded(&pin.path, limit).map_err(|_| "account_capture_binding_read")?;
    if <[u8; 32]>::from(Sha256::digest(&bytes)) != pin.sha256.0 {
        return Err("account_capture_binding_digest");
    }
    serde_json::from_slice(&bytes).map_err(|_| "account_capture_binding_format")
}

impl AccountCaptureBinding {
    pub(super) fn review(
        &self,
        selection: Selection,
        end: MomentumId,
        report: &Value,
    ) -> Result<Value, &'static str> {
        let plan: PlanContext = read(&self.plan, 32 * 1024)?;
        if plan.schema != "ptlc-rc3-archive-capture-plan-v1"
            || plan.scope != "local_candidate_boundary_samples"
            || plan.action_permission != "none"
            || plan.source_id.0 != selection.source_id
            || plan.chain_id != selection.chain_id
            || MomentumId::from(plan.anchor) != selection.anchor
            || MomentumId::from(plan.end) != end
        {
            return Err("account_capture_binding_plan");
        }
        let check = |pin: &CapturePin, exchange: &Value| -> Result<Value, &'static str> {
            let receipt: AccountCaptureReceipt = read(pin, MAX_REQUEST_BYTES)?;
            if receipt.schema != "ptlc-rc3-account-capture-receipt-v1"
                || receipt.action_permission != "none"
                || receipt.archive_plan_sha256.0 != self.plan.sha256.0
                || receipt.source_id.0 != selection.source_id
                || MomentumId::from(receipt.archive_end) != end
                || exchange["request_sha256"] != hex(&receipt.exchange_sha256.request.0)
                || exchange["reply_sha256"] != hex(&receipt.exchange_sha256.reply.0)
            {
                return Err("account_capture_binding_exchange");
            }
            Ok(json!(hex(&pin.sha256.0)))
        };
        let account = &report["signed_account_send"];
        let receive = &account["contract_receive"];
        let handoff = &report["short_handoff"];
        let handoff_receive = &handoff["account_rpc_exchanges"]["unlock_receive"];
        let selected_short = &handoff["selected_short_block_hash"];
        let short_receive_selected = !handoff["capture_sha256"]["unlock_receive"].is_null();
        if !account.is_object()
            || self.contract_receive.is_some() != receive.is_object()
            || (self.short_funding.is_some() && !selected_short.is_string())
        {
            return Err("account_capture_binding_selection");
        }
        if selected_short.is_string()
            && (selected_short != &account["account"]["hash"]
                || short_receive_selected != receive.is_object()
                || (receive.is_object()
                    && (handoff_receive["block_hash"] != receive["account"]["hash"]
                        || handoff_receive["request_sha256"] != receive["request_sha256"]
                        || handoff_receive["reply_sha256"] != receive["reply_sha256"])))
        {
            return Err("account_capture_binding_selection");
        }
        let mut verified = json!({"archive_plan_sha256":hex(&self.plan.sha256.0),
            "source_id":hex(&selection.source_id), "archive_end":momentum(end),
            "send_receipt_sha256":check(&self.send, account)?, "action_permission":"none"});
        if let Some(pin) = &self.contract_receive {
            verified["contract_receive_receipt_sha256"] = check(pin, receive)?;
        }
        if let Some(pins) = &self.short_funding {
            let exchanges = &handoff["account_rpc_exchanges"];
            verified["short_funding"] = json!({
                "create_receipt_sha256":check(&pins.create, &exchanges["create"])?,
                "receive_receipt_sha256":check(&pins.receive, &exchanges["create_receive"])?,
            });
        }
        Ok(verified)
    }
}
