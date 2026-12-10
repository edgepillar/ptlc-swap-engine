//! Review the public witness in an exact account-signed type-2 NoM call.

use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use ptlc_crypto_core::{nom_send::SendError, nom_unlock::PTLC_CONTRACT};

use crate::{
    Hash, funding, payout,
    rpc::{RpcBlock, RpcError},
    view::{self, AccountHeader, MomentumId, View},
};

use super::{Capture, MatchedCreate, Terms, checked_digest};

const UNLOCK: [u8; 4] = [0xd3, 0x37, 0x91, 0xd3];
const PROXY_UNLOCK: [u8; 4] = [0x8b, 0xff, 0xc2, 0x16];
const WORD: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    CaptureSize,
    CaptureDigest,
    Rpc(RpcError),
    AccountProfile,
    Authorization,
    AccountSignature(SendError),
    CallEncoding,
    Entry,
    Recipient,
    PointWitness,
}

impl From<RpcError> for Error {
    fn from(error: RpcError) -> Self {
        Self::Rpc(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Unlock,
    ProxyUnlock,
}

#[derive(Clone, Copy)]
pub struct Report {
    pub method: Method,
    pub account: AccountHeader,
    pub acknowledged: MomentumId,
    pub capture_sha256: Hash,
}

/// An authenticated Unlock bound to the exact account-signed Create.
pub struct Verified {
    entry_id: Hash,
    report: Report,
}

impl Verified {
    pub fn report(&self) -> Report {
        self.report
    }
}

pub struct Evidence<'a> {
    pub send: &'a Verified,
    pub contract_receive: Option<Capture<'a>>,
    pub recipient_receive: Option<Capture<'a>>,
}

#[derive(Debug)]
pub enum ConfirmationError {
    Entry,
    Capture,
    MissingContractReceive,
    View(view::Error),
    Acknowledgement,
    FundingOrder,
    ExpiredPayout,
    Payout(payout::Error),
}

#[derive(Clone, Copy)]
#[allow(
    clippy::large_enum_variant,
    reason = "Phase 1 code, frozen: the change would alter its public API"
)]
pub enum Progress {
    FundingNotEstablished,
    SendOutsideView,
    InView {
        included_at: MomentumId,
        confirming_timestamp: u64,
        before_expiry: bool,
        payout: payout::Observation,
    },
}

pub struct SelectedReview {
    pub progress: Progress,
    pub contract_receive_sha256: Option<Hash>,
    pub recipient_receive_sha256: Option<Hash>,
}

impl MatchedCreate {
    /// Check a captured call against this account-verified Create and its full point.
    /// The result describes the send and its public witness only.
    pub fn review_unlock(
        &self,
        selected_hash: Hash,
        capture: Capture<'_>,
    ) -> Result<Report, Error> {
        self.verify_unlock(selected_hash, capture)
            .map(|verified| verified.report())
    }

    pub fn verify_unlock(
        &self,
        selected_hash: Hash,
        capture: Capture<'_>,
    ) -> Result<Verified, Error> {
        verify_point_lock_unlock(
            &self.terms,
            &self.report.bitcoin.adaptor_point,
            selected_hash,
            capture,
        )
    }
}

pub(crate) fn verify_point_lock_unlock(
    terms: &Terms,
    point: &[u8; 33],
    selected_hash: Hash,
    capture: Capture<'_>,
) -> Result<Verified, Error> {
    let capture_sha256 = checked_digest(&capture).map_err(|error| match error {
        super::Error::CaptureSize => Error::CaptureSize,
        _ => Error::CaptureDigest,
    })?;
    let wire = RpcBlock::parse(capture.bytes)?;
    let data = wire.data()?;
    let fields = wire.fields(&data, &[])?;
    if fields.chain_id != terms.chain_id
        || fields.destination != PTLC_CONTRACT
        || fields.amount != [0; 32]
        || fields.height == 0
        || (fields.height == 1) != (fields.previous_hash == [0; 32])
        || !wire.descendant_blocks.is_empty()
    {
        return Err(Error::AccountProfile);
    }
    let (key, signature) = wire.authorization()?;
    let key = key.try_into().map_err(|_| Error::Authorization)?;
    let signature = signature.try_into().map_err(|_| Error::Authorization)?;
    fields
        .verify(&selected_hash, &wire.advertised_hash()?, &key, &signature)
        .map_err(Error::AccountSignature)?;
    let method = verify_call(
        &data,
        fields.sender,
        &terms.entry_id,
        &terms.recipient,
        point,
    )?;
    let account = AccountHeader {
        address: fields.sender,
        height: fields.height,
        hash: selected_hash,
    };
    let acknowledged = MomentumId {
        height: fields.momentum_height,
        hash: fields.momentum_hash,
    };
    Ok(Verified {
        entry_id: terms.entry_id,
        report: Report {
            method,
            account,
            acknowledged,
            capture_sha256,
        },
    })
}

pub(super) fn review_selected(
    view: &View,
    terms: Terms,
    funding: funding::Observation,
    evidence: Evidence<'_>,
) -> Result<SelectedReview, ConfirmationError> {
    if evidence.send.entry_id != terms.entry_id {
        return Err(ConfirmationError::Entry);
    }
    if evidence.recipient_receive.is_some() && evidence.contract_receive.is_none() {
        return Err(ConfirmationError::MissingContractReceive);
    }
    let digest = |capture: Option<&Capture<'_>>| {
        capture
            .map(checked_digest)
            .transpose()
            .map_err(|_| ConfirmationError::Capture)
    };
    let contract_receive_sha256 = digest(evidence.contract_receive.as_ref())?;
    let recipient_receive_sha256 = digest(evidence.recipient_receive.as_ref())?;
    let selected = |progress| SelectedReview {
        progress,
        contract_receive_sha256,
        recipient_receive_sha256,
    };
    let funding::Observation::AcceptedInView {
        receive,
        receive_included_at,
        ..
    } = funding
    else {
        return Ok(selected(Progress::FundingNotEstablished));
    };
    let unlock = evidence.send.report();
    let Some(included_at) = view
        .membership(&unlock.account)
        .map_err(ConfirmationError::View)?
    else {
        return Ok(selected(Progress::SendOutsideView));
    };
    if unlock.acknowledged.height >= included_at.height
        || !view.contains_momentum(unlock.acknowledged)
    {
        return Err(ConfirmationError::Acknowledgement);
    }
    if receive_included_at.height > included_at.height {
        return Err(ConfirmationError::FundingOrder);
    }
    let confirming_timestamp = view
        .momentum_timestamp(included_at)
        .ok_or(ConfirmationError::Acknowledgement)?;
    let before_expiry = confirming_timestamp < terms.deposit.expires_at;
    let checked = payout::checked_transfer(
        view,
        unlock.account.hash,
        included_at,
        terms.recipient,
        terms.asset,
        evidence.contract_receive.map(|capture| capture.bytes),
        evidence.recipient_receive.map(|capture| capture.bytes),
    )
    .map_err(ConfirmationError::Payout)?;
    if let Some(transfer) = checked.payout() {
        if !checked.follows_creation(transfer, receive) {
            return Err(ConfirmationError::FundingOrder);
        }
        if !before_expiry {
            return Err(ConfirmationError::ExpiredPayout);
        }
    }
    Ok(selected(Progress::InView {
        included_at,
        confirming_timestamp,
        before_expiry,
        payout: checked.outcome,
    }))
}

fn word_is(bytes: &[u8], value: u8) -> bool {
    bytes[..WORD - 1].iter().all(|byte| *byte == 0) && bytes[WORD - 1] == value
}

fn verify_call(
    data: &[u8],
    sender: [u8; 20],
    entry: &Hash,
    recipient: &[u8; 20],
    point: &[u8; 33],
) -> Result<Method, Error> {
    let (selector, args) = data.split_at_checked(4).ok_or(Error::CallEncoding)?;
    let (method, destination, offset) = match selector {
        s if s == UNLOCK && args.len() == 4 * WORD => (Method::Unlock, &sender[..], WORD),
        s if s == PROXY_UNLOCK && args.len() == 5 * WORD => {
            if args[WORD..2 * WORD - 20].iter().any(|byte| *byte != 0) {
                return Err(Error::CallEncoding);
            }
            (
                Method::ProxyUnlock,
                &args[2 * WORD - 20..2 * WORD],
                2 * WORD,
            )
        }
        _ => return Err(Error::CallEncoding),
    };
    if args[..WORD] != *entry {
        return Err(Error::Entry);
    }
    if destination != recipient {
        return Err(Error::Recipient);
    }
    let tail = offset + WORD;
    if !word_is(&args[offset..tail], tail as u8) || !word_is(&args[tail..tail + WORD], WORD as u8) {
        return Err(Error::CallEncoding);
    }
    let mut witness =
        SecretKey::from_slice(&args[tail + WORD..]).map_err(|_| Error::PointWitness)?;
    let actual = PublicKey::from_secret_key(&Secp256k1::signing_only(), &witness).serialize();
    witness.non_secure_erase();
    if actual != *point {
        return Err(Error::PointWitness);
    }
    Ok(method)
}

#[cfg(test)]
mod tests {
    use bitcoin::hex::FromHex;
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        funding::Deposit,
        payout::Asset,
        rpc,
        tests::{fixed_hex, fixture},
        view::fixture_model_window,
    };

    #[test]
    fn nom_type_two_unlock_matches_canonical_calls_and_the_full_point() {
        // Public synthetic type-2 case from the PR 138 compatibility corpus.
        let point = <[u8; 33]>::from_hex(
            "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
        )
        .unwrap();
        let entry = [0x41; 32];
        let mut recipient = [0; 20];
        recipient[19] = 2;
        let mut proxy_sender = recipient;
        proxy_sender[19] = 3;
        let mut direct = [0; 132];
        direct[..4].copy_from_slice(&UNLOCK);
        direct[4..36].copy_from_slice(&entry);
        direct[67] = 64;
        direct[99] = 32;
        direct[131] = 3;
        assert_eq!(
            verify_call(&direct, recipient, &entry, &recipient, &point),
            Ok(Method::Unlock)
        );
        assert_eq!(
            verify_call(&direct, proxy_sender, &entry, &recipient, &point),
            Err(Error::Recipient)
        );
        assert_eq!(
            verify_call(&direct, recipient, &[0; 32], &recipient, &point),
            Err(Error::Entry)
        );

        let mut proxy = [0; 164];
        proxy[..4].copy_from_slice(&PROXY_UNLOCK);
        proxy[4..36].copy_from_slice(&entry);
        proxy[48..68].copy_from_slice(&recipient);
        proxy[99] = 96;
        proxy[131] = 32;
        proxy[163] = 3;
        assert_eq!(
            verify_call(&proxy, proxy_sender, &entry, &recipient, &point),
            Ok(Method::ProxyUnlock)
        );
        proxy[36] = 1;
        assert_eq!(
            verify_call(&proxy, proxy_sender, &entry, &recipient, &point),
            Err(Error::CallEncoding)
        );
        proxy[36] = 0;
        proxy[67] ^= 1;
        assert_eq!(
            verify_call(&proxy, proxy_sender, &entry, &recipient, &point),
            Err(Error::Recipient)
        );

        let mut opposite = point;
        opposite[0] ^= 1;
        assert_eq!(
            verify_call(&direct, recipient, &entry, &recipient, &opposite),
            Err(Error::PointWitness)
        );
        direct[131] = 0;
        assert_eq!(
            verify_call(&direct, recipient, &entry, &recipient, &point),
            Err(Error::PointWitness)
        );
        direct[100..].fill(0xff);
        assert_eq!(
            verify_call(&direct, recipient, &entry, &recipient, &point),
            Err(Error::PointWitness)
        );
        direct[99] = 64;
        assert_eq!(
            verify_call(&direct, recipient, &entry, &recipient, &point),
            Err(Error::CallEncoding)
        );
        assert_eq!(
            verify_call(&direct[..131], recipient, &entry, &recipient, &point),
            Err(Error::CallEncoding)
        );
    }

    #[test]
    fn nom_type_two_unlock_payout_uses_funding_order_and_send_confirming_time() {
        let fixture = fixture(
            include_bytes!("../../../fixtures/nom_payout_v1.json"),
            "8eecc86f304a458f24ddd99689efee715b2cf854424dcb057fc0d08fc8e0ecf9",
        );
        let parent = &fixture["contract_receive"];
        let child = &parent["descendantBlocks"][0];
        let address = |value: &Value| rpc::as_bech32(value.as_str().unwrap(), "z").unwrap();
        let account = |value: &Value| AccountHeader {
            address: address(&value["address"]),
            height: value["height"].as_u64().unwrap(),
            hash: fixed_hex(&value["hash"]),
        };
        let body = serde_json::to_vec(parent).unwrap();
        let term_hash = [0x21; 32];
        let mut terms = Terms {
            chain_id: 69,
            entry_id: term_hash,
            recipient: address(&child["toAddress"]),
            deposit: Deposit {
                funder: [0x22; 20],
                expires_at: 1_001,
            },
            asset: Asset {
                token: rpc::as_bech32(child["tokenStandard"].as_str().unwrap(), "zts").unwrap(),
                amount: rpc::as_amount(child["amount"].as_str().unwrap()).unwrap(),
            },
        };
        let anchor = MomentumId {
            height: 101,
            hash: [0x31; 32],
        };
        let funded = MomentumId {
            height: 102,
            hash: [0x32; 32],
        };
        let included = MomentumId {
            height: 103,
            hash: fixed_hex(&parent["momentumAcknowledged"]["hash"]),
        };
        let paid = MomentumId {
            height: 104,
            hash: [0x34; 32],
        };
        let create_receive = AccountHeader {
            address: PTLC_CONTRACT,
            height: 1,
            hash: fixed_hex(&child["previousHash"]),
        };
        let funding = funding::Observation::AcceptedInView {
            send_included_at: anchor,
            receive: create_receive,
            receive_included_at: funded,
        };
        // Model an authenticated Unlock so this case exercises only the downstream view and payout.
        let unlock = Verified {
            entry_id: term_hash,
            report: Report {
                method: Method::ProxyUnlock,
                account: AccountHeader {
                    address: [0x33; 20],
                    height: 1,
                    hash: fixed_hex(&parent["fromBlockHash"]),
                },
                acknowledged: funded,
                capture_sha256: [0x35; 32],
            },
        };
        let rows = [
            (funded, 990, vec![create_receive]),
            (included, 1_000, vec![unlock.report.account]),
            (paid, 1_100, vec![account(parent)]),
        ];
        let view = fixture_model_window(terms.chain_id, anchor, &rows);
        let evidence = |receive: bool| Evidence {
            send: &unlock,
            contract_receive: receive.then(|| Capture {
                bytes: &body,
                expected_sha256: Sha256::digest(&body).into(),
            }),
            recipient_receive: None,
        };
        let result = review_selected(&view, terms, funding, evidence(true)).unwrap();
        assert!(
            matches!(result.progress, Progress::InView { included_at, confirming_timestamp: 1_000,
            before_expiry: true, payout: payout::Observation::PayoutInView(transfer) }
            if included_at == included && transfer.child == account(child) && transfer.included_at == paid)
        );
        let payout_pending = review_selected(&view, terms, funding, evidence(false)).unwrap();
        assert!(matches!(
            payout_pending.progress,
            Progress::InView {
                payout: payout::Observation::AwaitingContractReceive,
                ..
            }
        ));
        let only_funded = fixture_model_window(terms.chain_id, anchor, &rows[..1]);
        assert!(matches!(
            review_selected(&only_funded, terms, funding, evidence(true))
                .unwrap()
                .progress,
            Progress::SendOutsideView
        ));
        let missing = funding::Observation::AwaitingReceive {
            send_included_at: anchor,
        };
        assert!(matches!(
            review_selected(&view, terms, missing, evidence(true))
                .unwrap()
                .progress,
            Progress::FundingNotEstablished
        ));
        let incompatible_receive = AccountHeader {
            hash: [0x66; 32],
            ..create_receive
        };
        let incompatible_funding = funding::Observation::AcceptedInView {
            send_included_at: anchor,
            receive: incompatible_receive,
            receive_included_at: funded,
        };
        assert!(matches!(
            review_selected(&view, terms, incompatible_funding, evidence(true)),
            Err(ConfirmationError::FundingOrder)
        ));
        terms.deposit.expires_at = 1_000;
        assert!(matches!(
            review_selected(&view, terms, funding, evidence(true)),
            Err(ConfirmationError::ExpiredPayout)
        ));
        let expired = review_selected(&view, terms, funding, evidence(false)).unwrap();
        assert!(matches!(
            expired.progress,
            Progress::InView {
                before_expiry: false,
                ..
            }
        ));
        let mut invalid_capture = evidence(true);
        invalid_capture
            .contract_receive
            .as_mut()
            .unwrap()
            .expected_sha256 = [0; 32];
        assert!(matches!(
            review_selected(&view, terms, funding, invalid_capture),
            Err(ConfirmationError::Capture)
        ));
    }
}
