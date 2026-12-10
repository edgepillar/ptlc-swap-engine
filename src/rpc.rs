//! Account verification for an exact captured NoM RPC block object.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ptlc_crypto_core::nom_send::{AccountBlock, SendError, VerifiedUserSend};
use serde::Deserialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use crate::{Error, Hash};

pub(crate) const MAX_CAPTURE_BYTES: usize = 16_384;

/// One selected block JSON object and the observer's admission receipt digest.
pub struct RpcObservation<'a> {
    pub block_json: &'a [u8],
    pub capture_digest: Hash,
    pub block_hash: Hash,
    pub receipt_digest: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RpcError {
    Size,
    CaptureDigest,
    Encoding,
    Send(SendError),
}

#[derive(Deserialize)]
struct Acknowledgement {
    hash: String,
    height: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RpcBlock {
    version: u64,
    chain_identifier: u64,
    block_type: u64,
    hash: String,
    previous_hash: String,
    height: u64,
    momentum_acknowledged: Box<RawValue>,
    address: String,
    to_address: String,
    amount: String,
    token_standard: String,
    from_block_hash: String,
    pub(crate) descendant_blocks: Vec<Box<RawValue>>,
    data: Box<RawValue>,
    fused_plasma: u64,
    difficulty: u64,
    nonce: String,
    public_key: Box<RawValue>,
    signature: Box<RawValue>,
}

pub(crate) fn as_hex<const N: usize>(text: &str) -> Result<[u8; N], RpcError> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RpcError::Encoding);
    }
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16)
            .map_err(|_| RpcError::Encoding)?;
    }
    Ok(bytes)
}

pub(crate) fn as_bech32<const N: usize>(text: &str, prefix: &str) -> Result<[u8; N], RpcError> {
    let (hrp, data) = bech32::decode(text).map_err(|_| RpcError::Encoding)?;
    if hrp.as_str() != prefix
        || bech32::encode::<bech32::Bech32>(hrp, &data).ok().as_deref() != Some(text)
    {
        return Err(RpcError::Encoding);
    }
    data.try_into().map_err(|_| RpcError::Encoding)
}

pub(crate) fn decode64(text: &str) -> Result<Vec<u8>, RpcError> {
    STANDARD.decode(text).map_err(|_| RpcError::Encoding)
}

pub(crate) fn fixed64<const N: usize>(text: &str) -> Result<[u8; N], RpcError> {
    decode64(text)?.try_into().map_err(|_| RpcError::Encoding)
}

pub(crate) fn as_amount(text: &str) -> Result<[u8; 32], RpcError> {
    if text.is_empty()
        || text.len() > 77
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(RpcError::Encoding);
    }
    let mut amount = [0; 32];
    for digit in text.bytes() {
        let mut carry = u16::from(digit - b'0');
        for byte in amount.iter_mut().rev() {
            let value = u16::from(*byte) * 10 + carry;
            *byte = value as u8;
            carry = value >> 8;
        }
    }
    if amount[0] & 0x80 != 0 {
        return Err(RpcError::Encoding);
    }
    Ok(amount)
}

pub(crate) fn decode_object<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, RpcError> {
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(RpcError::Encoding);
    }
    serde_json::from_slice(bytes).map_err(|_| RpcError::Encoding)
}

fn nullable_bytes(raw: &RawValue) -> Result<Vec<u8>, RpcError> {
    let text: Option<String> = serde_json::from_str(raw.get()).map_err(|_| RpcError::Encoding)?;
    text.as_deref()
        .map(decode64)
        .transpose()
        .map(Option::unwrap_or_default)
}

impl RpcBlock {
    pub(crate) fn parse(capture: &[u8]) -> Result<Self, RpcError> {
        if capture.is_empty() || capture.len() > MAX_CAPTURE_BYTES {
            return Err(RpcError::Size);
        }
        decode_object(capture)
    }

    pub(crate) fn advertised_hash(&self) -> Result<Hash, RpcError> {
        as_hex(&self.hash)
    }

    pub(crate) fn data(&self) -> Result<Vec<u8>, RpcError> {
        nullable_bytes(&self.data)
    }

    pub(crate) fn authorization(&self) -> Result<(Vec<u8>, Vec<u8>), RpcError> {
        Ok((
            nullable_bytes(&self.public_key)?,
            nullable_bytes(&self.signature)?,
        ))
    }

    pub(crate) fn fields<'a>(
        &self,
        data: &'a [u8],
        descendants: &'a [Hash],
    ) -> Result<AccountBlock<'a>, RpcError> {
        let momentum: Acknowledgement = decode_object(self.momentum_acknowledged.get().as_bytes())?;
        Ok(AccountBlock {
            version: self.version,
            chain_id: self.chain_identifier,
            block_type: self.block_type,
            previous_hash: as_hex(&self.previous_hash)?,
            height: self.height,
            momentum_hash: as_hex(&momentum.hash)?,
            momentum_height: momentum.height,
            sender: as_bech32(&self.address, "z")?,
            destination: as_bech32(&self.to_address, "z")?,
            amount: as_amount(&self.amount)?,
            token: as_bech32(&self.token_standard, "zts")?,
            from_block_hash: as_hex(&self.from_block_hash)?,
            descendant_hashes: descendants,
            data,
            fused_plasma: self.fused_plasma,
            difficulty: self.difficulty,
            nonce: as_hex(&self.nonce)?,
        })
    }
}

pub(crate) fn with_verified<T>(
    capture: &[u8],
    capture_digest: &Hash,
    selected_hash: &Hash,
    use_send: impl FnOnce(&VerifiedUserSend<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    with_verified_fields(capture, capture_digest, selected_hash, |send, _| {
        use_send(send)
    })
}

pub(crate) fn with_verified_fields<T>(
    capture: &[u8],
    capture_digest: &Hash,
    selected_hash: &Hash,
    use_send: impl FnOnce(&VerifiedUserSend<'_>, &AccountBlock<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    if capture.is_empty() || capture.len() > MAX_CAPTURE_BYTES {
        return Err(Error::Rpc(RpcError::Size));
    }
    let digest: Hash = Sha256::digest(capture).into();
    if &digest != capture_digest {
        return Err(Error::Rpc(RpcError::CaptureDigest));
    }
    let block = RpcBlock::parse(capture)?;
    if !block.descendant_blocks.is_empty() {
        return Err(Error::Rpc(RpcError::Send(SendError::Profile)));
    }
    let data = block.data()?;
    let send = block.fields(&data, &[])?;
    let (key, signature) = block.authorization()?;
    let key = key.try_into().map_err(|_| RpcError::Encoding)?;
    let signature = signature.try_into().map_err(|_| RpcError::Encoding)?;
    let verified = send
        .verify(selected_hash, &block.advertised_hash()?, &key, &signature)
        .map_err(RpcError::Send)?;
    use_send(&verified, &send)
}
