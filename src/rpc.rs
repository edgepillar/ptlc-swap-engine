//! Field parsers for the JSON a go-zenon node returns.

use base64::{Engine as _, engine::general_purpose::STANDARD};

/// A field is not in the encoding the node uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RpcError {
    Encoding,
}

/// `N` bytes from exactly `2N` lowercase hexadecimal digits.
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

/// `N` bytes from a canonical Bech32 string with human-readable `prefix`.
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

/// A 256-bit big-endian amount from a canonical decimal string below 2^255.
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
