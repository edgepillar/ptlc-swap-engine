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

/// `data` as a Bech32 string with human-readable `prefix`. Addresses and token
/// standards are far below the length at which that fails.
pub(crate) fn to_bech32(data: &[u8], prefix: &str) -> String {
    bech32::Hrp::parse(prefix)
        .ok()
        .and_then(|hrp| bech32::encode::<bech32::Bech32>(hrp, data).ok())
        .unwrap_or_default()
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

#[cfg(test)]
mod tests {
    use bech32::{Bech32, Bech32m, Hrp};

    use super::*;
    use crate::nom::amount_from_u128;

    #[test]
    fn hashes_are_exactly_their_length_in_lowercase_hex() {
        assert_eq!(as_hex::<2>("0aff"), Ok([0x0a, 0xff]));
        for text in ["0aFF", "0AFF", "0af", "0aff00", "0agg", "+aff", ""] {
            assert_eq!(as_hex::<2>(text), Err(RpcError::Encoding), "{text:?}");
        }
    }

    #[test]
    fn addresses_need_their_prefix_and_the_canonical_bech32_form() {
        let z = Hrp::parse("z").unwrap();
        let text = bech32::encode::<Bech32>(z, &[7; 20]).unwrap();
        assert_eq!(as_bech32::<20>(&text, "z"), Ok([7; 20]));
        let token_prefix = bech32::encode::<Bech32>(Hrp::parse("zts").unwrap(), &[7; 20]).unwrap();
        let refused = [
            (token_prefix, "z"),
            (text.clone(), "zts"),
            (text.to_uppercase(), "z"),
            // The same payload under the Bech32m checksum, which the decoder
            // also accepts.
            (bech32::encode::<Bech32m>(z, &[7; 20]).unwrap(), "z"),
        ];
        for (text, prefix) in refused {
            assert_eq!(
                as_bech32::<20>(&text, prefix),
                Err(RpcError::Encoding),
                "{text}"
            );
        }
        assert_eq!(as_bech32::<10>(&text, "z"), Err(RpcError::Encoding));
    }

    #[test]
    fn amounts_are_canonical_decimals_below_2_to_the_255() {
        assert_eq!(as_amount("0"), Ok([0; 32]));
        assert_eq!(as_amount("1"), Ok(amount_from_u128(1)));
        assert_eq!(
            as_amount(&u128::MAX.to_string()),
            Ok(amount_from_u128(u128::MAX))
        );
        let mut largest = [0xff; 32];
        largest[0] = 0x7f;
        let below = "57896044618658097711785492504343953926634992332820282019728792003956564819967";
        assert_eq!(as_amount(below), Ok(largest));
        let refused = [
            "",
            "00",
            "01",
            "+1",
            "-1",
            "1a",
            " 1",
            "1.0",
            // 2^255.
            "57896044618658097711785492504343953926634992332820282019728792003956564819968",
            // 2^256 + 1, 78 digits: without the bound on the digits it would
            // wrap to 1.
            "115792089237316195423570985008687907853269984665640564039457584007913129639937",
        ];
        for text in refused {
            assert_eq!(as_amount(text), Err(RpcError::Encoding), "{text:?}");
        }
    }
}
