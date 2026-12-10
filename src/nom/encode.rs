//! Text forms used by go-zenon's JSON-RPC: lowercase hex, Bech32 addresses
//! and token standards, and base-10 amounts.

use bech32::{Bech32, Hrp};

use super::{Address, TokenStandard};

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

fn bech32(prefix: &str, data: &[u8]) -> String {
    let hrp = Hrp::parse(prefix).expect("static human-readable part");
    bech32::encode::<Bech32>(hrp, data).expect("short fixed-length payload")
}

/// A `z1...` address.
pub(crate) fn address(address: &Address) -> String {
    bech32("z", address)
}

/// A `zts1...` token standard.
pub(crate) fn token(token: &TokenStandard) -> String {
    bech32("zts", token)
}

/// The base-10 form of an unsigned 256-bit big-endian amount.
pub(crate) fn amount(value: &[u8; 32]) -> String {
    let mut number = *value;
    let mut digits = Vec::new();
    while number != [0; 32] {
        let mut remainder = 0u32;
        for byte in number.iter_mut() {
            let current = (remainder << 8) | u32::from(*byte);
            *byte = (current / 10) as u8;
            remainder = current % 10;
        }
        digits.push(b'0' + remainder as u8);
    }
    if digits.is_empty() {
        return "0".to_owned();
    }
    digits.reverse();
    String::from_utf8(digits).expect("ASCII digits")
}

/// An unsigned 256-bit big-endian amount from a `u128`.
pub fn amount_from_u128(value: u128) -> [u8; 32] {
    let mut amount = [0; 32];
    amount[16..].copy_from_slice(&value.to_be_bytes());
    amount
}
