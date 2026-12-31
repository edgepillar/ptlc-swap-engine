//! NoM chain access for the swap engine: call data for the embedded PTLC and
//! plasma contracts, user block construction and signing, and a JSON-RPC
//! client for a go-zenon node.
//!
//! The MVP targets local development networks with synthetic keys. Blocks pay
//! with fused plasma, or with proof of work when the account's fused plasma
//! falls short.

pub mod abi;
pub mod block;
pub mod client;
pub(crate) mod encode;
pub mod plasma;
pub mod pow;

pub use encode::amount_from_u128;

/// A 20-byte NoM address: class byte and 19-byte core.
pub type Address = [u8; 20];
/// A 10-byte ZTS token standard.
pub type TokenStandard = [u8; 10];
/// A 32-byte SHA3-256 block or entry hash.
pub type Hash = [u8; 32];

/// The embedded PTLC contract, `z1qxemdeddedxptlcxxxxxxxxxxxxxxxxx6lqady`.
pub const PTLC_CONTRACT: Address = ptlc_crypto_core::nom_unlock::PTLC_CONTRACT;
/// The embedded plasma contract, `z1qxemdeddedxplasmaxxxxxxxxxxxxxxxxsctrp`.
pub const PLASMA_CONTRACT: Address = [
    0x01, 0xb3, 0xb6, 0xe5, 0xad, 0xcb, 0x4c, 0x1f, 0xf6, 0x1b, 0xe9, 0x8c, 0x63, 0x18, 0xc6, 0x31,
    0x8c, 0x63, 0x18, 0xc6,
];
/// ZNN, `zts1znnxxxxxxxxxxxxx9z4ulx`.
pub const ZNN: TokenStandard = [0x14, 0xe6, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6];
/// QSR, `zts1qsrxxxxxxxxxxxxxmrhjll`.
pub const QSR: TokenStandard = [0x04, 0x06, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6];

/// The token that a `zts1...` text names, if it is one.
pub fn token_standard(text: &str) -> Option<TokenStandard> {
    crate::rpc::as_bech32(text, "zts").ok()
}

/// `token` as a `zts1...` text.
pub fn token_text(token: &TokenStandard) -> String {
    crate::rpc::to_bech32(token, "zts")
}

/// The account that a `z1...` text names, if it is one.
pub fn address(text: &str) -> Option<Address> {
    crate::rpc::as_bech32(text, "z").ok()
}

/// `address` as a `z1...` text, as wallets and explorers show it.
pub fn address_text(address: &Address) -> String {
    crate::rpc::to_bech32(address, "z")
}

#[cfg(test)]
mod tests;
