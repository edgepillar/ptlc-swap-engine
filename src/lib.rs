#![forbid(unsafe_code)]
#![cfg(unix)]

//! A two-party engine for PTLC swaps on Zenon's Network of Momentum: v1a
//! swaps NoM for NoM, and v1b swaps NoM for Bitcoin. It runs on local
//! development networks with synthetic keys only.

pub mod bitcoin;
pub mod btc;
mod dial;
mod files;
pub mod http;
pub mod nom;
pub mod peer;
mod rpc;
pub mod runtime;
pub mod session;
#[cfg(test)]
mod simulated;
pub mod text;
