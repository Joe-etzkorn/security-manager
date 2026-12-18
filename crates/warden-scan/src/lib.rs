//! Exposure scanner of Warden (M2): detectors that find secrets left in files a person wrote, so
//! they can be moved into the vault and then rotated, or the funds they guard moved
//! (`THREAT_MODEL.md` T13, T14, T19, T20 and T27).
//!
//! This crate holds the BIP-39 recovery phrase detector ([`bip39`]), the Electrum seed detector
//! ([`electrum`]), the detectors of private keys written in Base58Check ([`base58`]), in
//! hexadecimal under a label ([`hex`]), in PEM blocks, OpenSSH's included ([`pem`]), and in PuTTY's
//! key files ([`ppk`]), the detector of provider tokens and API keys ([`tokens`]), the detector of
//! webhook URLs ([`webhooks`]), and the [`Location`] a finding reports. The other detectors, the
//! file walker with the D1 boundary and the reports follow as Phase 1 continues
//! (`THREAT_MODEL.md` §4.3).
//!
//! A detector reads text it is handed and reports where a secret is, never what it is: a finding
//! holds a location and a kind, and no part of the secret (principle 1 and 4). Buffers a detector
//! fills with secret material are wiped before it returns. The crate contains no `unsafe` code.

#![forbid(unsafe_code)]

pub mod base58;
mod base64;
pub mod bip39;
pub mod electrum;
pub mod hex;
mod location;
pub mod pem;
pub mod ppk;
mod secp256k1;
#[cfg(test)]
mod testing;
pub mod tokens;
mod units;
pub mod webhooks;

pub use location::{Location, Position};
