//! Warden's encrypted vault (M1, `THREAT_MODEL.md` §9).
//!
//! A vault file holds secrets encrypted under a random 32-byte vault master key, which is
//! wrapped in keyslots under keys derived from the master password with Argon2id (and, later,
//! from a Windows Hello gesture). Every byte of the file is authenticated: the keyslots are
//! bound to their vault, position and parameters, and the payload is encrypted with the whole
//! header as associated data. DPAPI is never used (CLAUDE.md §6 M1).
//!
//! This crate works on bytes in memory. It has no `unsafe` code and no OS-specific
//! dependencies, so the format and its tests run on any host. Keys and secrets live in
//! zeroizing allocations and print as `[REDACTED]`; errors carry field names, never contents.

#![forbid(unsafe_code)]

mod crypto;
pub mod format;
pub mod kdf;
pub mod payload;
mod vault;

#[cfg(test)]
mod tests;

use core::fmt;

pub use format::{FORMAT_VERSION, MAGIC};
pub use kdf::KdfParams;
pub use payload::{AddressBookItem, Entry, EntryKind, Payload, Settings, WithdrawalRights};
pub use vault::{Freshness, RotationReport, UnlockedVault};

/// Why a vault operation failed. Variants name the field or rule involved, never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VaultError {
    /// The data does not start with the vault signature.
    NotAVault,
    /// The file uses a format version this Warden cannot read.
    UnsupportedVersion {
        /// The version found in the file.
        version: u16,
    },
    /// A header or keyslot field breaks a format rule.
    Malformed {
        /// The field.
        field: &'static str,
    },
    /// No keyslot opened. A wrong password and a damaged keyslot give the same error on
    /// purpose, so the error does not help guessing.
    WrongPasswordOrDamagedSlot,
    /// A keyslot opened but the payload failed authentication: the file was modified.
    Tampered,
    /// The decrypted payload breaks a format rule.
    MalformedPayload {
        /// The rule.
        reason: &'static str,
    },
    /// A size or count limit was exceeded.
    LimitExceeded {
        /// What exceeded its limit.
        what: &'static str,
    },
    /// The operating system's random number generator failed.
    RandomUnavailable,
    /// Memory for Argon2id or for the payload could not be allocated.
    OutOfMemory,
    /// Argon2id rejected its parameters.
    KeyDerivation,
    /// An encryption primitive failed.
    Crypto,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAVault => f.write_str("not a Warden vault"),
            Self::UnsupportedVersion { version } => {
                write!(f, "unsupported vault format version {version}")
            }
            Self::Malformed { field } => write!(f, "malformed vault: {field}"),
            Self::WrongPasswordOrDamagedSlot => {
                f.write_str("wrong password, or the vault's keyslot is damaged")
            }
            Self::Tampered => f.write_str(
                "the vault file was modified after Warden wrote it; restore it from a backup",
            ),
            Self::MalformedPayload { reason } => write!(f, "malformed vault contents: {reason}"),
            Self::LimitExceeded { what } => write!(f, "vault limit exceeded: {what}"),
            Self::RandomUnavailable => f.write_str("the system random number generator failed"),
            Self::OutOfMemory => f.write_str("not enough memory for the vault operation"),
            Self::KeyDerivation => f.write_str("key derivation failed"),
            Self::Crypto => f.write_str("encryption failed"),
        }
    }
}

impl std::error::Error for VaultError {}
