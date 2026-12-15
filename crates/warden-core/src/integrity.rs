//! The integrity key: HMAC-SHA256 with a key that only SYSTEM can read (`THREAT_MODEL.md`
//! §4.7). It seals the configuration, the rules, the allowlist and the change journal (§11.1),
//! so that a process that cannot read the key cannot change them unnoticed (T23).
//!
//! Only the broker holds the key. It reads it from `%ProgramData%\Warden\keys`, which only SYSTEM
//! can read (§4.6); the agent and the CLI never see it. Each kind of sealed data puts its own
//! domain prefix in front of what it seals (the journal uses `warden.journal.entry.v1` and sealed
//! files `warden.sealed.file.v1`, each followed by a NUL byte), so that data sealed for one
//! purpose cannot pass for another.

#[cfg(test)]
mod tests;

use hmac::digest::Key;
use hmac::{Hmac, KeyInit as _, Mac as _};
use secrecy::{ExposeSecret as _, SecretBox};
use sha2::Sha256;
use zeroize::{Zeroize as _, ZeroizeOnDrop};

/// Length of the key in bytes: the output length of SHA-256. RFC 2104 §3 discourages shorter
/// keys and notes that longer ones add no significant strength.
pub const KEY_LEN: usize = 32;

/// Length of a tag in bytes: the whole HMAC-SHA256 output, never truncated.
pub const TAG_LEN: usize = 32;

/// The HMAC-SHA256 integrity key.
///
/// The key bytes live in a heap allocation that is wiped on drop, and `Debug` shows none of
/// them. Each tag is computed with a fresh HMAC state, which is as secret as the key and is
/// wiped on drop as well; the build fails if the feature that wipes it is turned off. Copies
/// left on the stack by moves and by the key schedule of the `hmac` crate are not wiped: safe
/// Rust gives no way to reach them.
#[derive(Debug)]
pub struct IntegrityKey(SecretBox<[u8; KEY_LEN]>);

impl IntegrityKey {
    /// The key with these bytes. The broker reads them from the key file and wipes its own copy.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self(SecretBox::init_with_mut(|key: &mut [u8; KEY_LEN]| {
            key.copy_from_slice(bytes);
        }))
    }

    /// The tag of `message`.
    #[must_use]
    pub fn tag(&self, message: &[u8]) -> [u8; TAG_LEN] {
        self.state()
            .chain_update(message)
            .finalize()
            .into_bytes()
            .into()
    }

    /// Whether `tag` is the tag of `message`. The comparison takes constant time, so the time it
    /// takes does not tell an attacker how much of a forged tag is right.
    #[must_use]
    pub fn verify(&self, message: &[u8], tag: &[u8; TAG_LEN]) -> bool {
        self.state().chain_update(message).verify_slice(tag).is_ok()
    }

    /// A fresh HMAC state keyed with this key.
    ///
    /// RFC 2104 §2 pads a key shorter than the block of the hash with zeros, so the key is handed
    /// over already padded to the 64-byte block of SHA-256. The HMAC is the same, and the
    /// constructor that cannot fail serves instead of `new_from_slice`, whose error never occurs
    /// for HMAC. The padded copy is wiped before the state is returned.
    fn state(&self) -> Hmac<Sha256> {
        let mut block = Key::<Hmac<Sha256>>::default();
        for (slot, byte) in block.iter_mut().zip(self.0.expose_secret()) {
            *slot = *byte;
        }
        let state = Hmac::<Sha256>::new(&block);
        block.as_mut_slice().zeroize();
        state
    }
}

// The HMAC state holds the SHA-256 states that absorbed the key XORed with the two pads, so it is
// as secret as the key. `Hmac` implements no `Drop` of its own: the SHA-256 cores and the block
// buffer inside it wipe themselves when the `zeroize` feature of `sha2` is on, which turns on
// those of `digest` and `block-buffer`. `Sha256` is built from the same core and buffer types and
// is `ZeroizeOnDrop` only when both wipe themselves, so the build stops here if that feature is
// ever turned off.
const _: () = wiped_on_drop::<Sha256>();

/// Accepts only types that wipe themselves on drop.
const fn wiped_on_drop<T: ZeroizeOnDrop>() {}
