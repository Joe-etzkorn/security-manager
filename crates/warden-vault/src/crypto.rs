//! XChaCha20-Poly1305 sealing and opening, keys and randomness (`THREAT_MODEL.md` §9.2).

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::aead::{Generate, KeyInit};
use chacha20poly1305::{AeadInOut, Tag, XChaCha20Poly1305, XNonce};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::VaultError;
use crate::format::{KEY_LEN, NONCE_LEN, TAG_LEN};

/// A 32-byte symmetric key (vault master key or key-encryption key). It lives in one heap
/// allocation that is zeroized on drop, and its `Debug` output is redacted by `secrecy`.
#[derive(Debug)]
pub(crate) struct Key(SecretBox<[u8; KEY_LEN]>);

impl Key {
    /// An all-zero key to be filled in place by a derivation.
    pub(crate) fn zeroed() -> Self {
        Self(SecretBox::init_with_mut(|_| {}))
    }

    /// A key from the operating system's CSPRNG.
    pub(crate) fn random() -> Result<Self, VaultError> {
        let fresh = Zeroizing::new(random_bytes::<KEY_LEN>()?);
        Ok(Self(SecretBox::init_with_mut(|key: &mut [u8; KEY_LEN]| {
            key.copy_from_slice(fresh.as_slice());
        })))
    }

    /// A key copied from a decrypted buffer, which the caller zeroizes.
    pub(crate) fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self(SecretBox::init_with_mut(|key: &mut [u8; KEY_LEN]| {
            key.copy_from_slice(bytes);
        }))
    }

    pub(crate) const fn secret(&self) -> &SecretBox<[u8; KEY_LEN]> {
        &self.0
    }

    pub(crate) const fn secret_mut(&mut self) -> &mut SecretBox<[u8; KEY_LEN]> {
        &mut self.0
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305, VaultError> {
        // The cipher copies the key and zeroizes its copy on drop (`zeroize` feature).
        XChaCha20Poly1305::new_from_slice(self.0.expose_secret()).map_err(|_| VaultError::Crypto)
    }
}

/// `N` bytes from the operating system's CSPRNG.
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], VaultError> {
    <[u8; N]>::try_generate().map_err(|_| VaultError::RandomUnavailable)
}

/// Encrypts `plaintext` and returns `ciphertext || tag`. The plaintext is copied into a
/// buffer sized for the tag up front, encrypted in place and never reallocated, so no
/// plaintext copy is left behind in freed memory.
pub(crate) fn seal(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let cipher = key.cipher()?;
    let sealed_len = plaintext
        .len()
        .checked_add(TAG_LEN)
        .ok_or(VaultError::Crypto)?;
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(sealed_len)
        .map_err(|_| VaultError::OutOfMemory)?;
    buffer.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_inout_detached(
            &XNonce::from(*nonce),
            aad,
            InOutBuf::from(buffer.as_mut_slice()),
        )
        .map_err(|_| VaultError::Crypto)?;
    buffer.extend_from_slice(&tag);
    // The buffer now holds only ciphertext and tag; hand it out without the zeroizing wrapper.
    Ok(core::mem::take(&mut *buffer))
}

/// Verifies and decrypts `ciphertext || tag`. The plaintext is returned in a zeroizing buffer.
///
/// Fails with [`VaultError::Crypto`] when the tag does not verify: wrong key, wrong AAD or
/// modified data. Callers map it to the error that fits the context.
pub(crate) fn open(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let cipher = key.cipher()?;
    let ciphertext_len = sealed
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(VaultError::Crypto)?;
    let (ciphertext, tag) = sealed
        .split_at_checked(ciphertext_len)
        .ok_or(VaultError::Crypto)?;
    let tag = Tag::try_from(tag).map_err(|_| VaultError::Crypto)?;
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(ciphertext.len())
        .map_err(|_| VaultError::OutOfMemory)?;
    buffer.extend_from_slice(ciphertext);
    cipher
        .decrypt_inout_detached(
            &XNonce::from(*nonce),
            aad,
            InOutBuf::from(buffer.as_mut_slice()),
            &tag,
        )
        .map_err(|_| VaultError::Crypto)?;
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_round_trip() {
        let key = Key::random().expect("random key");
        let nonce = random_bytes::<NONCE_LEN>().expect("random nonce");
        let sealed = seal(&key, &nonce, b"aad", b"plaintext").expect("seals");
        assert_eq!(sealed.len(), b"plaintext".len() + TAG_LEN);
        let opened = open(&key, &nonce, b"aad", &sealed).expect("opens");
        assert_eq!(opened.as_slice(), b"plaintext");
    }

    #[test]
    fn open_rejects_wrong_key_nonce_aad_and_data() {
        let key = Key::random().expect("random key");
        let nonce = [1; NONCE_LEN];
        let sealed = seal(&key, &nonce, b"aad", b"plaintext").expect("seals");
        let other_key = Key::random().expect("random key");
        assert_eq!(
            open(&other_key, &nonce, b"aad", &sealed),
            Err(VaultError::Crypto)
        );
        assert_eq!(
            open(&key, &[2; NONCE_LEN], b"aad", &sealed),
            Err(VaultError::Crypto)
        );
        assert_eq!(open(&key, &nonce, b"aaD", &sealed), Err(VaultError::Crypto));
        for index in 0..sealed.len() {
            let mut modified = sealed.clone();
            modified[index] ^= 0x01;
            assert_eq!(
                open(&key, &nonce, b"aad", &modified),
                Err(VaultError::Crypto)
            );
        }
        assert_eq!(
            open(&key, &nonce, b"aad", &sealed[..TAG_LEN - 1]),
            Err(VaultError::Crypto)
        );
    }

    #[test]
    fn random_keys_differ() {
        let first = Key::random().expect("random key");
        let second = Key::random().expect("random key");
        assert_ne!(
            first.secret().expose_secret(),
            second.secret().expose_secret()
        );
    }

    #[test]
    fn key_debug_is_redacted() {
        let key = Key::from_bytes(&[0xAB; KEY_LEN]);
        let debug = format!("{key:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.to_lowercase().contains("ab, ab") && !debug.contains("171"));
    }
}
