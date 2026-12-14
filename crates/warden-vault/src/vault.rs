//! Vault operations on file bytes: create, unlock, write, change password and backup
//! (`THREAT_MODEL.md` §9.5). Reading and writing the file itself, with the owner-only ACL and
//! `ReplaceFile`, belongs to the agent and `warden-sys`.

use secrecy::ExposeSecret;

use crate::VaultError;
use crate::crypto::{self, Key};
use crate::format::{
    FLAG_BACKUP, Header, KEY_LEN, Keyslot, MAX_KEYSLOTS, PasswordSlot, TAG_LEN, keyslot_aad,
};
use crate::kdf::{KdfParams, derive_kek};
use crate::payload::Payload;

/// An unlocked vault: the vault master key and the decrypted payload, in memory only.
///
/// Dropping it zeroizes the key and every secret. Changes to [`Self::payload`] and to the
/// keyslots reach the disk only through [`Self::seal`].
#[derive(Debug)]
pub struct UnlockedVault {
    pub(crate) header: Header,
    unlocked_slot: usize,
    vmk: Key,
    /// The decrypted contents.
    pub payload: Payload,
}

/// How an opened vault compares with the newest generation Warden has seen (§9.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    /// As new as, or newer than, the last generation the broker recorded.
    Current,
    /// Older than the last recorded generation: an old copy was put back. Warden warns and
    /// asks before continuing, so a deliberate restore from backup stays possible.
    Older {
        /// The highest generation the broker recorded.
        last_seen: u64,
    },
}

/// What a key rotation did to the keyslots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationReport {
    /// Password keyslots that now hold the new vault master key.
    pub kept_password_slots: usize,
    /// Password keyslots removed because none of the given passwords opened them.
    pub removed_password_slots: usize,
    /// Windows Hello keyslots removed. They cannot be re-wrapped until Windows Hello unlock
    /// exists (D7); the agent then offers to set Windows Hello up again.
    pub removed_hello_slots: usize,
}

impl UnlockedVault {
    /// Creates an empty vault protected by `password`. Nothing is written until
    /// [`Self::seal`].
    ///
    /// # Errors
    ///
    /// [`VaultError::RandomUnavailable`], [`VaultError::OutOfMemory`] or
    /// [`VaultError::KeyDerivation`] when key generation or derivation fails.
    pub fn create(password: &[u8], kdf: KdfParams, created_at: u64) -> Result<Self, VaultError> {
        let vmk = Key::random()?;
        let vault_id = crypto::random_bytes()?;
        let slot = wrap_password_slot(&vmk, &vault_id, 0, password, kdf)?;
        Ok(Self {
            header: Header {
                flags: 0,
                vault_id,
                generation: 0,
                created_at,
                payload_nonce: [0; crate::format::NONCE_LEN],
                payload_len: 0,
                keyslots: vec![Keyslot::Password(slot)],
            },
            unlocked_slot: 0,
            vmk,
            payload: Payload::default(),
        })
    }

    /// Unlocks a vault file with the master password.
    ///
    /// Every header and keyslot bound is checked before Argon2id runs. Each password keyslot
    /// is tried in order.
    ///
    /// # Errors
    ///
    /// [`VaultError::WrongPasswordOrDamagedSlot`] when no keyslot opens: a wrong password and
    /// a damaged slot are deliberately indistinguishable. [`VaultError::Tampered`] when a slot
    /// opens but the payload fails authentication. Structural errors name the field.
    pub fn open(file: &[u8], password: &[u8]) -> Result<Self, VaultError> {
        let (header, header_len) = parse_file(file)?;
        for (index, slot) in header.keyslots.iter().enumerate() {
            let Keyslot::Password(slot) = slot else {
                continue;
            };
            let kek = derive_kek(password, &slot.salt, slot.kdf)?;
            if let Ok(vmk) = unwrap_password_slot(&kek, &header.vault_id, index, slot) {
                return Self::decrypt(file, header, header_len, index, vmk);
            }
        }
        Err(VaultError::WrongPasswordOrDamagedSlot)
    }

    /// Like [`Self::open`] with a key-encryption key that was already derived. Used by the
    /// tamper tests, which derive the key once instead of once per modified file.
    #[cfg(test)]
    pub(crate) fn open_with_kek(file: &[u8], kek: &Key) -> Result<Self, VaultError> {
        let (header, header_len) = parse_file(file)?;
        for (index, slot) in header.keyslots.iter().enumerate() {
            if let Keyslot::Password(slot) = slot
                && let Ok(vmk) = unwrap_password_slot(kek, &header.vault_id, index, slot)
            {
                return Self::decrypt(file, header, header_len, index, vmk);
            }
        }
        Err(VaultError::WrongPasswordOrDamagedSlot)
    }

    /// The vault master key, for the tests that check a rotation replaced it.
    #[cfg(test)]
    pub(crate) const fn vmk(&self) -> &Key {
        &self.vmk
    }

    fn decrypt(
        file: &[u8],
        header: Header,
        header_len: usize,
        unlocked_slot: usize,
        vmk: Key,
    ) -> Result<Self, VaultError> {
        let (header_bytes, ciphertext) = file
            .split_at_checked(header_len)
            .ok_or(VaultError::Tampered)?;
        // The keyslot opened, so the key is right: a failure from here on means the file was
        // modified after it was written (§9.5).
        let plaintext = crypto::open(&vmk, &header.payload_nonce, header_bytes, ciphertext)
            .map_err(|error| match error {
                VaultError::Crypto => VaultError::Tampered,
                other => other,
            })?;
        let payload = Payload::decode(&plaintext)?;
        Ok(Self {
            header,
            unlocked_slot,
            vmk,
            payload,
        })
    }

    /// Encrypts the vault for writing: serialises and pads the payload, takes a new nonce,
    /// increments the generation and authenticates the whole header (§9.5).
    ///
    /// # Errors
    ///
    /// [`VaultError::LimitExceeded`] or [`VaultError::MalformedPayload`] when the payload
    /// breaks a format rule, and [`VaultError::RandomUnavailable`] without a nonce.
    pub fn seal(&mut self) -> Result<Vec<u8>, VaultError> {
        let mut header = self.header.clone();
        header.generation = header
            .generation
            .checked_add(1)
            .ok_or(VaultError::LimitExceeded { what: "generation" })?;
        let file = self.seal_with_header(&mut header)?;
        self.header = header;
        Ok(file)
    }

    /// Encrypts a backup copy (§9.5): flag bit 0 set, Windows Hello keyslots removed because
    /// Hello keys are bound to this device, and optionally an extra password keyslot for a
    /// separate backup password. The vault itself is not changed.
    ///
    /// # Errors
    ///
    /// As [`Self::seal`], plus [`VaultError::LimitExceeded`] when the extra keyslot would
    /// exceed [`MAX_KEYSLOTS`].
    pub fn seal_backup(
        &self,
        backup_password: Option<(&[u8], KdfParams)>,
    ) -> Result<Vec<u8>, VaultError> {
        let mut header = self.header.clone();
        header.flags |= FLAG_BACKUP;
        // Password keyslots precede Hello keyslots, so removing the Hello keyslots leaves
        // every password keyslot at its index and its wrap stays valid.
        header
            .keyslots
            .retain(|slot| matches!(slot, Keyslot::Password(_)));
        if let Some((password, kdf)) = backup_password {
            let index = header.keyslots.len();
            if index >= MAX_KEYSLOTS {
                return Err(VaultError::LimitExceeded { what: "keyslots" });
            }
            let slot = wrap_password_slot(&self.vmk, &header.vault_id, index, password, kdf)?;
            header.keyslots.push(Keyslot::Password(slot));
        }
        self.seal_with_header(&mut header)
    }

    fn seal_with_header(&self, header: &mut Header) -> Result<Vec<u8>, VaultError> {
        let plaintext = self.payload.encode()?;
        header.payload_nonce = crypto::random_bytes()?;
        header.payload_len = plaintext
            .len()
            .checked_add(TAG_LEN)
            .and_then(|len| u64::try_from(len).ok())
            .ok_or(VaultError::LimitExceeded {
                what: "payload size",
            })?;
        let mut file = header.encode()?;
        let ciphertext = crypto::seal(&self.vmk, &header.payload_nonce, &file, &plaintext)?;
        file.extend_from_slice(&ciphertext);
        Ok(file)
    }

    /// Re-wraps the vault master key under `new_password` with a new salt, in the password
    /// keyslot that unlocked the vault. Takes effect at the next [`Self::seal`].
    ///
    /// # Errors
    ///
    /// Key derivation or randomness failures.
    pub fn change_password(
        &mut self,
        new_password: &[u8],
        kdf: KdfParams,
    ) -> Result<(), VaultError> {
        let index = self.unlocked_slot;
        let slot = wrap_password_slot(&self.vmk, &self.header.vault_id, index, new_password, kdf)?;
        let target = self
            .header
            .keyslots
            .get_mut(index)
            .ok_or(VaultError::Malformed { field: "keyslots" })?;
        *target = Keyslot::Password(slot);
        Ok(())
    }

    /// Replaces the vault master key and re-wraps the keyslots (§9.5, the owner's decision of
    /// 2026-12-14: every unlock method keeps working when its secret is given again).
    ///
    /// Use it when the key may have leaked, for example after malware ran while the vault was
    /// unlocked: a new password alone would not help, because the key itself is unchanged.
    /// A password keyslot is kept only if one of `passwords` opens it, which also proves the
    /// password was typed correctly before the new key is wrapped under it; the new wrap uses
    /// a fresh salt and nonce and keeps the slot's Argon2id cost. A keyslot that no given
    /// password opens is removed and counted in the report, as is every Windows Hello keyslot
    /// for now. Nothing changes unless at least one password keyslot is kept, and nothing
    /// changes on error.
    ///
    /// The payload is re-encrypted under the new key by the next [`Self::seal`]. Backups made
    /// before the rotation still open with the old key, so the agent reminds the user to make
    /// a new backup and delete the old ones.
    ///
    /// Every password is tried against every password keyslot until one opens it, so a
    /// rotation costs up to one Argon2id derivation per keyslot and password, plus one per kept
    /// keyslot; the agent shows progress while it runs.
    ///
    /// # Errors
    ///
    /// [`VaultError::WrongPasswordOrDamagedSlot`] when no given password opens any keyslot,
    /// and key derivation or randomness failures.
    pub fn rotate_key(&mut self, passwords: &[&[u8]]) -> Result<RotationReport, VaultError> {
        let vault_id = self.header.vault_id;
        let new_vmk = Key::random()?;
        let mut kept = Vec::with_capacity(self.header.keyslots.len());
        let mut new_unlocked_slot = None;
        let mut report = RotationReport {
            kept_password_slots: 0,
            removed_password_slots: 0,
            removed_hello_slots: 0,
        };
        for (index, slot) in self.header.keyslots.iter().enumerate() {
            let Keyslot::Password(slot) = slot else {
                report.removed_hello_slots += 1;
                continue;
            };
            let Some(password) = find_password(passwords, &vault_id, index, slot)? else {
                report.removed_password_slots += 1;
                continue;
            };
            let new_index = kept.len();
            kept.push(Keyslot::Password(wrap_password_slot(
                &new_vmk, &vault_id, new_index, password, slot.kdf,
            )?));
            if index == self.unlocked_slot {
                new_unlocked_slot = Some(new_index);
            }
        }
        if kept.is_empty() {
            return Err(VaultError::WrongPasswordOrDamagedSlot);
        }
        report.kept_password_slots = kept.len();
        self.header.keyslots = kept;
        // When the keyslot that unlocked the vault was removed, a later password change
        // applies to the first kept keyslot, whose password was just verified.
        self.unlocked_slot = new_unlocked_slot.unwrap_or(0);
        self.vmk = new_vmk;
        Ok(report)
    }

    /// Number of password keyslots, so the agent knows how many passwords a rotation needs.
    #[must_use]
    pub fn password_slot_count(&self) -> usize {
        self.header
            .keyslots
            .iter()
            .filter(|slot| matches!(slot, Keyslot::Password(_)))
            .count()
    }

    /// Number of Windows Hello keyslots.
    #[must_use]
    pub fn hello_slot_count(&self) -> usize {
        self.header
            .keyslots
            .iter()
            .filter(|slot| matches!(slot, Keyslot::Hello(_)))
            .count()
    }

    /// The vault's random ID, fixed for its life.
    #[must_use]
    pub const fn vault_id(&self) -> [u8; 16] {
        self.header.vault_id
    }

    /// The generation of the last write.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.header.generation
    }

    /// Creation time, Unix seconds.
    #[must_use]
    pub const fn created_at(&self) -> u64 {
        self.header.created_at
    }

    /// Whether this is a backup copy.
    #[must_use]
    pub const fn is_backup(&self) -> bool {
        self.header.flags & FLAG_BACKUP != 0
    }

    /// Compares this vault's generation with the highest one the broker recorded for it.
    #[must_use]
    pub const fn freshness(&self, highest_seen: Option<u64>) -> Freshness {
        match highest_seen {
            Some(last_seen) if self.header.generation < last_seen => Freshness::Older { last_seen },
            _ => Freshness::Current,
        }
    }
}

/// Decodes the header and checks that the file is exactly `header_len + payload_len` long.
fn parse_file(file: &[u8]) -> Result<(Header, usize), VaultError> {
    let (header, header_len) = Header::decode(file)?;
    let expected_len = usize::try_from(header.payload_len)
        .ok()
        .and_then(|payload_len| header_len.checked_add(payload_len));
    if expected_len != Some(file.len()) {
        return Err(VaultError::Malformed {
            field: "file length",
        });
    }
    Ok((header, header_len))
}

/// Derives the key-encryption key and wraps the vault master key in a new password keyslot
/// with a fresh salt and nonce.
fn wrap_password_slot(
    vmk: &Key,
    vault_id: &[u8; 16],
    index: usize,
    password: &[u8],
    kdf: KdfParams,
) -> Result<PasswordSlot, VaultError> {
    let mut slot = PasswordSlot {
        kdf,
        salt: crypto::random_bytes()?,
        wrap_nonce: crypto::random_bytes()?,
        wrapped_vmk: [0; crate::format::WRAPPED_KEY_LEN],
    };
    let kek = derive_kek(password, &slot.salt, kdf)?;
    let aad = keyslot_aad(vault_id, slot_index(index)?, &slot.aad_prefix());
    let wrapped = crypto::seal(&kek, &slot.wrap_nonce, &aad, vmk.secret().expose_secret())?;
    slot.wrapped_vmk = wrapped
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::Crypto)?;
    Ok(slot)
}

fn unwrap_password_slot(
    kek: &Key,
    vault_id: &[u8; 16],
    index: usize,
    slot: &PasswordSlot,
) -> Result<Key, VaultError> {
    let aad = keyslot_aad(vault_id, slot_index(index)?, &slot.aad_prefix());
    let vmk = crypto::open(kek, &slot.wrap_nonce, &aad, &slot.wrapped_vmk)?;
    let vmk: &[u8; KEY_LEN] = vmk.as_slice().try_into().map_err(|_| VaultError::Crypto)?;
    Ok(Key::from_bytes(vmk))
}

/// Returns the first of `passwords` that opens `slot` at `index`, deriving each candidate's
/// key-encryption key with the slot's own salt and cost.
fn find_password<'a>(
    passwords: &[&'a [u8]],
    vault_id: &[u8; 16],
    index: usize,
    slot: &PasswordSlot,
) -> Result<Option<&'a [u8]>, VaultError> {
    for password in passwords {
        let kek = derive_kek(password, &slot.salt, slot.kdf)?;
        if unwrap_password_slot(&kek, vault_id, index, slot).is_ok() {
            return Ok(Some(password));
        }
    }
    Ok(None)
}

fn slot_index(index: usize) -> Result<u8, VaultError> {
    u8::try_from(index).map_err(|_| VaultError::LimitExceeded { what: "keyslots" })
}
