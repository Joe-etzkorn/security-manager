//! Binary layout of the vault file: header and keyslots (`THREAT_MODEL.md` §9.3).
//!
//! No cryptography happens in this module. It validates and encodes the structure, so every
//! bound, including the Argon2id cost parameters, is checked before any key derivation runs:
//! a tampered file cannot make an unlock consume unbounded memory or time.

use crate::VaultError;
use crate::kdf::KdfParams;

/// File signature: `WRDNVLT\0`.
pub const MAGIC: [u8; 8] = *b"WRDNVLT\0";
/// The only format version this reader accepts.
pub const FORMAT_VERSION: u16 = 1;
/// Flag bit 0: the file is a backup copy.
pub const FLAG_BACKUP: u16 = 0x0001;
/// Size of the fixed part of the header, before the keyslots.
pub const FIXED_HEADER_LEN: usize = 84;
/// Smallest header: the fixed part and one password keyslot.
pub const MIN_HEADER_LEN: usize = FIXED_HEADER_LEN + PASSWORD_SLOT_LEN;
/// Largest header, keyslots included.
pub const MAX_HEADER_LEN: usize = 4096;
/// Most keyslots a vault may have.
pub const MAX_KEYSLOTS: usize = 8;
/// Largest payload plaintext, padding included.
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;
/// Length of an XChaCha20-Poly1305 key and of the vault master key.
pub const KEY_LEN: usize = 32;
/// Length of an XChaCha20-Poly1305 nonce.
pub const NONCE_LEN: usize = 24;
/// Length of a Poly1305 tag.
pub const TAG_LEN: usize = 16;
/// Length of a wrapped vault master key: the key and its tag.
pub const WRAPPED_KEY_LEN: usize = KEY_LEN + TAG_LEN;
/// `kdf_id` of Argon2id, version 0x13.
pub const KDF_ARGON2ID: u8 = 1;
/// `aead_id` of XChaCha20-Poly1305.
pub const AEAD_XCHACHA20_POLY1305: u8 = 1;
/// Size of a password keyslot.
pub const PASSWORD_SLOT_LEN: usize = 128;
/// Size of a Windows Hello keyslot without its method blob.
pub const HELLO_SLOT_FIXED_LEN: usize = 128;
/// Largest Windows Hello method blob.
pub const MAX_HELLO_BLOB_LEN: usize = 384;

const SLOT_TYPE_PASSWORD: u8 = 1;
const SLOT_TYPE_HELLO: u8 = 2;
/// Bytes of a password keyslot covered by its wrap AAD: `type` through `salt`.
const PASSWORD_SLOT_AAD_LEN: usize = 48;
/// Bytes of a Windows Hello keyslot covered by its wrap AAD: `type` through `hkdf_salt`.
const HELLO_SLOT_AAD_LEN: usize = 56;
/// Domain-separation label at the start of every keyslot AAD.
const KEYSLOT_AAD_LABEL: &[u8; 7] = b"WRDN-KS";

/// The vault header (§9.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) flags: u16,
    pub(crate) vault_id: [u8; 16],
    pub(crate) generation: u64,
    pub(crate) created_at: u64,
    pub(crate) payload_nonce: [u8; NONCE_LEN],
    pub(crate) payload_len: u64,
    pub(crate) keyslots: Vec<Keyslot>,
}

/// A keyslot: the vault master key wrapped under one key-encryption key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Keyslot {
    Password(PasswordSlot),
    Hello(HelloSlot),
}

/// A keyslot unlocked by the master password through Argon2id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PasswordSlot {
    pub(crate) kdf: KdfParams,
    pub(crate) salt: [u8; 32],
    pub(crate) wrap_nonce: [u8; NONCE_LEN],
    pub(crate) wrapped_vmk: [u8; WRAPPED_KEY_LEN],
}

/// How a Windows Hello keyslot obtains its key material (D7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HelloMethod {
    /// 1: a `KeyCredential` signature over a stored challenge.
    Signature,
    /// 2: decryption of a stored secret with the Passport key storage provider.
    Decryption,
}

/// A keyslot unlocked by a Windows Hello gesture. It is parsed, preserved and removed from
/// backups here; enrolment and unwrapping arrive with the D7 prototype.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HelloSlot {
    pub(crate) method: HelloMethod,
    pub(crate) tpm_backed: bool,
    pub(crate) credential_id: [u8; 16],
    pub(crate) hkdf_salt: [u8; 32],
    pub(crate) wrap_nonce: [u8; NONCE_LEN],
    pub(crate) wrapped_vmk: [u8; WRAPPED_KEY_LEN],
    pub(crate) method_blob: Vec<u8>,
}

impl Keyslot {
    /// Encoded size of this slot.
    fn encoded_len(&self) -> usize {
        match self {
            Self::Password(_) => PASSWORD_SLOT_LEN,
            Self::Hello(slot) => HELLO_SLOT_FIXED_LEN + slot.method_blob.len(),
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), VaultError> {
        match self {
            Self::Password(slot) => {
                out.extend_from_slice(&slot.aad_prefix());
                out.extend_from_slice(&slot.wrap_nonce);
                out.extend_from_slice(&slot.wrapped_vmk);
                out.extend_from_slice(&[0; 8]);
            }
            Self::Hello(slot) => {
                out.extend_from_slice(&slot.aad_prefix()?);
                out.extend_from_slice(&slot.wrap_nonce);
                out.extend_from_slice(&slot.wrapped_vmk);
                out.extend_from_slice(&slot.method_blob);
            }
        }
        Ok(())
    }
}

impl PasswordSlot {
    /// Bytes 0 to 47 of the encoded slot: `type` through `salt`.
    pub(crate) fn aad_prefix(&self) -> [u8; PASSWORD_SLOT_AAD_LEN] {
        let mut prefix = [0; PASSWORD_SLOT_AAD_LEN];
        let mut writer = ArrayWriter::new(&mut prefix);
        writer.put(&[SLOT_TYPE_PASSWORD, 0]);
        writer.put(&slot_len_bytes(PASSWORD_SLOT_LEN));
        writer.put(&self.kdf.m_cost_kib().to_le_bytes());
        writer.put(&self.kdf.t_cost().to_le_bytes());
        writer.put(&self.kdf.p_cost().to_le_bytes());
        writer.put(&self.salt);
        prefix
    }
}

impl HelloSlot {
    /// Bytes 0 to 55 of the encoded slot: `type` through `hkdf_salt`.
    pub(crate) fn aad_prefix(&self) -> Result<[u8; HELLO_SLOT_AAD_LEN], VaultError> {
        let blob_len = u16::try_from(self.method_blob.len())
            .ok()
            .filter(|len| usize::from(*len) <= MAX_HELLO_BLOB_LEN)
            .ok_or(VaultError::Malformed {
                field: "hello method blob",
            })?;
        let mut prefix = [0; HELLO_SLOT_AAD_LEN];
        let mut writer = ArrayWriter::new(&mut prefix);
        writer.put(&[SLOT_TYPE_HELLO, 0]);
        writer.put(&slot_len_bytes(
            HELLO_SLOT_FIXED_LEN + usize::from(blob_len),
        ));
        writer.put(&[
            match self.method {
                HelloMethod::Signature => 1,
                HelloMethod::Decryption => 2,
            },
            u8::from(self.tpm_backed),
        ]);
        writer.put(&blob_len.to_le_bytes());
        writer.put(&self.credential_id);
        writer.put(&self.hkdf_salt);
        Ok(prefix)
    }
}

/// Builds the AAD that binds a wrapped vault master key to its vault, its position and its
/// slot parameters: `"WRDN-KS" || format_version (u16) || vault_id || slot_index (u8) ||
/// slot prefix`.
pub(crate) fn keyslot_aad(vault_id: &[u8; 16], slot_index: u8, slot_prefix: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(KEYSLOT_AAD_LABEL.len() + 2 + 16 + 1 + slot_prefix.len());
    aad.extend_from_slice(KEYSLOT_AAD_LABEL);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(vault_id);
    aad.push(slot_index);
    aad.extend_from_slice(slot_prefix);
    aad
}

impl Header {
    /// Encodes the header. The result is also the AAD of the payload.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, VaultError> {
        self.validate()?;
        let header_len = FIXED_HEADER_LEN
            + self
                .keyslots
                .iter()
                .map(Keyslot::encoded_len)
                .sum::<usize>();
        if !(MIN_HEADER_LEN..=MAX_HEADER_LEN).contains(&header_len) {
            return Err(VaultError::Malformed {
                field: "header_len",
            });
        }
        let header_len_field = u32::try_from(header_len).map_err(|_| VaultError::Malformed {
            field: "header_len",
        })?;
        let keyslot_count =
            u8::try_from(self.keyslots.len()).map_err(|_| VaultError::Malformed {
                field: "keyslot_count",
            })?;
        let mut out = Vec::with_capacity(header_len);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&header_len_field.to_le_bytes());
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.created_at.to_le_bytes());
        out.extend_from_slice(&[KDF_ARGON2ID, AEAD_XCHACHA20_POLY1305, keyslot_count, 0]);
        out.extend_from_slice(&self.payload_nonce);
        out.extend_from_slice(&self.payload_len.to_le_bytes());
        for slot in &self.keyslots {
            slot.encode_into(&mut out)?;
        }
        Ok(out)
    }

    /// Decodes and validates the header at the start of `file`. Returns the header and its
    /// encoded length. The caller checks the total file length against `payload_len`.
    pub(crate) fn decode(file: &[u8]) -> Result<(Self, usize), VaultError> {
        let mut reader = Reader::new(file);
        if reader.array::<8>() != Some(MAGIC) {
            return Err(VaultError::NotAVault);
        }
        let version = reader.u16().ok_or(VaultError::NotAVault)?;
        if version != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion { version });
        }
        let flags = reader.u16().ok_or(truncated())?;
        let header_len = reader
            .u32()
            .and_then(|len| usize::try_from(len).ok())
            .filter(|len| (MIN_HEADER_LEN..=MAX_HEADER_LEN).contains(len))
            .ok_or(VaultError::Malformed {
                field: "header_len",
            })?;
        let header_bytes = file.get(..header_len).ok_or(truncated())?;
        let mut reader = Reader::new(header_bytes);
        reader.skip(16);
        let vault_id = reader.array().ok_or(truncated())?;
        let generation = reader.u64().ok_or(truncated())?;
        let created_at = reader.u64().ok_or(truncated())?;
        let [kdf_id, aead_id, keyslot_count, reserved] = reader.array().ok_or(truncated())?;
        if kdf_id != KDF_ARGON2ID {
            return Err(VaultError::Malformed { field: "kdf_id" });
        }
        if aead_id != AEAD_XCHACHA20_POLY1305 {
            return Err(VaultError::Malformed { field: "aead_id" });
        }
        if reserved != 0 {
            return Err(VaultError::Malformed {
                field: "header reserved byte",
            });
        }
        let payload_nonce = reader.array().ok_or(truncated())?;
        let payload_len = reader.u64().ok_or(truncated())?;
        let mut keyslots = Vec::with_capacity(usize::from(keyslot_count));
        for _ in 0..keyslot_count {
            keyslots.push(decode_keyslot(&mut reader)?);
        }
        if !reader.is_empty() {
            return Err(VaultError::Malformed {
                field: "header_len",
            });
        }
        let header = Self {
            flags,
            vault_id,
            generation,
            created_at,
            payload_nonce,
            payload_len,
            keyslots,
        };
        header.validate()?;
        Ok((header, header_len))
    }

    /// Checks the rules that do not depend on the byte layout.
    fn validate(&self) -> Result<(), VaultError> {
        if self.flags & !FLAG_BACKUP != 0 {
            return Err(VaultError::Malformed { field: "flags" });
        }
        if self.keyslots.is_empty() || self.keyslots.len() > MAX_KEYSLOTS {
            return Err(VaultError::Malformed {
                field: "keyslot_count",
            });
        }
        if !self
            .keyslots
            .iter()
            .any(|slot| matches!(slot, Keyslot::Password(_)))
        {
            return Err(VaultError::Malformed {
                field: "keyslots (no password keyslot)",
            });
        }
        // Password keyslots precede Hello keyslots, so a backup can drop the Hello keyslots
        // without moving a password keyslot, whose wrap is bound to its index.
        let first_hello = self
            .keyslots
            .iter()
            .position(|slot| matches!(slot, Keyslot::Hello(_)))
            .unwrap_or(self.keyslots.len());
        if self
            .keyslots
            .iter()
            .skip(first_hello)
            .any(|slot| matches!(slot, Keyslot::Password(_)))
        {
            return Err(VaultError::Malformed {
                field: "keyslot order",
            });
        }
        let payload_len_ok = usize::try_from(self.payload_len)
            .is_ok_and(|len| (TAG_LEN..=MAX_PAYLOAD_LEN + TAG_LEN).contains(&len));
        if !payload_len_ok {
            return Err(VaultError::Malformed {
                field: "payload_len",
            });
        }
        Ok(())
    }
}

fn decode_keyslot(reader: &mut Reader<'_>) -> Result<Keyslot, VaultError> {
    let slot_type = reader.u8().ok_or(truncated())?;
    let reserved = reader.u8().ok_or(truncated())?;
    let slot_len = reader.u16().map(usize::from).ok_or(truncated())?;
    if reserved != 0 {
        return Err(VaultError::Malformed {
            field: "keyslot reserved byte",
        });
    }
    match slot_type {
        SLOT_TYPE_PASSWORD => {
            if slot_len != PASSWORD_SLOT_LEN {
                return Err(VaultError::Malformed {
                    field: "password slot_len",
                });
            }
            let m_cost_kib = reader.u32().ok_or(truncated())?;
            let t_cost = reader.u32().ok_or(truncated())?;
            let p_cost = reader.u32().ok_or(truncated())?;
            let kdf = KdfParams::new(m_cost_kib, t_cost, p_cost)?;
            let salt = reader.array().ok_or(truncated())?;
            let wrap_nonce = reader.array().ok_or(truncated())?;
            let wrapped_vmk = reader.array().ok_or(truncated())?;
            if reader.array::<8>() != Some([0; 8]) {
                return Err(VaultError::Malformed {
                    field: "password slot reserved bytes",
                });
            }
            Ok(Keyslot::Password(PasswordSlot {
                kdf,
                salt,
                wrap_nonce,
                wrapped_vmk,
            }))
        }
        SLOT_TYPE_HELLO => {
            let method = match reader.u8().ok_or(truncated())? {
                1 => HelloMethod::Signature,
                2 => HelloMethod::Decryption,
                _ => {
                    return Err(VaultError::Malformed {
                        field: "hello method",
                    });
                }
            };
            let tpm_backed = match reader.u8().ok_or(truncated())? {
                0 => false,
                1 => true,
                _ => {
                    return Err(VaultError::Malformed {
                        field: "hello slot_flags",
                    });
                }
            };
            let blob_len = reader.u16().map(usize::from).ok_or(truncated())?;
            let blob_ok = match method {
                // Method 1 stores the 32-byte challenge.
                HelloMethod::Signature => blob_len == 32,
                // Method 2 stores an RSA-OAEP ciphertext.
                HelloMethod::Decryption => (1..=MAX_HELLO_BLOB_LEN).contains(&blob_len),
            };
            if !blob_ok || slot_len != HELLO_SLOT_FIXED_LEN + blob_len {
                return Err(VaultError::Malformed {
                    field: "hello blob_len",
                });
            }
            let credential_id = reader.array().ok_or(truncated())?;
            let hkdf_salt = reader.array().ok_or(truncated())?;
            let wrap_nonce = reader.array().ok_or(truncated())?;
            let wrapped_vmk = reader.array().ok_or(truncated())?;
            let method_blob = reader.take(blob_len).ok_or(truncated())?.to_vec();
            Ok(Keyslot::Hello(HelloSlot {
                method,
                tpm_backed,
                credential_id,
                hkdf_salt,
                wrap_nonce,
                wrapped_vmk,
                method_blob,
            }))
        }
        _ => Err(VaultError::Malformed {
            field: "keyslot type",
        }),
    }
}

const fn truncated() -> VaultError {
    VaultError::Malformed {
        field: "file truncated",
    }
}

fn slot_len_bytes(len: usize) -> [u8; 2] {
    // Slot sizes are at most HELLO_SLOT_FIXED_LEN + MAX_HELLO_BLOB_LEN = 512, which fits a u16.
    u16::try_from(len).unwrap_or(u16::MAX).to_le_bytes()
}

/// Bounds-checked little-endian reader. Every accessor returns `None` instead of reading past
/// the end, so malformed input can never cause a panic.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(len)?;
        let slice = self.bytes.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }

    fn skip(&mut self, len: usize) {
        self.position = self.position.saturating_add(len);
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[byte]| byte)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    pub(crate) fn remaining(&self) -> &'a [u8] {
        self.bytes.get(self.position..).unwrap_or_default()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.remaining().is_empty()
    }
}

/// Writes into a fixed array; used only where the caller sized the array for its writes.
struct ArrayWriter<'a> {
    out: &'a mut [u8],
    position: usize,
}

impl<'a> ArrayWriter<'a> {
    const fn new(out: &'a mut [u8]) -> Self {
        Self { out, position: 0 }
    }

    fn put(&mut self, bytes: &[u8]) {
        let end = self.position.saturating_add(bytes.len());
        if let Some(target) = self.out.get_mut(self.position..end) {
            target.copy_from_slice(bytes);
        }
        self.position = end;
    }
}
